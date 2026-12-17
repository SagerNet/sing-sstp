package sstp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdTLS "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/tls"
)

type testTLS struct {
	config  *stdTLS.Config
	timeout time.Duration
}

func (c *testTLS) ServerName() string                  { return c.config.ServerName }
func (c *testTLS) SetServerName(name string)           { c.config.ServerName = name }
func (c *testTLS) NextProtos() []string                { return c.config.NextProtos }
func (c *testTLS) SetNextProtos(protocols []string)    { c.config.NextProtos = protocols }
func (c *testTLS) HandshakeTimeout() time.Duration     { return c.timeout }
func (c *testTLS) SetHandshakeTimeout(d time.Duration) { c.timeout = d }
func (c *testTLS) STDConfig() (*stdTLS.Config, error)  { return c.config, nil }
func (c *testTLS) Start() error                        { return nil }
func (c *testTLS) Close() error                        { return nil }
func (c *testTLS) Clone() tls.Config {
	return &testTLS{config: c.config.Clone(), timeout: c.timeout}
}

func (c *testTLS) Client(conn net.Conn) (tls.Conn, error) {
	return stdTLS.Client(conn, c.config), nil
}

func (c *testTLS) Server(conn net.Conn) (tls.Conn, error) {
	return stdTLS.Server(conn, c.config), nil
}

type testCertificates struct {
	roots  *x509.CertPool
	server stdTLS.Certificate
	client stdTLS.Certificate
}

func newTestCertificates(t *testing.T) testCertificates {
	t.Helper()
	now := time.Now()
	authority := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificate(rand.Reader, authority, authority, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	authority, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	issue := func(name string, usage x509.ExtKeyUsage) stdTLS.Certificate {
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2 + int64(usage)),
			Subject:      pkix.Name{CommonName: name},
			DNSNames:     []string{name},
			NotBefore:    authority.NotBefore,
			NotAfter:     authority.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, authority, &privateKey.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return stdTLS.Certificate{Certificate: [][]byte{raw}, PrivateKey: privateKey}
	}
	return testCertificates{
		roots:  roots,
		server: issue("server.test", x509.ExtKeyUsageServerAuth),
		client: issue("client.test", x509.ExtKeyUsageClientAuth),
	}
}
