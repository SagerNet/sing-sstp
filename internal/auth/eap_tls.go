package auth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"iter"
	"net"
	"reflect"
	"slices"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	tlsLength = 0x80
	tlsMore   = 0x40
	tlsStart  = 0x20
)

type tlsMethod struct {
	config  *Config
	method  byte
	peerMRU uint16

	conn       tlsFlightConn
	next       func() ([]byte, bool)
	stop       func()
	result     *Result
	err        error
	started    bool
	identifier byte
	outerTLVs  []byte
	incoming   []byte
	length     uint32
	outgoing   []byte
}

func newTLSMethod(config *Config, peerMRU uint16, method byte) eapMethod {
	m := &tlsMethod{config: config, method: method, peerMRU: peerMRU}
	m.next, m.stop = iter.Pull(func(yield func([]byte) bool) {
		m.conn.yield = yield
		m.result, m.err = m.authenticate()
		if m.err != nil && !errors.Is(m.err, ErrAuthenticationFailed) {
			m.err = E.Cause1(ErrAuthenticationFailed, m.err)
		}
	})
	return m
}

func (m *tlsMethod) Close() error {
	m.stop()
	return nil
}

func (m *tlsMethod) start(_ byte) ([]byte, error) {
	return []byte{tlsStart}, nil
}

func (m *tlsMethod) process(identifier byte, data []byte) ([]byte, *Result, error) {
	if m.err != nil && len(m.outgoing) == 0 {
		return nil, nil, m.err
	}
	if len(m.outgoing) > 0 || m.result != nil {
		if m.config.Server && len(m.outgoing) == 0 {
			return nil, m.result, nil
		}
		return m.fragment(false)
	}
	var flags byte
	var payload []byte
	if len(data) > 0 {
		flags, payload = data[0], data[1:]
	}
	if flags&tlsLength != 0 {
		if len(payload) < 4 {
			return nil, nil, E.New("truncated EAP TLS length")
		}
		m.length = binary.BigEndian.Uint32(payload)
		payload = payload[4:]
	}
	if flags&tlsStart != 0 && !m.config.Server {
		m.outerTLVs = slices.Clone(payload)
		payload = nil
	}
	m.incoming = append(m.incoming, payload...)
	if flags&tlsMore != 0 {
		return []byte{0}, nil, nil
	}
	payload, m.incoming = m.incoming, nil
	if m.method == eapPEAP && m.config.Server && !m.started && m.length != 0 && uint64(len(payload)) > uint64(m.length) {
		m.outerTLVs = payload[m.length:]
		payload = payload[:m.length]
	}
	m.started = true
	m.identifier = identifier
	m.conn.input = payload
	flight, waiting := m.next()
	if !waiting {
		flight = m.conn.output
		if m.config.Server && len(flight) == 0 {
			return nil, m.result, m.err
		}
	}
	m.outgoing = flight
	return m.fragment(true)
}

func (m *tlsMethod) fragment(first bool) ([]byte, *Result, error) {
	available := int(m.peerMRU) - 6
	if len(m.outgoing) <= available {
		data := append([]byte{0}, m.outgoing...)
		m.outgoing = nil
		if !m.config.Server {
			return data, m.result, m.err
		}
		return data, nil, nil
	}
	header := []byte{tlsMore}
	if first {
		header[0] |= tlsLength
		header = binary.BigEndian.AppendUint32(header, uint32(len(m.outgoing)))
		available -= 4
	}
	data := append(header, m.outgoing[:available]...)
	m.outgoing = m.outgoing[available:]
	return data, nil, nil
}

// crypto/tls refuses to export keys from TLS 1.2 connections without the extended master secret extension, which RFC 5216 does not require.
var tlsConnExporter, tlsConnExporterLoaded = reflect.TypeFor[tls.Conn]().FieldByName("ekm")

func exportEAPTLSKeyMaterial(conn *tls.Conn, state tls.ConnectionState, method byte) ([]byte, error) {
	if state.Version >= tls.VersionTLS13 {
		return state.ExportKeyingMaterial("EXPORTER_EAP_TLS_Key_Material", []byte{method}, 128)
	}
	material, err := state.ExportKeyingMaterial("client EAP encryption", nil, 128)
	if err != nil && tlsConnExporterLoaded {
		exporter := *(*func(label string, context []byte, length int) ([]byte, error))(unsafe.Add(unsafe.Pointer(conn), tlsConnExporter.Offset))
		material, err = exporter("client EAP encryption", nil, 128)
	}
	return material, err
}

func (m *tlsMethod) authenticate() (*Result, error) {
	config := m.config.EAPTLS.Clone()
	config.DynamicRecordSizingDisabled = true
	var conn *tls.Conn
	if m.config.Server {
		if m.method == eapTLS {
			config.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			config.ClientAuth = tls.NoClientCert
		}
		conn = tls.Server(&m.conn, config)
	} else {
		conn = tls.Client(&m.conn, config)
	}
	err := conn.Handshake()
	if err != nil {
		return nil, E.Cause(err, "EAP TLS handshake")
	}
	state := conn.ConnectionState()
	material, err := exportEAPTLSKeyMaterial(conn, state, m.method)
	if err != nil {
		return nil, E.Cause(err, "export EAP TLS key material")
	}
	if m.method == eapPEAP {
		if m.config.Server && state.Version < tls.VersionTLS13 && len(m.conn.output) != 0 {
			err = m.conn.exchange()
			if err != nil {
				return nil, err
			}
		}
		return m.authenticatePEAP(conn, material[:64])
	}
	username := m.config.Identity
	if m.config.Server {
		username = certificateIdentity(state.PeerCertificates[0])
	}
	if state.Version >= tls.VersionTLS13 {
		if m.config.Server {
			_, err = conn.Write([]byte{0})
		} else {
			var commitment [1]byte
			_, err = io.ReadFull(conn, commitment[:])
		}
		if err != nil {
			return nil, E.Cause(err, "EAP-TLS success indication")
		}
	}
	return &Result{Username: username, Method: "eap-tls", MSK: material[:64], HLAK: [32]byte(material)}, nil
}

func certificateIdentity(leaf *x509.Certificate) string {
	switch {
	case leaf.Subject.CommonName != "":
		return leaf.Subject.CommonName
	case len(leaf.EmailAddresses) > 0:
		return leaf.EmailAddresses[0]
	case len(leaf.DNSNames) > 0:
		return leaf.DNSNames[0]
	case len(leaf.IPAddresses) > 0:
		return leaf.IPAddresses[0].String()
	case len(leaf.URIs) > 0:
		return leaf.URIs[0].String()
	default:
		return leaf.Subject.String()
	}
}

type tlsFlightConn struct {
	input  []byte
	output []byte
	yield  func([]byte) bool
}

func (c *tlsFlightConn) exchange() error {
	output := c.output
	c.output = nil
	if !c.yield(output) {
		return io.ErrClosedPipe
	}
	return nil
}

func (c *tlsFlightConn) Read(data []byte) (int, error) {
	for len(c.input) == 0 {
		err := c.exchange()
		if err != nil {
			return 0, err
		}
	}
	n := copy(data, c.input)
	c.input = c.input[n:]
	return n, nil
}

func (c *tlsFlightConn) Write(data []byte) (int, error) {
	c.output = append(c.output, data...)
	return len(data), nil
}

func (c *tlsFlightConn) Close() error                     { return nil }
func (c *tlsFlightConn) LocalAddr() net.Addr              { return M.Socksaddr{} }
func (c *tlsFlightConn) RemoteAddr() net.Addr             { return M.Socksaddr{} }
func (c *tlsFlightConn) SetDeadline(time.Time) error      { return nil }
func (c *tlsFlightConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tlsFlightConn) SetWriteDeadline(time.Time) error { return nil }
