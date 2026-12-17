package sstp_test

import (
	"bytes"
	"context"
	stdTLS "crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-sstp"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	username = "alice"
	password = "páss密碼🗝"
)

var (
	ipv4Server = netip.MustParsePrefix("10.8.0.1/24")
	ipv6Server = netip.MustParsePrefix("fd08::1/64")
)

type testQueue struct {
	write func([]*buf.Buffer)
	mtu   atomic.Uint32
}

func (q *testQueue) SetMTU(mtu uint32) {
	q.mtu.Store(mtu)
}

func (q *testQueue) WriteBuffers(packets []*buf.Buffer) {
	q.write(packets)
}

func (q *testQueue) Close() error {
	return nil
}

func startServer(t *testing.T, certificates testCertificates, serverOptions sstp.ServerOptions) (*sstp.Server, M.Socksaddr) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	serverOptions.Context = t.Context()
	serverOptions.Logger = logger.NOP()
	serverOptions.NewOutboundQueue = func(write func([]*buf.Buffer)) sstp.OutboundQueue {
		return &testQueue{write: write}
	}
	if serverOptions.OnRejectedPackets == nil {
		serverOptions.OnRejectedPackets = func(rejected []sstp.RejectedPacket) {
			t.Errorf("unexpected rejections: %+v", rejected)
		}
	}
	if serverOptions.TLS == nil {
		serverOptions.TLS = &testTLS{config: &stdTLS.Config{Certificates: []stdTLS.Certificate{certificates.server}}}
	}
	server, err := sstp.NewServer(serverOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	err = server.Start(listener)
	if err != nil {
		t.Fatal(err)
	}
	return server, M.SocksaddrFromNet(listener.Addr())
}

func startClient(t *testing.T, certificates testCertificates, address M.Socksaddr, clientOptions sstp.ClientOptions) *sstp.Client {
	t.Helper()
	clientOptions.Context = t.Context()
	clientOptions.Logger = logger.NOP()
	clientOptions.Dialer = N.SystemDialer
	clientOptions.Server = address
	clientOptions.TLS = &testTLS{config: &stdTLS.Config{RootCAs: certificates.roots, ServerName: "server.test"}}
	client, err := sstp.NewClient(clientOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestAuthentication(t *testing.T) {
	t.Parallel()
	certificates := newTestCertificates(t)
	for _, tc := range []struct {
		name        string
		method      string
		defaults    bool
		certificate bool
		tlsVersion  uint16
		mppe        bool
	}{
		{name: "NoAuthentication"},
		{name: "Default", method: "mschapv2", defaults: true},
		{name: "PAP", method: "pap"},
		{name: "CHAP", method: "chap"},
		{name: "MSCHAP", method: "mschap", mppe: true},
		{name: "MSCHAPv2", method: "mschapv2", mppe: true},
		{name: "EAP-MD5", method: "eap-md5"},
		{name: "EAP-MSCHAPv2", method: "eap-mschapv2", mppe: true},
		{name: "EAP-TLS1.2", method: "eap-tls", defaults: true, certificate: true, tlsVersion: stdTLS.VersionTLS12},
		{name: "EAP-TLS1.3", method: "eap-tls", certificate: true, tlsVersion: stdTLS.VersionTLS13, mppe: true},
		{name: "PEAP-MSCHAPv2", method: "peap", tlsVersion: stdTLS.VersionTLS12, mppe: true},
		{name: "PEAP-TLS", method: "peap", certificate: true, tlsVersion: stdTLS.VersionTLS13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			serverOptions := sstp.ServerOptions{LocalAddress: []netip.Prefix{ipv4Server}}
			clientOptions := sstp.ClientOptions{MPPE: tc.mppe, MTU: 1360}
			var account string
			if tc.certificate {
				account = "client.test"
			} else if tc.method != "" {
				account = username
				clientOptions.Username = "DOMAIN\\" + username
				clientOptions.Password = password
				serverOptions.Users = []sstp.User{{Username: username, Password: "previous"}, {Username: username, Password: password}}
			}
			if tc.tlsVersion != 0 {
				clientOptions.EAPTLS = &stdTLS.Config{MinVersion: tc.tlsVersion, MaxVersion: tc.tlsVersion, RootCAs: certificates.roots, ServerName: "server.test"}
				if tc.certificate {
					serverOptions.TLS = &testTLS{config: &stdTLS.Config{GetCertificate: func(hello *stdTLS.ClientHelloInfo) (*stdTLS.Certificate, error) {
						return &certificates.server, nil
					}}}
					serverOptions.ClientCAs = certificates.roots
					clientOptions.EAPTLS.Certificates = []stdTLS.Certificate{certificates.client}
				}
			}
			if tc.method != "" && !tc.defaults {
				clientOptions.AuthMethods = []string{tc.method}
				serverOptions.AuthMethods = []string{tc.method}
				if tc.method == "eap-mschapv2" {
					serverOptions.AuthMethods = []string{"mschapv2", "eap-md5", tc.method}
				}
			}
			if tc.method == "peap" {
				clientOptions.Identity = "anonymous"
				if tc.certificate {
					serverOptions.AuthMethods = nil
				}
			}
			assigned := netip.MustParsePrefix("10.8.0.73/32")
			if account != "" {
				serverOptions.UserAddressPools = map[string][]netip.Prefix{account: {assigned}}
			}
			server, endpoint := startServer(t, certificates, serverOptions)
			client := startClient(t, certificates, endpoint, clientOptions)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := client.WaitReady(ctx); err != nil {
				t.Fatalf("wait for tunnel: %v, status: %+v", err, client.Status())
			}
			status := client.Status()
			if !status.Ready || status.AuthMethod != tc.method || len(status.Configuration.Addresses) != 1 {
				t.Fatalf("unexpected tunnel status: %+v", status)
			}
			mtu := clientOptions.MTU
			if tc.mppe {
				mtu -= 4
			}
			if status.Configuration.MTU != mtu {
				t.Fatalf("negotiated MTU %d, want %d", status.Configuration.MTU, mtu)
			}
			address := status.Configuration.Addresses[0].Addr()
			if account != "" && address != assigned.Addr() {
				t.Fatalf("assigned %s, want %s", address, assigned)
			}
			exchangePackets(t, ctx, server, client, address, ipv4Server.Addr(), int(mtu))
			if got := server.AuthenticatedUsername(address); got != account {
				t.Fatalf("authenticated username %q, want %q", got, account)
			}
		})
	}
}

func TestAuthenticationFailure(t *testing.T) {
	t.Parallel()
	certificates := newTestCertificates(t)
	for _, method := range []string{"pap", "chap", "mschap", "mschapv2", "eap-md5", "eap-mschapv2", "peap"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			serverOptions := sstp.ServerOptions{
				LocalAddress: []netip.Prefix{ipv4Server},
				AuthMethods:  []string{method},
				Users:        []sstp.User{{Username: username, Password: password}},
			}
			clientOptions := sstp.ClientOptions{
				AuthMethods: []string{method},
				Username:    username,
				Password:    "incorrect",
				EAPTLS:      &stdTLS.Config{RootCAs: certificates.roots, ServerName: "server.test"},
			}
			_, endpoint := startServer(t, certificates, serverOptions)
			client := startClient(t, certificates, endpoint, clientOptions)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := client.WaitReady(ctx)
			if !errors.Is(err, sstp.ErrAuthenticationFailed) || client.Status().Ready {
				t.Fatalf("expected authentication failure, got %v, status: %+v", err, client.Status())
			}
		})
	}
}

func TestCertificateRejection(t *testing.T) {
	t.Parallel()
	certificates := newTestCertificates(t)
	other := newTestCertificates(t)
	for _, tc := range []struct {
		name            string
		method          string
		version         uint16
		untrustedServer bool
	}{
		{"EAP-TLS1.2/Client", "eap-tls", stdTLS.VersionTLS12, false},
		{"EAP-TLS1.3/Client", "eap-tls", stdTLS.VersionTLS13, false},
		{"EAP-TLS1.3/Server", "eap-tls", stdTLS.VersionTLS13, true},
		{"PEAP/Client", "peap", stdTLS.VersionTLS13, false},
		{"PEAP/Server", "peap", stdTLS.VersionTLS12, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			clientTLS := &stdTLS.Config{ServerName: "server.test", RootCAs: certificates.roots, Certificates: []stdTLS.Certificate{other.client}, MaxVersion: tc.version}
			if tc.untrustedServer {
				clientTLS.RootCAs = other.roots
				clientTLS.Certificates = []stdTLS.Certificate{certificates.client}
			}
			_, endpoint := startServer(t, certificates, sstp.ServerOptions{
				LocalAddress: []netip.Prefix{ipv4Server},
				AuthMethods:  []string{tc.method},
				ClientCAs:    certificates.roots,
			})
			client := startClient(t, certificates, endpoint, sstp.ClientOptions{
				AuthMethods: []string{tc.method}, EAPTLS: clientTLS,
			})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := client.WaitReady(ctx); !errors.Is(err, sstp.ErrAuthenticationFailed) {
				t.Fatalf("expected certificate rejection, got %v, status: %+v", err, client.Status())
			}
		})
	}
}

func TestAddressFamilies(t *testing.T) {
	t.Parallel()
	certificates := newTestCertificates(t)
	for _, tc := range []struct {
		name      string
		addresses []netip.Prefix
	}{
		{"IPv4", []netip.Prefix{ipv4Server}},
		{"IPv6", []netip.Prefix{ipv6Server}},
		{"DualStack", []netip.Prefix{ipv4Server, ipv6Server}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			serverOptions := sstp.ServerOptions{
				LocalAddress:  tc.addresses,
				Users:         []sstp.User{{Username: username, Password: password}},
				MPPE:          true,
				SearchDomains: []string{"vpn.test", "example.test"},
			}
			for _, prefix := range tc.addresses {
				serverOptions.DNS = append(serverOptions.DNS, prefix.Addr())
				if prefix.Addr().Is4() {
					serverOptions.WINS = []netip.Addr{netip.MustParseAddr("10.8.0.9")}
					serverOptions.Routes = append(serverOptions.Routes, netip.MustParsePrefix("192.0.2.0/24"))
				} else {
					serverOptions.Routes = append(serverOptions.Routes, netip.MustParsePrefix("2001:db8::/48"))
				}
			}
			configured := make(chan sstp.TunnelConfiguration, 1)
			clientOptions := sstp.ClientOptions{
				Username: username, Password: password,
				OnTunnelConfiguration: func(config sstp.TunnelConfiguration) error {
					for i, prefix := range tc.addresses {
						if !slices.Contains(config.Routes, serverOptions.Routes[i]) {
							return nil
						}
						if !slices.Contains(config.DNS, prefix.Addr()) || !slices.ContainsFunc(config.Addresses, func(addr netip.Prefix) bool { return prefix.Contains(addr.Addr()) }) {
							return nil
						}
					}
					select {
					case configured <- config:
					default:
					}
					return nil
				},
			}
			server, endpoint := startServer(t, certificates, serverOptions)
			client := startClient(t, certificates, endpoint, clientOptions)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := client.WaitReady(ctx); err != nil {
				t.Fatalf("wait for tunnel: %v, status: %+v", err, client.Status())
			}
			var config sstp.TunnelConfiguration
			select {
			case config = <-configured:
			case <-ctx.Done():
				t.Fatalf("missing addresses, DNS or routes, status: %+v", client.Status())
			}
			if !slices.Equal(config.SearchDomains, serverOptions.SearchDomains) {
				t.Fatalf("search domains %v, want %v", config.SearchDomains, serverOptions.SearchDomains)
			}
			for _, address := range config.Addresses {
				pool := slices.IndexFunc(tc.addresses, func(prefix netip.Prefix) bool { return prefix.Contains(address.Addr()) })
				if pool < 0 {
					t.Fatalf("unexpected address %s", address)
				}
				exchangePackets(t, ctx, server, client, address.Addr(), tc.addresses[pool].Addr(), int(config.MTU))
			}
		})
	}
}

func TestPeerRouting(t *testing.T) {
	t.Parallel()
	certificates := newTestCertificates(t)
	users := []sstp.User{{Username: "alice", Password: "first"}, {Username: "bob", Password: "second"}}
	var rejected []sstp.RejectedPacket
	server, endpoint := startServer(t, certificates, sstp.ServerOptions{
		LocalAddress: []netip.Prefix{ipv4Server},
		Users:        users,
		MPPE:         true,
		OnRejectedPackets: func(packets []sstp.RejectedPacket) {
			rejected = append(rejected, packets...)
		},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var clients []*sstp.Client
	for i, user := range users {
		clients = append(clients, startClient(t, certificates, endpoint, sstp.ClientOptions{
			Username: user.Username,
			Password: user.Password,
			MTU:      1360 + uint32(i)*40,
		}))
	}
	var requests [][]byte
	for i, client := range clients {
		if err := client.WaitReady(ctx); err != nil {
			t.Fatalf("wait for %s: %v", users[i].Username, err)
		}
		config := client.Status().Configuration
		local := config.Addresses[0].Addr()
		exchangePackets(t, ctx, server, client, local, ipv4Server.Addr(), 128)
		if got := server.AuthenticatedUsername(local); got != users[i].Username {
			t.Fatalf("username for %s is %q, want %q", local, got, users[i].Username)
		}
		request := echoPacket(ipv4Server.Addr(), local, false, 120+i)
		queue, ok := server.RouteOutbound(local).(*testQueue)
		if !ok {
			t.Fatalf("no outbound queue for %s", local)
		}
		if mtu := queue.mtu.Load(); mtu != config.MTU {
			t.Fatalf("outbound MTU for %s is %d, want %d", local, mtu, config.MTU)
		}
		requests = append(requests, request)
	}
	unknown := echoPacket(ipv4Server.Addr(), netip.MustParseAddr("192.0.2.7"), false, 92)
	config := clients[0].Status().Configuration
	tooBig := echoPacket(ipv4Server.Addr(), config.Addresses[0].Addr(), false, int(config.MTU)+1)
	server.WriteDataPacketsByDestination([][]byte{tooBig, requests[0], unknown, requests[1], requests[0]})
	if len(rejected) != 2 {
		t.Fatalf("unexpected rejected packets: %+v", rejected)
	}
	for _, rejection := range rejected {
		switch {
		case rejection.Reason == sstp.PacketRejectTooBig && rejection.MTU == config.MTU && bytes.Equal(rejection.Packet, tooBig):
			tooBig = nil
		case rejection.Reason == sstp.PacketRejectNoRoute && bytes.Equal(rejection.Packet, unknown):
			unknown = nil
		default:
			t.Fatalf("unexpected rejection: %+v", rejection)
		}
	}
	readPackets(t, ctx, clients[0].ReadDataPackets, [][]byte{requests[0], requests[0]})
	readPackets(t, ctx, clients[1].ReadDataPackets, [][]byte{requests[1]})
}

func exchangePackets(t *testing.T, ctx context.Context, server *sstp.Server, client *sstp.Client, local, peer netip.Addr, mtu int) {
	t.Helper()
	requests := [][]byte{echoPacket(local, peer, false, 77), echoPacket(local, peer, false, mtu)}
	rejected, err := client.WriteDataPackets(requests)
	if err != nil || len(rejected) != 0 {
		t.Fatalf("write %s to %s: %v, %d rejected", local, peer, err, len(rejected))
	}
	readPackets(t, ctx, server.ReadDataPackets, requests)
	replies := [][]byte{echoPacket(peer, local, true, 77), echoPacket(peer, local, true, mtu)}
	server.WriteDataPacketsByDestination(replies)
	readPackets(t, ctx, client.ReadDataPackets, replies)
}

func readPackets(t *testing.T, ctx context.Context, read func(context.Context) ([]*buf.Buffer, error), expected [][]byte) {
	t.Helper()
	for len(expected) != 0 {
		packets, err := read(ctx)
		if err != nil {
			t.Fatalf("read tunnel packets: %v", err)
		}
		for _, packet := range packets {
			if len(expected) == 0 || !bytes.Equal(packet.Bytes(), expected[0]) {
				buf.ReleaseMulti(packets)
				t.Fatal("unexpected tunnel packet")
			}
			expected = expected[1:]
		}
		buf.ReleaseMulti(packets)
	}
}

func echoPacket(source, target netip.Addr, reply bool, size int) []byte {
	fill := func(message []byte, offset int) {
		for i := offset; i < len(message); i++ {
			message[i] = byte(i)
		}
	}
	if source.Is4() {
		packet := make(header.IPv4, size)
		packet.Encode(&header.IPv4Fields{
			TotalLength: uint16(size),
			TTL:         64,
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     source,
			DstAddr:     target,
		})
		packet.SetChecksum(^packet.CalculateChecksum())
		message := header.ICMPv4(packet.Payload())
		if reply {
			message.SetType(header.ICMPv4EchoReply)
		} else {
			message.SetType(header.ICMPv4Echo)
		}
		message.SetIdent(1)
		message.SetSequence(uint16(size))
		fill(message, header.ICMPv4PayloadOffset)
		message.SetChecksum(header.ICMPv4Checksum(message, 0))
		return packet
	}
	packet := make(header.IPv6, size)
	packet.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(size - header.IPv6MinimumSize),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           target,
	})
	message := header.ICMPv6(packet.Payload())
	if reply {
		message.SetType(header.ICMPv6EchoReply)
	} else {
		message.SetType(header.ICMPv6EchoRequest)
	}
	message.SetIdent(1)
	message.SetSequence(uint16(size))
	fill(message, header.ICMPv6PayloadOffset)
	message.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: message,
		Src:    packet.SourceAddressSlice(),
		Dst:    packet.DestinationAddressSlice(),
	}))
	return packet
}
