package engine

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"proxitor/core/config"
	"proxitor/core/platform"
)

type inMemTun struct {
	clientToEngine chan []byte
	engineToClient chan []byte
	closeOnce      sync.Once
	closed         chan struct{}
}

func newInMemTun() *inMemTun {
	return &inMemTun{
		clientToEngine: make(chan []byte, 256),
		engineToClient: make(chan []byte, 256),
		closed:         make(chan struct{}),
	}
}

func (t *inMemTun) Read(p []byte) (int, error) {
	select {
	case <-t.closed:
		return 0, io.EOF
	case pkt := <-t.clientToEngine:
		return copy(p, pkt), nil
	}
}

func (t *inMemTun) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case <-t.closed:
		return 0, io.EOF
	case t.engineToClient <- cp:
		return len(p), nil
	}
}

func (t *inMemTun) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}

func buildClientStack(t *testing.T, ctx context.Context, tun *inMemTun) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(256, 1500, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("client CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.MustParsePrefix("10.10.0.2/24"),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			var raw []byte
			for _, sl := range pkt.AsSlices() {
				raw = append(raw, sl...)
			}
			pkt.DecRef()
			select {
			case tun.clientToEngine <- raw:
			case <-tun.closed:
				return
			}
		}
	}()

	go func() {
		for {
			select {
			case <-tun.closed:
				return
			case raw := <-tun.engineToClient:
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(raw),
				})
				ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
				pkt.DecRef()
			}
		}
	}()

	t.Cleanup(func() {
		ep.Close()
		s.Close()
		s.Wait()
	})
	return s
}

func startMockDNS(t *testing.T, hostIP map[string][4]byte) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			dom := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
			if ip4, ok := hostIP[dom]; ok && q.Type == dnsmessage.TypeA {
				msg := dnsmessage.Message{
					Header:    dnsmessage.Header{ID: hdr.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
					Questions: []dnsmessage.Question{q},
					Answers: []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: ip4},
					}},
				}
				raw, _ := msg.Pack()
				_, _ = pc.WriteTo(raw, from)
			}
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func startMockHTTPProxy(t *testing.T, domainMap map[string]string) (netip.AddrPort, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				hits.Add(1)
				h, p, _ := net.SplitHostPort(req.Host)
				if mapped, ok := domainMap[h]; ok {
					h = mapped
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort(h, p), 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), &hits, func() { _ = ln.Close() }
}

func TestEndToEndTUNStackDNSFakeIPAndL4Routing(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ORIGIN:"+r.URL.Path)
	}))
	defer originSrv.Close()
	originPort := uint16(originSrv.Listener.Addr().(*net.TCPAddr).Port)

	dnsAddr, stopDNS := startMockDNS(t, map[string][4]byte{
		"service.app": {127, 0, 0, 1},
	})
	defer stopDNS()

	proxyAddr, proxyHits, stopProxy := startMockHTTPProxy(t, map[string]string{
		"service.app": "127.0.0.1",
	})
	defer stopProxy()

	cfg := &config.Config{
		MTU:            1500,
		DefaultAction:  config.ActionProxy,
		DefaultProxyID: "http1",
		Proxies: []config.ProxyConfig{
			{ID: "http1", Type: config.ProxyHTTP, Host: proxyAddr.Addr().String(), Port: proxyAddr.Port(), DialTimeoutMs: 3000},
		},
		DNS: config.DNSConfig{
			Enabled:         true,
			FakeIPEnabled:   true,
			FakeIPCIDR:      "198.18.0.0/15",
			UpstreamServers: []string{dnsAddr},
		},
		Rules: []config.RuleConfig{
			{ID: "proxy-service", Action: config.ActionProxy, ProxyID: "http1", Domains: []string{"service.app"}},
		},
	}

	bridge := platform.NewNoopBridge()
	eng, err := New(cfg, bridge)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	tun := newInMemTun()
	eng.StartWithReadWriteCloser(tun)
	defer eng.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clientStack := buildClientStack(t, ctx, tun)

	dnsConn, err := gonet.DialUDP(clientStack, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("client dial UDP/53 through TUN: %v", err)
	}
	qName, _ := dnsmessage.NewName("service.app.")
	qMsg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	rawQ, _ := qMsg.Pack()
	_ = dnsConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = dnsConn.Write(rawQ)
	respBuf := make([]byte, 1024)
	n, err := dnsConn.Read(respBuf)
	_ = dnsConn.Close()
	if err != nil {
		t.Fatalf("read dns reply from TUN: %v", err)
	}

	var dp dnsmessage.Parser
	_, _ = dp.Start(respBuf[:n])
	_ = dp.SkipAllQuestions()
	_, _ = dp.AnswerHeader()
	aRec, err := dp.AResource()
	if err != nil {
		t.Fatalf("parse A record: %v", err)
	}
	fakeIP := netip.AddrFrom4(aRec.A)

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
					NIC:  1,
					Addr: tcpip.AddrFrom4(fakeIP.As4()),
					Port: originPort,
				}, ipv4.ProtocolNumber)
			},
		},
	}
	defer httpClient.CloseIdleConnections()

	r, err := httpClient.Get("http://service.app:" + strconv.Itoa(int(originPort)) + "/ping")
	if err != nil {
		t.Fatalf("TUN HTTP GET /ping: %v", err)
	}
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != 200 || string(body) != "ORIGIN:/ping" {
		t.Fatalf("unexpected response: %d %q", r.StatusCode, string(body))
	}
	if proxyHits.Load() < 1 {
		t.Fatalf("expected proxy hit >= 1, got %d", proxyHits.Load())
	}
}
