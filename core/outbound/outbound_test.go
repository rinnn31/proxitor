package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"proxitor/core/config"
	"proxitor/core/platform"
)

// startTCPEcho starts a local TCP echo server on 127.0.0.1:0.
func startTCPEcho(t *testing.T) (netip.AddrPort, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	return ap, func() { _ = ln.Close() }
}

// startUDPEcho starts a local UDP echo server on 127.0.0.1:0.
func startUDPEcho(t *testing.T) (netip.AddrPort, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	return ap, func() { _ = pc.Close() }
}

func assertTCPEcho(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write echo: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %q, want %q", string(got), payload)
	}
}

type staticResolver struct {
	hosts map[string]netip.Addr
}

func (r *staticResolver) Resolve(_ context.Context, host string) (netip.Addr, error) {
	if ip, ok := r.hosts[host]; ok {
		return ip, nil
	}
	return netip.Addr{}, errors.New("host not found")
}

func generateSelfSignedCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxy.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"proxy.local"},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("x509 keypair: %v", err)
	}
	return tlsCert, string(certPEM)
}

func TestProtectedSocketFactoryFailClosed(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	bridge := platform.NewNoopBridge()
	bridge.AllowProtect.Store(false)
	sf := NewProtectedSocketFactory(bridge, 2*time.Second)
	direct := NewDirectDialer("direct", sf, nil, nil)

	_, err := direct.DialTCP(context.Background(), Addr{IP: echoAddr.Addr(), Port: echoAddr.Port()})
	if !errors.Is(err, ErrProtectFailed) {
		t.Fatalf("expected ErrProtectFailed when ProtectFd returns false, got %v", err)
	}
	if bridge.ProtectCount.Load() == 0 {
		t.Fatalf("expected ProtectFd to be called")
	}

	_, err = direct.DialUDP(context.Background(), Addr{IP: echoAddr.Addr(), Port: echoAddr.Port()})
	if !errors.Is(err, ErrProtectFailed) {
		t.Fatalf("expected ErrProtectFailed on UDP when ProtectFd returns false, got %v", err)
	}
}

func TestDirectTCPAndUDP(t *testing.T) {
	tcpEcho, stopTCP := startTCPEcho(t)
	defer stopTCP()
	udpEcho, stopUDP := startUDPEcho(t)
	defer stopUDP()

	bridge := platform.NewNoopBridge()
	sf := NewProtectedSocketFactory(bridge, 3*time.Second)
	res := &staticResolver{hosts: map[string]netip.Addr{"echo.local": tcpEcho.Addr()}}
	direct := NewDirectDialer("direct", sf, res, nil)

	conn, err := direct.DialTCP(context.Background(), Addr{Host: "echo.local", Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("direct tcp dial: %v", err)
	}
	assertTCPEcho(t, conn, "hello-direct-tcp")
	_ = conn.Close()

	uconn, err := direct.DialUDP(context.Background(), Addr{IP: udpEcho.Addr(), Port: udpEcho.Port()})
	if err != nil {
		t.Fatalf("direct udp dial: %v", err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uconn.WriteToAddr([]byte("hello-direct-udp"), Addr{Host: "echo.local", Port: udpEcho.Port()}); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 256)
	n, from, err := uconn.ReadFromAddr(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != "hello-direct-udp" || from.Port != udpEcho.Port() {
		t.Fatalf("unexpected udp echo: %q from %v", string(buf[:n]), from)
	}
	if bridge.ProtectCount.Load() < 2 {
		t.Fatalf("expected ProtectFd called for both TCP and UDP, got %d", bridge.ProtectCount.Load())
	}
}

// startMockHTTPConnectProxy starts an HTTP or HTTPS CONNECT proxy checking Basic Auth if expectedUser != "".
func startMockHTTPConnectProxy(t *testing.T, useTLS bool, expectedUser, expectedPass string) (netip.AddrPort, string, func()) {
	t.Helper()
	var ln net.Listener
	var caPEM string
	var err error
	if useTLS {
		var cert tls.Certificate
		cert, caPEM = generateSelfSignedCert(t)
		ln, err = tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	} else {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen mock http proxy: %v", err)
	}

	expectedAuth := ""
	if expectedUser != "" || expectedPass != "" {
		expectedAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedUser+":"+expectedPass))
	}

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
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				if expectedAuth != "" && req.Header.Get("Proxy-Authorization") != expectedAuth {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				dst := req.Host
				if strings.HasPrefix(dst, "echo.test:") {
					dst = "127.0.0.1:" + strings.TrimPrefix(dst, "echo.test:")
				}
				up, err := net.DialTimeout("tcp", dst, 3*time.Second)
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
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	return ap, caPEM, func() { _ = ln.Close() }
}

func TestHTTPAndHTTPSProxyWithAuthAndUDPPolicy(t *testing.T) {
	tcpEcho, stopTCP := startTCPEcho(t)
	defer stopTCP()
	udpEcho, stopUDP := startUDPEcho(t)
	defer stopUDP()

	// 1. Plain HTTP Proxy with Basic Auth
	httpProxyAddr, _, stopHTTP := startMockHTTPConnectProxy(t, false, "alice", "secret")
	defer stopHTTP()

	bridge := platform.NewNoopBridge()
	sf := NewProtectedSocketFactory(bridge, 3*time.Second)
	direct := NewDirectDialer("direct", sf, nil, nil)

	httpDialer, err := NewHTTPProxyDialer(config.ProxyConfig{
		ID:            "http-auth",
		Type:          config.ProxyHTTP,
		Host:          httpProxyAddr.Addr().String(),
		Port:          httpProxyAddr.Port(),
		Username:      "alice",
		Password:      "secret",
		UDPPolicy:     config.UDPPolicyBlock,
		DialTimeoutMs: 3000,
	}, sf, direct)
	if err != nil {
		t.Fatalf("new http dialer: %v", err)
	}
	conn, err := httpDialer.DialTCP(context.Background(), Addr{Host: "echo.test", Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("http proxy dial tcp: %v", err)
	}
	assertTCPEcho(t, conn, "via-http-proxy")
	_ = conn.Close()

	// Verify UDP blocked when UDPPolicy == block
	if _, err := httpDialer.DialUDP(context.Background(), Addr{IP: udpEcho.Addr(), Port: udpEcho.Port()}); !errors.Is(err, ErrUDPBlocked) {
		t.Fatalf("expected ErrUDPBlocked, got %v", err)
	}

	// Verify wrong password fails
	badDialer, _ := NewHTTPProxyDialer(config.ProxyConfig{
		ID:            "http-bad",
		Type:          config.ProxyHTTP,
		Host:          httpProxyAddr.Addr().String(),
		Port:          httpProxyAddr.Port(),
		Username:      "alice",
		Password:      "wrong",
		DialTimeoutMs: 3000,
	}, sf, direct)
	if _, err := badDialer.DialTCP(context.Background(), Addr{IP: tcpEcho.Addr(), Port: tcpEcho.Port()}); err == nil {
		t.Fatalf("expected 407 auth failure for wrong credentials")
	}

	// 2. HTTPS (TLS) Proxy with Custom CA + Basic Auth + UDP Direct Fallback
	httpsProxyAddr, caPEM, stopHTTPS := startMockHTTPConnectProxy(t, true, "bob", "pass123")
	defer stopHTTPS()

	httpsDialer, err := NewHTTPProxyDialer(config.ProxyConfig{
		ID:            "https-auth",
		Type:          config.ProxyHTTPS,
		Host:          httpsProxyAddr.Addr().String(),
		Port:          httpsProxyAddr.Port(),
		SNI:           "proxy.local",
		CustomCAPEM:   caPEM,
		Username:      "bob",
		Password:      "pass123",
		UDPPolicy:     config.UDPPolicyDirect,
		DialTimeoutMs: 3000,
	}, sf, direct)
	if err != nil {
		t.Fatalf("new https dialer: %v", err)
	}
	conn2, err := httpsDialer.DialTCP(context.Background(), Addr{Host: "echo.test", Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("https proxy dial tcp: %v", err)
	}
	assertTCPEcho(t, conn2, "via-https-proxy")
	_ = conn2.Close()

	// Verify UDP fallback goes Direct cleanly
	uconn, err := httpsDialer.DialUDP(context.Background(), Addr{IP: udpEcho.Addr(), Port: udpEcho.Port()})
	if err != nil {
		t.Fatalf("https udp direct fallback: %v", err)
	}
	_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = uconn.WriteToAddr([]byte("udp-fallback"), Addr{IP: udpEcho.Addr(), Port: udpEcho.Port()})
	buf := make([]byte, 64)
	n, _, err := uconn.ReadFromAddr(buf)
	if err != nil || string(buf[:n]) != "udp-fallback" {
		t.Fatalf("udp fallback failed: n=%d err=%v", n, err)
	}
	_ = uconn.Close()
}

// startMockSOCKS4Proxy supports both SOCKS4 (IPv4) and SOCKS4a (domain) + optional UserID check.
func startMockSOCKS4Proxy(t *testing.T, expectedUser string) (netip.AddrPort, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks4: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var hdr [8]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				if hdr[0] != 0x04 || hdr[1] != 0x01 {
					_, _ = conn.Write([]byte{0x00, socks4RepRejected, 0, 0, 0, 0, 0, 0})
					return
				}
				port := binary.BigEndian.Uint16(hdr[2:4])
				userBytes, err := br.ReadBytes(0x00)
				if err != nil {
					return
				}
				user := string(bytes.TrimSuffix(userBytes, []byte{0x00}))
				if expectedUser != "" && user != expectedUser {
					_, _ = conn.Write([]byte{0x00, socks4RepBadUser, 0, 0, 0, 0, 0, 0})
					return
				}
				var host string
				if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
					domBytes, err := br.ReadBytes(0x00)
					if err != nil {
						return
					}
					dom := string(bytes.TrimSuffix(domBytes, []byte{0x00}))
					if dom == "echo.socks4a" {
						host = "127.0.0.1"
					} else {
						host = dom
					}
				} else {
					host = net.IP(hdr[4:8]).String()
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort(host, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port).String()[len("127.0.0.1:"):]), 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x00, socks4RepRejected, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x00, socks4RepGranted, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), func() { _ = ln.Close() }
}

func TestSOCKS4AndSOCKS4a(t *testing.T) {
	tcpEcho, stopTCP := startTCPEcho(t)
	defer stopTCP()
	s4Addr, stopS4 := startMockSOCKS4Proxy(t, "u4")
	defer stopS4()

	bridge := platform.NewNoopBridge()
	sf := NewProtectedSocketFactory(bridge, 3*time.Second)
	direct := NewDirectDialer("direct", sf, nil, nil)

	// SOCKS4 (IPv4)
	d4 := NewSOCKS4Dialer(config.ProxyConfig{
		ID:            "s4",
		Type:          config.ProxySOCKS4,
		Host:          s4Addr.Addr().String(),
		Port:          s4Addr.Port(),
		Username:      "u4",
		UDPPolicy:     config.UDPPolicyBlock,
		DialTimeoutMs: 3000,
	}, sf, direct, nil, nil)

	c1, err := d4.DialTCP(context.Background(), Addr{IP: tcpEcho.Addr(), Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("socks4 dial: %v", err)
	}
	assertTCPEcho(t, c1, "via-socks4")
	_ = c1.Close()

	// SOCKS4a (Domain)
	d4a := NewSOCKS4Dialer(config.ProxyConfig{
		ID:            "s4a",
		Type:          config.ProxySOCKS4a,
		Host:          s4Addr.Addr().String(),
		Port:          s4Addr.Port(),
		Username:      "u4",
		UDPPolicy:     config.UDPPolicyBlock,
		DialTimeoutMs: 3000,
	}, sf, direct, nil, nil)

	c2, err := d4a.DialTCP(context.Background(), Addr{Host: "echo.socks4a", Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("socks4a dial: %v", err)
	}
	assertTCPEcho(t, c2, "via-socks4a-domain")
	_ = c2.Close()

	// Bad userid rejected
	d4Bad := NewSOCKS4Dialer(config.ProxyConfig{
		ID:            "s4-bad",
		Type:          config.ProxySOCKS4,
		Host:          s4Addr.Addr().String(),
		Port:          s4Addr.Port(),
		Username:      "wrong",
		DialTimeoutMs: 3000,
	}, sf, direct, nil, nil)
	if _, err := d4Bad.DialTCP(context.Background(), Addr{IP: tcpEcho.Addr(), Port: tcpEcho.Port()}); err == nil {
		t.Fatalf("expected socks4 bad user rejection")
	}
}

// startMockSOCKS5Proxy supports RFC 1928 TCP CONNECT + UDP ASSOCIATE (returning 0.0.0.0 relay IP) + RFC 1929 Auth.
func startMockSOCKS5Proxy(t *testing.T, expectedUser, expectedPass string) (netip.AddrPort, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	requireAuth := expectedUser != "" || expectedPass != ""

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != socks5Version {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}

				if requireAuth {
					hasUP := false
					for _, m := range methods {
						if m == socks5AuthUserPass {
							hasUP = true
						}
					}
					if !hasUP {
						_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
						return
					}
					_, _ = conn.Write([]byte{socks5Version, socks5AuthUserPass})

					var ahdr [2]byte
					if _, err := io.ReadFull(conn, ahdr[:]); err != nil {
						return
					}
					u := make([]byte, ahdr[1])
					if _, err := io.ReadFull(conn, u); err != nil {
						return
					}
					var plen [1]byte
					if _, err := io.ReadFull(conn, plen[:]); err != nil {
						return
					}
					p := make([]byte, plen[0])
					if _, err := io.ReadFull(conn, p); err != nil {
						return
					}
					if string(u) != expectedUser || string(p) != expectedPass {
						_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
						return
					}
					_, _ = conn.Write([]byte{socks5UserPassVer, 0x00})
				} else {
					_, _ = conn.Write([]byte{socks5Version, socks5AuthNone})
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				cmd := reqHdr[1]
				var dstHost string
				switch reqHdr[3] {
				case socks5AtypIPv4:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					dstHost = net.IP(ip[:]).String()
				case socks5AtypDomain:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					dom := make([]byte, l[0])
					_, _ = io.ReadFull(conn, dom)
					dstHost = string(dom)
				case socks5AtypIPv6:
					var ip [16]byte
					_, _ = io.ReadFull(conn, ip[:])
					dstHost = net.IP(ip[:]).String()
				default:
					return
				}
				var portBytes [2]byte
				_, _ = io.ReadFull(conn, portBytes[:])
				dstPort := binary.BigEndian.Uint16(portBytes[:])

				switch cmd {
				case socks5CmdConnect:
					if dstHost == "echo.socks5" {
						dstHost = "127.0.0.1"
					}
					up, err := net.DialTimeout("tcp", net.JoinHostPort(dstHost, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), dstPort).String()[len("127.0.0.1:"):]), 3*time.Second)
					if err != nil {
						_, _ = conn.Write([]byte{socks5Version, 0x05, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
						return
					}
					defer up.Close()
					_, _ = conn.Write([]byte{socks5Version, 0x00, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0, 0})
					go func() { _, _ = io.Copy(up, conn) }()
					_, _ = io.Copy(conn, up)

				case socks5CmdUDPAssoc:
					relayPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
					if err != nil {
						_, _ = conn.Write([]byte{socks5Version, 0x01, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
						return
					}
					defer relayPC.Close()
					relayPort := relayPC.LocalAddr().(*net.UDPAddr).Port

					// Intentionally reply with 0.0.0.0:<relayPort> to test BND.ADDR substitution!
					var rep [10]byte
					rep[0] = socks5Version
					rep[1] = 0x00
					rep[2] = 0x00
					rep[3] = socks5AtypIPv4
					binary.BigEndian.PutUint16(rep[8:10], uint16(relayPort))
					_, _ = conn.Write(rep[:])

					// Relay UDP packets until TCP control closes
					done := make(chan struct{})
					go func() {
						defer close(done)
						buf := make([]byte, 65535)
						outPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
						if err != nil {
							return
						}
						defer outPC.Close()
						var clientAddr net.Addr
						go func() {
							rbuf := make([]byte, 65535)
							for {
								n, src, err := outPC.ReadFrom(rbuf)
								if err != nil {
									return
								}
								if clientAddr == nil {
									continue
								}
								srcUDP := src.(*net.UDPAddr).AddrPort()
								pkt := []byte{0, 0, 0}
								pkt, _ = appendSocks5Addr(pkt, Addr{IP: srcUDP.Addr().Unmap(), Port: srcUDP.Port()})
								pkt = append(pkt, rbuf[:n]...)
								_, _ = relayPC.WriteTo(pkt, clientAddr)
							}
						}()
						for {
							n, from, err := relayPC.ReadFrom(buf)
							if err != nil {
								return
							}
							clientAddr = from
							target, hdrLen, err := parseSocks5UDPHeader(buf[:n])
							if err != nil {
								continue
							}
							targetIP := target.IP
							if target.Host == "udp.socks5" {
								targetIP = netip.MustParseAddr("127.0.0.1")
							}
							dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetIP, target.Port))
							_, _ = outPC.WriteTo(buf[hdrLen:n], dst)
						}
					}()

					var tmp [8]byte
					for {
						if _, err := conn.Read(tmp[:]); err != nil {
							_ = relayPC.Close()
							<-done
							return
						}
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), func() { _ = ln.Close() }
}

func TestSOCKS5AuthTCPAndUDPAssociate(t *testing.T) {
	tcpEcho, stopTCP := startTCPEcho(t)
	defer stopTCP()
	udpEcho, stopUDP := startUDPEcho(t)
	defer stopUDP()

	s5Addr, stopS5 := startMockSOCKS5Proxy(t, "s5user", "s5pass")
	defer stopS5()

	bridge := platform.NewNoopBridge()
	sf := NewProtectedSocketFactory(bridge, 3*time.Second)

	d5, err := NewSOCKS5Dialer(config.ProxyConfig{
		ID:            "s5-main",
		Type:          config.ProxySOCKS5,
		Host:          s5Addr.Addr().String(),
		Port:          s5Addr.Port(),
		Username:      "s5user",
		Password:      "s5pass",
		DialTimeoutMs: 3000,
	}, sf, nil)
	if err != nil {
		t.Fatalf("new socks5 dialer: %v", err)
	}

	// 1. TCP CONNECT with domain name
	c, err := d5.DialTCP(context.Background(), Addr{Host: "echo.socks5", Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("socks5 dial tcp: %v", err)
	}
	assertTCPEcho(t, c, "via-socks5-tcp-domain")
	_ = c.Close()

	// 2. UDP ASSOCIATE with domain name & 0.0.0.0 relay substitution
	uconn, err := d5.DialUDP(context.Background(), Addr{Host: "udp.socks5", Port: udpEcho.Port()})
	if err != nil {
		t.Fatalf("socks5 dial udp: %v", err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := uconn.WriteToAddr([]byte("hello-socks5-udp"), Addr{Host: "udp.socks5", Port: udpEcho.Port()}); err != nil {
		t.Fatalf("socks5 udp write: %v", err)
	}
	buf := make([]byte, 256)
	n, src, err := uconn.ReadFromAddr(buf)
	if err != nil {
		t.Fatalf("socks5 udp read: %v", err)
	}
	if string(buf[:n]) != "hello-socks5-udp" || src.Port != udpEcho.Port() {
		t.Fatalf("socks5 udp mismatch: %q from %v", string(buf[:n]), src)
	}

	// 3. Wrong password rejected
	d5Bad, _ := NewSOCKS5Dialer(config.ProxyConfig{
		ID:            "s5-bad",
		Type:          config.ProxySOCKS5,
		Host:          s5Addr.Addr().String(),
		Port:          s5Addr.Port(),
		Username:      "s5user",
		Password:      "wrong",
		DialTimeoutMs: 3000,
	}, sf, nil)
	if _, err := d5Bad.DialTCP(context.Background(), Addr{IP: tcpEcho.Addr(), Port: tcpEcho.Port()}); err == nil {
		t.Fatalf("expected socks5 auth rejection")
	}

	// Verify ProtectFd was invoked for TCP + UDP control + UDP relay sockets
	if bridge.ProtectCount.Load() < 4 {
		t.Fatalf("expected ProtectFd >= 4, got %d", bridge.ProtectCount.Load())
	}
}
