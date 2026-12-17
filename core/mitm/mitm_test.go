package mitm

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"proxitor/core/config"
	"proxitor/core/outbound"
	"proxitor/core/platform"
	"proxitor/core/router"
)

type mapResolver struct {
	hosts map[string]netip.Addr
}

func (r *mapResolver) Resolve(_ context.Context, host string) (netip.Addr, error) {
	if ip, ok := r.hosts[host]; ok {
		return ip, nil
	}
	return netip.Addr{}, errors.New("not found")
}

// startCountingHTTPProxy starts a mock HTTP CONNECT proxy that counts proxy-routed dials
// and resolves "app.test" to 127.0.0.1.
func startCountingHTTPProxy(t *testing.T) (netip.AddrPort, *atomic.Int64, func()) {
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
				dst := req.Host
				if strings.HasPrefix(dst, "app.test:") {
					dst = "127.0.0.1:" + strings.TrimPrefix(dst, "app.test:")
				}
				up, err := net.DialTimeout("tcp", dst, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), &hits, func() { _ = ln.Close() }
}

func TestCAManagerPersistenceAndLeafCerts(t *testing.T) {
	dir := t.TempDir()
	ca1, err := NewCAManager(dir, "", "", 16)
	if err != nil {
		t.Fatalf("NewCAManager create: %v", err)
	}
	ca2, err := NewCAManager(dir, "", "", 16)
	if err != nil {
		t.Fatalf("NewCAManager reload: %v", err)
	}
	if ca1.Fingerprint() != ca2.Fingerprint() {
		t.Fatalf("expected persisted CA fingerprint match: %s vs %s", ca1.Fingerprint(), ca2.Fingerprint())
	}

	leaf, err := ca1.GetLeafCert("api.example.com")
	if err != nil {
		t.Fatalf("GetLeafCert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca1.CertPEM())
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: pool}); err != nil {
		t.Fatalf("leaf cert verification failed: %v", err)
	}
}

func TestPlainHTTPAndHTTPSMITMPerPathRoutingH1AndH2(t *testing.T) {
	// 1. Start origin HTTP & HTTPS (H1+H2) servers
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Path", r.URL.Path)
		w.Header().Set("X-Proto", r.Proto)
		_, _ = io.WriteString(w, "OK:"+r.URL.Path)
	})

	httpOrigin := httptest.NewServer(mux)
	defer httpOrigin.Close()
	httpPort := uint16(httpOrigin.Listener.Addr().(*net.TCPAddr).Port)

	httpsOrigin := httptest.NewUnstartedServer(mux)
	httpsOrigin.EnableHTTP2 = true
	// Issue origin cert valid for "app.test"
	originCA, err := NewCAManager("", "", "", 8)
	if err != nil {
		t.Fatalf("origin CA: %v", err)
	}
	originLeaf, err := originCA.GetLeafCert("app.test")
	if err != nil {
		t.Fatalf("origin leaf: %v", err)
	}
	httpsOrigin.TLS = &tls.Config{
		Certificates: []tls.Certificate{*originLeaf},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	httpsOrigin.StartTLS()
	defer httpsOrigin.Close()
	httpsPort := uint16(httpsOrigin.Listener.Addr().(*net.TCPAddr).Port)

	// 2. Start counting mock HTTP proxy
	proxyAddr, proxyHits, stopProxy := startCountingHTTPProxy(t)
	defer stopProxy()

	// 3. Configure Rule Engine + Outbound Registry + MITM Handler
	cfg := &config.Config{
		DefaultAction:  config.ActionProxy,
		DefaultProxyID: "p1",
		Proxies: []config.ProxyConfig{
			{ID: "p1", Type: config.ProxyHTTP, Host: proxyAddr.Addr().String(), Port: proxyAddr.Port(), DialTimeoutMs: 3000},
		},
		MITM: config.MITMConfig{
			Enabled:                 true,
			DropQUICOnMITM:          true,
			AutoBypassPinningErrors: true,
		},
		Rules: []config.RuleConfig{
			{ID: "block-ads", Action: config.ActionBlock, BlockStatus: 403, Domains: []string{"app.test"}, URLPaths: []string{"/ads/*"}},
			{ID: "direct-media", Action: config.ActionDirect, Domains: []string{"app.test"}, URLPaths: []string{"/direct/*"}},
			{ID: "proxy-api", Action: config.ActionProxy, ProxyID: "p1", Domains: []string{"app.test"}, URLPaths: []string{"/api/*"}},
		},
	}
	cfg.ApplyDefaults()

	bridge := platform.NewNoopBridge()
	sf := outbound.NewProtectedSocketFactory(bridge, 3*time.Second)
	res := &mapResolver{hosts: map[string]netip.Addr{"app.test": netip.MustParseAddr("127.0.0.1")}}
	reg, err := outbound.NewRegistry(cfg, sf, res, nil)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	defer reg.Close()

	eng, err := router.NewEngine(cfg)
	if err != nil {
		t.Fatalf("router.NewEngine: %v", err)
	}

	mitmCA, err := NewCAManager("", "", "", 32)
	if err != nil {
		t.Fatalf("mitm CA: %v", err)
	}
	handler := NewHandler(mitmCA, cfg.MITM, eng, reg, bridge)
	defer handler.Close()

	upstreamPool := x509.NewCertPool()
	upstreamPool.AppendCertsFromPEM(originCA.CertPEM())
	handler.SetUpstreamRootCAs(upstreamPool)

	// Client trust store trusting Proxitor MITM Root CA (simulating a patched Android app!)
	mitmPool := x509.NewCertPool()
	mitmPool.AppendCertsFromPEM(mitmCA.CertPEM())

	// --- Test A: Plaintext HTTP/1.1 Keep-Alive per-path routing ---
	t.Run("PlainHTTP_KeepAlive_PerPath", func(t *testing.T) {
		proxyHits.Store(0)
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handler.HandleHTTP(ctx, c, ConnMeta{Domain: "app.test", DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: httpPort})
			}
		}()

		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.Dial("tcp", ln.Addr().String())
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		base := "http://app.test:" + strconv.Itoa(int(httpPort))

		// /ads/banner -> 403 BLOCK
		r1, err := client.Get(base + "/ads/banner")
		if err != nil {
			t.Fatalf("GET /ads/banner: %v", err)
		}
		_, _ = io.Copy(io.Discard, r1.Body)
		_ = r1.Body.Close()
		if r1.StatusCode != 403 {
			t.Fatalf("expected 403 for /ads/banner, got %d", r1.StatusCode)
		}

		// /direct/video -> 200 DIRECT (proxyHits stays 0)
		r2, err := client.Get(base + "/direct/video")
		if err != nil {
			t.Fatalf("GET /direct/video: %v", err)
		}
		b2, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		if r2.StatusCode != 200 || string(b2) != "OK:/direct/video" {
			t.Fatalf("unexpected direct resp: %d %q", r2.StatusCode, string(b2))
		}
		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 proxy hits for /direct/video, got %d", proxyHits.Load())
		}

		// /api/user -> 200 PROXY (proxyHits becomes 1)
		r3, err := client.Get(base + "/api/user")
		if err != nil {
			t.Fatalf("GET /api/user: %v", err)
		}
		b3, _ := io.ReadAll(r3.Body)
		_ = r3.Body.Close()
		if r3.StatusCode != 200 || string(b3) != "OK:/api/user" {
			t.Fatalf("unexpected proxy resp: %d %q", r3.StatusCode, string(b3))
		}
		if proxyHits.Load() < 1 {
			t.Fatalf("expected proxy hit >= 1 for /api/user, got %d", proxyHits.Load())
		}
	})

	// --- Test B: HTTPS MITM over HTTP/1.1 ---
	t.Run("HTTPS_MITM_HTTP1_PerPath", func(t *testing.T) {
		proxyHits.Store(0)
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handler.HandleTLS(ctx, c, ConnMeta{Domain: "app.test", DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: httpsPort})
			}
		}()

		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.Dial("tcp", ln.Addr().String())
			},
			TLSClientConfig: &tls.Config{
				ServerName: "app.test",
				RootCAs:    mitmPool,
				NextProtos: []string{"http/1.1"},
			},
			ForceAttemptHTTP2: false,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		base := "https://app.test:" + strconv.Itoa(int(httpsPort))

		r1, err := client.Get(base + "/ads/track.js")
		if err != nil {
			t.Fatalf("H1 /ads: %v", err)
		}
		_, _ = io.Copy(io.Discard, r1.Body)
		_ = r1.Body.Close()
		if r1.StatusCode != 403 {
			t.Fatalf("expected 403, got %d", r1.StatusCode)
		}

		r2, err := client.Get(base + "/direct/img.png")
		if err != nil {
			t.Fatalf("H1 /direct: %v", err)
		}
		b2, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		if r2.StatusCode != 200 || string(b2) != "OK:/direct/img.png" {
			t.Fatalf("H1 /direct failed: %d %q", r2.StatusCode, string(b2))
		}
		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 proxy hits for H1 /direct, got %d", proxyHits.Load())
		}

		r3, err := client.Get(base + "/api/secret")
		if err != nil {
			t.Fatalf("H1 /api: %v", err)
		}
		b3, _ := io.ReadAll(r3.Body)
		_ = r3.Body.Close()
		if r3.StatusCode != 200 || string(b3) != "OK:/api/secret" {
			t.Fatalf("H1 /api failed: %d %q", r3.StatusCode, string(b3))
		}
		if proxyHits.Load() < 1 {
			t.Fatalf("expected proxy hit >= 1 for H1 /api, got %d", proxyHits.Load())
		}
	})

	// --- Test C: HTTPS MITM over HTTP/2 (multiplexed streams on 1 TLS connection) ---
	t.Run("HTTPS_MITM_HTTP2_PerPath", func(t *testing.T) {
		proxyHits.Store(0)
		// Fresh handler so pooled connections don't carry over from Test B
		h2Handler := NewHandler(mitmCA, cfg.MITM, eng, reg, bridge)
		h2Handler.SetUpstreamRootCAs(upstreamPool)
		defer h2Handler.Close()

		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go h2Handler.HandleTLS(ctx, c, ConnMeta{Domain: "app.test", DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: httpsPort})
			}
		}()

		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				raw, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					return nil, err
				}
				tc := tls.Client(raw, &tls.Config{
					ServerName: "app.test",
					RootCAs:    mitmPool,
					NextProtos: []string{"h2"},
				})
				if err := tc.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				return tc, nil
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		base := "https://app.test:" + strconv.Itoa(int(httpsPort))

		// Block stream
		r1, err := client.Get(base + "/ads/h2-ad")
		if err != nil {
			t.Fatalf("H2 /ads: %v", err)
		}
		_ = r1.Body.Close()
		if r1.StatusCode != 403 || r1.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2 403, got %d proto=%s", r1.StatusCode, r1.Proto)
		}

		// Direct stream
		r2, err := client.Get(base + "/direct/h2-stream")
		if err != nil {
			t.Fatalf("H2 /direct: %v", err)
		}
		b2, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		if r2.StatusCode != 200 || string(b2) != "OK:/direct/h2-stream" || r2.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2 200 direct, got %d %q proto=%s", r2.StatusCode, string(b2), r2.Proto)
		}
		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 proxy hits for H2 /direct, got %d", proxyHits.Load())
		}

		// Proxy stream
		r3, err := client.Get(base + "/api/h2-call")
		if err != nil {
			t.Fatalf("H2 /api: %v", err)
		}
		b3, _ := io.ReadAll(r3.Body)
		_ = r3.Body.Close()
		if r3.StatusCode != 200 || string(b3) != "OK:/api/h2-call" || r3.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2 200 proxy, got %d %q proto=%s", r3.StatusCode, string(b3), r3.Proto)
		}
		if proxyHits.Load() < 1 {
			t.Fatalf("expected proxy hit >= 1 for H2 /api, got %d", proxyHits.Load())
		}
	})
}
