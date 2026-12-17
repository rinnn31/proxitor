package mitm

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"proxitor/core/config"
	"proxitor/core/outbound"
	"proxitor/core/platform"
	"proxitor/core/router"
)

// ConnMeta carries L3/L4 metadata of a client TCP connection entering HTTP/MITM handling.
type ConnMeta struct {
	AppPackage string
	AppUID     int
	Domain     string // from SNI or FakeIP
	DstIP      netip.Addr
	DstPort    uint16
}

// Handler performs request-by-request L7 URL+Path routing for plaintext HTTP and
// Selective TLS MITM (HTTP/1.1, HTTP/2, WebSocket, and streaming responses).
type Handler struct {
	ca         *CAManager
	cfg        config.MITMConfig
	rules      *router.Engine
	dialers    *outbound.Registry
	bridge     platform.Bridge
	upstreamCA *x509.CertPool

	transMu    sync.RWMutex
	transports map[string]*http.Transport

	mitmCount  atomic.Int64
	blockCount atomic.Int64
}

// NewHandler creates a new HTTP/MITM L7 handler.
func NewHandler(ca *CAManager, cfg config.MITMConfig, rules *router.Engine, dialers *outbound.Registry, bridge platform.Bridge) *Handler {
	return &Handler{
		ca:         ca,
		cfg:        cfg,
		rules:      rules,
		dialers:    dialers,
		bridge:     bridge,
		transports: make(map[string]*http.Transport),
	}
}

// SetUpstreamRootCAs configures an optional custom RootCAs pool for upstream TLS
// connections (useful in automated tests or corporate environments).
func (h *Handler) SetUpstreamRootCAs(pool *x509.CertPool) {
	h.transMu.Lock()
	h.upstreamCA = pool
	for _, tr := range h.transports {
		tr.CloseIdleConnections()
	}
	clear(h.transports)
	h.transMu.Unlock()
}

// Stats returns counts of MITM sessions and blocked L7 requests.
func (h *Handler) Stats() (mitmSessions, blockedReqs int64) {
	return h.mitmCount.Load(), h.blockCount.Load()
}

// Close shuts down idle upstream transport connections.
func (h *Handler) Close() {
	h.transMu.Lock()
	for _, tr := range h.transports {
		tr.CloseIdleConnections()
	}
	clear(h.transports)
	h.transMu.Unlock()
}

// HandleHTTP processes a plaintext HTTP/1.1 connection with per-request URL/Path routing.
func (h *Handler) HandleHTTP(ctx context.Context, clientConn net.Conn, meta ConnMeta) {
	defer clientConn.Close()
	h.serveHTTP1Loop(ctx, clientConn, "http", meta)
}

// HandleTLS terminates client TLS with a dynamic leaf cert signed by Root CA, then
// demultiplexes HTTP/2 streams or HTTP/1.1 requests with per-request URL/Path routing.
func (h *Handler) HandleTLS(ctx context.Context, clientConn net.Conn, meta ConnMeta) {
	defer clientConn.Close()
	if h.ca == nil {
		return
	}
	h.mitmCount.Add(1)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := chi.ServerName
			if host == "" {
				host = meta.Domain
			}
			if host == "" && meta.DstIP.IsValid() {
				host = meta.DstIP.Unmap().String()
			}
			return h.ca.GetLeafCert(host)
		},
	}

	tlsConn := tls.Server(clientConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		host := meta.Domain
		if h.rules != nil && host != "" {
			h.rules.MarkPinningBypass(host)
		}
		h.emit(platform.TrafficEvent{
			Protocol:   "https",
			Action:     "mitm_error",
			AppUID:     meta.AppUID,
			AppPackage: meta.AppPackage,
			Host:       host,
			DstIP:      ipString(meta.DstIP),
			DstPort:    meta.DstPort,
			Detail:     err.Error(),
		})
		return
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if state.ServerName != "" {
		meta.Domain = strings.ToLower(strings.TrimSuffix(state.ServerName, "."))
	}

	if state.NegotiatedProtocol == "h2" {
		h2srv := &http2.Server{}
		h2srv.ServeConn(tlsConn, &http2.ServeConnOpts{
			Context: ctx,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				h.serveHTTP2Stream(w, req, meta)
			}),
		})
		return
	}

	h.serveHTTP1Loop(ctx, tlsConn, "https", meta)
}

func (h *Handler) serveHTTP1Loop(ctx context.Context, clientConn net.Conn, scheme string, meta ConnMeta) {
	br := bufio.NewReader(clientConn)
	bw := bufio.NewWriter(clientConn)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Time{})

		host, port := resolveRequestTarget(req, scheme, meta)
		urlPath := req.URL.RequestURI()
		if urlPath == "" {
			urlPath = "/"
		}

		decision := h.rules.Match(router.MatchContext{
			AppPackage: meta.AppPackage,
			AppUID:     meta.AppUID,
			Domain:     host,
			IP:         meta.DstIP,
			Port:       port,
			Protocol:   scheme,
			URLPath:    urlPath,
			Method:     req.Method,
		})

		if decision.Action == config.ActionBlock {
			h.blockCount.Add(1)
			status := decision.BlockStatus
			if status == 0 {
				status = http.StatusForbidden
			}
			h.emit(platform.TrafficEvent{
				Protocol:   scheme,
				Action:     string(config.ActionBlock),
				RuleID:     decision.RuleID,
				AppUID:     meta.AppUID,
				AppPackage: meta.AppPackage,
				Host:       host,
				DstIP:      ipString(meta.DstIP),
				DstPort:    port,
				Method:     req.Method,
				URLPath:    urlPath,
				Status:     status,
			})
			body := "Blocked by Proxitor\n"
			resp := &http.Response{
				StatusCode:    status,
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
				ContentLength: int64(len(body)),
				Body:          io.NopCloser(strings.NewReader(body)),
				Close:         req.Close,
			}
			werr := resp.Write(bw)
			ferr := bw.Flush()
			_ = req.Body.Close()
			if werr != nil || ferr != nil || req.Close {
				return
			}
			continue
		}

		// Handle WebSocket / HTTP Upgrade cleanly by hijacking into raw bidirectional relay
		if isUpgradeRequest(req) {
			h.handleUpgrade(ctx, clientConn, br, req, scheme, host, port, urlPath, meta, decision)
			return
		}

		outReq := prepareOutboundRequest(ctx, req, scheme, host, port)
		tr, dialerName, err := h.transportFor(decision)
		if err != nil {
			writeErrorHTTP1(clientConn, http.StatusBadGateway, err.Error())
			_ = req.Body.Close()
			return
		}

		resp, err := tr.RoundTrip(outReq)
		_ = req.Body.Close()
		if err != nil {
			h.emit(platform.TrafficEvent{
				Protocol:   scheme,
				Action:     string(decision.Action),
				ProxyID:    dialerName,
				RuleID:     decision.RuleID,
				AppUID:     meta.AppUID,
				AppPackage: meta.AppPackage,
				Host:       host,
				DstIP:      ipString(meta.DstIP),
				DstPort:    port,
				Method:     req.Method,
				URLPath:    urlPath,
				Status:     http.StatusBadGateway,
				Detail:     err.Error(),
			})
			writeErrorHTTP1(clientConn, http.StatusBadGateway, err.Error())
			return
		}

		h.emit(platform.TrafficEvent{
			Protocol:   scheme,
			Action:     string(decision.Action),
			ProxyID:    dialerName,
			RuleID:     decision.RuleID,
			AppUID:     meta.AppUID,
			AppPackage: meta.AppPackage,
			Host:       host,
			DstIP:      ipString(meta.DstIP),
			DstPort:    port,
			Method:     req.Method,
			URLPath:    urlPath,
			Status:     resp.StatusCode,
		})

		// Normalize HTTP/2 upstream responses back to HTTP/1.1 for HTTP/1.1 clients
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		resp.Proto = "HTTP/1.1"
		shouldClose := req.Close || resp.Close
		if shouldClose {
			resp.Close = true
		}

		werr := resp.Write(bw)
		ferr := bw.Flush()
		_ = resp.Body.Close()
		if werr != nil || ferr != nil || shouldClose {
			return
		}
	}
}

func (h *Handler) serveHTTP2Stream(w http.ResponseWriter, req *http.Request, meta ConnMeta) {
	host, port := resolveRequestTarget(req, "https", meta)
	urlPath := req.URL.RequestURI()
	if urlPath == "" {
		urlPath = "/"
	}

	decision := h.rules.Match(router.MatchContext{
		AppPackage: meta.AppPackage,
		AppUID:     meta.AppUID,
		Domain:     host,
		IP:         meta.DstIP,
		Port:       port,
		Protocol:   "https",
		URLPath:    urlPath,
		Method:     req.Method,
	})

	if decision.Action == config.ActionBlock {
		h.blockCount.Add(1)
		status := decision.BlockStatus
		if status == 0 {
			status = http.StatusForbidden
		}
		h.emit(platform.TrafficEvent{
			Protocol:   "https",
			Action:     string(config.ActionBlock),
			RuleID:     decision.RuleID,
			AppUID:     meta.AppUID,
			AppPackage: meta.AppPackage,
			Host:       host,
			DstIP:      ipString(meta.DstIP),
			DstPort:    port,
			Method:     req.Method,
			URLPath:    urlPath,
			Status:     status,
		})
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "Blocked by Proxitor\n")
		return
	}

	outReq := prepareOutboundRequest(req.Context(), req, "https", host, port)
	tr, dialerName, err := h.transportFor(decision)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		h.emit(platform.TrafficEvent{
			Protocol:   "https",
			Action:     string(decision.Action),
			ProxyID:    dialerName,
			RuleID:     decision.RuleID,
			AppUID:     meta.AppUID,
			AppPackage: meta.AppPackage,
			Host:       host,
			DstIP:      ipString(meta.DstIP),
			DstPort:    port,
			Method:     req.Method,
			URLPath:    urlPath,
			Status:     http.StatusBadGateway,
			Detail:     err.Error(),
		})
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	h.emit(platform.TrafficEvent{
		Protocol:   "https",
		Action:     string(decision.Action),
		ProxyID:    dialerName,
		RuleID:     decision.RuleID,
		AppUID:     meta.AppUID,
		AppPackage: meta.AppPackage,
		Host:       host,
		DstIP:      ipString(meta.DstIP),
		DstPort:    port,
		Method:     req.Method,
		URLPath:    urlPath,
		Status:     resp.StatusCode,
	})

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flushCopy(w, resp.Body)
}

func (h *Handler) handleUpgrade(ctx context.Context, clientConn net.Conn, clientReader *bufio.Reader, req *http.Request, scheme, host string, port uint16, urlPath string, meta ConnMeta, decision router.Decision) {
	dialer, dialerName, err := h.dialerFor(decision)
	if err != nil {
		writeErrorHTTP1(clientConn, http.StatusBadGateway, err.Error())
		return
	}

	target := outbound.Addr{Host: host, IP: meta.DstIP, Port: port}
	upConn, err := dialer.DialTCP(ctx, target)
	if err != nil {
		writeErrorHTTP1(clientConn, http.StatusBadGateway, err.Error())
		return
	}
	defer upConn.Close()

	if scheme == "https" {
		tlsUp := tls.Client(upConn, h.upstreamTLSConfig(host))
		if err := tlsUp.HandshakeContext(ctx); err != nil {
			writeErrorHTTP1(clientConn, http.StatusBadGateway, err.Error())
			return
		}
		upConn = tlsUp
	}

	h.emit(platform.TrafficEvent{
		Protocol:   "ws",
		Action:     string(decision.Action),
		ProxyID:    dialerName,
		RuleID:     decision.RuleID,
		AppUID:     meta.AppUID,
		AppPackage: meta.AppPackage,
		Host:       host,
		DstIP:      ipString(meta.DstIP),
		DstPort:    port,
		Method:     req.Method,
		URLPath:    urlPath,
		Status:     http.StatusSwitchingProtocols,
	})

	if err := req.Write(upConn); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientReader)
		if tc, ok := upConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (h *Handler) dialerFor(decision router.Decision) (outbound.Dialer, string, error) {
	if decision.Action == config.ActionDirect {
		return h.dialers.Direct(), "direct", nil
	}
	d, err := h.dialers.Proxy(decision.ProxyID)
	if err != nil {
		return nil, "", err
	}
	return d, d.Name(), nil
}

func (h *Handler) transportFor(decision router.Decision) (*http.Transport, string, error) {
	dialer, name, err := h.dialerFor(decision)
	if err != nil {
		return nil, "", err
	}
	key := string(decision.Action) + ":" + name

	h.transMu.RLock()
	tr, ok := h.transports[key]
	h.transMu.RUnlock()
	if ok {
		return tr, name, nil
	}

	h.transMu.Lock()
	defer h.transMu.Unlock()
	if tr, ok = h.transports[key]; ok {
		return tr, name, nil
	}

	tr = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return nil, err
			}
			target := outbound.Addr{Port: uint16(p)}
			if ip, err := netip.ParseAddr(host); err == nil {
				target.IP = ip.Unmap()
			} else {
				target.Host = host
			}
			return dialer.DialTCP(ctx, target)
		},
		TLSClientConfig:       h.upstreamTLSConfig(""),
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	h.transports[key] = tr
	return tr, name, nil
}

func (h *Handler) upstreamTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: h.cfg.InsecureUpstream,
		RootCAs:            h.upstreamCA,
		MinVersion:         tls.VersionTLS12,
	}
}

func (h *Handler) emit(ev platform.TrafficEvent) {
	if h.bridge != nil {
		ev.TimestampMs = time.Now().UnixMilli()
		h.bridge.EmitEvent(ev)
	}
}

func resolveRequestTarget(req *http.Request, scheme string, meta ConnMeta) (string, uint16) {
	defaultPort := uint16(80)
	if scheme == "https" {
		defaultPort = 443
	}
	port := meta.DstPort
	if port == 0 {
		port = defaultPort
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host != "" {
		if h, pStr, err := net.SplitHostPort(host); err == nil {
			host = h
			if p, perr := strconv.ParseUint(pStr, 10, 16); perr == nil && p > 0 {
				port = uint16(p)
			}
		}
	}
	if host == "" {
		host = meta.Domain
	}
	if host == "" && meta.DstIP.IsValid() {
		host = meta.DstIP.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")), port
}

func prepareOutboundRequest(ctx context.Context, in *http.Request, scheme, host string, port uint16) *http.Request {
	out := in.Clone(ctx)
	out.RequestURI = ""
	out.URL.Scheme = scheme
	hostPort := net.JoinHostPort(host, strconv.Itoa(int(port)))
	out.URL.Host = hostPort
	if in.Host != "" {
		out.Host = in.Host
	} else {
		out.Host = host
	}
	removeHopByHopHeaders(out.Header)
	return out
}

func isUpgradeRequest(req *http.Request) bool {
	if req.Header.Get("Upgrade") == "" {
		return false
	}
	for _, v := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(hdr http.Header) {
	if c := hdr.Get("Connection"); c != "" {
		for _, f := range strings.Split(c, ",") {
			if f = strings.TrimSpace(f); f != "" {
				hdr.Del(f)
			}
		}
	}
	for _, h := range hopByHopHeaders {
		hdr.Del(h)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Keep-Alive") {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func flushCopy(w http.ResponseWriter, r io.Reader) {
	flusher, hasFlusher := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if hasFlusher {
				flusher.Flush()
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return
			}
			return
		}
	}
}

func writeErrorHTTP1(w io.Writer, status int, msg string) {
	body := fmt.Sprintf("Proxitor error: %s\n", msg)
	resp := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(strings.NewReader(body)),
		Close:         true,
	}
	_ = resp.Write(w)
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.Unmap().String()
}
