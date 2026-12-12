package outbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"proxitor/core/config"
)

// HTTPProxyDialer connects through an HTTP or HTTPS (TLS) proxy using HTTP CONNECT
// with optional Basic authentication.
type HTTPProxyDialer struct {
	cfg      config.ProxyConfig
	sf       *ProtectedSocketFactory
	direct   *DirectDialer
	tlsCfg   *tls.Config
	authHdr  string
	useHTTPS bool
}

// NewHTTPProxyDialer constructs a dialer for HTTP or HTTPS upstream proxies.
func NewHTTPProxyDialer(cfg config.ProxyConfig, sf *ProtectedSocketFactory, direct *DirectDialer) (*HTTPProxyDialer, error) {
	useHTTPS := cfg.Type == config.ProxyHTTPS
	var tlsCfg *tls.Config
	if useHTTPS {
		sni := cfg.SNI
		if sni == "" {
			sni = cfg.Host
		}
		tlsCfg = &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		}
		if strings.TrimSpace(cfg.CustomCAPEM) != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(cfg.CustomCAPEM)) {
				return nil, fmt.Errorf("http proxy %q: invalid custom_ca_pem", cfg.ID)
			}
			tlsCfg.RootCAs = pool
		}
	}

	var authHdr string
	if cfg.Username != "" || cfg.Password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		authHdr = "Basic " + token
	}

	return &HTTPProxyDialer{
		cfg:      cfg,
		sf:       sf,
		direct:   direct,
		tlsCfg:   tlsCfg,
		authHdr:  authHdr,
		useHTTPS: useHTTPS,
	}, nil
}

func (d *HTTPProxyDialer) Name() string { return d.cfg.ID }
func (d *HTTPProxyDialer) Close() error { return nil }

func (d *HTTPProxyDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	if !target.IsValid() {
		return nil, ErrInvalidAddr
	}
	proxyAddr := net.JoinHostPort(d.cfg.Host, strconv.Itoa(int(d.cfg.Port)))
	rawConn, err := d.sf.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("http proxy %q dial %s: %w", d.cfg.ID, proxyAddr, err)
	}

	var conn net.Conn = rawConn
	if d.useHTTPS {
		tlsConn := tls.Client(rawConn, d.tlsCfg.Clone())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("https proxy %q tls handshake: %w", d.cfg.ID, err)
		}
		conn = tlsConn
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Duration(d.cfg.DialTimeoutMs) * time.Millisecond))
	}

	targetStr := target.String()
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(targetStr)
	req.WriteString(" HTTP/1.1\r\n")
	req.WriteString("Host: ")
	req.WriteString(targetStr)
	req.WriteString("\r\n")
	if d.authHdr != "" {
		req.WriteString("Proxy-Authorization: ")
		req.WriteString(d.authHdr)
		req.WriteString("\r\n")
	}
	req.WriteString("Proxy-Connection: Keep-Alive\r\n\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy %q write CONNECT: %w", d.cfg.ID, err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy %q read CONNECT response: %w", d.cfg.ID, err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy %q CONNECT %s rejected: %s", d.cfg.ID, targetStr, resp.Status)
	}

	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

func (d *HTTPProxyDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if d.cfg.UDPPolicy == config.UDPPolicyDirect && d.direct != nil {
		return d.direct.DialUDP(ctx, target)
	}
	return nil, fmt.Errorf("%w (proxy %q is %s)", ErrUDPBlocked, d.cfg.ID, d.cfg.Type)
}

// bufferedConn preserves any unread bytes buffered by bufio.Reader during proxy handshake.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.br != nil {
		if c.br.Buffered() > 0 {
			return c.br.Read(p)
		}
		c.br = nil
	}
	return c.Conn.Read(p)
}
