package sniffer

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestSniffTLSClientHelloAndReplay(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "api.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"api.example.com"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	errCh := make(chan error, 1)
	go func() {
		cli := tls.Client(c1, &tls.Config{
			ServerName:         "api.example.com",
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: true,
		})
		if err := cli.Handshake(); err != nil {
			errCh <- err
			return
		}
		_, _ = io.WriteString(cli, "ping")
		errCh <- nil
	}()

	peeked, res := Sniff(c2, 2*time.Second)
	if res.Protocol != ProtoTLS {
		t.Fatalf("expected ProtoTLS, got %v", res.Protocol)
	}
	if res.Host != "api.example.com" {
		t.Fatalf("expected SNI api.example.com, got %q", res.Host)
	}
	if len(res.ALPN) < 2 || res.ALPN[0] != "h2" {
		t.Fatalf("expected ALPN [h2 http/1.1], got %v", res.ALPN)
	}

	// Verify replayed PeekConn completes a real TLS handshake cleanly
	srv := tls.Server(peeked, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := srv.Handshake(); err != nil {
		t.Fatalf("tls server handshake over PeekConn failed: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read after replay failed: %q err=%v", string(buf), err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client error: %v", err)
	}
}

func TestSniffPlainHTTPAndReplay(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = io.WriteString(c1, "GET /v1/items?a=1 HTTP/1.1\r\nHost: shop.example.com:8080\r\n\r\n")
	}()

	peeked, res := Sniff(c2, time.Second)
	if res.Protocol != ProtoHTTP {
		t.Fatalf("expected ProtoHTTP, got %v", res.Protocol)
	}
	if res.Host != "shop.example.com" {
		t.Fatalf("expected host shop.example.com, got %q", res.Host)
	}
	req, err := http.ReadRequest(bufio.NewReader(peeked))
	if err != nil {
		t.Fatalf("http.ReadRequest over PeekConn: %v", err)
	}
	if req.URL.RequestURI() != "/v1/items?a=1" {
		t.Fatalf("unexpected request URI: %q", req.URL.RequestURI())
	}
}

func TestSniffUnknownTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	_, res := Sniff(c2, 50*time.Millisecond)
	if res.Protocol != ProtoUnknown {
		t.Fatalf("expected ProtoUnknown on silent client, got %v", res.Protocol)
	}
}
