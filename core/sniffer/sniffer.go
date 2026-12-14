package sniffer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// Protocol identifies the sniffed application-layer protocol on a TCP stream.
type Protocol string

const (
	ProtoUnknown Protocol = "unknown"
	ProtoHTTP    Protocol = "http"
	ProtoTLS     Protocol = "tls"
)

// Result holds non-destructively extracted protocol metadata from the initial client bytes.
type Result struct {
	Protocol Protocol
	Host     string
	ALPN     []string
}

const maxTLSClientHelloBytes = 16384

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// Sniff peeks the initial client payload on conn within timeout without losing any bytes.
// It gracefully handles server-first protocols (like SSH/SMTP) by returning ProtoUnknown on timeout.
func Sniff(conn net.Conn, timeout time.Duration) (*PeekConn, Result) {
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n == 0 {
		return NewPeekConn(conn, nil), Result{Protocol: ProtoUnknown}
	}
	data := append([]byte(nil), buf[:n]...)

	// 1. Check TLS Handshake record (ContentType=0x16, Version=0x03 0x00..0x04)
	if len(data) >= 5 && data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04 {
		recLen := int(binary.BigEndian.Uint16(data[3:5]))
		need := 5 + recLen
		if need > maxTLSClientHelloBytes {
			need = maxTLSClientHelloBytes
		}
		// Large PQ (ML-KEM / Kyber) ClientHellos can span multiple TCP segments; read full record.
		if err == nil && len(data) < need {
			more := make([]byte, need-len(data))
			mn, _ := io.ReadFull(conn, more)
			if mn > 0 {
				data = append(data, more[:mn]...)
			}
		}
		sni, alpn, ok := parseTLSClientHello(data)
		if ok {
			return NewPeekConn(conn, data), Result{
				Protocol: ProtoTLS,
				Host:     sni,
				ALPN:     alpn,
			}
		}
		return NewPeekConn(conn, data), Result{Protocol: ProtoTLS}
	}

	// 2. Check Plaintext HTTP/1.x request line
	if looksLikeHTTP(data) {
		host := extractHTTPHost(data)
		return NewPeekConn(conn, data), Result{
			Protocol: ProtoHTTP,
			Host:     host,
		}
	}

	var ne net.Error
	if err != nil && !errors.As(err, &ne) {
		return NewPeekConn(conn, data), Result{Protocol: ProtoUnknown}
	}
	return NewPeekConn(conn, data), Result{Protocol: ProtoUnknown}
}

func looksLikeHTTP(data []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			return true
		}
	}
	return false
}

func extractHTTPHost(data []byte) string {
	lines := bytes.Split(data, []byte("\r\n"))
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if len(line) == 0 {
			break
		}
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			val := strings.TrimSpace(string(line[5:]))
			if h, _, err := net.SplitHostPort(val); err == nil {
				return strings.ToLower(strings.TrimSuffix(h, "."))
			}
			return strings.ToLower(strings.TrimSuffix(val, "."))
		}
	}
	return ""
}

// parseTLSClientHello extracts SNI and ALPN from a raw TLS Handshake record.
func parseTLSClientHello(record []byte) (sni string, alpn []string, ok bool) {
	if len(record) < 9 || record[0] != 0x16 || record[1] != 0x03 {
		return "", nil, false
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	end := 5 + recLen
	if end > len(record) {
		end = len(record)
	}
	hs := record[5:end]
	// HandshakeType == 0x01 (ClientHello)
	if len(hs) < 38 || hs[0] != 0x01 {
		return "", nil, false
	}
	// Skip: HandshakeType(1) + Length(3) + LegacyVersion(2) + Random(32) = 38 bytes
	pos := 38

	// SessionID
	if pos+1 > len(hs) {
		return "", nil, true
	}
	sidLen := int(hs[pos])
	pos += 1 + sidLen

	// CipherSuites
	if pos+2 > len(hs) {
		return "", nil, true
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen

	// CompressionMethods
	if pos+1 > len(hs) {
		return "", nil, true
	}
	compLen := int(hs[pos])
	pos += 1 + compLen

	// Extensions
	if pos+2 > len(hs) {
		return "", nil, true
	}
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(hs) {
		extEnd = len(hs)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		extData := hs[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 0x0000: // server_name (SNI)
			if len(extData) >= 5 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if 2+listLen <= len(extData) {
					ep := 2
					for ep+3 <= 2+listLen {
						nameType := extData[ep]
						nameLen := int(binary.BigEndian.Uint16(extData[ep+1 : ep+3]))
						ep += 3
						if ep+nameLen > 2+listLen {
							break
						}
						if nameType == 0x00 { // host_name
							sni = strings.ToLower(strings.TrimSuffix(string(extData[ep:ep+nameLen]), "."))
						}
						ep += nameLen
					}
				}
			}
		case 0x0010: // ALPN
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if 2+listLen <= len(extData) {
					ep := 2
					for ep+1 <= 2+listLen {
						plen := int(extData[ep])
						ep++
						if ep+plen > 2+listLen {
							break
						}
						alpn = append(alpn, string(extData[ep:ep+plen]))
						ep += plen
					}
				}
			}
		}
	}
	return sni, alpn, true
}
