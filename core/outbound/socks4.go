package outbound

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"proxitor/core/config"
)

const (
	socks4Version     = 0x04
	socks4CmdConnect  = 0x01
	socks4RepGranted  = 0x5A
	socks4RepRejected = 0x5B
	socks4RepNoIdentd = 0x5C
	socks4RepBadUser  = 0x5D
)

// SOCKS4Dialer implements both SOCKS4 (IPv4) and SOCKS4a (domain name) with optional UserID.
type SOCKS4Dialer struct {
	cfg      config.ProxyConfig
	sf       *ProtectedSocketFactory
	direct   *DirectDialer
	resolver HostResolver
	fakeIP   FakeIPChecker
	force4a  bool
}

// NewSOCKS4Dialer constructs a SOCKS4 or SOCKS4a dialer.
func NewSOCKS4Dialer(cfg config.ProxyConfig, sf *ProtectedSocketFactory, direct *DirectDialer, resolver HostResolver, fakeIP FakeIPChecker) *SOCKS4Dialer {
	if resolver == nil {
		resolver = sf.SystemResolver("")
	}
	return &SOCKS4Dialer{
		cfg:      cfg,
		sf:       sf,
		direct:   direct,
		resolver: resolver,
		fakeIP:   fakeIP,
		force4a:  cfg.Type == config.ProxySOCKS4a,
	}
}

func (d *SOCKS4Dialer) Name() string { return d.cfg.ID }
func (d *SOCKS4Dialer) Close() error { return nil }

func (d *SOCKS4Dialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	if !target.IsValid() {
		return nil, ErrInvalidAddr
	}
	proxyAddr := net.JoinHostPort(d.cfg.Host, strconv.Itoa(int(d.cfg.Port)))
	conn, err := d.sf.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks4 proxy %q dial %s: %w", d.cfg.ID, proxyAddr, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Duration(d.cfg.DialTimeoutMs) * time.Millisecond))
	}

	use4a := d.force4a && target.Host != ""
	var ip4 [4]byte

	if !use4a {
		hasRealIP4 := target.IP.IsValid() && target.IP.Unmap().Is4() && (d.fakeIP == nil || !d.fakeIP.IsFakeIP(target.IP.Unmap()))
		if hasRealIP4 {
			ip4 = target.IP.Unmap().As4()
		} else if target.Host != "" {
			resolved, rerr := d.resolver.Resolve(ctx, target.Host)
			if rerr == nil && resolved.Is4() {
				ip4 = resolved.As4()
			} else if d.cfg.Type == config.ProxySOCKS4a {
				use4a = true
			} else {
				_ = conn.Close()
				return nil, fmt.Errorf("socks4 proxy %q requires IPv4 for %q: %w", d.cfg.ID, target.Host, rerr)
			}
		} else {
			_ = conn.Close()
			return nil, fmt.Errorf("socks4 proxy %q does not support IPv6 %v", d.cfg.ID, target.IP)
		}
	}

	buf := make([]byte, 0, 16+len(d.cfg.Username)+len(target.Host))
	buf = append(buf, socks4Version, socks4CmdConnect)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], target.Port)
	buf = append(buf, portBytes[:]...)
	if use4a {
		buf = append(buf, 0x00, 0x00, 0x00, 0x01)
	} else {
		buf = append(buf, ip4[:]...)
	}
	buf = append(buf, []byte(d.cfg.Username)...)
	buf = append(buf, 0x00)
	if use4a {
		buf = append(buf, []byte(target.Host)...)
		buf = append(buf, 0x00)
	}

	if _, err := conn.Write(buf); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 proxy %q write request: %w", d.cfg.ID, err)
	}

	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 proxy %q read reply: %w", d.cfg.ID, err)
	}
	if resp[0] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 proxy %q unexpected reply version 0x%02x", d.cfg.ID, resp[0])
	}
	if resp[1] != socks4RepGranted {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 proxy %q connect %s failed: %s (0x%02x)", d.cfg.ID, target.String(), socks4ReplyText(resp[1]), resp[1])
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *SOCKS4Dialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if d.cfg.UDPPolicy == config.UDPPolicyDirect && d.direct != nil {
		return d.direct.DialUDP(ctx, target)
	}
	return nil, fmt.Errorf("%w (proxy %q is %s)", ErrUDPBlocked, d.cfg.ID, d.cfg.Type)
}

func socks4ReplyText(code byte) string {
	switch code {
	case socks4RepRejected:
		return "request rejected or failed"
	case socks4RepNoIdentd:
		return "client identd unreachable"
	case socks4RepBadUser:
		return "userid mismatch"
	default:
		return "unknown error"
	}
}
