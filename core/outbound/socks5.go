package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"proxitor/core/config"
)

const (
	socks5Version        = 0x05
	socks5AuthNone       = 0x00
	socks5AuthUserPass   = 0x02
	socks5AuthNoAccept   = 0xFF
	socks5UserPassVer    = 0x01
	socks5CmdConnect     = 0x01
	socks5CmdUDPAssoc    = 0x03
	socks5AtypIPv4       = 0x01
	socks5AtypDomain     = 0x03
	socks5AtypIPv6       = 0x04
	socks5RepSucceeded   = 0x00
)

// SOCKS5Dialer implements RFC 1928 (TCP CONNECT + UDP ASSOCIATE) and RFC 1929 (Username/Password auth).
type SOCKS5Dialer struct {
	cfg      config.ProxyConfig
	sf       *ProtectedSocketFactory
	resolver HostResolver
}

// NewSOCKS5Dialer constructs a SOCKS5 dialer.
func NewSOCKS5Dialer(cfg config.ProxyConfig, sf *ProtectedSocketFactory, resolver HostResolver) (*SOCKS5Dialer, error) {
	if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
		return nil, fmt.Errorf("socks5 proxy %q: username/password exceeds 255 bytes", cfg.ID)
	}
	if resolver == nil {
		resolver = sf.SystemResolver("")
	}
	return &SOCKS5Dialer{
		cfg:      cfg,
		sf:       sf,
		resolver: resolver,
	}, nil
}

func (d *SOCKS5Dialer) Name() string { return d.cfg.ID }
func (d *SOCKS5Dialer) Close() error { return nil }

func (d *SOCKS5Dialer) dialAndAuth(ctx context.Context) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(d.cfg.Host, strconv.Itoa(int(d.cfg.Port)))
	conn, err := d.sf.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy %q dial %s: %w", d.cfg.ID, proxyAddr, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Duration(d.cfg.DialTimeoutMs) * time.Millisecond))
	}

	// 1. Greeting
	hasCreds := d.cfg.Username != "" || d.cfg.Password != ""
	var greet []byte
	if hasCreds {
		greet = []byte{socks5Version, 2, socks5AuthNone, socks5AuthUserPass}
	} else {
		greet = []byte{socks5Version, 1, socks5AuthNone}
	}
	if _, err := conn.Write(greet); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 proxy %q write greeting: %w", d.cfg.ID, err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 proxy %q read method: %w", d.cfg.ID, err)
	}
	if methodResp[0] != socks5Version {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 proxy %q invalid version 0x%02x", d.cfg.ID, methodResp[0])
	}

	// 2. Optional RFC 1929 Username/Password Auth
	switch methodResp[1] {
	case socks5AuthNone:
		// OK
	case socks5AuthUserPass:
		if !hasCreds {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 proxy %q requires authentication", d.cfg.ID)
		}
		authReq := make([]byte, 0, 3+len(d.cfg.Username)+len(d.cfg.Password))
		authReq = append(authReq, socks5UserPassVer, byte(len(d.cfg.Username)))
		authReq = append(authReq, []byte(d.cfg.Username)...)
		authReq = append(authReq, byte(len(d.cfg.Password)))
		authReq = append(authReq, []byte(d.cfg.Password)...)
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 proxy %q write auth: %w", d.cfg.ID, err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 proxy %q read auth reply: %w", d.cfg.ID, err)
		}
		if authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 proxy %q authentication rejected (0x%02x)", d.cfg.ID, authResp[1])
		}
	case socks5AuthNoAccept:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 proxy %q no acceptable auth methods", d.cfg.ID)
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 proxy %q unsupported auth method 0x%02x", d.cfg.ID, methodResp[1])
	}
	return conn, nil
}

func (d *SOCKS5Dialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	if !target.IsValid() {
		return nil, ErrInvalidAddr
	}
	conn, err := d.dialAndAuth(ctx)
	if err != nil {
		return nil, err
	}

	req := make([]byte, 0, 32)
	req = append(req, socks5Version, socks5CmdConnect, 0x00)
	req, err = appendSocks5Addr(req, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 proxy %q write CONNECT: %w", d.cfg.ID, err)
	}

	if _, err := readSocks5Reply(conn, d.cfg.ID); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *SOCKS5Dialer) DialUDP(ctx context.Context, _ Addr) (UDPConn, error) {
	tcpCtrl, err := d.dialAndAuth(ctx)
	if err != nil {
		return nil, err
	}

	// Send UDP ASSOCIATE with 0.0.0.0:0 (or [::]:0 if proxy TCP is IPv6)
	assocTarget := Addr{IP: netip.AddrFrom4([4]byte{0, 0, 0, 0}), Port: 0}
	if tcpRemote, ok := tcpCtrl.RemoteAddr().(*net.TCPAddr); ok {
		if ap := tcpRemote.AddrPort(); ap.Addr().Unmap().Is6() {
			assocTarget.IP = netip.IPv6Unspecified()
		}
	}

	req := make([]byte, 0, 24)
	req = append(req, socks5Version, socks5CmdUDPAssoc, 0x00)
	req, err = appendSocks5AddrAllowZeroPort(req, assocTarget)
	if err != nil {
		_ = tcpCtrl.Close()
		return nil, err
	}
	if _, err := tcpCtrl.Write(req); err != nil {
		_ = tcpCtrl.Close()
		return nil, fmt.Errorf("socks5 proxy %q write UDP ASSOCIATE: %w", d.cfg.ID, err)
	}

	bnd, err := readSocks5Reply(tcpCtrl, d.cfg.ID)
	if err != nil {
		_ = tcpCtrl.Close()
		return nil, err
	}
	_ = tcpCtrl.SetDeadline(time.Time{})

	// Resolve relay IP; substitute proxy TCP server IP if BND.ADDR is unspecified (0.0.0.0 / ::)
	var relayIP netip.Addr
	if bnd.IP.IsValid() {
		relayIP = bnd.IP.Unmap()
	} else if bnd.Host != "" {
		relayIP, err = d.resolver.Resolve(ctx, bnd.Host)
		if err != nil {
			_ = tcpCtrl.Close()
			return nil, fmt.Errorf("socks5 proxy %q resolve UDP relay host %q: %w", d.cfg.ID, bnd.Host, err)
		}
	}
	if !relayIP.IsValid() || relayIP.IsUnspecified() {
		if tcpRemote, ok := tcpCtrl.RemoteAddr().(*net.TCPAddr); ok {
			relayIP = tcpRemote.AddrPort().Addr().Unmap()
		}
	}
	if !relayIP.IsValid() || bnd.Port == 0 {
		_ = tcpCtrl.Close()
		return nil, fmt.Errorf("socks5 proxy %q returned invalid UDP relay %s", d.cfg.ID, bnd.String())
	}

	udpNet := "udp4"
	if relayIP.Is6() {
		udpNet = "udp6"
	}
	pc, err := d.sf.ListenPacket(ctx, udpNet, "")
	if err != nil {
		_ = tcpCtrl.Close()
		return nil, fmt.Errorf("socks5 proxy %q listen protected udp: %w", d.cfg.ID, err)
	}

	relayUDPAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(relayIP, bnd.Port))
	session := &socks5UDPConn{
		tcpCtrl:   tcpCtrl,
		pc:        pc,
		relayAddr: relayUDPAddr,
		readBuf:   make([]byte, 65535),
	}

	// RFC 1928: UDP association terminates when the TCP control connection closes.
	go session.watchControl()
	return session, nil
}

type socks5UDPConn struct {
	tcpCtrl   net.Conn
	pc        net.PacketConn
	relayAddr *net.UDPAddr

	readMu    sync.Mutex
	readBuf   []byte
	closeOnce sync.Once
}

func (c *socks5UDPConn) watchControl() {
	var tmp [16]byte
	for {
		if _, err := c.tcpCtrl.Read(tmp[:]); err != nil {
			_ = c.Close()
			return
		}
	}
}

func (c *socks5UDPConn) WriteToAddr(b []byte, target Addr) (int, error) {
	if !target.IsValid() {
		return 0, ErrInvalidAddr
	}
	pkt := make([]byte, 0, 32+len(b))
	pkt = append(pkt, 0x00, 0x00, 0x00) // RSV(2) + FRAG(1)
	var err error
	pkt, err = appendSocks5Addr(pkt, target)
	if err != nil {
		return 0, err
	}
	pkt = append(pkt, b...)
	if _, err := c.pc.WriteTo(pkt, c.relayAddr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *socks5UDPConn) ReadFromAddr(b []byte) (int, Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	n, _, err := c.pc.ReadFrom(c.readBuf)
	if err != nil {
		return 0, Addr{}, err
	}
	addr, headerLen, err := parseSocks5UDPHeader(c.readBuf[:n])
	if err != nil {
		return 0, Addr{}, err
	}
	payload := c.readBuf[headerLen:n]
	copied := copy(b, payload)
	return copied, addr, nil
}

func (c *socks5UDPConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *socks5UDPConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *socks5UDPConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *socks5UDPConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }

func (c *socks5UDPConn) Close() error {
	var firstErr error
	c.closeOnce.Do(func() {
		if err := c.pc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
		if err := c.tcpCtrl.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	})
	return firstErr
}

func appendSocks5Addr(buf []byte, target Addr) ([]byte, error) {
	if !target.IsValid() {
		return nil, ErrInvalidAddr
	}
	return appendSocks5AddrAllowZeroPort(buf, target)
}

func appendSocks5AddrAllowZeroPort(buf []byte, target Addr) ([]byte, error) {
	if target.Host != "" {
		if ip, err := netip.ParseAddr(target.Host); err == nil {
			target.IP = ip.Unmap()
			target.Host = ""
		}
	}
	if target.Host != "" {
		if len(target.Host) > 255 {
			return nil, fmt.Errorf("socks5 domain too long: %d", len(target.Host))
		}
		buf = append(buf, socks5AtypDomain, byte(len(target.Host)))
		buf = append(buf, []byte(target.Host)...)
	} else if target.IP.IsValid() {
		ip := target.IP.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			buf = append(buf, socks5AtypIPv4)
			buf = append(buf, a4[:]...)
		} else {
			a16 := ip.As16()
			buf = append(buf, socks5AtypIPv6)
			buf = append(buf, a16[:]...)
		}
	} else {
		return nil, ErrInvalidAddr
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], target.Port)
	buf = append(buf, p[:]...)
	return buf, nil
}

func readSocks5Reply(r io.Reader, proxyID string) (Addr, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Addr{}, fmt.Errorf("socks5 proxy %q read reply header: %w", proxyID, err)
	}
	if hdr[0] != socks5Version {
		return Addr{}, fmt.Errorf("socks5 proxy %q unexpected version 0x%02x", proxyID, hdr[0])
	}
	if hdr[1] != socks5RepSucceeded {
		return Addr{}, fmt.Errorf("socks5 proxy %q command failed: %s (0x%02x)", proxyID, socks5ReplyText(hdr[1]), hdr[1])
	}

	var addr Addr
	switch hdr[3] {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return Addr{}, err
		}
		addr.IP = netip.AddrFrom4(ip)
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return Addr{}, err
		}
		addr.IP = netip.AddrFrom16(ip)
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return Addr{}, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return Addr{}, err
		}
		addr.Host = string(dom)
	default:
		return Addr{}, fmt.Errorf("socks5 proxy %q unknown atyp 0x%02x", proxyID, hdr[3])
	}

	var portBytes [2]byte
	if _, err := io.ReadFull(r, portBytes[:]); err != nil {
		return Addr{}, err
	}
	addr.Port = binary.BigEndian.Uint16(portBytes[:])
	return addr, nil
}

func parseSocks5UDPHeader(pkt []byte) (Addr, int, error) {
	if len(pkt) < 10 {
		return Addr{}, 0, errors.New("socks5 udp packet too short")
	}
	if pkt[2] != 0x00 {
		return Addr{}, 0, fmt.Errorf("socks5 udp fragmentation not supported (frag=0x%02x)", pkt[2])
	}
	var addr Addr
	offset := 4
	switch pkt[3] {
	case socks5AtypIPv4:
		if len(pkt) < offset+4+2 {
			return Addr{}, 0, errors.New("socks5 udp ipv4 truncated")
		}
		addr.IP = netip.AddrFrom4([4]byte(pkt[offset : offset+4]))
		offset += 4
	case socks5AtypIPv6:
		if len(pkt) < offset+16+2 {
			return Addr{}, 0, errors.New("socks5 udp ipv6 truncated")
		}
		addr.IP = netip.AddrFrom16([16]byte(pkt[offset : offset+16]))
		offset += 16
	case socks5AtypDomain:
		if len(pkt) < offset+1 {
			return Addr{}, 0, errors.New("socks5 udp domain len truncated")
		}
		dlen := int(pkt[offset])
		offset++
		if len(pkt) < offset+dlen+2 {
			return Addr{}, 0, errors.New("socks5 udp domain truncated")
		}
		addr.Host = string(pkt[offset : offset+dlen])
		offset += dlen
	default:
		return Addr{}, 0, fmt.Errorf("socks5 udp unknown atyp 0x%02x", pkt[3])
	}
	addr.Port = binary.BigEndian.Uint16(pkt[offset : offset+2])
	offset += 2
	return addr, offset, nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown reply code"
	}
}
