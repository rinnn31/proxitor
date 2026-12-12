package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// DirectDialer dials destinations directly over the device's real network using
// protected sockets (bypassing both the VPN TUN and upstream proxies).
type DirectDialer struct {
	name     string
	sf       *ProtectedSocketFactory
	resolver HostResolver
	fakeIP   FakeIPChecker
}

// NewDirectDialer creates a new DirectDialer.
func NewDirectDialer(name string, sf *ProtectedSocketFactory, resolver HostResolver, fakeIP FakeIPChecker) *DirectDialer {
	if name == "" {
		name = "direct"
	}
	if resolver == nil {
		resolver = sf.SystemResolver("")
	}
	return &DirectDialer{
		name:     name,
		sf:       sf,
		resolver: resolver,
		fakeIP:   fakeIP,
	}
}

func (d *DirectDialer) Name() string { return d.name }

func (d *DirectDialer) Close() error { return nil }

func (d *DirectDialer) resolveTargetIP(ctx context.Context, target Addr) (netip.Addr, error) {
	if target.IP.IsValid() {
		ip := target.IP.Unmap()
		if d.fakeIP == nil || !d.fakeIP.IsFakeIP(ip) {
			return ip, nil
		}
	}
	if target.Host == "" {
		return netip.Addr{}, fmt.Errorf("%w: empty host and unusable ip %v", ErrInvalidAddr, target.IP)
	}
	if parsed, err := netip.ParseAddr(target.Host); err == nil {
		return parsed.Unmap(), nil
	}
	return d.resolver.Resolve(ctx, target.Host)
}

func (d *DirectDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	if !target.IsValid() {
		return nil, ErrInvalidAddr
	}
	ip, err := d.resolveTargetIP(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("direct dial tcp %s: %w", target.String(), err)
	}
	network := "tcp4"
	if ip.Is6() {
		network = "tcp6"
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(target.Port)))
	return d.sf.DialContext(ctx, network, addr)
}

func (d *DirectDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	network := "udp4"
	if target.IP.IsValid() && target.IP.Unmap().Is6() {
		network = "udp6"
	}
	pc, err := d.sf.ListenPacket(ctx, network, "")
	if err != nil {
		return nil, fmt.Errorf("direct dial udp: %w", err)
	}
	return &directUDPConn{
		pc:     pc,
		dialer: d,
	}, nil
}

type directUDPConn struct {
	pc     net.PacketConn
	dialer *DirectDialer
}

func (c *directUDPConn) ReadFromAddr(b []byte) (int, Addr, error) {
	n, raddr, err := c.pc.ReadFrom(b)
	if err != nil {
		return 0, Addr{}, err
	}
	udpAddr, ok := raddr.(*net.UDPAddr)
	if !ok {
		return n, Addr{}, fmt.Errorf("unexpected udp addr type %T", raddr)
	}
	ap := udpAddr.AddrPort()
	return n, Addr{
		IP:   ap.Addr().Unmap(),
		Port: ap.Port(),
	}, nil
}

func (c *directUDPConn) WriteToAddr(b []byte, target Addr) (int, error) {
	if !target.IsValid() {
		return 0, ErrInvalidAddr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ip, err := c.dialer.resolveTargetIP(ctx, target)
	if err != nil {
		return 0, err
	}
	udpAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, target.Port))
	return c.pc.WriteTo(b, udpAddr)
}

func (c *directUDPConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *directUDPConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *directUDPConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *directUDPConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
func (c *directUDPConn) Close() error                       { return c.pc.Close() }
