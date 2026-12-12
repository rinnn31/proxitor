package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"proxitor/core/platform"
)

// ProtectedSocketFactory is the ONLY component in the entire native core allowed
// to allocate outbound TCP/UDP sockets. Every socket is protected via Bridge.ProtectFd
// prior to connect/bind so traffic never loops back into Android VpnService TUN.
type ProtectedSocketFactory struct {
	bridge      platform.Bridge
	dialTimeout time.Duration
}

// NewProtectedSocketFactory creates a socket factory bound to the given platform bridge.
func NewProtectedSocketFactory(bridge platform.Bridge, dialTimeout time.Duration) *ProtectedSocketFactory {
	if bridge == nil {
		bridge = platform.NewNoopBridge()
	}
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	return &ProtectedSocketFactory{
		bridge:      bridge,
		dialTimeout: dialTimeout,
	}
}

func (f *ProtectedSocketFactory) control(network, address string, c syscall.RawConn) error {
	var protectOK bool
	err := c.Control(func(fd uintptr) {
		protectOK = f.bridge.ProtectFd(int(fd))
	})
	if err != nil {
		return fmt.Errorf("socket raw control (%s %s): %w", network, address, err)
	}
	if !protectOK {
		return ErrProtectFailed
	}
	return nil
}

// DialContext opens a protected outbound stream connection (e.g. "tcp", "tcp4", "tcp6").
func (f *ProtectedSocketFactory) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   f.dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   f.control,
	}
	return d.DialContext(ctx, network, address)
}

// ListenPacket opens a protected outbound packet socket (e.g. "udp", "udp4", "udp6").
func (f *ProtectedSocketFactory) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	lc := &net.ListenConfig{
		Control: f.control,
	}
	return lc.ListenPacket(ctx, network, address)
}

// SystemResolver returns a HostResolver backed by Go's pure resolver using protected sockets.
func (f *ProtectedSocketFactory) SystemResolver(upstreamDNS string) HostResolver {
	return &protectedSystemResolver{
		sf:          f,
		upstreamDNS: upstreamDNS,
	}
}

type protectedSystemResolver struct {
	sf          *ProtectedSocketFactory
	upstreamDNS string
}

func (r *protectedSystemResolver) Resolve(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	var res *net.Resolver
	if r.upstreamDNS != "" {
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return r.sf.DialContext(ctx, "udp", r.upstreamDNS)
			},
		}
	} else {
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return r.sf.DialContext(ctx, network, address)
			},
		}
	}
	ips, err := res.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		ips, err = res.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("resolve %q: %w", host, err)
		}
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %q: no addresses", host)
	}
	return ips[0].Unmap(), nil
}
