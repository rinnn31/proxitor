package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

var (
	ErrProtectFailed = errors.New("outbound: VpnService.protect(fd) failed")
	ErrUDPBlocked    = errors.New("outbound: UDP blocked by proxy policy")
	ErrInvalidAddr   = errors.New("outbound: invalid target address")
)

// Addr represents a destination address preserving both domain name (when known
// via FakeIP, SNI, or HTTP Host) and resolved IP address.
type Addr struct {
	Host string
	IP   netip.Addr
	Port uint16
}

// IsValid reports whether Addr has a non-zero port and either a Host or valid IP.
func (a Addr) IsValid() bool {
	return a.Port > 0 && (a.Host != "" || a.IP.IsValid())
}

// HostOrIP returns the domain name if present, otherwise the string IP.
func (a Addr) HostOrIP() string {
	if a.Host != "" {
		return a.Host
	}
	if a.IP.IsValid() {
		return a.IP.Unmap().String()
	}
	return ""
}

// String returns host:port formatted for Dial/CONNECT/logging.
func (a Addr) String() string {
	return net.JoinHostPort(a.HostOrIP(), strconv.Itoa(int(a.Port)))
}

// HostResolver resolves domain names to real IP addresses over protected sockets.
type HostResolver interface {
	Resolve(ctx context.Context, host string) (netip.Addr, error)
}

// FakeIPChecker reports whether an IP falls within the synthetic FakeIP range.
type FakeIPChecker interface {
	IsFakeIP(ip netip.Addr) bool
}

// UDPConn abstracts a bidirectional UDP session (either direct or via SOCKS5 UDP ASSOCIATE).
type UDPConn interface {
	ReadFromAddr(b []byte) (int, Addr, error)
	WriteToAddr(b []byte, target Addr) (int, error)
	LocalAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	Close() error
}

// Dialer is the single uniform outbound interface used by the dispatcher and MITM handlers.
type Dialer interface {
	Name() string
	DialTCP(ctx context.Context, target Addr) (net.Conn, error)
	DialUDP(ctx context.Context, target Addr) (UDPConn, error)
	Close() error
}
