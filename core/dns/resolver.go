package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"proxitor/core/outbound"
)

type dnsCacheEntry struct {
	ip        netip.Addr
	expiresAt time.Time
}

// ProtectedResolver resolves hostnames and forwards raw DNS wire queries using
// ProtectedSocketFactory so DNS lookups never loop through Android VpnService.
type ProtectedResolver struct {
	sf        *outbound.ProtectedSocketFactory
	upstreams []string
	timeout   time.Duration

	mu    sync.RWMutex
	cache map[string]dnsCacheEntry
}

// NewProtectedResolver constructs a ProtectedResolver with the given upstream servers (host:port).
func NewProtectedResolver(sf *outbound.ProtectedSocketFactory, upstreams []string, timeout time.Duration) *ProtectedResolver {
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	copied := make([]string, len(upstreams))
	copy(copied, upstreams)
	return &ProtectedResolver{
		sf:        sf,
		upstreams: copied,
		timeout:   timeout,
		cache:     make(map[string]dnsCacheEntry),
	}
}

// Resolve implements outbound.HostResolver, querying A records (falling back to AAAA) with TTL cache.
func (r *ProtectedResolver) Resolve(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	key := normalizeDNSName(host)
	if key == "" {
		return netip.Addr{}, errors.New("dns resolve: empty host")
	}

	now := time.Now()
	r.mu.RLock()
	if ent, ok := r.cache[key]; ok && now.Before(ent.expiresAt) {
		r.mu.RUnlock()
		return ent.ip, nil
	}
	r.mu.RUnlock()

	ip, ttl, err := r.queryType(ctx, key, dnsmessage.TypeA)
	if err != nil {
		ip, ttl, err = r.queryType(ctx, key, dnsmessage.TypeAAAA)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("protected dns resolve %q: %w", key, err)
		}
	}

	if ttl < 5*time.Second {
		ttl = 5 * time.Second
	} else if ttl > 5*time.Minute {
		ttl = 5 * time.Minute
	}

	r.mu.Lock()
	if len(r.cache) > 4096 {
		clear(r.cache)
	}
	r.cache[key] = dnsCacheEntry{ip: ip, expiresAt: time.Now().Add(ttl)}
	r.mu.Unlock()
	return ip, nil
}

// ResolveIPv4 resolves a hostname strictly to an IPv4 A record over protected sockets (bypassing cache).
func (r *ProtectedResolver) ResolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		u := ip.Unmap()
		if u.Is4() {
			return u, nil
		}
		return netip.Addr{}, fmt.Errorf("expected ipv4 address, got %s", host)
	}
	key := normalizeDNSName(host)
	if key == "" {
		return netip.Addr{}, errors.New("dns resolve ipv4: empty host")
	}
	ip, _, err := r.queryType(ctx, key, dnsmessage.TypeA)
	return ip, err
}

// ResolveIPv6 resolves a hostname strictly to an IPv6 AAAA record over protected sockets (bypassing cache).
func (r *ProtectedResolver) ResolveIPv6(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		u := ip.Unmap()
		if u.Is6() {
			return u, nil
		}
		return netip.Addr{}, fmt.Errorf("expected ipv6 address, got %s", host)
	}
	key := normalizeDNSName(host)
	if key == "" {
		return netip.Addr{}, errors.New("dns resolve ipv6: empty host")
	}
	ip, _, err := r.queryType(ctx, key, dnsmessage.TypeAAAA)
	return ip, err
}

func (r *ProtectedResolver) queryType(ctx context.Context, domain string, qtype dnsmessage.Type) (netip.Addr, time.Duration, error) {
	name, err := dnsmessage.NewName(domain + ".")
	if err != nil {
		return netip.Addr{}, 0, err
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               binary.BigEndian.Uint16(idBytes[:]),
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  name,
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	rawReq, err := msg.Pack()
	if err != nil {
		return netip.Addr{}, 0, err
	}
	rawResp, err := r.ForwardRaw(ctx, rawReq)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(rawResp)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return netip.Addr{}, 0, fmt.Errorf("dns rcode %v", hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return netip.Addr{}, 0, err
	}
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return netip.Addr{}, 0, err
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			ar, err := p.AResource()
			if err == nil {
				return netip.AddrFrom4(ar.A), time.Duration(ah.TTL) * time.Second, nil
			}
		case dnsmessage.TypeAAAA:
			ar, err := p.AAAAResource()
			if err == nil {
				return netip.AddrFrom16(ar.AAAA), time.Duration(ah.TTL) * time.Second, nil
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return netip.Addr{}, 0, err
			}
		}
	}
	return netip.Addr{}, 0, fmt.Errorf("no %v record for %q", qtype, domain)
}

// ForwardRaw sends a raw DNS UDP query to upstream servers in order over protected sockets.
func (r *ProtectedResolver) ForwardRaw(ctx context.Context, rawQuery []byte) ([]byte, error) {
	var lastErr error
	for _, upstream := range r.upstreams {
		resp, err := r.exchangeUDP(ctx, upstream, rawQuery)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no dns upstream configured")
	}
	return nil, lastErr
}

func (r *ProtectedResolver) exchangeUDP(ctx context.Context, upstream string, rawQuery []byte) ([]byte, error) {
	qctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	conn, err := r.sf.DialContext(qctx, "udp", upstream)
	if err != nil {
		return nil, fmt.Errorf("dial dns %s: %w", upstream, err)
	}
	defer conn.Close()

	dl, ok := qctx.Deadline()
	if !ok {
		dl = time.Now().Add(r.timeout)
	}
	_ = conn.SetDeadline(dl)

	if _, err := conn.Write(rawQuery); err != nil {
		return nil, fmt.Errorf("write dns %s: %w", upstream, err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read dns %s: %w", upstream, err)
	}
	return buf[:n], nil
}
