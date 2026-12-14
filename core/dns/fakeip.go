package dns

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

type fakeIPEntry struct {
	domain string
	ip     netip.Addr
}

// FakeIPPool manages a thread-safe LRU mapping between domains and synthetic IPv4 addresses
// (default 198.18.0.0/15, RFC 2544 benchmark range).
type FakeIPPool struct {
	prefix  netip.Prefix
	base    uint32
	minOff  uint32
	maxOff  uint32
	nextOff uint32

	mu        sync.RWMutex
	lru       *list.List
	byDomain  map[string]*list.Element
	byIP      map[netip.Addr]*list.Element
}

// NewFakeIPPool creates a FakeIPPool from an IPv4 CIDR prefix (e.g. "198.18.0.0/15").
func NewFakeIPPool(cidr string) (*FakeIPPool, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("parse fakeip cidr %q: %w", cidr, err)
	}
	pfx = pfx.Masked()
	if !pfx.Addr().Is4() {
		return nil, fmt.Errorf("fakeip cidr must be IPv4, got %q", cidr)
	}
	hostBits := 32 - pfx.Bits()
	if hostBits < 4 {
		return nil, fmt.Errorf("fakeip cidr %q too small (need at least /28)", cidr)
	}
	total := uint32(1) << hostBits
	a4 := pfx.Addr().As4()
	base := binary.BigEndian.Uint32(a4[:])

	return &FakeIPPool{
		prefix:   pfx,
		base:     base,
		minOff:   2,          // skip .0 (network) and .1 (gateway)
		maxOff:   total - 2,  // skip broadcast
		nextOff:  2,
		lru:      list.New(),
		byDomain: make(map[string]*list.Element),
		byIP:     make(map[netip.Addr]*list.Element),
	}, nil
}

// IsFakeIP reports whether ip falls inside the configured FakeIP CIDR range.
func (p *FakeIPPool) IsFakeIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return p.prefix.Contains(ip.Unmap())
}

// Alloc returns an existing FakeIP for domain or allocates/recycles one from the pool.
func (p *FakeIPPool) Alloc(domain string) netip.Addr {
	d := normalizeDNSName(domain)
	p.mu.Lock()
	defer p.mu.Unlock()

	if elem, ok := p.byDomain[d]; ok {
		p.lru.MoveToFront(elem)
		return elem.Value.(*fakeIPEntry).ip
	}

	var ip netip.Addr
	if p.nextOff <= p.maxOff {
		ip = uint32ToIPv4(p.base + p.nextOff)
		p.nextOff++
	} else {
		// Pool exhausted: recycle the least-recently-used FakeIP cleanly.
		oldest := p.lru.Back()
		oldEntry := oldest.Value.(*fakeIPEntry)
		delete(p.byDomain, oldEntry.domain)
		delete(p.byIP, oldEntry.ip)
		p.lru.Remove(oldest)
		ip = oldEntry.ip
	}

	entry := &fakeIPEntry{domain: d, ip: ip}
	elem := p.lru.PushFront(entry)
	p.byDomain[d] = elem
	p.byIP[ip] = elem
	return ip
}

// Lookup returns the domain mapped to ip, if any.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	if !ip.IsValid() {
		return "", false
	}
	u := ip.Unmap()
	p.mu.RLock()
	elem, ok := p.byIP[u]
	if !ok {
		p.mu.RUnlock()
		return "", false
	}
	dom := elem.Value.(*fakeIPEntry).domain
	p.mu.RUnlock()
	return dom, true
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func normalizeDNSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
