package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"proxitor/core/config"
	"proxitor/core/platform"
	"proxitor/core/router"
)

const (
	dnsTypeSVCB  dnsmessage.Type = 64
	dnsTypeHTTPS dnsmessage.Type = 65
)

// Server intercepts DNS queries from the TUN Netstack, enforcing DNS-level domain blocks,
// FakeIP synthesis, HTTPS/SVCB suppression for MITM/FakeIP, and real-IP DNS sniffing.
type Server struct {
	cfg      config.DNSConfig
	pool     *FakeIPPool
	resolver *ProtectedResolver
	rules    *router.Engine
	bridge   platform.Bridge
	bypass   []string

	sniffMu    sync.RWMutex
	sniffCache map[netip.Addr]string
}

// NewServer creates a DNS Server wired to FakeIPPool, ProtectedResolver, and Rule Engine.
func NewServer(cfg config.DNSConfig, pool *FakeIPPool, resolver *ProtectedResolver, rules *router.Engine, bridge platform.Bridge) *Server {
	bypass := make([]string, 0, len(cfg.FakeIPBypass))
	for _, b := range cfg.FakeIPBypass {
		nb := strings.TrimPrefix(strings.TrimPrefix(normalizeDNSName(b), "*."), ".")
		if nb != "" {
			bypass = append(bypass, nb)
		}
	}
	return &Server{
		cfg:        cfg,
		pool:       pool,
		resolver:   resolver,
		rules:      rules,
		bridge:     bridge,
		bypass:     bypass,
		sniffCache: make(map[netip.Addr]string),
	}
}

// LookupDomain resolves an IP back to its domain via either the FakeIP pool or the
// real-IP DNS sniff cache.
func (s *Server) LookupDomain(ip netip.Addr) (string, bool) {
	if !ip.IsValid() {
		return "", false
	}
	u := ip.Unmap()
	if s.pool != nil {
		if dom, ok := s.pool.Lookup(u); ok {
			return dom, true
		}
	}
	s.sniffMu.RLock()
	dom, ok := s.sniffCache[u]
	s.sniffMu.RUnlock()
	return dom, ok
}

// IsFakeIP delegates to the FakeIPPool (safe when FakeIP is disabled).
func (s *Server) IsFakeIP(ip netip.Addr) bool {
	if s.pool == nil {
		return false
	}
	return s.pool.IsFakeIP(ip)
}

func (s *Server) isBypassed(domain string) bool {
	for _, suffix := range s.bypass {
		if domain == suffix || (len(domain) > len(suffix) && strings.HasSuffix(domain, suffix) && domain[len(domain)-len(suffix)-1] == '.') {
			return true
		}
	}
	return false
}

// HandleQuery processes a single raw DNS UDP query packet and returns a DNS wire response.
func (s *Server) HandleQuery(ctx context.Context, rawQuery []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQuery)
	if err != nil {
		return nil, fmt.Errorf("parse dns query: %w", err)
	}
	q, err := p.Question()
	if err != nil {
		return nil, fmt.Errorf("parse dns question: %w", err)
	}
	domain := normalizeDNSName(q.Name.String())

	// 1. Fast DNS-level blocking for pure domain BLOCK rules
	if s.rules != nil {
		if blocked, ruleID := s.rules.ShouldBlockDomainAtDNS(domain); blocked {
			if s.bridge != nil {
				s.bridge.EmitEvent(platform.TrafficEvent{
					TimestampMs: time.Now().UnixMilli(),
					Protocol:    "dns",
					Action:      string(config.ActionBlock),
					RuleID:      ruleID,
					Host:        domain,
					Detail:      "NXDOMAIN",
				})
			}
			return buildEmptyReply(hdr, q, dnsmessage.RCodeNameError)
		}
	}

	// 2. FakeIP mode (unless disabled or bypassed)
	useFakeIP := s.cfg.FakeIPEnabled && s.pool != nil && !s.isBypassed(domain)
	if useFakeIP {
		switch q.Type {
		case dnsmessage.TypeA:
			fakeIP := s.pool.Alloc(domain)
			return buildAReply(hdr, q, fakeIP.As4(), 5)
		case dnsmessage.TypeAAAA:
			// Return clean NODATA so dual-stack Android apps immediately use IPv4 FakeIP.
			return buildEmptyReply(hdr, q, dnsmessage.RCodeSuccess)
		case dnsTypeHTTPS, dnsTypeSVCB:
			// Suppress HTTPS/SVCB RR so browsers/apps don't jump straight to HTTP/3 QUIC/ECH
			// and bypass SNI/MITM inspection.
			return buildEmptyReply(hdr, q, dnsmessage.RCodeSuccess)
		}
	}

	// 3. Forward to protected upstream DNS and sniff A/AAAA mappings
	resp, err := s.resolver.ForwardRaw(ctx, rawQuery)
	if err != nil {
		if failResp, berr := buildEmptyReply(hdr, q, dnsmessage.RCodeServerFailure); berr == nil {
			return failResp, err
		}
		return nil, err
	}
	s.sniffResponse(domain, resp)
	return resp, nil
}

func (s *Server) sniffResponse(domain string, rawResp []byte) {
	if domain == "" {
		return
	}
	var p dnsmessage.Parser
	if _, err := p.Start(rawResp); err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	var ips []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			if ar, err := p.AResource(); err == nil {
				ips = append(ips, netip.AddrFrom4(ar.A))
			}
		case dnsmessage.TypeAAAA:
			if ar, err := p.AAAAResource(); err == nil {
				ips = append(ips, netip.AddrFrom16(ar.AAAA))
			}
		default:
			_ = p.SkipAnswer()
		}
	}
	if len(ips) == 0 {
		return
	}
	s.sniffMu.Lock()
	if len(s.sniffCache) > 8192 {
		clear(s.sniffCache)
	}
	for _, ip := range ips {
		s.sniffCache[ip] = domain
	}
	s.sniffMu.Unlock()
}

func buildEmptyReply(reqHdr dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode) ([]byte, error) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 reqHdr.ID,
			Response:           true,
			RecursionDesired:   reqHdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{q},
	}
	return msg.Pack()
}

func buildAReply(reqHdr dnsmessage.Header, q dnsmessage.Question, ip4 [4]byte, ttl uint32) ([]byte, error) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 reqHdr.ID,
			Response:           true,
			RecursionDesired:   reqHdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		},
		Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   ttl,
				},
				Body: &dnsmessage.AResource{A: ip4},
			},
		},
	}
	return msg.Pack()
}
