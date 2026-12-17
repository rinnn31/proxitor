package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"proxitor/core/config"
	"proxitor/core/outbound"
	"proxitor/core/platform"
	"proxitor/core/router"
)

func startMockUpstreamDNS(t *testing.T, records map[string][4]byte) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			dom := normalizeDNSName(q.Name.String())
			if ip4, ok := records[dom]; ok && q.Type == dnsmessage.TypeA {
				rep, _ := buildAReply(hdr, q, ip4, 60)
				_, _ = pc.WriteTo(rep, addr)
			} else {
				rep, _ := buildEmptyReply(hdr, q, dnsmessage.RCodeNameError)
				_, _ = pc.WriteTo(rep, addr)
			}
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func makeQuery(t *testing.T, domain string, qtype dnsmessage.Type) []byte {
	t.Helper()
	name, err := dnsmessage.NewName(domain + ".")
	if err != nil {
		t.Fatalf("dns name: %v", err)
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: name, Type: qtype, Class: dnsmessage.ClassINET},
		},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return raw
}

func TestFakeIPPoolLRUAndRecycling(t *testing.T) {
	// /28 has 16 addresses: usable offsets 2..14 -> 13 IPs
	pool, err := NewFakeIPPool("198.18.0.0/28")
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}
	ip1 := pool.Alloc("a.example.com")
	ip1Again := pool.Alloc("A.EXAMPLE.COM.")
	if ip1 != ip1Again {
		t.Fatalf("expected same FakeIP for same domain: %v vs %v", ip1, ip1Again)
	}
	if !pool.IsFakeIP(ip1) {
		t.Fatalf("expected IsFakeIP=true for %v", ip1)
	}
	dom, ok := pool.Lookup(ip1)
	if !ok || dom != "a.example.com" {
		t.Fatalf("lookup mismatch: %q %v", dom, ok)
	}

	// Exhaust pool and force LRU recycling
	for i := 0; i < 20; i++ {
		_ = pool.Alloc("d" + string(rune('a'+i)) + ".test")
	}
	// Latest domain must resolve cleanly
	latestIP := pool.Alloc("dt.test")
	if got, ok := pool.Lookup(latestIP); !ok || got != "dt.test" {
		t.Fatalf("expected dt.test after recycling, got %q (%v)", got, ok)
	}
}

func TestDNSServerFakeIPBlockingBypassAndSniffing(t *testing.T) {
	upstreamAddr, stopDNS := startMockUpstreamDNS(t, map[string][4]byte{
		"local.lan":     {192, 168, 1, 77},
		"direct.remote": {203, 0, 113, 55},
	})
	defer stopDNS()

	bridge := platform.NewNoopBridge()
	sf := outbound.NewProtectedSocketFactory(bridge, 3*time.Second)
	resolver := NewProtectedResolver(sf, []string{upstreamAddr}, 2*time.Second)

	cfg := &config.Config{
		DefaultAction: config.ActionProxy,
		DNS: config.DNSConfig{
			Enabled:         true,
			FakeIPEnabled:   true,
			FakeIPCIDR:      "198.18.0.0/15",
			FakeIPBypass:    []string{"*.lan"},
			UpstreamServers: []string{upstreamAddr},
		},
		Rules: []config.RuleConfig{
			{ID: "blk-ads", Action: config.ActionBlock, DomainSuffix: []string{"ads.bad"}},
			{ID: "blk-path", Action: config.ActionBlock, Domains: []string{"app.example.com"}, URLPaths: []string{"/ads/*"}},
		},
	}
	cfg.ApplyDefaults()

	eng, err := router.NewEngine(cfg)
	if err != nil {
		t.Fatalf("router.NewEngine: %v", err)
	}
	pool, err := NewFakeIPPool(cfg.DNS.FakeIPCIDR)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}
	srv := NewServer(cfg.DNS, pool, resolver, eng, bridge)

	// 1. Pure domain BLOCK rule returns NXDOMAIN
	respBlk, err := srv.HandleQuery(context.Background(), makeQuery(t, "sub.ads.bad", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("handle blocked query: %v", err)
	}
	var p dnsmessage.Parser
	hdr, _ := p.Start(respBlk)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for sub.ads.bad, got %v", hdr.RCode)
	}

	// 2. Path-scoped BLOCK rule must NOT return NXDOMAIN; returns FakeIP instead
	respApp, err := srv.HandleQuery(context.Background(), makeQuery(t, "app.example.com", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("handle app.example.com query: %v", err)
	}
	hdr, _ = p.Start(respApp)
	if hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected RCodeSuccess for app.example.com, got %v", hdr.RCode)
	}
	_ = p.SkipAllQuestions()
	_, _ = p.AnswerHeader()
	ar, err := p.AResource()
	if err != nil {
		t.Fatalf("parse A resource: %v", err)
	}
	gotIP := netip.AddrFrom4(ar.A)
	if !srv.IsFakeIP(gotIP) {
		t.Fatalf("expected FakeIP for app.example.com, got %v", gotIP)
	}
	if dom, ok := srv.LookupDomain(gotIP); !ok || dom != "app.example.com" {
		t.Fatalf("LookupDomain mismatch: %q %v", dom, ok)
	}

	// 3. AAAA and HTTPS RR return clean NODATA in FakeIP mode
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsTypeHTTPS} {
		respEmpty, err := srv.HandleQuery(context.Background(), makeQuery(t, "app.example.com", qt))
		if err != nil {
			t.Fatalf("handle %v: %v", qt, err)
		}
		var ep dnsmessage.Parser
		eh, _ := ep.Start(respEmpty)
		if eh.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("expected NODATA RCodeSuccess for %v, got %v", qt, eh.RCode)
		}
	}

	// 4. Bypassed domain (*.lan) goes to protected upstream DNS and gets sniffed into cache
	respLan, err := srv.HandleQuery(context.Background(), makeQuery(t, "local.lan", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("handle bypassed query: %v", err)
	}
	var lp dnsmessage.Parser
	_, _ = lp.Start(respLan)
	_ = lp.SkipAllQuestions()
	_, _ = lp.AnswerHeader()
	lanA, err := lp.AResource()
	if err != nil {
		t.Fatalf("lan A resource: %v", err)
	}
	lanIP := netip.AddrFrom4(lanA.A)
	if lanIP != netip.MustParseAddr("192.168.1.77") {
		t.Fatalf("expected real IP 192.168.1.77, got %v", lanIP)
	}
	if dom, ok := srv.LookupDomain(lanIP); !ok || dom != "local.lan" {
		t.Fatalf("expected sniffed domain local.lan, got %q %v", dom, ok)
	}

	// 5. ProtectedResolver.Resolve uses ProtectFd and resolves real IP
	realIP, err := resolver.Resolve(context.Background(), "direct.remote")
	if err != nil || realIP != netip.MustParseAddr("203.0.113.55") {
		t.Fatalf("ProtectedResolver.Resolve failed: ip=%v err=%v", realIP, err)
	}
	if bridge.ProtectCount.Load() < 2 {
		t.Fatalf("expected ProtectFd invoked for upstream DNS queries, got %d", bridge.ProtectCount.Load())
	}
}
