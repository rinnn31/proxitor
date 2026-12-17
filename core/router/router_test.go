package router

import (
	"net/netip"
	"sync"
	"testing"

	"proxitor/core/config"
)

func TestRuleEnginePriorityAndURLPaths(t *testing.T) {
	cfg := &config.Config{
		DefaultAction:  config.ActionProxy,
		DefaultProxyID: "main",
		MITM: config.MITMConfig{
			Enabled:                 true,
			DropQUICOnMITM:          true,
			AutoBypassPinningErrors: true,
			ExcludeDomains:          []string{"*.bank.com"},
		},
		Rules: []config.RuleConfig{
			{
				ID:           "block-ads-path",
				Action:       config.ActionBlock,
				BlockStatus:  403,
				DomainSuffix: []string{"api.example.com"},
				URLPaths:     []string{"/v1/ads/*", "/track/"},
			},
			{
				ID:           "direct-media-path",
				Action:       config.ActionDirect,
				DomainSuffix: []string{"api.example.com"},
				URLPaths:     []string{"/v1/media", "regex:^/cdn/[0-9]+\\.mp4"},
			},
			{
				ID:      "proxy-alt-post",
				Action:  config.ActionProxy,
				ProxyID: "alt",
				Domains: []string{"api.example.com"},
				Methods: []string{"POST"},
			},
			{
				ID:           "block-tracker-domain",
				Action:       config.ActionBlock,
				DomainSuffix: []string{"tracker.bad"},
			},
			{
				ID:     "direct-lan",
				Action: config.ActionDirect,
				CIDRs:  []string{"192.168.0.0/16", "10.0.0.0/8"},
			},
		},
	}
	cfg.ApplyDefaults()

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. L4 check on api.example.com MUST NOT trigger path-scoped block rule
	d := eng.Match(MatchContext{Domain: "api.example.com", Port: 443, Protocol: "https"})
	if d.Action != config.ActionProxy || d.ProxyID != "main" {
		t.Fatalf("L4 match expected default proxy main, got %+v", d)
	}

	// 2. Selective MITM & QUIC drop MUST activate for api.example.com, NOT for other.com or excluded bank.com
	if !eng.ShouldMITM(MatchContext{Domain: "api.example.com", Port: 443}) {
		t.Fatalf("expected ShouldMITM=true for api.example.com")
	}
	if !eng.ShouldDropQUIC(MatchContext{Domain: "api.example.com", Port: 443}) {
		t.Fatalf("expected ShouldDropQUIC=true for api.example.com:443")
	}
	if eng.ShouldMITM(MatchContext{Domain: "other.com", Port: 443}) {
		t.Fatalf("expected ShouldMITM=false for other.com")
	}
	if eng.ShouldMITM(MatchContext{Domain: "pay.bank.com", Port: 443}) {
		t.Fatalf("expected ShouldMITM=false for excluded bank.com")
	}

	// 3. L7 URL Path rules
	d1 := eng.Match(MatchContext{Domain: "api.example.com", Port: 443, Protocol: "https", URLPath: "/v1/ads/banner.js?x=1", Method: "GET"})
	if d1.Action != config.ActionBlock || d1.RuleID != "block-ads-path" || d1.BlockStatus != 403 {
		t.Fatalf("expected block-ads-path, got %+v", d1)
	}

	d2 := eng.Match(MatchContext{Domain: "api.example.com", Port: 443, Protocol: "https", URLPath: "/v1/media/video1", Method: "GET"})
	if d2.Action != config.ActionDirect || d2.RuleID != "direct-media-path" {
		t.Fatalf("expected direct-media-path, got %+v", d2)
	}

	d3 := eng.Match(MatchContext{Domain: "api.example.com", Port: 443, Protocol: "https", URLPath: "/cdn/12345.mp4", Method: "GET"})
	if d3.Action != config.ActionDirect || d3.RuleID != "direct-media-path" {
		t.Fatalf("expected regex direct-media-path, got %+v", d3)
	}

	d4 := eng.Match(MatchContext{Domain: "api.example.com", Port: 443, Protocol: "https", URLPath: "/v1/login", Method: "POST"})
	if d4.Action != config.ActionProxy || d4.ProxyID != "alt" || d4.RuleID != "proxy-alt-post" {
		t.Fatalf("expected proxy-alt-post, got %+v", d4)
	}

	// 4. DNS blocking safety: tracker.bad blocked at DNS, api.example.com NOT blocked at DNS
	if blocked, ruleID := eng.ShouldBlockDomainAtDNS("sub.tracker.bad"); !blocked || ruleID != "block-tracker-domain" {
		t.Fatalf("expected sub.tracker.bad blocked at DNS, got blocked=%v rule=%q", blocked, ruleID)
	}
	if blocked, _ := eng.ShouldBlockDomainAtDNS("api.example.com"); blocked {
		t.Fatalf("api.example.com must NOT be blocked at DNS (only specific paths blocked)")
	}

	// 5. CIDR match
	d5 := eng.Match(MatchContext{IP: netip.MustParseAddr("192.168.1.50"), Port: 80, Protocol: "tcp"})
	if d5.Action != config.ActionDirect || d5.RuleID != "direct-lan" {
		t.Fatalf("expected direct-lan, got %+v", d5)
	}

	// 6. Pinning auto-bypass
	eng.MarkPinningBypass("api.example.com")
	if eng.ShouldMITM(MatchContext{Domain: "api.example.com", Port: 443}) {
		t.Fatalf("expected MITM bypassed after MarkPinningBypass")
	}
}

func TestRuleEngineConcurrentHotReload(t *testing.T) {
	cfg := &config.Config{
		DefaultAction:  config.ActionProxy,
		DefaultProxyID: "p1",
	}
	cfg.ApplyDefaults()
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = eng.Match(MatchContext{Domain: "a.com", Port: 443, Protocol: "https", URLPath: "/x"})
				_ = eng.ShouldMITM(MatchContext{Domain: "a.com", Port: 443})
			}
		}()
	}
	for i := 0; i < 20; i++ {
		rules := []config.RuleConfig{
			{ID: "r1", Action: config.ActionDirect, Domains: []string{"a.com"}, URLPaths: []string{"/x"}},
		}
		if err := eng.Reload(rules, config.MITMConfig{Enabled: true}, config.ActionProxy, "p1"); err != nil {
			t.Fatalf("reload failed: %v", err)
		}
	}
	wg.Wait()

	// Invalid reload must fail without corrupting active state
	bad := []config.RuleConfig{{ID: "bad", Action: config.ActionBlock, DomainRegex: []string{"[unclosed"}}}
	if err := eng.Reload(bad, config.MITMConfig{Enabled: true}, config.ActionProxy, "p1"); err == nil {
		t.Fatalf("expected error on bad regex reload")
	}
	d := eng.Match(MatchContext{Domain: "a.com", Port: 443, Protocol: "https", URLPath: "/x"})
	if d.Action != config.ActionDirect {
		t.Fatalf("expected previous good state preserved after failed reload, got %+v", d)
	}
}
