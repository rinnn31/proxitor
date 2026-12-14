package router

import (
	"net/netip"
	"sync"
	"testing"

	"proxitor/core/config"
)

func TestRuleEngineL4PriorityAndDNSBlocking(t *testing.T) {
	cfg := &config.Config{
		DefaultAction:  config.ActionProxy,
		DefaultProxyID: "main",
		Rules: []config.RuleConfig{
			{
				ID:           "block-tracker-domain",
				Action:       config.ActionBlock,
				DomainSuffix: []string{"tracker.bad"},
			},
			{
				ID:      "proxy-alt-port",
				Action:  config.ActionProxy,
				ProxyID: "alt",
				Domains: []string{"api.example.com"},
				Ports:   []string{"8000-9000"},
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

	// Default proxy fallback
	d := eng.Match(MatchContext{Domain: "api.example.com", Port: 443, Protocol: "https"})
	if d.Action != config.ActionProxy || d.ProxyID != "main" {
		t.Fatalf("L4 match expected default proxy main, got %+v", d)
	}

	// Port range match
	dPort := eng.Match(MatchContext{Domain: "api.example.com", Port: 8443, Protocol: "tcp"})
	if dPort.Action != config.ActionProxy || dPort.ProxyID != "alt" || dPort.RuleID != "proxy-alt-port" {
		t.Fatalf("expected proxy-alt-port, got %+v", dPort)
	}

	// DNS blocking
	if blocked, ruleID := eng.ShouldBlockDomainAtDNS("sub.tracker.bad"); !blocked || ruleID != "block-tracker-domain" {
		t.Fatalf("expected sub.tracker.bad blocked at DNS, got blocked=%v rule=%q", blocked, ruleID)
	}

	// CIDR match
	d5 := eng.Match(MatchContext{IP: netip.MustParseAddr("192.168.1.50"), Port: 80, Protocol: "tcp"})
	if d5.Action != config.ActionDirect || d5.RuleID != "direct-lan" {
		t.Fatalf("expected direct-lan, got %+v", d5)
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
				_ = eng.Match(MatchContext{Domain: "a.com", Port: 443, Protocol: "https"})
			}
		}()
	}
	for i := 0; i < 20; i++ {
		rules := []config.RuleConfig{
			{ID: "r1", Action: config.ActionDirect, Domains: []string{"a.com"}},
		}
		if err := eng.Reload(rules, config.ActionProxy, "p1"); err != nil {
			t.Fatalf("reload failed: %v", err)
		}
	}
	wg.Wait()

	// Invalid reload must fail without corrupting active state
	bad := []config.RuleConfig{{ID: "bad", Action: config.ActionBlock, DomainRegex: []string{"[unclosed"}}}
	if err := eng.Reload(bad, config.ActionProxy, "p1"); err == nil {
		t.Fatalf("expected error on bad regex reload")
	}
	d := eng.Match(MatchContext{Domain: "a.com", Port: 443, Protocol: "https"})
	if d.Action != config.ActionDirect {
		t.Fatalf("expected previous good state preserved after failed reload, got %+v", d)
	}
}
