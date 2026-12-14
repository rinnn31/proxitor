package router

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"

	"proxitor/core/config"
)

// MatchContext carries all known attributes for a connection.
type MatchContext struct {
	AppPackage string
	AppUID     int
	Domain     string
	IP         netip.Addr
	Port       uint16
	Protocol   string // "tcp", "udp", "http", "https"
}

// Decision is the output of Rule Engine evaluation.
type Decision struct {
	Action  config.Action
	ProxyID string
	RuleID  string
	Matched bool
}

type compiledRule struct {
	id      string
	action  config.Action
	proxyID string

	apps         map[string]struct{}
	domains      map[string]struct{}
	domainSuffix []string
	domainRegex  []*regexp.Regexp
	cidrs        []netip.Prefix
	ports        []portRange
	protocols    map[string]struct{}
}

func compileRule(rc config.RuleConfig) (*compiledRule, error) {
	cr := &compiledRule{
		id:      rc.ID,
		action:  rc.Action,
		proxyID: rc.ProxyID,
	}

	if len(rc.Apps) > 0 {
		cr.apps = make(map[string]struct{}, len(rc.Apps))
		for _, a := range rc.Apps {
			a = strings.TrimSpace(a)
			if a != "" {
				cr.apps[a] = struct{}{}
			}
		}
	}
	if len(rc.Domains) > 0 {
		cr.domains = make(map[string]struct{}, len(rc.Domains))
		for _, d := range rc.Domains {
			if nd := normalizeDomain(d); nd != "" {
				cr.domains[nd] = struct{}{}
			}
		}
	}
	for _, s := range rc.DomainSuffix {
		if ns := normalizeSuffix(s); ns != "" {
			cr.domainSuffix = append(cr.domainSuffix, ns)
		}
	}
	for _, expr := range rc.DomainRegex {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("rule %q invalid domain_regex %q: %w", rc.ID, expr, err)
		}
		cr.domainRegex = append(cr.domainRegex, re)
	}
	for _, c := range rc.CIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, fmt.Errorf("rule %q invalid cidr %q: %w", rc.ID, c, err)
		}
		cr.cidrs = append(cr.cidrs, pfx)
	}
	for _, p := range rc.Ports {
		pr, err := parsePortSpec(p)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", rc.ID, err)
		}
		cr.ports = append(cr.ports, pr)
	}
	if len(rc.Protocols) > 0 {
		cr.protocols = make(map[string]struct{}, len(rc.Protocols))
		for _, proto := range rc.Protocols {
			proto = strings.ToLower(strings.TrimSpace(proto))
			if proto != "" {
				cr.protocols[proto] = struct{}{}
			}
		}
	}

	return cr, nil
}

func (r *compiledRule) hasDomainFilter() bool {
	return len(r.domains) > 0 || len(r.domainSuffix) > 0 || len(r.domainRegex) > 0
}

func (r *compiledRule) matchDomain(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	if _, ok := r.domains[d]; ok {
		return true
	}
	for _, s := range r.domainSuffix {
		if matchDomainSuffix(d, s) {
			return true
		}
	}
	for _, re := range r.domainRegex {
		if re.MatchString(d) {
			return true
		}
	}
	return false
}

func (r *compiledRule) matchL4(ctx MatchContext, ignoreProtocol bool) bool {
	if len(r.apps) > 0 {
		if _, ok := r.apps[ctx.AppPackage]; !ok {
			return false
		}
	}
	if r.hasDomainFilter() && !r.matchDomain(ctx.Domain) {
		return false
	}
	if len(r.cidrs) > 0 && !matchAnyCIDR(r.cidrs, ctx.IP) {
		return false
	}
	if len(r.ports) > 0 {
		matchedPort := false
		for _, pr := range r.ports {
			if pr.contains(ctx.Port) {
				matchedPort = true
				break
			}
		}
		if !matchedPort {
			return false
		}
	}
	if !ignoreProtocol && len(r.protocols) > 0 {
		if _, ok := r.protocols[strings.ToLower(ctx.Protocol)]; !ok {
			return false
		}
	}
	return true
}

func (r *compiledRule) match(ctx MatchContext) bool {
	return r.matchL4(ctx, false)
}

type compiledState struct {
	rules          []*compiledRule
	defaultAction  config.Action
	defaultProxyID string
}

// Engine is a lock-free, hot-reloadable rule engine.
type Engine struct {
	state atomic.Pointer[compiledState]
}

// NewEngine compiles the initial ruleset.
func NewEngine(cfg *config.Config) (*Engine, error) {
	e := &Engine{}
	if err := e.Reload(cfg.Rules, cfg.DefaultAction, cfg.DefaultProxyID); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload atomically replaces the active compiled ruleset without interrupting traffic.
func (e *Engine) Reload(rules []config.RuleConfig, defaultAction config.Action, defaultProxyID string) error {
	if defaultAction == "" {
		defaultAction = config.ActionProxy
	}
	st := &compiledState{
		defaultAction:  defaultAction,
		defaultProxyID: defaultProxyID,
	}

	for _, rc := range rules {
		if !rc.IsEnabled() {
			continue
		}
		cr, err := compileRule(rc)
		if err != nil {
			return err
		}
		st.rules = append(st.rules, cr)
	}
	e.state.Store(st)
	return nil
}

// Match evaluates the ruleset top-to-bottom and returns the first matching Decision,
// falling back to default_action / default_proxy_id if no rule matches.
func (e *Engine) Match(ctx MatchContext) Decision {
	st := e.state.Load()
	for _, r := range st.rules {
		if r.match(ctx) {
			proxyID := r.proxyID
			if r.action == config.ActionProxy && proxyID == "" {
				proxyID = st.defaultProxyID
			}
			return Decision{
				Action:  r.action,
				ProxyID: proxyID,
				RuleID:  r.id,
				Matched: true,
			}
		}
	}
	proxyID := ""
	if st.defaultAction == config.ActionProxy {
		proxyID = st.defaultProxyID
	}
	return Decision{
		Action:  st.defaultAction,
		ProxyID: proxyID,
		Matched: false,
	}
}

// ShouldBlockDomainAtDNS reports whether a domain can be safely blocked with NXDOMAIN
// right at DNS query time. It returns false if any higher-priority rule allows/matches
// the domain or if the block rule is scoped to specific ports/apps.
func (e *Engine) ShouldBlockDomainAtDNS(domain string) (bool, string) {
	d := normalizeDomain(domain)
	if d == "" {
		return false, ""
	}
	st := e.state.Load()
	for _, r := range st.rules {
		if !r.hasDomainFilter() {
			continue
		}
		if !r.matchDomain(d) {
			continue
		}
		if len(r.apps) > 0 || len(r.ports) > 0 || len(r.cidrs) > 0 || len(r.protocols) > 0 {
			return false, ""
		}
		return r.action == config.ActionBlock, r.id
	}
	return false, ""
}
