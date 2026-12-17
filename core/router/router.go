package router

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"proxitor/core/config"
)

// MatchContext carries all known attributes for a connection or HTTP request.
type MatchContext struct {
	AppPackage string
	AppUID     int
	Domain     string
	IP         netip.Addr
	Port       uint16
	Protocol   string // "tcp", "udp", "http", "https"
	URLPath    string // "/path?query" (empty at L4)
	Method     string // "GET", "POST", ... (empty at L4)
}

// Decision is the output of Rule Engine evaluation.
type Decision struct {
	Action      config.Action
	ProxyID     string
	RuleID      string
	BlockStatus int
	Matched     bool
}

type compiledRule struct {
	id          string
	action      config.Action
	proxyID     string
	blockStatus int

	apps         map[string]struct{}
	domains      map[string]struct{}
	domainSuffix []string
	domainRegex  []*regexp.Regexp
	cidrs        []netip.Prefix
	ports        []portRange
	protocols    map[string]struct{}
	urlPaths     []pathMatcher
	methods      map[string]struct{}

	isL7 bool // true when url_paths or methods are specified
}

func compileRule(rc config.RuleConfig) (*compiledRule, error) {
	cr := &compiledRule{
		id:          rc.ID,
		action:      rc.Action,
		proxyID:     rc.ProxyID,
		blockStatus: rc.BlockStatus,
	}
	if cr.action == config.ActionBlock && cr.blockStatus == 0 {
		cr.blockStatus = 403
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
	for _, up := range rc.URLPaths {
		pm, err := compilePathMatcher(up)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", rc.ID, err)
		}
		cr.urlPaths = append(cr.urlPaths, pm)
	}
	if len(rc.Methods) > 0 {
		cr.methods = make(map[string]struct{}, len(rc.Methods))
		for _, m := range rc.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m != "" {
				cr.methods[m] = struct{}{}
			}
		}
	}

	cr.isL7 = len(cr.urlPaths) > 0 || len(cr.methods) > 0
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
	if !r.matchL4(ctx, false) {
		return false
	}
	if len(r.urlPaths) > 0 {
		if ctx.URLPath == "" {
			return false
		}
		matchedPath := false
		for _, pm := range r.urlPaths {
			if pm.match(ctx.URLPath) {
				matchedPath = true
				break
			}
		}
		if !matchedPath {
			return false
		}
	}
	if len(r.methods) > 0 {
		if ctx.Method == "" {
			return false
		}
		if _, ok := r.methods[strings.ToUpper(ctx.Method)]; !ok {
			return false
		}
	}
	return true
}

// couldMatchL7Target checks whether an L7 rule could match inside a TLS connection to ctx
// (ignoring URLPath/Method/Protocol since those aren't known until after TLS decryption).
func (r *compiledRule) couldMatchL7Target(ctx MatchContext) bool {
	if !r.isL7 {
		return false
	}
	// If rule explicitly limits protocol to only plaintext http or udp, no need to MITM TLS.
	if len(r.protocols) > 0 {
		_, hasHTTPS := r.protocols["https"]
		_, hasTCP := r.protocols["tcp"]
		if !hasHTTPS && !hasTCP {
			return false
		}
	}
	return r.matchL4(ctx, true)
}

type compiledState struct {
	rules          []*compiledRule
	l7Rules        []*compiledRule
	defaultAction  config.Action
	defaultProxyID string

	mitmEnabled      bool
	mitmGlobal       bool
	dropQUICOnMITM   bool
	autoBypassPin    bool
	mitmIncludeDoms  domainPattern
	mitmExcludeDoms  domainPattern
}

// Engine is a lock-free, hot-reloadable rule engine.
type Engine struct {
	state atomic.Pointer[compiledState]

	bypassMu      sync.RWMutex
	pinningBypass map[string]struct{}
}

// NewEngine compiles the initial ruleset and MITM configuration.
func NewEngine(cfg *config.Config) (*Engine, error) {
	e := &Engine{
		pinningBypass: make(map[string]struct{}),
	}
	if err := e.Reload(cfg.Rules, cfg.MITM, cfg.DefaultAction, cfg.DefaultProxyID); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload atomically replaces the active compiled ruleset without interrupting traffic.
func (e *Engine) Reload(rules []config.RuleConfig, mitmCfg config.MITMConfig, defaultAction config.Action, defaultProxyID string) error {
	if defaultAction == "" {
		defaultAction = config.ActionProxy
	}
	st := &compiledState{
		defaultAction:   defaultAction,
		defaultProxyID:  defaultProxyID,
		mitmEnabled:     mitmCfg.Enabled,
		mitmGlobal:      mitmCfg.GlobalMode,
		dropQUICOnMITM:  mitmCfg.DropQUICOnMITM,
		autoBypassPin:   mitmCfg.AutoBypassPinningErrors,
		mitmIncludeDoms: compileDomainPatterns(mitmCfg.IncludeDomains),
		mitmExcludeDoms: compileDomainPatterns(mitmCfg.ExcludeDomains),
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
		if cr.isL7 {
			st.l7Rules = append(st.l7Rules, cr)
		}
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
				Action:      r.action,
				ProxyID:     proxyID,
				RuleID:      r.id,
				BlockStatus: r.blockStatus,
				Matched:     true,
			}
		}
	}
	proxyID := ""
	if st.defaultAction == config.ActionProxy {
		proxyID = st.defaultProxyID
	}
	return Decision{
		Action:      st.defaultAction,
		ProxyID:     proxyID,
		BlockStatus: 403,
		Matched:     false,
	}
}

// ShouldBlockDomainAtDNS reports whether a domain can be safely blocked with NXDOMAIN
// right at DNS query time. It returns false if any higher-priority rule allows/matches
// the domain or if the block rule is scoped to specific URL paths/ports/apps.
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
		// If a rule is scoped by L7 (URLPath/Method), App, Port, CIDR, or specific protocol,
		// we CANNOT decide at DNS time because other paths/ports/apps on the same domain may be allowed.
		if r.isL7 || len(r.apps) > 0 || len(r.ports) > 0 || len(r.cidrs) > 0 || len(r.protocols) > 0 {
			return false, ""
		}
		return r.action == config.ActionBlock, r.id
	}
	return false, ""
}

// ShouldMITM reports whether an HTTPS connection matching ctx should undergo Selective TLS MITM.
func (e *Engine) ShouldMITM(ctx MatchContext) bool {
	st := e.state.Load()
	if !st.mitmEnabled {
		return false
	}
	dom := normalizeDomain(ctx.Domain)
	if dom != "" {
		if st.mitmExcludeDoms.match(dom) {
			return false
		}
		if e.isPinningBypassed(dom) {
			return false
		}
	}
	if st.mitmGlobal {
		return true
	}
	if dom != "" && st.mitmIncludeDoms.match(dom) {
		return true
	}
	for _, r := range st.l7Rules {
		if r.couldMatchL7Target(ctx) {
			return true
		}
	}
	return false
}

// ShouldDropQUIC returns true when UDP/443 (QUIC/HTTP3) to ctx should be dropped
// so clients fall back cleanly to HTTP/2 or HTTP/1.1 over TCP for MITM URL-path filtering.
func (e *Engine) ShouldDropQUIC(ctx MatchContext) bool {
	st := e.state.Load()
	if !st.mitmEnabled || !st.dropQUICOnMITM {
		return false
	}
	if ctx.Port != 443 {
		return false
	}
	return e.ShouldMITM(ctx)
}

// MarkPinningBypass temporarily bypasses MITM for a domain whose client rejected the MITM cert.
func (e *Engine) MarkPinningBypass(domain string) bool {
	st := e.state.Load()
	if !st.autoBypassPin {
		return false
	}
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	e.bypassMu.Lock()
	e.pinningBypass[d] = struct{}{}
	e.bypassMu.Unlock()
	return true
}

// ClearPinningBypass resets the runtime pinning bypass cache.
func (e *Engine) ClearPinningBypass() {
	e.bypassMu.Lock()
	clear(e.pinningBypass)
	e.bypassMu.Unlock()
}

func (e *Engine) isPinningBypassed(domain string) bool {
	e.bypassMu.RLock()
	_, ok := e.pinningBypass[domain]
	e.bypassMu.RUnlock()
	return ok
}
