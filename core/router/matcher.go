package router

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type portRange struct {
	min uint16
	max uint16
}

func parsePortSpec(spec string) (portRange, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return portRange{}, fmt.Errorf("empty port spec")
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		lo, err := strconv.ParseUint(strings.TrimSpace(s[:idx]), 10, 16)
		if err != nil || lo == 0 {
			return portRange{}, fmt.Errorf("invalid port range start %q", spec)
		}
		hi, err := strconv.ParseUint(strings.TrimSpace(s[idx+1:]), 10, 16)
		if err != nil || hi == 0 || hi < lo {
			return portRange{}, fmt.Errorf("invalid port range end %q", spec)
		}
		return portRange{min: uint16(lo), max: uint16(hi)}, nil
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return portRange{}, fmt.Errorf("invalid port %q", spec)
	}
	return portRange{min: uint16(p), max: uint16(p)}, nil
}

func (pr portRange) contains(p uint16) bool {
	return p >= pr.min && p <= pr.max
}

// normalizeDomain lowercases and trims whitespace and trailing DNS dots.
func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	return d
}

// normalizeSuffix accepts "example.com", ".example.com", or "*.example.com".
func normalizeSuffix(s string) string {
	s = normalizeDomain(s)
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	return s
}

func matchDomainSuffix(domain, suffix string) bool {
	if domain == "" || suffix == "" {
		return false
	}
	if domain == suffix {
		return true
	}
	return len(domain) > len(suffix) &&
		strings.HasSuffix(domain, suffix) &&
		domain[len(domain)-len(suffix)-1] == '.'
}

// pathMatcher supports prefix ("/api/"), exact-or-subpath ("/login"),
// glob ("/ads/*.js"), and regex ("regex:^/v[0-9]+/track").
type pathMatcher struct {
	raw        string
	hasQuery   bool
	isPrefix   bool
	isExactSub bool
	re         *regexp.Regexp
}

func compilePathMatcher(pattern string) (pathMatcher, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return pathMatcher{}, fmt.Errorf("empty url_path pattern")
	}
	if strings.HasPrefix(p, "regex:") {
		expr := strings.TrimPrefix(p, "regex:")
		re, err := regexp.Compile(expr)
		if err != nil {
			return pathMatcher{}, fmt.Errorf("invalid url_path regex %q: %w", pattern, err)
		}
		return pathMatcher{raw: pattern, hasQuery: true, re: re}, nil
	}
	hasQuery := strings.Contains(p, "?")
	if strings.Contains(p, "*") {
		re, err := globToRegex(p)
		if err != nil {
			return pathMatcher{}, fmt.Errorf("invalid url_path glob %q: %w", pattern, err)
		}
		return pathMatcher{raw: p, hasQuery: hasQuery, re: re}, nil
	}
	if strings.HasSuffix(p, "/") {
		return pathMatcher{raw: p, hasQuery: hasQuery, isPrefix: true}, nil
	}
	return pathMatcher{raw: p, hasQuery: hasQuery, isExactSub: true}, nil
}

func (m pathMatcher) match(rawURLPath string) bool {
	if rawURLPath == "" {
		return false
	}
	target := rawURLPath
	if !m.hasQuery {
		if q := strings.IndexByte(target, '?'); q >= 0 {
			target = target[:q]
		}
	}
	if m.re != nil {
		return m.re.MatchString(target)
	}
	if m.isPrefix {
		return strings.HasPrefix(target, m.raw)
	}
	if m.isExactSub {
		return target == m.raw || strings.HasPrefix(target, m.raw+"/")
	}
	return target == m.raw
}

func globToRegex(glob string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(glob); i++ {
		switch glob[i] {
		case '*':
			b.WriteString(".*")
		default:
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}

type domainPattern struct {
	exact  map[string]struct{}
	suffix []string
	regex  []*regexp.Regexp
}

func compileDomainPatterns(domains []string) domainPattern {
	dp := domainPattern{exact: make(map[string]struct{})}
	for _, raw := range domains {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "regex:") {
			if re, err := regexp.Compile(strings.TrimPrefix(s, "regex:")); err == nil {
				dp.regex = append(dp.regex, re)
			}
			continue
		}
		if strings.HasPrefix(s, "*.") || strings.HasPrefix(s, ".") {
			dp.suffix = append(dp.suffix, normalizeSuffix(s))
			continue
		}
		dp.exact[normalizeDomain(s)] = struct{}{}
	}
	return dp
}

func (dp domainPattern) match(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	if _, ok := dp.exact[d]; ok {
		return true
	}
	for _, s := range dp.suffix {
		if matchDomainSuffix(d, s) {
			return true
		}
	}
	for _, re := range dp.regex {
		if re.MatchString(d) {
			return true
		}
	}
	return false
}

func matchAnyCIDR(cidrs []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	for _, c := range cidrs {
		if c.Contains(u) {
			return true
		}
	}
	return false
}
