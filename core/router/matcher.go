package router

import (
	"fmt"
	"net/netip"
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
