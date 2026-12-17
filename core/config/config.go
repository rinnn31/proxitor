package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ProxyType enumerates all supported upstream proxy protocols.
type ProxyType string

const (
	ProxyDirect  ProxyType = "direct"
	ProxyHTTP    ProxyType = "http"
	ProxyHTTPS   ProxyType = "https"
	ProxySOCKS4  ProxyType = "socks4"
	ProxySOCKS4a ProxyType = "socks4a"
	ProxySOCKS5  ProxyType = "socks5"
)

// UDPPolicy controls how UDP traffic behaves when an upstream proxy protocol
// does not natively support UDP (e.g., HTTP, HTTPS, SOCKS4, SOCKS4a).
type UDPPolicy string

const (
	UDPPolicyBlock  UDPPolicy = "block"
	UDPPolicyDirect UDPPolicy = "direct"
)

// Action defines the routing decision for a matched connection or HTTP request.
type Action string

const (
	ActionProxy  Action = "proxy"
	ActionDirect Action = "direct"
	ActionBlock  Action = "block"
)

// Config is the complete JSON configuration passed from Android (or tests) into the core engine.
type Config struct {
	MTU            uint32        `json:"mtu"`
	DefaultAction  Action        `json:"default_action"`
	DefaultProxyID string        `json:"default_proxy_id"`
	Proxies        []ProxyConfig `json:"proxies"`
	DNS            DNSConfig     `json:"dns"`
	MITM           MITMConfig    `json:"mitm"`
	Rules          []RuleConfig  `json:"rules"`
}

// ProxyConfig defines a single upstream proxy endpoint.
type ProxyConfig struct {
	ID                 string    `json:"id"`
	Type               ProxyType `json:"type"`
	Host               string    `json:"host"`
	Port               uint16    `json:"port"`
	Username           string    `json:"username,omitempty"`
	Password           string    `json:"password,omitempty"`
	SNI                string    `json:"sni,omitempty"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify,omitempty"`
	CustomCAPEM        string    `json:"custom_ca_pem,omitempty"`
	UDPPolicy          UDPPolicy `json:"udp_policy,omitempty"` // fallback for non-UDP proxies; default "block"
	DialTimeoutMs      int       `json:"dial_timeout_ms,omitempty"`
	UDPIdleTimeoutSec  int       `json:"udp_idle_timeout_sec,omitempty"`
}

// DNSConfig configures DNS interception, FakeIP pool, and protected upstream resolution.
type DNSConfig struct {
	Enabled         bool     `json:"enabled"`
	FakeIPEnabled   bool     `json:"fake_ip_enabled"`
	FakeIPCIDR      string   `json:"fake_ip_cidr,omitempty"`      // default "198.18.0.0/15"
	FakeIPBypass    []string `json:"fake_ip_bypass,omitempty"`    // domain suffixes bypassing FakeIP
	UpstreamServers []string `json:"upstream_servers,omitempty"`  // e.g. ["1.1.1.1:53", "8.8.8.8:53"]
	QueryTimeoutMs  int      `json:"query_timeout_ms,omitempty"`
}

// MITMConfig controls Selective (or optional Global) TLS MITM for HTTPS URL/Path filtering.
type MITMConfig struct {
	Enabled                 bool     `json:"enabled"`
	GlobalMode              bool     `json:"global_mode,omitempty"`
	CADir                   string   `json:"ca_dir,omitempty"`
	CACertPEM               string   `json:"ca_cert_pem,omitempty"`
	CAKeyPEM                string   `json:"ca_key_pem,omitempty"`
	IncludeDomains          []string `json:"include_domains,omitempty"`
	ExcludeDomains          []string `json:"exclude_domains,omitempty"`
	DropQUICOnMITM          bool     `json:"drop_quic_on_mitm"`
	AutoBypassPinningErrors bool     `json:"auto_bypass_pinning_errors"`
	InsecureUpstream        bool     `json:"insecure_upstream,omitempty"`
	MaxCertCacheSize        int      `json:"max_cert_cache_size,omitempty"`
}

// RuleConfig defines a single traffic routing rule evaluated top-to-bottom.
// All specified match fields within a rule are AND-combined.
type RuleConfig struct {
	ID            string   `json:"id"`
	Enabled       *bool    `json:"enabled,omitempty"` // nil treated as true
	Action        Action   `json:"action"`            // proxy | direct | block
	ProxyID       string   `json:"proxy_id,omitempty"`
	BlockStatus   int      `json:"block_status,omitempty"` // HTTP status (e.g. 403) when blocking L7
	Apps          []string `json:"apps,omitempty"`         // package names
	Domains       []string `json:"domains,omitempty"`      // exact domain
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	CIDRs         []string `json:"cidrs,omitempty"`
	Ports         []string `json:"ports,omitempty"`     // "443" or "8000-9000"
	Protocols     []string `json:"protocols,omitempty"` // tcp, udp, http, https
	URLPaths      []string `json:"url_paths,omitempty"` // prefix "/api/", glob "/ads/*", or "regex:^/v[0-9]+"
	Methods       []string `json:"methods,omitempty"`   // GET, POST, ...
}

// IsEnabled returns true unless Enabled is explicitly set to false.
func (r RuleConfig) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// ParseJSON unmarshals, applies defaults, and validates a Config JSON payload.
func ParseJSON(data []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config json: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults populates safe production defaults for omitted fields.
func (c *Config) ApplyDefaults() {
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.DefaultAction == "" {
		c.DefaultAction = ActionProxy
	}
	if c.DefaultProxyID == "" && len(c.Proxies) > 0 {
		c.DefaultProxyID = c.Proxies[0].ID
	}
	for i := range c.Proxies {
		p := &c.Proxies[i]
		p.Type = ProxyType(strings.ToLower(strings.TrimSpace(string(p.Type))))
		if p.ID == "" {
			p.ID = fmt.Sprintf("proxy-%d", i+1)
		}
		if p.UDPPolicy == "" {
			p.UDPPolicy = UDPPolicyBlock
		}
		if p.DialTimeoutMs <= 0 {
			p.DialTimeoutMs = 10000
		}
		if p.UDPIdleTimeoutSec <= 0 {
			p.UDPIdleTimeoutSec = 60
		}
	}
	if c.DNS.FakeIPCIDR == "" {
		c.DNS.FakeIPCIDR = "198.18.0.0/15"
	}
	if len(c.DNS.UpstreamServers) == 0 {
		c.DNS.UpstreamServers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if c.DNS.QueryTimeoutMs <= 0 {
		c.DNS.QueryTimeoutMs = 4000
	}
	if c.MITM.MaxCertCacheSize <= 0 {
		c.MITM.MaxCertCacheSize = 256
	}
	for i := range c.Rules {
		if c.Rules[i].ID == "" {
			c.Rules[i].ID = fmt.Sprintf("rule-%d", i+1)
		}
		c.Rules[i].Action = Action(strings.ToLower(strings.TrimSpace(string(c.Rules[i].Action))))
		if c.Rules[i].Action == ActionBlock && c.Rules[i].BlockStatus == 0 {
			c.Rules[i].BlockStatus = 403
		}
	}
}

// Validate verifies configuration invariants before engine startup.
func (c *Config) Validate() error {
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("invalid mtu: %d", c.MTU)
	}
	switch c.DefaultAction {
	case ActionProxy, ActionDirect, ActionBlock:
	default:
		return fmt.Errorf("invalid default_action: %q", c.DefaultAction)
	}

	proxyIDs := make(map[string]struct{}, len(c.Proxies))
	for _, p := range c.Proxies {
		if p.ID == "" {
			return errors.New("proxy id cannot be empty")
		}
		if _, dup := proxyIDs[p.ID]; dup {
			return fmt.Errorf("duplicate proxy id: %q", p.ID)
		}
		proxyIDs[p.ID] = struct{}{}

		switch p.Type {
		case ProxyDirect:
		case ProxyHTTP, ProxyHTTPS, ProxySOCKS4, ProxySOCKS4a, ProxySOCKS5:
			if strings.TrimSpace(p.Host) == "" {
				return fmt.Errorf("proxy %q missing host", p.ID)
			}
			if p.Port == 0 {
				return fmt.Errorf("proxy %q missing port", p.ID)
			}
		default:
			return fmt.Errorf("proxy %q unsupported type: %q", p.ID, p.Type)
		}

		switch p.UDPPolicy {
		case UDPPolicyBlock, UDPPolicyDirect:
		default:
			return fmt.Errorf("proxy %q invalid udp_policy: %q", p.ID, p.UDPPolicy)
		}
	}

	if c.DefaultAction == ActionProxy && len(c.Proxies) > 0 {
		if _, ok := proxyIDs[c.DefaultProxyID]; !ok {
			return fmt.Errorf("default_proxy_id %q not found in proxies", c.DefaultProxyID)
		}
	}

	if c.DNS.FakeIPEnabled {
		pfx, err := netip.ParsePrefix(c.DNS.FakeIPCIDR)
		if err != nil {
			return fmt.Errorf("invalid dns.fake_ip_cidr %q: %w", c.DNS.FakeIPCIDR, err)
		}
		if !pfx.Addr().Is4() {
			return fmt.Errorf("dns.fake_ip_cidr must be IPv4, got %q", c.DNS.FakeIPCIDR)
		}
	}

	for _, r := range c.Rules {
		switch r.Action {
		case ActionProxy, ActionDirect, ActionBlock:
		default:
			return fmt.Errorf("rule %q invalid action: %q", r.ID, r.Action)
		}
		if r.Action == ActionProxy && r.ProxyID != "" {
			if _, ok := proxyIDs[r.ProxyID]; !ok {
				return fmt.Errorf("rule %q references unknown proxy_id %q", r.ID, r.ProxyID)
			}
		}
		for _, cidr := range r.CIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("rule %q invalid cidr %q: %w", r.ID, cidr, err)
			}
		}
	}
	return nil
}
