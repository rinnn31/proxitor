package engine

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxitor/core/config"
	"proxitor/core/dns"
	"proxitor/core/outbound"
	"proxitor/core/platform"
)

// ProbeRequest specifies the configuration context for a network & leak check.
type ProbeRequest struct {
	VPNRunning    bool                `json:"vpn_running"`
	Proxy         *config.ProxyConfig `json:"proxy,omitempty"`
	DefaultAction string              `json:"default_action"`
	DNS           config.DNSConfig    `json:"dns"`
}

// IPProbeInfo holds the result of an IPv4 or IPv6 connectivity probe.
type IPProbeInfo struct {
	IP        string `json:"ip,omitempty"`
	Country   string `json:"country,omitempty"`
	ISP       string `json:"isp,omitempty"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
}

// DNSLeakInfo holds DNS resolver detection and leak verdict details.
type DNSLeakInfo struct {
	Status        string `json:"status"` // safe | leaked | warning | direct | disconnected | unknown
	Summary       string `json:"summary"`
	DNSServerIP   string `json:"dns_server_ip,omitempty"`
	DNSGeo        string `json:"dns_geo,omitempty"`
	EDNSIP        string `json:"edns_ip,omitempty"`
	EDNSGeo       string `json:"edns_geo,omitempty"`
	DirectDNSIP   string `json:"direct_dns_ip,omitempty"`
	DirectDNSGeo  string `json:"direct_dns_geo,omitempty"`
	FakeIPEnabled bool   `json:"fake_ip_enabled"`
}

// ProbeResult is the full JSON payload returned by ProbeNetwork / ProxitorProbeNetwork.
type ProbeResult struct {
	OK          bool        `json:"ok"`
	DirectIPv4  IPProbeInfo `json:"direct_ipv4"`
	DirectIPv6  IPProbeInfo `json:"direct_ipv6"`
	ProxyIPv4   IPProbeInfo `json:"proxy_ipv4"`
	ProxyIPv6   IPProbeInfo `json:"proxy_ipv6"`
	DNSLeak     DNSLeakInfo `json:"dns_leak"`
	CheckedAtMs int64       `json:"checked_at_ms"`
	Error       string      `json:"error,omitempty"`
}

type ipEndpoint struct {
	url    string
	format string // ipsb | ipleak | cftrace | ipify | plain
}

var defaultIPv4Endpoints = []ipEndpoint{
	{url: "https://api-ipv4.ip.sb/geoip", format: "ipsb"},
	{url: "https://ipv4.ipleak.net/json/", format: "ipleak"},
	{url: "https://1.1.1.1/cdn-cgi/trace", format: "cftrace"},
	{url: "https://api4.ipify.org?format=json", format: "ipify"},
	{url: "https://ipv4.icanhazip.com", format: "plain"},
}

var defaultIPv6Endpoints = []ipEndpoint{
	{url: "https://api-ipv6.ip.sb/geoip", format: "ipsb"},
	{url: "https://ipv6.ipleak.net/json/", format: "ipleak"},
	{url: "https://[2606:4700:4700::1111]/cdn-cgi/trace", format: "cftrace"},
	{url: "https://api6.ipify.org?format=json", format: "ipify"},
	{url: "https://ipv6.icanhazip.com", format: "plain"},
}

type ednsResponse struct {
	DNS struct {
		IP  string `json:"ip"`
		Geo string `json:"geo"`
	} `json:"dns"`
	EDNS struct {
		IP  string `json:"ip"`
		Geo string `json:"geo"`
	} `json:"edns"`
}

type bashWsEntry struct {
	IP          string `json:"ip"`
	Country     string `json:"country"`
	CountryName string `json:"country_name"`
	ASN         string `json:"asn"`
	Org         string `json:"org"`
	Type        string `json:"type"`
}

// ProbeNetwork runs concurrent Direct IPv4/IPv6, Proxy IPv4/IPv6, and DNS leak probes
// using protected sockets. Proxy Exit & Proxy DNS probes only execute while VPN is active
// and default route uses a proxy, preventing misleading results when VPN is disconnected.
func ProbeNetwork(ctx context.Context, req ProbeRequest, bridge platform.Bridge) ProbeResult {
	res := ProbeResult{
		OK:          true,
		CheckedAtMs: time.Now().UnixMilli(),
	}
	if bridge == nil {
		bridge = platform.NewNoopBridge()
	}

	upstreams := req.DNS.UpstreamServers
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	queryTimeout := time.Duration(req.DNS.QueryTimeoutMs) * time.Millisecond
	if queryTimeout <= 0 {
		queryTimeout = 3 * time.Second
	}

	sf := outbound.NewProtectedSocketFactory(bridge, 4*time.Second)
	resolver := dns.NewProtectedResolver(sf, upstreams, queryTimeout)
	direct := outbound.NewDirectDialer("direct", sf, resolver, nil)

	action := strings.ToLower(strings.TrimSpace(req.DefaultAction))
	if action == "" {
		action = string(config.ActionProxy)
	}

	var proxyDialer outbound.Dialer
	shouldProbeProxy := false

	if !req.VPNRunning {
		res.ProxyIPv4 = IPProbeInfo{Error: "VPN disconnected"}
		res.ProxyIPv6 = IPProbeInfo{Error: "VPN disconnected"}
	} else if action == string(config.ActionDirect) {
		res.ProxyIPv4 = IPProbeInfo{Error: "Direct route active"}
		res.ProxyIPv6 = IPProbeInfo{Error: "Direct route active"}
	} else if action == string(config.ActionBlock) {
		res.ProxyIPv4 = IPProbeInfo{Error: "Default route: BLOCK"}
		res.ProxyIPv6 = IPProbeInfo{Error: "Default route: BLOCK"}
	} else if req.Proxy == nil || req.Proxy.Type == "" || req.Proxy.Type == config.ProxyDirect {
		res.ProxyIPv4 = IPProbeInfo{Error: "No proxy selected"}
		res.ProxyIPv6 = IPProbeInfo{Error: "No proxy selected"}
	} else {
		p := *req.Proxy
		if p.DialTimeoutMs <= 0 || p.DialTimeoutMs > 5000 {
			p.DialTimeoutMs = 5000
		}
		d, err := outbound.NewDialer(p, sf, direct, resolver, nil)
		if err != nil {
			res.ProxyIPv4 = IPProbeInfo{Error: err.Error()}
			res.ProxyIPv6 = IPProbeInfo{Error: err.Error()}
		} else {
			proxyDialer = d
			shouldProbeProxy = true
			defer proxyDialer.Close()
		}
	}

	directV4Client := newDirectProbeClient(sf, resolver, false)
	directV6Client := newDirectProbeClient(sf, resolver, true)

	var proxyClient *http.Client
	if shouldProbeProxy {
		proxyClient = newProxyProbeClient(proxyDialer)
	}

	var (
		directDNS    *ednsResponse
		proxyDNS     *ednsResponse
		proxyDNSErr  error
		directDNSErr error
	)

	var wg sync.WaitGroup

	// 1. Direct IPv4
	wg.Add(1)
	go func() {
		defer wg.Done()
		res.DirectIPv4 = probeIPChain(ctx, directV4Client, defaultIPv4Endpoints, false)
	}()

	// 2. Direct IPv6
	wg.Add(1)
	go func() {
		defer wg.Done()
		res.DirectIPv6 = probeIPChain(ctx, directV6Client, defaultIPv6Endpoints, true)
	}()

	// 3. Direct DNS (ProtectedResolver path)
	wg.Add(1)
	go func() {
		defer wg.Done()
		directDNS, directDNSErr = probeDNSResolver(ctx, directV4Client, func(qctx context.Context, host string) {
			_, _ = resolver.ResolveIPv4(qctx, host)
		})
	}()

	// 4. Proxy IPv4, IPv6, and Remote DNS (only when VPN is active & proxy route enabled)
	if shouldProbeProxy {
		wg.Add(3)
		go func() {
			defer wg.Done()
			res.ProxyIPv4 = probeIPChain(ctx, proxyClient, defaultIPv4Endpoints, false)
		}()
		go func() {
			defer wg.Done()
			res.ProxyIPv6 = probeIPChain(ctx, proxyClient, defaultIPv6Endpoints, true)
		}()
		go func() {
			defer wg.Done()
			proxyDNS, proxyDNSErr = probeDNSResolver(ctx, proxyClient, func(qctx context.Context, host string) {
				c, err := proxyDialer.DialTCP(qctx, outbound.Addr{Host: host, Port: 443})
				if err == nil && c != nil {
					_ = c.Close()
				}
			})
		}()
	}

	wg.Wait()

	res.DNSLeak = evaluateDNSLeak(req, shouldProbeProxy, res.DirectIPv4, res.ProxyIPv4, directDNS, directDNSErr, proxyDNS, proxyDNSErr)
	res.CheckedAtMs = time.Now().UnixMilli()
	return res
}

func newDirectProbeClient(sf *outbound.ProtectedSocketFactory, resolver *dns.ProtectedResolver, wantV6 bool) *http.Client {
	network := "tcp4"
	if wantV6 {
		network = "tcp6"
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var ip netip.Addr
			if parsed, perr := netip.ParseAddr(host); perr == nil {
				u := parsed.Unmap()
				if wantV6 && !u.Is6() {
					return nil, fmt.Errorf("direct ipv6 skipped ipv4 literal %s", host)
				}
				if !wantV6 && !u.Is4() {
					return nil, fmt.Errorf("direct ipv4 skipped ipv6 literal %s", host)
				}
				ip = u
			} else {
				if wantV6 {
					ip, err = resolver.ResolveIPv6(ctx, host)
				} else {
					ip, err = resolver.ResolveIPv4(ctx, host)
				}
				if err != nil {
					return nil, err
				}
			}
			return sf.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
		},
	}
	return &http.Client{Transport: tr}
}

func newProxyProbeClient(dialer outbound.Dialer) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum <= 0 || portNum > 65535 {
				return nil, fmt.Errorf("invalid port %q", portStr)
			}
			target := outbound.Addr{Port: uint16(portNum)}
			if parsed, perr := netip.ParseAddr(host); perr == nil {
				target.IP = parsed.Unmap()
			} else {
				target.Host = host
			}
			return dialer.DialTCP(ctx, target)
		},
	}
	return &http.Client{Transport: tr}
}

func probeIPChain(ctx context.Context, client *http.Client, endpoints []ipEndpoint, wantV6 bool) IPProbeInfo {
	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		reqCtx, cancel := context.WithTimeout(ctx, 4000*time.Millisecond)
		info, err := probeSingleIP(reqCtx, client, ep, wantV6)
		cancel()
		if err == nil && info.IP != "" {
			return info
		}
		lastErr = err
		if wantV6 && isIPv6UnavailableErr(err) {
			return IPProbeInfo{Error: "No IPv6"}
		}
	}
	if wantV6 {
		return IPProbeInfo{Error: "No IPv6"}
	}
	if lastErr != nil {
		return IPProbeInfo{Error: conciseError(lastErr)}
	}
	return IPProbeInfo{Error: "Unavailable"}
}

func probeSingleIP(ctx context.Context, client *http.Client, ep ipEndpoint, wantV6 bool) (IPProbeInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.url, nil)
	if err != nil {
		return IPProbeInfo{}, err
	}
	req.Header.Set("User-Agent", "Proxitor/1.0")
	req.Header.Set("Accept", "application/json, text/plain, */*")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return IPProbeInfo{}, err
	}
	defer resp.Body.Close()
	latencyMs := time.Since(start).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return IPProbeInfo{}, fmt.Errorf("http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return IPProbeInfo{}, err
	}

	info, err := parseIPResponse(ep.format, body)
	if err != nil {
		return IPProbeInfo{}, err
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(info.IP))
	if err != nil {
		return IPProbeInfo{}, fmt.Errorf("invalid ip %q", info.IP)
	}
	u := parsed.Unmap()
	if wantV6 && !u.Is6() {
		return IPProbeInfo{}, fmt.Errorf("expected ipv6, got %s", u.String())
	}
	if !wantV6 && !u.Is4() {
		return IPProbeInfo{}, fmt.Errorf("expected ipv4, got %s", u.String())
	}
	info.IP = u.String()
	info.LatencyMs = latencyMs
	return info, nil
}

func parseIPResponse(format string, body []byte) (IPProbeInfo, error) {
	switch format {
	case "ipsb":
		var payload struct {
			IP           string `json:"ip"`
			CountryCode  string `json:"country_code"`
			Country      string `json:"country"`
			ISP          string `json:"isp"`
			Organization string `json:"organization"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return IPProbeInfo{}, err
		}
		country := payload.CountryCode
		if country == "" {
			country = payload.Country
		}
		isp := payload.ISP
		if isp == "" {
			isp = payload.Organization
		}
		return IPProbeInfo{IP: strings.TrimSpace(payload.IP), Country: country, ISP: isp}, nil

	case "ipleak":
		var payload struct {
			IP          string `json:"ip"`
			CountryCode string `json:"country_code"`
			CountryName string `json:"country_name"`
			ISPName     string `json:"isp_name"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return IPProbeInfo{}, err
		}
		country := payload.CountryCode
		if country == "" {
			country = payload.CountryName
		}
		return IPProbeInfo{IP: strings.TrimSpace(payload.IP), Country: country, ISP: payload.ISPName}, nil

	case "cftrace":
		var ip, loc string
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				ip = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "loc="); ok {
				loc = strings.TrimSpace(v)
			}
		}
		if ip == "" {
			return IPProbeInfo{}, errors.New("missing ip in cf trace")
		}
		return IPProbeInfo{IP: ip, Country: loc}, nil

	case "ipify":
		var payload struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return IPProbeInfo{}, err
		}
		return IPProbeInfo{IP: strings.TrimSpace(payload.IP)}, nil

	default:
		text := strings.TrimSpace(string(body))
		if text == "" {
			return IPProbeInfo{}, errors.New("empty response")
		}
		return IPProbeInfo{IP: text}, nil
	}
}

// probeDNSResolver tries edns.ip-api.com first, then falls back to bash.ws (HTTPS)
// for proxies that block HTTP/80 or have higher latency.
func probeDNSResolver(ctx context.Context, client *http.Client, triggerLookup func(context.Context, string)) (*ednsResponse, error) {
	if res, err := probeEDNS(ctx, client); err == nil {
		return res, nil
	}
	return probeBashWsDNS(ctx, client, triggerLookup)
}

func probeEDNS(ctx context.Context, client *http.Client) (*ednsResponse, error) {
	label := randomAlphaNum(24)
	url := fmt.Sprintf("http://%s.edns.ip-api.com/json", label)

	reqCtx, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Proxitor/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("edns http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return nil, err
	}
	var parsed ednsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if parsed.DNS.IP == "" {
		return nil, errors.New("edns empty dns ip")
	}
	return &parsed, nil
}

func probeBashWsDNS(ctx context.Context, client *http.Client, triggerLookup func(context.Context, string)) (*ednsResponse, error) {
	if triggerLookup == nil {
		return nil, errors.New("bash.ws: nil lookup trigger")
	}
	testID := randomDigits7()

	// Trigger 2 quick DNS resolutions against <n>.<testID>.bash.ws in parallel.
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		host := fmt.Sprintf("%d.%s.bash.ws", i, testID)
		go func(h string) {
			defer wg.Done()
			qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			triggerLookup(qctx, h)
		}(host)
	}
	wg.Wait()

	reqCtx, cancel := context.WithTimeout(ctx, 5000*time.Millisecond)
	defer cancel()

	url := fmt.Sprintf("https://bash.ws/dnsleak/test/%s?json", testID)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Proxitor/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("bash.ws http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return nil, err
	}
	return parseBashWsResponse(body)
}

func parseBashWsResponse(body []byte) (*ednsResponse, error) {
	var entries []bashWsEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Type == "dns" && strings.TrimSpace(e.IP) != "" {
			out := &ednsResponse{}
			out.DNS.IP = strings.TrimSpace(e.IP)
			geoParts := make([]string, 0, 2)
			if strings.TrimSpace(e.CountryName) != "" {
				geoParts = append(geoParts, strings.TrimSpace(e.CountryName))
			} else if strings.TrimSpace(e.Country) != "" {
				geoParts = append(geoParts, strings.ToUpper(strings.TrimSpace(e.Country)))
			}
			org := strings.TrimSpace(e.Org)
			if org == "" {
				org = strings.TrimSpace(e.ASN)
			}
			if org != "" {
				geoParts = append(geoParts, org)
			}
			out.DNS.Geo = strings.Join(geoParts, " - ")
			return out, nil
		}
	}
	return nil, errors.New("bash.ws: no dns entries found")
}

func evaluateDNSLeak(
	req ProbeRequest,
	hasProxy bool,
	directV4 IPProbeInfo,
	proxyV4 IPProbeInfo,
	directDNS *ednsResponse,
	directDNSErr error,
	proxyDNS *ednsResponse,
	proxyDNSErr error,
) DNSLeakInfo {
	fakeIPActive := req.DNS.Enabled && req.DNS.FakeIPEnabled
	out := DNSLeakInfo{
		FakeIPEnabled: fakeIPActive,
	}
	if directDNS != nil {
		out.DirectDNSIP = directDNS.DNS.IP
		out.DirectDNSGeo = directDNS.DNS.Geo
	}

	if !req.VPNRunning {
		out.Status = "disconnected"
		out.Summary = "VPN disconnected"
		if directDNS != nil {
			out.DNSServerIP = directDNS.DNS.IP
			out.DNSGeo = directDNS.DNS.Geo
		}
		return out
	}

	action := strings.ToLower(strings.TrimSpace(req.DefaultAction))
	if action == "" {
		action = string(config.ActionProxy)
	}

	if action == string(config.ActionBlock) {
		out.Status = "safe"
		out.Summary = "Default route: BLOCK"
		return out
	}

	if action == string(config.ActionDirect) || !hasProxy {
		out.Status = "direct"
		if directDNS != nil {
			out.DNSServerIP = directDNS.DNS.IP
			out.DNSGeo = directDNS.DNS.Geo
			out.EDNSIP = directDNS.EDNS.IP
			out.EDNSGeo = directDNS.EDNS.Geo
			out.Summary = "Direct route (using local DNS)"
		} else {
			out.Summary = "Direct route"
		}
		return out
	}

	if !fakeIPActive {
		out.Status = "leaked"
		out.Summary = "DNS bypasses proxy (FakeIP OFF)"
		if directDNS != nil {
			out.DNSServerIP = directDNS.DNS.IP
			out.DNSGeo = directDNS.DNS.Geo
			out.EDNSIP = directDNS.EDNS.IP
			out.EDNSGeo = directDNS.EDNS.Geo
		} else if directDNSErr != nil {
			out.Summary = "DNS bypasses proxy (FakeIP OFF)"
		}
		return out
	}

	// Proxy mode + FakeIP ON -> hostnames are sent remotely to the proxy for resolution.
	if proxyDNS != nil {
		out.DNSServerIP = proxyDNS.DNS.IP
		out.DNSGeo = proxyDNS.DNS.Geo
		out.EDNSIP = proxyDNS.EDNS.IP
		out.EDNSGeo = proxyDNS.EDNS.Geo

		if directV4.IP != "" && proxyV4.IP != "" && directV4.IP != proxyV4.IP {
			if proxyDNS.DNS.IP == directV4.IP || proxyDNS.EDNS.IP == directV4.IP {
				out.Status = "leaked"
				out.Summary = "Resolver matches direct IP"
				return out
			}
		}
		out.Status = "safe"
		out.Summary = "No leak (FakeIP + Remote DNS)"
		return out
	}

	if proxyV4.IP != "" {
		out.Status = "safe"
		if proxyDNSErr != nil {
			out.Summary = "FakeIP active (resolver probe timed out)"
		} else {
			out.Summary = "No leak (FakeIP active)"
		}
		return out
	}

	out.Status = "unknown"
	out.Summary = "Proxy unreachable"
	return out
}

func randomAlphaNum(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	for i := range buf {
		buf[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(buf)
}

func randomDigits7() string {
	n, err := rand.Int(rand.Reader, big.NewInt(9000000))
	if err != nil {
		return fmt.Sprintf("%d", 1000000+(time.Now().UnixNano()%9000000))
	}
	return fmt.Sprintf("%d", 1000000+n.Int64())
}

func isIPv6UnavailableErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "address family not supported") ||
		strings.Contains(msg, "cannot assign requested address")
}

func conciseError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Timeout"
	}
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "timeout") || strings.Contains(strings.ToLower(msg), "deadline exceeded") {
		return "Timeout"
	}
	if strings.Contains(strings.ToLower(msg), "connection refused") {
		return "Refused"
	}
	if len(msg) > 48 {
		return msg[:48] + "..."
	}
	return msg
}
