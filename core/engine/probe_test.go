package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"proxitor/core/config"
)

func TestParseIPResponses(t *testing.T) {
	t.Run("ipsb", func(t *testing.T) {
		info, err := parseIPResponse("ipsb", []byte(`{"ip":"203.0.113.10","country_code":"SG","isp":"Example ISP"}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if info.IP != "203.0.113.10" || info.Country != "SG" || info.ISP != "Example ISP" {
			t.Fatalf("unexpected parsed info: %+v", info)
		}
	})

	t.Run("ipleak", func(t *testing.T) {
		info, err := parseIPResponse("ipleak", []byte(`{"ip":"2001:db8::1","country_code":"US","isp_name":"CloudNet"}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if info.IP != "2001:db8::1" || info.Country != "US" || info.ISP != "CloudNet" {
			t.Fatalf("unexpected parsed info: %+v", info)
		}
	})

	t.Run("cftrace", func(t *testing.T) {
		body := "fl=123\nh=1.1.1.1\nip=198.51.100.7\nloc=JP\n"
		info, err := parseIPResponse("cftrace", []byte(body))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if info.IP != "198.51.100.7" || info.Country != "JP" {
			t.Fatalf("unexpected parsed info: %+v", info)
		}
	})

	t.Run("ipify", func(t *testing.T) {
		info, err := parseIPResponse("ipify", []byte(`{"ip":"192.0.2.5"}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if info.IP != "192.0.2.5" {
			t.Fatalf("unexpected ip: %+v", info)
		}
	})
}

func TestParseBashWsResponse(t *testing.T) {
	raw := []byte(`[{"ip":"203.0.113.1","type":"ip"},{"ip":"172.70.40.72","country":"hk","country_name":"Hong Kong","asn":"AS13335 CloudFlare Inc","org":"CloudFlare Inc","type":"dns"},{"ip":"DNS is not leaking.","type":"conclusion"}]`)
	res, err := parseBashWsResponse(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.DNS.IP != "172.70.40.72" || res.DNS.Geo != "Hong Kong - CloudFlare Inc" {
		t.Fatalf("unexpected parsed bash.ws dns: %+v", res.DNS)
	}
}

func TestProbeSingleIPValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42","country_code":"VN","isp":"VNPT"}`))
	}))
	defer srv.Close()

	info, err := probeSingleIP(context.Background(), srv.Client(), ipEndpoint{url: srv.URL, format: "ipsb"}, false)
	if err != nil {
		t.Fatalf("expected ipv4 success, got %v", err)
	}
	if info.IP != "203.0.113.42" || info.Country != "VN" || info.ISP != "VNPT" {
		t.Fatalf("unexpected info: %+v", info)
	}

	if _, err := probeSingleIP(context.Background(), srv.Client(), ipEndpoint{url: srv.URL, format: "ipsb"}, true); err == nil {
		t.Fatalf("expected ipv6 mismatch error")
	}
}

func TestEvaluateDNSLeak(t *testing.T) {
	directIP := IPProbeInfo{IP: "113.160.1.1", Country: "VN"}
	proxyIP := IPProbeInfo{IP: "45.32.10.20", Country: "SG"}

	directDNS := &ednsResponse{}
	directDNS.DNS.IP = "1.1.1.1"
	directDNS.DNS.Geo = "Vietnam - Cloudflare"

	proxyDNS := &ednsResponse{}
	proxyDNS.DNS.IP = "8.8.8.8"
	proxyDNS.DNS.Geo = "Singapore - Google"

	// 0. VPN stopped => disconnected
	disc := evaluateDNSLeak(
		ProbeRequest{VPNRunning: false, DefaultAction: "proxy", DNS: config.DNSConfig{Enabled: true, FakeIPEnabled: true}},
		false, directIP, IPProbeInfo{Error: "VPN disconnected"}, directDNS, nil, nil, nil,
	)
	if disc.Status != "disconnected" {
		t.Fatalf("expected disconnected when vpn stopped, got %+v", disc)
	}

	// 1. VPN active + FakeIP ON + Proxy DNS != direct IP => safe
	safe := evaluateDNSLeak(
		ProbeRequest{VPNRunning: true, DefaultAction: "proxy", DNS: config.DNSConfig{Enabled: true, FakeIPEnabled: true}},
		true, directIP, proxyIP, directDNS, nil, proxyDNS, nil,
	)
	if safe.Status != "safe" || safe.DNSServerIP != "8.8.8.8" {
		t.Fatalf("expected safe remote dns, got %+v", safe)
	}

	// 2. VPN active + FakeIP OFF in proxy mode => leaked
	leaked := evaluateDNSLeak(
		ProbeRequest{VPNRunning: true, DefaultAction: "proxy", DNS: config.DNSConfig{Enabled: true, FakeIPEnabled: false}},
		true, directIP, proxyIP, directDNS, nil, proxyDNS, nil,
	)
	if leaked.Status != "leaked" || leaked.DNSServerIP != "1.1.1.1" {
		t.Fatalf("expected leaked when fakeip off, got %+v", leaked)
	}

	// 3. Direct mode => direct
	direct := evaluateDNSLeak(
		ProbeRequest{VPNRunning: true, DefaultAction: "direct", DNS: config.DNSConfig{Enabled: true, FakeIPEnabled: true}},
		false, directIP, proxyIP, directDNS, nil, nil, nil,
	)
	if direct.Status != "direct" {
		t.Fatalf("expected direct status, got %+v", direct)
	}
}
