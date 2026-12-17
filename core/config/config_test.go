package config

import (
	"testing"
)

func TestParseJSONDefaultsAndValidate(t *testing.T) {
	raw := `{
		"proxies": [
			{"id": "main", "type": "socks5", "host": "127.0.0.1", "port": 1080}
		],
		"dns": {
			"enabled": true,
			"fake_ip_enabled": true
		},
		"rules": [
			{"action": "block", "domain_suffix": ["ads.example.com"], "url_paths": ["/track/*"]},
			{"action": "direct", "cidrs": ["10.0.0.0/8"]}
		]
	}`

	cfg, err := ParseJSON([]byte(raw))
	if err != nil {
		t.Fatalf("ParseJSON failed: %v", err)
	}
	if cfg.MTU != 1500 {
		t.Fatalf("expected default MTU 1500, got %d", cfg.MTU)
	}
	if cfg.DefaultProxyID != "main" {
		t.Fatalf("expected default_proxy_id main, got %q", cfg.DefaultProxyID)
	}
	if cfg.DNS.FakeIPCIDR != "198.18.0.0/15" {
		t.Fatalf("expected default FakeIPCIDR, got %q", cfg.DNS.FakeIPCIDR)
	}
	if cfg.Rules[0].BlockStatus != 403 {
		t.Fatalf("expected default block status 403, got %d", cfg.Rules[0].BlockStatus)
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "unknown proxy type",
			raw:  `{"proxies":[{"id":"p1","type":"ftp","host":"127.0.0.1","port":21}]}`,
		},
		{
			name: "duplicate proxy id",
			raw:  `{"proxies":[{"id":"p1","type":"http","host":"1.1.1.1","port":8080},{"id":"p1","type":"socks5","host":"1.1.1.1","port":1080}]}`,
		},
		{
			name: "rule references missing proxy",
			raw:  `{"proxies":[{"id":"p1","type":"http","host":"1.1.1.1","port":8080}],"rules":[{"action":"proxy","proxy_id":"missing"}]}`,
		},
		{
			name: "invalid rule cidr",
			raw:  `{"rules":[{"action":"direct","cidrs":["not-a-cidr"]}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseJSON([]byte(tc.raw)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
