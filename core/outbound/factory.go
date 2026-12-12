package outbound

import (
	"fmt"

	"proxitor/core/config"
)

// Registry manages all configured outbound dialers (direct + named upstream proxies).
type Registry struct {
	direct         *DirectDialer
	defaultProxyID string
	proxies        map[string]Dialer
}

// NewRegistry constructs a Dialer registry from Config.
func NewRegistry(cfg *config.Config, sf *ProtectedSocketFactory, resolver HostResolver, fakeIP FakeIPChecker) (*Registry, error) {
	direct := NewDirectDialer("direct", sf, resolver, fakeIP)
	reg := &Registry{
		direct:         direct,
		defaultProxyID: cfg.DefaultProxyID,
		proxies:        make(map[string]Dialer, len(cfg.Proxies)),
	}

	for _, p := range cfg.Proxies {
		d, err := NewDialer(p, sf, direct, resolver, fakeIP)
		if err != nil {
			_ = reg.Close()
			return nil, err
		}
		reg.proxies[p.ID] = d
	}
	return reg, nil
}

// NewDialer constructs a single Dialer from a ProxyConfig.
func NewDialer(p config.ProxyConfig, sf *ProtectedSocketFactory, direct *DirectDialer, resolver HostResolver, fakeIP FakeIPChecker) (Dialer, error) {
	switch p.Type {
	case config.ProxyDirect:
		return NewDirectDialer(p.ID, sf, resolver, fakeIP), nil
	case config.ProxyHTTP, config.ProxyHTTPS:
		return NewHTTPProxyDialer(p, sf, direct)
	case config.ProxySOCKS4, config.ProxySOCKS4a:
		return NewSOCKS4Dialer(p, sf, direct, resolver, fakeIP), nil
	case config.ProxySOCKS5:
		return NewSOCKS5Dialer(p, sf, resolver)
	default:
		return nil, fmt.Errorf("unsupported proxy type %q", p.Type)
	}
}

// Direct returns the direct (bypass proxy, protected socket) dialer.
func (r *Registry) Direct() *DirectDialer { return r.direct }

// Proxy returns the dialer for proxyID, falling back to DefaultProxyID (or Direct if no proxies exist).
func (r *Registry) Proxy(proxyID string) (Dialer, error) {
	id := proxyID
	if id == "" {
		id = r.defaultProxyID
	}
	if id == "" {
		return r.direct, nil
	}
	d, ok := r.proxies[id]
	if !ok {
		return nil, fmt.Errorf("proxy %q not found in registry", id)
	}
	return d, nil
}

// Close closes all registered dialers.
func (r *Registry) Close() error {
	var firstErr error
	for _, d := range r.proxies {
		if err := d.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := r.direct.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
