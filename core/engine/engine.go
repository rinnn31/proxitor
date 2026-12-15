package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"proxitor/core/config"
	"proxitor/core/dns"
	"proxitor/core/netstack"
	"proxitor/core/outbound"
	"proxitor/core/platform"
	"proxitor/core/router"
	"proxitor/core/sniffer"
)

const (
	ipProtoTCP = 6
	ipProtoUDP = 17
)

// Stats holds lock-free runtime telemetry reported to the Android UI.
type Stats struct {
	Running      bool  `json:"running"`
	BytesUp      int64 `json:"bytes_up"`
	BytesDown    int64 `json:"bytes_down"`
	ActiveTCP    int64 `json:"active_tcp"`
	ActiveUDP    int64 `json:"active_udp"`
	TotalTCP     int64 `json:"total_tcp"`
	TotalUDP     int64 `json:"total_udp"`
	BlockedCount int64 `json:"blocked_count"`
	UptimeSec    int64 `json:"uptime_sec"`
}

// Engine orchestrates Netstack, DNS, Sniffer, Rule Engine, and Outbound Dialers.
type Engine struct {
	cfg      *config.Config
	bridge   platform.Bridge
	sf       *outbound.ProtectedSocketFactory
	pool     *dns.FakeIPPool
	resolver *dns.ProtectedResolver
	dnsSrv   *dns.Server
	rules    *router.Engine
	dialers  *outbound.Registry
	ns       *netstack.Stack

	ctx       context.Context
	cancel    context.CancelFunc
	pumpDone  chan struct{}
	startTime time.Time
	stopOnce  sync.Once

	bytesUp      atomic.Int64
	bytesDown    atomic.Int64
	activeTCP    atomic.Int64
	activeUDP    atomic.Int64
	totalTCP     atomic.Int64
	totalUDP     atomic.Int64
	blockedCount atomic.Int64
	running      atomic.Bool
}

// New constructs a fully wired Engine ready to start on a TUN fd or in-memory io.ReadWriteCloser.
func New(cfg *config.Config, bridge platform.Bridge) (*Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("engine: nil config")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if bridge == nil {
		bridge = platform.NewNoopBridge()
	}

	sf := outbound.NewProtectedSocketFactory(bridge, 10*time.Second)

	var pool *dns.FakeIPPool
	var err error
	if cfg.DNS.FakeIPEnabled {
		pool, err = dns.NewFakeIPPool(cfg.DNS.FakeIPCIDR)
		if err != nil {
			return nil, err
		}
	}

	resolver := dns.NewProtectedResolver(
		sf,
		cfg.DNS.UpstreamServers,
		time.Duration(cfg.DNS.QueryTimeoutMs)*time.Millisecond,
	)

	rules, err := router.NewEngine(cfg)
	if err != nil {
		return nil, err
	}

	var fakeIPChecker outbound.FakeIPChecker
	if pool != nil {
		fakeIPChecker = pool
	}
	dialers, err := outbound.NewRegistry(cfg, sf, resolver, fakeIPChecker)
	if err != nil {
		return nil, err
	}

	dnsSrv := dns.NewServer(cfg.DNS, pool, resolver, rules, bridge)

	ctx, cancel := context.WithCancel(context.Background())
	eng := &Engine{
		cfg:      cfg,
		bridge:   bridge,
		sf:       sf,
		pool:     pool,
		resolver: resolver,
		dnsSrv:   dnsSrv,
		rules:    rules,
		dialers:  dialers,
		ctx:      ctx,
		cancel:   cancel,
	}

	ns, err := netstack.New(cfg.MTU, eng)
	if err != nil {
		_ = dialers.Close()
		cancel()
		return nil, err
	}
	eng.ns = ns
	return eng, nil
}

// StartWithTunFd attaches the Engine to an Android/Linux TUN file descriptor and begins routing.
func (e *Engine) StartWithTunFd(tunFd int) error {
	tun, err := netstack.OpenTunFd(tunFd)
	if err != nil {
		return err
	}
	e.StartWithReadWriteCloser(tun)
	return nil
}

// StartWithReadWriteCloser attaches the Engine to any IP-packet io.ReadWriteCloser (TUN or test pipe).
func (e *Engine) StartWithReadWriteCloser(tun io.ReadWriteCloser) {
	e.startTime = time.Now()
	e.running.Store(true)
	e.pumpDone = make(chan struct{})
	go func() {
		defer close(e.pumpDone)
		e.ns.Pump(e.ctx, tun)
	}()
}

// Netstack exposes the underlying gVisor Stack (primarily for automated tests).
func (e *Engine) Netstack() *netstack.Stack { return e.ns }

// ReloadRules hot-reloads rules from JSON without interrupting the VPN tunnel.
func (e *Engine) ReloadRules(rulesJSON []byte) error {
	var rules []config.RuleConfig
	if err := json.Unmarshal(rulesJSON, &rules); err != nil {
		return fmt.Errorf("parse rules json: %w", err)
	}
	for i := range rules {
		if rules[i].ID == "" {
			rules[i].ID = fmt.Sprintf("rule-%d", i+1)
		}
	}
	return e.rules.Reload(rules, e.cfg.DefaultAction, e.cfg.DefaultProxyID)
}

// Stats returns a point-in-time telemetry snapshot.
func (e *Engine) Stats() Stats {
	var uptime int64
	if e.running.Load() && !e.startTime.IsZero() {
		uptime = int64(time.Since(e.startTime).Seconds())
	}
	return Stats{
		Running:      e.running.Load(),
		BytesUp:      e.bytesUp.Load(),
		BytesDown:    e.bytesDown.Load(),
		ActiveTCP:    e.activeTCP.Load(),
		ActiveUDP:    e.activeUDP.Load(),
		TotalTCP:     e.totalTCP.Load(),
		TotalUDP:     e.totalUDP.Load(),
		BlockedCount: e.blockedCount.Load(),
		UptimeSec:    uptime,
	}
}

// Stop gracefully terminates the TUN pump, Netstack, and outbound dialers.
func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		e.running.Store(false)
		e.cancel()
		e.ns.Close()
		if e.pumpDone != nil {
			<-e.pumpDone
		}
		if e.dialers != nil {
			_ = e.dialers.Close()
		}
	})
}

// HandleTCP implements netstack.Handler for every intercepted TCP stream.
func (e *Engine) HandleTCP(rawConn net.Conn, tuple netstack.Tuple) {
	e.activeTCP.Add(1)
	e.totalTCP.Add(1)
	defer e.activeTCP.Add(-1)

	conn := &countingConn{Conn: rawConn, up: &e.bytesUp, down: &e.bytesDown}

	uid, appPkg := e.bridge.ResolveUid(ipProtoTCP, tuple.SrcIP.String(), tuple.SrcPort, tuple.DstIP.String(), tuple.DstPort)
	domain, _ := e.dnsSrv.LookupDomain(tuple.DstIP)

	peeked, sniffRes := sniffer.Sniff(conn, 250*time.Millisecond)
	if sniffRes.Host != "" {
		domain = sniffRes.Host
	}

	protoName := "tcp"
	switch sniffRes.Protocol {
	case sniffer.ProtoHTTP:
		protoName = "http"
	case sniffer.ProtoTLS:
		protoName = "https"
	}

	matchCtx := router.MatchContext{
		AppPackage: appPkg,
		AppUID:     uid,
		Domain:     domain,
		IP:         tuple.DstIP,
		Port:       tuple.DstPort,
		Protocol:   protoName,
	}

	defer peeked.Close()
	decision := e.rules.Match(matchCtx)

	if decision.Action == config.ActionBlock {
		e.blockedCount.Add(1)
		e.bridge.EmitEvent(platform.TrafficEvent{
			TimestampMs: time.Now().UnixMilli(),
			Protocol:    protoName,
			Action:      string(config.ActionBlock),
			RuleID:      decision.RuleID,
			AppUID:      uid,
			AppPackage:  appPkg,
			Host:        domain,
			DstIP:       tuple.DstIP.String(),
			DstPort:     tuple.DstPort,
		})
		return
	}

	dialer, dialerName, err := e.selectDialer(decision)
	if err != nil {
		return
	}

	dialCtx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
	target := outbound.Addr{Host: domain, IP: tuple.DstIP, Port: tuple.DstPort}
	upConn, err := dialer.DialTCP(dialCtx, target)
	cancel()
	if err != nil {
		e.bridge.EmitEvent(platform.TrafficEvent{
			TimestampMs: time.Now().UnixMilli(),
			Protocol:    protoName,
			Action:      string(decision.Action),
			ProxyID:     dialerName,
			RuleID:      decision.RuleID,
			AppUID:      uid,
			AppPackage:  appPkg,
			Host:        domain,
			DstIP:       tuple.DstIP.String(),
			DstPort:     tuple.DstPort,
			Detail:      err.Error(),
		})
		return
	}
	defer upConn.Close()

	e.bridge.EmitEvent(platform.TrafficEvent{
		TimestampMs: time.Now().UnixMilli(),
		Protocol:    protoName,
		Action:      string(decision.Action),
		ProxyID:     dialerName,
		RuleID:      decision.RuleID,
		AppUID:      uid,
		AppPackage:  appPkg,
		Host:        domain,
		DstIP:       tuple.DstIP.String(),
		DstPort:     tuple.DstPort,
	})

	relayTCP(peeked, upConn)
}

// HandleUDP implements netstack.Handler for every intercepted UDP 4-tuple flow.
func (e *Engine) HandleUDP(conn net.Conn, tuple netstack.Tuple) {
	defer conn.Close()
	e.activeUDP.Add(1)
	e.totalUDP.Add(1)
	defer e.activeUDP.Add(-1)

	// 1. Intercept DNS (UDP/53)
	if tuple.DstPort == 53 && e.cfg.DNS.Enabled {
		e.handleDNSUDP(conn)
		return
	}

	uid, appPkg := e.bridge.ResolveUid(ipProtoUDP, tuple.SrcIP.String(), tuple.SrcPort, tuple.DstIP.String(), tuple.DstPort)
	domain, _ := e.dnsSrv.LookupDomain(tuple.DstIP)

	matchCtx := router.MatchContext{
		AppPackage: appPkg,
		AppUID:     uid,
		Domain:     domain,
		IP:         tuple.DstIP,
		Port:       tuple.DstPort,
		Protocol:   "udp",
	}

	// 2. Evaluate Rule Engine
	decision := e.rules.Match(matchCtx)
	if decision.Action == config.ActionBlock {
		e.blockedCount.Add(1)
		e.bridge.EmitEvent(platform.TrafficEvent{
			TimestampMs: time.Now().UnixMilli(),
			Protocol:    "udp",
			Action:      string(config.ActionBlock),
			RuleID:      decision.RuleID,
			AppUID:      uid,
			AppPackage:  appPkg,
			Host:        domain,
			DstIP:       tuple.DstIP.String(),
			DstPort:     tuple.DstPort,
		})
		return
	}

	dialer, dialerName, err := e.selectDialer(decision)
	if err != nil {
		return
	}

	target := outbound.Addr{Host: domain, IP: tuple.DstIP, Port: tuple.DstPort}
	dialCtx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	upUDP, err := dialer.DialUDP(dialCtx, target)
	cancel()
	if err != nil {
		e.bridge.EmitEvent(platform.TrafficEvent{
			TimestampMs: time.Now().UnixMilli(),
			Protocol:    "udp",
			Action:      string(decision.Action),
			ProxyID:     dialerName,
			RuleID:      decision.RuleID,
			AppUID:      uid,
			AppPackage:  appPkg,
			Host:        domain,
			DstIP:       tuple.DstIP.String(),
			DstPort:     tuple.DstPort,
			Detail:      err.Error(),
		})
		return
	}
	defer upUDP.Close()

	e.bridge.EmitEvent(platform.TrafficEvent{
		TimestampMs: time.Now().UnixMilli(),
		Protocol:    "udp",
		Action:      string(decision.Action),
		ProxyID:     dialerName,
		RuleID:      decision.RuleID,
		AppUID:      uid,
		AppPackage:  appPkg,
		Host:        domain,
		DstIP:       tuple.DstIP.String(),
		DstPort:     tuple.DstPort,
	})

	idleTimeout := 60 * time.Second
	var wg sync.WaitGroup
	wg.Add(2)

	// Client (TUN) -> Upstream UDP
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := conn.Read(buf)
			if n > 0 {
				e.bytesUp.Add(int64(n))
				if _, werr := upUDP.WriteToAddr(buf[:n], target); werr != nil {
					_ = upUDP.Close()
					return
				}
			}
			if err != nil {
				_ = upUDP.Close()
				return
			}
		}
	}()

	// Upstream UDP -> Client (TUN)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			_ = upUDP.SetReadDeadline(time.Now().Add(idleTimeout))
			n, _, err := upUDP.ReadFromAddr(buf)
			if n > 0 {
				e.bytesDown.Add(int64(n))
				if _, werr := conn.Write(buf[:n]); werr != nil {
					_ = conn.Close()
					return
				}
			}
			if err != nil {
				_ = conn.Close()
				return
			}
		}
	}()

	wg.Wait()
}

func (e *Engine) handleDNSUDP(conn net.Conn) {
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if n > 0 {
			resp, qerr := e.dnsSrv.HandleQuery(e.ctx, buf[:n])
			if qerr == nil && len(resp) > 0 {
				_, _ = conn.Write(resp)
			}
		}
		if err != nil {
			return
		}
	}
}

func (e *Engine) selectDialer(decision router.Decision) (outbound.Dialer, string, error) {
	if decision.Action == config.ActionDirect {
		return e.dialers.Direct(), "direct", nil
	}
	d, err := e.dialers.Proxy(decision.ProxyID)
	if err != nil {
		return nil, "", err
	}
	return d, d.Name(), nil
}

// TestProxy verifies connectivity and handshake latency for a single ProxyConfig.
func TestProxy(ctx context.Context, p config.ProxyConfig, targetHost string, targetPort uint16, bridge platform.Bridge) (int64, error) {
	if targetHost == "" {
		targetHost = "1.1.1.1"
	}
	if targetPort == 0 {
		targetPort = 80
	}
	if p.DialTimeoutMs <= 0 {
		p.DialTimeoutMs = 5000
	}
	sf := outbound.NewProtectedSocketFactory(bridge, time.Duration(p.DialTimeoutMs)*time.Millisecond)
	direct := outbound.NewDirectDialer("direct", sf, nil, nil)
	dialer, err := outbound.NewDialer(p, sf, direct, nil, nil)
	if err != nil {
		return 0, err
	}
	defer dialer.Close()

	start := time.Now()
	c, err := dialer.DialTCP(ctx, outbound.Addr{Host: targetHost, Port: targetPort})
	if err != nil {
		return 0, err
	}
	_ = c.Close()
	return time.Since(start).Milliseconds(), nil
}

func relayTCP(client, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

type countingConn struct {
	net.Conn
	up   *atomic.Int64
	down *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.up.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.down.Add(int64(n))
	}
	return n, err
}
