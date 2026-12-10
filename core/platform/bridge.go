package platform

import (
	"sync"
	"sync/atomic"
	"time"
)

// TrafficEvent represents a single connection or HTTP request routing event
// emitted from the native core to the Android UI / telemetry log.
type TrafficEvent struct {
	TimestampMs int64  `json:"ts"`
	Protocol    string `json:"proto"`            // tcp, udp, http, https, ws, dns
	Action      string `json:"action"`           // block, proxy, direct, mitm_error
	ProxyID     string `json:"proxy_id,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	AppUID      int    `json:"uid,omitempty"`
	AppPackage  string `json:"app,omitempty"`
	Host        string `json:"host,omitempty"`
	DstIP       string `json:"dst_ip,omitempty"`
	DstPort     uint16 `json:"dst_port,omitempty"`
	Method      string `json:"method,omitempty"`
	URLPath     string `json:"path,omitempty"`
	Status      int    `json:"status,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// Bridge isolates OS/Android platform capabilities from the pure Go core.
// Every outbound socket MUST pass through ProtectFd before connect/bind to
// prevent Android VpnService routing loops.
type Bridge interface {
	// ProtectFd marks a socket file descriptor to bypass the VPN TUN interface.
	// Returning false MUST cause the dialer to abort (fail-closed).
	ProtectFd(fd int) bool

	// ResolveUid resolves the owning Android app UID and package name for a socket tuple.
	// Returns (-1, "") when unavailable (e.g., Android < Q or desktop tests).
	ResolveUid(proto int, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string)

	// EmitEvent publishes a non-blocking telemetry event to the UI layer.
	EmitEvent(ev TrafficEvent)
}

// NoopBridge is a safe Bridge implementation for desktop tests and benchmarks.
type NoopBridge struct {
	AllowProtect atomic.Bool
	ProtectCount atomic.Int64

	mu     sync.Mutex
	events []TrafficEvent
}

// NewNoopBridge creates a NoopBridge that allows all ProtectFd calls by default.
func NewNoopBridge() *NoopBridge {
	b := &NoopBridge{}
	b.AllowProtect.Store(true)
	return b
}

func (b *NoopBridge) ProtectFd(fd int) bool {
	b.ProtectCount.Add(1)
	return b.AllowProtect.Load()
}

func (b *NoopBridge) ResolveUid(proto int, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string) {
	return -1, ""
}

func (b *NoopBridge) EmitEvent(ev TrafficEvent) {
	if ev.TimestampMs == 0 {
		ev.TimestampMs = time.Now().UnixMilli()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) >= 1024 {
		b.events = b.events[1:]
	}
	b.events = append(b.events, ev)
}

// Events returns a snapshot copy of recorded events.
func (b *NoopBridge) Events() []TrafficEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]TrafficEvent, len(b.events))
	copy(out, b.events)
	return out
}
