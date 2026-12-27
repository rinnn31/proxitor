package main

/*
#include <stdlib.h>
#include <stdint.h>

typedef int (*protect_fd_cb)(int fd);
typedef int (*resolve_uid_cb)(int proto, const char* src_ip, int src_port, const char* dst_ip, int dst_port, char* pkg_out, int pkg_out_len);
typedef void (*traffic_event_cb)(const char* event_json);

static inline int call_protect_fd(protect_fd_cb fn, int fd) {
    if (!fn) return 1;
    return fn(fd);
}

static inline int call_resolve_uid(resolve_uid_cb fn, int proto, const char* src_ip, int src_port, const char* dst_ip, int dst_port, char* pkg_out, int pkg_out_len) {
    if (!fn) return -1;
    return fn(proto, src_ip, src_port, dst_ip, dst_port, pkg_out, pkg_out_len);
}

static inline void call_traffic_event(traffic_event_cb fn, const char* event_json) {
    if (!fn) return;
    fn(event_json);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"runtime/debug"
	"sync"
	"time"
	"unsafe"

	"proxitor/core/config"
	"proxitor/core/engine"
	"proxitor/core/mitm"
	"proxitor/core/platform"
)

var (
	globalMu     sync.Mutex
	activeEngine *engine.Engine

	cbMu           sync.RWMutex
	protectCb      C.protect_fd_cb
	resolveUidCb   C.resolve_uid_cb
	trafficEventCb C.traffic_event_cb
)

type cgoBridge struct {
	eventCh chan platform.TrafficEvent
	stopCh  chan struct{}
	once    sync.Once
}

func newCgoBridge() *cgoBridge {
	b := &cgoBridge{
		eventCh: make(chan platform.TrafficEvent, 256),
		stopCh:  make(chan struct{}),
	}
	go b.dispatchEvents()
	return b
}

func (b *cgoBridge) Close() {
	b.once.Do(func() {
		close(b.stopCh)
	})
}

func (b *cgoBridge) ProtectFd(fd int) bool {
	cbMu.RLock()
	fn := protectCb
	cbMu.RUnlock()
	if fn == nil {
		return true
	}
	return C.call_protect_fd(fn, C.int(fd)) != 0
}

func (b *cgoBridge) ResolveUid(proto int, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string) {
	cbMu.RLock()
	fn := resolveUidCb
	cbMu.RUnlock()
	if fn == nil {
		return -1, ""
	}
	cSrc := C.CString(srcIP)
	cDst := C.CString(dstIP)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	var pkgBuf [256]C.char
	uid := int(C.call_resolve_uid(fn, C.int(proto), cSrc, C.int(srcPort), cDst, C.int(dstPort), &pkgBuf[0], C.int(len(pkgBuf))))
	if uid < 0 {
		return -1, ""
	}
	return uid, C.GoString(&pkgBuf[0])
}

func (b *cgoBridge) EmitEvent(ev platform.TrafficEvent) {
	select {
	case b.eventCh <- ev:
	default:
		// Drop telemetry event if UI consumer is saturated; never block packet path.
	}
}

func (b *cgoBridge) dispatchEvents() {
	for {
		select {
		case <-b.stopCh:
			return
		case ev := <-b.eventCh:
			cbMu.RLock()
			fn := trafficEventCb
			cbMu.RUnlock()
			if fn == nil {
				continue
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			cStr := C.CString(string(raw))
			C.call_traffic_event(fn, cStr)
			C.free(unsafe.Pointer(cStr))
		}
	}
}

var activeBridge *cgoBridge

//export ProxitorInitCallbacks
func ProxitorInitCallbacks(protectFn C.protect_fd_cb, resolveUidFn C.resolve_uid_cb, eventFn C.traffic_event_cb) {
	cbMu.Lock()
	protectCb = protectFn
	resolveUidCb = resolveUidFn
	trafficEventCb = eventFn
	cbMu.Unlock()
}

//export ProxitorStart
func ProxitorStart(tunFd C.int, configJson *C.char) *C.char {
	// Keep Go memory bounded safely inside Android VpnService limits.
	debug.SetMemoryLimit(64 * 1024 * 1024)

	cfg, err := config.ParseJSON([]byte(C.GoString(configJson)))
	if err != nil {
		return C.CString(err.Error())
	}

	globalMu.Lock()
	defer globalMu.Unlock()

	if activeEngine != nil {
		activeEngine.Stop()
		activeEngine = nil
	}
	if activeBridge != nil {
		activeBridge.Close()
		activeBridge = nil
	}

	br := newCgoBridge()
	eng, err := engine.New(cfg, br)
	if err != nil {
		br.Close()
		return C.CString(err.Error())
	}
	if err := eng.StartWithTunFd(int(tunFd)); err != nil {
		eng.Stop()
		br.Close()
		return C.CString(err.Error())
	}
	activeBridge = br
	activeEngine = eng
	return nil
}

//export ProxitorStop
func ProxitorStop() {
	globalMu.Lock()
	eng := activeEngine
	br := activeBridge
	activeEngine = nil
	activeBridge = nil
	globalMu.Unlock()

	if eng != nil {
		eng.Stop()
	}
	if br != nil {
		br.Close()
	}
}

//export ProxitorReloadRules
func ProxitorReloadRules(rulesJson *C.char) *C.char {
	globalMu.Lock()
	eng := activeEngine
	globalMu.Unlock()

	if eng == nil {
		return C.CString("engine is not running")
	}
	if err := eng.ReloadRules([]byte(C.GoString(rulesJson))); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export ProxitorGetStats
func ProxitorGetStats() *C.char {
	globalMu.Lock()
	eng := activeEngine
	globalMu.Unlock()

	var st engine.Stats
	if eng != nil {
		st = eng.Stats()
	}
	raw, _ := json.Marshal(st)
	return C.CString(string(raw))
}

//export ProxitorEnsureCA
func ProxitorEnsureCA(caDir *C.char) *C.char {
	type caInfo struct {
		OK          bool   `json:"ok"`
		CertPath    string `json:"cert_path,omitempty"`
		Fingerprint string `json:"fingerprint,omitempty"`
		CertPEM     string `json:"cert_pem,omitempty"`
		Error       string `json:"error,omitempty"`
	}
	ca, err := mitm.NewCAManager(C.GoString(caDir), "", "", 16)
	if err != nil {
		raw, _ := json.Marshal(caInfo{OK: false, Error: err.Error()})
		return C.CString(string(raw))
	}
	raw, _ := json.Marshal(caInfo{
		OK:          true,
		CertPath:    ca.CertPath(),
		Fingerprint: ca.Fingerprint(),
		CertPEM:     string(ca.CertPEM()),
	})
	return C.CString(string(raw))
}

//export ProxitorTestProxy
func ProxitorTestProxy(proxyJson *C.char) *C.char {
	type testReq struct {
		Proxy      config.ProxyConfig `json:"proxy"`
		TargetHost string             `json:"target_host"`
		TargetPort uint16             `json:"target_port"`
	}
	type testResp struct {
		OK        bool   `json:"ok"`
		LatencyMs int64  `json:"latency_ms,omitempty"`
		Error     string `json:"error,omitempty"`
	}
	var req testReq
	if err := json.Unmarshal([]byte(C.GoString(proxyJson)), &req); err != nil {
		raw, _ := json.Marshal(testResp{OK: false, Error: err.Error()})
		return C.CString(string(raw))
	}
	br := newCgoBridge()
	defer br.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ms, err := engine.TestProxy(ctx, req.Proxy, req.TargetHost, req.TargetPort, br)
	if err != nil {
		raw, _ := json.Marshal(testResp{OK: false, Error: err.Error()})
		return C.CString(string(raw))
	}
	raw, _ := json.Marshal(testResp{OK: true, LatencyMs: ms})
	return C.CString(string(raw))
}

//export ProxitorProbeNetwork
func ProxitorProbeNetwork(probeJson *C.char) *C.char {
	var req engine.ProbeRequest
	if err := json.Unmarshal([]byte(C.GoString(probeJson)), &req); err != nil {
		raw, _ := json.Marshal(engine.ProbeResult{OK: false, Error: err.Error()})
		return C.CString(string(raw))
	}
	br := newCgoBridge()
	defer br.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()

	res := engine.ProbeNetwork(ctx, req, br)
	raw, _ := json.Marshal(res)
	return C.CString(string(raw))
}

//export ProxitorFreeString
func ProxitorFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
