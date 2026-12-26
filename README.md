<div align="center">
  <img src="assets/icon.svg" alt="Proxitor Icon" width="96" height="96" />
  <h1>Proxitor</h1>
  <p>Android local VPN proxy powered by a Go/gVisor core with rule-based routing, selective HTTPS MITM, and ADB automation.</p>
  <p>
    <img src="https://img.shields.io/badge/Android-API%2026%2B-3DDC84?logo=android&logoColor=white" alt="Android API 26+" />
    <img src="https://img.shields.io/badge/Core-Go%20%2B%20gVisor-00ADD8?logo=go&logoColor=white" alt="Go Core" />
    <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" />
  </p>
</div>

---

## Features

- **Native VPN Core:** Android `VpnService` + Go (`gVisor` netstack) via JNI (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
- **Multi-Protocol Proxies:** Supports `HTTP`, `HTTPS`, `SOCKS4`, `SOCKS4a`, `SOCKS5`, and `Direct`, with auth, custom SNI/CA, UDP policy (`block`/`direct`), and latency testing.
- **Rule Engine & Hot-Reload:** Route (`proxy` / `direct` / `block`) by app, domain, CIDR, port, protocol, URL path, or HTTP method without restarting the VPN.
- **Per-App Filtering:** `ALL`, `INCLUDE`, or `EXCLUDE` apps by package name.
- **DNS & FakeIP:** DNS interception, FakeIP pool (`198.18.0.0/15`), bypass suffixes, and custom upstreams.
- **Selective TLS MITM & Root CA:** HTTPS URL/path inspection, QUIC drop on MITM, pinning auto-bypass, and Root CA export (`proxitor-ca.crt`).
- **Live Logs & ADB Control:** Real-time traffic viewer and full headless control via ADB broadcasts.

## ADB Commands

Proxitor exposes an ordered broadcast receiver (`AdbCommandReceiver`, protected by `android.permission.DUMP`, granted to `adb shell` by default).

### Syntax

```bash
adb shell am broadcast \
  -a com.proxitor.app.ADB_CMD \
  -n com.proxitor.app/.adb.AdbCommandReceiver \
  --es cmd <command> [extras...]
```

- **Response:** `resultCode = 0` on success (`{"ok":true,"data":{...}}`), `resultCode = 1` on error (`{"ok":false,"error":"..."}`).
- **VPN Permission:** Open Proxitor and grant VPN permission once before using `vpn.start` or `vpn.restart`.
- **JSON Payloads:** Commands supporting JSON accept `--es json '<json>'`, `--es json_b64 '<base64>'`, or `--es file '/path/to/file.json'`.
- **Apply Flags:** Config mutations support `--ez restart true` to restart a running VPN; rule mutations support `--ez reload true` (default `true`) for live hot-reload.

### 1. VPN & Status

| Command (`cmd`) | Extras | Description |
|---|---|---|
| `ping` | *(none)* | Health check; returns app name, package, version, and protocol version. |
| `vpn.status` | *(none)* | Returns running state, status message, selected proxy, `default_action`, `mtu`, and `uptime_sec`. |
| `vpn.start` | `proxy_id` *(optional)* | Start VPN (optionally switching `selected_proxy_id` first). |
| `vpn.stop` | *(none)* | Stop VPN. |
| `vpn.restart` | *(none)* | Restart VPN with the current configuration. |

### 2. Proxies

| Command (`cmd`) | Extras | Description |
|---|---|---|
| `proxy.list` | *(none)* | List all proxies, `selected_proxy_id`, and `default_action`. |
| `proxy.get` | `id` *(required)* | Get details of a single proxy by ID. |
| `proxy.upsert` | `uri` or `type`, `host`, `port`, `id`, `name`, `username`, `password`, `sni`, `custom_ca_pem`, `insecure_skip_verify`, `udp_policy` (`block`\|`direct`), `dial_timeout_ms`, `udp_idle_timeout_sec`, `select`, `restart` (or JSON payload) | Create or update a proxy profile. |
| `proxy.delete` | `id` *(required)*, `restart` | Delete a proxy profile by ID. |
| `proxy.select` | `id`, `default_action` (`proxy`\|`direct`\|`block`), `restart` | Set the active proxy and/or default routing action. |
| `proxy.test` | `id` *(or `uri`/`host`/JSON)*, `target_host`, `target_port` | Probe proxy connectivity and return `latency_ms`. |

### 3. Rules & Hot-Reload

| Command (`cmd`) | Extras | Description |
|---|---|---|
| `rule.list` | *(none)* | List all routing rules. |
| `rule.upsert` | `id`, `enabled`, `action` (`block`\|`proxy`\|`direct`), `proxy_id`, `block_status`, `apps`, `domains`, `domain_suffix`, `domain_regex`, `cidrs`, `ports`, `protocols`, `url_paths`, `methods`, `reload` (or JSON payload) | Create or update a rule (list fields are comma-separated). |
| `rule.delete` | `id` *(required)*, `reload` | Delete a rule by ID. |
| `rule.toggle` | `id` *(required)*, `enabled` *(optional)*, `reload` | Enable, disable, or toggle a rule. |
| `rule.import` | `json` / `json_b64` / `file` *(required)*, `reload` | Replace all rules from a JSON array. |
| `rule.clear` | `reload` | Remove all rules. |
| `rule.reload` | *(none)* | Hot-reload saved rules into the running VPN core. |

### 4. Per-App Filter

| Command (`cmd`) | Extras | Description |
|---|---|---|
| `appfilter.get` | *(none)* | Get current per-app filter mode and package list. |
| `appfilter.set_mode` | `mode` (`all`\|`include`\|`exclude`), `restart` | Set filter mode. |
| `appfilter.add` | `packages` *(CSV)* or `package`, `restart` | Add package(s) to the filter list. |
| `appfilter.remove` | `packages` *(CSV)* or `package`, `restart` | Remove package(s) from the filter list. |
| `appfilter.set` | `mode` (`all`\|`include`\|`exclude`), `packages` *(CSV)*, `restart` | Replace both filter mode and package list. |

### 5. DNS, MITM & Root CA

| Command (`cmd`) | Extras | Description |
|---|---|---|
| `dns.get` | *(none)* | Get current DNS configuration. |
| `dns.set` | `enabled`, `fake_ip_enabled`, `fake_ip_cidr`, `fake_ip_bypass` *(CSV)*, `upstream_servers` *(CSV)*, `query_timeout_ms`, `restart` (or JSON payload) | Update DNS configuration. |
| `mitm.get` | *(none)* | Get current MITM configuration. |
| `mitm.set` | `enabled`, `global_mode`, `include_domains` *(CSV)*, `exclude_domains` *(CSV)*, `drop_quic_on_mitm`, `auto_bypass_pinning_errors`, `insecure_upstream`, `max_cert_cache_size`, `restart` (or JSON payload) | Update TLS MITM configuration. |
| `ca.info` | `include_pem` (`true`\|`false`) | Ensure Root CA exists and return `cert_path`, `fingerprint` (and `cert_pem` if requested). |
| `ca.export` | `dest` *(optional, default `<externalFilesDir>/proxitor-ca.crt`)* | Export Root CA certificate to a `.crt` file. |

### Examples

```bash
# Ping & check VPN status
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd ping
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd vpn.status

# Add & select a SOCKS5 proxy from URI, then restart VPN
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver \
  --es cmd proxy.upsert \
  --es id my-socks5 \
  --es uri "socks5://user:pass@192.168.1.10:1080" \
  --ez select true \
  --ez restart true

# Test selected proxy latency
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd proxy.test

# Start / stop VPN
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd vpn.start
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd vpn.stop

# Add a domain block rule (auto hot-reloads)
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver \
  --es cmd rule.upsert \
  --es id block-ads \
  --es action block \
  --es domain_suffix "doubleclick.net,googlesyndication.com"

# Route only specific apps through VPN
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver \
  --es cmd appfilter.set \
  --es mode include \
  --es packages "com.android.chrome,org.mozilla.firefox" \
  --ez restart true

# Export Root CA certificate
adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd ca.export
```

## Build

Requires **JDK 17**, **Go (CGO)**, **Android SDK 34**, **NDK 28.2**, and **CMake 3.22.1**.

```powershell
# 1. Build Go core libraries (libproxitor_core.so)
.\scripts\build-android-core.ps1

# 2. Build Android APK
cd android
.\gradlew.bat assembleDebug
```

## License

MIT License — see [LICENSE](LICENSE) for details.
