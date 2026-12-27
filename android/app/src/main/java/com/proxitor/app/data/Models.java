package com.proxitor.app.data;

import com.google.gson.annotations.SerializedName;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class Models {
    private Models() {
    }

    public enum AppFilterMode {
        ALL,
        INCLUDE,
        EXCLUDE
    }

    public static class AppFilterConfig {
        public AppFilterMode mode = AppFilterMode.EXCLUDE;
        public List<String> packages = new ArrayList<>();

        public AppFilterConfig() {
        }

        public AppFilterConfig copy() {
            AppFilterConfig c = new AppFilterConfig();
            c.mode = this.mode != null ? this.mode : AppFilterMode.EXCLUDE;
            c.packages = this.packages != null ? new ArrayList<>(this.packages) : new ArrayList<>();
            return c;
        }
    }

    public static class ProxyProfile {
        public String id = "";
        public String name = "";
        public String type = "socks5"; // direct | http | https | socks4 | socks4a | socks5
        public String host = "127.0.0.1";
        public int port = 1080;
        public String username = "";
        public String password = "";
        public String sni = "";
        @SerializedName("insecure_skip_verify")
        public boolean insecureSkipVerify = false;
        @SerializedName("custom_ca_pem")
        public String customCaPem = "";
        @SerializedName("udp_policy")
        public String udpPolicy = "block"; // block | direct
        @SerializedName("dial_timeout_ms")
        public int dialTimeoutMs = 10000;
        @SerializedName("udp_idle_timeout_sec")
        public int udpIdleTimeoutSec = 60;

        public ProxyProfile() {
        }

        public ProxyProfile(String id, String name, String type, String host, int port) {
            this.id = id;
            this.name = name;
            this.type = type;
            this.host = host;
            this.port = port;
        }

        public ProxyProfile copy() {
            ProxyProfile p = new ProxyProfile();
            p.id = id;
            p.name = name;
            p.type = type;
            p.host = host;
            p.port = port;
            p.username = username;
            p.password = password;
            p.sni = sni;
            p.insecureSkipVerify = insecureSkipVerify;
            p.customCaPem = customCaPem;
            p.udpPolicy = udpPolicy;
            p.dialTimeoutMs = dialTimeoutMs;
            p.udpIdleTimeoutSec = udpIdleTimeoutSec;
            return p;
        }
    }

    public static class DNSConfig {
        public boolean enabled = true;
        @SerializedName("fake_ip_enabled")
        public boolean fakeIpEnabled = true;
        @SerializedName("fake_ip_cidr")
        public String fakeIpCidr = "198.18.0.0/15";
        @SerializedName("fake_ip_bypass")
        public List<String> fakeIpBypass = new ArrayList<>(Arrays.asList("*.local", "*.lan"));
        @SerializedName("upstream_servers")
        public List<String> upstreamServers = new ArrayList<>(Arrays.asList("1.1.1.1:53", "8.8.8.8:53"));
        @SerializedName("query_timeout_ms")
        public int queryTimeoutMs = 4000;

        public DNSConfig() {
        }

        public DNSConfig copy() {
            DNSConfig d = new DNSConfig();
            d.enabled = enabled;
            d.fakeIpEnabled = fakeIpEnabled;
            d.fakeIpCidr = fakeIpCidr;
            d.fakeIpBypass = fakeIpBypass != null ? new ArrayList<>(fakeIpBypass) : new ArrayList<>();
            d.upstreamServers = upstreamServers != null ? new ArrayList<>(upstreamServers) : new ArrayList<>();
            d.queryTimeoutMs = queryTimeoutMs;
            return d;
        }
    }

    public static class MITMConfig {
        public boolean enabled = true;
        @SerializedName("global_mode")
        public boolean globalMode = false;
        @SerializedName("ca_dir")
        public String caDir = "";
        @SerializedName("include_domains")
        public List<String> includeDomains = new ArrayList<>();
        @SerializedName("exclude_domains")
        public List<String> excludeDomains = new ArrayList<>();
        @SerializedName("drop_quic_on_mitm")
        public boolean dropQuicOnMitm = true;
        @SerializedName("auto_bypass_pinning_errors")
        public boolean autoBypassPinningErrors = true;
        @SerializedName("insecure_upstream")
        public boolean insecureUpstream = false;
        @SerializedName("max_cert_cache_size")
        public int maxCertCacheSize = 256;

        public MITMConfig() {
        }

        public MITMConfig copy() {
            MITMConfig m = new MITMConfig();
            m.enabled = enabled;
            m.globalMode = globalMode;
            m.caDir = caDir;
            m.includeDomains = includeDomains != null ? new ArrayList<>(includeDomains) : new ArrayList<>();
            m.excludeDomains = excludeDomains != null ? new ArrayList<>(excludeDomains) : new ArrayList<>();
            m.dropQuicOnMitm = dropQuicOnMitm;
            m.autoBypassPinningErrors = autoBypassPinningErrors;
            m.insecureUpstream = insecureUpstream;
            m.maxCertCacheSize = maxCertCacheSize;
            return m;
        }
    }

    public static class RuleConfig {
        public String id = "";
        public boolean enabled = true;
        public String action = "block"; // block | proxy | direct
        @SerializedName("proxy_id")
        public String proxyId = "";
        @SerializedName("block_status")
        public int blockStatus = 403;
        public List<String> apps = new ArrayList<>();
        public List<String> domains = new ArrayList<>();
        @SerializedName("domain_suffix")
        public List<String> domainSuffix = new ArrayList<>();
        @SerializedName("domain_regex")
        public List<String> domainRegex = new ArrayList<>();
        public List<String> cidrs = new ArrayList<>();
        public List<String> ports = new ArrayList<>();
        public List<String> protocols = new ArrayList<>();
        @SerializedName("url_paths")
        public List<String> urlPaths = new ArrayList<>();
        public List<String> methods = new ArrayList<>();

        public RuleConfig() {
        }

        public RuleConfig copy() {
            RuleConfig r = new RuleConfig();
            r.id = id;
            r.enabled = enabled;
            r.action = action;
            r.proxyId = proxyId;
            r.blockStatus = blockStatus;
            r.apps = apps != null ? new ArrayList<>(apps) : new ArrayList<>();
            r.domains = domains != null ? new ArrayList<>(domains) : new ArrayList<>();
            r.domainSuffix = domainSuffix != null ? new ArrayList<>(domainSuffix) : new ArrayList<>();
            r.domainRegex = domainRegex != null ? new ArrayList<>(domainRegex) : new ArrayList<>();
            r.cidrs = cidrs != null ? new ArrayList<>(cidrs) : new ArrayList<>();
            r.ports = ports != null ? new ArrayList<>(ports) : new ArrayList<>();
            r.protocols = protocols != null ? new ArrayList<>(protocols) : new ArrayList<>();
            r.urlPaths = urlPaths != null ? new ArrayList<>(urlPaths) : new ArrayList<>();
            r.methods = methods != null ? new ArrayList<>(methods) : new ArrayList<>();
            return r;
        }
    }

    /**
     * Exact JSON payload passed into Go ProxitorStart(tunFd, configJson).
     */
    public static class EngineConfig {
        public int mtu = 1500;
        @SerializedName("default_action")
        public String defaultAction = "proxy";
        @SerializedName("default_proxy_id")
        public String defaultProxyId = "";
        public List<ProxyProfile> proxies = new ArrayList<>();
        public DNSConfig dns = new DNSConfig();
        public MITMConfig mitm = new MITMConfig();
        public List<RuleConfig> rules = new ArrayList<>();
    }

    /**
     * Full persisted Android app state.
     */
    public static class AppConfigState {
        public int mtu = 1500;
        public String defaultAction = "proxy";
        public String selectedProxyId = "default-socks5";
        public List<ProxyProfile> proxies;
        public DNSConfig dns = new DNSConfig();
        public MITMConfig mitm = new MITMConfig();
        public List<RuleConfig> rules;
        public AppFilterConfig appFilter = new AppFilterConfig();

        public AppConfigState() {
            proxies = new ArrayList<>();
            proxies.add(new ProxyProfile("default-socks5", "Local SOCKS5", "socks5", "127.0.0.1", 1080));

            rules = new ArrayList<>();
            RuleConfig lan = new RuleConfig();
            lan.id = "direct-lan";
            lan.action = "direct";
            lan.cidrs = new ArrayList<>(Arrays.asList("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"));
            rules.add(lan);
        }

        public void normalize() {
            if (defaultAction == null || defaultAction.isEmpty()) defaultAction = "proxy";
            if (selectedProxyId == null) selectedProxyId = "";
            if (proxies == null) proxies = new ArrayList<>();
            if (dns == null) dns = new DNSConfig();
            if (mitm == null) mitm = new MITMConfig();
            if (rules == null) rules = new ArrayList<>();
            if (appFilter == null) appFilter = new AppFilterConfig();
            if (appFilter.mode == null) appFilter.mode = AppFilterMode.EXCLUDE;
            if (appFilter.packages == null) appFilter.packages = new ArrayList<>();
            for (RuleConfig r : rules) {
                if (r.apps == null) r.apps = new ArrayList<>();
                if (r.domains == null) r.domains = new ArrayList<>();
                if (r.domainSuffix == null) r.domainSuffix = new ArrayList<>();
                if (r.domainRegex == null) r.domainRegex = new ArrayList<>();
                if (r.cidrs == null) r.cidrs = new ArrayList<>();
                if (r.ports == null) r.ports = new ArrayList<>();
                if (r.protocols == null) r.protocols = new ArrayList<>();
                if (r.urlPaths == null) r.urlPaths = new ArrayList<>();
                if (r.methods == null) r.methods = new ArrayList<>();
            }
        }

        public EngineConfig toEngineConfig(String caDir) {
            normalize();
            EngineConfig ec = new EngineConfig();
            ec.mtu = mtu;
            ec.defaultAction = defaultAction;
            ec.defaultProxyId = selectedProxyId;
            ec.proxies = proxies;
            ec.dns = dns;
            ec.mitm = mitm.copy();
            ec.mitm.caDir = caDir;
            ec.rules = rules;
            return ec;
        }

        public ProxyProfile getSelectedProxy() {
            if (proxies == null) return null;
            for (ProxyProfile p : proxies) {
                if (p.id != null && p.id.equals(selectedProxyId)) {
                    return p;
                }
            }
            return null;
        }
    }

    public static class EngineStats {
        public boolean running = false;
        @SerializedName("bytes_up")
        public long bytesUp = 0;
        @SerializedName("bytes_down")
        public long bytesDown = 0;
        @SerializedName("active_tcp")
        public long activeTcp = 0;
        @SerializedName("active_udp")
        public long activeUdp = 0;
        @SerializedName("total_tcp")
        public long totalTcp = 0;
        @SerializedName("total_udp")
        public long totalUdp = 0;
        @SerializedName("blocked_count")
        public long blockedCount = 0;
        @SerializedName("mitm_count")
        public long mitmCount = 0;
        @SerializedName("uptime_sec")
        public long uptimeSec = 0;
    }

    public static class TrafficEvent {
        public long ts = 0;
        public String proto = "";
        public String action = "";
        @SerializedName("proxy_id")
        public String proxyId = "";
        @SerializedName("rule_id")
        public String ruleId = "";
        public int uid = 0;
        public String app = "";
        public String host = "";
        @SerializedName("dst_ip")
        public String dstIp = "";
        @SerializedName("dst_port")
        public int dstPort = 0;
        public String method = "";
        public String path = "";
        public int status = 0;
        public String detail = "";
    }

    public static class CAInfo {
        public boolean ok = false;
        @SerializedName("cert_path")
        public String certPath = "";
        public String fingerprint = "";
        @SerializedName("cert_pem")
        public String certPem = "";
        public String error = "";
    }

    public static class ProxyTestRequest {
        public ProxyProfile proxy;
        @SerializedName("target_host")
        public String targetHost = "1.1.1.1";
        @SerializedName("target_port")
        public int targetPort = 80;

        public ProxyTestRequest(ProxyProfile proxy) {
            this.proxy = proxy;
        }
    }

    public static class ProxyTestResult {
        public boolean ok = false;
        @SerializedName("latency_ms")
        public long latencyMs = 0;
        public String error = "";
    }

    public static class NetworkProbeRequest {
        @SerializedName("vpn_running")
        public boolean vpnRunning = false;
        public ProxyProfile proxy;
        @SerializedName("default_action")
        public String defaultAction = "proxy";
        public DNSConfig dns = new DNSConfig();
    }

    public static class IPProbeInfo {
        public String ip = "";
        public String country = "";
        public String isp = "";
        @SerializedName("latency_ms")
        public long latencyMs = 0;
        public String error = "";
    }

    public static class DNSLeakInfo {
        public String status = "unknown";
        public String summary = "";
        @SerializedName("dns_server_ip")
        public String dnsServerIp = "";
        @SerializedName("dns_geo")
        public String dnsGeo = "";
        @SerializedName("edns_ip")
        public String ednsIp = "";
        @SerializedName("edns_geo")
        public String ednsGeo = "";
        @SerializedName("direct_dns_ip")
        public String directDnsIp = "";
        @SerializedName("direct_dns_geo")
        public String directDnsGeo = "";
        @SerializedName("fake_ip_enabled")
        public boolean fakeIpEnabled = false;
    }

    public static class NetworkProbeResult {
        public boolean ok = false;
        @SerializedName("direct_ipv4")
        public IPProbeInfo directIpv4 = new IPProbeInfo();
        @SerializedName("direct_ipv6")
        public IPProbeInfo directIpv6 = new IPProbeInfo();
        @SerializedName("proxy_ipv4")
        public IPProbeInfo proxyIpv4 = new IPProbeInfo();
        @SerializedName("proxy_ipv6")
        public IPProbeInfo proxyIpv6 = new IPProbeInfo();
        @SerializedName("dns_leak")
        public DNSLeakInfo dnsLeak = new DNSLeakInfo();
        @SerializedName("checked_at_ms")
        public long checkedAtMs = 0;
        public String error = "";
    }

    public static List<String> safeList(List<String> list) {
        return list != null ? list : Collections.emptyList();
    }
}
