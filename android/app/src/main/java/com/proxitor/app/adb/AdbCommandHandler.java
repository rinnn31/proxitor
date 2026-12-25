package com.proxitor.app.adb;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;

import androidx.core.content.ContextCompat;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.AppFilterMode;
import com.proxitor.app.data.Models.CAInfo;
import com.proxitor.app.data.Models.DNSConfig;
import com.proxitor.app.data.Models.EngineStats;
import com.proxitor.app.data.Models.MITMConfig;
import com.proxitor.app.data.Models.ProxyProfile;
import com.proxitor.app.data.Models.ProxyTestRequest;
import com.proxitor.app.data.Models.ProxyTestResult;
import com.proxitor.app.data.Models.RuleConfig;
import com.proxitor.app.nativebridge.ProxitorNative;
import com.proxitor.app.vpn.ProxitorVpnService;
import com.proxitor.app.vpn.VpnStateHolder;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Executes ADB broadcast commands against Proxitor's repository, VPN service, and native core.
 * Returns compact JSON responses suitable for `adb shell am broadcast` ordered result data.
 */
public final class AdbCommandHandler {

    private static final int PROTOCOL_VERSION = 1;
    private static final Gson COMPACT_GSON = new GsonBuilder().disableHtmlEscaping().create();

    private static final Set<String> VALID_PROXY_TYPES = new HashSet<>(Arrays.asList(
            "direct", "http", "https", "socks4", "socks4a", "socks5"
    ));
    private static final Set<String> VALID_ACTIONS = new HashSet<>(Arrays.asList(
            "proxy", "direct", "block"
    ));
    private static final Set<String> VALID_UDP_POLICIES = new HashSet<>(Arrays.asList(
            "block", "direct"
    ));

    public static final class Result {
        public final boolean ok;
        public final String json;

        private Result(boolean ok, String json) {
            this.ok = ok;
            this.json = json;
        }

        public static Result ok(Object data) {
            JsonObject obj = new JsonObject();
            obj.addProperty("ok", true);
            if (data != null) {
                JsonElement el = COMPACT_GSON.toJsonTree(data);
                obj.add("data", el);
            }
            return new Result(true, COMPACT_GSON.toJson(obj));
        }

        public static Result error(String message) {
            JsonObject obj = new JsonObject();
            obj.addProperty("ok", false);
            obj.addProperty("error", message != null ? message : "unknown error");
            return new Result(false, COMPACT_GSON.toJson(obj));
        }
    }

    private AdbCommandHandler() {
    }

    public static Result handle(Context context, Intent intent) {
        if (intent == null) {
            return Result.error("Missing intent");
        }
        String cmd = getString(intent, "cmd");
        if (cmd == null || cmd.trim().isEmpty()) {
            return Result.error("Missing required extra 'cmd'");
        }
        cmd = cmd.trim().toLowerCase(Locale.US);

        ConfigRepository repo = new ConfigRepository(context);
        try {
            switch (cmd) {
                // Group 1: VPN & Status
                case "ping":
                    return handlePing(context);
                case "vpn.status":
                    return handleVpnStatus(repo);
                case "vpn.start":
                    return handleVpnStart(context, repo, intent);
                case "vpn.stop":
                    return handleVpnStop(context);
                case "vpn.restart":
                    return handleVpnRestart(context);

                // Group 2: Proxies
                case "proxy.list":
                    return handleProxyList(repo);
                case "proxy.get":
                    return handleProxyGet(repo, intent);
                case "proxy.upsert":
                    return handleProxyUpsert(context, repo, intent);
                case "proxy.delete":
                    return handleProxyDelete(context, repo, intent);
                case "proxy.select":
                    return handleProxySelect(context, repo, intent);
                case "proxy.test":
                    return handleProxyTest(repo, intent);

                // Group 3: Rules & Hot-Reload
                case "rule.list":
                    return handleRuleList(repo);
                case "rule.upsert":
                    return handleRuleUpsert(repo, intent);
                case "rule.delete":
                    return handleRuleDelete(repo, intent);
                case "rule.toggle":
                    return handleRuleToggle(repo, intent);
                case "rule.import":
                    return handleRuleImport(repo, intent);
                case "rule.clear":
                    return handleRuleClear(repo, intent);
                case "rule.reload":
                    return handleRuleReload(repo);

                // Group 4: Per-App Filter
                case "appfilter.get":
                    return handleAppFilterGet(repo);
                case "appfilter.set_mode":
                    return handleAppFilterSetMode(context, repo, intent);
                case "appfilter.add":
                    return handleAppFilterModifyPackages(context, repo, intent, true);
                case "appfilter.remove":
                    return handleAppFilterModifyPackages(context, repo, intent, false);
                case "appfilter.set":
                    return handleAppFilterSet(context, repo, intent);

                // Group 5: DNS, MITM & Root CA
                case "dns.get":
                    return handleDnsGet(repo);
                case "dns.set":
                    return handleDnsSet(context, repo, intent);
                case "mitm.get":
                    return handleMitmGet(repo);
                case "mitm.set":
                    return handleMitmSet(context, repo, intent);
                case "ca.info":
                    return handleCaInfo(repo, intent);
                case "ca.export":
                    return handleCaExport(context, repo, intent);

                default:
                    return Result.error("Unknown command: " + cmd);
            }
        } catch (IllegalArgumentException e) {
            return Result.error(e.getMessage());
        } catch (Exception e) {
            return Result.error("Command failed: " + e.getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // Group 1: VPN & Status
    // -------------------------------------------------------------------------

    private static Result handlePing(Context context) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("app", "Proxitor");
        data.put("package", context.getPackageName());
        data.put("protocol", PROTOCOL_VERSION);
        try {
            PackageInfo pi = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            data.put("version_name", pi.versionName != null ? pi.versionName : "");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                data.put("version_code", pi.getLongVersionCode());
            } else {
                //noinspection deprecation
                data.put("version_code", pi.versionCode);
            }
        } catch (Exception ignored) {
        }
        return Result.ok(data);
    }

    private static Result handleVpnStatus(ConfigRepository repo) {
        AppConfigState state = repo.load();
        EngineStats stats = VpnStateHolder.getStats();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("running", VpnStateHolder.isRunning());
        data.put("status_message", VpnStateHolder.getStatusMessage());
        data.put("default_action", state.defaultAction);
        data.put("selected_proxy_id", state.selectedProxyId);
        data.put("selected_proxy", state.getSelectedProxy());
        data.put("mtu", state.mtu);
        data.put("uptime_sec", stats != null ? stats.uptimeSec : 0L);
        return Result.ok(data);
    }

    private static Result handleVpnStart(Context context, ConfigRepository repo, Intent intent) {
        String proxyId = getString(intent, "proxy_id");
        AppConfigState state = repo.load();
        if (proxyId != null && !proxyId.isEmpty()) {
            ProxyProfile found = findProxy(state, proxyId);
            if (found == null) {
                return Result.error("Proxy not found: " + proxyId);
            }
            state.selectedProxyId = found.id;
            saveAndNotify(repo, state);
        }

        if (VpnService.prepare(context) != null) {
            return Result.error("VPN permission not granted. Open Proxitor app and grant VPN permission once first.");
        }

        Intent svc = new Intent(context, ProxitorVpnService.class);
        svc.setAction(ProxitorVpnService.ACTION_START);
        ContextCompat.startForegroundService(context, svc);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("started", true);
        data.put("selected_proxy_id", state.selectedProxyId);
        return Result.ok(data);
    }

    private static Result handleVpnStop(Context context) {
        Intent svc = new Intent(context, ProxitorVpnService.class);
        svc.setAction(ProxitorVpnService.ACTION_STOP);
        context.startService(svc);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("stopped", true);
        return Result.ok(data);
    }

    private static Result handleVpnRestart(Context context) {
        if (VpnService.prepare(context) != null) {
            return Result.error("VPN permission not granted. Open Proxitor app and grant VPN permission once first.");
        }
        Intent svc = new Intent(context, ProxitorVpnService.class);
        svc.setAction(ProxitorVpnService.ACTION_RESTART);
        ContextCompat.startForegroundService(context, svc);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("restarted", true);
        return Result.ok(data);
    }

    // -------------------------------------------------------------------------
    // Group 2: Proxies
    // -------------------------------------------------------------------------

    private static Result handleProxyList(ConfigRepository repo) {
        AppConfigState state = repo.load();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("selected_proxy_id", state.selectedProxyId);
        data.put("default_action", state.defaultAction);
        data.put("proxies", state.proxies);
        return Result.ok(data);
    }

    private static Result handleProxyGet(ConfigRepository repo, Intent intent) {
        String id = requireString(intent, "id");
        AppConfigState state = repo.load();
        ProxyProfile p = findProxy(state, id);
        if (p == null) {
            return Result.error("Proxy not found: " + id);
        }
        return Result.ok(p);
    }

    private static Result handleProxyUpsert(Context context, ConfigRepository repo, Intent intent) throws IOException {
        AppConfigState state = repo.load();
        ProxyProfile incoming = parseProxyFromIntent(intent, state);

        if (!VALID_PROXY_TYPES.contains(incoming.type)) {
            return Result.error("Invalid proxy type: " + incoming.type + " (expected: direct|http|https|socks4|socks4a|socks5)");
        }
        if (!"direct".equals(incoming.type)) {
            if (incoming.host == null || incoming.host.trim().isEmpty()) {
                return Result.error("Proxy host is required");
            }
            if (incoming.port < 1 || incoming.port > 65535) {
                return Result.error("Proxy port must be between 1 and 65535");
            }
        }
        if (incoming.udpPolicy == null || incoming.udpPolicy.isEmpty()) {
            incoming.udpPolicy = "block";
        } else if (!VALID_UDP_POLICIES.contains(incoming.udpPolicy)) {
            return Result.error("Invalid udp_policy: " + incoming.udpPolicy + " (expected: block|direct)");
        }
        if (incoming.id == null || incoming.id.trim().isEmpty()) {
            incoming.id = generateProxyId(incoming);
        }
        if (incoming.name == null || incoming.name.trim().isEmpty()) {
            incoming.name = incoming.id;
        }

        boolean updated = false;
        for (int i = 0; i < state.proxies.size(); i++) {
            if (incoming.id.equals(state.proxies.get(i).id)) {
                state.proxies.set(i, incoming);
                updated = true;
                break;
            }
        }
        if (!updated) {
            state.proxies.add(incoming);
        }

        boolean select = getBool(intent, "select", false);
        if (select) {
            state.selectedProxyId = incoming.id;
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("updated", updated);
        data.put("selected", select);
        data.put("restarted", restarted);
        data.put("proxy", incoming);
        return Result.ok(data);
    }

    private static Result handleProxyDelete(Context context, ConfigRepository repo, Intent intent) {
        String id = requireString(intent, "id");
        AppConfigState state = repo.load();
        boolean removed = false;
        Iterator<ProxyProfile> it = state.proxies.iterator();
        while (it.hasNext()) {
            if (id.equals(it.next().id)) {
                it.remove();
                removed = true;
                break;
            }
        }
        if (!removed) {
            return Result.error("Proxy not found: " + id);
        }
        if (id.equals(state.selectedProxyId)) {
            state.selectedProxyId = "";
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("deleted", id);
        data.put("selected_proxy_id", state.selectedProxyId);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    private static Result handleProxySelect(Context context, ConfigRepository repo, Intent intent) {
        AppConfigState state = repo.load();
        String id = getString(intent, "id");
        String defaultAction = getString(intent, "default_action");

        if (id == null && defaultAction == null) {
            return Result.error("Provide 'id' and/or 'default_action'");
        }
        if (id != null && !id.isEmpty()) {
            if (findProxy(state, id) == null) {
                return Result.error("Proxy not found: " + id);
            }
            state.selectedProxyId = id;
        }
        if (defaultAction != null && !defaultAction.isEmpty()) {
            String normalized = defaultAction.trim().toLowerCase(Locale.US);
            if (!VALID_ACTIONS.contains(normalized)) {
                return Result.error("Invalid default_action: " + defaultAction + " (expected: proxy|direct|block)");
            }
            state.defaultAction = normalized;
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("selected_proxy_id", state.selectedProxyId);
        data.put("default_action", state.defaultAction);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    private static Result handleProxyTest(ConfigRepository repo, Intent intent) throws IOException {
        AppConfigState state = repo.load();
        ProxyProfile targetProxy;

        String rawJson = resolveJsonPayload(intent);
        String uri = getString(intent, "uri");
        if (rawJson != null || uri != null || hasExtra(intent, "host")) {
            targetProxy = parseProxyFromIntent(intent, state);
        } else {
            String id = getString(intent, "id");
            if (id == null || id.isEmpty()) {
                id = state.selectedProxyId;
            }
            targetProxy = findProxy(state, id);
            if (targetProxy == null) {
                return Result.error("Proxy not found: " + (id != null ? id : "(none selected)"));
            }
        }

        ProxyTestRequest req = new ProxyTestRequest(targetProxy);
        String targetHost = getString(intent, "target_host");
        if (targetHost != null && !targetHost.trim().isEmpty()) {
            req.targetHost = targetHost.trim();
        }
        Integer targetPort = getInt(intent, "target_port");
        if (targetPort != null && targetPort > 0 && targetPort <= 65535) {
            req.targetPort = targetPort;
        }

        String rawResp = ProxitorNative.nativeTestProxy(COMPACT_GSON.toJson(req));
        ProxyTestResult res = COMPACT_GSON.fromJson(rawResp, ProxyTestResult.class);
        if (res == null) {
            return Result.error("Empty response from nativeTestProxy");
        }
        if (!res.ok) {
            return Result.error(res.error != null && !res.error.isEmpty() ? res.error : "Proxy test failed");
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("proxy_id", targetProxy.id);
        data.put("target_host", req.targetHost);
        data.put("target_port", req.targetPort);
        data.put("latency_ms", res.latencyMs);
        return Result.ok(data);
    }

    // -------------------------------------------------------------------------
    // Group 3: Rules & Hot-Reload
    // -------------------------------------------------------------------------

    private static Result handleRuleList(ConfigRepository repo) {
        AppConfigState state = repo.load();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("count", state.rules.size());
        data.put("rules", state.rules);
        return Result.ok(data);
    }

    private static Result handleRuleUpsert(ConfigRepository repo, Intent intent) throws IOException {
        AppConfigState state = repo.load();
        RuleConfig incoming = parseRuleFromIntent(intent, state);

        if (incoming.action == null || incoming.action.trim().isEmpty()) {
            incoming.action = "block";
        } else {
            incoming.action = incoming.action.trim().toLowerCase(Locale.US);
        }
        if (!VALID_ACTIONS.contains(incoming.action)) {
            return Result.error("Invalid rule action: " + incoming.action + " (expected: block|proxy|direct)");
        }
        if (incoming.id == null || incoming.id.trim().isEmpty()) {
            incoming.id = "rule-" + (state.rules.size() + 1) + "-" + (System.currentTimeMillis() % 100000);
        }
        normalizeRule(incoming);

        boolean updated = false;
        for (int i = 0; i < state.rules.size(); i++) {
            if (incoming.id.equals(state.rules.get(i).id)) {
                state.rules.set(i, incoming);
                updated = true;
                break;
            }
        }
        if (!updated) {
            state.rules.add(incoming);
        }
        saveAndNotify(repo, state);

        String reloadErr = maybeHotReloadRules(state, intent);
        if (reloadErr != null) {
            return Result.error("Rule saved but hot-reload failed: " + reloadErr);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("updated", updated);
        data.put("hot_reloaded", VpnStateHolder.isRunning() && getBool(intent, "reload", true));
        data.put("rule", incoming);
        return Result.ok(data);
    }

    private static Result handleRuleDelete(ConfigRepository repo, Intent intent) {
        String id = requireString(intent, "id");
        AppConfigState state = repo.load();
        boolean removed = false;
        Iterator<RuleConfig> it = state.rules.iterator();
        while (it.hasNext()) {
            if (id.equals(it.next().id)) {
                it.remove();
                removed = true;
                break;
            }
        }
        if (!removed) {
            return Result.error("Rule not found: " + id);
        }
        saveAndNotify(repo, state);

        String reloadErr = maybeHotReloadRules(state, intent);
        if (reloadErr != null) {
            return Result.error("Rule deleted but hot-reload failed: " + reloadErr);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("deleted", id);
        data.put("hot_reloaded", VpnStateHolder.isRunning() && getBool(intent, "reload", true));
        return Result.ok(data);
    }

    private static Result handleRuleToggle(ConfigRepository repo, Intent intent) {
        String id = requireString(intent, "id");
        AppConfigState state = repo.load();
        RuleConfig target = findRule(state, id);
        if (target == null) {
            return Result.error("Rule not found: " + id);
        }
        Boolean explicit = getBoolNullable(intent, "enabled");
        target.enabled = explicit != null ? explicit : !target.enabled;
        saveAndNotify(repo, state);

        String reloadErr = maybeHotReloadRules(state, intent);
        if (reloadErr != null) {
            return Result.error("Rule toggled but hot-reload failed: " + reloadErr);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("id", target.id);
        data.put("enabled", target.enabled);
        data.put("hot_reloaded", VpnStateHolder.isRunning() && getBool(intent, "reload", true));
        return Result.ok(data);
    }

    private static Result handleRuleImport(ConfigRepository repo, Intent intent) throws IOException {
        String raw = resolveJsonPayload(intent);
        if (raw == null || raw.trim().isEmpty()) {
            return Result.error("Provide rules JSON via 'json', 'json_b64', or 'file'");
        }
        List<RuleConfig> imported = ConfigRepository.parseRulesJson(raw);
        AppConfigState state = repo.load();
        state.rules = imported;
        saveAndNotify(repo, state);

        String reloadErr = maybeHotReloadRules(state, intent);
        if (reloadErr != null) {
            return Result.error("Rules imported but hot-reload failed: " + reloadErr);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("count", imported.size());
        data.put("hot_reloaded", VpnStateHolder.isRunning() && getBool(intent, "reload", true));
        return Result.ok(data);
    }

    private static Result handleRuleClear(ConfigRepository repo, Intent intent) {
        AppConfigState state = repo.load();
        int prev = state.rules.size();
        state.rules = new ArrayList<>();
        saveAndNotify(repo, state);

        String reloadErr = maybeHotReloadRules(state, intent);
        if (reloadErr != null) {
            return Result.error("Rules cleared but hot-reload failed: " + reloadErr);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("cleared", prev);
        data.put("hot_reloaded", VpnStateHolder.isRunning() && getBool(intent, "reload", true));
        return Result.ok(data);
    }

    private static Result handleRuleReload(ConfigRepository repo) {
        if (!VpnStateHolder.isRunning()) {
            return Result.error("VPN is not running");
        }
        AppConfigState state = repo.load();
        String rulesJson = ConfigRepository.exportRulesJson(state.rules);
        String err = ProxitorNative.nativeReloadRules(rulesJson);
        if (err != null && !err.isEmpty()) {
            return Result.error(err);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("reloaded", true);
        data.put("count", state.rules.size());
        return Result.ok(data);
    }

    // -------------------------------------------------------------------------
    // Group 4: Per-App Filter
    // -------------------------------------------------------------------------

    private static Result handleAppFilterGet(ConfigRepository repo) {
        AppConfigState state = repo.load();
        return Result.ok(state.appFilter);
    }

    private static Result handleAppFilterSetMode(Context context, ConfigRepository repo, Intent intent) {
        AppFilterMode mode = parseAppFilterMode(requireString(intent, "mode"));
        AppConfigState state = repo.load();
        state.appFilter.mode = mode;
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("app_filter", state.appFilter);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    private static Result handleAppFilterModifyPackages(Context context, ConfigRepository repo, Intent intent, boolean add) {
        String raw = getString(intent, "packages");
        if (raw == null || raw.trim().isEmpty()) {
            raw = getString(intent, "package");
        }
        List<String> items = splitCsv(raw);
        if (items.isEmpty()) {
            return Result.error("Provide 'packages' (comma-separated) or 'package'");
        }
        AppConfigState state = repo.load();
        if (add) {
            for (String pkg : items) {
                if (!state.appFilter.packages.contains(pkg)) {
                    state.appFilter.packages.add(pkg);
                }
            }
        } else {
            state.appFilter.packages.removeAll(items);
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("app_filter", state.appFilter);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    private static Result handleAppFilterSet(Context context, ConfigRepository repo, Intent intent) {
        AppFilterMode mode = parseAppFilterMode(requireString(intent, "mode"));
        String raw = getString(intent, "packages");
        List<String> items = splitCsv(raw);

        AppConfigState state = repo.load();
        state.appFilter.mode = mode;
        state.appFilter.packages = new ArrayList<>();
        for (String pkg : items) {
            if (!state.appFilter.packages.contains(pkg)) {
                state.appFilter.packages.add(pkg);
            }
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("app_filter", state.appFilter);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    // -------------------------------------------------------------------------
    // Group 5: DNS, MITM & Root CA
    // -------------------------------------------------------------------------

    private static Result handleDnsGet(ConfigRepository repo) {
        return Result.ok(repo.load().dns);
    }

    private static Result handleDnsSet(Context context, ConfigRepository repo, Intent intent) throws IOException {
        AppConfigState state = repo.load();
        String rawJson = resolveJsonPayload(intent);
        if (rawJson != null) {
            DNSConfig parsed = COMPACT_GSON.fromJson(rawJson, DNSConfig.class);
            if (parsed == null) {
                return Result.error("Invalid DNS JSON");
            }
            state.dns = parsed.copy();
        } else {
            DNSConfig dns = state.dns;
            Boolean enabled = getBoolNullable(intent, "enabled");
            if (enabled != null) dns.enabled = enabled;

            Boolean fakeIpEnabled = getBoolNullable(intent, "fake_ip_enabled");
            if (fakeIpEnabled != null) dns.fakeIpEnabled = fakeIpEnabled;

            String fakeIpCidr = getString(intent, "fake_ip_cidr");
            if (fakeIpCidr != null && !fakeIpCidr.trim().isEmpty()) dns.fakeIpCidr = fakeIpCidr.trim();

            if (hasExtra(intent, "fake_ip_bypass")) {
                dns.fakeIpBypass = splitCsv(getString(intent, "fake_ip_bypass"));
            }
            if (hasExtra(intent, "upstream_servers")) {
                dns.upstreamServers = splitCsv(getString(intent, "upstream_servers"));
            }
            Integer timeoutMs = getInt(intent, "query_timeout_ms");
            if (timeoutMs != null && timeoutMs > 0) dns.queryTimeoutMs = timeoutMs;
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("dns", state.dns);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    private static Result handleMitmGet(ConfigRepository repo) {
        return Result.ok(repo.load().mitm);
    }

    private static Result handleMitmSet(Context context, ConfigRepository repo, Intent intent) throws IOException {
        AppConfigState state = repo.load();
        String rawJson = resolveJsonPayload(intent);
        if (rawJson != null) {
            MITMConfig parsed = COMPACT_GSON.fromJson(rawJson, MITMConfig.class);
            if (parsed == null) {
                return Result.error("Invalid MITM JSON");
            }
            String prevCaDir = state.mitm.caDir;
            state.mitm = parsed.copy();
            if (state.mitm.caDir == null || state.mitm.caDir.isEmpty()) {
                state.mitm.caDir = prevCaDir;
            }
        } else {
            MITMConfig mitm = state.mitm;
            Boolean enabled = getBoolNullable(intent, "enabled");
            if (enabled != null) mitm.enabled = enabled;

            Boolean globalMode = getBoolNullable(intent, "global_mode");
            if (globalMode != null) mitm.globalMode = globalMode;

            if (hasExtra(intent, "include_domains")) {
                mitm.includeDomains = splitCsv(getString(intent, "include_domains"));
            }
            if (hasExtra(intent, "exclude_domains")) {
                mitm.excludeDomains = splitCsv(getString(intent, "exclude_domains"));
            }
            Boolean dropQuic = getBoolNullable(intent, "drop_quic_on_mitm");
            if (dropQuic != null) mitm.dropQuicOnMitm = dropQuic;

            Boolean autoBypass = getBoolNullable(intent, "auto_bypass_pinning_errors");
            if (autoBypass != null) mitm.autoBypassPinningErrors = autoBypass;

            Boolean insecureUpstream = getBoolNullable(intent, "insecure_upstream");
            if (insecureUpstream != null) mitm.insecureUpstream = insecureUpstream;

            Integer maxCache = getInt(intent, "max_cert_cache_size");
            if (maxCache != null && maxCache > 0) mitm.maxCertCacheSize = maxCache;
        }
        saveAndNotify(repo, state);

        boolean restarted = maybeRestartVpn(context, intent);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("mitm", state.mitm);
        data.put("restarted", restarted);
        return Result.ok(data);
    }

    private static Result handleCaInfo(ConfigRepository repo, Intent intent) {
        CAInfo info = ensureCa(repo);
        if (!info.ok) {
            return Result.error(info.error != null && !info.error.isEmpty() ? info.error : "Failed to ensure CA");
        }
        boolean includePem = getBool(intent, "include_pem", false);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("cert_path", info.certPath);
        data.put("fingerprint", info.fingerprint);
        if (includePem) {
            data.put("cert_pem", info.certPem);
        }
        return Result.ok(data);
    }

    private static Result handleCaExport(Context context, ConfigRepository repo, Intent intent) throws IOException {
        CAInfo info = ensureCa(repo);
        if (!info.ok) {
            return Result.error(info.error != null && !info.error.isEmpty() ? info.error : "Failed to ensure CA");
        }

        String destPath = getString(intent, "dest");
        File destFile;
        if (destPath != null && !destPath.trim().isEmpty()) {
            destFile = new File(destPath.trim());
        } else {
            File extDir = context.getExternalFilesDir(null);
            if (extDir == null) {
                return Result.error("External files directory unavailable; pass explicit 'dest' path");
            }
            destFile = new File(extDir, "proxitor-ca.crt");
        }

        File parent = destFile.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }

        byte[] content;
        if (info.certPem != null && !info.certPem.isEmpty()) {
            content = info.certPem.getBytes(StandardCharsets.UTF_8);
        } else {
            content = readFileBytes(new File(info.certPath));
        }

        try (FileOutputStream fos = new FileOutputStream(destFile)) {
            fos.write(content);
        }

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("exported_path", destFile.getAbsolutePath());
        data.put("fingerprint", info.fingerprint);
        data.put("bytes", content.length);
        return Result.ok(data);
    }

    // -------------------------------------------------------------------------
    // Parsing & Helpers
    // -------------------------------------------------------------------------

    private static ProxyProfile parseProxyFromIntent(Intent intent, AppConfigState state) throws IOException {
        String rawJson = resolveJsonPayload(intent);
        if (rawJson != null) {
            ProxyProfile p = COMPACT_GSON.fromJson(rawJson, ProxyProfile.class);
            if (p == null) {
                throw new IllegalArgumentException("Invalid proxy JSON");
            }
            if (p.type != null) p.type = p.type.trim().toLowerCase(Locale.US);
            return p;
        }

        String id = getString(intent, "id");
        ProxyProfile existing = (id != null && !id.isEmpty()) ? findProxy(state, id) : null;
        ProxyProfile p = existing != null ? existing.copy() : new ProxyProfile();
        if (id != null && !id.isEmpty()) {
            p.id = id.trim();
        }

        String uriStr = getString(intent, "uri");
        if (uriStr != null && !uriStr.trim().isEmpty()) {
            applyProxyUri(p, uriStr.trim());
        }

        String name = getString(intent, "name");
        if (name != null) p.name = name.trim();

        String type = getString(intent, "type");
        if (type != null && !type.trim().isEmpty()) p.type = type.trim().toLowerCase(Locale.US);

        String host = getString(intent, "host");
        if (host != null) p.host = host.trim();

        Integer port = getInt(intent, "port");
        if (port != null) p.port = port;

        String username = getString(intent, "username");
        if (username != null) p.username = username;

        String password = getString(intent, "password");
        if (password != null) p.password = password;

        String sni = getString(intent, "sni");
        if (sni != null) p.sni = sni.trim();

        Boolean insecure = getBoolNullable(intent, "insecure_skip_verify");
        if (insecure != null) p.insecureSkipVerify = insecure;

        String customCaPem = getString(intent, "custom_ca_pem");
        if (customCaPem != null) p.customCaPem = customCaPem;

        String udpPolicy = getString(intent, "udp_policy");
        if (udpPolicy != null && !udpPolicy.trim().isEmpty()) p.udpPolicy = udpPolicy.trim().toLowerCase(Locale.US);

        Integer dialTimeout = getInt(intent, "dial_timeout_ms");
        if (dialTimeout != null && dialTimeout > 0) p.dialTimeoutMs = dialTimeout;

        Integer udpIdle = getInt(intent, "udp_idle_timeout_sec");
        if (udpIdle != null && udpIdle > 0) p.udpIdleTimeoutSec = udpIdle;

        return p;
    }

    private static void applyProxyUri(ProxyProfile p, String uriStr) {
        URI uri;
        try {
            uri = URI.create(uriStr);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid proxy URI: " + uriStr);
        }
        String scheme = uri.getScheme();
        if (scheme == null || scheme.isEmpty()) {
            throw new IllegalArgumentException("Proxy URI missing scheme (e.g. socks5://host:port)");
        }
        p.type = scheme.toLowerCase(Locale.US);
        if (!"direct".equals(p.type)) {
            if (uri.getHost() == null || uri.getHost().isEmpty()) {
                throw new IllegalArgumentException("Proxy URI missing host");
            }
            p.host = uri.getHost();
            if (uri.getPort() > 0) {
                p.port = uri.getPort();
            } else {
                p.port = defaultPortForType(p.type);
            }
        }
        String userInfo = uri.getRawUserInfo();
        if (userInfo != null && !userInfo.isEmpty()) {
            int colon = userInfo.indexOf(':');
            if (colon >= 0) {
                p.username = urlDecode(userInfo.substring(0, colon));
                p.password = urlDecode(userInfo.substring(colon + 1));
            } else {
                p.username = urlDecode(userInfo);
                p.password = "";
            }
        }
    }

    private static int defaultPortForType(String type) {
        switch (type) {
            case "http":
                return 8080;
            case "https":
                return 443;
            case "socks4":
            case "socks4a":
            case "socks5":
            default:
                return 1080;
        }
    }

    private static String urlDecode(String s) {
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static String generateProxyId(ProxyProfile p) {
        String base = p.type + "-" + (p.host != null ? p.host : "direct") + "-" + p.port;
        return base.replaceAll("[^a-zA-Z0-9._-]", "_").toLowerCase(Locale.US);
    }

    private static RuleConfig parseRuleFromIntent(Intent intent, AppConfigState state) throws IOException {
        String rawJson = resolveJsonPayload(intent);
        if (rawJson != null) {
            RuleConfig r = COMPACT_GSON.fromJson(rawJson, RuleConfig.class);
            if (r == null) {
                throw new IllegalArgumentException("Invalid rule JSON");
            }
            return r;
        }

        String id = getString(intent, "id");
        RuleConfig existing = (id != null && !id.isEmpty()) ? findRule(state, id) : null;
        RuleConfig r = existing != null ? existing.copy() : new RuleConfig();
        if (id != null && !id.isEmpty()) r.id = id.trim();

        Boolean enabled = getBoolNullable(intent, "enabled");
        if (enabled != null) r.enabled = enabled;

        String action = getString(intent, "action");
        if (action != null && !action.trim().isEmpty()) r.action = action.trim().toLowerCase(Locale.US);

        String proxyId = getString(intent, "proxy_id");
        if (proxyId != null) r.proxyId = proxyId.trim();

        Integer blockStatus = getInt(intent, "block_status");
        if (blockStatus != null && blockStatus > 0) r.blockStatus = blockStatus;

        if (hasExtra(intent, "apps")) r.apps = splitCsv(getString(intent, "apps"));
        if (hasExtra(intent, "domains")) r.domains = splitCsv(getString(intent, "domains"));
        if (hasExtra(intent, "domain_suffix")) r.domainSuffix = splitCsv(getString(intent, "domain_suffix"));
        if (hasExtra(intent, "domain_regex")) r.domainRegex = splitCsv(getString(intent, "domain_regex"));
        if (hasExtra(intent, "cidrs")) r.cidrs = splitCsv(getString(intent, "cidrs"));
        if (hasExtra(intent, "ports")) r.ports = splitCsv(getString(intent, "ports"));
        if (hasExtra(intent, "protocols")) r.protocols = splitCsv(getString(intent, "protocols"));
        if (hasExtra(intent, "url_paths")) r.urlPaths = splitCsv(getString(intent, "url_paths"));
        if (hasExtra(intent, "methods")) r.methods = splitCsv(getString(intent, "methods"));

        return r;
    }

    private static void normalizeRule(RuleConfig r) {
        if (r.id == null) r.id = "";
        if (r.action == null || r.action.isEmpty()) r.action = "block";
        if (r.proxyId == null) r.proxyId = "";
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

    private static AppFilterMode parseAppFilterMode(String raw) {
        String m = raw.trim().toUpperCase(Locale.US);
        try {
            return AppFilterMode.valueOf(m);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid app filter mode: " + raw + " (expected: all|include|exclude)");
        }
    }

    private static ProxyProfile findProxy(AppConfigState state, String id) {
        if (id == null || state.proxies == null) return null;
        for (ProxyProfile p : state.proxies) {
            if (id.equals(p.id)) return p;
        }
        return null;
    }

    private static RuleConfig findRule(AppConfigState state, String id) {
        if (id == null || state.rules == null) return null;
        for (RuleConfig r : state.rules) {
            if (id.equals(r.id)) return r;
        }
        return null;
    }

    private static CAInfo ensureCa(ConfigRepository repo) {
        String raw = ProxitorNative.nativeEnsureCA(repo.getCaDir().getAbsolutePath());
        CAInfo info = COMPACT_GSON.fromJson(raw, CAInfo.class);
        if (info == null) {
            info = new CAInfo();
            info.ok = false;
            info.error = "Empty response from nativeEnsureCA";
        }
        return info;
    }

    private static void saveAndNotify(ConfigRepository repo, AppConfigState state) {
        repo.save(state);
        VpnStateHolder.notifyConfigChanged();
    }

    private static String maybeHotReloadRules(AppConfigState state, Intent intent) {
        if (!VpnStateHolder.isRunning()) {
            return null;
        }
        if (!getBool(intent, "reload", true)) {
            return null;
        }
        String rulesJson = ConfigRepository.exportRulesJson(state.rules);
        String err = ProxitorNative.nativeReloadRules(rulesJson);
        return (err != null && !err.isEmpty()) ? err : null;
    }

    private static boolean maybeRestartVpn(Context context, Intent intent) {
        if (!getBool(intent, "restart", false)) {
            return false;
        }
        if (!VpnStateHolder.isRunning()) {
            return false;
        }
        if (VpnService.prepare(context) != null) {
            return false;
        }
        Intent svc = new Intent(context, ProxitorVpnService.class);
        svc.setAction(ProxitorVpnService.ACTION_RESTART);
        ContextCompat.startForegroundService(context, svc);
        return true;
    }

    private static String resolveJsonPayload(Intent intent) throws IOException {
        String json = getString(intent, "json");
        if (json != null && !json.trim().isEmpty()) {
            return json;
        }
        String b64 = getString(intent, "json_b64");
        if (b64 != null && !b64.trim().isEmpty()) {
            byte[] decoded = Base64.decode(b64.trim(), Base64.DEFAULT);
            return new String(decoded, StandardCharsets.UTF_8);
        }
        String filePath = getString(intent, "file");
        if (filePath != null && !filePath.trim().isEmpty()) {
            File f = new File(filePath.trim());
            if (!f.exists() || !f.canRead()) {
                throw new IllegalArgumentException("Cannot read file: " + filePath);
            }
            return new String(readFileBytes(f), StandardCharsets.UTF_8);
        }
        return null;
    }

    private static byte[] readFileBytes(File file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buf = new byte[(int) file.length()];
            int read = 0;
            while (read < buf.length) {
                int n = fis.read(buf, read, buf.length - read);
                if (n < 0) break;
                read += n;
            }
            return buf;
        }
    }

    private static List<String> splitCsv(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null || raw.trim().isEmpty()) {
            return out;
        }
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return out;
    }

    private static boolean hasExtra(Intent intent, String key) {
        Bundle extras = intent.getExtras();
        return extras != null && extras.containsKey(key);
    }

    private static String getString(Intent intent, String key) {
        Bundle extras = intent.getExtras();
        if (extras == null || !extras.containsKey(key)) return null;
        Object val = extras.get(key);
        return val != null ? String.valueOf(val) : null;
    }

    private static String requireString(Intent intent, String key) {
        String val = getString(intent, key);
        if (val == null || val.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing required extra '" + key + "'");
        }
        return val.trim();
    }

    private static Integer getInt(Intent intent, String key) {
        Bundle extras = intent.getExtras();
        if (extras == null || !extras.containsKey(key)) return null;
        Object val = extras.get(key);
        if (val == null) return null;
        if (val instanceof Number) {
            return ((Number) val).intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(val).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for '" + key + "': " + val);
        }
    }

    private static Boolean getBoolNullable(Intent intent, String key) {
        Bundle extras = intent.getExtras();
        if (extras == null || !extras.containsKey(key)) return null;
        Object val = extras.get(key);
        if (val == null) return null;
        if (val instanceof Boolean) {
            return (Boolean) val;
        }
        String s = String.valueOf(val).trim().toLowerCase(Locale.US);
        if ("true".equals(s) || "1".equals(s) || "yes".equals(s)) return true;
        if ("false".equals(s) || "0".equals(s) || "no".equals(s)) return false;
        throw new IllegalArgumentException("Invalid boolean for '" + key + "': " + val);
    }

    private static boolean getBool(Intent intent, String key, boolean def) {
        Boolean v = getBoolNullable(intent, key);
        return v != null ? v : def;
    }
}
