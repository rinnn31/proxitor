package com.proxitor.app.ui;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.res.ColorStateList;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.proxitor.app.R;
import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.DNSLeakInfo;
import com.proxitor.app.data.Models.EngineStats;
import com.proxitor.app.data.Models.IPProbeInfo;
import com.proxitor.app.data.Models.NetworkProbeRequest;
import com.proxitor.app.data.Models.NetworkProbeResult;
import com.proxitor.app.data.Models.ProxyProfile;
import com.proxitor.app.nativebridge.ProxitorNative;
import com.proxitor.app.vpn.VpnStateHolder;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public class HomeFragment extends Fragment implements MainActivity.Refreshable {

    private static final String GITHUB_URL = "https://github.com/rinnn31/proxitor";
    private static final ExecutorService PROBE_EXECUTOR = Executors.newSingleThreadExecutor();
    private static final AtomicBoolean PROBE_IN_FLIGHT = new AtomicBoolean(false);

    private TextView tvVpnTitle, tvStatusMsg, tvActiveProxy;
    private MaterialButton btnToggleVpn;

    private MaterialButton btnProbeNetwork;
    private TextView tvStatUp, tvStatDown;
    private TextView tvDirectIpv4, tvDirectIpv6, tvProxyIpv4, tvProxyIpv6;
    private TextView tvDnsLeakStatus, tvDnsLeakDetail, tvIpv6TunnelStatus;
    private TextView tvPrivateDnsWarn, tvProbeTimestamp;

    private Chip chipRouteProxy, chipRouteDirect, chipRouteBlock;
    private MaterialSwitch swDnsFakeIp, swMitmEnabled, swMitmGlobal, swDropQuic, swAutoBypassPinning;
    private TextView tvDnsSubtitle;

    private boolean binding = false;
    private String lastProbeContextKey = null;

    private final VpnStateHolder.Listener vpnListener = this::refreshUi;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_home, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        tvVpnTitle = view.findViewById(R.id.tvVpnTitle);
        tvStatusMsg = view.findViewById(R.id.tvStatusMsg);
        tvActiveProxy = view.findViewById(R.id.tvActiveProxy);
        btnToggleVpn = view.findViewById(R.id.btnToggleVpn);

        btnProbeNetwork = view.findViewById(R.id.btnProbeNetwork);
        tvStatUp = view.findViewById(R.id.tvStatUp);
        tvStatDown = view.findViewById(R.id.tvStatDown);
        tvDirectIpv4 = view.findViewById(R.id.tvDirectIpv4);
        tvDirectIpv6 = view.findViewById(R.id.tvDirectIpv6);
        tvProxyIpv4 = view.findViewById(R.id.tvProxyIpv4);
        tvProxyIpv6 = view.findViewById(R.id.tvProxyIpv6);
        tvDnsLeakStatus = view.findViewById(R.id.tvDnsLeakStatus);
        tvDnsLeakDetail = view.findViewById(R.id.tvDnsLeakDetail);
        tvIpv6TunnelStatus = view.findViewById(R.id.tvIpv6TunnelStatus);
        tvPrivateDnsWarn = view.findViewById(R.id.tvPrivateDnsWarn);
        tvProbeTimestamp = view.findViewById(R.id.tvProbeTimestamp);

        chipRouteProxy = view.findViewById(R.id.chipRouteProxy);
        chipRouteDirect = view.findViewById(R.id.chipRouteDirect);
        chipRouteBlock = view.findViewById(R.id.chipRouteBlock);

        swDnsFakeIp = view.findViewById(R.id.swDnsFakeIp);
        tvDnsSubtitle = view.findViewById(R.id.tvDnsSubtitle);
        swMitmEnabled = view.findViewById(R.id.swMitmEnabled);
        swMitmGlobal = view.findViewById(R.id.swMitmGlobal);
        swDropQuic = view.findViewById(R.id.swDropQuic);
        swAutoBypassPinning = view.findViewById(R.id.swAutoBypassPinning);

        btnToggleVpn.setOnClickListener(v -> {
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            if (VpnStateHolder.isRunning()) {
                act.stopVpn();
            } else {
                act.startVpnWithPermission();
            }
        });

        btnProbeNetwork.setOnClickListener(v -> triggerNetworkProbe());

        chipRouteProxy.setOnClickListener(v -> setDefaultRoute("proxy"));
        chipRouteDirect.setOnClickListener(v -> setDefaultRoute("direct"));
        chipRouteBlock.setOnClickListener(v -> setDefaultRoute("block"));

        swDnsFakeIp.setOnCheckedChangeListener((btn, checked) -> {
            if (binding) return;
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            AppConfigState st = act.getConfig();
            st.dns.enabled = checked;
            st.dns.fakeIpEnabled = checked;
            act.updateConfig(st);
        });

        swMitmEnabled.setOnCheckedChangeListener((btn, checked) -> {
            if (binding) return;
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            AppConfigState st = act.getConfig();
            st.mitm.enabled = checked;
            act.updateConfig(st);
        });

        swMitmGlobal.setOnCheckedChangeListener((btn, checked) -> {
            if (binding) return;
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            AppConfigState st = act.getConfig();
            st.mitm.globalMode = checked;
            act.updateConfig(st);
        });

        swDropQuic.setOnCheckedChangeListener((btn, checked) -> {
            if (binding) return;
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            AppConfigState st = act.getConfig();
            st.mitm.dropQuicOnMitm = checked;
            act.updateConfig(st);
        });

        swAutoBypassPinning.setOnCheckedChangeListener((btn, checked) -> {
            if (binding) return;
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            AppConfigState st = act.getConfig();
            st.mitm.autoBypassPinningErrors = checked;
            act.updateConfig(st);
        });

        TextView tvAppVersion = view.findViewById(R.id.tvAppVersion);
        TextView tvGithubLink = view.findViewById(R.id.tvGithubLink);
        tvAppVersion.setText(resolveAppVersion(requireContext()));
        tvGithubLink.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(GITHUB_URL)));
            } catch (Exception e) {
                Toast.makeText(requireContext(), GITHUB_URL, Toast.LENGTH_SHORT).show();
            }
        });

        refreshUi();

        if (VpnStateHolder.getProbeResult() == null && !VpnStateHolder.isProbing()) {
            triggerNetworkProbe();
        }
    }

    private void setDefaultRoute(String action) {
        if (binding) return;
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;
        AppConfigState st = act.getConfig();
        st.defaultAction = action;
        act.updateConfig(st);
    }

    private void triggerNetworkProbe() {
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;
        if (!PROBE_IN_FLIGHT.compareAndSet(false, true)) {
            return;
        }

        AppConfigState cfg = act.getConfig();
        NetworkProbeRequest req = new NetworkProbeRequest();
        req.vpnRunning = VpnStateHolder.isRunning();
        ProxyProfile activeProxy = cfg.getSelectedProxy();
        req.proxy = activeProxy != null ? activeProxy.copy() : null;
        req.defaultAction = cfg.defaultAction;
        req.dns = cfg.dns != null ? cfg.dns.copy() : new com.proxitor.app.data.Models.DNSConfig();
        final String reqJson = ConfigRepository.GSON.toJson(req);

        VpnStateHolder.setProbing(true);
        PROBE_EXECUTOR.execute(() -> {
            try {
                String raw = ProxitorNative.nativeProbeNetwork(reqJson);
                NetworkProbeResult result = ConfigRepository.GSON.fromJson(raw, NetworkProbeResult.class);
                if (result == null) {
                    result = new NetworkProbeResult();
                    result.ok = false;
                    result.error = "Empty probe response";
                }
                VpnStateHolder.setProbeResult(result);
            } catch (Throwable t) {
                NetworkProbeResult err = new NetworkProbeResult();
                err.ok = false;
                err.error = t.getMessage() != null ? t.getMessage() : "Probe failed";
                err.checkedAtMs = System.currentTimeMillis();
                VpnStateHolder.setProbeResult(err);
            } finally {
                PROBE_IN_FLIGHT.set(false);
            }
        });
    }

    @Override
    public void onStart() {
        super.onStart();
        VpnStateHolder.addListener(vpnListener);
        refreshUi();
    }

    @Override
    public void onStop() {
        super.onStop();
        VpnStateHolder.removeListener(vpnListener);
    }

    @Override
    public void refreshUi() {
        if (getView() == null || getContext() == null) return;
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;

        AppConfigState cfg = act.getConfig();
        boolean running = VpnStateHolder.isRunning();
        String status = VpnStateHolder.getStatusMessage();
        EngineStats stats = VpnStateHolder.getStats();

        String contextKey = running + "|" + cfg.defaultAction + "|" + cfg.selectedProxyId
                + "|" + (cfg.dns != null && cfg.dns.enabled && cfg.dns.fakeIpEnabled);
        if (lastProbeContextKey != null && !lastProbeContextKey.equals(contextKey)) {
            lastProbeContextKey = contextKey;
            triggerNetworkProbe();
        } else if (lastProbeContextKey == null) {
            lastProbeContextKey = contextKey;
        }

        int primaryColor = ContextCompat.getColor(requireContext(), R.color.md_primary);
        int safeColor = ContextCompat.getColor(requireContext(), R.color.md_tertiary);
        int warningColor = ContextCompat.getColor(requireContext(), R.color.md_warning);
        int errorColor = ContextCompat.getColor(requireContext(), R.color.md_error);
        int textColor = ContextCompat.getColor(requireContext(), R.color.md_on_surface);
        int mutedColor = ContextCompat.getColor(requireContext(), R.color.md_on_surface_variant);

        tvVpnTitle.setText(running ? "VPN ACTIVE" : "VPN STOPPED");
        tvVpnTitle.setTextColor(running ? primaryColor : mutedColor);
        tvStatusMsg.setText(status);

        ProxyProfile activeProxy = cfg.getSelectedProxy();
        if (activeProxy != null) {
            String label = (activeProxy.name != null && !activeProxy.name.trim().isEmpty())
                    ? activeProxy.name : activeProxy.id;
            tvActiveProxy.setVisibility(View.VISIBLE);
            tvActiveProxy.setText("Proxy: " + label + " (" + activeProxy.type.toUpperCase(Locale.US)
                    + " " + activeProxy.host + ":" + activeProxy.port + ")");
        } else {
            tvActiveProxy.setVisibility(View.GONE);
        }

        btnToggleVpn.setText(running ? "Disconnect VPN" : "Connect VPN");
        btnToggleVpn.setBackgroundTintList(ColorStateList.valueOf(running ? errorColor : primaryColor));

        // Live Up / Down Bytes + Speed
        long upRate = VpnStateHolder.getUpRateBps();
        long downRate = VpnStateHolder.getDownRateBps();
        tvStatUp.setText("↑ " + formatBytes(stats.bytesUp) + " (" + formatBytes(upRate) + "/s)");
        tvStatDown.setText("↓ " + formatBytes(stats.bytesDown) + " (" + formatBytes(downRate) + "/s)");

        // Probe state & results
        boolean probing = VpnStateHolder.isProbing();
        btnProbeNetwork.setEnabled(!probing);
        btnProbeNetwork.setText(probing ? "Checking..." : "Check");

        NetworkProbeResult probe = VpnStateHolder.getProbeResult();
        if (probe != null) {
            bindIpRow(tvDirectIpv4, probe.directIpv4, textColor, mutedColor);
            bindIpRow(tvDirectIpv6, probe.directIpv6, textColor, mutedColor);
            bindIpRow(tvProxyIpv4, probe.proxyIpv4, primaryColor, mutedColor);
            bindIpRow(tvProxyIpv6, probe.proxyIpv6, primaryColor, mutedColor);
            bindDnsLeak(probe.dnsLeak, safeColor, warningColor, errorColor, mutedColor);

            if (probe.checkedAtMs > 0) {
                String timeStr = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date(probe.checkedAtMs));
                tvProbeTimestamp.setText(probing
                        ? "Refreshing IP & DNS leak checks..."
                        : "Last checked: " + timeStr);
            } else if (probe.error != null && !probe.error.isEmpty()) {
                tvProbeTimestamp.setText("Probe error: " + probe.error);
            }
        } else {
            tvDirectIpv4.setText(probing ? "Checking..." : "—");
            tvDirectIpv6.setText(probing ? "Checking..." : "—");
            tvProxyIpv4.setText(probing ? "Checking..." : "—");
            tvProxyIpv6.setText(probing ? "Checking..." : "—");
            tvDnsLeakStatus.setText(probing ? "Checking..." : "Not checked");
            tvDnsLeakStatus.setTextColor(mutedColor);
            tvDnsLeakDetail.setVisibility(View.GONE);
            tvProbeTimestamp.setText(probing
                    ? "Running Direct/Proxy IP & DNS leak checks..."
                    : "Tap Check to inspect Direct/Proxy IPs & DNS leak");
        }

        // IPv6 TUN protection indicator
        if (running) {
            tvIpv6TunnelStatus.setText("Protected (::/0 captured in TUN)");
            tvIpv6TunnelStatus.setTextColor(safeColor);
        } else {
            tvIpv6TunnelStatus.setText("Ready (::/0 route enabled on connect)");
            tvIpv6TunnelStatus.setTextColor(mutedColor);
        }

        // Android Private DNS (DoT) warning
        String privateDns = detectPrivateDnsServer(requireContext());
        if (privateDns != null) {
            tvPrivateDnsWarn.setVisibility(View.VISIBLE);
            tvPrivateDnsWarn.setText("⚠ Android Private DNS active (" + privateDns + ") — may bypass VPN UDP/53");
        } else {
            tvPrivateDnsWarn.setVisibility(View.GONE);
        }

        binding = true;
        chipRouteProxy.setChecked("proxy".equals(cfg.defaultAction));
        chipRouteDirect.setChecked("direct".equals(cfg.defaultAction));
        chipRouteBlock.setChecked("block".equals(cfg.defaultAction));

        swDnsFakeIp.setChecked(cfg.dns.enabled && cfg.dns.fakeIpEnabled);
        tvDnsSubtitle.setText("Zero DNS leak + instant domain routing (" + cfg.dns.fakeIpCidr + ")");
        swMitmEnabled.setChecked(cfg.mitm.enabled);
        swMitmGlobal.setChecked(cfg.mitm.globalMode);
        swDropQuic.setChecked(cfg.mitm.dropQuicOnMitm);
        swAutoBypassPinning.setChecked(cfg.mitm.autoBypassPinningErrors);
        binding = false;
    }

    private static void bindIpRow(TextView tv, IPProbeInfo info, int activeColor, int mutedColor) {
        if (info == null) {
            tv.setText("—");
            tv.setTextColor(mutedColor);
            return;
        }
        if (info.ip != null && !info.ip.isEmpty()) {
            StringBuilder sb = new StringBuilder(info.ip);
            StringBuilder meta = new StringBuilder();
            if (info.country != null && !info.country.isEmpty()) {
                meta.append(info.country);
            }
            if (info.isp != null && !info.isp.isEmpty()) {
                if (meta.length() > 0) meta.append(" • ");
                meta.append(info.isp);
            }
            if (info.latencyMs > 0) {
                if (meta.length() > 0) meta.append(" • ");
                meta.append(info.latencyMs).append("ms");
            }
            if (meta.length() > 0) {
                sb.append(" (").append(meta).append(")");
            }
            tv.setText(sb.toString());
            tv.setTextColor(activeColor);
        } else {
            String err = (info.error != null && !info.error.isEmpty()) ? info.error : "Unavailable";
            tv.setText(err);
            tv.setTextColor(mutedColor);
        }
    }

    private void bindDnsLeak(DNSLeakInfo dns, int safeColor, int warningColor, int errorColor, int mutedColor) {
        if (dns == null) {
            tvDnsLeakStatus.setText("Unknown");
            tvDnsLeakStatus.setTextColor(mutedColor);
            tvDnsLeakDetail.setVisibility(View.GONE);
            return;
        }
        String st = dns.status != null ? dns.status.toLowerCase(Locale.US) : "unknown";
        String summary = (dns.summary != null && !dns.summary.isEmpty()) ? dns.summary : st;
        switch (st) {
            case "safe":
                tvDnsLeakStatus.setText("SAFE • " + summary);
                tvDnsLeakStatus.setTextColor(safeColor);
                break;
            case "leaked":
                tvDnsLeakStatus.setText("LEAKED • " + summary);
                tvDnsLeakStatus.setTextColor(errorColor);
                break;
            case "warning":
            case "direct":
                tvDnsLeakStatus.setText(st.toUpperCase(Locale.US) + " • " + summary);
                tvDnsLeakStatus.setTextColor(warningColor);
                break;
            case "disconnected":
                tvDnsLeakStatus.setText(summary);
                tvDnsLeakStatus.setTextColor(mutedColor);
                break;
            default:
                tvDnsLeakStatus.setText(summary);
                tvDnsLeakStatus.setTextColor(mutedColor);
                break;
        }

        if (dns.dnsServerIp != null && !dns.dnsServerIp.isEmpty()) {
            StringBuilder detail = new StringBuilder("Resolver: ").append(dns.dnsServerIp);
            if (dns.dnsGeo != null && !dns.dnsGeo.isEmpty()) {
                detail.append(" (").append(dns.dnsGeo).append(")");
            }
            tvDnsLeakDetail.setVisibility(View.VISIBLE);
            tvDnsLeakDetail.setText(detail.toString());
        } else {
            tvDnsLeakDetail.setVisibility(View.GONE);
        }
    }

    @Nullable
    private static String detectPrivateDnsServer(Context ctx) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null;
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return null;
            Network active = cm.getActiveNetwork();
            if (active == null) return null;
            LinkProperties lp = cm.getLinkProperties(active);
            if (lp == null || !lp.isPrivateDnsActive()) return null;
            String host = lp.getPrivateDnsServerName();
            return (host != null && !host.isEmpty()) ? host : "Automatic";
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String resolveAppVersion(Context ctx) {
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0);
            String name = (pi.versionName != null && !pi.versionName.isEmpty()) ? pi.versionName : "1.0.0";
            long code = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? pi.getLongVersionCode()
                    : pi.versionCode;
            return "v" + name + " (" + code + ")";
        } catch (Exception ignored) {
            return "v1.0.0";
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb);
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }
}
