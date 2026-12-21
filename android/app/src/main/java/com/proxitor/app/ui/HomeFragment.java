package com.proxitor.app.ui;

import android.content.res.ColorStateList;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.proxitor.app.R;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.EngineStats;
import com.proxitor.app.data.Models.ProxyProfile;
import com.proxitor.app.vpn.VpnStateHolder;

import java.util.Locale;

public class HomeFragment extends Fragment implements MainActivity.Refreshable {

    private TextView tvVpnTitle, tvStatusMsg, tvActiveProxy;
    private MaterialButton btnToggleVpn;
    private TextView tvStatUp, tvStatDown, tvStatTcp, tvStatUdp, tvStatBlocked, tvStatMitm;
    private Chip chipRouteProxy, chipRouteDirect, chipRouteBlock;
    private MaterialSwitch swDnsFakeIp, swMitmEnabled, swMitmGlobal, swDropQuic, swAutoBypassPinning;
    private TextView tvDnsSubtitle;

    private boolean binding = false;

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

        tvStatUp = view.findViewById(R.id.tvStatUp);
        tvStatDown = view.findViewById(R.id.tvStatDown);
        tvStatTcp = view.findViewById(R.id.tvStatTcp);
        tvStatUdp = view.findViewById(R.id.tvStatUdp);
        tvStatBlocked = view.findViewById(R.id.tvStatBlocked);
        tvStatMitm = view.findViewById(R.id.tvStatMitm);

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

        refreshUi();
    }

    private void setDefaultRoute(String action) {
        if (binding) return;
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;
        AppConfigState st = act.getConfig();
        st.defaultAction = action;
        act.updateConfig(st);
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

        int primaryColor = ContextCompat.getColor(requireContext(), R.color.md_primary);
        int errorColor = ContextCompat.getColor(requireContext(), R.color.md_error);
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

        tvStatUp.setText("Up: " + formatBytes(stats.bytesUp));
        tvStatDown.setText("Down: " + formatBytes(stats.bytesDown));
        tvStatTcp.setText("TCP: " + stats.activeTcp + " (" + stats.totalTcp + ")");
        tvStatUdp.setText("UDP: " + stats.activeUdp + " (" + stats.totalUdp + ")");
        tvStatBlocked.setText("Blocked: " + stats.blockedCount);
        tvStatMitm.setText("MITM: " + stats.mitmCount);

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

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb);
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }
}
