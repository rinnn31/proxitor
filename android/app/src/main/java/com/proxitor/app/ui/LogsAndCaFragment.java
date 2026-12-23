package com.proxitor.app.ui;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.ChipGroup;
import com.proxitor.app.R;
import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.CAInfo;
import com.proxitor.app.data.Models.TrafficEvent;
import com.proxitor.app.nativebridge.ProxitorNative;
import com.proxitor.app.vpn.VpnStateHolder;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class LogsAndCaFragment extends Fragment implements MainActivity.Refreshable {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private TextView tvCaFingerprint, tvLiveTrafficTitle;
    private MaterialButton btnExportCa;
    private LogAdapter adapter;

    private CAInfo caInfo;
    private String filterAction = "all";

    private final VpnStateHolder.Listener vpnListener = this::refreshUi;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_logs, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        tvCaFingerprint = view.findViewById(R.id.tvCaFingerprint);
        btnExportCa = view.findViewById(R.id.btnExportCa);
        tvLiveTrafficTitle = view.findViewById(R.id.tvLiveTrafficTitle);
        MaterialButton btnClear = view.findViewById(R.id.btnClearLogs);
        ChipGroup chipGroup = view.findViewById(R.id.chipGroupLogFilter);

        RecyclerView rv = view.findViewById(R.id.rvLogs);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));
        adapter = new LogAdapter();
        rv.setAdapter(adapter);

        btnExportCa.setOnClickListener(v -> {
            MainActivity act = (MainActivity) getActivity();
            if (act != null && caInfo != null && caInfo.ok) {
                act.shareCaCertificate(caInfo.certPath);
            }
        });

        btnClear.setOnClickListener(v -> VpnStateHolder.clearEvents());

        chipGroup.setOnCheckedStateChangeListener((group, checkedIds) -> {
            if (checkedIds.isEmpty()) return;
            int id = checkedIds.get(0);
            if (id == R.id.chipLogBlock) filterAction = "block";
            else if (id == R.id.chipLogProxy) filterAction = "proxy";
            else if (id == R.id.chipLogDirect) filterAction = "direct";
            else if (id == R.id.chipLogMitmErr) filterAction = "mitm_error";
            else filterAction = "all";
            refreshUi();
        });

        loadCaInfo();
        refreshUi();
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
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private void loadCaInfo() {
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;
        final String caDir = act.getCaDir();
        executor.execute(() -> {
            CAInfo info = null;
            try {
                String raw = ProxitorNative.nativeEnsureCA(caDir);
                info = ConfigRepository.GSON.fromJson(raw, CAInfo.class);
            } catch (Exception ignored) {
            }
            final CAInfo result = info;
            mainHandler.post(() -> {
                if (!isAdded()) return;
                caInfo = result;
                if (result != null && result.ok) {
                    String fp = result.fingerprint != null ? result.fingerprint : "";
                    if (fp.length() > 28) fp = fp.substring(0, 28) + "...";
                    tvCaFingerprint.setText("SHA-256: " + fp);
                    btnExportCa.setEnabled(true);
                } else {
                    tvCaFingerprint.setText(result != null && result.error != null && !result.error.isEmpty()
                            ? result.error : "Root CA unavailable");
                    btnExportCa.setEnabled(false);
                }
            });
        });
    }

    @Override
    public void refreshUi() {
        if (adapter == null || getContext() == null) return;
        List<TrafficEvent> all = VpnStateHolder.getEvents();
        List<TrafficEvent> filtered = new ArrayList<>();
        for (TrafficEvent ev : all) {
            if ("all".equals(filterAction) || filterAction.equalsIgnoreCase(ev.action)) {
                filtered.add(ev);
            }
        }
        tvLiveTrafficTitle.setText("Live Traffic (" + filtered.size() + ")");
        adapter.submit(filtered);
    }

    private class LogAdapter extends RecyclerView.Adapter<LogAdapter.VH> {
        private List<TrafficEvent> items = new ArrayList<>();

        void submit(List<TrafficEvent> list) {
            this.items = list;
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_log, parent, false);
            return new VH(v);
        }

        @Override
        public void onBindViewHolder(@NonNull VH h, int position) {
            TrafficEvent ev = items.get(position);
            String ts = ev.ts > 0 ? timeFmt.format(new Date(ev.ts)) : "";
            String action = ev.action != null ? ev.action : "";
            String proto = ev.proto != null ? ev.proto : "";
            String method = ev.method != null ? ev.method : "";
            String status = ev.status > 0 ? String.valueOf(ev.status) : "";

            h.tvHeader.setText(ts + "  [" + action.toUpperCase(Locale.US) + "]  "
                    + proto.toUpperCase(Locale.US) + " " + method + " " + status);

            int colorRes = R.color.md_primary;
            if ("block".equals(action) || "mitm_error".equals(action)) colorRes = R.color.md_error;
            else if ("direct".equals(action)) colorRes = R.color.md_tertiary;
            h.tvHeader.setTextColor(ContextCompat.getColor(requireContext(), colorRes));

            StringBuilder target = new StringBuilder();
            target.append((ev.host != null && !ev.host.isEmpty()) ? ev.host : (ev.dstIp != null ? ev.dstIp : ""));
            if (ev.dstPort > 0 && ev.dstPort != 80 && ev.dstPort != 443) {
                target.append(":").append(ev.dstPort);
            }
            if (ev.path != null && !ev.path.isEmpty()) {
                target.append(ev.path);
            }
            h.tvTarget.setText(target.toString());

            List<String> meta = new ArrayList<>();
            if (ev.ruleId != null && !ev.ruleId.isEmpty()) meta.add("rule=" + ev.ruleId);
            if (ev.proxyId != null && !ev.proxyId.isEmpty()) meta.add("via=" + ev.proxyId);
            if (ev.app != null && !ev.app.isEmpty()) meta.add("app=" + ev.app);
            if (ev.detail != null && !ev.detail.isEmpty()) meta.add(ev.detail);

            if (meta.isEmpty()) {
                h.tvMeta.setVisibility(View.GONE);
            } else {
                h.tvMeta.setVisibility(View.VISIBLE);
                h.tvMeta.setText(String.join(" | ", meta));
            }
        }

        @Override
        public int getItemCount() {
            return items.size();
        }

        class VH extends RecyclerView.ViewHolder {
            TextView tvHeader, tvTarget, tvMeta;

            VH(@NonNull View v) {
                super(v);
                tvHeader = v.findViewById(R.id.tvLogHeader);
                tvTarget = v.findViewById(R.id.tvLogTarget);
                tvMeta = v.findViewById(R.id.tvLogMeta);
            }
        }
    }
}
