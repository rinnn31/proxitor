package com.proxitor.app.ui;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.proxitor.app.R;
import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.ProxyProfile;
import com.proxitor.app.data.Models.ProxyTestRequest;
import com.proxitor.app.data.Models.ProxyTestResult;
import com.proxitor.app.nativebridge.ProxitorNative;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class ProxiesFragment extends Fragment implements MainActivity.Refreshable {

    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Map<String, String> testStatus = new HashMap<>();
    private ProxyAdapter adapter;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_proxies, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        MaterialButton btnAdd = view.findViewById(R.id.btnAddProxy);
        RecyclerView rv = view.findViewById(R.id.rvProxies);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));
        adapter = new ProxyAdapter();
        rv.setAdapter(adapter);

        btnAdd.setOnClickListener(v -> {
            String shortId = UUID.randomUUID().toString().substring(0, 6);
            ProxyProfile p = new ProxyProfile("proxy-" + shortId, "New Proxy", "socks5", "", 1080);
            showProxyDialog(p);
        });

        refreshUi();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    @Override
    public void refreshUi() {
        if (adapter == null || getActivity() == null) return;
        MainActivity act = (MainActivity) getActivity();
        AppConfigState cfg = act.getConfig();
        adapter.submit(cfg.proxies, cfg.selectedProxyId);
    }

    private void testProxy(ProxyProfile profile) {
        testStatus.put(profile.id, "Testing...");
        adapter.notifyDataSetChanged();

        executor.execute(() -> {
            ProxyTestResult res;
            try {
                String reqJson = ConfigRepository.GSON.toJson(new ProxyTestRequest(profile));
                String respJson = ProxitorNative.nativeTestProxy(reqJson);
                res = ConfigRepository.GSON.fromJson(respJson, ProxyTestResult.class);
                if (res == null) {
                    res = new ProxyTestResult();
                    res.error = "empty response";
                }
            } catch (Exception e) {
                res = new ProxyTestResult();
                res.error = e.getMessage() != null ? e.getMessage() : "error";
            }
            String msg = res.ok ? ("OK (" + res.latencyMs + " ms)") : ("Fail: " + res.error);
            mainHandler.post(() -> {
                if (!isAdded()) return;
                testStatus.put(profile.id, msg);
                adapter.notifyDataSetChanged();
            });
        });
    }

    private void showProxyDialog(ProxyProfile initial) {
        final ProxyProfile draft = initial.copy();
        int pad = (int) (16 * getResources().getDisplayMetrics().density);

        ScrollView scroll = new ScrollView(requireContext());
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad, pad, pad);
        scroll.addView(box);

        EditText etName = addField(box, "Name", draft.name, InputType.TYPE_CLASS_TEXT);

        TextView tvProto = new TextView(requireContext());
        tvProto.setText("Protocol");
        box.addView(tvProto);

        ChipGroup cgProto = new ChipGroup(requireContext());
        cgProto.setSingleSelection(true);
        cgProto.setSelectionRequired(true);
        String[] protos = {"socks5", "http", "https", "socks4", "socks4a", "direct"};
        for (String pr : protos) {
            Chip c = new Chip(requireContext());
            c.setText(pr.toUpperCase(Locale.US));
            c.setCheckable(true);
            c.setChecked(pr.equals(draft.type));
            c.setTag(pr);
            cgProto.addView(c);
        }
        box.addView(cgProto);

        EditText etHost = addField(box, "Host / IP", draft.host, InputType.TYPE_CLASS_TEXT);
        EditText etPort = addField(box, "Port", String.valueOf(draft.port), InputType.TYPE_CLASS_NUMBER);
        EditText etUser = addField(box, "Username / UserID", draft.username, InputType.TYPE_CLASS_TEXT);
        EditText etPass = addField(box, "Password", draft.password, InputType.TYPE_CLASS_TEXT);
        EditText etSni = addField(box, "TLS SNI", draft.sni, InputType.TYPE_CLASS_TEXT);

        CheckBox cbSkipVerify = new CheckBox(requireContext());
        cbSkipVerify.setText("Allow self-signed cert");
        cbSkipVerify.setChecked(draft.insecureSkipVerify);
        box.addView(cbSkipVerify);

        TextView tvUdp = new TextView(requireContext());
        tvUdp.setText("UDP Fallback");
        box.addView(tvUdp);

        ChipGroup cgUdp = new ChipGroup(requireContext());
        cgUdp.setSingleSelection(true);
        cgUdp.setSelectionRequired(true);
        Chip chipBlock = new Chip(requireContext());
        chipBlock.setText("BLOCK");
        chipBlock.setCheckable(true);
        chipBlock.setChecked(!"direct".equals(draft.udpPolicy));
        Chip chipDirect = new Chip(requireContext());
        chipDirect.setText("DIRECT");
        chipDirect.setCheckable(true);
        chipDirect.setChecked("direct".equals(draft.udpPolicy));
        cgUdp.addView(chipBlock);
        cgUdp.addView(chipDirect);
        box.addView(cgUdp);

        Runnable updateVisibility = () -> {
            String t = draft.type;
            boolean isDirect = "direct".equals(t);
            boolean isSocks4 = "socks4".equals(t) || "socks4a".equals(t);
            boolean isHttps = "https".equals(t);
            boolean needsUdpFallback = "http".equals(t) || "https".equals(t) || isSocks4;

            etHost.setVisibility(isDirect ? View.GONE : View.VISIBLE);
            etPort.setVisibility(isDirect ? View.GONE : View.VISIBLE);
            etUser.setVisibility(isDirect ? View.GONE : View.VISIBLE);
            etPass.setVisibility((isDirect || isSocks4) ? View.GONE : View.VISIBLE);
            etSni.setVisibility(isHttps ? View.VISIBLE : View.GONE);
            cbSkipVerify.setVisibility(isHttps ? View.VISIBLE : View.GONE);
            tvUdp.setVisibility(needsUdpFallback ? View.VISIBLE : View.GONE);
            cgUdp.setVisibility(needsUdpFallback ? View.VISIBLE : View.GONE);
        };
        updateVisibility.run();

        cgProto.setOnCheckedStateChangeListener((group, checkedIds) -> {
            if (!checkedIds.isEmpty()) {
                View selected = group.findViewById(checkedIds.get(0));
                if (selected != null && selected.getTag() instanceof String) {
                    draft.type = (String) selected.getTag();
                    updateVisibility.run();
                }
            }
        });

        new MaterialAlertDialogBuilder(requireContext())
                .setTitle("Proxy Profile")
                .setView(scroll)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Save", (d, w) -> {
                    MainActivity act = (MainActivity) getActivity();
                    if (act == null) return;

                    draft.name = etName.getText().toString().trim();
                    draft.host = etHost.getText().toString().trim();
                    int port = 1080;
                    try {
                        port = Integer.parseInt(etPort.getText().toString().trim());
                    } catch (NumberFormatException ignored) {
                    }
                    draft.port = Math.max(1, Math.min(65535, port));
                    draft.username = etUser.getText().toString();
                    draft.password = etPass.getText().toString();
                    draft.sni = etSni.getText().toString().trim();
                    draft.insecureSkipVerify = cbSkipVerify.isChecked();
                    draft.udpPolicy = chipDirect.isChecked() ? "direct" : "block";

                    AppConfigState cfg = act.getConfig();
                    boolean found = false;
                    for (int i = 0; i < cfg.proxies.size(); i++) {
                        if (cfg.proxies.get(i).id.equals(draft.id)) {
                            cfg.proxies.set(i, draft);
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        cfg.proxies.add(draft);
                    }
                    if (cfg.selectedProxyId == null || cfg.selectedProxyId.isEmpty()) {
                        cfg.selectedProxyId = draft.id;
                    }
                    act.updateConfig(cfg);
                })
                .show();
    }

    private EditText addField(LinearLayout parent, String hint, String value, int inputType) {
        EditText et = new EditText(requireContext());
        et.setHint(hint);
        et.setText(value != null ? value : "");
        et.setInputType(inputType);
        et.setSingleLine(true);
        parent.addView(et);
        return et;
    }

    private class ProxyAdapter extends RecyclerView.Adapter<ProxyAdapter.VH> {
        private List<ProxyProfile> items = new ArrayList<>();
        private String selectedId = "";

        void submit(List<ProxyProfile> list, String selId) {
            this.items = list != null ? new ArrayList<>(list) : new ArrayList<>();
            this.selectedId = selId != null ? selId : "";
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_proxy, parent, false);
            return new VH(v);
        }

        @Override
        public void onBindViewHolder(@NonNull VH h, int position) {
            ProxyProfile p = items.get(position);
            boolean selected = p.id.equals(selectedId);

            h.rbSelect.setChecked(selected);
            h.rbSelect.setOnClickListener(v -> {
                MainActivity act = (MainActivity) getActivity();
                if (act == null) return;
                AppConfigState cfg = act.getConfig();
                cfg.selectedProxyId = p.id;
                act.updateConfig(cfg);
            });

            String title = (p.name != null && !p.name.trim().isEmpty()) ? p.name : p.id;
            h.tvName.setText(title);

            StringBuilder detail = new StringBuilder();
            detail.append(p.type.toUpperCase(Locale.US)).append(" ").append(p.host).append(":").append(p.port);
            if (p.username != null && !p.username.trim().isEmpty()) {
                detail.append(" [Auth]");
            }
            if (!"socks5".equals(p.type) && !"direct".equals(p.type)) {
                detail.append(" [UDP:").append(p.udpPolicy).append("]");
            } else {
                detail.append(" [UDP]");
            }
            h.tvDetail.setText(detail.toString());

            String ts = testStatus.get(p.id);
            if (ts != null) {
                h.tvTestStatus.setVisibility(View.VISIBLE);
                h.tvTestStatus.setText(ts);
            } else {
                h.tvTestStatus.setVisibility(View.GONE);
            }

            h.btnEdit.setOnClickListener(v -> showProxyDialog(p));
            h.btnTest.setOnClickListener(v -> testProxy(p));

            if (items.size() > 1) {
                h.btnDelete.setVisibility(View.VISIBLE);
                h.btnDelete.setOnClickListener(v -> {
                    MainActivity act = (MainActivity) getActivity();
                    if (act == null) return;
                    AppConfigState cfg = act.getConfig();
                    cfg.proxies.removeIf(item -> item.id.equals(p.id));
                    if (selected) {
                        cfg.selectedProxyId = cfg.proxies.isEmpty() ? "" : cfg.proxies.get(0).id;
                    }
                    act.updateConfig(cfg);
                });
            } else {
                h.btnDelete.setVisibility(View.GONE);
            }
        }

        @Override
        public int getItemCount() {
            return items.size();
        }

        class VH extends RecyclerView.ViewHolder {
            RadioButton rbSelect;
            TextView tvName, tvDetail, tvTestStatus;
            MaterialButton btnEdit, btnTest, btnDelete;

            VH(@NonNull View v) {
                super(v);
                rbSelect = v.findViewById(R.id.rbSelectProxy);
                tvName = v.findViewById(R.id.tvProxyName);
                tvDetail = v.findViewById(R.id.tvProxyDetail);
                tvTestStatus = v.findViewById(R.id.tvProxyTestStatus);
                btnEdit = v.findViewById(R.id.btnProxyEdit);
                btnTest = v.findViewById(R.id.btnProxyTest);
                btnDelete = v.findViewById(R.id.btnProxyDelete);
            }
        }
    }
}
