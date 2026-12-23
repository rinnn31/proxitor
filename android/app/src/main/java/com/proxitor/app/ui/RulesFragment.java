package com.proxitor.app.ui;

import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.proxitor.app.R;
import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.RuleConfig;
import com.proxitor.app.vpn.VpnStateHolder;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

public class RulesFragment extends Fragment implements MainActivity.Refreshable {

    private MaterialButton btnHotReload;
    private RuleAdapter adapter;
    private final VpnStateHolder.Listener vpnListener = this::refreshUi;

    private final ActivityResultLauncher<String> exportLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("application/json"), this::exportToUri);

    private final ActivityResultLauncher<String[]> importLauncher =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), this::importFromUri);

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_rules, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        MaterialButton btnAddRule = view.findViewById(R.id.btnAddRule);
        MaterialButton btnImport = view.findViewById(R.id.btnImportRules);
        MaterialButton btnExport = view.findViewById(R.id.btnExportRules);
        MaterialButton btnEditJson = view.findViewById(R.id.btnEditJson);
        btnHotReload = view.findViewById(R.id.btnHotReload);

        RecyclerView rv = view.findViewById(R.id.rvRules);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));
        adapter = new RuleAdapter();
        rv.setAdapter(adapter);

        btnAddRule.setOnClickListener(v -> {
            RuleConfig r = new RuleConfig();
            r.id = "rule-" + UUID.randomUUID().toString().substring(0, 5);
            r.action = "block";
            showRuleDialog(r);
        });

        btnImport.setOnClickListener(v ->
                importLauncher.launch(new String[]{"application/json", "text/plain", "*/*"}));

        btnExport.setOnClickListener(v ->
                exportLauncher.launch("proxitor-rules.json"));

        btnEditJson.setOnClickListener(v -> showJsonDialog());

        btnHotReload.setOnClickListener(v -> {
            MainActivity act = (MainActivity) getActivity();
            if (act != null) {
                act.hotReloadRules();
                Toast.makeText(requireContext(), "Rules hot-reloaded", Toast.LENGTH_SHORT).show();
            }
        });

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
    public void refreshUi() {
        if (adapter == null || getActivity() == null) return;
        MainActivity act = (MainActivity) getActivity();
        btnHotReload.setVisibility(VpnStateHolder.isRunning() ? View.VISIBLE : View.GONE);
        adapter.submit(act.getConfig().rules);
    }

    private void exportToUri(Uri uri) {
        if (uri == null || getActivity() == null) return;
        MainActivity act = (MainActivity) getActivity();
        try (OutputStream out = requireContext().getContentResolver().openOutputStream(uri)) {
            if (out == null) throw new IllegalStateException("Cannot open output file");
            String raw = ConfigRepository.exportRulesJson(act.getConfig().rules);
            out.write(raw.getBytes(StandardCharsets.UTF_8));
            Toast.makeText(requireContext(), "Exported " + act.getConfig().rules.size() + " rules", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(requireContext(), "Export failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void importFromUri(Uri uri) {
        if (uri == null || getActivity() == null) return;
        MainActivity act = (MainActivity) getActivity();
        try (InputStream inp = requireContext().getContentResolver().openInputStream(uri)) {
            if (inp == null) throw new IllegalStateException("Cannot read file");
            BufferedReader br = new BufferedReader(new InputStreamReader(inp, StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            List<RuleConfig> parsed = ConfigRepository.parseRulesJson(sb.toString());
            AppConfigState cfg = act.getConfig();
            cfg.rules = parsed;
            act.updateConfig(cfg);
            if (VpnStateHolder.isRunning()) {
                act.hotReloadRules();
            }
            Toast.makeText(requireContext(), "Imported " + parsed.size() + " rules", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(requireContext(), "Import failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void showJsonDialog() {
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;
        int pad = (int) (16 * getResources().getDisplayMetrics().density);

        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad, pad, pad);

        EditText etJson = new EditText(requireContext());
        etJson.setText(ConfigRepository.exportRulesJson(act.getConfig().rules));
        etJson.setMinLines(8);
        etJson.setMaxLines(14);
        etJson.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        box.addView(etJson);

        new MaterialAlertDialogBuilder(requireContext())
                .setTitle("Edit Rules JSON")
                .setView(box)
                .setNegativeButton("Close", null)
                .setPositiveButton("Apply", (d, w) -> {
                    try {
                        List<RuleConfig> parsed = ConfigRepository.parseRulesJson(etJson.getText().toString());
                        AppConfigState cfg = act.getConfig();
                        cfg.rules = parsed;
                        act.updateConfig(cfg);
                        if (VpnStateHolder.isRunning()) {
                            act.hotReloadRules();
                        }
                    } catch (Exception e) {
                        Toast.makeText(requireContext(), "Invalid JSON: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .show();
    }

    private void showRuleDialog(RuleConfig initial) {
        final RuleConfig draft = initial.copy();
        int pad = (int) (16 * getResources().getDisplayMetrics().density);

        ScrollView scroll = new ScrollView(requireContext());
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad, pad, pad);
        scroll.addView(box);

        EditText etId = addField(box, "Rule ID", draft.id);

        TextView tvAct = new TextView(requireContext());
        tvAct.setText("Action");
        box.addView(tvAct);

        ChipGroup cgAct = new ChipGroup(requireContext());
        cgAct.setSingleSelection(true);
        cgAct.setSelectionRequired(true);
        String[] actions = {"block", "proxy", "direct"};
        for (String a : actions) {
            Chip c = new Chip(requireContext());
            c.setText(a.toUpperCase(Locale.US));
            c.setCheckable(true);
            c.setChecked(a.equals(draft.action));
            c.setTag(a);
            cgAct.addView(c);
        }
        box.addView(cgAct);

        EditText etProxyId = addField(box, "Proxy ID (blank = default)", draft.proxyId);
        etProxyId.setVisibility("proxy".equals(draft.action) ? View.VISIBLE : View.GONE);

        cgAct.setOnCheckedStateChangeListener((group, checkedIds) -> {
            if (!checkedIds.isEmpty()) {
                View sel = group.findViewById(checkedIds.get(0));
                if (sel != null && sel.getTag() instanceof String) {
                    draft.action = (String) sel.getTag();
                    etProxyId.setVisibility("proxy".equals(draft.action) ? View.VISIBLE : View.GONE);
                }
            }
        });

        EditText etSuffix = addField(box, "Domain Suffix (example.com, ads.net)", joinCsv(draft.domainSuffix));
        EditText etDomains = addField(box, "Exact Domains (api.example.com)", joinCsv(draft.domains));
        EditText etPaths = addField(box, "URL Paths (/ads/*, /api/v1/, regex:^/track)", joinCsv(draft.urlPaths));
        EditText etMethods = addField(box, "HTTP Methods (GET, POST)", joinCsv(draft.methods));
        EditText etCidrs = addField(box, "IP CIDRs (192.168.0.0/16)", joinCsv(draft.cidrs));
        EditText etPorts = addField(box, "Ports (443, 8000-9000)", joinCsv(draft.ports));
        EditText etApps = addField(box, "App Packages (com.example.app)", joinCsv(draft.apps));

        new MaterialAlertDialogBuilder(requireContext())
                .setTitle("Routing Rule")
                .setView(scroll)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Save", (d, w) -> {
                    MainActivity act = (MainActivity) getActivity();
                    if (act == null) return;

                    String newId = etId.getText().toString().trim();
                    draft.id = newId.isEmpty() ? initial.id : newId;
                    draft.proxyId = etProxyId.getText().toString().trim();
                    draft.domainSuffix = splitCsv(etSuffix.getText().toString(), false);
                    draft.domains = splitCsv(etDomains.getText().toString(), false);
                    draft.urlPaths = splitCsv(etPaths.getText().toString(), false);
                    draft.methods = splitCsv(etMethods.getText().toString(), true);
                    draft.cidrs = splitCsv(etCidrs.getText().toString(), false);
                    draft.ports = splitCsv(etPorts.getText().toString(), false);
                    draft.apps = splitCsv(etApps.getText().toString(), false);

                    AppConfigState cfg = act.getConfig();
                    boolean found = false;
                    for (int i = 0; i < cfg.rules.size(); i++) {
                        if (cfg.rules.get(i).id.equals(draft.id)) {
                            cfg.rules.set(i, draft);
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        cfg.rules.add(0, draft);
                    }
                    act.updateConfig(cfg);
                })
                .show();
    }

    private EditText addField(LinearLayout parent, String hint, String value) {
        EditText et = new EditText(requireContext());
        et.setHint(hint);
        et.setText(value != null ? value : "");
        et.setSingleLine(true);
        parent.addView(et);
        return et;
    }

    private static String joinCsv(List<String> list) {
        if (list == null || list.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    private static List<String> splitCsv(String raw, boolean upper) {
        List<String> out = new ArrayList<>();
        if (raw == null || raw.trim().isEmpty()) return out;
        for (String part : raw.split(",")) {
            String s = part.trim();
            if (!s.isEmpty()) {
                out.add(upper ? s.toUpperCase(Locale.US) : s);
            }
        }
        return out;
    }

    private class RuleAdapter extends RecyclerView.Adapter<RuleAdapter.VH> {
        private List<RuleConfig> items = new ArrayList<>();

        void submit(List<RuleConfig> list) {
            this.items = list != null ? new ArrayList<>(list) : new ArrayList<>();
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_rule, parent, false);
            return new VH(v);
        }

        @Override
        public void onBindViewHolder(@NonNull VH h, int position) {
            RuleConfig rule = items.get(position);
            h.tvHeader.setText("[" + rule.action.toUpperCase(Locale.US) + "] " + rule.id);

            int colorRes = R.color.md_primary;
            if ("block".equals(rule.action)) colorRes = R.color.md_error;
            else if ("direct".equals(rule.action)) colorRes = R.color.md_tertiary;
            h.tvHeader.setTextColor(ContextCompat.getColor(requireContext(), colorRes));

            h.swEnabled.setOnCheckedChangeListener(null);
            h.swEnabled.setChecked(rule.enabled);
            h.swEnabled.setOnCheckedChangeListener((btn, checked) -> {
                MainActivity act = (MainActivity) getActivity();
                if (act == null) return;
                AppConfigState cfg = act.getConfig();
                for (RuleConfig r : cfg.rules) {
                    if (r.id.equals(rule.id)) {
                        r.enabled = checked;
                        break;
                    }
                }
                act.updateConfig(cfg);
            });

            List<String> parts = new ArrayList<>();
            if (!rule.domains.isEmpty()) parts.add("Domains: " + joinCsv(rule.domains));
            if (!rule.domainSuffix.isEmpty()) parts.add("Suffix: " + joinCsv(rule.domainSuffix));
            if (!rule.urlPaths.isEmpty()) parts.add("Paths: " + joinCsv(rule.urlPaths));
            if (!rule.methods.isEmpty()) parts.add("Methods: " + joinCsv(rule.methods));
            if (!rule.cidrs.isEmpty()) parts.add("CIDRs: " + joinCsv(rule.cidrs));
            if (!rule.ports.isEmpty()) parts.add("Ports: " + joinCsv(rule.ports));
            if (!rule.apps.isEmpty()) parts.add("Apps: " + joinCsv(rule.apps));
            h.tvSummary.setText(parts.isEmpty() ? "(Match all)" : String.join(" | ", parts));

            h.btnEdit.setOnClickListener(v -> showRuleDialog(rule));

            h.btnUp.setVisibility(position > 0 ? View.VISIBLE : View.GONE);
            h.btnUp.setOnClickListener(v -> moveRule(position, position - 1));

            h.btnDown.setVisibility(position < items.size() - 1 ? View.VISIBLE : View.GONE);
            h.btnDown.setOnClickListener(v -> moveRule(position, position + 1));

            h.btnDel.setOnClickListener(v -> {
                MainActivity act = (MainActivity) getActivity();
                if (act == null) return;
                AppConfigState cfg = act.getConfig();
                cfg.rules.removeIf(r -> r.id.equals(rule.id));
                act.updateConfig(cfg);
            });
        }

        private void moveRule(int from, int to) {
            MainActivity act = (MainActivity) getActivity();
            if (act == null) return;
            AppConfigState cfg = act.getConfig();
            if (from < 0 || from >= cfg.rules.size() || to < 0 || to >= cfg.rules.size()) return;
            RuleConfig item = cfg.rules.remove(from);
            cfg.rules.add(to, item);
            act.updateConfig(cfg);
        }

        @Override
        public int getItemCount() {
            return items.size();
        }

        class VH extends RecyclerView.ViewHolder {
            TextView tvHeader, tvSummary;
            MaterialSwitch swEnabled;
            MaterialButton btnEdit, btnUp, btnDown, btnDel;

            VH(@NonNull View v) {
                super(v);
                tvHeader = v.findViewById(R.id.tvRuleHeader);
                tvSummary = v.findViewById(R.id.tvRuleSummary);
                swEnabled = v.findViewById(R.id.swRuleEnabled);
                btnEdit = v.findViewById(R.id.btnRuleEdit);
                btnUp = v.findViewById(R.id.btnRuleUp);
                btnDown = v.findViewById(R.id.btnRuleDown);
                btnDel = v.findViewById(R.id.btnRuleDel);
            }
        }
    }
}
