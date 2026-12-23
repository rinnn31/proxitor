package com.proxitor.app.ui;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;
import com.proxitor.app.R;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.AppFilterMode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class AppsFragment extends Fragment implements MainActivity.Refreshable {

    private static class InstalledApp {
        final String label;
        final String packageName;
        final boolean isSystem;

        InstalledApp(String label, String packageName, boolean isSystem) {
            this.label = label;
            this.packageName = packageName;
            this.isSystem = isSystem;
        }
    }

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private Chip chipAll, chipInclude, chipExclude;
    private TextView tvAllAppsHint, tvSelectedCount;
    private LinearLayout layoutAppPicker;
    private TextInputEditText etSearch;
    private MaterialSwitch swShowSystem;
    private AppAdapter adapter;

    private List<InstalledApp> allApps = new ArrayList<>();
    private String searchQuery = "";
    private boolean showSystem = false;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_apps, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        chipAll = view.findViewById(R.id.chipAppAll);
        chipInclude = view.findViewById(R.id.chipAppInclude);
        chipExclude = view.findViewById(R.id.chipAppExclude);
        tvAllAppsHint = view.findViewById(R.id.tvAllAppsHint);
        layoutAppPicker = view.findViewById(R.id.layoutAppPicker);
        tvSelectedCount = view.findViewById(R.id.tvSelectedAppCount);
        etSearch = view.findViewById(R.id.etAppSearch);
        swShowSystem = view.findViewById(R.id.swShowSystemApps);

        RecyclerView rv = view.findViewById(R.id.rvApps);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));
        adapter = new AppAdapter();
        rv.setAdapter(adapter);

        chipAll.setOnClickListener(v -> setMode(AppFilterMode.ALL));
        chipInclude.setOnClickListener(v -> setMode(AppFilterMode.INCLUDE));
        chipExclude.setOnClickListener(v -> setMode(AppFilterMode.EXCLUDE));

        etSearch.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                searchQuery = s != null ? s.toString().trim().toLowerCase(Locale.US) : "";
                applyFilter();
            }

            @Override
            public void afterTextChanged(Editable s) {
            }
        });

        swShowSystem.setOnCheckedChangeListener((btn, checked) -> {
            showSystem = checked;
            applyFilter();
        });

        loadInstalledApps();
        refreshUi();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private void loadInstalledApps() {
        final String selfPkg = requireContext().getPackageName();
        final PackageManager pm = requireContext().getPackageManager();
        executor.execute(() -> {
            List<ApplicationInfo> infos = pm.getInstalledApplications(0);
            List<InstalledApp> loaded = new ArrayList<>();
            for (ApplicationInfo info : infos) {
                if (selfPkg.equals(info.packageName)) continue;
                boolean isSys = (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                CharSequence lbl = pm.getApplicationLabel(info);
                loaded.add(new InstalledApp(lbl != null ? lbl.toString() : info.packageName, info.packageName, isSys));
            }
            loaded.sort(Comparator.comparing(a -> a.label.toLowerCase(Locale.US)));
            mainHandler.post(() -> {
                if (!isAdded()) return;
                allApps = loaded;
                applyFilter();
            });
        });
    }

    private void setMode(AppFilterMode mode) {
        MainActivity act = (MainActivity) getActivity();
        if (act == null) return;
        AppConfigState cfg = act.getConfig();
        cfg.appFilter.mode = mode;
        act.updateConfig(cfg);
    }

    @Override
    public void refreshUi() {
        if (getView() == null || getActivity() == null) return;
        MainActivity act = (MainActivity) getActivity();
        AppConfigState cfg = act.getConfig();
        AppFilterMode mode = cfg.appFilter.mode;

        chipAll.setChecked(mode == AppFilterMode.ALL);
        chipInclude.setChecked(mode == AppFilterMode.INCLUDE);
        chipExclude.setChecked(mode == AppFilterMode.EXCLUDE);

        boolean isAll = (mode == AppFilterMode.ALL);
        tvAllAppsHint.setVisibility(isAll ? View.VISIBLE : View.GONE);
        layoutAppPicker.setVisibility(isAll ? View.GONE : View.VISIBLE);

        tvSelectedCount.setText("Selected: " + cfg.appFilter.packages.size() + " apps");
        applyFilter();
    }

    private void applyFilter() {
        if (adapter == null || getActivity() == null) return;
        MainActivity act = (MainActivity) getActivity();
        Set<String> selected = new HashSet<>(act.getConfig().appFilter.packages);

        List<InstalledApp> filtered = new ArrayList<>();
        for (InstalledApp app : allApps) {
            if (!showSystem && app.isSystem) continue;
            if (searchQuery.isEmpty()
                    || app.label.toLowerCase(Locale.US).contains(searchQuery)
                    || app.packageName.toLowerCase(Locale.US).contains(searchQuery)) {
                filtered.add(app);
            }
        }
        adapter.submit(filtered, selected);
    }

    private class AppAdapter extends RecyclerView.Adapter<AppAdapter.VH> {
        private List<InstalledApp> items = new ArrayList<>();
        private Set<String> selected = new HashSet<>();

        void submit(List<InstalledApp> list, Set<String> sel) {
            this.items = list;
            this.selected = sel;
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_app, parent, false);
            return new VH(v);
        }

        @Override
        public void onBindViewHolder(@NonNull VH h, int position) {
            InstalledApp app = items.get(position);
            h.tvLabel.setText(app.label);
            h.tvPkg.setText(app.packageName);

            h.cbSelected.setOnCheckedChangeListener(null);
            h.cbSelected.setChecked(selected.contains(app.packageName));
            h.cbSelected.setOnCheckedChangeListener((btn, checked) -> {
                MainActivity act = (MainActivity) getActivity();
                if (act == null) return;
                AppConfigState cfg = act.getConfig();
                Set<String> next = new HashSet<>(cfg.appFilter.packages);
                if (checked) next.add(app.packageName);
                else next.remove(app.packageName);
                List<String> sorted = new ArrayList<>(next);
                Collections.sort(sorted);
                cfg.appFilter.packages = sorted;
                act.updateConfig(cfg);
            });
        }

        @Override
        public int getItemCount() {
            return items.size();
        }

        class VH extends RecyclerView.ViewHolder {
            CheckBox cbSelected;
            TextView tvLabel, tvPkg;

            VH(@NonNull View v) {
                super(v);
                cbSelected = v.findViewById(R.id.cbAppSelected);
                tvLabel = v.findViewById(R.id.tvAppLabel);
                tvPkg = v.findViewById(R.id.tvAppPackage);
            }
        }
    }
}
