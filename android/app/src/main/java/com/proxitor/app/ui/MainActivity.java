package com.proxitor.app.ui;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.content.FileProvider;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentTransaction;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.proxitor.app.R;
import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.vpn.ProxitorVpnService;
import com.proxitor.app.vpn.VpnStateHolder;

import java.io.File;

public class MainActivity extends AppCompatActivity {

    public interface Refreshable {
        void refreshUi();
    }

    private ConfigRepository repo;
    private AppConfigState configState;
    private MaterialToolbar toolbar;

    private Fragment activeFragment;
    private HomeFragment homeFragment;
    private ProxiesFragment proxiesFragment;
    private RulesFragment rulesFragment;
    private AppsFragment appsFragment;
    private LogsAndCaFragment logsFragment;

    private final ActivityResultLauncher<Intent> vpnPermissionLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == Activity.RESULT_OK) {
                    launchVpnService(ProxitorVpnService.ACTION_START);
                }
            });

    private final ActivityResultLauncher<String> notifPermissionLauncher =
            registerForActivityResult(new ActivityResultContracts.RequestPermission(), granted -> {
            });

    private final VpnStateHolder.ConfigListener externalConfigListener = () -> {
        configState = repo.load();
        notifyAllFragments();
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        repo = new ConfigRepository(this);
        configState = repo.load();
        VpnStateHolder.addConfigListener(externalConfigListener);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS);
            }
        }

        toolbar = findViewById(R.id.toolbar);
        BottomNavigationView bottomNav = findViewById(R.id.bottomNav);

        if (savedInstanceState == null) {
            homeFragment = new HomeFragment();
            proxiesFragment = new ProxiesFragment();
            rulesFragment = new RulesFragment();
            appsFragment = new AppsFragment();
            logsFragment = new LogsAndCaFragment();

            getSupportFragmentManager().beginTransaction()
                    .add(R.id.fragmentContainer, logsFragment, "logs").hide(logsFragment)
                    .add(R.id.fragmentContainer, appsFragment, "apps").hide(appsFragment)
                    .add(R.id.fragmentContainer, rulesFragment, "rules").hide(rulesFragment)
                    .add(R.id.fragmentContainer, proxiesFragment, "proxies").hide(proxiesFragment)
                    .add(R.id.fragmentContainer, homeFragment, "home")
                    .commit();
            activeFragment = homeFragment;
        } else {
            homeFragment = (HomeFragment) getSupportFragmentManager().findFragmentByTag("home");
            proxiesFragment = (ProxiesFragment) getSupportFragmentManager().findFragmentByTag("proxies");
            rulesFragment = (RulesFragment) getSupportFragmentManager().findFragmentByTag("rules");
            appsFragment = (AppsFragment) getSupportFragmentManager().findFragmentByTag("apps");
            logsFragment = (LogsAndCaFragment) getSupportFragmentManager().findFragmentByTag("logs");
            activeFragment = homeFragment;
        }

        bottomNav.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_home) {
                switchTab(homeFragment, "Proxitor • Home");
                return true;
            } else if (id == R.id.nav_proxies) {
                switchTab(proxiesFragment, "Proxitor • Proxies");
                return true;
            } else if (id == R.id.nav_rules) {
                switchTab(rulesFragment, "Proxitor • Rules");
                return true;
            } else if (id == R.id.nav_apps) {
                switchTab(appsFragment, "Proxitor • Apps");
                return true;
            } else if (id == R.id.nav_logs) {
                switchTab(logsFragment, "Proxitor • Logs");
                return true;
            }
            return false;
        });
    }

    private void switchTab(Fragment target, String title) {
        if (target == null) return;
        toolbar.setTitle(title);
        if (target != activeFragment) {
            FragmentTransaction tx = getSupportFragmentManager().beginTransaction();
            if (activeFragment != null) {
                tx.hide(activeFragment);
            }
            tx.show(target).commit();
            activeFragment = target;
        }
        if (target instanceof Refreshable) {
            ((Refreshable) target).refreshUi();
        }
    }

    public AppConfigState getConfig() {
        return configState;
    }

    public void updateConfig(AppConfigState updated) {
        this.configState = updated;
        repo.save(updated);
        notifyAllFragments();
    }

    private void notifyAllFragments() {
        Fragment[] all = {homeFragment, proxiesFragment, rulesFragment, appsFragment, logsFragment};
        for (Fragment f : all) {
            if (f instanceof Refreshable && f.isAdded()) {
                ((Refreshable) f).refreshUi();
            }
        }
    }

    public String getCaDir() {
        return repo.getCaDir().getAbsolutePath();
    }

    public void startVpnWithPermission() {
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            vpnPermissionLauncher.launch(prep);
        } else {
            launchVpnService(ProxitorVpnService.ACTION_START);
        }
    }

    public void stopVpn() {
        launchVpnService(ProxitorVpnService.ACTION_STOP);
    }

    public void hotReloadRules() {
        launchVpnService(ProxitorVpnService.ACTION_RELOAD_RULES);
    }

    private void launchVpnService(String action) {
        Intent intent = new Intent(this, ProxitorVpnService.class);
        intent.setAction(action);
        if (ProxitorVpnService.ACTION_START.equals(action)) {
            ContextCompat.startForegroundService(this, intent);
        } else {
            startService(intent);
        }
    }

    public void shareCaCertificate(String certPath) {
        if (certPath == null || certPath.isEmpty()) return;
        File file = new File(certPath);
        if (!file.exists()) return;
        Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", file);
        Intent share = new Intent(Intent.ACTION_SEND);
        share.setType("application/x-x509-ca-cert");
        share.putExtra(Intent.EXTRA_STREAM, uri);
        share.putExtra(Intent.EXTRA_SUBJECT, "Proxitor Root CA Certificate");
        share.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(Intent.createChooser(share, "Export Proxitor Root CA (.crt)"));
    }

    @Override
    protected void onDestroy() {
        VpnStateHolder.removeConfigListener(externalConfigListener);
        super.onDestroy();
    }
}
