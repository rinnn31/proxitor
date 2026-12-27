package com.proxitor.app.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import com.proxitor.app.data.ConfigRepository;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.AppFilterMode;
import com.proxitor.app.data.Models.EngineConfig;
import com.proxitor.app.data.Models.EngineStats;
import com.proxitor.app.data.Models.ProxyProfile;
import com.proxitor.app.data.Models.TrafficEvent;
import com.proxitor.app.nativebridge.NativeCallbacks;
import com.proxitor.app.nativebridge.ProxitorNative;
import com.proxitor.app.ui.MainActivity;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

public class ProxitorVpnService extends VpnService {

    public static final String ACTION_START = "com.proxitor.app.ACTION_START";
    public static final String ACTION_STOP = "com.proxitor.app.ACTION_STOP";
    public static final String ACTION_RESTART = "com.proxitor.app.ACTION_RESTART";
    public static final String ACTION_RELOAD_RULES = "com.proxitor.app.ACTION_RELOAD_RULES";

    private static final String CHANNEL_ID = "proxitor_vpn_channel";
    private static final int NOTIFICATION_ID = 1001;
    private static final String TUN_ADDRESS = "10.233.0.1";
    private static final String TUN_DNS = "10.233.0.2";
    private static final String TUN_ADDRESS_V6 = "fd00:233::1";
    private static final String TUN_DNS_V6 = "fd00:233::2";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ScheduledExecutorService statsScheduler = Executors.newSingleThreadScheduledExecutor();
    private ScheduledFuture<?> statsFuture;
    private ParcelFileDescriptor tunInterface;
    private final ConcurrentHashMap<Integer, String> uidPackageCache = new ConcurrentHashMap<>();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP.equals(action)) {
            worker.execute(() -> {
                stopTunnel();
                stopSelf();
            });
            return START_NOT_STICKY;
        }
        if (ACTION_RELOAD_RULES.equals(action)) {
            worker.execute(() -> {
                ConfigRepository repo = new ConfigRepository(ProxitorVpnService.this);
                AppConfigState state = repo.load();
                String rulesJson = ConfigRepository.exportRulesJson(state.rules);
                ProxitorNative.nativeReloadRules(rulesJson);
            });
            return START_STICKY;
        }
        if (ACTION_RESTART.equals(action)) {
            startForeground(NOTIFICATION_ID, buildNotification("Restarting Proxitor tunnel..."));
            worker.execute(this::startTunnel);
            return START_STICKY;
        }
        startForeground(NOTIFICATION_ID, buildNotification("Starting Proxitor tunnel..."));
        worker.execute(this::startTunnel);
        return START_STICKY;
    }

    private void startTunnel() {
        stopTunnelInternal();
        ConfigRepository repo = new ConfigRepository(this);
        AppConfigState appState = repo.load();
        EngineConfig engineConfig = appState.toEngineConfig(repo.getCaDir().getAbsolutePath());

        Builder builder = new Builder()
                .setSession("Proxitor")
                .setMtu(engineConfig.mtu)
                .addAddress(TUN_ADDRESS, 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(TUN_DNS);

        // Capture IPv6 traffic into the TUN interface so IPv6 connections cannot leak
        // outside the VPN tunnel on dual-stack mobile/Wi-Fi networks.
        try {
            builder.addAddress(TUN_ADDRESS_V6, 128)
                    .addRoute("::", 0)
                    .addDnsServer(TUN_DNS_V6);
        } catch (Exception ignored) {
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false);
        }

        // Apply OS-level Include/Exclude app filter safely (mutually exclusive per Android API).
        AppFilterMode mode = appState.appFilter.mode;
        if (mode == AppFilterMode.INCLUDE) {
            boolean addedAny = false;
            for (String pkg : appState.appFilter.packages) {
                if (getPackageName().equals(pkg)) continue;
                try {
                    builder.addAllowedApplication(pkg);
                    addedAny = true;
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            }
            if (!addedAny) {
                try {
                    builder.addDisallowedApplication(getPackageName());
                } catch (Exception ignored) {
                }
            }
        } else if (mode == AppFilterMode.EXCLUDE) {
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (Exception ignored) {
            }
            for (String pkg : appState.appFilter.packages) {
                if (getPackageName().equals(pkg)) continue;
                try {
                    builder.addDisallowedApplication(pkg);
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            }
        } else {
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (Exception ignored) {
            }
        }

        ParcelFileDescriptor tun = builder.establish();
        if (tun == null) {
            VpnStateHolder.setRunning(false, "VPN permission revoked or establish() failed");
            stopSelf();
            return;
        }
        tunInterface = tun;

        final ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        NativeCallbacks callbacks = new NativeCallbacks() {
            @Override
            public boolean protectFd(int fd) {
                return protect(fd);
            }

            @Override
            public String resolveUid(int proto, String srcIp, int srcPort, String dstIp, int dstPort) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || cm == null) {
                    return "-1:";
                }
                try {
                    int osProto = (proto == 17) ? OsConstants.IPPROTO_UDP : OsConstants.IPPROTO_TCP;
                    int uid = cm.getConnectionOwnerUid(
                            osProto,
                            new InetSocketAddress(InetAddress.getByName(srcIp), srcPort),
                            new InetSocketAddress(InetAddress.getByName(dstIp), dstPort)
                    );
                    if (uid <= 0) {
                        return "-1:";
                    }
                    String pkg = uidPackageCache.computeIfAbsent(uid, k -> {
                        String[] pkgs = getPackageManager().getPackagesForUid(k);
                        return (pkgs != null && pkgs.length > 0) ? pkgs[0] : "";
                    });
                    return uid + ":" + pkg;
                } catch (Exception ignored) {
                    return "-1:";
                }
            }

            @Override
            public void onTrafficEvent(String eventJson) {
                try {
                    TrafficEvent ev = ConfigRepository.GSON.fromJson(eventJson, TrafficEvent.class);
                    VpnStateHolder.appendEvent(ev);
                } catch (Exception ignored) {
                }
            }
        };

        String configJson = ConfigRepository.GSON.toJson(engineConfig);
        String err = ProxitorNative.nativeStart(tun.getFd(), configJson, callbacks);
        if (err != null && !err.isEmpty()) {
            try {
                tun.close();
            } catch (Exception ignored) {
            }
            tunInterface = null;
            VpnStateHolder.setRunning(false, "Engine error: " + err);
            stopSelf();
            return;
        }

        ProxyProfile activeProxy = appState.getSelectedProxy();
        String label;
        if (activeProxy != null) {
            label = "Connected (" + activeProxy.type.toUpperCase(Locale.US)
                    + " " + activeProxy.host + ":" + activeProxy.port + ")";
        } else {
            label = "Connected (" + appState.defaultAction.toUpperCase(Locale.US) + ")";
        }
        VpnStateHolder.setRunning(true, label);
        updateNotification(label);

        statsFuture = statsScheduler.scheduleWithFixedDelay(() -> {
            try {
                String raw = ProxitorNative.nativeGetStats();
                EngineStats st = ConfigRepository.GSON.fromJson(raw, EngineStats.class);
                VpnStateHolder.updateStats(st);
            } catch (Exception ignored) {
            }
        }, 0, 1, TimeUnit.SECONDS);
    }

    private void stopTunnel() {
        stopTunnelInternal();
        VpnStateHolder.setRunning(false, "Disconnected");
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    private void stopTunnelInternal() {
        if (statsFuture != null) {
            statsFuture.cancel(true);
            statsFuture = null;
        }
        try {
            ProxitorNative.nativeStop();
        } catch (Exception ignored) {
        }
        if (tunInterface != null) {
            try {
                tunInterface.close();
            } catch (Exception ignored) {
            }
            tunInterface = null;
        }
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        worker.shutdownNow();
        statsScheduler.shutdownNow();
        super.onDestroy();
    }

    private void ensureChannel() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "Proxitor VPN Service",
                    NotificationManager.IMPORTANCE_LOW
            );
            nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        ensureChannel();
        PendingIntent openIntent = PendingIntent.getActivity(
                this,
                0,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
        );
        Intent stopServiceIntent = new Intent(this, ProxitorVpnService.class);
        stopServiceIntent.setAction(ACTION_STOP);
        PendingIntent stopIntent = PendingIntent.getService(
                this,
                1,
                stopServiceIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
        );

        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Proxitor")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openIntent)
                .addAction(new Notification.Action.Builder(null, "Stop", stopIntent).build())
                .setOngoing(true)
                .build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(text));
        }
    }
}
