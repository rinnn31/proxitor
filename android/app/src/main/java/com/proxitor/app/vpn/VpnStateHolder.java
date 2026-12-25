package com.proxitor.app.vpn;

import android.os.Handler;
import android.os.Looper;

import com.proxitor.app.data.Models.EngineStats;
import com.proxitor.app.data.Models.TrafficEvent;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public final class VpnStateHolder {
    private static final int MAX_EVENTS = 500;

    public interface Listener {
        void onStateChanged();
    }

    public interface ConfigListener {
        void onConfigChanged();
    }

    private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());
    private static final CopyOnWriteArrayList<Listener> LISTENERS = new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<ConfigListener> CONFIG_LISTENERS = new CopyOnWriteArrayList<>();

    private static volatile boolean running = false;
    private static volatile String statusMessage = "Disconnected";
    private static volatile EngineStats stats = new EngineStats();
    private static final Object EVENTS_LOCK = new Object();
    private static List<TrafficEvent> events = new ArrayList<>();

    private VpnStateHolder() {
    }

    public static void addListener(Listener listener) {
        if (listener != null) {
            LISTENERS.addIfAbsent(listener);
        }
    }

    public static void removeListener(Listener listener) {
        if (listener != null) {
            LISTENERS.remove(listener);
        }
    }

    public static void addConfigListener(ConfigListener listener) {
        if (listener != null) {
            CONFIG_LISTENERS.addIfAbsent(listener);
        }
    }

    public static void removeConfigListener(ConfigListener listener) {
        if (listener != null) {
            CONFIG_LISTENERS.remove(listener);
        }
    }

    public static void notifyConfigChanged() {
        MAIN_HANDLER.post(() -> {
            for (ConfigListener l : CONFIG_LISTENERS) {
                l.onConfigChanged();
            }
        });
    }

    private static void notifyListeners() {
        MAIN_HANDLER.post(() -> {
            for (Listener l : LISTENERS) {
                l.onStateChanged();
            }
        });
    }

    public static boolean isRunning() {
        return running;
    }

    public static String getStatusMessage() {
        return statusMessage;
    }

    public static EngineStats getStats() {
        return stats;
    }

    public static List<TrafficEvent> getEvents() {
        synchronized (EVENTS_LOCK) {
            return Collections.unmodifiableList(new ArrayList<>(events));
        }
    }

    public static void setRunning(boolean isRunning, String message) {
        running = isRunning;
        statusMessage = message != null ? message : "";
        if (!isRunning) {
            EngineStats zero = new EngineStats();
            zero.running = false;
            stats = zero;
        }
        notifyListeners();
    }

    public static void updateStats(EngineStats newStats) {
        if (newStats != null) {
            stats = newStats;
            notifyListeners();
        }
    }

    public static void appendEvent(TrafficEvent ev) {
        if (ev == null) return;
        synchronized (EVENTS_LOCK) {
            List<TrafficEvent> next = new ArrayList<>(Math.min(events.size() + 1, MAX_EVENTS));
            next.add(ev);
            int keep = Math.min(events.size(), MAX_EVENTS - 1);
            for (int i = 0; i < keep; i++) {
                next.add(events.get(i));
            }
            events = next;
        }
        notifyListeners();
    }

    public static void clearEvents() {
        synchronized (EVENTS_LOCK) {
            events = new ArrayList<>();
        }
        notifyListeners();
    }
}
