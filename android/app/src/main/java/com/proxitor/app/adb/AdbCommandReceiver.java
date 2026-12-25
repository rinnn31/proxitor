package com.proxitor.app.adb;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * BroadcastReceiver for controlling Proxitor via `adb shell am broadcast`.
 *
 * Example:
 *   adb shell am broadcast -a com.proxitor.app.ADB_CMD -n com.proxitor.app/.adb.AdbCommandReceiver --es cmd ping
 *
 * Returns ordered broadcast resultCode (0 = ok, 1 = error) and compact JSON in resultData.
 */
public class AdbCommandReceiver extends BroadcastReceiver {

    public static final String ACTION_ADB_CMD = "com.proxitor.app.ADB_CMD";
    private static final String TAG = "ProxitorADB";

    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();

    @Override
    public void onReceive(Context context, Intent intent) {
        final Context appContext = context.getApplicationContext();
        final PendingResult pending = goAsync();
        final Intent safeIntent = intent != null ? new Intent(intent) : new Intent();

        EXECUTOR.execute(() -> {
            try {
                AdbCommandHandler.Result res = AdbCommandHandler.handle(appContext, safeIntent);
                Log.i(TAG, "cmd=" + safeIntent.getStringExtra("cmd") + " ok=" + res.ok);
                pending.setResultCode(res.ok ? 0 : 1);
                pending.setResultData(res.json);
            } catch (Throwable t) {
                Log.e(TAG, "Unhandled ADB command error", t);
                AdbCommandHandler.Result err = AdbCommandHandler.Result.error("Internal error: " + t.getMessage());
                pending.setResultCode(1);
                pending.setResultData(err.json);
            } finally {
                pending.finish();
            }
        });
    }
}
