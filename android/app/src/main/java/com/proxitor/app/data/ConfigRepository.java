package com.proxitor.app.data;

import android.content.Context;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.proxitor.app.data.Models.AppConfigState;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class ConfigRepository {
    public static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .create();

    private final Context context;

    public ConfigRepository(Context context) {
        this.context = context.getApplicationContext();
    }

    private File getConfigFile() {
        return new File(context.getFilesDir(), "proxitor_config.json");
    }

    public File getCaDir() {
        File dir = new File(context.getFilesDir(), "ca");
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return dir;
    }

    public AppConfigState load() {
        try {
            File file = getConfigFile();
            if (!file.exists()) {
                AppConfigState def = new AppConfigState();
                save(def);
                return def;
            }
            String raw = readFileText(file);
            AppConfigState state = GSON.fromJson(raw, AppConfigState.class);
            if (state == null) {
                state = new AppConfigState();
            }
            state.normalize();
            return state;
        } catch (Exception ignored) {
            return new AppConfigState();
        }
    }

    public void save(AppConfigState state) {
        try {
            state.normalize();
            String raw = GSON.toJson(state);
            writeFileText(getConfigFile(), raw);
        } catch (Exception ignored) {
        }
    }

    private static String readFileText(File file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buf = new byte[(int) file.length()];
            int read = 0;
            while (read < buf.length) {
                int n = fis.read(buf, read, buf.length - read);
                if (n < 0) break;
                read += n;
            }
            return new String(buf, 0, read, StandardCharsets.UTF_8);
        }
    }

    private static void writeFileText(File file, String content) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }
}
