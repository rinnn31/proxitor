package com.proxitor.app.data;

import android.content.Context;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;
import com.proxitor.app.data.Models.AppConfigState;
import com.proxitor.app.data.Models.RuleConfig;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class ConfigRepository {
    public static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .create();

    private static final Type RULE_LIST_TYPE = new TypeToken<List<RuleConfig>>() {}.getType();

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

    public static String exportRulesJson(List<RuleConfig> rules) {
        return GSON.toJson(rules != null ? rules : new ArrayList<RuleConfig>());
    }

    public static List<RuleConfig> parseRulesJson(String raw) {
        List<RuleConfig> parsed = GSON.fromJson(raw, RULE_LIST_TYPE);
        if (parsed == null) {
            throw new IllegalArgumentException("JSON must be an array of rules");
        }
        for (RuleConfig r : parsed) {
            if (r.id == null) r.id = "";
            if (r.action == null || r.action.isEmpty()) r.action = "block";
            if (r.proxyId == null) r.proxyId = "";
            if (r.apps == null) r.apps = new ArrayList<>();
            if (r.domains == null) r.domains = new ArrayList<>();
            if (r.domainSuffix == null) r.domainSuffix = new ArrayList<>();
            if (r.domainRegex == null) r.domainRegex = new ArrayList<>();
            if (r.cidrs == null) r.cidrs = new ArrayList<>();
            if (r.ports == null) r.ports = new ArrayList<>();
            if (r.protocols == null) r.protocols = new ArrayList<>();
            if (r.urlPaths == null) r.urlPaths = new ArrayList<>();
            if (r.methods == null) r.methods = new ArrayList<>();
        }
        return parsed;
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
