package com.proxitor.app.nativebridge;

/**
 * Thin JNI wrapper around libproxitor_core.so + libproxitor_jni.so.
 * Zero packet processing or networking logic lives in Java.
 */
public final class ProxitorNative {
    static {
        System.loadLibrary("proxitor_core");
        System.loadLibrary("proxitor_jni");
    }

    private ProxitorNative() {
    }

    public static native String nativeStart(int tunFd, String configJson, NativeCallbacks callbacks);
    public static native void nativeStop();
    public static native String nativeReloadRules(String rulesJson);
    public static native String nativeGetStats();
    public static native String nativeEnsureCA(String caDir);
    public static native String nativeTestProxy(String proxyJson);
    public static native String nativeProbeNetwork(String probeJson);
}
