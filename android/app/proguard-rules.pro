# Keep JNI callback methods called from native C bridge
-keep class com.proxitor.app.nativebridge.NativeCallbacks { *; }
-keep class com.proxitor.app.nativebridge.ProxitorNative { *; }
