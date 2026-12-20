package com.proxitor.app.nativebridge;

/**
 * Callbacks invoked from the Go native core (via jni_bridge.c) back into Android VpnService.
 */
public interface NativeCallbacks {
    boolean protectFd(int fd);
    String resolveUid(int proto, String srcIp, int srcPort, String dstIp, int dstPort);
    void onTrafficEvent(String eventJson);
}
