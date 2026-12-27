#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <android/log.h>

#include "proxitor_core_api.h"

#define LOG_TAG "ProxitorJNI"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static JavaVM* g_vm = NULL;
static pthread_mutex_t g_cb_lock = PTHREAD_MUTEX_INITIALIZER;
static jobject g_callbacks = NULL;
static jmethodID g_mid_protect_fd = NULL;
static jmethodID g_mid_resolve_uid = NULL;
static jmethodID g_mid_on_event = NULL;

static JNIEnv* acquire_env(int* did_attach) {
    *did_attach = 0;
    if (!g_vm) return NULL;
    JNIEnv* env = NULL;
    jint st = (*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6);
    if (st == JNI_OK) {
        return env;
    }
    if (st == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) == JNI_OK) {
            *did_attach = 1;
            return env;
        }
    }
    return NULL;
}

static void release_env(int did_attach) {
    if (did_attach && g_vm) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

static int c_protect_fd(int fd) {
    pthread_mutex_lock(&g_cb_lock);
    jobject cb = g_callbacks;
    jmethodID mid = g_mid_protect_fd;
    pthread_mutex_unlock(&g_cb_lock);
    if (!cb || !mid) return 0;

    int attached = 0;
    JNIEnv* env = acquire_env(&attached);
    if (!env) return 0;

    jboolean ok = (*env)->CallBooleanMethod(env, cb, mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    release_env(attached);
    return ok == JNI_TRUE ? 1 : 0;
}

static int c_resolve_uid(int proto, const char* src_ip, int src_port,
                         const char* dst_ip, int dst_port,
                         char* pkg_out, int pkg_out_len) {
    if (pkg_out && pkg_out_len > 0) {
        pkg_out[0] = '\0';
    }
    pthread_mutex_lock(&g_cb_lock);
    jobject cb = g_callbacks;
    jmethodID mid = g_mid_resolve_uid;
    pthread_mutex_unlock(&g_cb_lock);
    if (!cb || !mid) return -1;

    int attached = 0;
    JNIEnv* env = acquire_env(&attached);
    if (!env) return -1;

    jstring jSrc = (*env)->NewStringUTF(env, src_ip ? src_ip : "");
    jstring jDst = (*env)->NewStringUTF(env, dst_ip ? dst_ip : "");
    jstring jRes = (jstring)(*env)->CallObjectMethod(
        env, cb, mid, (jint)proto, jSrc, (jint)src_port, jDst, (jint)dst_port
    );
    (*env)->DeleteLocalRef(env, jSrc);
    (*env)->DeleteLocalRef(env, jDst);

    int uid = -1;
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    } else if (jRes != NULL) {
        const char* utf = (*env)->GetStringUTFChars(env, jRes, NULL);
        if (utf) {
            // Expected format from Kotlin: "<uid>:<packageName>"
            const char* colon = strchr(utf, ':');
            if (colon) {
                uid = atoi(utf);
                if (pkg_out && pkg_out_len > 1) {
                    strncpy(pkg_out, colon + 1, (size_t)(pkg_out_len - 1));
                    pkg_out[pkg_out_len - 1] = '\0';
                }
            } else {
                uid = atoi(utf);
            }
            (*env)->ReleaseStringUTFChars(env, jRes, utf);
        }
        (*env)->DeleteLocalRef(env, jRes);
    }

    release_env(attached);
    return uid;
}

static void c_traffic_event(const char* event_json) {
    if (!event_json) return;
    pthread_mutex_lock(&g_cb_lock);
    jobject cb = g_callbacks;
    jmethodID mid = g_mid_on_event;
    pthread_mutex_unlock(&g_cb_lock);
    if (!cb || !mid) return;

    int attached = 0;
    JNIEnv* env = acquire_env(&attached);
    if (!env) return;

    jstring jJson = (*env)->NewStringUTF(env, event_json);
    (*env)->CallVoidMethod(env, cb, mid, jJson);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
    (*env)->DeleteLocalRef(env, jJson);
    release_env(attached);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    g_vm = vm;
    return JNI_VERSION_1_6;
}

JNIEXPORT jstring JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeStart(
    JNIEnv* env, jclass clazz, jint tunFd, jstring configJson, jobject callbacks
) {
    (void)clazz;
    if (!configJson || !callbacks) {
        return (*env)->NewStringUTF(env, "null configJson or callbacks");
    }

    jclass cls = (*env)->GetObjectClass(env, callbacks);
    jmethodID midProtect = (*env)->GetMethodID(env, cls, "protectFd", "(I)Z");
    jmethodID midResolve = (*env)->GetMethodID(
        env, cls, "resolveUid", "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;"
    );
    jmethodID midEvent = (*env)->GetMethodID(env, cls, "onTrafficEvent", "(Ljava/lang/String;)V");
    (*env)->DeleteLocalRef(env, cls);

    if (!midProtect || !midResolve || !midEvent) {
        LOGE("Failed to resolve NativeCallbacks methods");
        return (*env)->NewStringUTF(env, "failed to resolve NativeCallbacks JNI methods");
    }

    jobject newGlobal = (*env)->NewGlobalRef(env, callbacks);
    pthread_mutex_lock(&g_cb_lock);
    if (g_callbacks) {
        (*env)->DeleteGlobalRef(env, g_callbacks);
    }
    g_callbacks = newGlobal;
    g_mid_protect_fd = midProtect;
    g_mid_resolve_uid = midResolve;
    g_mid_on_event = midEvent;
    pthread_mutex_unlock(&g_cb_lock);

    ProxitorInitCallbacks(c_protect_fd, c_resolve_uid, c_traffic_event);

    const char* cfgUtf = (*env)->GetStringUTFChars(env, configJson, NULL);
    char* errStr = ProxitorStart((int)tunFd, (char*)cfgUtf);
    (*env)->ReleaseStringUTFChars(env, configJson, cfgUtf);

    if (!errStr) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring jErr = (*env)->NewStringUTF(env, errStr);
    ProxitorFreeString(errStr);
    return jErr;
}

JNIEXPORT void JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeStop(JNIEnv* env, jclass clazz) {
    (void)clazz;
    ProxitorStop();
    ProxitorInitCallbacks(NULL, NULL, NULL);

    pthread_mutex_lock(&g_cb_lock);
    if (g_callbacks) {
        (*env)->DeleteGlobalRef(env, g_callbacks);
        g_callbacks = NULL;
    }
    g_mid_protect_fd = NULL;
    g_mid_resolve_uid = NULL;
    g_mid_on_event = NULL;
    pthread_mutex_unlock(&g_cb_lock);
}

JNIEXPORT jstring JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeReloadRules(
    JNIEnv* env, jclass clazz, jstring rulesJson
) {
    (void)clazz;
    const char* utf = (*env)->GetStringUTFChars(env, rulesJson, NULL);
    char* errStr = ProxitorReloadRules((char*)utf);
    (*env)->ReleaseStringUTFChars(env, rulesJson, utf);
    if (!errStr) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring jErr = (*env)->NewStringUTF(env, errStr);
    ProxitorFreeString(errStr);
    return jErr;
}

JNIEXPORT jstring JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeGetStats(JNIEnv* env, jclass clazz) {
    (void)clazz;
    char* jsonStr = ProxitorGetStats();
    if (!jsonStr) {
        return (*env)->NewStringUTF(env, "{}");
    }
    jstring jRes = (*env)->NewStringUTF(env, jsonStr);
    ProxitorFreeString(jsonStr);
    return jRes;
}

JNIEXPORT jstring JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeEnsureCA(
    JNIEnv* env, jclass clazz, jstring caDir
) {
    (void)clazz;
    const char* utf = (*env)->GetStringUTFChars(env, caDir, NULL);
    char* jsonStr = ProxitorEnsureCA((char*)utf);
    (*env)->ReleaseStringUTFChars(env, caDir, utf);
    if (!jsonStr) {
        return (*env)->NewStringUTF(env, "{\"ok\":false}");
    }
    jstring jRes = (*env)->NewStringUTF(env, jsonStr);
    ProxitorFreeString(jsonStr);
    return jRes;
}

JNIEXPORT jstring JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeTestProxy(
    JNIEnv* env, jclass clazz, jstring proxyJson
) {
    (void)clazz;
    const char* utf = (*env)->GetStringUTFChars(env, proxyJson, NULL);
    char* jsonStr = ProxitorTestProxy((char*)utf);
    (*env)->ReleaseStringUTFChars(env, proxyJson, utf);
    if (!jsonStr) {
        return (*env)->NewStringUTF(env, "{\"ok\":false}");
    }
    jstring jRes = (*env)->NewStringUTF(env, jsonStr);
    ProxitorFreeString(jsonStr);
    return jRes;
}

JNIEXPORT jstring JNICALL
Java_com_proxitor_app_nativebridge_ProxitorNative_nativeProbeNetwork(
    JNIEnv* env, jclass clazz, jstring probeJson
) {
    (void)clazz;
    const char* utf = (*env)->GetStringUTFChars(env, probeJson, NULL);
    char* jsonStr = ProxitorProbeNetwork((char*)utf);
    (*env)->ReleaseStringUTFChars(env, probeJson, utf);
    if (!jsonStr) {
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"null probe response\"}");
    }
    jstring jRes = (*env)->NewStringUTF(env, jsonStr);
    ProxitorFreeString(jsonStr);
    return jRes;
}
