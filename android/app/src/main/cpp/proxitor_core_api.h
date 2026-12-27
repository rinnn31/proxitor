#ifndef PROXITOR_CORE_API_H
#define PROXITOR_CORE_API_H

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*protect_fd_cb)(int fd);
typedef int (*resolve_uid_cb)(int proto, const char* src_ip, int src_port,
                              const char* dst_ip, int dst_port,
                              char* pkg_out, int pkg_out_len);
typedef void (*traffic_event_cb)(const char* event_json);

extern void ProxitorInitCallbacks(protect_fd_cb protectFn,
                                  resolve_uid_cb resolveUidFn,
                                  traffic_event_cb eventFn);
extern char* ProxitorStart(int tunFd, char* configJson);
extern void ProxitorStop(void);
extern char* ProxitorReloadRules(char* rulesJson);
extern char* ProxitorGetStats(void);
extern char* ProxitorEnsureCA(char* caDir);
extern char* ProxitorTestProxy(char* proxyJson);
extern char* ProxitorProbeNetwork(char* probeJson);
extern void ProxitorFreeString(char* s);

#ifdef __cplusplus
}
#endif

#endif // PROXITOR_CORE_API_H
