#include "openssh_app.h"
#include "checksum_app.h"
#include "gnu_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <errno.h>
#include <stdint.h>
#include <setjmp.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <ctype.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include "common/path_truncate.h"
#include "common/path_virtualization.h"
#include "pscal_openssh_hooks.h"
#include "utmp_rec.h"
#if defined(PSCAL_TARGET_IOS)
#include "ios/vproc.h"
#include "ios/tty/pscal_pty.h"
#if defined(__has_include)
#  if __has_include("PSCALRuntime.h")
#    include "PSCALRuntime.h"
#    define PSCAL_OPENSSH_HAVE_RUNTIME_BRIDGE 1
#  else
extern jmp_buf *PSCALRuntimeSwapExitJumpBuffer(jmp_buf *buffer) __attribute__((weak_import));
extern int PSCALRuntimePushExitOverride(jmp_buf *buffer) __attribute__((weak_import));
extern void PSCALRuntimePopExitOverride(void) __attribute__((weak_import));
extern int PSCALRuntimePushExitOverrideWithStatus(jmp_buf *buffer, volatile int *status_out) __attribute__((weak_import));
extern void PSCALRuntimePopExitOverrideWithStatus(void) __attribute__((weak_import));
extern void PSCALRuntimeInterposeBootstrap(void) __attribute__((weak_import));
extern void PSCALRuntimeRegisterSessionContext(uint64_t session_id) __attribute__((weak_import));
extern void PSCALRuntimeUnregisterSessionContext(uint64_t session_id) __attribute__((weak_import));
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak_import));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak_import));
extern void PSCALRuntimeSetCurrentRuntimeStdio(VProcSessionStdio *stdio_ctx) __attribute__((weak_import));
#  endif
#elif defined(__APPLE__)
extern jmp_buf *PSCALRuntimeSwapExitJumpBuffer(jmp_buf *buffer) __attribute__((weak_import));
extern int PSCALRuntimePushExitOverride(jmp_buf *buffer) __attribute__((weak_import));
extern void PSCALRuntimePopExitOverride(void) __attribute__((weak_import));
extern int PSCALRuntimePushExitOverrideWithStatus(jmp_buf *buffer, volatile int *status_out) __attribute__((weak_import));
extern void PSCALRuntimePopExitOverrideWithStatus(void) __attribute__((weak_import));
extern void PSCALRuntimeInterposeBootstrap(void) __attribute__((weak_import));
extern void PSCALRuntimeRegisterSessionContext(uint64_t session_id) __attribute__((weak_import));
extern void PSCALRuntimeUnregisterSessionContext(uint64_t session_id) __attribute__((weak_import));
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak_import));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak_import));
extern void PSCALRuntimeSetCurrentRuntimeStdio(VProcSessionStdio *stdio_ctx) __attribute__((weak_import));
#else
extern jmp_buf *PSCALRuntimeSwapExitJumpBuffer(jmp_buf *buffer) __attribute__((weak));
extern int PSCALRuntimePushExitOverride(jmp_buf *buffer) __attribute__((weak));
extern void PSCALRuntimePopExitOverride(void) __attribute__((weak));
extern int PSCALRuntimePushExitOverrideWithStatus(jmp_buf *buffer, volatile int *status_out) __attribute__((weak));
extern void PSCALRuntimePopExitOverrideWithStatus(void) __attribute__((weak));
extern void PSCALRuntimeInterposeBootstrap(void) __attribute__((weak));
extern void PSCALRuntimeRegisterSessionContext(uint64_t session_id) __attribute__((weak));
extern void PSCALRuntimeUnregisterSessionContext(uint64_t session_id) __attribute__((weak));
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak));
extern void PSCALRuntimeSetCurrentRuntimeStdio(VProcSessionStdio *stdio_ctx) __attribute__((weak));
#endif
extern void pscalRuntimeDebugLog(const char *message) __attribute__((weak));
extern void pscalRuntimeRegisterShellThread(uint64_t session_id, pthread_t tid) __attribute__((weak));
#if !defined(PSCAL_OPENSSH_HAVE_RUNTIME_BRIDGE)
/* Provide a weak fallback so standalone smallclue builds without the runtime
 * bridge still link cleanly on iOS. The real runtime implementation overrides
 * this when available. */
__attribute__((weak))
jmp_buf *PSCALRuntimeSwapExitJumpBuffer(jmp_buf *buffer) {
    (void)buffer;
    return NULL;
}
__attribute__((weak))
int PSCALRuntimePushExitOverride(jmp_buf *buffer) {
    (void)buffer;
    return -1;
}
__attribute__((weak))
void PSCALRuntimePopExitOverride(void) {
}
__attribute__((weak))
int PSCALRuntimePushExitOverrideWithStatus(jmp_buf *buffer, volatile int *status_out) {
    (void)buffer;
    (void)status_out;
    return -1;
}
__attribute__((weak))
void PSCALRuntimePopExitOverrideWithStatus(void) {
}

__attribute__((weak))
void PSCALRuntimeInterposeBootstrap(void) {
}

__attribute__((weak))
void PSCALRuntimeRegisterSessionContext(uint64_t session_id) {
    (void)session_id;
}

__attribute__((weak))
void PSCALRuntimeUnregisterSessionContext(uint64_t session_id) {
    (void)session_id;
}

__attribute__((weak))
void *PSCALRuntimeGetCurrentRuntimeContext(void) {
    return NULL;
}

__attribute__((weak))
void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) {
    (void)ctx;
}

__attribute__((weak))
void PSCALRuntimeSetCurrentRuntimeStdio(VProcSessionStdio *stdio_ctx) {
    (void)stdio_ctx;
}

__attribute__((weak))
void pscalRuntimeDebugLog(const char *message) {
    (void)message;
}

__attribute__((weak))
void pscalRuntimeRegisterShellThread(uint64_t session_id, pthread_t tid) {
    (void)session_id;
    (void)tid;
}
#endif
#endif

#if defined(PSCAL_TARGET_IOS)
__attribute__((weak))
int pscalRuntimeOpenSshSession(int argc, char **argv, const char *directory) {
    (void)argc;
    (void)argv;
    (void)directory;
    errno = ENOSYS;
    return -1;
}

__attribute__((weak))
void pscalRuntimeSshSessionExited(uint64_t session_id, int status) {
    (void)session_id;
    (void)status;
}
#endif

#if defined(PSCAL_TARGET_IOS)
static bool smallclueSshDebugEnabled(void) {
    const char *tool_debug = getenv("PSCALI_TOOL_DEBUG");
    const char *ssh_debug = getenv("PSCALI_SSH_DEBUG");
    if ((tool_debug && *tool_debug && strcmp(tool_debug, "0") != 0) ||
        (ssh_debug && *ssh_debug && strcmp(ssh_debug, "0") != 0)) {
        return true;
    }
    return false;
}

static void smallclueSshDebugLog(const char *message) {
    if (!message || !smallclueSshDebugEnabled()) {
        return;
    }
    if (pscalRuntimeDebugLog) {
        pscalRuntimeDebugLog(message);
    }
    fprintf(stderr, "%s\n", message);
}
#endif

int pscal_openssh_ssh_main(int argc, char **argv);
int pscal_openssh_scp_main(int argc, char **argv);
int pscal_openssh_sftp_main(int argc, char **argv);
int pscal_openssh_ssh_keygen_main(int argc, char **argv);
void pscal_openssh_set_global_exit_handler(sigjmp_buf *env,
                                           volatile sig_atomic_t *code_out);
void PSCALRuntimeSetDebugLogMirroring(int enable);
__attribute__((weak)) void PSCALRuntimeSetDebugLogMirroring(int enable) { (void)enable; }
void PSCALRuntimeBeginScriptCapture(const char *path, int append) __attribute__((weak));
void PSCALRuntimeEndScriptCapture(void) __attribute__((weak));
int PSCALRuntimeScriptCaptureActive(void) __attribute__((weak));
#if defined(PSCAL_TARGET_IOS)
/* The session starts in `directory`, so that `-i key` and what -o names are the caller's. */
int pscalRuntimeOpenSshSession(int argc, char **argv, const char *directory) __attribute__((weak));
#endif

/* Per invocation. A stale 1 left by a ^C'd ssh would make the NEXT ssh in the
   same app session exit before doing anything -- the same shape as
   pscal_openssh_interrupted, which was converted for exactly that reason. Set
   from a signal handler, and the shim delivers a native program's signals on
   that program's own thread (kernel/native.c's native_checkpoint ->
   nlibc_deliver_signals), so thread-local is correct here, not merely tidy. */
__thread volatile sig_atomic_t g_smallclue_openssh_exit_requested = 0;
#ifndef SMALLCLUE_THREAD_LOCAL
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && \
    !defined(__STDC_NO_THREADS__)
#define SMALLCLUE_THREAD_LOCAL _Thread_local
#else
#define SMALLCLUE_THREAD_LOCAL __thread
#endif
#endif
static SMALLCLUE_THREAD_LOCAL sigjmp_buf g_smallclue_openssh_fallback_env;
static SMALLCLUE_THREAD_LOCAL volatile sig_atomic_t g_smallclue_openssh_fallback_active = 0;
static SMALLCLUE_THREAD_LOCAL volatile sig_atomic_t g_smallclue_openssh_fallback_code = 0;

int pscal_openssh_fallback_exit(int code) {
    if (!g_smallclue_openssh_fallback_active) {
        return 0;
    }
    g_smallclue_openssh_fallback_code = code;
    siglongjmp(g_smallclue_openssh_fallback_env, 1);
    return 1; /* unreachable, but keeps the compiler happy */
}

static void smallclueFreeArgv(char **argv, int count) {
    if (!argv) {
        return;
    }
    for (int i = 0; i < count; ++i) {
        free(argv[i]);
    }
    free(argv);
}

static char *smallclueDupString(const char *value) {
    const char *src = value ? value : "";
    return strdup(src);
}

static char *smallclueDupEnv(const char *name) {
    if (!name) {
        return NULL;
    }
    const char *value = getenv(name);
    return value ? strdup(value) : NULL;
}

static void smallclueRestoreEnv(const char *name, const char *value) {
    if (!name) {
        return;
    }
    if (value) {
        setenv(name, value, 1);
    } else {
        unsetenv(name);
    }
}

static bool smallclueEnvHasAbsolutePathValue(const char *name) {
    if (!name || !*name) {
        return false;
    }
    const char *value = getenv(name);
    if (!value) {
        return false;
    }
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    return value[0] == '/';
}

static size_t smallclueTrimmedPathLength(const char *path) {
    if (!path || path[0] == '\0') {
        return 0;
    }
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }
    return len;
}

static bool smallcluePathsEqualNormalized(const char *lhs, const char *rhs) {
    size_t lhs_len = smallclueTrimmedPathLength(lhs);
    size_t rhs_len = smallclueTrimmedPathLength(rhs);
    if (lhs_len == 0 || rhs_len == 0 || lhs_len != rhs_len) {
        return false;
    }
    return strncmp(lhs, rhs, lhs_len) == 0;
}

static bool smallcluePathTruncateIsHomeFallback(void) {
    if (smallclueEnvHasAbsolutePathValue("PSCALI_CONTAINER_ROOT")) {
        return false;
    }
    const char *truncate = getenv("PATH_TRUNCATE");
    const char *home = getenv("HOME");
    if (!truncate || truncate[0] != '/' || !home || home[0] != '/') {
        return false;
    }
    return smallcluePathsEqualNormalized(truncate, home);
}

static bool smallcluePathTruncateContextActive(void) {
    bool has_container_root = smallclueEnvHasAbsolutePathValue("PSCALI_CONTAINER_ROOT");
    if (has_container_root) {
        return true;
    }
    bool has_path_truncate = smallclueEnvHasAbsolutePathValue("PATH_TRUNCATE");
    if (has_path_truncate) {
        return !smallcluePathTruncateIsHomeFallback();
    }
#if defined(PSCAL_TARGET_IOS)
    if (vprocCurrent() != NULL) {
        return !smallcluePathTruncateIsHomeFallback();
    }
#endif
    return false;
}

static bool smallclueOptionKeyLooksPath(const char *key, size_t len) {
    if (!key || len < 4) {
        return false;
    }
    if (len >= 4 && strncasecmp(key + len - 4, "file", 4) == 0) {
        return true;
    }
    if (len >= 4 && strncasecmp(key + len - 4, "path", 4) == 0) {
        return true;
    }
    return false;
}

static char *smallclueExpandAbsolutePath(const char *path) {
    if (!path) {
        return smallclueDupString(path);
    }
    if (path[0] != '/') {
        return smallclueDupString(path);
    }
    if (!smallcluePathTruncateContextActive()) {
        return smallclueDupString(path);
    }
    char expanded[PATH_MAX];
    if (pathTruncateExpand(path, expanded, sizeof(expanded))) {
        return smallclueDupString(expanded);
    }
    return smallclueDupString(path);
}

static char *smallclueExpandOptionAssignment(const char *option) {
    if (!option) {
        return smallclueDupString(option);
    }
    const char *eq = strchr(option, '=');
    if (!eq) {
        return smallclueDupString(option);
    }
    size_t key_len = (size_t)(eq - option);
    if (!smallclueOptionKeyLooksPath(option, key_len)) {
        return smallclueDupString(option);
    }
    const char *value = eq + 1;
    if (value[0] != '/') {
        return smallclueDupString(option);
    }
    if (!smallcluePathTruncateContextActive()) {
        return smallclueDupString(option);
    }
    char expanded[PATH_MAX];
    if (!pathTruncateExpand(value, expanded, sizeof(expanded))) {
        return smallclueDupString(option);
    }
    size_t total = key_len + 1 + strlen(expanded) + 1;
    char *out = (char *)malloc(total);
    if (!out) {
        return smallclueDupString(option);
    }
    memcpy(out, option, key_len);
    out[key_len] = '=';
    memcpy(out + key_len + 1, expanded, strlen(expanded) + 1);
    return out;
}

static char *smallclueConcatOptionValue(const char *prefix, const char *value) {
    if (!prefix) {
        return smallclueDupString(value);
    }
    const char *val = value ? value : "";
    size_t total = strlen(prefix) + strlen(val) + 1;
    char *out = (char *)malloc(total);
    if (!out) {
        return smallclueDupString(prefix);
    }
    memcpy(out, prefix, strlen(prefix));
    memcpy(out + strlen(prefix), val, strlen(val) + 1);
    return out;
}

static bool smallclueSshOptionMatchesKey(const char *option, const char *key) {
    if (!option || !key) {
        return false;
    }
    while (*option != '\0' && isspace((unsigned char)*option)) {
        ++option;
    }
    size_t key_len = strlen(key);
    if (key_len == 0 || strncasecmp(option, key, key_len) != 0) {
        return false;
    }
    char tail = option[key_len];
    return tail == '\0' || tail == '=' || isspace((unsigned char)tail);
}

static bool smallclueSshArgvHasOptionKey(int argc, char **argv, const char *key) {
    if (argc <= 1 || !argv || !key || !*key) {
        return false;
    }
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg) {
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            break;
        }
        if (strcmp(arg, "-o") == 0) {
            if (i + 1 < argc && smallclueSshOptionMatchesKey(argv[i + 1], key)) {
                return true;
            }
            ++i;
            continue;
        }
        if (strncmp(arg, "-o", 2) == 0 && arg[2] != '\0' &&
            smallclueSshOptionMatchesKey(arg + 2, key)) {
            return true;
        }
    }
    return false;
}

static int smallclueSshEnvPositiveInt(const char *name, int fallback,
                                      int min_value, int max_value) {
    if (!name || fallback < min_value || fallback > max_value) {
        return fallback;
    }
    const char *raw = getenv(name);
    if (!raw || !*raw) {
        return fallback;
    }
    errno = 0;
    char *end = NULL;
    long parsed = strtol(raw, &end, 10);
    if (errno != 0 || end == raw || (end && *end != '\0')) {
        return fallback;
    }
    if (parsed < min_value || parsed > max_value) {
        return fallback;
    }
    return (int)parsed;
}

static char **smallclueExpandSshArgs(int argc, char **argv, int *out_count) {
    if (!argv || argc <= 0 || !out_count) {
        return NULL;
    }
    char **expanded = (char **)calloc((size_t)argc, sizeof(char *));
    if (!expanded) {
        return NULL;
    }
    int count = 0;
    bool stop = false;
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i] ? argv[i] : "";
        if (i == 0) {
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        if (stop) {
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            expanded[count++] = smallclueDupString(arg);
            stop = true;
            continue;
        }
        if (arg[0] == '-' && arg[1] != '\0') {
            if (strcmp(arg, "-i") == 0 || strcmp(arg, "-F") == 0 ||
                strcmp(arg, "-E") == 0 || strcmp(arg, "-S") == 0 ||
                strcmp(arg, "-I") == 0) {
                expanded[count++] = smallclueDupString(arg);
                if (i + 1 < argc) {
                    expanded[count++] = smallclueExpandAbsolutePath(argv[++i]);
                }
                continue;
            }
            if (strcmp(arg, "-o") == 0) {
                expanded[count++] = smallclueDupString(arg);
                if (i + 1 < argc) {
                    expanded[count++] = smallclueExpandOptionAssignment(argv[++i]);
                }
                continue;
            }
            if ((arg[1] == 'i' || arg[1] == 'F' || arg[1] == 'E' ||
                 arg[1] == 'S' || arg[1] == 'I') && arg[2] != '\0') {
                char prefix[3] = { arg[0], arg[1], '\0' };
                char *value = smallclueExpandAbsolutePath(arg + 2);
                expanded[count++] = smallclueConcatOptionValue(prefix, value);
                free(value);
                continue;
            }
            if (arg[1] == 'o' && arg[2] != '\0') {
                char *value = smallclueExpandOptionAssignment(arg + 2);
                expanded[count++] = smallclueConcatOptionValue("-o", value);
                free(value);
                continue;
            }
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        stop = true;
        expanded[count++] = smallclueDupString(arg);
    }
    *out_count = count;
    return expanded;
}

static char **smallclueExpandScpArgs(int argc, char **argv, int *out_count) {
    if (!argv || argc <= 0 || !out_count) {
        return NULL;
    }
    char **expanded = (char **)calloc((size_t)argc, sizeof(char *));
    if (!expanded) {
        return NULL;
    }
    int count = 0;
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i] ? argv[i] : "";
        if (i == 0) {
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        if (strcmp(arg, "-i") == 0 || strcmp(arg, "-F") == 0 || strcmp(arg, "-S") == 0) {
            expanded[count++] = smallclueDupString(arg);
            if (i + 1 < argc) {
                expanded[count++] = smallclueExpandAbsolutePath(argv[++i]);
            }
            continue;
        }
        if (strcmp(arg, "-o") == 0) {
            expanded[count++] = smallclueDupString(arg);
            if (i + 1 < argc) {
                expanded[count++] = smallclueExpandOptionAssignment(argv[++i]);
            }
            continue;
        }
        if (arg[0] == '-' && (arg[1] == 'i' || arg[1] == 'F' || arg[1] == 'S') && arg[2] != '\0') {
            char prefix[3] = { arg[0], arg[1], '\0' };
            char *value = smallclueExpandAbsolutePath(arg + 2);
            expanded[count++] = smallclueConcatOptionValue(prefix, value);
            free(value);
            continue;
        }
        if (arg[0] == '-' && arg[1] == 'o' && arg[2] != '\0') {
            char *value = smallclueExpandOptionAssignment(arg + 2);
            expanded[count++] = smallclueConcatOptionValue("-o", value);
            free(value);
            continue;
        }
        if (arg[0] == '/' && strchr(arg, ':') == NULL) {
            expanded[count++] = smallclueExpandAbsolutePath(arg);
            continue;
        }
        expanded[count++] = smallclueDupString(arg);
    }
    *out_count = count;
    return expanded;
}

static char **smallclueExpandSftpArgs(int argc, char **argv, int *out_count) {
    if (!argv || argc <= 0 || !out_count) {
        return NULL;
    }
    char **expanded = (char **)calloc((size_t)argc, sizeof(char *));
    if (!expanded) {
        return NULL;
    }
    int count = 0;
    bool stop = false;
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i] ? argv[i] : "";
        if (i == 0) {
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        if (stop) {
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            expanded[count++] = smallclueDupString(arg);
            stop = true;
            continue;
        }
        if (arg[0] == '-' && arg[1] != '\0') {
            if (strcmp(arg, "-b") == 0 || strcmp(arg, "-F") == 0 ||
                strcmp(arg, "-i") == 0 || strcmp(arg, "-S") == 0 ||
                strcmp(arg, "-D") == 0 || strcmp(arg, "-s") == 0) {
                expanded[count++] = smallclueDupString(arg);
                if (i + 1 < argc) {
                    expanded[count++] = smallclueExpandAbsolutePath(argv[++i]);
                }
                continue;
            }
            if (strcmp(arg, "-o") == 0) {
                expanded[count++] = smallclueDupString(arg);
                if (i + 1 < argc) {
                    expanded[count++] = smallclueExpandOptionAssignment(argv[++i]);
                }
                continue;
            }
            if (arg[1] == 'o' && arg[2] != '\0') {
                char *value = smallclueExpandOptionAssignment(arg + 2);
                expanded[count++] = smallclueConcatOptionValue("-o", value);
                free(value);
                continue;
            }
            expanded[count++] = smallclueDupString(arg);
            continue;
        }
        stop = true;
        expanded[count++] = smallclueDupString(arg);
    }
    *out_count = count;
    return expanded;
}

static void smallclueEnsureWritableHomeSsh(void) {
#if defined(PSCAL_TARGET_IOS)
    const char *existing_runner = getenv("PSCALI_TOOL_RUNNER_PATH");
    if (existing_runner && *existing_runner) {
        const char *home_existing = getenv("HOME");
        if (home_existing && *home_existing) {
            /* The host's name: $HOME is the app's (/home) in a tab. */
            char home_host[PATH_MAX];
            const char *expanded = pscalPathVirtualized_hostPath(home_existing, home_host);
            setenv("PSCALI_REAL_HOME", expanded ? expanded : home_existing, 1);
        }
    } else {
        const char *workspace = getenv("PSCALI_WORKSPACE_ROOT");
        const char *container_root = getenv("PSCALI_CONTAINER_ROOT");
        const char *workdir = getenv("PSCALI_WORKDIR");
        const char *home_for_runner = getenv("HOME");
        char candidate[PATH_MAX];
        char fallback_runner[PATH_MAX];
        bool have_fallback = false;
        const char *resolved_runner = NULL;

        if (!resolved_runner && workspace && *workspace) {
            if (snprintf(candidate, sizeof(candidate), "%s/pscal_tool_runner", workspace) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/pscal_tool_runner", workspace) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && workspace && *workspace) {
            if (snprintf(candidate, sizeof(candidate), "%s/bin/pscal_tool_runner", workspace) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/bin/pscal_tool_runner", workspace) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && container_root && *container_root) {
            if (snprintf(candidate, sizeof(candidate), "%s/Documents/pscal_tool_runner",
                         container_root) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/Documents/pscal_tool_runner", container_root) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && container_root && *container_root) {
            if (snprintf(candidate, sizeof(candidate), "%s/Documents/bin/pscal_tool_runner",
                         container_root) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/Documents/bin/pscal_tool_runner", container_root) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && workdir && *workdir) {
            if (snprintf(candidate, sizeof(candidate), "%s/../pscal_tool_runner",
                         workdir) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/../pscal_tool_runner", workdir) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && home_for_runner && *home_for_runner) {
            if (snprintf(candidate, sizeof(candidate), "%s/../pscal_tool_runner",
                         home_for_runner) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/../pscal_tool_runner", home_for_runner) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && home_for_runner && *home_for_runner) {
            if (snprintf(candidate, sizeof(candidate), "%s/pscal_tool_runner",
                         home_for_runner) > 0 &&
                access(candidate, X_OK) == 0) {
                resolved_runner = candidate;
            } else if (!have_fallback &&
                       snprintf(fallback_runner, sizeof(fallback_runner),
                                "%s/pscal_tool_runner", home_for_runner) > 0) {
                have_fallback = true;
            }
        }
        if (!resolved_runner && have_fallback &&
            ((container_root && *container_root) ||
             (workspace && *workspace) ||
             (workdir && *workdir))) {
            resolved_runner = fallback_runner;
        }

        if (resolved_runner) {
            setenv("PSCALI_TOOL_RUNNER_PATH", resolved_runner, 1);
        }
        if (home_for_runner && *home_for_runner) {
            char home_host[PATH_MAX];
            const char *expanded = pscalPathVirtualized_hostPath(home_for_runner, home_host);
            setenv("PSCALI_REAL_HOME", expanded ? expanded : home_for_runner, 1);
        }
    }
#endif

    /* A home already named, the app's /home in a tab, stays: the clients take app paths.
     * Its .ssh is made in place. */
    const char *named_home = getenv("HOME");
    if (named_home && named_home[0] == '/') {
        char named_ssh_dir[PATH_MAX];
        int named_written = snprintf(named_ssh_dir, sizeof(named_ssh_dir), "%s/.ssh", named_home);
        if (named_written > 0 && named_written < (int)sizeof(named_ssh_dir)) {
            struct stat named_st;
            if (stat(named_ssh_dir, &named_st) != 0) {
                mkdir(named_ssh_dir, 0700);
            }
        }
        return;
    }

    const char *home = getenv("PSCALI_WORKDIR");
    if (!home || !*home) {
        home = getenv("PSCALI_CONTAINER_ROOT");
    }
    if (!home || !*home) {
        home = getenv("HOME");
    }
    if (!home || !*home) {
        home = ".";
    }

    char ssh_dir[PATH_MAX];
    int written = snprintf(ssh_dir, sizeof(ssh_dir), "%s/.ssh", home);
    if (written > 0 && written < (int)sizeof(ssh_dir)) {
        struct stat st;
        if (stat(ssh_dir, &st) != 0) {
            mkdir(ssh_dir, 0700);
        }
    }

    setenv("HOME", home, 1);
}

static bool smallclueApplyVirtualHome(char **saved_home, char **saved_pscali_home) {
    if (saved_home) {
        *saved_home = NULL;
    }
    if (saved_pscali_home) {
        *saved_pscali_home = NULL;
    }
    if (!pathTruncateEnabled()) {
        return false;
    }
    const char *home = getenv("HOME");
    if (!home || home[0] != '/') {
        return false;
    }
    char stripped[PATH_MAX];
    if (!pathTruncateStrip(home, stripped, sizeof(stripped))) {
        return false;
    }
    if (strcmp(stripped, "/") == 0) {
        const char *container_root = getenv("PSCALI_CONTAINER_ROOT");
        const char *workdir = getenv("PSCALI_WORKDIR");
        if ((container_root && *container_root) || (workdir && *workdir)) {
            if (snprintf(stripped, sizeof(stripped), "%s", "/home") <= 0) {
                return false;
            }
        } else {
            /* When truncation root equals HOME (common on host builds), keep the
             * original HOME to avoid collapsing into "/.ssh". */
            return false;
        }
    }
    if (strcmp(stripped, home) == 0) {
        return false;
    }
    if (saved_home) {
        *saved_home = smallclueDupString(home);
    }
    if (saved_pscali_home) {
        *saved_pscali_home = smallclueDupEnv("PSCALI_HOME");
    }
    setenv("PSCALI_REAL_HOME", home, 1);
    setenv("HOME", stripped, 1);
    setenv("PSCALI_HOME", stripped, 1);
    return true;
}

#if defined(PSCAL_TARGET_IOS)
int pscal_ios_isatty(int fd);
#endif

static bool smallclueSshFdIsTerminal(int fd) {
#if defined(PSCAL_TARGET_IOS)
    return pscal_ios_isatty(fd) != 0;
#else
    return isatty(fd) != 0;
#endif
}

typedef struct {
    bool has_host;
    bool has_command;
    bool force_tty;
    bool no_tty;
    bool no_session;
} smallclueSshArgs;

/* What ssh.c's own option parsing will find. The value options are its getopt
 * string's, and options may follow the host. */
static void smallclueSshScanArgs(int argc, char **argv, smallclueSshArgs *out) {
    memset(out, 0, sizeof(*out));
    for (int i = 1; argv && i < argc && !out->has_command; ++i) {
        const char *arg = argv[i];
        if (!arg) {
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            int left = argc - i - 1;
            out->has_command = left > (out->has_host ? 0 : 1);
            out->has_host = out->has_host || left > 0;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            out->has_command = out->has_host;
            out->has_host = true;
            continue;
        }
        for (const char *opt = arg + 1; *opt != '\0'; ++opt) {
            if (*opt == 't') {
                out->force_tty = true;
            } else if (*opt == 'T') {
                out->no_tty = true;
            } else if (*opt == 'V' || *opt == 'G' || *opt == 'Q' ||
                       *opt == 'O' || *opt == 'W') {
                /* These print something, or talk to a master, or forward stdio. */
                out->no_session = true;
            }
            if (strchr("bceilmopBDEFIJLOPQRSwW", *opt) != NULL) {
                if (opt[1] == '\0') {
                    ++i;
                }
                break;
            }
        }
    }
}

/*
 * A login gets a tab of its own: a terminal on this end and nothing to run but
 * the remote side's. Anything else is a command like any other and runs here,
 * for its data and its status to reach whoever started it. A tab would report 0
 * at once and take the remote command's output with it.
 */
static bool smallclueSshIsLogin(int argc, char **argv) {
    smallclueSshArgs args;
    smallclueSshScanArgs(argc, argv, &args);
    if (!args.has_host || args.no_session || args.no_tty ||
        (args.has_command && !args.force_tty)) {
        return false;
    }
    return smallclueSshFdIsTerminal(STDIN_FILENO) &&
           smallclueSshFdIsTerminal(STDOUT_FILENO);
}

typedef struct {
    char *askpass;
    char *askpass_require;
    char *display;
    char *wayland_display;
} smallclueSshAskpassEnv;

typedef struct {
#if defined(PSCAL_TARGET_IOS)
    VProcSessionStdio *session_stdio;
    uint64_t session_id;
    bool saved_stdio_passthrough;
    bool saved_session_passthrough;
    bool restore_stdio;
    bool restore_session;
#else
    bool unused;
#endif
} smallclueSoftSignalScope;

static bool smallclueApplySshPromptEnv(smallclueSshAskpassEnv *env) {
#if defined(PSCAL_TARGET_IOS)
    if (!env) {
        return false;
    }
    env->askpass = smallclueDupEnv("SSH_ASKPASS");
    env->askpass_require = smallclueDupEnv("SSH_ASKPASS_REQUIRE");
    env->display = smallclueDupEnv("DISPLAY");
    env->wayland_display = smallclueDupEnv("WAYLAND_DISPLAY");
    setenv("SSH_ASKPASS_REQUIRE", "never", 1);
    unsetenv("SSH_ASKPASS");
    setenv("DISPLAY", "", 1);
    setenv("WAYLAND_DISPLAY", "", 1);
    return true;
#else
    (void)env;
    return false;
#endif
}

static void smallclueRestoreSshPromptEnv(smallclueSshAskpassEnv *env) {
#if defined(PSCAL_TARGET_IOS)
    if (!env) {
        return;
    }
    smallclueRestoreEnv("SSH_ASKPASS", env->askpass);
    smallclueRestoreEnv("SSH_ASKPASS_REQUIRE", env->askpass_require);
    smallclueRestoreEnv("DISPLAY", env->display);
    smallclueRestoreEnv("WAYLAND_DISPLAY", env->wayland_display);
    free(env->askpass);
    free(env->askpass_require);
    free(env->display);
    free(env->wayland_display);
    env->askpass = NULL;
    env->askpass_require = NULL;
    env->display = NULL;
    env->wayland_display = NULL;
#else
    (void)env;
#endif
}

static bool smallcluePushDisableSoftSignalingScope(const char *label, int argc, char **argv,
                                                   smallclueSoftSignalScope *scope) {
    if (!scope) {
        return false;
    }
    memset(scope, 0, sizeof(*scope));
    if (!label || strcmp(label, "ssh") != 0) {
        return false;
    }
    /* ^C is the remote terminal's only when there is one. Without it ^C has to
     * stop this command, as it does any other. */
    smallclueSshArgs args;
    smallclueSshScanArgs(argc, argv, &args);
    if (!args.force_tty && (args.has_command || args.no_tty)) {
        return false;
    }
#if defined(PSCAL_TARGET_IOS)
    VProcSessionStdio *session_stdio = vprocSessionStdioCurrent();
    if (!session_stdio) {
        return false;
    }
    scope->session_stdio = session_stdio;
    scope->saved_stdio_passthrough = session_stdio->control_bytes_passthrough;
    session_stdio->control_bytes_passthrough = true;
    scope->restore_stdio = true;
    if (session_stdio->session_id != 0) {
        scope->session_id = session_stdio->session_id;
        scope->saved_session_passthrough =
                vprocSessionGetControlBytePassthrough(session_stdio->session_id);
        vprocSessionSetControlBytePassthrough(session_stdio->session_id, true);
        scope->restore_session = true;
    }
#endif
    return true;
}

static void smallcluePopDisableSoftSignalingScope(smallclueSoftSignalScope *scope) {
    if (!scope) {
        return;
    }
#if defined(PSCAL_TARGET_IOS)
    if (scope->restore_stdio && scope->session_stdio) {
        scope->session_stdio->control_bytes_passthrough = scope->saved_stdio_passthrough;
    }
    if (scope->restore_session && scope->session_id != 0) {
        vprocSessionSetControlBytePassthrough(scope->session_id,
                                              scope->saved_session_passthrough);
    }
#endif
    memset(scope, 0, sizeof(*scope));
}

typedef struct {
    struct sigaction sa_int;
    struct sigaction sa_term;
    struct sigaction sa_quit;
    struct sigaction sa_pipe;
    struct sigaction sa_winch;
    struct sigaction sa_tstp;
    struct sigaction sa_ttin;
    struct sigaction sa_ttou;
    struct sigaction sa_chld;
    struct sigaction sa_hup;
    struct termios t;
    bool t_valid;
} smallclue_saved_state;

static void smallclueSaveState(smallclue_saved_state *state) {
    if (!state) return;
    memset(state, 0, sizeof(*state));
    sigaction(SIGINT, NULL, &state->sa_int);
    sigaction(SIGTERM, NULL, &state->sa_term);
    sigaction(SIGQUIT, NULL, &state->sa_quit);
    sigaction(SIGPIPE, NULL, &state->sa_pipe);
    sigaction(SIGWINCH, NULL, &state->sa_winch);
    sigaction(SIGTSTP, NULL, &state->sa_tstp);
    sigaction(SIGTTIN, NULL, &state->sa_ttin);
    sigaction(SIGTTOU, NULL, &state->sa_ttou);
    sigaction(SIGCHLD, NULL, &state->sa_chld);
    sigaction(SIGHUP, NULL, &state->sa_hup);

    if (tcgetattr(STDIN_FILENO, &state->t) == 0) {
        state->t_valid = true;
    }
}

static void smallclueRestoreState(const smallclue_saved_state *state) {
    if (!state) return;
    sigaction(SIGINT, &state->sa_int, NULL);
    sigaction(SIGTERM, &state->sa_term, NULL);
    sigaction(SIGQUIT, &state->sa_quit, NULL);
    sigaction(SIGPIPE, &state->sa_pipe, NULL);
    sigaction(SIGWINCH, &state->sa_winch, NULL);
    sigaction(SIGTSTP, &state->sa_tstp, NULL);
    sigaction(SIGTTIN, &state->sa_ttin, NULL);
    sigaction(SIGTTOU, &state->sa_ttou, NULL);
    sigaction(SIGCHLD, &state->sa_chld, NULL);
    sigaction(SIGHUP, &state->sa_hup, NULL);

    if (state->t_valid) {
        tcsetattr(STDIN_FILENO, TCSADRAIN, &state->t);
    }
}

/* What one run of the client puts back, when it returns or when a signal cancels
 * its thread and nothing after the entry point runs. */
typedef struct {
    smallclue_saved_state saved_state;
    smallclueSoftSignalScope soft_signal_scope;
    bool restore_soft_signal_scope;
    char **augmented_argv;
    bool exit_override_active;
} smallclueOpensshRun;

static SMALLCLUE_THREAD_LOCAL smallclueOpensshRun *g_smallclue_openssh_run = NULL;

static void smallclueOpensshRunEnd(smallclueOpensshRun *run) {
    g_smallclue_openssh_run = NULL;
#if defined(PSCAL_TARGET_IOS)
    if (run->exit_override_active) {
        if (PSCALRuntimePopExitOverrideWithStatus) {
            PSCALRuntimePopExitOverrideWithStatus();
        } else if (PSCALRuntimePopExitOverride) {
            PSCALRuntimePopExitOverride();
        }
    }
    pscal_openssh_set_global_exit_handler(NULL, NULL);
#endif
    if (run->restore_soft_signal_scope) {
        smallcluePopDisableSoftSignalingScope(&run->soft_signal_scope);
    }
    free(run->augmented_argv);
    smallclueRestoreState(&run->saved_state);
}

static int smallclueInvokeOpensshEntry(const char *label, int (*entry)(int, char **),
                                       int argc, char **argv) {
    g_smallclue_openssh_exit_requested = 0;
    if (!entry) {
        fprintf(stderr, "%s: command unavailable\n", label ? label : "ssh");
        return 127;
    }
    smallclueStartCrypto();
#if defined(PSCAL_TARGET_IOS)
    bool mirror_debug = false;
    const char *tool_debug = getenv("PSCALI_TOOL_DEBUG");
    const char *ssh_debug = getenv("PSCALI_SSH_DEBUG");
    if ((tool_debug && *tool_debug && strcmp(tool_debug, "0") != 0) ||
        (ssh_debug && *ssh_debug && strcmp(ssh_debug, "0") != 0)) {
        mirror_debug = true;
    }
#endif
    pscal_openssh_exit_context exitContext;
    pscal_openssh_reset_progress_state();
    pscal_openssh_push_exit_context(&exitContext);
#if defined(PSCAL_TARGET_IOS)
    if (mirror_debug) {
        PSCALRuntimeSetDebugLogMirroring(1);
    }
#endif
    int status;
    if (sigsetjmp(exitContext.env, 0) == 0) {
        status = entry(argc, argv);
    } else {
        status = exitContext.exit_code;
    }
#if defined(PSCAL_TARGET_IOS)
    if (mirror_debug) {
        PSCALRuntimeSetDebugLogMirroring(0);
    }
#endif
    pscal_openssh_pop_exit_context(&exitContext);
    return status;
}

static int smallclueRunOpensshEntryOnce(const char *label, int (*entry)(int, char **),
                                        int argc, char **argv) {
    if (!entry) {
        fprintf(stderr, "%s: command unavailable\n", label ? label : "ssh");
        return 127;
    }
    smallclueOpensshRun run;
    memset(&run, 0, sizeof(run));
    smallclueSaveState(&run.saved_state);

    struct sigaction ignore_action;
    memset(&ignore_action, 0, sizeof(ignore_action));
    ignore_action.sa_handler = SIG_IGN;
    sigemptyset(&ignore_action.sa_mask);
    sigaction(SIGPIPE, &ignore_action, NULL);
    int status = 255;
    int invoke_argc = argc;
    char **invoke_argv = argv;
    char **augmented_argv = NULL;
    const char *setenv_option = "-oSetEnv=PSCALI_DISABLE_SOFT_SIGNALING=1";
    char connect_timeout_option[48] = {0};
    char connection_attempts_option[48] = {0};
    bool inject_connect_timeout = false;
    bool inject_connection_attempts = false;

    if (label && strcmp(label, "ssh") == 0 && argc > 0 && argv) {
        if (!smallclueSshArgvHasOptionKey(argc, argv, "ConnectTimeout")) {
            int timeout_seconds = smallclueSshEnvPositiveInt("PSCALI_SSH_CONNECT_TIMEOUT",
                                                             8, 1, 600);
            int written = snprintf(connect_timeout_option, sizeof(connect_timeout_option),
                                   "-oConnectTimeout=%d", timeout_seconds);
            inject_connect_timeout = written > 0 &&
                                     (size_t)written < sizeof(connect_timeout_option);
        }
        if (!smallclueSshArgvHasOptionKey(argc, argv, "ConnectionAttempts")) {
            int attempts = smallclueSshEnvPositiveInt("PSCALI_SSH_CONNECTION_ATTEMPTS",
                                                      3, 1, 20);
            int written = snprintf(connection_attempts_option,
                                   sizeof(connection_attempts_option),
                                   "-oConnectionAttempts=%d", attempts);
            inject_connection_attempts = written > 0 &&
                                         (size_t)written < sizeof(connection_attempts_option);
        }
        size_t extra = 1u;
        if (inject_connect_timeout) {
            extra++;
        }
        if (inject_connection_attempts) {
            extra++;
        }
        augmented_argv = (char **)calloc((size_t)argc + extra + 1u, sizeof(char *));
        if (augmented_argv) {
            int out = 0;
            augmented_argv[0] = argv[0];
            out = 1;
            augmented_argv[out++] = (char *)setenv_option;
            if (inject_connect_timeout) {
                augmented_argv[out++] = connect_timeout_option;
            }
            if (inject_connection_attempts) {
                augmented_argv[out++] = connection_attempts_option;
            }
            for (int i = 1; i < argc; ++i) {
                augmented_argv[out++] = argv[i];
            }
            invoke_argc = out;
            invoke_argv = augmented_argv;
        }
    }
    run.augmented_argv = augmented_argv;
    run.restore_soft_signal_scope = smallcluePushDisableSoftSignalingScope(label, argc, argv,
                                                                           &run.soft_signal_scope);
    g_smallclue_openssh_run = &run;
#if defined(PSCAL_TARGET_IOS)
    jmp_buf exit_env;
    volatile int exit_status_sink = 0;
    if (PSCALRuntimePushExitOverrideWithStatus &&
        PSCALRuntimePushExitOverrideWithStatus(&exit_env, &exit_status_sink) == 0) {
        run.exit_override_active = true;
        int jump_code = setjmp(exit_env);
        if (jump_code != 0) {
            status = (jump_code == 1) ? exit_status_sink : jump_code;
            goto smallclue_openssh_done;
        }
    } else if (PSCALRuntimePushExitOverride && PSCALRuntimePushExitOverride(&exit_env) == 0) {
        run.exit_override_active = true;
        int jump_code = setjmp(exit_env);
        if (jump_code != 0) {
            status = (jump_code == 1) ? 0 : jump_code;
            goto smallclue_openssh_done;
        }
    }
    int jump_code_outer = sigsetjmp(g_smallclue_openssh_fallback_env, 0);
    if (jump_code_outer != 0) {
        status = g_smallclue_openssh_fallback_code;
        goto smallclue_openssh_done;
    }
    g_smallclue_openssh_fallback_active = 1;
    pscal_openssh_set_global_exit_handler(&g_smallclue_openssh_fallback_env,
                                          &g_smallclue_openssh_fallback_code);
    status = smallclueInvokeOpensshEntry(label, entry, invoke_argc, invoke_argv);
smallclue_openssh_done:
    g_smallclue_openssh_fallback_active = 0;
#else
    status = smallclueInvokeOpensshEntry(label, entry, invoke_argc, invoke_argv);
#endif
    smallclueOpensshRunEnd(&run);
    return status;
}

#if defined(PSCAL_TARGET_IOS)
typedef struct {
    const char *label;
    int (*entry)(int, char **);
    int argc;
    char **argv;
    VProc *vp;
    VProcSessionStdio *session_stdio;
    uint64_t session_id;
    pthread_t caller_tid;
    bool caller_leaves_task;
    pthread_mutex_t done_mu;
    pthread_cond_t done_cv;
    bool done;
    bool returned;
    int status;
} smallclueOpensshThreadContext;

typedef struct {
    VProc *vp;
    int saved_stdin;
    int saved_stdout;
    int saved_stderr;
    bool active;
} smallclueVprocStdioScope;

static bool smallclueMapVprocFd(VProc *vp,
                                int target_fd,
                                struct pscal_fd *primary_pscal,
                                int primary_host_fd,
                                struct pscal_fd *fallback_pscal,
                                int fallback_host_fd) {
    if (!vp || target_fd < 0) {
        return false;
    }
    if (primary_pscal && vprocAdoptPscalFd(vp, target_fd, primary_pscal) == 0) {
        return true;
    }
    if (primary_host_fd >= 0 && vprocRestoreHostFd(vp, target_fd, primary_host_fd) == 0) {
        return true;
    }
    if (fallback_pscal && fallback_pscal != primary_pscal &&
        vprocAdoptPscalFd(vp, target_fd, fallback_pscal) == 0) {
        return true;
    }
    if (fallback_host_fd >= 0 && fallback_host_fd != primary_host_fd &&
        vprocRestoreHostFd(vp, target_fd, fallback_host_fd) == 0) {
        return true;
    }
    return false;
}

/* A pipe, a file or a socket here is where the command's stdio was sent. Only
 * a closed slot or the terminal may be pointed at the session's. */
static bool smallclueVprocFdIsRedirected(VProc *vp, int fd) {
    struct pscal_fd *pscal_fd = vprocGetPscalFd(vp, fd);
    if (pscal_fd) {
        bool is_tty = pscal_fd->tty != NULL;
        pscal_fd_close(pscal_fd);
        return !is_tty;
    }
    if (vprocTranslateFd(vp, fd) < 0) {
        return false;
    }
    return !smallclueSshFdIsTerminal(fd);
}

static bool smallcluePushVprocStdioScope(VProc *vp,
                                         VProcSessionStdio *session_stdio,
                                         smallclueVprocStdioScope *scope) {
    if (!vp || !session_stdio || !scope) {
        return false;
    }
    memset(scope, 0, sizeof(*scope));
    scope->vp = vp;
    scope->saved_stdin = -1;
    scope->saved_stdout = -1;
    scope->saved_stderr = -1;

    scope->saved_stdin = vprocDup(vp, STDIN_FILENO);
    scope->saved_stdout = vprocDup(vp, STDOUT_FILENO);
    scope->saved_stderr = vprocDup(vp, STDERR_FILENO);

    struct pscal_fd *in_pscal = pscal_fd_retain(session_stdio->stdin_pscal_fd
                                                    ? session_stdio->stdin_pscal_fd
                                                    : session_stdio->pty_slave);
    struct pscal_fd *out_pscal = pscal_fd_retain(session_stdio->stdout_pscal_fd
                                                     ? session_stdio->stdout_pscal_fd
                                                     : (session_stdio->pty_slave
                                                            ? session_stdio->pty_slave
                                                            : session_stdio->stderr_pscal_fd));
    struct pscal_fd *err_pscal = pscal_fd_retain(session_stdio->stderr_pscal_fd
                                                     ? session_stdio->stderr_pscal_fd
                                                     : (session_stdio->pty_slave
                                                            ? session_stdio->pty_slave
                                                            : session_stdio->stdout_pscal_fd));

    bool mapped_stdin = smallclueVprocFdIsRedirected(vp, STDIN_FILENO) ||
                        smallclueMapVprocFd(vp,
                                            STDIN_FILENO,
                                            in_pscal,
                                            session_stdio->stdin_host_fd,
                                            NULL,
                                            -1);
    bool mapped_stdout = smallclueVprocFdIsRedirected(vp, STDOUT_FILENO) ||
                         smallclueMapVprocFd(vp,
                                             STDOUT_FILENO,
                                             out_pscal,
                                             session_stdio->stdout_host_fd,
                                             err_pscal,
                                             session_stdio->stderr_host_fd);
    bool mapped_stderr = smallclueVprocFdIsRedirected(vp, STDERR_FILENO) ||
                         smallclueMapVprocFd(vp,
                                             STDERR_FILENO,
                                             err_pscal,
                                             session_stdio->stderr_host_fd,
                                             out_pscal,
                                             session_stdio->stdout_host_fd);

    if (!mapped_stdin && scope->saved_stdin >= 0) {
        (void)vprocDup2(vp, scope->saved_stdin, STDIN_FILENO);
    }
    if (!mapped_stdout && scope->saved_stdout >= 0) {
        (void)vprocDup2(vp, scope->saved_stdout, STDOUT_FILENO);
    }
    if (!mapped_stderr && scope->saved_stderr >= 0) {
        (void)vprocDup2(vp, scope->saved_stderr, STDERR_FILENO);
    }

    if (in_pscal) {
        pscal_fd_close(in_pscal);
    }
    if (out_pscal) {
        pscal_fd_close(out_pscal);
    }
    if (err_pscal) {
        pscal_fd_close(err_pscal);
    }

    bool rebound = mapped_stdout && (mapped_stderr || mapped_stdin);

    if (!rebound) {
        if (scope->saved_stdin >= 0) {
            (void)vprocDup2(vp, scope->saved_stdin, STDIN_FILENO);
            (void)vprocClose(vp, scope->saved_stdin);
            scope->saved_stdin = -1;
        }
        if (scope->saved_stdout >= 0) {
            (void)vprocDup2(vp, scope->saved_stdout, STDOUT_FILENO);
            (void)vprocClose(vp, scope->saved_stdout);
            scope->saved_stdout = -1;
        }
        if (scope->saved_stderr >= 0) {
            (void)vprocDup2(vp, scope->saved_stderr, STDERR_FILENO);
            (void)vprocClose(vp, scope->saved_stderr);
            scope->saved_stderr = -1;
        }
        scope->vp = NULL;
        return false;
    }

    scope->active = true;
    return true;
}

static void smallcluePopVprocStdioScope(smallclueVprocStdioScope *scope) {
    if (!scope || !scope->active || !scope->vp) {
        return;
    }
    if (scope->saved_stdin >= 0) {
        (void)vprocDup2(scope->vp, scope->saved_stdin, STDIN_FILENO);
        (void)vprocClose(scope->vp, scope->saved_stdin);
    }
    if (scope->saved_stdout >= 0) {
        (void)vprocDup2(scope->vp, scope->saved_stdout, STDOUT_FILENO);
        (void)vprocClose(scope->vp, scope->saved_stdout);
    }
    if (scope->saved_stderr >= 0) {
        (void)vprocDup2(scope->vp, scope->saved_stderr, STDERR_FILENO);
        (void)vprocClose(scope->vp, scope->saved_stderr);
    }
    memset(scope, 0, sizeof(*scope));
}

typedef struct {
    smallclueOpensshThreadContext *ctx;
    VProc *vp;
    bool activated;
    VProcSessionStdio *prev_stdio;
    bool stdio_swapped;
    smallclueVprocStdioScope stdio_scope;
} smallclueOpensshThreadState;

static void smallclueOpensshThreadEnd(void *arg) {
    smallclueOpensshThreadState *state = (smallclueOpensshThreadState *)arg;
    if (g_smallclue_openssh_run) {
        smallclueOpensshRunEnd(g_smallclue_openssh_run);
    }
    smallcluePopVprocStdioScope(&state->stdio_scope);
    if (state->stdio_swapped) {
        vprocSessionStdioActivate(state->prev_stdio);
    }
    if (state->activated) {
        vprocUnregisterThread(state->vp, pthread_self());
        vprocDeactivate();
    }
    pthread_mutex_lock(&state->ctx->done_mu);
    state->ctx->done = true;
    pthread_cond_signal(&state->ctx->done_cv);
    pthread_mutex_unlock(&state->ctx->done_mu);
}

static void *smallclueRunOpensshEntryThread(void *arg) {
    smallclueOpensshThreadContext *ctx = (smallclueOpensshThreadContext *)arg;
    smallclueOpensshThreadState state = {0};
    state.ctx = ctx;
    /* Until the end below is certain to run: the starter waits for it. */
    int kills = vprocKillsWait();
    if (ctx && ctx->vp) {
        vprocActivate(ctx->vp);
        vprocRegisterThread(ctx->vp, pthread_self());
        state.vp = ctx->vp;
        state.activated = true;
        /* A signal that stops this command cancels all of its threads, and the
         * one waiting for this one can be the shell's. */
        if (ctx->caller_leaves_task) {
            vprocUnregisterThread(ctx->vp, ctx->caller_tid);
        }
    }
    if (ctx && ctx->session_stdio) {
        state.prev_stdio = vprocSessionStdioCurrent();
        vprocSessionStdioActivate(ctx->session_stdio);
        state.stdio_swapped = true;
        if (ctx->vp) {
            (void)smallcluePushVprocStdioScope(ctx->vp, ctx->session_stdio, &state.stdio_scope);
        }
    }
    if (ctx && ctx->session_id != 0 && pscalRuntimeRegisterShellThread) {
        pscalRuntimeRegisterShellThread(ctx->session_id, pthread_self());
    }
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGWINCH);
    (void)pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
    int status = 255;
    /* Out here, past the setjmps in the run: exit() in the client jumps back to those. */
    pthread_cleanup_push(smallclueOpensshThreadEnd, &state);
    vprocKillsAct(kills);
    status = smallclueRunOpensshEntryOnce(ctx->label, ctx->entry, ctx->argc, ctx->argv);
    /* Here, not in the thread's return value: PTHREAD_CANCELED is (void *)1, the
     * same as a client's exit status of 1. */
    ctx->status = status;
    ctx->returned = true;
    pthread_cleanup_pop(1);
    return NULL;
}

extern bool pscalRuntimeConsumeSigint(void);

/* The app's interrupt flag stands for the foreground. A background ssh that took it ended in
 * place of the command ^C was meant for; its own comes as a signal to its task. */
static bool smallclueOpensshInForeground(VProc *vp) {
    int pid = vprocPid(vp);
    int sid = vprocGetSid(pid);
    int foreground = sid > 0 ? vprocGetForegroundPgid(sid) : -1;
    return foreground > 0 && vprocGetPgid(pid) == foreground;
}

static bool smallclueOpensshInterruptRequested(VProc *vp) {
    if (smallclueOpensshInForeground(vp) && pscalRuntimeConsumeSigint()) {
        return true;
    }
    sigset_t interrupt;
    sigemptyset(&interrupt);
    sigaddset(&interrupt, SIGINT);
    const struct timespec at_once = {0, 0};
    int signo = 0;
    return vprocSigtimedwait(vprocPid(vp), &interrupt, &at_once, &signo) > 0;
}

/* The other applets look for ^C as they work. The client sits in connect() and
 * poll() and never looks, so the thread waiting for it does. */
static bool smallclueOpensshWaitForInterrupt(smallclueOpensshThreadContext *ctx) {
    bool interrupted = false;
    pthread_mutex_lock(&ctx->done_mu);
    while (!ctx->done && !interrupted) {
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_nsec += 100L * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1000000000L;
        }
        if (pthread_cond_timedwait(&ctx->done_cv, &ctx->done_mu, &deadline) == ETIMEDOUT) {
            pthread_mutex_unlock(&ctx->done_mu);
            interrupted = smallclueOpensshInterruptRequested(ctx->vp);
            pthread_mutex_lock(&ctx->done_mu);
        }
    }
    pthread_mutex_unlock(&ctx->done_mu);
    return interrupted;
}

static int smallclueRunOpensshEntry(const char *label, int (*entry)(int, char **),
                                    int argc, char **argv) {
    VProcSessionStdio *session_stdio = vprocSessionStdioCurrent();
    uint64_t session_id = 0;
    if (session_stdio && session_stdio->session_id != 0) {
        session_id = session_stdio->session_id;
    }
    VProc *vp = vprocCurrent();
    smallclueOpensshThreadContext ctx = {
        .label = label,
        .entry = entry,
        .argc = argc,
        .argv = argv,
        .vp = vp,
        .session_stdio = session_stdio,
        .session_id = session_id,
        .caller_tid = pthread_self(),
        .caller_leaves_task = vp && vprocPid(vp) != vprocGetShellSelfPid(),
        .done_mu = PTHREAD_MUTEX_INITIALIZER,
        .done_cv = PTHREAD_COND_INITIALIZER
    };
    /* A task starts with the shell's handler for SIGINT. Blocked, the signal stays
     * queued for the wait below, or the client's next poll() would run that handler
     * and lose it. */
    bool watch_interrupt = ctx.caller_leaves_task && label && strcmp(label, "ssh") == 0;
    sigset_t saved_mask;
    if (watch_interrupt) {
        sigset_t interrupt;
        sigemptyset(&interrupt);
        sigaddset(&interrupt, SIGINT);
        watch_interrupt = vprocSigprocmask(vprocPid(vp), SIG_BLOCK, &interrupt, &saved_mask) == 0;
    }
    pthread_t thread;
    pthread_attr_t attr;
    pthread_attr_t *attrp = NULL;
    if (pthread_attr_init(&attr) == 0) {
        attrp = &attr;
        size_t stack_size = 8u * 1024u * 1024u;
        if (stack_size < (size_t)PTHREAD_STACK_MIN) {
            stack_size = (size_t)PTHREAD_STACK_MIN;
        }
        (void)pthread_attr_setstacksize(&attr, stack_size);
    }
    /* ctx is on this stack, and until the thread has begun a kill reaches this one too. */
    int kills = vprocKillsWait();
    int err = pthread_create(&thread, attrp, smallclueRunOpensshEntryThread, &ctx);
    if (attrp) {
        pthread_attr_destroy(&attr);
    }
    if (err != 0) {
        vprocKillsAct(kills);
        if (watch_interrupt) {
            (void)vprocSigprocmask(vprocPid(vp), SIG_SETMASK, &saved_mask, NULL);
        }
        return smallclueRunOpensshEntryOnce(label, entry, argc, argv);
    }
    bool interrupted = watch_interrupt && smallclueOpensshWaitForInterrupt(&ctx);
    if (interrupted) {
        pthread_cancel(thread);
    }
    pthread_join(thread, NULL);
    pthread_cond_destroy(&ctx.done_cv);
    pthread_mutex_destroy(&ctx.done_mu);
    if (ctx.session_id != 0 && pscalRuntimeRegisterShellThread) {
        pscalRuntimeRegisterShellThread(ctx.session_id, ctx.caller_tid);
    }
    vprocKillsAct(kills);
    if (!ctx.returned && !interrupted) {
        /* A signal ended the task, so the caller doesn't go back to it. */
        return 128 + SIGINT;
    }
    if (watch_interrupt) {
        (void)vprocSigprocmask(vprocPid(vp), SIG_SETMASK, &saved_mask, NULL);
    }
    if (ctx.caller_leaves_task) {
        vprocRegisterThread(ctx.vp, ctx.caller_tid);
    }
    if (!ctx.returned) {
        return 128 + SIGINT;
    }
    return ctx.status;
}

extern void pscalRuntimeSshSessionExited(uint64_t session_id, int status) __attribute__((weak));

typedef struct {
    int argc;
    char **argv;
    struct pscal_fd *pty_master;
    struct pscal_fd *pty_slave;
    uint64_t session_id;
    void *runtime_ctx;
    char directory[PATH_MAX];
} smallclueSshSessionContext;

/* For the next session this thread creates. */
static _Thread_local char smallclueSshNextDirectory[PATH_MAX];

void PSCALRuntimeSetSshSessionDirectory(const char *directory) {
    snprintf(smallclueSshNextDirectory, sizeof(smallclueSshNextDirectory), "%s",
             directory ? directory : "");
}

static void smallclueSshSessionNotifyExit(uint64_t session_id, int status) {
    if (pscalRuntimeSshSessionExited) {
        pscalRuntimeSshSessionExited(session_id, status);
    }
}

static void smallclueSshAttachControllingTty(VProcSessionStdio *session_stdio,
                                             int sid,
                                             int pgid) {
#if defined(PSCAL_TARGET_IOS)
    if (!session_stdio || !session_stdio->pty_slave ||
        !session_stdio->pty_slave->ops || !session_stdio->pty_slave->ops->ioctl) {
        return;
    }
    struct pscal_fd *pty_slave = session_stdio->pty_slave;
    int rc_ctty = pty_slave->ops->ioctl(pty_slave, TIOCSCTTY_, (void *)(uintptr_t)1);
    dword_t fg = (dword_t)pgid;
    int rc_fg = pty_slave->ops->ioctl(pty_slave, TIOCSPGRP_, &fg);
    if (smallclueSshDebugEnabled()) {
        int tty_sid = -1;
        int tty_fg = -1;
        if (pty_slave->tty) {
            tty_sid = (int)pty_slave->tty->session;
            tty_fg = (int)pty_slave->tty->fg_group;
        }
        char logbuf[224];
        snprintf(logbuf, sizeof(logbuf),
                 "[ssh-session] tty attach sid=%d pgid=%d rc_ctty=%d rc_fg=%d tty_sid=%d tty_fg=%d",
                 sid,
                 pgid,
                 rc_ctty,
                 rc_fg,
                 tty_sid,
                 tty_fg);
        smallclueSshDebugLog(logbuf);
    }
#else
    (void)session_stdio;
    (void)sid;
    (void)pgid;
#endif
}

static void smallclueCloseSessionFds(smallclueSshSessionContext *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->pty_master) {
        pscal_fd_close(ctx->pty_master);
        ctx->pty_master = NULL;
    }
    if (ctx->pty_slave) {
        pscal_fd_close(ctx->pty_slave);
        ctx->pty_slave = NULL;
    }
}

static void smallclueSshTerminalClosed(void *arg) {
    smallclueUtmpTerminalClosed(((smallclueSshSessionContext *)arg)->session_id);
}

static void *smallclueRunSshSessionThread(void *arg) {
    smallclueSshSessionContext *ctx = (smallclueSshSessionContext *)arg;
    if (!ctx) {
        return NULL;
    }
    void *prev_runtime_ctx = NULL;
    bool runtime_ctx_swapped = false;
    if (PSCALRuntimeGetCurrentRuntimeContext) {
        prev_runtime_ctx = PSCALRuntimeGetCurrentRuntimeContext();
    }
    if (PSCALRuntimeSetCurrentRuntimeContext && ctx->runtime_ctx) {
        PSCALRuntimeSetCurrentRuntimeContext(ctx->runtime_ctx);
        runtime_ctx_swapped = true;
    }
    if (smallclueSshDebugEnabled()) {
        char logbuf[192];
        snprintf(logbuf, sizeof(logbuf),
                 "[ssh-session] thread start session=%llu",
                 (unsigned long long)ctx->session_id);
        smallclueSshDebugLog(logbuf);
    }
    /* A tab of its own, with no shell to give it an environment. What it sets, a virtual HOME
     * among them, stays out of what the next tab starts with. */
    VProcEnv *own_env = vprocEnvCapture();
    vprocEnvActivate(own_env);
    int status = 255;
    int kernel_pid = vprocEnsureKernelPid();
    VProcSessionStdio *session_stdio = vprocSessionStdioCreate();
    if (!session_stdio) {
        vprocSessionPtyUnregister(ctx->session_id);
        smallclueCloseSessionFds(ctx);
        smallclueSshSessionNotifyExit(ctx->session_id, status);
        smallclueFreeArgv(ctx->argv, ctx->argc);
        free(ctx);
        if (runtime_ctx_swapped && PSCALRuntimeSetCurrentRuntimeContext) {
            PSCALRuntimeSetCurrentRuntimeContext(prev_runtime_ctx);
        }
        return NULL;
    }
    if (vprocSessionStdioInitWithPty(session_stdio,
                                     ctx->pty_slave,
                                     ctx->pty_master,
                                     ctx->session_id,
                                     kernel_pid) != 0) {
        vprocSessionStdioDestroy(session_stdio);
        smallclueCloseSessionFds(ctx);
        smallclueSshSessionNotifyExit(ctx->session_id, status);
        smallclueFreeArgv(ctx->argv, ctx->argc);
        free(ctx);
        if (runtime_ctx_swapped && PSCALRuntimeSetCurrentRuntimeContext) {
            PSCALRuntimeSetCurrentRuntimeContext(prev_runtime_ctx);
        }
        return NULL;
    }
    /* Dedicated SSH sessions must preserve literal ^C/^Z bytes so the remote
     * endpoint controls interrupt/suspend semantics. */
    session_stdio->control_bytes_passthrough = true;
    vprocSessionSetControlBytePassthrough(ctx->session_id, true);
    ctx->pty_slave = NULL;
    ctx->pty_master = NULL;

    VProcOptions opts = vprocDefaultOptions();
    bool use_pscal_stdio = session_stdio && session_stdio->stdin_pscal_fd;
    opts.stdin_fd = use_pscal_stdio ? -2 : session_stdio->stdin_host_fd;
    opts.stdout_fd = use_pscal_stdio ? -2 : session_stdio->stdout_host_fd;
    opts.stderr_fd = use_pscal_stdio ? -2 : session_stdio->stderr_host_fd;
    opts.pid_hint = vprocReservePid();
    VProc *vp = vprocCreate(&opts);
    if (vp) {
        if (!session_stdio) {
            smallclueCloseSessionFds(ctx);
        }
        vprocActivate(vp);
        if (use_pscal_stdio) {
            (void)vprocAdoptPscalStdio(vp,
                                       session_stdio->stdin_pscal_fd,
                                       session_stdio->stdout_pscal_fd,
                                       session_stdio->stderr_pscal_fd);
        }
        vprocRegisterThread(vp, pthread_self());
        if (ctx->directory[0]) {
            (void)vprocChdirShim(ctx->directory);
        }
        int pid = vprocPid(vp);
        if (kernel_pid > 0 && kernel_pid != pid) {
            vprocSetParent(pid, kernel_pid);
        }
        (void)vprocSetSid(pid, pid);
        (void)vprocSetPgid(pid, pid);
        vprocSessionStdioActivate(session_stdio);
        if (PSCALRuntimeSetCurrentRuntimeStdio) {
            PSCALRuntimeSetCurrentRuntimeStdio(session_stdio);
        }
        smallclueSshAttachControllingTty(session_stdio, pid, pid);
        (void)vprocSetForegroundPgid(pid, pid);
        if (pscalRuntimeRegisterShellThread) {
            pscalRuntimeRegisterShellThread(ctx->session_id, pthread_self());
        }
        sigset_t unblock;
        sigemptyset(&unblock);
        sigaddset(&unblock, SIGWINCH);
        (void)pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
        vprocSetCommandLabel(pid, (ctx->argv && ctx->argv[0]) ? ctx->argv[0] : "ssh");
        if (smallclueSshDebugEnabled()) {
            char logbuf[192];
            snprintf(logbuf, sizeof(logbuf),
                     "[ssh-session] vproc created session=%llu pid=%d",
                     (unsigned long long)ctx->session_id,
                     pid);
            smallclueSshDebugLog(logbuf);
        }
    } else {
        status = 255;
        if (getenv("PSCALI_TOOL_DEBUG")) {
            fprintf(stderr, "[ssh-session] vproc create failed\n");
        }
        smallclueSshDebugLog("[ssh-session] vproc create failed");
    }

    if (vp) {
        smallclueUtmpTerminalOpened(ctx->session_id, vprocPid(vp));
        pthread_cleanup_push(smallclueSshTerminalClosed, ctx);
        smallclueSshDebugLog("[ssh-session] openssh entry start");
        status = smallclueRunOpensshEntryOnce("ssh", pscal_openssh_ssh_main, ctx->argc, ctx->argv);
        pthread_cleanup_pop(1);
    }

    if (vp) {
        vprocUnregisterThread(vp, pthread_self());
        vprocDeactivate();
        vprocMarkExit(vp, status);
        vprocDestroy(vp);
    }

    if (session_stdio) {
        if (PSCALRuntimeSetCurrentRuntimeStdio) {
            PSCALRuntimeSetCurrentRuntimeStdio(NULL);
        }
        vprocSessionStdioActivate(NULL);
        vprocSessionStdioDestroy(session_stdio);
    }

    if (smallclueSshDebugEnabled()) {
        char logbuf[192];
        snprintf(logbuf, sizeof(logbuf),
                 "[ssh-session] thread exit session=%llu status=%d",
                 (unsigned long long)ctx->session_id,
                 status);
        smallclueSshDebugLog(logbuf);
    }
    smallclueSshSessionNotifyExit(ctx->session_id, status);
    smallclueFreeArgv(ctx->argv, ctx->argc);
    free(ctx);
    if (own_env) {
        vprocEnvActivate(NULL);
        vprocEnvRelease(own_env);
    }
    if (runtime_ctx_swapped && PSCALRuntimeSetCurrentRuntimeContext) {
        PSCALRuntimeSetCurrentRuntimeContext(prev_runtime_ctx);
    }
    return NULL;
}

int PSCALRuntimeCreateSshSession(int argc,
                                 char **argv,
                                 uint64_t session_id,
                                 int *out_read_fd,
                                 int *out_write_fd) {
    if (argc <= 0 || !argv) {
        errno = EINVAL;
        return -1;
    }
    if (!out_read_fd || !out_write_fd) {
        errno = EINVAL;
        return -1;
    }
    *out_read_fd = -1;
    *out_write_fd = -1;

    if (smallclueSshDebugEnabled()) {
        const char *argv0 = (argc > 0 && argv && argv[0]) ? argv[0] : "(null)";
        char logbuf[192];
        snprintf(logbuf, sizeof(logbuf),
                 "[ssh-session] create start session=%llu argc=%d argv0=%s",
                 (unsigned long long)session_id,
                 argc,
                 argv0);
        smallclueSshDebugLog(logbuf);
    }

    PSCALRuntimeInterposeBootstrap();
    (void)vprocEnsureKernelPid();

    struct pscal_fd *pty_master = NULL;
    struct pscal_fd *pty_slave = NULL;
    int pty_num = -1;
    int pty_err = pscalPtyOpenMaster(O_RDWR, &pty_master, &pty_num);
    if (pty_err < 0) {
        if (smallclueSshDebugEnabled()) {
            char logbuf[128];
            snprintf(logbuf, sizeof(logbuf),
                     "[ssh-session] pty master failed err=%d",
                     pty_err);
            smallclueSshDebugLog(logbuf);
        }
        errno = pscalCompatErrno(pty_err);
        return -1;
    }
    pty_err = pscalPtyUnlock(pty_master);
    if (pty_err < 0) {
        if (pty_master) pscal_fd_close(pty_master);
        if (smallclueSshDebugEnabled()) {
            char logbuf[128];
            snprintf(logbuf, sizeof(logbuf),
                     "[ssh-session] pty unlock failed err=%d",
                     pty_err);
            smallclueSshDebugLog(logbuf);
        }
        errno = pscalCompatErrno(pty_err);
        return -1;
    }
    pty_err = pscalPtyOpenSlave(pty_num, O_RDWR, &pty_slave);
    if (pty_err < 0) {
        if (pty_master) pscal_fd_close(pty_master);
        if (smallclueSshDebugEnabled()) {
            char logbuf[128];
            snprintf(logbuf, sizeof(logbuf),
                     "[ssh-session] pty slave failed err=%d",
                     pty_err);
            smallclueSshDebugLog(logbuf);
        }
        errno = pscalCompatErrno(pty_err);
        return -1;
    }

    smallclueSshSessionContext *ctx = (smallclueSshSessionContext *)calloc(1, sizeof(smallclueSshSessionContext));
    if (!ctx) {
        errno = ENOMEM;
        if (pty_master) pscal_fd_close(pty_master);
        if (pty_slave) pscal_fd_close(pty_slave);
        return -1;
    }
    ctx->argc = argc;
    memcpy(ctx->directory, smallclueSshNextDirectory, sizeof(ctx->directory));
    smallclueSshNextDirectory[0] = '\0';
    ctx->pty_master = pty_master;
    ctx->pty_slave = pty_slave;
    ctx->session_id = session_id;
    if (PSCALRuntimeGetCurrentRuntimeContext) {
        ctx->runtime_ctx = PSCALRuntimeGetCurrentRuntimeContext();
    }
    ctx->argv = (char **)calloc((size_t)argc + 1u, sizeof(char *));
    if (!ctx->argv) {
        smallclueCloseSessionFds(ctx);
        free(ctx);
        errno = ENOMEM;
        return -1;
    }
    for (int i = 0; i < argc; ++i) {
        ctx->argv[i] = smallclueDupString(argv[i]);
        if (!ctx->argv[i]) {
            smallclueFreeArgv(ctx->argv, i);
            smallclueCloseSessionFds(ctx);
            free(ctx);
            errno = ENOMEM;
            return -1;
        }
    }
    ctx->argv[argc] = NULL;

    if (PSCALRuntimeRegisterSessionContext) {
        PSCALRuntimeRegisterSessionContext(session_id);
    }
    vprocSessionPtyRegister(session_id, pty_slave, pty_master);

    pthread_t thread;
    int err = vprocHostPthreadCreate(&thread, NULL, smallclueRunSshSessionThread, ctx);
    if (err != 0) {
        if (smallclueSshDebugEnabled()) {
            char logbuf[128];
            snprintf(logbuf, sizeof(logbuf),
                     "[ssh-session] thread create failed err=%d",
                     err);
            smallclueSshDebugLog(logbuf);
        }
        if (PSCALRuntimeUnregisterSessionContext) {
            PSCALRuntimeUnregisterSessionContext(session_id);
        }
        vprocSessionPtyUnregister(session_id);
        smallclueFreeArgv(ctx->argv, ctx->argc);
        smallclueCloseSessionFds(ctx);
        free(ctx);
        errno = err;
        return -1;
    }
    if (smallclueSshDebugEnabled()) {
        char logbuf[128];
        snprintf(logbuf, sizeof(logbuf),
                 "[ssh-session] thread created session=%llu pty=%d",
                 (unsigned long long)session_id,
                 pty_num);
        smallclueSshDebugLog(logbuf);
    }
    pthread_detach(thread);
    return 0;
}
#else
static int smallclueRunOpensshEntry(const char *label, int (*entry)(int, char **),
                                    int argc, char **argv) {
    return smallclueRunOpensshEntryOnce(label, entry, argc, argv);
}
#endif

int smallclueRunSsh(int argc, char **argv) {
    smallclueEnsureWritableHomeSsh();
    if (argc < 2) {
        fprintf(stderr, "usage: ssh [options] host [command]\n");
        return 255;
    }
    /* Preserve user args; only ensure -tt for interactive sessions. */
    bool login = smallclueSshIsLogin(argc, argv);
    smallclueSshArgs scanned;
    smallclueSshScanArgs(argc, argv, &scanned);
    bool has_tty_flag = scanned.force_tty;

    int extra = (login && !has_tty_flag) ? 1 : 0;
    int new_argc = argc + extra;
    char **augmented = (char **)gnuCalloc((size_t)new_argc, sizeof(char *));
    int status = 255;
    bool restore_home = false;
    bool restore_askpass = false;
    char *saved_home = NULL;
    char *saved_pscali_home = NULL;
    smallclueSshAskpassEnv askpass_env = {0};
    if (!augmented) {
        restore_home = smallclueApplyVirtualHome(&saved_home, &saved_pscali_home);
        restore_askpass = smallclueApplySshPromptEnv(&askpass_env);
        status = smallclueRunOpensshEntry("ssh", pscal_openssh_ssh_main, argc, argv);
        goto smallclue_run_ssh_cleanup;
    }
    int count = 0;
    if (argc > 0 && argv && argv[0]) {
        augmented[count++] = strdup(argv[0]);
    } else {
        augmented[count++] = strdup("ssh");
    }
    if (login && !has_tty_flag) {
        augmented[count++] = strdup("-tt");
    }
    for (int i = 1; i < argc; ++i) {
        augmented[count++] = argv[i] ? strdup(argv[i]) : strdup("");
    }

    int expanded_count = 0;
    char **expanded = smallclueExpandSshArgs(count, augmented, &expanded_count);
    bool opened_runtime_session = false;
#if defined(PSCAL_TARGET_IOS)
    if (login && pscalRuntimeOpenSshSession) {
        char directory[PATH_MAX];
        if (!vprocGetcwdShim(directory, sizeof(directory))) {
            directory[0] = '\0';
        }
        int open_status = pscalRuntimeOpenSshSession(expanded ? expanded_count : count,
                                                     expanded ? expanded : augmented,
                                                     directory);
        if (open_status == 0) {
            status = 0;
            opened_runtime_session = true;
        }
        if (!opened_runtime_session && smallclueSshDebugEnabled()) {
            char logbuf[160];
            snprintf(logbuf, sizeof(logbuf),
                     "[ssh-session] runtime open failed rc=%d; fallback inline",
                     open_status);
            smallclueSshDebugLog(logbuf);
        }
    }
#endif
    if (!opened_runtime_session) {
        restore_home = smallclueApplyVirtualHome(&saved_home, &saved_pscali_home);
        restore_askpass = smallclueApplySshPromptEnv(&askpass_env);
        status = smallclueRunOpensshEntry("ssh", pscal_openssh_ssh_main,
                                          expanded ? expanded_count : count,
                                          expanded ? expanded : augmented);
    }
    if (expanded) {
        smallclueFreeArgv(expanded, expanded_count);
    }
    smallclueFreeArgv(augmented, count);
smallclue_run_ssh_cleanup:
    if (restore_askpass) {
        smallclueRestoreSshPromptEnv(&askpass_env);
    }
    if (restore_home) {
        smallclueRestoreEnv("HOME", saved_home);
        smallclueRestoreEnv("PSCALI_HOME", saved_pscali_home);
    }
    free(saved_home);
    free(saved_pscali_home);
    return status;
}

int smallclueRunScp(int argc, char **argv) {
    smallclueEnsureWritableHomeSsh();
    char *saved_home = NULL;
    char *saved_pscali_home = NULL;
    bool restore_home = smallclueApplyVirtualHome(&saved_home, &saved_pscali_home);
    smallclueSshAskpassEnv askpass_env = {0};
    bool restore_askpass = smallclueApplySshPromptEnv(&askpass_env);
    int expanded_count = 0;
    char **expanded = smallclueExpandScpArgs(argc, argv, &expanded_count);
    int status = smallclueRunOpensshEntry("scp", pscal_openssh_scp_main,
                                          expanded ? expanded_count : argc,
                                          expanded ? expanded : argv);
    if (expanded) {
        smallclueFreeArgv(expanded, expanded_count);
    }
    if (restore_askpass) {
        smallclueRestoreSshPromptEnv(&askpass_env);
    }
    if (restore_home) {
        smallclueRestoreEnv("HOME", saved_home);
        smallclueRestoreEnv("PSCALI_HOME", saved_pscali_home);
    }
    free(saved_home);
    free(saved_pscali_home);
    return status;
}

int smallclueRunSftp(int argc, char **argv) {
    smallclueEnsureWritableHomeSsh();
    char *saved_home = NULL;
    char *saved_pscali_home = NULL;
    bool restore_home = smallclueApplyVirtualHome(&saved_home, &saved_pscali_home);
    smallclueSshAskpassEnv askpass_env = {0};
    bool restore_askpass = smallclueApplySshPromptEnv(&askpass_env);
    int expanded_count = 0;
    char **expanded = smallclueExpandSftpArgs(argc, argv, &expanded_count);
    int status = smallclueRunOpensshEntry("sftp", pscal_openssh_sftp_main,
                                          expanded ? expanded_count : argc,
                                          expanded ? expanded : argv);
    if (expanded) {
        smallclueFreeArgv(expanded, expanded_count);
    }
    if (restore_askpass) {
        smallclueRestoreSshPromptEnv(&askpass_env);
    }
    if (restore_home) {
        smallclueRestoreEnv("HOME", saved_home);
        smallclueRestoreEnv("PSCALI_HOME", saved_pscali_home);
    }
    free(saved_home);
    free(saved_pscali_home);
    return status;
}

int smallclueRunSshKeygen(int argc, char **argv) {
    smallclueEnsureWritableHomeSsh();
    char *saved_home = NULL;
    char *saved_pscali_home = NULL;
    bool restore_home = smallclueApplyVirtualHome(&saved_home, &saved_pscali_home);
    int status = smallclueRunOpensshEntry("ssh-keygen", pscal_openssh_ssh_keygen_main, argc, argv);
    if (restore_home) {
        smallclueRestoreEnv("HOME", saved_home);
        smallclueRestoreEnv("PSCALI_HOME", saved_pscali_home);
    }
    free(saved_home);
    free(saved_pscali_home);
    return status;
}

typedef struct {
    char **items;
    int count;
    int capacity;
} smallclueStringList;

static void smallclueStringListInit(smallclueStringList *list) {
    if (!list) {
        return;
    }
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static void smallclueStringListFree(smallclueStringList *list) {
    if (!list || !list->items) {
        return;
    }
    for (int i = 0; i < list->count; ++i) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static bool smallclueStringListReserve(smallclueStringList *list, int needed) {
    if (!list) {
        return false;
    }
    if (needed <= list->capacity) {
        return true;
    }
    int new_capacity = list->capacity > 0 ? list->capacity : 8;
    while (new_capacity < needed) {
        if (new_capacity > (INT_MAX / 2)) {
            return false;
        }
        new_capacity *= 2;
    }
    char **resized = (char **)realloc(list->items, (size_t)new_capacity * sizeof(char *));
    if (!resized) {
        return false;
    }
    list->items = resized;
    list->capacity = new_capacity;
    return true;
}

static bool smallclueStringListPushDup(smallclueStringList *list, const char *value) {
    if (!smallclueStringListReserve(list, list->count + 1)) {
        return false;
    }
    list->items[list->count] = smallclueDupString(value);
    if (!list->items[list->count]) {
        return false;
    }
    list->count++;
    return true;
}

static bool smallclueStringListPushTake(smallclueStringList *list, char *value) {
    if (!smallclueStringListReserve(list, list->count + 1)) {
        return false;
    }
    list->items[list->count++] = value;
    return true;
}

static void smallclueSshCopyIdUsage(void) {
    fprintf(stderr,
            "usage: ssh-copy-id [-f] [-n] [-s] [-i [IDENTITY_FILE]] "
            "[-t TARGET_PATH] [-F SSH_CONFIG] [[-o SSH_OPTION] ...] "
            "[-p PORT] [USER@]HOST\n");
}

static bool smallclueEndsWith(const char *value, const char *suffix) {
    if (!value || !suffix) {
        return false;
    }
    size_t vlen = strlen(value);
    size_t slen = strlen(suffix);
    return vlen >= slen && strcmp(value + (vlen - slen), suffix) == 0;
}

static bool smallclueLooksLikeIdentityPath(const char *value) {
    if (!value || !*value) {
        return false;
    }
    if (value[0] == '/' || value[0] == '.' || value[0] == '~' || strchr(value, '/')) {
        return true;
    }
    if (smallclueEndsWith(value, ".pub")) {
        return true;
    }
    if (access(value, R_OK) == 0) {
        return true;
    }
    char candidate[PATH_MAX];
    if (snprintf(candidate, sizeof(candidate), "%s.pub", value) > 0 &&
        access(candidate, R_OK) == 0) {
        return true;
    }
    return false;
}

static char *smallclueExpandTildePath(const char *path) {
    if (!path) {
        return NULL;
    }
    if (path[0] != '~' || path[1] != '/') {
        return smallclueDupString(path);
    }
    const char *home = getenv("HOME");
    if (!home || !*home) {
        return smallclueDupString(path);
    }
    size_t total = strlen(home) + strlen(path);
    char *expanded = (char *)malloc(total);
    if (!expanded) {
        return NULL;
    }
    snprintf(expanded, total, "%s%s", home, path + 1);
    return expanded;
}

static char *smallclueResolvePublicKeyPath(const char *identity_arg) {
    char *candidate = NULL;
    if (identity_arg && *identity_arg) {
        candidate = smallclueExpandTildePath(identity_arg);
        if (!candidate) {
            return NULL;
        }
        if (!smallclueEndsWith(candidate, ".pub")) {
            size_t total = strlen(candidate) + 5;
            char *with_pub = (char *)malloc(total);
            if (!with_pub) {
                free(candidate);
                return NULL;
            }
            snprintf(with_pub, total, "%s.pub", candidate);
            free(candidate);
            candidate = with_pub;
        }
        if (candidate[0] == '/') {
            char *expanded = smallclueExpandAbsolutePath(candidate);
            if (expanded) {
                free(candidate);
                candidate = expanded;
            }
        }
        if (!candidate || access(candidate, R_OK) != 0) {
            free(candidate);
            return NULL;
        }
        return candidate;
    }

    const char *home = getenv("HOME");
    const char *pscal_home = getenv("PSCALI_HOME");
    const char *real_home = getenv("PSCALI_REAL_HOME");
    const char *workdir = getenv("PSCALI_WORKDIR");
    const char *defaults[] = {
        "id_ed25519.pub",
        "id_ecdsa.pub",
        "id_rsa.pub",
        "id_dsa.pub"
    };
    const char *roots[] = {
        home,
        pscal_home,
        real_home,
        workdir,
        "."
    };
    char path[PATH_MAX];
    for (size_t root_index = 0; root_index < sizeof(roots) / sizeof(roots[0]); ++root_index) {
        const char *root = roots[root_index];
        if (!root || !*root) {
            continue;
        }
        for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); ++i) {
            if (snprintf(path, sizeof(path), "%s/.ssh/%s", root, defaults[i]) <= 0) {
                continue;
            }
            char *expanded = smallclueExpandAbsolutePath(path);
            if (!expanded) {
                continue;
            }
            if (access(expanded, R_OK) == 0) {
                return expanded;
            }
            free(expanded);
        }
    }
    return NULL;
}

static bool smallclueLoadPublicKeys(const char *path, smallclueStringList *keys) {
    if (!path || !*path || !keys) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    char *line = NULL;
    size_t cap = 0;
    bool ok = true;
    while (ok) {
        ssize_t nread = getline(&line, &cap, fp);
        if (nread < 0) {
            break;
        }
        while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r')) {
            line[--nread] = '\0';
        }
        char *start = line;
        while (*start && isspace((unsigned char)*start)) {
            start++;
        }
        if (*start == '\0' || *start == '#') {
            continue;
        }
        ok = smallclueStringListPushDup(keys, start);
    }
    free(line);
    fclose(fp);
    return ok && keys->count > 0;
}

static char *smallclueShellSingleQuote(const char *value) {
    const char *src = value ? value : "";
    size_t total = 2;
    for (const char *p = src; *p; ++p) {
        total += (*p == '\'') ? 4 : 1;
    }
    char *out = (char *)malloc(total + 1);
    if (!out) {
        return NULL;
    }
    char *dst = out;
    *dst++ = '\'';
    for (const char *p = src; *p; ++p) {
        if (*p == '\'') {
            memcpy(dst, "'\\''", 4);
            dst += 4;
        } else {
            *dst++ = *p;
        }
    }
    *dst++ = '\'';
    *dst = '\0';
    return out;
}

static bool smallclueAppendText(char **buf, size_t *len, size_t *cap, const char *text) {
    if (!buf || !len || !cap || !text) {
        return false;
    }
    size_t add = strlen(text);
    size_t needed = *len + add + 1;
    if (needed > *cap) {
        size_t new_cap = (*cap > 0) ? *cap : 256;
        while (new_cap < needed) {
            if (new_cap > (SIZE_MAX / 2)) {
                return false;
            }
            new_cap *= 2;
        }
        char *resized = (char *)realloc(*buf, new_cap);
        if (!resized) {
            return false;
        }
        *buf = resized;
        *cap = new_cap;
    }
    memcpy(*buf + *len, text, add + 1);
    *len += add;
    return true;
}

static char *smallclueBuildInstallCommand(const smallclueStringList *keys,
                                          const char *target_path,
                                          bool force) {
    if (!keys || keys->count <= 0) {
        return NULL;
    }
    char *quoted_target = smallclueShellSingleQuote(target_path ? target_path : ".ssh/authorized_keys");
    if (!quoted_target) {
        return NULL;
    }

    char *cmd = NULL;
    size_t cmd_len = 0;
    size_t cmd_cap = 0;
    bool ok = true;
    ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap,
                                   "umask 077; AUTH_KEY_FILE=");
    ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, quoted_target);
    ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap,
                                   "; AUTH_KEY_DIR=$(dirname \"$AUTH_KEY_FILE\"); "
                                   "mkdir -p \"$AUTH_KEY_DIR\" && touch \"$AUTH_KEY_FILE\" && "
                                   "chmod 600 \"$AUTH_KEY_FILE\";");
    free(quoted_target);

    for (int i = 0; ok && i < keys->count; ++i) {
        char *quoted_key = smallclueShellSingleQuote(keys->items[i]);
        if (!quoted_key) {
            ok = false;
            break;
        }
        if (force) {
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, " printf '%s\\n' ");
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, quoted_key);
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, " >> \"$AUTH_KEY_FILE\";");
        } else {
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, " grep -qxF -- ");
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, quoted_key);
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap,
                                           " \"$AUTH_KEY_FILE\" || printf '%s\\n' ");
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, quoted_key);
            ok = ok && smallclueAppendText(&cmd, &cmd_len, &cmd_cap, " >> \"$AUTH_KEY_FILE\";");
        }
        free(quoted_key);
    }

    if (!ok) {
        free(cmd);
        cmd = NULL;
    }
    return cmd;
}

int smallclueRunSshCopyId(int argc, char **argv) {
    smallclueEnsureWritableHomeSsh();
    char *saved_home = NULL;
    char *saved_pscali_home = NULL;
    bool restore_home = smallclueApplyVirtualHome(&saved_home, &saved_pscali_home);
    smallclueSshAskpassEnv askpass_env = {0};
    bool restore_askpass = smallclueApplySshPromptEnv(&askpass_env);

    int status = 1;
    bool force = false;
    bool dry_run = false;
    bool use_sftp_mode = false;
    char *identity_arg = NULL;
    char *target_path = NULL;
    char *target_host = NULL;
    smallclueStringList ssh_passthrough;
    smallclueStringList keys;
    smallclueStringList ssh_argv;
    smallclueStringListInit(&ssh_passthrough);
    smallclueStringListInit(&keys);
    smallclueStringListInit(&ssh_argv);

    int i = 1;
    while (i < argc) {
        const char *arg = argv[i];
        if (!arg) {
            ++i;
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            ++i;
            break;
        }
        if (arg[0] != '-' || strcmp(arg, "-") == 0) {
            break;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "-?") == 0) {
            smallclueSshCopyIdUsage();
            status = 0;
            goto smallclue_ssh_copy_id_cleanup;
        }
        if (strcmp(arg, "-f") == 0) {
            force = true;
            ++i;
            continue;
        }
        if (strcmp(arg, "-n") == 0) {
            dry_run = true;
            ++i;
            continue;
        }
        if (strcmp(arg, "-s") == 0) {
            use_sftp_mode = true;
            ++i;
            continue;
        }
        if (strcmp(arg, "-i") == 0) {
            if (i + 1 < argc && argv[i + 1] && argv[i + 1][0] != '-' &&
                smallclueLooksLikeIdentityPath(argv[i + 1])) {
                free(identity_arg);
                identity_arg = smallclueDupString(argv[i + 1]);
                i += 2;
            } else {
                ++i;
            }
            continue;
        }
        if (arg[0] == '-' && arg[1] == 'i' && arg[2] != '\0') {
            free(identity_arg);
            identity_arg = smallclueDupString(arg + 2);
            ++i;
            continue;
        }
        if (strcmp(arg, "-t") == 0) {
            if (i + 1 >= argc || !argv[i + 1]) {
                fprintf(stderr, "ssh-copy-id: option requires an argument -- t\n");
                smallclueSshCopyIdUsage();
                goto smallclue_ssh_copy_id_cleanup;
            }
            free(target_path);
            target_path = smallclueDupString(argv[i + 1]);
            i += 2;
            continue;
        }
        if (strcmp(arg, "-o") == 0 || strcmp(arg, "-F") == 0 || strcmp(arg, "-p") == 0) {
            if (i + 1 >= argc || !argv[i + 1]) {
                fprintf(stderr, "ssh-copy-id: option requires an argument -- %s\n", arg);
                smallclueSshCopyIdUsage();
                goto smallclue_ssh_copy_id_cleanup;
            }
            if (!smallclueStringListPushDup(&ssh_passthrough, arg) ||
                !smallclueStringListPushDup(&ssh_passthrough, argv[i + 1])) {
                fprintf(stderr, "ssh-copy-id: out of memory\n");
                goto smallclue_ssh_copy_id_cleanup;
            }
            i += 2;
            continue;
        }
        if (arg[0] == '-' &&
            (arg[1] == 'o' || arg[1] == 'F' || arg[1] == 'p') &&
            arg[2] != '\0') {
            if (!smallclueStringListPushDup(&ssh_passthrough, arg)) {
                fprintf(stderr, "ssh-copy-id: out of memory\n");
                goto smallclue_ssh_copy_id_cleanup;
            }
            ++i;
            continue;
        }
        fprintf(stderr, "ssh-copy-id: unsupported option '%s'\n", arg);
        smallclueSshCopyIdUsage();
        goto smallclue_ssh_copy_id_cleanup;
    }

    if (i < argc) {
        target_host = smallclueDupString(argv[i++]);
    }
    if (!target_host || i < argc) {
        smallclueSshCopyIdUsage();
        goto smallclue_ssh_copy_id_cleanup;
    }

    char *pub_key_path = smallclueResolvePublicKeyPath(identity_arg);
    if (!pub_key_path) {
        if (identity_arg && *identity_arg) {
            fprintf(stderr, "ssh-copy-id: identity file not found: %s(.pub)\n", identity_arg);
        } else {
            fprintf(stderr, "ssh-copy-id: no default public key found under ~/.ssh\n");
        }
        goto smallclue_ssh_copy_id_cleanup;
    }

    if (!smallclueLoadPublicKeys(pub_key_path, &keys)) {
        fprintf(stderr, "ssh-copy-id: failed to read public key(s) from %s\n", pub_key_path);
        free(pub_key_path);
        goto smallclue_ssh_copy_id_cleanup;
    }

    if (!target_path) {
        target_path = smallclueDupString(".ssh/authorized_keys");
        if (!target_path) {
            fprintf(stderr, "ssh-copy-id: out of memory\n");
            free(pub_key_path);
            goto smallclue_ssh_copy_id_cleanup;
        }
    }

    if (use_sftp_mode) {
        fprintf(stderr, "ssh-copy-id: warning: -s mode not implemented; using ssh command mode\n");
    }

    if (dry_run) {
        fprintf(stderr, "ssh-copy-id: dry-run: would install %d key(s) from %s to %s:%s\n",
                keys.count,
                pub_key_path,
                target_host,
                target_path);
        status = 0;
        free(pub_key_path);
        goto smallclue_ssh_copy_id_cleanup;
    }

    char *remote_command = smallclueBuildInstallCommand(&keys, target_path, force);
    if (!remote_command) {
        fprintf(stderr, "ssh-copy-id: out of memory\n");
        free(pub_key_path);
        goto smallclue_ssh_copy_id_cleanup;
    }

    bool argv_ok = true;
    argv_ok = argv_ok && smallclueStringListPushDup(&ssh_argv, "ssh");
    argv_ok = argv_ok && smallclueStringListPushDup(&ssh_argv, "-tt");
    argv_ok = argv_ok && smallclueStringListPushDup(&ssh_argv, "-a");
    argv_ok = argv_ok && smallclueStringListPushDup(&ssh_argv, "-x");
    for (int opt_index = 0; argv_ok && opt_index < ssh_passthrough.count; ++opt_index) {
        argv_ok = smallclueStringListPushDup(&ssh_argv, ssh_passthrough.items[opt_index]);
    }
    argv_ok = argv_ok && smallclueStringListPushDup(&ssh_argv, target_host);
    argv_ok = argv_ok && smallclueStringListPushTake(&ssh_argv, remote_command);
    if (!argv_ok) {
        fprintf(stderr, "ssh-copy-id: out of memory\n");
        free(pub_key_path);
        free(remote_command);
        goto smallclue_ssh_copy_id_cleanup;
    }

    /* Say what is about to happen, as upstream's ssh-copy-id does. This is a
       C reimplementation rather than the contrib shell script -- contrib/ is
       not part of this build -- and it was silent, which reads as "did that
       work?" to anyone who has used the real one. It was reported exactly that
       way. The wording differs from upstream on purpose where the behaviour
       does: upstream filters keys by attempting a login FIRST and can then say
       how many it added, while this installs in one round trip and lets the
       remote skip duplicates, so it can only honestly report what it offered. */
    fprintf(stderr, "ssh-copy-id: INFO: Source of key(s) to be installed: \"%s\"\n",
            pub_key_path);
    fprintf(stderr, "ssh-copy-id: INFO: offering %d key(s) to %s:%s; "
                    "keys already present there are left alone\n",
            keys.count, target_host, target_path);

    int expanded_count = 0;
    char **expanded = smallclueExpandSshArgs(ssh_argv.count, ssh_argv.items, &expanded_count);
    status = smallclueRunOpensshEntry("ssh",
                                      pscal_openssh_ssh_main,
                                      expanded ? expanded_count : ssh_argv.count,
                                      expanded ? expanded : ssh_argv.items);
    if (expanded) {
        smallclueFreeArgv(expanded, expanded_count);
    }
    if (status == 0) {
        fprintf(stderr,
                "\nNumber of key(s) offered: %d\n\n"
                "Now try logging into the machine, with:   \"ssh '%s'\"\n"
                "and check to make sure that only the key(s) you wanted were added.\n",
                keys.count, target_host);
    }
    free(pub_key_path);

smallclue_ssh_copy_id_cleanup:
    free(identity_arg);
    free(target_path);
    free(target_host);
    smallclueStringListFree(&ssh_passthrough);
    smallclueStringListFree(&keys);
    smallclueStringListFree(&ssh_argv);

    if (restore_askpass) {
        smallclueRestoreSshPromptEnv(&askpass_env);
    }
    if (restore_home) {
        smallclueRestoreEnv("HOME", saved_home);
        smallclueRestoreEnv("PSCALI_HOME", saved_pscali_home);
    }
    free(saved_home);
    free(saved_pscali_home);
    return status;
}
