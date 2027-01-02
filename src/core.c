/*
 * The apps' shell finds a tool by its name in kSmallclueApplets below. What else a new one needs is in PSCAL's
 * Docs/notes_smallclu_ios.md.
 */
#include "smallclue.h"
#include "spawn.h"

#include "common/runtime_tty.h"
#include "dvtm_app.h"
#include "micro_app.h"
#include "nextvi_app.h"
#include "openssh_app.h"
#include "openrsync_app.h"
#include "sed_app.h"
#include "stty_app.h"
#include "ln_app.h"
#include "du_app.h"
#include "cat_app.h"
#include "gnu_mode.h"
#include "rmdir_app.h"
#include "sum_app.h"
#include "column_app.h"
#include "expand_app.h"
#include "hexdump_app.h"
#include "join_app.h"
#include "number_apps.h"
#include "shuf_app.h"
#include "strings_app.h"
#include "temp_apps.h"
#include "tsort_app.h"
#include "xxd_app.h"
#include "env_app.h"
#include "stat_app.h"
#include "touch_app.h"
#include "tr_app.h"
#include "uniq_app.h"
#include "gnu_util.h"
#include "ls_app.h"
#include "chmod_app.h"
#include "date_app.h"
#include "cp_app.h"
#include "grep_app.h"
#include "find_app.h"
#include "xargs_app.h"
#include "sort_app.h"
#include "tail_app.h"
#include "head_app.h"
#include "app_hooks.h"
#include "rm_app.h"
#include "tar_app.h"
#include "gzip_app.h"
#include "readlink_app.h"
#include "checksum_app.h"
#include "diff_app.h"
#include "patch_app.h"
#include "printf_app.h"
#include "expr_app.h"
#include "chown_app.h"
#include "chroot_app.h"
#include "base64_app.h"
#include "nohup_app.h"
#include "cmp_app.h"
#include "init_app.h"
#include "ps_app.h"
#include "utmp_rec.h"
#include "who_app.h"
#include "login_apps.h"
#include "tput_app.h"
#include "free_app.h"
#include "ip_app.h"
#include "ifconfig_app.h"
#if defined(PSCAL_TARGET_IOS)
#include "common/net_snapshot.h"
#endif
#include "mount_app.h"
#include "dd_app.h"
#include "od_app.h"
#include "seq_app.h"
#include "nl_app.h"
#include "tac_app.h"
#include "rev_app.h"
#include "fold_app.h"
#include "paste_app.h"
#include "split_app.h"
#include "fmt_app.h"
#include "comm_app.h"
#include "awk_app.h"
#include "common/runtime_clipboard.h"
#if defined(PSCAL_HAS_LIBCURL)
#include <curl/curl.h>
#endif
#if defined(PSCAL_HAS_LIBGIT2)
#include <git2.h>
#endif
#if defined(PSCAL_TARGET_IOS)
#include "common/path_virtualization.h"
#include "ios/vproc.h"
#include "ios/tty/pscal_tty.h"
#endif
#if defined(__has_include)
#if __has_include("../../core/build_info.h")
#include "../../core/build_info.h"
#else
#include "core/build_info.h"
#endif
#else
#include "core/build_info.h"
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <poll.h>
#include <fnmatch.h>
#include <regex.h>
#include <grp.h>
#include <limits.h>
#include <libgen.h>
#include <locale.h>
#include <wchar.h>
#include <pwd.h>
#if defined(__linux__) || defined(linux) || defined(__linux)
#include <shadow.h>
#include <crypt.h>
#include <sys/klog.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#elif defined(PSCAL_TARGET_IOS)
// The app: shadow lookups and a "$6$" crypt of its own, on the app's /etc/shadow.
#ifndef SMALLCLUE_HAVE_SHADOW_AUTH
#define SMALLCLUE_HAVE_SHADOW_AUTH 1
#endif
#include "ios_shadow.h"
#elif defined(SMALLCLUE_HAVE_SHADOW_AUTH)
// A native build wants the shadow lookups out of this group and nothing else:
// klog and netlink are Linux kernel interfaces with no stand-in, while
// <shadow.h> comes from deps/smallclue-shim and crypt() is already routed at
// the shim's own implementation by kernel/native_libc.h -- so there is no
// <crypt.h> to find and none needed.
#include <shadow.h>
#endif
#include <sys/resource.h>
#include <sys/wait.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#if defined(__linux__) || defined(linux) || defined(__linux)
#include <sys/sysmacros.h>
#endif
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>
#include <inttypes.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/select.h>
#include <glob.h>
#include <pthread.h>
#include "common/pscal_hosts.h"
#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/host_info.h>
#include "common/path_truncate.h"
#include "common/path_virtualization.h"
void pscalRuntimeDebugLog(const char *message) __attribute__((weak));
#endif
#include <signal.h>
#if defined(PSCAL_TARGET_IOS)
__attribute__((weak_import)) void PSCALRuntimeUpdateWindowSize(int columns, int rows);
__attribute__((weak)) void PSCALRuntimeUpdateWindowSize(int columns, int rows) { (void)columns; (void)rows; }
void PSCALRuntimeBeginScriptCapture(const char *path, int append) __attribute__((weak));
void PSCALRuntimeEndScriptCapture(void) __attribute__((weak));
int PSCALRuntimeScriptCaptureActive(void) __attribute__((weak));
int pscalRuntimeOpenShellTab(void) __attribute__((weak));
int pscalRuntimeWorkspaceOpen(const char *tool, const char *path) __attribute__((weak));
int pscalRuntimeExplore(const char *path) __attribute__((weak));
char *pscalRuntimeWorkspaceStatus(void) __attribute__((weak));
char *pscalRuntimeWorkspaceApplets(void) __attribute__((weak));
char *pscalRuntimePickMountSourceDirectory(void) __attribute__((weak));
char *pscalRuntimeMountSourceLabel(const char *path) __attribute__((weak));
extern int PSCALRuntimePingHost(const char *host,
    int count,
    int timeout_ms,
    char **out_output) __attribute__((weak_import));
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak_import));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak_import));
#if !defined(__APPLE__)
extern int PSCALRuntimePingHost(const char *host,
    int count,
    int timeout_ms,
    char **out_output) __attribute__((weak));
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak));
#endif
#ifndef PSCAL_RUNTIME_CAPTURE_IMPL
__attribute__((weak)) void PSCALRuntimeBeginScriptCapture(const char *path, int append) { (void)path; (void)append; }
__attribute__((weak)) void PSCALRuntimeEndScriptCapture(void) {}
__attribute__((weak)) int PSCALRuntimeScriptCaptureActive(void) { return 0; }
__attribute__((weak)) int pscalRuntimeOpenShellTab(void) { errno = ENOSYS; return -1; }
__attribute__((weak)) int pscalRuntimeWorkspaceOpen(const char *tool, const char *path) { (void)tool; (void)path; return -ENOSYS; }
__attribute__((weak)) int pscalRuntimeExplore(const char *path) { (void)path; return -ENOSYS; }
__attribute__((weak)) char *pscalRuntimeWorkspaceStatus(void) { errno = ENOSYS; return NULL; }
__attribute__((weak)) char *pscalRuntimeWorkspaceApplets(void) { errno = ENOSYS; return NULL; }
__attribute__((weak)) char *pscalRuntimePickMountSourceDirectory(void) { errno = ENOSYS; return NULL; }
__attribute__((weak)) char *pscalRuntimeMountSourceLabel(const char *path) { (void)path; errno = ENOSYS; return NULL; }
__attribute__((weak)) void *PSCALRuntimeGetCurrentRuntimeContext(void) { return NULL; }
__attribute__((weak)) void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) { (void)ctx; }
#endif
__attribute__((weak)) char *pscalRuntimeCopyMarketingVersion(void) { return NULL; }
#endif
#include <termios.h>
#include "termios_shim.h"
#include <time.h>
#include <unistd.h>
#if defined(__linux__) || defined(linux) || defined(__linux)
#include <sys/mount.h>
#endif

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
#include <sys/param.h>
#include <sys/mount.h>
#define SMALLCLUE_HAVE_STATFS 1
#else
#include <sys/statvfs.h>
#define SMALLCLUE_HAVE_STATVFS 1
#endif
#if SMALLCLUE_HAS_IFADDRS
#include <ifaddrs.h>
#include <net/if.h>
#endif

#if !defined(PSCAL_TARGET_IOS)
void PSCALRuntimeBeginScriptCapture(const char *path, int append) { (void)path; (void)append; }
void PSCALRuntimeEndScriptCapture(void) {}
int PSCALRuntimeScriptCaptureActive(void) { return 0; }
#endif

int smallclueVprocTestCommand(int argc, char **argv);
int smallclueGitCommand(int argc, char **argv);

static ssize_t smallclueGetlineStream(char **line, size_t *cap, FILE *stream, int *out_errno);
/* PROCESS-wide, and the name is right. Captured once by a constructor, which
   runs on whichever thread loads the image -- so making this __thread gave
   every applet thread a zero, and `uptime` reported "up 00:00:00" against the
   distro's "up 4:32". Written once before any applet runs and read-only after,
   so sharing it needs no lock. */
static uint64_t gSmallclueProcessStartMonoNs = 0;

static uint64_t smallclueNowMonoNs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000000ull + (uint64_t)tv.tv_usec * 1000ull;
}

__attribute__((constructor)) static void smallclueCaptureProcessStart(void) {
    gSmallclueProcessStartMonoNs = smallclueNowMonoNs();
}

static const char *smallclueResolvePath(const char *path, char *buffer, size_t buflen) {
    if (!path) {
        return NULL;
    }
#if defined(PSCAL_TARGET_IOS)
    if (pathTruncateExpand(path, buffer, buflen)) {
        return buffer;
    }
#endif
    (void)buffer;
    (void)buflen;
    return path;
}

#if defined(PSCAL_TARGET_IOS)
static char *smallclueHostRealpathPath(const char *path, char *resolved, size_t resolved_size) {
    if (!path || !resolved || resolved_size == 0) {
        errno = EINVAL;
        return NULL;
    }
    typedef char *(*SmallclueRealpathFn)(const char *, char *);
    static _Atomic(SmallclueRealpathFn) found = NULL;
    SmallclueRealpathFn realpath_fn = atomic_load(&found);
    if (!realpath_fn) {
        realpath_fn = (SmallclueRealpathFn)dlsym(RTLD_NEXT, "realpath");
        if (!realpath_fn) {
            realpath_fn = (SmallclueRealpathFn)dlsym(RTLD_DEFAULT, "realpath");
        }
        atomic_store(&found, realpath_fn);
    }
    if (!realpath_fn) {
        errno = ENOSYS;
        return NULL;
    }
    return realpath_fn(path, resolved);
}

/* The name struct stat goes by here: plain "stat" on an Intel Mac fills in an older one. */
#if defined(__DARWIN_SUF_64_BIT_INO_T)
#define SMALLCLUE_STAT_SYMBOL "stat" __DARWIN_SUF_64_BIT_INO_T
#else
#define SMALLCLUE_STAT_SYMBOL "stat"
#endif

static int smallclueHostStatPath(const char *path, struct stat *st) {
    if (!path || !st) {
        errno = EINVAL;
        return -1;
    }
    typedef int (*SmallclueStatFn)(const char *, struct stat *);
    static _Atomic(SmallclueStatFn) found = NULL;
    SmallclueStatFn stat_fn = atomic_load(&found);
    if (!stat_fn) {
        stat_fn = (SmallclueStatFn)dlsym(RTLD_NEXT, SMALLCLUE_STAT_SYMBOL);
        if (!stat_fn) {
            stat_fn = (SmallclueStatFn)dlsym(RTLD_DEFAULT, SMALLCLUE_STAT_SYMBOL);
        }
        atomic_store(&found, stat_fn);
    }
    if (!stat_fn) {
        errno = ENOSYS;
        return -1;
    }
    return stat_fn(path, st);
}
#endif

static bool smallclueCopyPath(char *out, size_t outSize, const char *value) {
    if (!out || outSize == 0 || !value) {
        return false;
    }
    int written = snprintf(out, outSize, "%s", value);
    return written > 0 && (size_t)written < outSize;
}

static bool smallclueJoinPath2(char *out,
                               size_t outSize,
                               const char *left,
                               const char *right) {
    if (!out || outSize == 0 || !left || !right) {
        return false;
    }
    int written = snprintf(out, outSize, "%s/%s", left, right);
    return written > 0 && (size_t)written < outSize;
}

bool smallclueResolveEtcEntry(const char *entryName,
                                     int accessMode,
                                     char *outPath,
                                     size_t outPathSize) {
    if (!entryName || entryName[0] == '\0' || !outPath || outPathSize == 0) {
        return false;
    }
    outPath[0] = '\0';

    char candidate[PATH_MAX];
    const char *etcRoot = getenv("PSCALI_ETC_ROOT");
    if (etcRoot && etcRoot[0] == '/') {
        if (smallclueJoinPath2(candidate, sizeof(candidate), etcRoot, entryName) &&
            access(candidate, accessMode) == 0 &&
            smallclueCopyPath(outPath, outPathSize, candidate)) {
            return true;
        }
    }

    const char *containerRoot = getenv("PSCALI_CONTAINER_ROOT");
    if (containerRoot && containerRoot[0] == '/') {
        int written = snprintf(candidate,
                               sizeof(candidate),
                               "%s/Documents/etc/%s",
                               containerRoot,
                               entryName);
        if (written > 0 &&
            (size_t)written < sizeof(candidate) &&
            access(candidate, accessMode) == 0 &&
            smallclueCopyPath(outPath, outPathSize, candidate)) {
            return true;
        }
    }

    if (smallclueJoinPath2(candidate, sizeof(candidate), "/etc", entryName) &&
        access(candidate, accessMode) == 0 &&
        smallclueCopyPath(outPath, outPathSize, candidate)) {
        return true;
    }
    return false;
}

bool smallclueResolveExshPath(char *outPath, size_t outPathSize) {
    if (!outPath || outPathSize == 0) {
        return false;
    }
    outPath[0] = '\0';

    char candidate[PATH_MAX];
    const char *workspaceRoot = getenv("PSCALI_WORKSPACE_ROOT");
    if (workspaceRoot && workspaceRoot[0] == '/') {
        int written = snprintf(candidate,
                               sizeof(candidate),
                               "%s/bin/exsh",
                               workspaceRoot);
        if (written > 0 &&
            (size_t)written < sizeof(candidate) &&
            access(candidate, X_OK) == 0 &&
            smallclueCopyPath(outPath, outPathSize, candidate)) {
            return true;
        }
    }

    const char *containerRoot = getenv("PSCALI_CONTAINER_ROOT");
    if (containerRoot && containerRoot[0] == '/') {
        int written = snprintf(candidate,
                               sizeof(candidate),
                               "%s/Documents/bin/exsh",
                               containerRoot);
        if (written > 0 &&
            (size_t)written < sizeof(candidate) &&
            access(candidate, X_OK) == 0 &&
            smallclueCopyPath(outPath, outPathSize, candidate)) {
            return true;
        }
    }

    char resolved[PATH_MAX];
    const char *expanded = smallclueResolvePath("/bin/exsh", resolved, sizeof(resolved));
    if (expanded &&
        access(expanded, X_OK) == 0 &&
        smallclueCopyPath(outPath, outPathSize, expanded)) {
        return true;
    }

    if (smallclueJoinPath2(candidate, sizeof(candidate), "/bin", "exsh") &&
        access(candidate, X_OK) == 0 &&
        smallclueCopyPath(outPath, outPathSize, candidate)) {
        return true;
    }
    return false;
}

static const char *smallclueDisplayPath(const char *path, char *buffer, size_t buflen) {
    if (!path) {
        return "";
    }
    if (!buffer || buflen == 0) {
        return path;
    }
#if defined(__APPLE__)
    bool stripped = false;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        bool prefer_home_virtual = false;
        if (strstr(home, "/Containers/Data/Application/") != NULL ||
            strstr(path, "/Containers/Data/Application/") != NULL) {
            prefer_home_virtual = true;
        }
        const char *container_root = getenv("PSCALI_CONTAINER_ROOT");
        if (!prefer_home_virtual && container_root && container_root[0] == '/') {
            prefer_home_virtual = true;
        }
        if (prefer_home_virtual) {
            size_t home_len = strlen(home);
            while (home_len > 1 && home[home_len - 1] == '/') {
                home_len--;
            }
            if (strncmp(path, home, home_len) == 0 &&
                (path[home_len] == '\0' || path[home_len] == '/')) {
                const char *suffix = path + home_len;
                int written = snprintf(buffer, buflen, "/home%s", suffix);
                if (written >= 0 && (size_t)written < buflen) {
                    return buffer;
                }
            }
        }
    }
    stripped = pathTruncateStrip(path, buffer, buflen);
    if (stripped && strcmp(buffer, path) != 0) {
        return buffer;
    }
    if (stripped) {
        return buffer;
    }
#endif
    return path;
}

static bool smallcluePathHasShebang(const char *path) {
    if (!path || !*path) {
        return false;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char header[2];
    ssize_t n = read(fd, header, sizeof(header));
    close(fd);
    return n == 2 && header[0] == '#' && header[1] == '!';
}

static bool smallclueResolveCommandPathForExec(const char *name, char *resolved, size_t resolved_size);

static bool smallclueCommandPathRunnable(const char *path) {
    if (!path || !*path) {
        return false;
    }
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    if (access(path, X_OK) == 0) {
        return true;
    }
#if defined(PSCAL_TARGET_IOS)
    if ((st.st_mode & 0111) != 0) {
        return true;
    }
    if (access(path, R_OK) == 0 && smallcluePathHasShebang(path)) {
        return true;
    }
#endif
    return false;
}

static bool smallclueResolveExecutableCandidate(const char *candidate, char *resolved, size_t resolved_size) {
    if (!candidate || !*candidate || !resolved || resolved_size == 0) {
        return false;
    }
    const char *probes[4];
    size_t probe_count = 0;
#if defined(PSCAL_TARGET_IOS)
    char expanded[PATH_MAX];
    char stripped[PATH_MAX];
    char stripped_expanded[PATH_MAX];
    if (candidate[0] == '/' &&
        pathTruncateExpand(candidate, expanded, sizeof(expanded)) &&
        strcmp(expanded, candidate) != 0) {
        probes[probe_count++] = expanded;
    }
#endif
    probes[probe_count++] = candidate;
#if defined(PSCAL_TARGET_IOS)
    if (candidate[0] == '/' &&
        pathTruncateStrip(candidate, stripped, sizeof(stripped)) &&
        strcmp(stripped, candidate) != 0) {
        probes[probe_count++] = stripped;
        if (pathTruncateExpand(stripped, stripped_expanded, sizeof(stripped_expanded)) &&
            strcmp(stripped_expanded, stripped) != 0) {
            probes[probe_count++] = stripped_expanded;
        }
    }
#endif
    for (size_t i = 0; i < probe_count; ++i) {
        const char *path = probes[i];
        if (!path || !*path) {
            continue;
        }
        if (!smallclueCommandPathRunnable(path)) {
            continue;
        }
        int copied = snprintf(resolved, resolved_size, "%s", path);
        return copied >= 0 && (size_t)copied < resolved_size;
    }
    return false;
}

static bool smallclueResolveCommandPathForExec(const char *name, char *resolved, size_t resolved_size) {
    if (!name || !*name || !resolved || resolved_size == 0) {
        return false;
    }
    if (strchr(name, '/')) {
        return smallclueResolveExecutableCandidate(name, resolved, resolved_size);
    }
    const char *path = getenv("PATH");
    if (path && *path) {
        char *copy = strdup(path);
        if (copy) {
            char *saveptr = NULL;
            for (char *token = strtok_r(copy, ":", &saveptr);
                 token;
                 token = strtok_r(NULL, ":", &saveptr)) {
                const char *dir = (*token == '\0') ? "." : token;
                char candidate[PATH_MAX];
                int written = snprintf(candidate, sizeof(candidate), "%s/%s", dir, name);
                if (written <= 0 || (size_t)written >= sizeof(candidate)) {
                    continue;
                }
                if (smallclueResolveExecutableCandidate(candidate, resolved, resolved_size)) {
                    free(copy);
                    return true;
                }
            }
            free(copy);
        }
    }
#if defined(PSCAL_TARGET_IOS)
    const char *fallback_dirs[] = { "/bin", "/Documents/bin" };
    for (size_t i = 0; i < sizeof(fallback_dirs) / sizeof(fallback_dirs[0]); ++i) {
        char candidate[PATH_MAX];
        int written = snprintf(candidate, sizeof(candidate), "%s/%s", fallback_dirs[i], name);
        if (written <= 0 || (size_t)written >= sizeof(candidate)) {
            continue;
        }
        if (smallclueResolveExecutableCandidate(candidate, resolved, resolved_size)) {
            return true;
        }
    }
#endif
    return false;
}

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
#define SMALLCLUE_GETOPT_NEEDS_OPTRESET 1
#else
#define SMALLCLUE_GETOPT_NEEDS_OPTRESET 0
#endif

#if SMALLCLUE_GETOPT_NEEDS_OPTRESET
extern int optreset;
#endif

#include "thread_getopt.h"

#if defined(__APPLE__)
extern bool shellRuntimeConsumeExitRequested(void) __attribute__((weak_import));
#elif defined(__GNUC__)
extern bool shellRuntimeConsumeExitRequested(void) __attribute__((weak));
#else
bool shellRuntimeConsumeExitRequested(void);
#endif

extern bool pscalRuntimeConsumeSigint(void);
extern bool pscalRuntimeConsumeSigtstp(void);
#if defined(PSCAL_TARGET_IOS)
#if defined(__APPLE__)
extern char *pscalRuntimeCopySessionLog(void) __attribute__((weak_import));
extern void pscalRuntimeResetSessionLog(void) __attribute__((weak_import));
#elif defined(__GNUC__)
extern char *pscalRuntimeCopySessionLog(void) __attribute__((weak));
extern void pscalRuntimeResetSessionLog(void) __attribute__((weak));
#else
char *pscalRuntimeCopySessionLog(void);
void pscalRuntimeResetSessionLog(void);
#endif

// Provide weak fallbacks so smallclue can link when the Swift bridge is absent.
__attribute__((weak)) char *pscalRuntimeCopySessionLog(void) { return NULL; }
__attribute__((weak)) void pscalRuntimeResetSessionLog(void) { }
#endif

__attribute__((weak)) bool shellRuntimeConsumeExitRequested(void) {
    return false;
}

#if defined(PSCAL_TARGET_IOS)
/* A Ctrl-C or Ctrl-Z that waits for the task PID, taken, or 0. In the app a task's signals are the app's own, and the
 * host's sigwait would wait for one that never comes there. */
static int smallclueTakeTaskSignal(int pid) {
    sigset_t watchset;
    sigemptyset(&watchset);
    sigaddset(&watchset, SIGINT);
    sigaddset(&watchset, SIGTSTP);
    const struct timespec at_once = {0, 0};
    int signo = 0;
    return vprocSigtimedwait(pid, &watchset, &at_once, &signo) > 0 ? signo : 0;
}
#endif

static void smallclueClearPendingSignals(void) {
    sigset_t watchset;
    sigemptyset(&watchset);
    sigaddset(&watchset, SIGINT);
    sigaddset(&watchset, SIGTSTP);
#if defined(PSCAL_TARGET_IOS)
    VProc *vp = vprocCurrent();
    if (vp) {
        while (smallclueTakeTaskSignal(vprocPid(vp)) != 0) {
        }
        return;
    }
#endif
    sigset_t oldset;
    if (sigprocmask(SIG_BLOCK, &watchset, &oldset) != 0) {
        return;
    }
    sigset_t pending;
    while (sigpending(&pending) == 0 &&
           (sigismember(&pending, SIGINT) || sigismember(&pending, SIGTSTP))) {
        int signo = 0;
        if (sigwait(&watchset, &signo) != 0) {
            break;
        }
        (void)signo;
    }
    sigprocmask(SIG_SETMASK, &oldset, NULL);
}

static bool smallclueShouldAbort(int *out_status) {
    const char *dbg = getenv("SMALLCLUE_DEBUG");
    bool allow_cooperative_sigtstp = true;
    bool cooperative_stop_entry = false;
    int cur_pid = 0;
#if defined(PSCAL_TARGET_IOS)
    VProc *vp = vprocCurrent();
    if (vp) {
        int shell_pid = vprocGetShellSelfPid();
        cur_pid = vprocPid(vp);
        if (cur_pid > 0) {
            cooperative_stop_entry = vprocGetStopUnsupported(cur_pid);
        }
        if (cur_pid > 0 && !cooperative_stop_entry) {
            allow_cooperative_sigtstp = false;
        }
        if (!cooperative_stop_entry &&
            (shell_pid <= 0 || vprocPid(vp) != shell_pid)) {
            (void)vprocWaitIfStopped(vp);
        }
        if (dbg && *dbg) {
            fprintf(stderr,
                    "[smallclue] shouldAbort pid=%d shell_pid=%d stop_unsupported=%d allow_coop=%d\n",
                    cur_pid,
                    shell_pid,
                    (int)cooperative_stop_entry,
                    (int)allow_cooperative_sigtstp);
        }
    }
#endif
    if (pscalRuntimeConsumeSigint()) {
        if (out_status) {
            *out_status = 130;
        }
        if (dbg && *dbg) {
            fprintf(stderr, "[smallclue] abort via runtime SIGINT\n");
        }
        return true;
    }
    if (allow_cooperative_sigtstp && pscalRuntimeConsumeSigtstp()) {
        if (out_status) {
            *out_status = 128 + gnuSignalNumber(SIGTSTP);
        }
        if (dbg && *dbg) {
            fprintf(stderr, "[smallclue] abort via runtime SIGTSTP\n");
        }
        return true;
    }

#if defined(PSCAL_TARGET_IOS)
    /* Killed, on a thread that cannot be cancelled: the shell's own. */
    int dying_signal = vprocCurrentDyingSignal();
    if (dying_signal > 0) {
        if (out_status) {
            *out_status = 128 + gnuSignalNumber(dying_signal);
        }
        return true;
    }
    /* Fallback: drain pending vproc signals so Ctrl-C/Z delivered via vprocKillShim
     * interrupt in-process applets even when the runtime bridge is absent. */
    if (cur_pid <= 0) {
        cur_pid = vprocGetPidShim();
    }
    if (cur_pid <= 0) {
        cur_pid = vprocGetShellSelfPid();
    }
    if (cur_pid > 0) {
        int signo = smallclueTakeTaskSignal(cur_pid);
        if (signo != 0) {
            if (out_status) {
                *out_status = 128 + gnuSignalNumber(signo);
            }
            if (dbg && *dbg) {
                fprintf(stderr, "[smallclue] abort via vproc signal %d\n", signo);
            }
            return true;
        }
    }
#endif

    if (shellRuntimeConsumeExitRequested) {
        if (shellRuntimeConsumeExitRequested()) {
            if (out_status) {
                *out_status = 130;
            }
            if (dbg && *dbg) {
                fprintf(stderr, "[smallclue] abort via shell exit request\n");
            }
            return true;
        }
    }
#if defined(PSCAL_TARGET_IOS)
    if (vp) {
        return false; /* What follows asks the host. */
    }
#endif

    sigset_t watchset;
    sigemptyset(&watchset);
    sigaddset(&watchset, SIGINT);
    sigaddset(&watchset, SIGTSTP);
    sigset_t oldset;
    if (sigprocmask(SIG_BLOCK, &watchset, &oldset) == 0) {
        sigset_t pending;
        if (sigpending(&pending) == 0 &&
            (sigismember(&pending, SIGINT) || sigismember(&pending, SIGTSTP))) {
            int signo = 0;
            if (sigwait(&watchset, &signo) == 0) {
                if (out_status) {
                    *out_status = 128 + gnuSignalNumber(signo);
                }
                sigprocmask(SIG_SETMASK, &oldset, NULL);
                if (dbg && *dbg) {
                    fprintf(stderr, "[smallclue] abort via host pending signal %d\n", signo);
                }
                return true;
            }
        }
        sigprocmask(SIG_SETMASK, &oldset, NULL);
    }
    return false;
}

static void smallclueResetGetopt(void) {
    optind = 1;
#if SMALLCLUE_GETOPT_NEEDS_OPTRESET
    optreset = 1;
#endif
}

/* An applet does not own its argv, so the usual "strip a global long option
 * out of argv by shifting the rest down and decrementing argc" idiom is not
 * safe: a caller may well own argv as a NULL-terminated array it later frees
 * entry by entry. Under AOK-Workstation it is the kernel's native-exec record, which
 * allocates one slot more than the argument count and frees the array by
 * walking to the first NULL -- at the ORIGINAL length. Compacting in place
 * leaves the vacated tail slots holding stale copies of pointers that now
 * live earlier in the array, and that walk frees each of them twice.
 *
 * So an applet with long options to pre-filter gathers the survivors into a
 * vector of its own and leaves argv untouched. This allocates that vector --
 * room for every argument plus a terminating NULL -- and seeds it with
 * argv[0], which every caller keeps. It is zeroed, so the slot after the last
 * survivor is already the terminator. The entries are borrowed pointers into
 * argv: free() the vector itself and nothing else, and keep it alive as long
 * as anything still reads an argument out of it. */
static char **smallclueBorrowArgs(const char *applet, int argc, char **argv, int *count) {
    char **args = (char **)calloc((size_t)(argc > 0 ? argc : 0) + 1, sizeof(*args));
    if (!args) {
        fprintf(stderr, "%s: out of memory\n", applet);
        return NULL;
    }
    *count = 0;
    if (argc > 0) {
        args[(*count)++] = argv[0];
    }
    return args;
}

static void smallclueEnvClearAll(void) {
    extern char **environ;
    if (!environ) {
        return;
    }
    size_t count = 0;
    for (char **envp = environ; *envp; ++envp) {
        count++;
    }
    if (count == 0) {
        return;
    }
    char **names = (char **)calloc(count, sizeof(char *));
    if (!names) {
        return;
    }
    size_t idx = 0;
    for (char **envp = environ; *envp; ++envp) {
        char *eq = strchr(*envp, '=');
        if (!eq) {
            continue;
        }
        size_t len = (size_t)(eq - *envp);
        char *name = (char *)malloc(len + 1);
        if (!name) {
            continue;
        }
        memcpy(name, *envp, len);
        name[len] = '\0';
        names[idx++] = name;
    }
    for (size_t i = 0; i < idx; ++i) {
        if (names[i]) {
            unsetenv(names[i]);
            free(names[i]);
        }
    }
    free(names);
}

enum {
    PAGER_KEY_ARROW_UP = 1000,
    PAGER_KEY_ARROW_DOWN,
    PAGER_KEY_PAGE_UP,
    PAGER_KEY_PAGE_DOWN,
    PAGER_KEY_RESIZE
};

/* Colour, without letting a document paint the terminal.
 *
 * md renders text that may have come off the network, and the pager runs every
 * line through smallclueSanitizeAndPrintEx precisely so that a hostile page
 * cannot emit escape sequences -- an ESC arrives as "^[" and stays inert. That
 * protection is the reason md had no colour: anything the renderer emitted was
 * neutralised alongside everything else.
 *
 * So the renderer does not emit escapes. It emits a two-byte private marker,
 * and the pager expands markers into SGR sequences only for buffers it was
 * told are markdown renders. Content keeps no way to produce an escape: the
 * worst a document can do by carrying a stray marker byte is change a colour,
 * because that is the only thing the expansion can express -- no cursor
 * movement, no screen clear, no title change, no mode switch.
 */
#define MD_MARK 0x01

/* Written as two adjacent literals on purpose. "\x01c" is NOT 0x01 followed by
 * 'c' -- a hex escape consumes every hex digit after it, so that spells 0x1C,
 * and "\x01b" spells ESC, which is the one byte this whole design exists to
 * keep out of the stream. Splitting the literal stops the escape at the quote. */
#define MD_MARK_RESET   "\x01" "r"
#define MD_MARK_HEADING "\x01" "h"
#define MD_MARK_CODE    "\x01" "c"
#define MD_MARK_BOLD    "\x01" "b"
#define MD_MARK_EM      "\x01" "e"
#define MD_MARK_LINK    "\x01" "l"
#define MD_MARK_RULE    "\x01" "u"

/* Every marker is this wide, which is what keeps the wrapper's arithmetic
 * honest -- see markdownVisibleWidth. */
#define MD_MARK_LEN 2

/* Colour is for a terminal that asked for it: NO_COLOR is honoured (no-color.org),
 * a dumb or unset TERM is taken at its word, and a redirect gets plain text.
 *
 * This is the colour policy for every applet that paints, not just for the
 * renderer's markers. It did not use to be: md's document list and its two
 * menus asked isatty() and nothing else, so a NO_COLOR=1 TERM=dumb run got a
 * plain document wrapped in a painted list and a reverse-video menu bar. A
 * policy that only half the code consults is not a policy.
 *
 * The fd matters, because "is this a terminal" is a question about one stream.
 * ps, top, ls, df, cal, grep and watch paint stdout; the usage listing and rm's
 * confirmation prompt paint stderr, and `smallclue ls >file` must not silence a
 * prompt that is still going to a terminal. Everything shares the environment
 * half of the answer and asks isatty() about its own stream.
 *
 * Escapes that make the UI WORK -- clearing the screen, homing the cursor,
 * erasing the prompt line, the terminal-sane reset -- are not colour and are
 * not gated here. A terminal that wants no colour still has a cursor.
 *
 * ls and grep do not use this: they follow GNU, where --color (and, for ls,
 * LS_COLORS) alone decides, and NO_COLOR is not consulted. */
static bool smallclueColourWantedOn(int fd) {
    const char *no_colour = getenv("NO_COLOR");
    if (no_colour && *no_colour) {
        return false;
    }
    const char *term = getenv("TERM");
    if (!term || !*term || strcmp(term, "dumb") == 0) {
        return false;
    }
    return isatty(fd) != 0;
}

static bool smallclueColourWanted(void) {
    return smallclueColourWantedOn(STDOUT_FILENO);
}

/* True while rendering markdown for the screen. Saved and restored around the
 * render like gMarkdownFromHtml, and false everywhere else -- markdownExtractTitle
 * runs outside a render and must hand the document list plain text. */
static _Thread_local bool gMarkdownMarks = false;

static const char *markdownSgrForMark(char code) {
    switch (code) {
        case 'r': return "\x1b[0m";
        case 'h': return "\x1b[1;36m";   /* headings: bold cyan */
        case 'c': return "\x1b[33m";     /* code spans and blocks: yellow */
        case 'b': return "\x1b[1m";      /* strong */
        case 'e': return "\x1b[4m";      /* emphasis, underlined -- italics are not universal */
        case 'l': return "\x1b[36m";     /* link markers */
        case 'u': return "\x1b[2m";      /* rules, table borders, bullets */
        default: return NULL;
    }
}

typedef struct {
    FILE *file;
    size_t *offsets;
    size_t offset_count;
    size_t offset_cap;
    size_t line_count;
    size_t length;
    bool raw_mode;
    bool chop_lines;
    bool sgr_marks;
    /* The stream still being spooled, or NULL once it has ended. This pager
     * used to read the WHOLE input before drawing anything, which is the one
     * thing a pager must not do: a producer that writes into a pipe and waits
     * on its pager waits forever, and even a well-behaved one leaves the
     * screen blank for as long as its output takes. Real less paints the first
     * screen as soon as it has one, and so does this now -- the rest arrives
     * as the reader asks for it. Not owned: the caller opened it and closes
     * it, and for stdin nobody may. */
    FILE *source;
    /* A regular file always has its bytes ready, so a full-size read only ends
     * early at EOF. Anything else -- a pipe, a socket, a terminal -- can make
     * one wait on a producer that is waiting on us, so those are read a byte
     * at a time and stop at the screenful asked for. */
    bool source_bulk;
    bool source_done;
    bool source_failed;
    const char *cmd_name;
    const char *path;
} PagerBuffer;

/* The options of less that this pager has. */
enum {
    PAGER_RAW = 1,        /* -R, -r: escape sequences go to the terminal */
    PAGER_CHOP = 2,       /* -S: long lines are cut at the edge */
    PAGER_ONE_SCREEN = 4, /* -F: what fits on the screen is printed, and that is all */
};
#define PAGER_WHOLE (-1)  /* for pagerRenderPage: the whole buffer, without clearing the screen */

typedef struct MarkdownLinkEntry {
    char *text;
    char *target;
} MarkdownLinkEntry;

typedef struct MarkdownLinkList {
    MarkdownLinkEntry *items;
    size_t count;
    size_t capacity;
} MarkdownLinkList;

static int smallclueEchoCommand(int argc, char **argv);
static int smallcluePagerCommand(int argc, char **argv);
static int smallclueClearCommand(int argc, char **argv);
static int smallclueInstallCommand(int argc, char **argv);
static int smallclueRsyncCommand(int argc, char **argv);
static int smallcluePwdCommand(int argc, char **argv);
static int smallclueCalCommand(int argc, char **argv);
static int smallclueHistoryCommand(int argc, char **argv);
static int smallclueWcCommand(int argc, char **argv);
static int smallclueTsetCommand(int argc, char **argv);
static int smallclueTtyCommand(int argc, char **argv);
static int smallclueResizeCommand(int argc, char **argv);
static int smallclueCutCommand(int argc, char **argv);
static int smallclueIdCommand(int argc, char **argv);
static void smallclueDfFormatSize(char *buf, size_t bufsize, unsigned long long bytes, bool human);
static int smallclueTrueCommand(int argc, char **argv);
static int smallclueFalseCommand(int argc, char **argv);
static int smallclueYesCommand(int argc, char **argv);
static int smallclueNoCommand(int argc, char **argv);
static int smallclueVersionCommand(int argc, char **argv);
static int smallclueSleepCommand(int argc, char **argv);
static int smallclueTimeCommand(int argc, char **argv);
static int smallclueWatchCommand(int argc, char **argv);
static int smallclueBasenameCommand(int argc, char **argv);
static int smallclueDirnameCommand(int argc, char **argv);
static int smallclueTeeCommand(int argc, char **argv);
static int smallclueScriptCommand(int argc, char **argv);
static int smallclueTestCommand(int argc, char **argv);
static int smallclueBracketCommand(int argc, char **argv);
static int smallcluePsCommand(int argc, char **argv);
static int smallclueKillCommand(int argc, char **argv);
static int smallclueTimeoutCommand(int argc, char **argv);
static int smallclueMkdirCommand(int argc, char **argv);
static int smallclueMkfifoCommand(int argc, char **argv);
static int smallclueMknodCommand(int argc, char **argv);
static int smallclueMountCommand(int argc, char **argv);
static int smallclueUmountCommand(int argc, char **argv);
static int smallclueWhoamiCommand(int argc, char **argv);
static void smallclueEmitTerminalSane(void);
#if defined(PSCAL_TARGET_IOS)
static bool smallclueSessionPtyName(char *buf, size_t buf_len);
#endif
static int smallclueTypeCommand(int argc, char **argv);
static int smallclueFileCommand(int argc, char **argv);
static int smallclueLicensesCommand(int argc, char **argv);
static const char *smallclueLeafName(const char *path);
static int smallclueBuildPath(char *buf, size_t buf_size, const char *dir, const char *leaf);
static void smallclueTrimTrailingSlashes(char *path);
static bool smallclueChopParentDirectory(char *path);
static int smallclueRemovePathWithLabel(const char *label, const char *path, bool recursive, bool force, bool interactive);
static int smallclueCopyFile(const char *label, const char *src, const char *dst);
static int smallclueMkdirParents(const char *path, mode_t mode, bool verbose);
static void smallclueGetTerminalSize(int *rows, int *cols);
static int smallclueEditorCommand(int argc, char **argv);
static int smallclueMicroCommand(int argc, char **argv);
#if defined(SMALLCLUE_WITH_DVTM)
static int smallclueDvtmCommand(int argc, char **argv);
#endif
static int smallclueSshCommand(int argc, char **argv);
static int smallclueScpCommand(int argc, char **argv);
static int smallclueSftpCommand(int argc, char **argv);
static int smallclueSshKeygenCommand(int argc, char **argv);
static int smallclueSshCopyIdCommand(int argc, char **argv);
static int smallcluePbcopyCommand(int argc, char **argv);
static int smallcluePbpasteCommand(int argc, char **argv);
static int smallclueMdevCommand(int argc, char **argv);
#if defined(SMALLCLUE_WITH_EXSH)
extern int exsh_main(int argc, char **argv);
static int smallclueShCommand(int argc, char **argv);
#elif defined(SMALLCLUE_WITH_SH)
static int smallclueNativeShCommand(int argc, char **argv);
#endif
static int smallclueUptimeCommand(int argc, char **argv);
static int smallclueUnameCommand(int argc, char **argv);
static int smallclueArchCommand(int argc, char **argv);
static int smallclueGroupsCommand(int argc, char **argv);
static int smallcluePingCommand(int argc, char **argv);
static int smallclueMarkdownCommand(int argc, char **argv);
static int smallclueCurlCommand(int argc, char **argv);
static int smallclueWgetCommand(int argc, char **argv);
static int smallclueWhichCommand(int argc, char **argv);
typedef struct {
    const char *method;   /* NULL = default (GET, or POST if postData is set) */
    char **headers;       /* array of "Key: Value" strings */
    int headerCount;
    const char *postData; /* NULL = no request body */
    const char *userpwd;  /* NULL = no auth; else "user:password" */
    bool insecureTls;     /* true = skip TLS certificate/host verification */
    const char *caCert;   /* --cacert: the certificates to trust, read from the file, or NULL */
    size_t caCertLen;
    /* curl's own options; all zero for wget, which keeps its behaviour. */
    bool noFollow;        /* curl without -L: a redirect is the answer */
    bool nobody;          /* -I: HEAD, headers to the output */
    bool includeHeaders;  /* -i: headers before the body */
    bool failOnError;     /* -f: an error status is a failure, no body */
    bool failWithBody;    /* --fail-with-body: the same, body kept */
    bool silent;          /* -s: no error message ... */
    bool showError;       /* -S: ... unless this */
    bool curlStatus;      /* report and return curl's own exit codes */
    const char *userAgent;
    const char *dumpHeaderPath;  /* -D FILE ("-" = stdout) */
    const char *writeOut;        /* -w FORMAT */
    long maxTime;                /* -m seconds, 0 = none */
    long connectTimeout;         /* --connect-timeout seconds */
    long idleTimeout;            /* wget -T: seconds with nothing arriving */
    int *resultCode;             /* where to leave the CURLcode, if anywhere */
} SmallclueHttpRequestOptions;

static int smallclueHttpFetch(const char *cmd_name, const char *url, const char *destinationPath,
                              const SmallclueHttpRequestOptions *reqOpts);
static int smallclueHttpFetchToMemory(const char *cmd_name, const char *url, char **data_out, size_t *len_out,
                                      const SmallclueHttpRequestOptions *reqOpts);
static int smallclueTelnetCommand(int argc, char **argv);
static int smallclueTracerouteCommand(int argc, char **argv);
static int smallclueNslookupCommand(int argc, char **argv);
static int smallclueHostCommand(int argc, char **argv);
static int smallclueHostnameCommand(int argc, char **argv);
#if SMALLCLUE_HAS_IFADDRS
static int smallclueIpAddrCommand(int argc, char **argv);
#endif
static int smallclueDfCommand(int argc, char **argv);
static int smallclueTopCommand(int argc, char **argv);
static int smallclueHelpCommand(int argc, char **argv);
#if defined(PSCAL_TARGET_IOS)
static int smallclueAddTabCommand(int argc, char **argv);
static int smallclueWorkspaceCommand(int argc, char **argv);
static int smallclueExploreCommand(int argc, char **argv);
#endif
static int smallclueDmesgCommand(int argc, char **argv);

/* Builds the reverse-DNS query name real nslookup/host display for a PTR
 * lookup (e.g. "8.8.8.8" -> "8.8.8.8.in-addr.arpa", "::1" ->
 * "1.0.0...0.ip6.arpa") -- purely for display, matching what those tools
 * print; the actual lookup itself goes through getnameinfo(), which
 * doesn't need this string. IPv6 uses nibble-reversed hex per RFC 3596,
 * verified against real host/nslookup in Docker. */
static void smallclueBuildReverseDnsName(int family, const void *addr, char *out, size_t outSize) {
    if (family == AF_INET) {
        const unsigned char *b = (const unsigned char *)addr;
        snprintf(out, outSize, "%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);
    } else {
        const unsigned char *b = (const unsigned char *)addr;
        size_t pos = 0;
        for (int i = 15; i >= 0 && pos + 4 < outSize; --i) {
            pos += (size_t)snprintf(out + pos, outSize - pos, "%x.%x.", b[i] & 0xF, (b[i] >> 4) & 0xF);
        }
        snprintf(out + pos, outSize - pos, "ip6.arpa");
    }
}

/* Detects an IP-address-shaped query and performs a PTR (reverse) lookup
 * instead of the usual forward A/AAAA lookup, matching real
 * nslookup/host's auto-detection. Returns true if `host` was IP-shaped
 * (whether or not the lookup itself succeeded, in which case an error
 * was already printed and *exitStatus set). */
static bool smallclueTryReverseDnsLookup(const char *label, const char *host, bool nslookupStyle, int *exitStatus) {
    struct in_addr addr4;
    struct in6_addr addr6;
    int family;
    const void *addrBytes;
    struct sockaddr_storage sa;
    socklen_t saLen;
    memset(&sa, 0, sizeof(sa));
    if (inet_pton(AF_INET, host, &addr4) == 1) {
        family = AF_INET;
        addrBytes = &addr4;
        struct sockaddr_in *sin = (struct sockaddr_in *)&sa;
        sin->sin_family = AF_INET;
        sin->sin_addr = addr4;
        saLen = sizeof(*sin);
    } else if (inet_pton(AF_INET6, host, &addr6) == 1) {
        family = AF_INET6;
        addrBytes = &addr6;
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&sa;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = addr6;
        saLen = sizeof(*sin6);
    } else {
        return false;
    }

    char revname[256];
    smallclueBuildReverseDnsName(family, addrBytes, revname, sizeof(revname));

    char hostbuf[NI_MAXHOST];
    int rc = getnameinfo((struct sockaddr *)&sa, saLen, hostbuf, sizeof(hostbuf), NULL, 0, NI_NAMEREQD);
    if (rc != 0) {
        fprintf(stderr, "%s: %s: %s\n", label, revname, gai_strerror(rc));
        *exitStatus = 1;
        return true;
    }
    if (nslookupStyle) {
        printf("%s\tname = %s.\n", revname, hostbuf);
    } else {
        printf("%s domain name pointer %s.\n", revname, hostbuf);
    }
    *exitStatus = 0;
    return true;
}

/* ---- Minimal raw DNS client, for querying an explicit server (nslookup/
 * host's optional trailing SERVER argument) -- getaddrinfo/getnameinfo
 * have no per-call server override, so a custom-server query needs a
 * real (if minimal) DNS message encoder/decoder over UDP. Supports A
 * (1), AAAA (28), and PTR (12) queries against a recursive resolver;
 * CNAME records in the answer section are skipped rather than followed
 * (a normal recursive resolver returns the final A/AAAA alongside any
 * CNAME in the same response, so this covers the common case without
 * needing a second round-trip). */

#define SMALLCLUE_DNS_TYPE_A 1
#define SMALLCLUE_DNS_TYPE_NS 2
#define SMALLCLUE_DNS_TYPE_CNAME 5
#define SMALLCLUE_DNS_TYPE_PTR 12
#define SMALLCLUE_DNS_TYPE_MX 15
#define SMALLCLUE_DNS_TYPE_TXT 16
#define SMALLCLUE_DNS_TYPE_AAAA 28
#define SMALLCLUE_DNS_TYPE_SRV 33

static size_t smallclueDnsEncodeName(const char *name, unsigned char *buf, size_t bufSize) {
    size_t pos = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t labelLen = dot ? (size_t)(dot - p) : strlen(p);
        if (labelLen == 0 || labelLen > 63 || pos + labelLen + 1 >= bufSize) return 0;
        buf[pos++] = (unsigned char)labelLen;
        memcpy(buf + pos, p, labelLen);
        pos += labelLen;
        p += labelLen;
        if (*p == '.') p++;
    }
    if (pos + 1 >= bufSize) return 0;
    buf[pos++] = 0;
    return pos;
}

/* Decodes a (possibly compressed) name starting at `pos` into `out`,
 * and advances `*afterPos` past the name AS IT APPEARS AT `pos` (i.e.
 * past the pointer itself if compressed, not into the target it points
 * to) -- the correct semantics for skipping past a name inline in the
 * message. Returns false on a malformed/truncated name. */
static bool smallclueDnsDecodeName(const unsigned char *msg, size_t msgLen, size_t pos,
                                    char *out, size_t outSize, size_t *afterPos) {
    size_t outLen = 0;
    if (out && outSize > 0) out[0] = '\0';
    bool first = true;
    bool jumped = false;
    size_t cur = pos;
    size_t guard = 0;
    for (;;) {
        if (guard++ > 128 || cur >= msgLen) return false;
        unsigned char lenByte = msg[cur];
        if (lenByte == 0) {
            cur++;
            if (!jumped) *afterPos = cur;
            break;
        }
        if ((lenByte & 0xC0) == 0xC0) {
            if (cur + 1 >= msgLen) return false;
            size_t offset = (size_t)((lenByte & 0x3F) << 8) | msg[cur + 1];
            if (!jumped) *afterPos = cur + 2;
            jumped = true;
            cur = offset;
            continue;
        }
        if ((lenByte & 0xC0) != 0) return false; /* reserved bits set */
        size_t labelLen = lenByte;
        cur++;
        if (cur + labelLen > msgLen) return false;
        if (out) {
            if (!first && outLen + 1 < outSize) out[outLen++] = '.';
            for (size_t i = 0; i < labelLen && outLen + 1 < outSize; ++i) out[outLen++] = (char)msg[cur + i];
            out[outLen] = '\0';
        }
        first = false;
        cur += labelLen;
    }
    return true;
}

/* Sends one query to `server` (IPv4/IPv6 literal or hostname) for
 * `qname`/`qtype`, and appends every matching answer record's value
 * (an IP address string for A/AAAA, or a hostname for PTR) to
 * `*outAnswers`. Returns 0 on success (even with zero answers -- caller
 * checks *outCount), or a negative value on a real query failure
 * (unreachable server, timeout, malformed response). */
static const char *smallclueDnsRcodeName(int rcode) {
    static const char *rcodeNames[] = {
        "no error", "format error", "server failure", "name error (NXDOMAIN)",
        "not implemented", "refused"
    };
    return (rcode >= 0 && rcode < 6) ? rcodeNames[rcode] : "unknown error";
}

/* send()/recv() aren't guaranteed to move the whole buffer in one
 * call, which matters for the DNS-over-TCP fallback below (length-
 * prefixed messages need every byte accounted for). Returns 0 on
 * success, -1 on error. */
static int smallclueSendAll(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, p + sent, len - sent, 0);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

/* Returns the number of bytes read (== len on success), 0 on a clean
 * EOF before len bytes arrived, or -1 on error. */
static ssize_t smallclueRecvAll(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = recv(fd, p + got, len - got, 0);
        if (r < 0) return -1;
        if (r == 0) return (ssize_t)got > 0 ? -1 : 0;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

/* Adds a copy of text to the answers. False when there is no memory for it, and the answers
 * already held stay as they were. */
static bool smallclueDnsAddAnswer(char ***answers, int *count, const char *text) {
    char *copy = strdup(text);
    if (!copy) {
        return false;
    }
    char **grown = (char **)realloc(*answers, sizeof(char *) * (size_t)(*count + 1));
    if (!grown) {
        free(copy);
        return false;
    }
    grown[(*count)++] = copy;
    *answers = grown;
    return true;
}

static int smallclueDnsQueryServer(const char *server, const char *qname, int qtype,
                                    char ***outAnswers, int *outCount, int *outRcode) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(server, "53", &hints, &res) != 0 || !res) {
        fprintf(stderr, "dns: %s: server address not found\n", server);
        return -1;
    }

    int sock = socket(res->ai_family, SOCK_DGRAM, 0);
    if (sock < 0) {
        freeaddrinfo(res);
        return -1;
    }
    struct timeval tv = { 5, 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    unsigned char query[512];
    memset(query, 0, sizeof(query));
    uint16_t qid = (uint16_t)(getpid() & 0xffff);
    query[0] = (unsigned char)(qid >> 8);
    query[1] = (unsigned char)(qid & 0xff);
    query[2] = 0x01; /* RD=1 */
    query[3] = 0x00;
    query[4] = 0x00; query[5] = 0x01; /* QDCOUNT=1 */
    /* ANCOUNT/NSCOUNT/ARCOUNT already zero */
    size_t nameLen = smallclueDnsEncodeName(qname, query + 12, sizeof(query) - 12);
    if (nameLen == 0) {
        fprintf(stderr, "dns: %s: name too long\n", qname);
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    size_t qlen = 12 + nameLen;
    query[qlen++] = 0; query[qlen++] = (unsigned char)qtype;
    query[qlen++] = 0; query[qlen++] = 1; /* QCLASS=IN */

    if (sendto(sock, query, qlen, 0, res->ai_addr, res->ai_addrlen) < 0) {
        fprintf(stderr, "dns: %s: %s\n", server, strerror(errno));
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    unsigned char replyBuf[2048];
    unsigned char *reply = replyBuf;
    unsigned char *tcpReply = NULL;
    ssize_t n = recv(sock, replyBuf, sizeof(replyBuf), 0);
    close(sock);
    if (n < 12) {
        fprintf(stderr, "dns: %s: no reply (timed out or unreachable)\n", server);
        return -1;
    }
    uint16_t rid = (uint16_t)((replyBuf[0] << 8) | replyBuf[1]);
    if (rid != qid) {
        fprintf(stderr, "dns: %s: reply ID mismatch\n", server);
        return -1;
    }

    /* TC (truncated) bit: the UDP reply didn't fit (common for TXT
     * records on well-populated domains, since we don't advertise an
     * EDNS0 buffer size, so servers default to the original 512-byte
     * UDP limit). Per RFC 1035 4.2.1, retry the identical query over
     * TCP to get the untruncated answer. */
    if (replyBuf[2] & 0x02) {
        if (getaddrinfo(server, "53", &hints, &res) != 0 || !res) {
            fprintf(stderr, "dns: %s: server address not found\n", server);
            return -1;
        }
        hints.ai_socktype = SOCK_STREAM;
        int tsock = socket(res->ai_family, SOCK_STREAM, 0);
        if (tsock < 0) {
            freeaddrinfo(res);
            fprintf(stderr, "dns: %s: %s\n", server, strerror(errno));
            return -1;
        }
        setsockopt(tsock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(tsock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(tsock, res->ai_addr, res->ai_addrlen) < 0) {
            fprintf(stderr, "dns: %s: %s\n", server, strerror(errno));
            close(tsock);
            freeaddrinfo(res);
            return -1;
        }
        freeaddrinfo(res);

        unsigned char lenPrefix[2] = { (unsigned char)(qlen >> 8), (unsigned char)(qlen & 0xff) };
        if (smallclueSendAll(tsock, lenPrefix, sizeof(lenPrefix)) < 0 ||
            smallclueSendAll(tsock, query, qlen) < 0) {
            fprintf(stderr, "dns: %s: %s\n", server, strerror(errno));
            close(tsock);
            return -1;
        }
        unsigned char respLenBuf[2];
        if (smallclueRecvAll(tsock, respLenBuf, sizeof(respLenBuf)) <= 0) {
            fprintf(stderr, "dns: %s: no TCP reply (timed out)\n", server);
            close(tsock);
            return -1;
        }
        size_t tcpLen = (size_t)((respLenBuf[0] << 8) | respLenBuf[1]);
        tcpReply = (unsigned char *)malloc(tcpLen);
        if (!tcpReply) {
            close(tsock);
            return -1;
        }
        ssize_t got = smallclueRecvAll(tsock, tcpReply, tcpLen);
        close(tsock);
        if (got <= 0 || (size_t)got != tcpLen) {
            fprintf(stderr, "dns: %s: incomplete TCP reply\n", server);
            free(tcpReply);
            return -1;
        }
        reply = tcpReply;
        n = (ssize_t)tcpLen;
    }

    int rcode = reply[3] & 0x0F;
    uint16_t qdcount = (uint16_t)((reply[4] << 8) | reply[5]);
    uint16_t ancount = (uint16_t)((reply[6] << 8) | reply[7]);
    if (outRcode) *outRcode = rcode;
    if (rcode != 0) {
        /* Left to the caller to report (once, not once per record type
         * queried) -- querying A then AAAA separately would otherwise
         * print the same NXDOMAIN/SERVFAIL/etc. twice. */
        *outCount = 0;
        free(tcpReply);
        return 0;
    }

    size_t pos = 12;
    for (int i = 0; i < qdcount; ++i) {
        size_t after;
        if (!smallclueDnsDecodeName(reply, (size_t)n, pos, NULL, 0, &after)) {
            fprintf(stderr, "dns: %s: malformed reply\n", server);
            free(tcpReply);
            return -1;
        }
        pos = after + 4; /* QTYPE + QCLASS */
    }

    char **answers = NULL;
    int count = 0;
    for (int i = 0; i < ancount; ++i) {
        char nameBuf[256];
        size_t after;
        if (!smallclueDnsDecodeName(reply, (size_t)n, pos, nameBuf, sizeof(nameBuf), &after)) break;
        pos = after;
        if (pos + 10 > (size_t)n) break;
        int rtype = (reply[pos] << 8) | reply[pos + 1];
        uint16_t rdlength = (uint16_t)((reply[pos + 8] << 8) | reply[pos + 9]);
        size_t rdataPos = pos + 10;
        if (rdataPos + rdlength > (size_t)n) break;

        if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_A && rdlength == 4) {
            char addrStr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, reply + rdataPos, addrStr, sizeof(addrStr));
            if (!smallclueDnsAddAnswer(&answers, &count, addrStr)) break;
        } else if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_AAAA && rdlength == 16) {
            char addrStr[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, reply + rdataPos, addrStr, sizeof(addrStr));
            if (!smallclueDnsAddAnswer(&answers, &count, addrStr)) break;
        } else if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_PTR) {
            char ptrName[256];
            size_t ptrAfter;
            if (smallclueDnsDecodeName(reply, (size_t)n, rdataPos, ptrName, sizeof(ptrName), &ptrAfter)) {
                if (!smallclueDnsAddAnswer(&answers, &count, ptrName)) break;
            }
        } else if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_NS) {
            char nsName[256];
            size_t nsAfter;
            if (smallclueDnsDecodeName(reply, (size_t)n, rdataPos, nsName, sizeof(nsName), &nsAfter)) {
                if (!smallclueDnsAddAnswer(&answers, &count, nsName)) break;
            }
        } else if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_MX && rdlength >= 2) {
            unsigned preference = (unsigned)((reply[rdataPos] << 8) | reply[rdataPos + 1]);
            char mxName[256];
            size_t mxAfter;
            if (smallclueDnsDecodeName(reply, (size_t)n, rdataPos + 2, mxName, sizeof(mxName), &mxAfter)) {
                char formatted[300];
                snprintf(formatted, sizeof(formatted), "%u %s", preference, mxName);
                if (!smallclueDnsAddAnswer(&answers, &count, formatted)) break;
            }
        } else if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_TXT && rdlength > 0) {
            char text[512];
            size_t textLen = 0;
            size_t txtPos = rdataPos;
            size_t txtEnd = rdataPos + rdlength;
            while (txtPos < txtEnd) {
                unsigned char segLen = reply[txtPos++];
                if (txtPos + segLen > txtEnd) break;
                for (unsigned char i = 0; i < segLen && textLen + 1 < sizeof(text); ++i)
                    text[textLen++] = (char)reply[txtPos + i];
                txtPos += segLen;
            }
            text[textLen] = '\0';
            char formatted[520];
            snprintf(formatted, sizeof(formatted), "\"%s\"", text);
            if (!smallclueDnsAddAnswer(&answers, &count, formatted)) break;
        } else if (rtype == qtype && qtype == SMALLCLUE_DNS_TYPE_SRV && rdlength >= 6) {
            unsigned priority = (unsigned)((reply[rdataPos] << 8) | reply[rdataPos + 1]);
            unsigned weight = (unsigned)((reply[rdataPos + 2] << 8) | reply[rdataPos + 3]);
            unsigned port = (unsigned)((reply[rdataPos + 4] << 8) | reply[rdataPos + 5]);
            char srvName[256];
            size_t srvAfter;
            if (smallclueDnsDecodeName(reply, (size_t)n, rdataPos + 6, srvName, sizeof(srvName), &srvAfter)) {
                char formatted[300];
                snprintf(formatted, sizeof(formatted), "%u %u %u %s", priority, weight, port, srvName);
                if (!smallclueDnsAddAnswer(&answers, &count, formatted)) break;
            }
        }
        /* CNAME and any other record type in the answer section is
         * skipped -- rdlength already lets us jump past it uniformly. */
        pos = rdataPos + rdlength;
    }
    *outAnswers = answers;
    *outCount = count;
    free(tcpReply);
    return 0;
}

static void smallclueDnsFreeAnswers(char **answers, int count) {
    for (int i = 0; i < count; ++i) free(answers[i]);
    free(answers);
}

/* Reads the first "nameserver X" line from /etc/resolv.conf, for
 * MX/NS/TXT/SRV lookups with no explicit server argument (getaddrinfo
 * has no notion of these record types, so there's no system-resolver
 * fallback path the way there is for plain A/AAAA lookups -- a raw
 * query needs an actual server address to send it to). */
/* Maps a -t/-type= record-type name to its wire-format type value, for
 * the types getaddrinfo can't do (MX/NS/TXT/SRV). Returns 0 for A/AAAA
 * or anything unrecognized, since those go through the existing
 * address-family path instead. */
static int smallclueDnsTypeFromName(const char *name) {
    if (strcasecmp(name, "MX") == 0) return SMALLCLUE_DNS_TYPE_MX;
    if (strcasecmp(name, "TXT") == 0) return SMALLCLUE_DNS_TYPE_TXT;
    if (strcasecmp(name, "NS") == 0) return SMALLCLUE_DNS_TYPE_NS;
    if (strcasecmp(name, "SRV") == 0) return SMALLCLUE_DNS_TYPE_SRV;
    return 0;
}

static bool smallclueDnsDefaultServer(char *buf, size_t bufSize) {
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) return false;
    char line[256];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        char ip[128];
        if (sscanf(line, " nameserver %127s", ip) == 1) {
            snprintf(buf, bufSize, "%s", ip);
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

/* Handles nslookup/host's -t/-type= record-type selector for the
 * types getaddrinfo has no concept of: MX/NS/TXT/SRV. Always issues a
 * single raw query of exactly that type (no A/AAAA dual-query dance,
 * no reverse-lookup auto-detection -- those only make sense for
 * address types). Uses SERVER if given, else the first nameserver in
 * /etc/resolv.conf. Returns true if it handled the whole command
 * (this type was requested), setting *exitStatus. */
static bool smallclueTryTypedDnsLookup(const char *label, const char *hostArg,
                                        const char *server, int qtype,
                                        bool nslookupStyle, int *exitStatus) {
    char resolvBuf[128];
    const char *useServer = server;
    if (!useServer) {
        if (!smallclueDnsDefaultServer(resolvBuf, sizeof(resolvBuf))) {
            fprintf(stderr, "%s: no DNS server available (checked /etc/resolv.conf)\n", label);
            *exitStatus = 1;
            return true;
        }
        useServer = resolvBuf;
    }

    if (nslookupStyle) {
        printf("Server:\t\t%s\n", useServer);
        printf("Address:\t%s#53\n\n", useServer);
    }

    char **answers = NULL;
    int count = 0;
    int rcode = 0;
    if (smallclueDnsQueryServer(useServer, hostArg, qtype, &answers, &count, &rcode) != 0) {
        *exitStatus = 1;
        return true;
    }
    if (count == 0) {
        if (rcode != 0) {
            fprintf(stderr, "%s: %s: %s\n", label, hostArg, smallclueDnsRcodeName(rcode));
        } else {
            fprintf(stderr, "%s: %s: no records found via %s\n", label, hostArg, useServer);
        }
        *exitStatus = 1;
        smallclueDnsFreeAnswers(answers, count);
        return true;
    }
    for (int i = 0; i < count; ++i) {
        if (nslookupStyle) {
            printf("%s\t%s\n", hostArg, answers[i]);
        } else {
            printf("%s %s\n", hostArg, answers[i]);
        }
    }
    smallclueDnsFreeAnswers(answers, count);
    *exitStatus = 0;
    return true;
}

/* Handles nslookup/host's optional trailing SERVER argument by actually
 * querying that server (A, then AAAA, unless -4/-6 restricts it) rather
 * than rejecting/ignoring it. Returns true if it handled the whole
 * command (a server was given), setting *exitStatus; false if no server
 * was given and the caller should fall through to the normal
 * getaddrinfo-based path. */
static bool smallclueTryServerDnsLookup(const char *label, const char *host, const char *server,
                                        int forcedFamily, bool nslookupStyle, int *exitStatus) {
    if (!server) return false;

    struct in_addr addr4;
    struct in6_addr addr6;
    bool isReverse = inet_pton(AF_INET, host, &addr4) == 1 || inet_pton(AF_INET6, host, &addr6) == 1;

    if (nslookupStyle) {
        printf("Server:\t\t%s\n", server);
        printf("Address:\t%s#53\n\n", server);
    }

    if (isReverse) {
        int family = inet_pton(AF_INET, host, &addr4) == 1 ? AF_INET : AF_INET6;
        const void *addrBytes = (family == AF_INET) ? (void *)&addr4 : (void *)&addr6;
        char revname[256];
        smallclueBuildReverseDnsName(family, addrBytes, revname, sizeof(revname));
        char **answers = NULL;
        int count = 0;
        int rcode = 0;
        if (smallclueDnsQueryServer(server, revname, SMALLCLUE_DNS_TYPE_PTR, &answers, &count, &rcode) != 0) {
            *exitStatus = 1;
            return true;
        }
        if (count == 0) {
            if (rcode != 0) {
                fprintf(stderr, "%s: %s: %s\n", label, host, smallclueDnsRcodeName(rcode));
            } else {
                fprintf(stderr, "%s: %s: no PTR record found via %s\n", label, host, server);
            }
            *exitStatus = 1;
            smallclueDnsFreeAnswers(answers, count);
            return true;
        }
        for (int i = 0; i < count; ++i) {
            if (nslookupStyle) printf("%s\tname = %s.\n", revname, answers[i]);
            else printf("%s domain name pointer %s.\n", revname, answers[i]);
        }
        smallclueDnsFreeAnswers(answers, count);
        *exitStatus = 0;
        return true;
    }

    bool printed = false;
    int status = 0;
    int lastRcode = 0;
    bool haveRcode = false;
    if (forcedFamily != AF_INET6) {
        char **answers = NULL; int count = 0; int rcode = 0;
        if (smallclueDnsQueryServer(server, host, SMALLCLUE_DNS_TYPE_A, &answers, &count, &rcode) == 0) {
            for (int i = 0; i < count; ++i) {
                if (nslookupStyle) {
                    if (!printed) printf("Non-authoritative answer:\n");
                    printf("Name:\t%s\nAddress: %s\n", host, answers[i]);
                } else {
                    printf("%s has address %s\n", host, answers[i]);
                }
                printed = true;
            }
            if (count == 0 && rcode != 0) { lastRcode = rcode; haveRcode = true; }
        } else {
            status = 1;
        }
        smallclueDnsFreeAnswers(answers, count);
    }
    if (forcedFamily != AF_INET) {
        char **answers = NULL; int count = 0; int rcode = 0;
        if (smallclueDnsQueryServer(server, host, SMALLCLUE_DNS_TYPE_AAAA, &answers, &count, &rcode) == 0) {
            for (int i = 0; i < count; ++i) {
                if (nslookupStyle) {
                    if (!printed) printf("Non-authoritative answer:\n");
                    printf("Name:\t%s\nAddress: %s\n", host, answers[i]);
                } else {
                    printf("%s has IPv6 address %s\n", host, answers[i]);
                }
                printed = true;
            }
            if (count == 0 && rcode != 0) { lastRcode = rcode; haveRcode = true; }
        } else {
            status = 1;
        }
        smallclueDnsFreeAnswers(answers, count);
    }
    if (!printed && status == 0) {
        if (haveRcode) {
            fprintf(stderr, "%s: %s: %s\n", label, host, smallclueDnsRcodeName(lastRcode));
        } else {
            fprintf(stderr, "%s: %s: no records found via %s\n", label, host, server);
        }
        status = 1;
    }
    *exitStatus = status;
    return true;
}

static int smallclueNslookupCommand(int argc, char **argv) {
    const char *usage = "usage: nslookup [-v] [-type=TYPE] host [server]\n";
    bool verbose = false;
    int typedQtype = 0;

    /* nslookup's -type=/-q=/-query=TYPE options use BIND-style "=value"
     * single-token syntax rather than a getopt-friendly separate
     * argument, so pull them out of argv (compacting in place) before
     * the normal getopt loop ever sees them. */
    int writeIdx = 1;
    for (int readIdx = 1; readIdx < argc; ++readIdx) {
        const char *arg = argv[readIdx];
        const char *val = NULL;
        if (strncmp(arg, "-type=", 6) == 0) val = arg + 6;
        else if (strncmp(arg, "-query=", 7) == 0) val = arg + 7;
        else if (strncmp(arg, "-q=", 3) == 0) val = arg + 3;
        if (val) {
            int qt = smallclueDnsTypeFromName(val);
            if (qt != 0) typedQtype = qt;
            continue;
        }
        argv[writeIdx++] = argv[readIdx];
    }
    argc = writeIdx;

    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "v")) != -1) {
        switch (opt) {
            case 'v':
                verbose = true;
                break;
            default:
            fputs(usage, stderr);
            return 1;
        }
    }
    if (verbose) {
        pscalHostsSetLogEnabled(1);
    } else {
        pscalHostsSetLogEnabled(-1);
    }
    if (optind >= argc) {
        fputs(usage, stderr);
        return 1;
    }
    const char *host = argv[optind];
    const char *server = (optind + 1 < argc) ? argv[optind + 1] : NULL;

    if (typedQtype != 0) {
        int typedStatus = 0;
        smallclueTryTypedDnsLookup("nslookup", host, server, typedQtype, true, &typedStatus);
        return typedStatus;
    }

    int serverStatus = 0;
    if (smallclueTryServerDnsLookup("nslookup", host, server, AF_UNSPEC, true, &serverStatus)) {
        return serverStatus;
    }

    int reverseStatus = 0;
    if (smallclueTryReverseDnsLookup("nslookup", host, true, &reverseStatus)) {
        return reverseStatus;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_family = AF_UNSPEC;
    struct addrinfo *res = NULL;
    int gai = pscalHostsGetAddrInfo(host, "53", &hints, &res);
    if (gai != 0 || !res) {
#if defined(PSCAL_TARGET_IOS)
        fprintf(stderr, "nslookup: hosts lookup paths: %s first, then /etc/hosts\n",
                getenv("PSCALI_CONTAINER_ROOT") ? pscalHostsGetContainerPath() : "(no PSCALI_CONTAINER_ROOT)");
#endif
        fprintf(stderr, "nslookup: %s: %s\n", host, gai_strerror(gai));
        return 1;
    }
    printf("Non-authoritative answer for %s:\n", host);
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        char hostbuf[NI_MAXHOST];
        char servbuf[NI_MAXSERV];
        if (getnameinfo(ai->ai_addr, (socklen_t)ai->ai_addrlen,
                        hostbuf, sizeof(hostbuf),
                        servbuf, sizeof(servbuf),
                        NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
            printf("  %s (port %s) family %d\n", hostbuf, servbuf, ai->ai_family);
        }
    }
    pscalHostsFreeAddrInfo(res);
    return 0;
}

static int smallclueHostCommand(int argc, char **argv) {
    const char *usage = "usage: host [-4|-6] [-v] [-t TYPE] host [server]\n";
    int family = AF_UNSPEC;
    int typedQtype = 0;
    bool verbose = false;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "46vt:")) != -1) {
        switch (opt) {
            case '4': family = AF_INET; break;
            case '6': family = AF_INET6; break;
            case 'v': verbose = true; break;
            case 't':
                if (strcasecmp(optarg, "A") == 0) family = AF_INET;
                else if (strcasecmp(optarg, "AAAA") == 0) family = AF_INET6;
                else typedQtype = smallclueDnsTypeFromName(optarg);
                break;
            default:
                fputs(usage, stderr);
                return 1;
        }
    }
    if (verbose) {
        pscalHostsSetLogEnabled(1);
    } else {
        pscalHostsSetLogEnabled(-1);
    }
    if (optind >= argc) {
        fputs(usage, stderr);
        return 1;
    }
    const char *host = argv[optind];
    const char *server = (optind + 1 < argc) ? argv[optind + 1] : NULL;

    if (typedQtype != 0) {
        int typedStatus = 0;
        smallclueTryTypedDnsLookup("host", host, server, typedQtype, false, &typedStatus);
        return typedStatus;
    }

    int serverStatus = 0;
    if (smallclueTryServerDnsLookup("host", host, server, family, false, &serverStatus)) {
        return serverStatus;
    }

    int reverseStatus = 0;
    if (smallclueTryReverseDnsLookup("host", host, false, &reverseStatus)) {
        return reverseStatus;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int gai = pscalHostsGetAddrInfo(host, NULL, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "%s not found: %s\n", host, gai_strerror(gai));
        return 1;
    }
    bool printed = false;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (family == AF_INET && ai->ai_family != AF_INET) continue;
        if (family == AF_INET6 && ai->ai_family != AF_INET6) continue;
        char addrbuf[NI_MAXHOST];
        if (getnameinfo(ai->ai_addr, (socklen_t)ai->ai_addrlen,
                        addrbuf, sizeof(addrbuf),
                        NULL, 0, NI_NUMERICHOST) == 0) {
            if (ai->ai_family == AF_INET6) {
                printf("%s has IPv6 address %s\n", host, addrbuf);
            } else {
                printf("%s has address %s\n", host, addrbuf);
            }
            printed = true;
        }
    }
    pscalHostsFreeAddrInfo(res);
    if (!printed) {
        fprintf(stderr, "No records found for %s\n", host);
        return 1;
    }
    return 0;
}

static int smallclueHostnameCommand(int argc, char **argv) {
#if defined(PSCAL_TARGET_IOS)
    /* The kernel's name, as on Linux: gethostname, and sethostname for root. */
    bool short_name = false;
    const char *new_name = NULL;
    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "-s") == 0 || strcmp(a, "--short") == 0) {
            short_name = true;
        } else if (strcmp(a, "-f") == 0 || strcmp(a, "--fqdn") == 0 || strcmp(a, "--long") == 0 ||
                   strcmp(a, "-a") == 0 || strcmp(a, "-A") == 0) {
            short_name = false;
        } else if (a[0] == '-' && a[1] != '\0') {
            fprintf(stderr, "hostname: invalid option -- '%s'\n", a + 1);
            fprintf(stderr, "usage: hostname [-s|-f] [NAME]\n");
            return 1;
        } else if (!new_name) {
            new_name = a;
        } else {
            fprintf(stderr, "usage: hostname [-s|-f] [NAME]\n");
            return 1;
        }
    }
    if (new_name) {
        if (sethostname(new_name, strlen(new_name)) != 0) {
            fprintf(stderr, "hostname: you must be root to change the host name\n");
            return 1;
        }
        return 0;
    }
    char name[256];
    if (gethostname(name, sizeof(name)) != 0) {
        perror("hostname");
        return 1;
    }
    if (short_name) {
        name[strcspn(name, ".")] = '\0';
    }
    puts(name);
    return 0;
#endif
    if (argc > 1) {
        if (sethostname(argv[1], strlen(argv[1])) != 0) {
            fprintf(stderr, "hostname: %s: %s\n", argv[1], strerror(errno));
            return 1;
        }
        return 0;
    }

    char path[PATH_MAX];
    if (smallclueResolveEtcEntry("hostname", R_OK, path, sizeof(path))) {
        FILE *fp = fopen(path, "r");
        if (fp) {
            char buf[256];
            if (fgets(buf, sizeof(buf), fp)) {
                size_t len = strlen(buf);
                if (len > 0 && buf[len - 1] == '\n') {
                    buf[len - 1] = '\0';
                }
                puts(buf);
                fclose(fp);
                return 0;
            }
            fclose(fp);
        }
    }

    puts("unknown");
    fprintf(stderr, "hostname: host name not found; create /etc/hostname to set it\n");
    return 0;
}

typedef struct SmallclueAppletHelp {
    const char *name;
    const char *usage;
} SmallclueAppletHelp;

// Defined below, next to sudo which was the only caller until su grew an
// authentication path of its own.
static void smallclueSecureMemzero(void *ptr, size_t len);
static char *smallclueGetPass(const char *prompt);
/* The getpass that reads /dev/tty when standard input isn't the terminal, and standard input
 * itself for `sudo -S`. It is plain POSIX, so AOK-Workstation's native build (which has shadow auth but is
 * not PSCAL_TARGET_IOS) takes it too: without it `echo pw | sudo -S cmd` failed with no message,
 * since the other getpass gives up when standard input has no termios. */
#if defined(PSCAL_TARGET_IOS) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
#define SMALLCLUE_GETPASS_TTY_AWARE 1
#endif
#if defined(SMALLCLUE_GETPASS_TTY_AWARE)
/* Where smallclueGetPass reads when standard input isn't the terminal: sudo's /dev/tty. */
static _Thread_local bool gSmallcluePassFromTty = false;
#endif

/* util-linux's su, whose options may stand on either side of the user name:
 *     su [options] [-] [user [argument ...]]
 * The arguments are the shell's, after `-c command` when there is one. */
struct smallclueSuOptions {
    const char *user, *command, *shell, *group;
    bool login, preserve;
};

/* Is `arg` the long option `name`? Its value is in "--name=value" or is the next word. */
static bool smallclueSuLongOption(const char *arg, const char *name, const char **value) {
    size_t len = strlen(name);
    if (strncmp(arg, "--", 2) != 0 || strncmp(arg + 2, name, len) != 0)
        return false;
    *value = arg[2 + len] == '=' ? arg + 2 + len + 1 : NULL;
    return arg[2 + len] == '\0' || arg[2 + len] == '=';
}

/* 0, or the status to leave with. What is left for the shell goes to the front of `rest`. */
static int smallclueSuParse(int argc, char **argv, struct smallclueSuOptions *o, char **rest, int *nrest) {
    static const char usage[] = "usage: su [-lmp] [-c command] [-s shell] [-g group] [-] [user [argument ...]]\n";
    bool named = false, no_more = false;
    for (int i = 1; i < argc; i++) {
        char *arg = argv[i];
        if (no_more || arg[0] != '-' || arg[1] == '\0') {
            if (!no_more && !named && strcmp(arg, "-") == 0) {
                o->login = true;
            } else if (!named) {
                o->user = arg;
                named = true;
            } else {
                rest[(*nrest)++] = arg;
            }
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            no_more = true;
            continue;
        }
        const char *value = NULL;
        const char **wants = NULL;
        if (arg[1] == '-') {
            if (smallclueSuLongOption(arg, "command", &value) || smallclueSuLongOption(arg, "session-command", &value))
                wants = &o->command;
            else if (smallclueSuLongOption(arg, "shell", &value))
                wants = &o->shell;
            else if (smallclueSuLongOption(arg, "group", &value))
                wants = &o->group;
            else if (strcmp(arg, "--login") == 0)
                o->login = true;
            else if (strcmp(arg, "--preserve-environment") == 0)
                o->preserve = true;
            else if (strcmp(arg, "--help") == 0) {
                fputs(usage, stdout);
                return -1;
            } else {
                fprintf(stderr, "su: unrecognized option '%s'\n%s", arg, usage);
                return 1;
            }
        } else {
            for (const char *c = arg + 1; *c != '\0' && wants == NULL; c++) {
                switch (*c) {
                    case 'l': o->login = true; continue;
                    case 'm': case 'p': o->preserve = true; continue;
                    case 'f': continue;   /* for csh, as util-linux has it */
                    case 'c': wants = &o->command; break;
                    case 's': wants = &o->shell; break;
                    case 'g': wants = &o->group; break;
                    default:
                        fprintf(stderr, "su: invalid option -- '%c'\n%s", *c, usage);
                        return 1;
                }
                if (c[1] != '\0')
                    value = c + 1;
            }
        }
        if (wants == NULL)
            continue;
        if (value == NULL && ++i < argc)
            value = argv[i];
        if (value == NULL) {
            fprintf(stderr, "su: option '%s' requires an argument\n%s", arg, usage);
            return 1;
        }
        *wants = value;
    }
    return 0;
}

/* A shell /etc/shells does not list is one its account was given to keep it from having another. */
static bool smallclueSuShellIsRestricted(const char *shell) {
    FILE *f = fopen("/etc/shells", "r");
    if (f == NULL)
        return false;
    char line[PATH_MAX];
    bool listed = false;
    while (!listed && fgets(line, sizeof(line), f) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        listed = line[0] != '#' && strcmp(line, shell) == 0;
    }
    fclose(f);
    return !listed;
}

static int smallclueSuExec(int argc, char **argv, char **words);
static int smallclueSuCommand(int argc, char **argv) {
    /* The shell's name, "-c", the command, what is left of argv, and the end. */
    char **words = calloc((size_t) argc + 4, sizeof(*words));
    if (words == NULL) {
        perror("su");
        return 1;
    }
    int status = smallclueSuExec(argc, argv, words);
    free(words);
    return status;
}

static int smallclueSuExec(int argc, char **argv, char **words) {
    struct smallclueSuOptions options = {.user = "root"};
    int nrest = 0;
    int parsed = smallclueSuParse(argc, argv, &options, words + 3, &nrest);
    if (parsed != 0)
        return parsed < 0 ? 0 : parsed;
    const char *user = options.user;
    const char *command = options.command;
    bool login = options.login;
    bool preserve = options.preserve && !login;

    /* Sentinel: Sanitize environment to prevent privilege escalation via LD_PRELOAD/PATH injection */
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    unsetenv("LD_DEBUG");
    unsetenv("IFS");
    unsetenv("ENV");
    unsetenv("BASH_ENV");

    struct passwd *pw = getpwnam(user);
    if (!pw) {
        fprintf(stderr, "su: user %s does not exist\n", user);
        return 1;
    }

    // Inherited from the caller and about to be handed to a shell running as
    // somebody else, which is the oldest setuid hazard there is. sudo below
    // does the same two lines for the same reason.
    unsetenv("IFS");
    setenv("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", 1);

    uid_t current_uid = getuid();
    if (current_uid != 0 && current_uid != pw->pw_uid) {
        // Real root needs no password. Anyone else must prove they know the
        // TARGET account's -- which is what su has always asked for, and what
        // this could not do while it only tested getuid(): under a setuid-root
        // install the real uid stays the caller's by design, so that test
        // refused every unprivileged caller no matter what they knew.
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
        if (geteuid() != 0) {
            fprintf(stderr, "su: permission denied (must be setuid root)\n");
            return 1;
        }
        struct spwd *sp = getspnam(user);
        // "*" and "!..." are not hashes and no password produces them, so a
        // locked account is refused here rather than left to a comparison
        // that would never match anyway -- the message is the difference.
        if (!sp || !sp->sp_pwdp || sp->sp_pwdp[0] == '*' || sp->sp_pwdp[0] == '!') {
            fprintf(stderr, "su: account %s is locked or has no password\n", user);
            return 1;
        }
#if defined(PSCAL_TARGET_IOS)
        // NOT a missing check. In the app an empty field means the account has
        // no password, as pam_unix's nullok does on Linux: the app ships root
        // and mobile that way, and `sudo passwd` is how the owner sets one.
        // Anyone at this prompt could already do what root can while there is
        // none, so asking for nothing gives nothing away.
        bool no_password = sp->sp_pwdp[0] == '\0';
#else
        bool no_password = false;
#endif
        if (!no_password) {
            char *pass = smallclueGetPass("Password: ");
            if (!pass)
                return 1;
            char *encrypted = crypt(pass, sp->sp_pwdp);
            smallclueSecureMemzero(pass, strlen(pass) + 1);
            free(pass);
            if (!encrypted || strcmp(encrypted, sp->sp_pwdp) != 0) {
                fprintf(stderr, "su: authentication failure\n");
                return 1;
            }
        }
#else
        fprintf(stderr, "su: authentication not supported on this platform\n");
        return 1;
#endif
    }

    gid_t gid = pw->pw_gid;
    if (options.group != NULL) {
        if (current_uid != 0) {
            fputs("su: only root can specify alternative groups\n", stderr);
            return 1;
        }
        struct group *gr = getgrnam(options.group);
        if (gr == NULL) {
            fprintf(stderr, "su: group %s does not exist\n", options.group);
            return 1;
        }
        gid = gr->gr_gid;
    }

    /* The shell asked for, or with -m the caller's: but an account whose own shell is not in
     * /etc/shells has that one, unless root asks. */
    const char *own_shell = pw->pw_shell && *pw->pw_shell ? pw->pw_shell : "/bin/sh";
    const char *shell = options.shell;
    if (shell == NULL && preserve)
        shell = getenv("SHELL");
    if (shell != NULL && *shell != '\0' && current_uid != 0 && smallclueSuShellIsRestricted(own_shell)) {
        fprintf(stderr, "su: using restricted shell %s\n", own_shell);
        shell = NULL;
    }
    if (shell == NULL || *shell == '\0')
        shell = own_shell;

    if (initgroups(user, gid) != 0) {
        perror("su: initgroups");
        return 1;
    }
    if (setgid(gid) != 0) {
        perror("su: setgid");
        return 1;
    }
    if (setuid(pw->pw_uid) != 0) {
        perror("su: setuid");
        return 1;
    }

    if (!preserve) {
        setenv("HOME", pw->pw_dir, 1);
        setenv("SHELL", shell, 1);
        /* `su` to root says who came, as util-linux's does; `su -` does not. */
        if (login || pw->pw_uid != 0) {
            setenv("USER", pw->pw_name, 1);
            setenv("LOGNAME", pw->pw_name, 1);
        }
    }
    if (login && chdir(pw->pw_dir) != 0)
        fprintf(stderr, "su: warning: cannot change directory to %s: %s\n", pw->pw_dir, strerror(errno));

    char resolved_shell[PATH_MAX];
    if (smallclueResolveCommandPathForExec(shell, resolved_shell, sizeof(resolved_shell))) {
        shell = resolved_shell;
    }

    /* words[3] on are the user's arguments. */
    const char *base = strrchr(shell, '/');
    char arg0[NAME_MAX + 2];
    snprintf(arg0, sizeof(arg0), "%s%s", login ? "-" : "", base ? base + 1 : shell);
    char **first = words + 2;
    if (command != NULL) {
        words[2] = (char *)command;
        words[1] = "-c";
        first = words;
    }
    first[0] = arg0;
    execv(shell, first);
    int err = errno;
    fprintf(stderr, "su: failed to execute %s: %s\n", shell, strerror(err));
    return err == ENOENT ? 127 : 126;
}

/* login [-p] [-h HOST] [-f USER | USER]
 *
 * util-linux's and busybox's shape. -f is "already authenticated": only root
 * may say so, and it is how a terminal is opened for a user without asking --
 * AOK-Workstation's terminals run `login -f root`, or `login -f <name>` for "Open
 * Everything as Default User". Without -f, login asks for the name (if not
 * given) and the password, checked against /etc/shadow.
 *
 * Then: groups, gid, uid; an environment cleared to TERM (all of it kept with
 * -p) plus HOME, SHELL, USER, LOGNAME and PATH; the home directory (or /); and
 * the shell as a login shell, argv[0] "-<name>". A shell in /etc/passwd that
 * does not exist falls back to SMALLCLUE_FALLBACK_SHELL and then /bin/sh, so
 * a broken account entry does not leave a terminal with nothing in it.
 */
#ifndef SMALLCLUE_FALLBACK_SHELL
#define SMALLCLUE_FALLBACK_SHELL "/bin/sh"
#endif

static int smallclueLoginCommand(int argc, char **argv) {
    const char *usage = "usage: login [-p] [-h host] [-f username | username]\n";
    const char *user = NULL;
    const char *remoteHost = NULL;
    bool preauth = false;
    bool preserve = false;
    int i = 1;
    for (; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            i++;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (strcmp(arg, "-p") == 0) {
            preserve = true;
        } else if (strcmp(arg, "-h") == 0) {
            if (++i >= argc) {
                fputs(usage, stderr);
                return 1;
            }
            remoteHost = argv[i];
        } else if (strcmp(arg, "-f") == 0) {
            preauth = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                user = argv[++i];
            }
        } else if (strncmp(arg, "-f", 2) == 0) {
            preauth = true;
            user = arg + 2;
        } else if (strcmp(arg, "--help") == 0) {
            fputs(usage, stdout);
            return 0;
        } else {
            fprintf(stderr, "login: unrecognized option '%s'\n", arg);
            fputs(usage, stderr);
            return 1;
        }
    }
    if (!user && i < argc) {
        user = argv[i++];
    }
    if (geteuid() != 0) {
        fprintf(stderr, "login: must be run as root\n");
        return 1;
    }
    if (preauth && getuid() != 0) {
        fprintf(stderr, "login: -f is for root only\n");
        return 1;
    }

    char nameBuf[256];
    struct passwd *pw = NULL;
    for (int attempt = 0; attempt < 3; attempt++) {
        if (!user) {
            fputs("login: ", stdout);
            fflush(stdout);
            if (!fgets(nameBuf, sizeof(nameBuf), stdin)) {
                return 1;
            }
            nameBuf[strcspn(nameBuf, "\r\n")] = '\0';
            if (nameBuf[0] == '\0') {
                continue;
            }
            user = nameBuf;
        }
        pw = getpwnam(user);
        if (preauth) {
            if (!pw) {
                fprintf(stderr, "login: no such user: %s\n", user);
                return 1;
            }
            break;
        }
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
        /* Ask for the password whether or not the account exists, so the
         * prompt does not say which names are real. */
        char *pass = smallclueGetPass("Password: ");
        if (!pass) {
            return 1;
        }
        struct spwd *sp = pw ? getspnam(user) : NULL;
        bool ok = false;
        if (sp && sp->sp_pwdp && sp->sp_pwdp[0] != '*' && sp->sp_pwdp[0] != '!') {
            if (sp->sp_pwdp[0] == '\0') {
                ok = true;   /* an empty field: no password at all */
            } else {
                char *encrypted = crypt(pass, sp->sp_pwdp);
                ok = encrypted && strcmp(encrypted, sp->sp_pwdp) == 0;
            }
        }
        smallclueSecureMemzero(pass, strlen(pass) + 1);
        free(pass);
        if (ok) {
            break;
        }
        fprintf(stderr, "Login incorrect\n");
        pw = NULL;
        user = NULL;
#else
        fprintf(stderr, "login: authentication not supported on this platform\n");
        return 1;
#endif
    }
    if (!pw) {
        return 1;
    }

    /* Copy what is needed: getpwnam's buffer is shared, and the calls below
     * may reuse it. */
    char name[256], home[PATH_MAX], shell[PATH_MAX];
    snprintf(name, sizeof(name), "%s", pw->pw_name);
    snprintf(home, sizeof(home), "%s", pw->pw_dir && pw->pw_dir[0] ? pw->pw_dir : "/");
    snprintf(shell, sizeof(shell), "%s", pw->pw_shell ? pw->pw_shell : "");
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;

    const char *shellCandidates[] = { shell, SMALLCLUE_FALLBACK_SHELL, "/bin/sh" };
    const char *useShell = NULL;
    for (size_t k = 0; k < sizeof(shellCandidates) / sizeof(shellCandidates[0]); k++) {
        if (shellCandidates[k][0] == '/' && access(shellCandidates[k], X_OK) == 0) {
            useShell = shellCandidates[k];
            break;
        }
    }
    if (!useShell) {
        fprintf(stderr, "login: no shell: %s\n", shell[0] ? shell : "(none)");
        return 1;
    }
    if (useShell != shellCandidates[0] && shell[0]) {
        fprintf(stderr, "login: %s: no such shell, using %s\n", shell, useShell);
    }

    /* The session, in utmp and wtmp, while this is still root: who, w,
     * users and last read it. The shell is exec'd in place below and keeps
     * this pid, so the record names the session's process; init marks it
     * ended when it reaps that pid. Only for a terminal -- a login on a pipe
     * has no line to record. */
    {
        char utLine[33], utId[5];
        if (smallclueUtmpLineForFd(STDIN_FILENO, utLine, utId)) {
            smallclueUtmpLogin(getpid(), utLine, utId, name, remoteHost);
            /* The terminal becomes the user's, as util-linux's login makes
             * it: owner the user, group tty (0620, so `write` and `wall` can
             * reach it) or, with no tty group, the user's own (0600). Left
             * root's, `mesg` cannot change it, and `last` -- which tells a
             * live session from a dead one by the terminal's owner where
             * there is no /proc/<pid>/loginuid -- called every login "gone". */
            struct group *ttyGroup = getgrnam("tty");
            if (fchown(STDIN_FILENO, uid, ttyGroup ? ttyGroup->gr_gid : gid) == 0)
                (void) fchmod(STDIN_FILENO, ttyGroup ? 0620 : 0600);
        }
    }

    if (initgroups(name, gid) != 0) {
        perror("login: initgroups");
        return 1;
    }
    if (setgid(gid) != 0) {
        perror("login: setgid");
        return 1;
    }
    if (setuid(uid) != 0) {
        perror("login: setuid");
        return 1;
    }

    if (!preserve) {
        char term[256] = "";
        const char *t = getenv("TERM");
        if (t) {
            snprintf(term, sizeof(term), "%s", t);
        }
        /* By name, through unsetenv: clearenv() is glibc's (Darwin has none),
         * and an embedding that keeps a per-process environment of its own
         * reaches it through environ and unsetenv, not through libc's. */
        for (;;) {
            extern char **environ;
            char **env = environ;
            if (!env || !env[0]) {
                break;
            }
            const char *eq = strchr(env[0], '=');
            size_t len = eq ? (size_t)(eq - env[0]) : strlen(env[0]);
            char var[256];
            if (len == 0 || len >= sizeof(var)) {
                break;   /* nothing unsetenv could name; leave the rest */
            }
            memcpy(var, env[0], len);
            var[len] = '\0';
            if (unsetenv(var) != 0) {
                break;
            }
        }
        if (term[0]) {
            setenv("TERM", term, 1);
        }
    }
    setenv("HOME", home, 1);
    setenv("SHELL", useShell, 1);
    setenv("USER", name, 1);
    setenv("LOGNAME", name, 1);
    setenv("PATH", uid == 0 ? "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                            : "/usr/local/bin:/usr/bin:/bin", 1);
    if (chdir(home) != 0) {
        fprintf(stderr, "login: cannot change directory to %s: %s\n", home, strerror(errno));
        if (chdir("/") == 0) {
            setenv("HOME", "/", 1);
        }
    }

    /* The message of the day, unless the account asked for quiet. */
    char hush[PATH_MAX];
    snprintf(hush, sizeof(hush), "%s/.hushlogin", home);
    if (access(hush, F_OK) != 0) {
        FILE *motd = fopen("/etc/motd", "r");
        if (motd) {
            char line[512];
            while (fgets(line, sizeof(line), motd)) {
                fputs(line, stdout);
            }
            fclose(motd);
            fflush(stdout);
        }
    }

    const char *base = strrchr(useShell, '/');
    base = base ? base + 1 : useShell;
    char arg0[PATH_MAX];
    snprintf(arg0, sizeof(arg0), "-%s", base);
    execl(useShell, arg0, (char *)NULL);
    fprintf(stderr, "login: cannot run %s: %s\n", useShell, strerror(errno));
    return 127;
}

static void smallclueSecureMemzero(void *ptr, size_t len) {
    if (!ptr) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

#if defined(__linux__) || defined(linux) || defined(__linux)
static char *smallclueGetPass(const char *prompt);
#endif

/* --- /etc/sudoers -------------------------------------------------------
 *
 * A deliberate subset, restrictive wherever it does not understand something:
 * a line using syntax not implemented here is SKIPPED, never taken as a match.
 * Guessing at an unfamiliar rule in this particular file is how people end up
 * with more access than the rule was written to give.
 *
 * Supported, which is the shape almost everyone actually writes:
 *
 *     root    ALL=(ALL:ALL) ALL
 *     %wheel  ALL=(ALL:ALL) ALL
 *     mke     ALL=(ALL) NOPASSWD: ALL
 *     deploy  ALL=(root) /usr/bin/systemctl, /usr/bin/journalctl
 *     #includedir /etc/sudoers.d    (or @includedir; #include / @include too)
 *
 * Not supported and skipped: aliases (User_Alias and friends), negation (!),
 * globs in command paths, and commands written with arguments. `Defaults` is
 * ignored -- none of what it sets is implemented here, and honouring the name
 * while ignoring the effect would be worse than not reading it at all.
 *
 * Last match wins, as real sudo does.
 */
#define SUDOERS_PATH "/etc/sudoers"
#define SUDOERS_MAX_DEPTH 8

static char *sudoersTrim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
    return s;
}

static bool sudoersUserInGroup(const struct passwd *pw, const char *group) {
    struct group *gr = getgrnam(group);
    if (!gr)
        return false;
    if (gr->gr_gid == pw->pw_gid)
        return true;
    for (char **m = gr->gr_mem; m && *m; m++)
        if (strcmp(*m, pw->pw_name) == 0)
            return true;
    return false;
}

/* The left-hand "who" field: a login name, or %group, or a comma list of them. */
static bool sudoersWhoMatches(const char *field, const struct passwd *pw) {
    char buf[512];
    if (strlen(field) >= sizeof(buf))
        return false;
    snprintf(buf, sizeof(buf), "%s", field);
    for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *t = sudoersTrim(tok);
        if (*t == '\0')
            continue;
        if (*t == '%') {
            if (sudoersUserInGroup(pw, t + 1))
                return true;
        } else if (strcmp(t, "ALL") == 0 || strcmp(t, pw->pw_name) == 0) {
            return true;
        }
    }
    return false;
}

static bool sudoersHostMatches(const char *field) {
    char host[256];
    if (gethostname(host, sizeof(host)) != 0)
        host[0] = '\0';
    host[sizeof(host) - 1] = '\0';
    char buf[512];
    if (strlen(field) >= sizeof(buf))
        return false;
    snprintf(buf, sizeof(buf), "%s", field);
    for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *t = sudoersTrim(tok);
        if (strcmp(t, "ALL") == 0 || (host[0] != '\0' && strcmp(t, host) == 0))
            return true;
    }
    return false;
}

/* "(ALL)", "(ALL:ALL)", "(root)", "(root:wheel)" -- only the user half decides
 * who may be become; the group half is accepted and not otherwise used. */
static bool sudoersRunasAllows(const char *spec, const char *target_user) {
    char buf[512];
    if (strlen(spec) >= sizeof(buf))
        return false;
    snprintf(buf, sizeof(buf), "%s", spec);
    char *colon = strchr(buf, ':');
    if (colon)
        *colon = '\0';
    for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *t = sudoersTrim(tok);
        if (strcmp(t, "ALL") == 0 || strcmp(t, target_user) == 0)
            return true;
    }
    return false;
}

/* "ALL", or a comma list of absolute paths. An entry carrying arguments is not
 * understood here, so it matches nothing rather than matching the program. */
static bool sudoersCmndAllows(const char *spec, const char *cmd_path) {
    char buf[2048];
    if (strlen(spec) >= sizeof(buf))
        return false;
    /* Compared canonically, because /bin is a symlink to /usr/bin on a merged
     * -usr system: `/bin/cat` in sudoers and the `/usr/bin/cat` that PATH
     * resolves to are one file, and a literal compare says they are not. */
    char cmd_real[PATH_MAX];
    const char *cmd_cmp = cmd_path;
    if (cmd_path && realpath(cmd_path, cmd_real) != NULL)
        cmd_cmp = cmd_real;
    snprintf(buf, sizeof(buf), "%s", spec);
    for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *t = sudoersTrim(tok);
        if (strcmp(t, "ALL") == 0)
            return true;
        if (*t != '/' || strpbrk(t, " \t*?[") != NULL)
            continue;
        if (!cmd_path)
            continue;
        if (strcmp(t, cmd_path) == 0)
            return true;
        char entry_real[PATH_MAX];
        if (cmd_cmp && realpath(t, entry_real) != NULL && strcmp(entry_real, cmd_cmp) == 0)
            return true;
    }
    return false;
}

static bool sudoersScan(const char *path, const struct passwd *pw, const char *target,
                        const char *cmd_path, bool *allowed, bool *nopasswd, int depth);

#if defined(PSCAL_TARGET_IOS)
/* The one Defaults the app reads, rootpw, which its /etc/sudoers ships: sudo asks for root's
 * password rather than the caller's, so the app has one password to know. Plain `Defaults` lines
 * only; a per-user or per-host Defaults is skipped like every other unknown. */
static _Thread_local bool gSudoersRootpw = false;

static void sudoersReadDefaults(const char *rest) {
    if (*rest != ' ' && *rest != '\t')
        return;
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", rest);
    for (char *save = NULL, *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *t = sudoersTrim(tok);
        if (strcmp(t, "rootpw") == 0)
            gSudoersRootpw = true;
        else if (strcmp(t, "!rootpw") == 0)
            gSudoersRootpw = false;
    }
}

/* sudo's memory of a password: five minutes, for this tab, in a file only root can reach. A file
 * from an earlier launch of the app has another boot id, so it counts for nothing. */
#define SUDO_TS_DIR "/var/run/sudo/ts"
#define SUDO_TS_SECONDS 300

static bool sudoTimestampPath(const char *user, char *out, size_t size) {
    pid_t sid = getsid(0);
    return snprintf(out, size, SUDO_TS_DIR "/%s.%ld", user, (long) sid) < (int) size;
}

static bool sudoTimestampValid(const char *user) {
    char path[PATH_MAX];
    if (!sudoTimestampPath(user, path, sizeof(path)))
        return false;
    FILE *fp = fopen(path, "r");
    if (!fp)
        return false;
    unsigned long long boot = 0;
    long long when = 0;
    bool ok = fscanf(fp, "%llu %lld", &boot, &when) == 2;
    fclose(fp);
    long long now = (long long) time(NULL);
    return ok && boot == (unsigned long long) vprocBootId() && now >= when && now - when < SUDO_TS_SECONDS;
}

static void sudoTimestampWrite(const char *user) {
    (void) mkdir("/var/run", 0755);
    (void) mkdir("/var/run/sudo", 0700);
    (void) mkdir(SUDO_TS_DIR, 0700);
    char path[PATH_MAX];
    if (!sudoTimestampPath(user, path, sizeof(path)))
        return;
    FILE *fp = fopen(path, "w");
    if (!fp)
        return;
    fprintf(fp, "%llu %lld\n", (unsigned long long) vprocBootId(), (long long) time(NULL));
    fclose(fp);
}

static void sudoTimestampRemove(const char *user) {
    char path[PATH_MAX];
    if (sudoTimestampPath(user, path, sizeof(path)))
        (void) unlink(path);
}
#endif

static void sudoersScanDir(const char *dir, const struct passwd *pw, const char *target,
                           const char *cmd_path, bool *allowed, bool *nopasswd, int depth) {
    DIR *d = opendir(dir);
    if (!d)
        return;
    /* Sorted, because "last match wins" is only meaningful in a fixed order and
     * readdir's is not one. */
    char names[64][256];
    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && count < 64) {
        const char *n = de->d_name;
        if (n[0] == '.' || strchr(n, '~') != NULL || strchr(n, '.') != NULL)
            continue;  /* real sudo skips these too */
        snprintf(names[count], sizeof(names[0]), "%s", n);
        count++;
    }
    closedir(d);
    for (size_t i = 0; i + 1 < count; i++)
        for (size_t j = i + 1; j < count; j++)
            if (strcmp(names[j], names[i]) < 0) {
                char tmp[256];
                memcpy(tmp, names[i], sizeof(tmp));
                memcpy(names[i], names[j], sizeof(tmp));
                memcpy(names[j], tmp, sizeof(tmp));
            }
    for (size_t i = 0; i < count; i++) {
        char full[PATH_MAX];
        if (snprintf(full, sizeof(full), "%s/%s", dir, names[i]) >= (int) sizeof(full))
            continue;
        sudoersScan(full, pw, target, cmd_path, allowed, nopasswd, depth + 1);
    }
}

/* Returns false when the file could not be read at all, which the caller turns
 * into "there is no policy here" rather than "you are not allowed". */
static bool sudoersScan(const char *path, const struct passwd *pw, const char *target,
                        const char *cmd_path, bool *allowed, bool *nopasswd, int depth) {
    if (depth > SUDOERS_MAX_DEPTH)
        return false;
    FILE *f = fopen(path, "r");
    if (!f)
        return false;
    char line[4096];
    while (fgets(line, sizeof(line), f) != NULL) {
        char *p = sudoersTrim(line);
        /* Both spellings of each: '#' is the old one, '@' the one sudo 1.9.1
         * added, which current distributions ship -- Alpine 3.23's stock
         * sudoers ends in "@includedir /etc/sudoers.d". Reading only the '#'
         * form skipped sudoers.d there entirely, so a user in wheel was
         * refused by a rule this never read. */
        if ((p[0] == '#' || p[0] == '@') && strncmp(p + 1, "includedir", 10) == 0) {
            char *dir = sudoersTrim(p + 11);
            if (*dir != '\0')
                sudoersScanDir(dir, pw, target, cmd_path, allowed, nopasswd, depth);
            continue;
        }
        if ((p[0] == '#' || p[0] == '@') && strncmp(p + 1, "include", 7) == 0) {
            char *inc = sudoersTrim(p + 8);
            if (*inc != '\0')
                sudoersScan(inc, pw, target, cmd_path, allowed, nopasswd, depth + 1);
            continue;
        }
        if (*p == '#' || *p == '\0')
            continue;
        if (strncmp(p, "Defaults", 8) == 0) {
#if defined(PSCAL_TARGET_IOS)
            sudoersReadDefaults(p + 8);
#endif
            continue;
        }
        if (strstr(p, "_Alias") != NULL)
            continue;             /* aliases are not implemented; do not guess */
        if (strchr(p, '!') != NULL)
            continue;             /* negation is not implemented; do not guess */

        /* who <host>=[(runas)] [TAGS:] cmnds */
        char *sp = p;
        while (*sp && *sp != ' ' && *sp != '\t') sp++;
        if (*sp == '\0')
            continue;
        *sp = '\0';
        char *who = p;
        char *rest = sudoersTrim(sp + 1);
        char *eq = strchr(rest, '=');
        if (!eq)
            continue;
        *eq = '\0';
        char *host = sudoersTrim(rest);
        char *after = sudoersTrim(eq + 1);

        const char *runas = "root";
        char runas_buf[512];
        if (*after == '(') {
            char *close = strchr(after, ')');
            if (!close)
                continue;
            *close = '\0';
            snprintf(runas_buf, sizeof(runas_buf), "%s", after + 1);
            runas = runas_buf;
            after = sudoersTrim(close + 1);
        }

        bool entry_nopasswd = false;
        while (true) {
            if (strncasecmp(after, "NOPASSWD:", 9) == 0) {
                entry_nopasswd = true;
                after = sudoersTrim(after + 9);
            } else if (strncasecmp(after, "PASSWD:", 7) == 0) {
                entry_nopasswd = false;
                after = sudoersTrim(after + 7);
            } else if (strncasecmp(after, "SETENV:", 7) == 0) {
                after = sudoersTrim(after + 7);
            } else if (strncasecmp(after, "NOSETENV:", 9) == 0) {
                after = sudoersTrim(after + 9);
            } else if (strncasecmp(after, "NOEXEC:", 7) == 0 ||
                       strncasecmp(after, "EXEC:", 5) == 0) {
                after = sudoersTrim(after + (after[0] == 'N' || after[0] == 'n' ? 7 : 5));
            } else {
                break;
            }
        }

        if (!sudoersWhoMatches(who, pw) || !sudoersHostMatches(host))
            continue;
        if (!sudoersRunasAllows(runas, target))
            continue;
        if (!sudoersCmndAllows(after, cmd_path))
            continue;

        *allowed = true;          /* last match wins, so keep going */
        *nopasswd = entry_nopasswd;
    }
    fclose(f);
    return true;
}

/* sudo(8)'s -p escapes: %p the user whose password is asked for, %u the
 * invoking user, %U the target user, %h the short host name, %H the full one,
 * %% a percent sign. Anything else after a % is kept as written. */
static void sudoExpandPrompt(char *out, size_t size, const char *format, const char *pw_user,
                             const char *invoker, const char *target) {
    char host[256] = "localhost";
    if (gethostname(host, sizeof(host)) != 0)
        strcpy(host, "localhost");
    host[sizeof(host) - 1] = '\0';
    char short_host[256];
    snprintf(short_host, sizeof(short_host), "%s", host);
    char *dot = strchr(short_host, '.');
    if (dot)
        *dot = '\0';
    size_t n = 0;
    for (const char *f = format; *f && n + 1 < size; f++) {
        const char *insert = NULL;
        if (f[0] == '%' && f[1]) {
            switch (f[1]) {
            case 'p': insert = pw_user; break;
            case 'u': insert = invoker; break;
            case 'U': insert = target; break;
            case 'h': insert = short_host; break;
            case 'H': insert = host; break;
            case '%': insert = "%"; break;
            }
        }
        if (insert) {
            f++;
            for (; *insert && n + 1 < size; insert++)
                out[n++] = *insert;
        } else {
            out[n++] = *f;
        }
    }
    out[n] = '\0';
}

/* AOK-Workstation's native root has no distribution of its own: what apt installs
 * lives in its companion filesystem, which root names in /etc/aok-companion-root,
 * and a login shell's PATH ends in that filesystem's bin directories. The PATH sudo
 * sets ends in them too, or `sudo podman` is "No such file or directory" for a
 * program that runs by name without sudo. The name is one path component, and the
 * file counts only when it is root's and no one else can write it. Nowhere else is
 * there such a file. */
static void sudoAppendCompanionPath(void) {
    int fd = open("/etc/aok-companion-root", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    struct stat st;
    FILE *file = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        (st.st_mode & 022) == 0 ? fdopen(fd, "r") : NULL;
    if (!file) {
        close(fd);
        return;
    }
    char line[256];
    char name[256] = "";
    while (fgets(line, sizeof(line), file)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#')
            continue;
        snprintf(name, sizeof(name), "%s", line);
        break;
    }
    fclose(file);
    if (name[0] == '\0' || strpbrk(name, "/:") || !strcmp(name, ".") || !strcmp(name, ".."))
        return;
    static const char *const dirs[] = {
        "usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin",
    };
    const char *base = getenv("PATH");
    char path[4096];
    size_t len = (size_t) snprintf(path, sizeof(path), "%s", base ? base : "");
    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]) && len < sizeof(path); d++)
        len += (size_t) snprintf(path + len, sizeof(path) - len, ":/AOK/roots/%s/%s", name, dirs[d]);
    if (len < sizeof(path))
        setenv("PATH", path, 1);
}

static int smallclueSudoCommand(int argc, char **argv) {
    const char *usage = "usage: sudo [-u user] [-n] [-S] [-p prompt] [--] command [args...]\n"
                        "       sudo -l\n";
    const char *target = "root";
    bool non_interactive = false;
    bool list_only = false;
    bool invalidate = false;
    bool read_stdin = false;
    const char *prompt_format = NULL;

    /* Sentinel: Sanitize environment to prevent privilege escalation via LD_PRELOAD/PATH injection */
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    unsetenv("LD_DEBUG");
    unsetenv("IFS");
    unsetenv("ENV");
    unsetenv("BASH_ENV");
    setenv("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", 1);
    sudoAppendCompanionPath();

    int i = 1;
    for (; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) { i++; break; }
        if (a[0] != '-' || a[1] == '\0') break;
        if (strcmp(a, "-u") == 0) {
            if (i + 1 >= argc) { fputs(usage, stderr); return 1; }
            target = argv[++i];
        } else if (strncmp(a, "-u", 2) == 0) {
            target = a + 2;
        } else if (strcmp(a, "-n") == 0) {
            non_interactive = true;
        } else if (strcmp(a, "-l") == 0 || strcmp(a, "--list") == 0) {
            list_only = true;
        } else if (strcmp(a, "-p") == 0 || strcmp(a, "--prompt") == 0) {
            /* sudo -S -p '' is how scripts feed a password without a prompt
             * in their output. An empty prompt is a real value, not "unset". */
            if (i + 1 >= argc) { fputs(usage, stderr); return 1; }
            prompt_format = argv[++i];
        } else if (strncmp(a, "--prompt=", 9) == 0) {
            prompt_format = a + 9;
        } else if (strncmp(a, "-p", 2) == 0) {
            prompt_format = a + 2;
#if defined(SMALLCLUE_GETPASS_TTY_AWARE)
        } else if (strcmp(a, "-S") == 0) {
            read_stdin = true;
#endif
#if defined(PSCAL_TARGET_IOS)
        } else if (strcmp(a, "-k") == 0 || strcmp(a, "-K") == 0) {
            /* Forget the password, here and now: the record is root's, and sudo is. */
            invalidate = true;
#endif
        } else if (strcmp(a, "-k") == 0 || strcmp(a, "-K") == 0) {
            /* No credential cache to clear here, so nothing to do -- but a bare
             * `sudo -k` is a whole command, and printed the usage. */
            invalidate = true;
        } else if (strcmp(a, "-H") == 0 || strcmp(a, "-E") == 0 || strcmp(a, "-S") == 0) {
            /* Accepted and without effect: the environment is handled the same
             * way regardless, and -S where getpass cannot read standard input.
             * Taking them silently beats failing a command line that works
             * everywhere else. */
        } else {
            fprintf(stderr, "sudo: unsupported option %s\n", a);
            fputs(usage, stderr);
            return 1;
        }
    }
    /* Leading NAME=value arguments are the command's environment, as sudo(8)
     * takes them: `sudo DEBIAN_FRONTEND=noninteractive apt-get ...` ran
     * "DEBIAN_FRONTEND=noninteractive" as the command. The variables this
     * sudo strips above stay refused, with real sudo's message. */
    int envStart = i;
    while (i < argc && argv[i][0] != '=' && strchr(argv[i], '=') != NULL) {
        const char *name = argv[i];
        size_t len = (size_t)(strchr(name, '=') - name);
        if (!strncmp(name, "LD_", 3) || !strncmp(name, "BASH_FUNC_", 10) ||
            (len == 3 && !strncmp(name, "IFS", 3)) || (len == 3 && !strncmp(name, "ENV", 3)) ||
            (len == 8 && !strncmp(name, "BASH_ENV", 8))) {
            fprintf(stderr, "sudo: sorry, you are not allowed to set the following environment variables: %.*s\n",
                    (int) len, name);
            return 1;
        }
        i++;
    }
    int envEnd = i;
#if defined(PSCAL_TARGET_IOS)
    if (invalidate) {
        struct passwd *self = getpwuid(getuid());
        if (self) {
            char self_name[256];
            snprintf(self_name, sizeof(self_name), "%s", self->pw_name);
            sudoTimestampRemove(self_name);
        }
        if (!list_only && i >= argc)
            return 0;
    }
#else
    if (invalidate && !list_only && i >= argc)
        return 0;
#endif
    if (!list_only && i >= argc) {
        fputs(usage, stderr);
        return 1;
    }

    char resolved_exec[PATH_MAX];
    const char *exec_path = list_only ? NULL : argv[i];
    if (!list_only && smallclueResolveCommandPathForExec(argv[i], resolved_exec, sizeof(resolved_exec)))
        exec_path = resolved_exec;

    /* COPIED OUT, every one of them. getpwnam and getpwuid share one static
     * struct -- POSIX says the result is valid only until the next call, and
     * SmallCLUE's own nlibc keeps a single thread-local entry, so the second
     * lookup rewrites the first one's answer THROUGH THE POINTER THE CALLER IS
     * STILL HOLDING. Left as pointers, `sudo su -` looked up root, then looked
     * up the invoker, and then "became root" using the invoker's own uid: a
     * silent no-op, after which su asked for root's password because it was
     * still running as the caller. */
    struct passwd *lookup = getpwnam(target);
    if (!lookup) {
        fprintf(stderr, "sudo: unknown user: %s\n", target);
        return 1;
    }
    uid_t target_uid = lookup->pw_uid;
    gid_t target_gid = lookup->pw_gid;
    char target_name[256];
    snprintf(target_name, sizeof(target_name), "%s", lookup->pw_name);

    uid_t ruid = getuid();
    gid_t rgid = getgid();
    lookup = getpwuid(ruid);
    struct passwd invoker_pw;
    char invoker_name[256];
    bool have_invoker = false;
    if (lookup != NULL) {
        invoker_pw = *lookup;
        snprintf(invoker_name, sizeof(invoker_name), "%s", lookup->pw_name);
        invoker_pw.pw_name = invoker_name;
        have_invoker = true;
    } else {
        invoker_name[0] = '\0';
    }
    const char *invoker = invoker_name;

    /* Real root is not subject to the policy: there is nothing left to
     * authorise, and a root that cannot sudo cannot fix a broken sudoers. */
    if (ruid != 0) {
        if (!have_invoker) {
            fprintf(stderr, "sudo: uid %u has no passwd entry\n", (unsigned) ruid);
            return 1;
        }
        if (geteuid() != 0) {
            fprintf(stderr, "sudo: permission denied (must be setuid root)\n");
            return 1;
        }

        bool allowed = false;
        bool nopasswd = false;
#if defined(PSCAL_TARGET_IOS)
        gSudoersRootpw = false;
#endif
        bool have_policy = sudoersScan(SUDOERS_PATH, &invoker_pw, target_name,
                                       exec_path, &allowed, &nopasswd, 0);
        if (!have_policy) {
            /* No policy is not the same as an empty one, and neither is a
             * reason to let anybody through. Say which file is missing, since
             * the whole fix is one line in it. */
            fprintf(stderr, "sudo: no %s on this system, so nobody is authorised.\n", SUDOERS_PATH);
            fprintf(stderr, "sudo: as root, create it with one of:\n");
            fprintf(stderr, "sudo:     %s ALL=(ALL:ALL) ALL             (asks for %s's own password)\n",
                    invoker, invoker);
            fprintf(stderr, "sudo:     %s ALL=(ALL:ALL) NOPASSWD: ALL   (never asks)\n", invoker);
            return 1;
        }
        if (list_only) {
            if (allowed)
                printf("User %s may run commands as %s on this host%s.\n",
                       invoker, target, nopasswd ? " without a password" : "");
            else
                printf("User %s is not allowed to run commands as %s on this host.\n",
                       invoker, target);
            return allowed ? 0 : 1;
        }
        if (!allowed) {
            fprintf(stderr, "sudo: %s is not allowed to run '%s' as %s on this host.\n",
                    invoker, argv[i], target);
            fprintf(stderr, "sudo: this incident is between you and %s.\n", SUDOERS_PATH);
            return 1;
        }

        if (!nopasswd) {
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
#if !defined(PSCAL_TARGET_IOS)
            if (non_interactive) {
                fprintf(stderr, "sudo: a password is required\n");
                return 1;
            }
#endif
            /* THE invoking user's password, not the target's. sudo asks you to
             * prove you are you; su asks you to prove you are them. This asked
             * for root's, which is su's question wearing sudo's name -- and it
             * meant anyone who knew the root password was effectively in the
             * sudoers file whether or not they were in it. */
#if defined(PSCAL_TARGET_IOS)
            /* Defaults rootpw: root's password is the question, and the app's root has none until
             * one is set with `sudo passwd`. An empty field is no password, as su takes it; this
             * is NOT a missing check (see su). A remembered answer counts for five minutes. */
            const char *auth_user = gSudoersRootpw ? "root" : invoker;
            bool remembered = sudoTimestampValid(invoker);
#else
            const char *auth_user = invoker;
            bool remembered = false;
#endif
            struct spwd *sp = remembered ? NULL : getspnam(auth_user);
#if defined(PSCAL_TARGET_IOS)
            bool no_password = !remembered && sp && sp->sp_pwdp && sp->sp_pwdp[0] == '\0';
#else
            bool no_password = false;
#endif
            if (!remembered && !no_password) {
                if (!sp || !sp->sp_pwdp || sp->sp_pwdp[0] == '\0' ||
                    strcmp(sp->sp_pwdp, "*") == 0 || strcmp(sp->sp_pwdp, "!") == 0) {
                    fprintf(stderr, "sudo: account %s has no password set, so it cannot authenticate\n", auth_user);
                    return 1;
                }
                if (non_interactive) {
                    fprintf(stderr, "sudo: a password is required\n");
                    return 1;
                }
                char prompt[256];
                if (prompt_format)
                    sudoExpandPrompt(prompt, sizeof(prompt), prompt_format, auth_user, invoker, target);
                else
                    snprintf(prompt, sizeof(prompt), "[sudo] password for %s: ", auth_user);
#if defined(SMALLCLUE_GETPASS_TTY_AWARE)
                gSmallcluePassFromTty = !read_stdin;
                char *pass = smallclueGetPass(prompt);
                gSmallcluePassFromTty = false;
#else
                char *pass = smallclueGetPass(prompt);
#endif
                if (!pass) {
                    /* End of input before a line: say so, as sudo(8) does, rather than
                     * exiting 1 with nothing on the screen. */
                    fputs("sudo: no password was provided\n", stderr);
                    return 1;
                }
                char *encrypted = crypt(pass, sp->sp_pwdp);
                smallclueSecureMemzero(pass, strlen(pass) + 1);
                free(pass);
                if (!encrypted || strcmp(encrypted, sp->sp_pwdp) != 0) {
                    fprintf(stderr, "sudo: authentication failure\n");
                    return 1;
                }
#if defined(PSCAL_TARGET_IOS)
                sudoTimestampWrite(invoker);
#endif
            }
#else
            fprintf(stderr, "sudo: authentication not supported on this platform\n");
            return 1;
#endif
        }
    } else if (list_only) {
        printf("User root may run commands as %s on this host.\n", target);
        return 0;
    }

    /* Group first, then supplementary groups, then uid -- once setuid() has
     * dropped the euid there is no privilege left to set the others with. */
    if (setgid(target_gid) != 0) {
        fprintf(stderr, "sudo: setgid: %s\n", strerror(errno));
        return 1;
    }
#if !defined(__APPLE__) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
    /* The target's groups, not the invoker's: a failure here would run the
     * command with the caller's supplementary groups, so it is fatal. */
    if (initgroups(target_name, target_gid) != 0) {
        fprintf(stderr, "sudo: unable to set supplementary group IDs: %s\n", strerror(errno));
        return 1;
    }
#endif
    if (setuid(target_uid) != 0) {
        fprintf(stderr, "sudo: setuid: %s\n", strerror(errno));
        return 1;
    }

    if (have_invoker) {
        char num[32];
        setenv("SUDO_USER", invoker_name, 1);
        snprintf(num, sizeof(num), "%u", (unsigned) ruid);
        setenv("SUDO_UID", num, 1);
        snprintf(num, sizeof(num), "%u", (unsigned) rgid);
        setenv("SUDO_GID", num, 1);
    }
    for (int k = envStart; k < envEnd; k++) {
        char *eq = strchr(argv[k], '=');
        *eq = '\0';
        setenv(argv[k], eq + 1, 1);
        *eq = '=';
    }

    execv(exec_path, &argv[i]);
    execvp(argv[i], &argv[i]);
    fprintf(stderr, "sudo: %s: %s\n", argv[i], strerror(errno));
    return (errno == ENOENT) ? 127 : 126;
}

#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
// Plain POSIX termios -- tcgetattr, ~ECHO, tcsetattr -- which Darwin has
// and the shim routes at the guest's terminal. It was gated on the OS
// rather than on anything it actually uses.
#if defined(SMALLCLUE_GETPASS_TTY_AWARE)
/* getpass(3) as Linux's does it: the terminal, with echo off, read a byte at a time so nothing
 * after the line is taken. Standard input when it is the terminal; otherwise sudo goes to
 * /dev/tty, as real sudo does, unless `sudo -S` says to read standard input. su and passwd read a
 * piped standard input. Nothing is turned off on a pipe. The applet's stdio isn't the task's
 * descriptors here, so this reads and writes them directly. */
static char *smallclueGetPass(const char *prompt) {
    char buf[256];
    int in_fd = STDIN_FILENO;
    int out_fd = STDERR_FILENO;
    int tty_fd = -1;
    if (!isatty(STDIN_FILENO) && gSmallcluePassFromTty) {
        tty_fd = open("/dev/tty", O_RDWR | O_NOCTTY);
        if (tty_fd >= 0 && isatty(tty_fd)) {
            in_fd = out_fd = tty_fd;
        } else if (tty_fd >= 0) {
            close(tty_fd);
            tty_fd = -1;
        }
    }
    struct termios old;
    bool restore = false;
    if (isatty(in_fd) && tcgetattr(in_fd, &old) == 0) {
        struct termios quiet = old;
        quiet.c_lflag &= ~(tcflag_t)(ECHO | ECHOE | ECHOK | ECHONL);
        quiet.c_lflag |= ICANON;
        restore = tcsetattr(in_fd, TCSAFLUSH, &quiet) == 0;
    }
    /* The prompt goes where stderr goes, as stdio has it: a redirection of a builtin's stderr
     * moves the stream. */
    if (tty_fd >= 0) {
        (void) write(out_fd, prompt, strlen(prompt));
    } else {
        fputs(prompt, stderr);
        fflush(stderr);
    }
    size_t len = 0;
    bool got_line = false;
    bool eof = true;
    while (true) {
        char c;
        ssize_t n = read(in_fd, &c, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        eof = false;
        if (c == '\n' || c == '\r') {
            got_line = true;
            break;
        }
        if (len + 1 < sizeof(buf))
            buf[len++] = c;
    }
    buf[len] = '\0';
    if (restore)
        (void) tcsetattr(in_fd, TCSAFLUSH, &old);
    if (tty_fd >= 0) {
        (void) write(out_fd, "\n", 1);
    } else if (restore) {
        fputc('\n', stderr);
        fflush(stderr);
    }
    if (tty_fd >= 0)
        close(tty_fd);
    char *result = (eof && !got_line) ? NULL : gnuStrdup(buf);
    smallclueSecureMemzero(buf, sizeof(buf));
    return result;
}
#else
static char *smallclueGetPass(const char *prompt) {
    static char buf[128];
    struct termios old, new;
    int fd = fileno(stdin);

    smallclueSecureMemzero(buf, sizeof(buf));

    if (tcgetattr(fd, &old) != 0) {
        return NULL;
    }
    new = old;
    new.c_lflag &= ~ECHO;
    if (tcsetattr(fd, TCSAFLUSH, &new) != 0) {
        return NULL;
    }

    fprintf(stderr, "%s", prompt);
    if (fgets(buf, sizeof(buf), stdin) == NULL) {
        tcsetattr(fd, TCSAFLUSH, &old);
        smallclueSecureMemzero(buf, sizeof(buf));
        return NULL;
    }
    tcsetattr(fd, TCSAFLUSH, &old);
    fprintf(stderr, "\n");

    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n') {
        buf[len - 1] = '\0';
    } else if (len == sizeof(buf) - 1) {
        /* Sentinel: If the password exceeded the buffer size, flush the remaining
         * input up to the newline to prevent residual password fragments from
         * leaking into subsequent stdin reads. */
        int c;
        while ((c = fgetc(stdin)) != '\n' && c != EOF) {
            /* discard */
        }
    }
    char *result = gnuStrdup(buf);
    smallclueSecureMemzero(buf, sizeof(buf));
    return result;
}
#endif /* SMALLCLUE_GETPASS_TTY_AWARE */
#endif

static int smallcluePasswdCommand(int argc, char **argv) {
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
    const char *username = NULL;
    bool delete_password = false;
#if defined(PSCAL_TARGET_IOS)
    /* passwd -d [USER]: the account then has no password, which root's has by default here. */
    if (argc > 1 && strcmp(argv[1], "-d") == 0) {
        delete_password = true;
        argv++;
        argc--;
    }
#endif
    if (argc > 1) {
        username = argv[1];
    } else {
        struct passwd *pw = getpwuid(getuid());
        if (pw) {
            username = pw->pw_name;
        }
    }

    if (!username) {
        fprintf(stderr, "passwd: cannot determine username\n");
        return 1;
    }

    uid_t uid = getuid();
    if (uid != 0 && argc > 1) {
        struct passwd *pw = getpwnam(username);
        if (!pw || pw->pw_uid != uid) {
            fprintf(stderr, "passwd: permission denied\n");
            return 1;
        }
    }

    // Lock shadow file
    if (lckpwdf() != 0) {
        fprintf(stderr, "passwd: password file busy\n");
        return 1;
    }

    struct spwd *sp = getspnam(username);
    if (!sp) {
        fprintf(stderr, "passwd: user '%s' not found in shadow file\n", username);
        ulckpwdf();
        return 1;
    }

    // If not root, ask for old password
    if (uid != 0 && sp->sp_pwdp && strcmp(sp->sp_pwdp, "*") != 0 && strcmp(sp->sp_pwdp, "!") != 0 && sp->sp_pwdp[0] != '\0') {
        char *pass = smallclueGetPass("Old password: ");
        if (!pass) {
            ulckpwdf();
            return 1;
        }
        char *encrypted = crypt(pass, sp->sp_pwdp);
        smallclueSecureMemzero(pass, strlen(pass) + 1);
        free(pass);
        if (!encrypted || strcmp(encrypted, sp->sp_pwdp) != 0) {
            fprintf(stderr, "passwd: authentication failure\n");
            ulckpwdf();
            return 1;
        }
    }

    char *hashed = NULL;
    if (delete_password) {
        if (uid != 0) {
            fprintf(stderr, "passwd: only root can remove a password\n");
            ulckpwdf();
            return 1;
        }
        hashed = (char *)"";
        goto passwd_write;
    }
    char *new_pass = smallclueGetPass("New password: ");
    if (!new_pass || !*new_pass) {
        if (new_pass) free(new_pass);
        fprintf(stderr, "passwd: password unchanged\n");
        ulckpwdf();
        return 1;
    }
    char *new_pass_copy = strdup(new_pass);
    smallclueSecureMemzero(new_pass, strlen(new_pass) + 1);
    free(new_pass);
    if (!new_pass_copy) {
        fprintf(stderr, "passwd: out of memory\n");
        ulckpwdf();
        return 1;
    }

    char *confirm_pass = smallclueGetPass("Retype new password: ");
    if (!confirm_pass || strcmp(new_pass_copy, confirm_pass) != 0) {
        fprintf(stderr, "passwd: passwords do not match\n");
        if (confirm_pass) {
            smallclueSecureMemzero(confirm_pass, strlen(confirm_pass) + 1);
            free(confirm_pass);
        }
        smallclueSecureMemzero(new_pass_copy, strlen(new_pass_copy) + 1);
        free(new_pass_copy);
        ulckpwdf();
        return 1;
    }
    if (confirm_pass) {
        smallclueSecureMemzero(confirm_pass, strlen(confirm_pass) + 1);
        free(confirm_pass);
    }

    // Generate salt
    char salt[64];
    const char *salt_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./";
    unsigned char random_bytes[16];
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        size_t n = fread(random_bytes, 1, sizeof(random_bytes), f);
        fclose(f);
        if (n != sizeof(random_bytes)) {
            fprintf(stderr, "passwd: failed to read random source\n");
            smallclueSecureMemzero(new_pass_copy, strlen(new_pass_copy) + 1);
            free(new_pass_copy);
            ulckpwdf();
            return 1;
        }
    } else {
        fprintf(stderr, "passwd: cannot open /dev/urandom\n");
        smallclueSecureMemzero(new_pass_copy, strlen(new_pass_copy) + 1);
        free(new_pass_copy);
        ulckpwdf();
        return 1;
    }

    // SHA-512 salt format: $6$salt$
#if defined(PSCAL_TARGET_IOS)
    snprintf(salt, sizeof(salt), "$6$rounds=%d$", SMALLCLUE_SHADOW_ROUNDS);
    int salt_idx = (int) strlen(salt);
    for (int i = 0; i < 16 && salt_idx < (int) sizeof(salt) - 1; ++i) {
        salt[salt_idx++] = salt_chars[random_bytes[i] % 64];
    }
#else
    strcpy(salt, "$6$");
    int salt_idx = 3;
    for (int i = 0; i < 16 && salt_idx < 19; ++i) {
        salt[salt_idx++] = salt_chars[random_bytes[i] % 64];
    }
#endif
    salt[salt_idx] = '\0';

    hashed = crypt(new_pass_copy, salt);
    smallclueSecureMemzero(new_pass_copy, strlen(new_pass_copy) + 1);
    free(new_pass_copy);

    if (!hashed) {
        fprintf(stderr, "passwd: encryption failed\n");
        ulckpwdf();
        return 1;
    }

passwd_write:;
    // Update shadow file
    FILE *fp = fopen("/etc/shadow", "r");
    if (!fp) {
        perror("passwd: /etc/shadow");
        ulckpwdf();
        return 1;
    }

    /* Sentinel: Fix TOCTOU race condition by using O_EXCL and 0600 at creation. */
    unlink("/etc/shadow.tmp");
#if defined(PSCAL_TARGET_IOS)
    /* A descriptor from open is the task's, and fdopen wants the host's: the stream is opened by
     * name. Only root may make a file in /etc here, so no one else can have made this one. */
    mode_t old_mask = umask(077);
    FILE *out_fp = fopen("/etc/shadow.tmp", "w");
    umask(old_mask);
    if (!out_fp) {
        perror("passwd: /etc/shadow.tmp");
        fclose(fp);
        ulckpwdf();
        return 1;
    }
    (void) chmod("/etc/shadow.tmp", 0640);
#else
    int fd = open("/etc/shadow.tmp", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        perror("passwd: /etc/shadow.tmp");
        fclose(fp);
        ulckpwdf();
        return 1;
    }

    FILE *out_fp = fdopen(fd, "w");
    if (!out_fp) {
        perror("passwd: fdopen");
        close(fd);
        fclose(fp);
        unlink("/etc/shadow.tmp");
        ulckpwdf();
        return 1;
    }

    /* The new file is the old one's in everything but this account's hash:
     * same mode, same owner (Debian's is root:shadow 0640, and a 0600 copy
     * locks out everything that reads it as group shadow). */
    struct stat shadow_st;
    if (fstat(fileno(fp), &shadow_st) == 0) {
        (void) fchmod(fd, shadow_st.st_mode & 07777);
        (void) fchown(fd, shadow_st.st_uid, shadow_st.st_gid);
    }
#endif

    /* Line by line, and only this account's second and third fields change:
     * every other line, and this one's ageing fields, go through as they are.
     * (fgetspent/putspent would rewrite each of them from a struct, and are
     * not everywhere this runs.) */
    char line[4096];
    size_t name_len = strlen(username);
    long today = (long) (time(NULL) / (24 * 3600));
    int found = 0;
    int failed = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            fprintf(stderr, "passwd: a line of /etc/shadow is too long; nothing changed\n");
            failed = 1;
            break;
        }
        if (strncmp(line, username, name_len) == 0 && line[name_len] == ':') {
            char *hash_end = strchr(line + name_len + 1, ':');
            char *rest = hash_end != NULL ? strchr(hash_end + 1, ':') : NULL;
            found = 1;
            if (fprintf(out_fp, "%s:%s:%ld%s", username, hashed, today,
                        rest != NULL ? rest : "\n") < 0)
                failed = 1;
        } else if (fputs(line, out_fp) == EOF) {
            failed = 1;
        }
        if (failed) {
            fprintf(stderr, "passwd: error writing to temporary file\n");
            break;
        }
    }
    if (!failed && ferror(fp)) {
        fprintf(stderr, "passwd: error reading /etc/shadow\n");
        failed = 1;
    }

    fclose(fp);
    if (fclose(out_fp) != 0 && !failed) {
        fprintf(stderr, "passwd: error writing to temporary file\n");
        failed = 1;
    }
    if (failed) {
        unlink("/etc/shadow.tmp");
        ulckpwdf();
        return 1;
    }

    if (!found) {
        fprintf(stderr, "passwd: user '%s' not found during update\n", username);
        unlink("/etc/shadow.tmp");
        ulckpwdf();
        return 1;
    }

    if (rename("/etc/shadow.tmp", "/etc/shadow") != 0) {
        perror("passwd: rename");
        unlink("/etc/shadow.tmp");
        ulckpwdf();
        return 1;
    }

    ulckpwdf();
    printf("passwd: password updated successfully\n");
#if defined(PSCAL_TARGET_IOS)
    if (!delete_password)
        printf("passwd: if it is forgotten, delete etc/shadow from the Files app (On My iPad, PSCAL);\n"
               "passwd: the next launch puts it back with no passwords set\n");
#endif
    return 0;
#else
    (void)argc;
    (void)argv;
    fprintf(stderr, "passwd: not supported on this platform\n");
    return 1;
#endif
}

static int smallclueHistoryCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    const char *home = getenv("HOME");
    if (!home) {
        fprintf(stderr, "history: HOME not set\n");
        return 1;
    }
    char path[PATH_MAX];
    int w = snprintf(path, sizeof(path), "%s/.sh_history", home);
    if (w < 0 || (size_t)w >= sizeof(path)) {
        fprintf(stderr, "history: path too long\n");
        return 1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return 0;
    }
    char *line = NULL;
    size_t cap = 0;
    int index = 1;
    while (true) {
        int read_err = 0;
        ssize_t len = smallclueGetlineStream(&line, &cap, fp, &read_err);
        if (len < 0) {
            break;
        }
        printf("%5d  %s", index++, line);
        if (len > 0 && line[len-1] != '\n') {
            putchar('\n');
        }
    }
    free(line);
    fclose(fp);
    return 0;
}

// Whether an applet's backing runtime is actually in this build. See the
// `available` field in smallclue.h.
//
// Both of these are fronts for the PSCAL app runtime, and a build without it
// links the no-op stubs near the top of this file rather than failing to
// link -- so the failure is not a missing symbol, it is an applet that
// appears to work and does nothing. AOK-Workstation is such a build: `script`
// reported success and captured no output, and `vproc-test` could only say
// it was for iOS builds, while both sat in the applet list looking real.
static bool smallclueScriptAvailable(void) {
#if defined(PSCAL_TARGET_IOS)
    return &PSCALRuntimeBeginScriptCapture != NULL;
#else
    return false;
#endif
}

// passwd is a third case: not a runtime that may be absent, but a body
// compiled only under __linux__ -- and native programs are host code, so on
// the app builds that is never true no matter that the GUEST is Linux. It
// needs lckpwdf/ulckpwdf and a crypt(3) that speaks $6$, none of which Darwin
// has; until one of those is supplied it can only decline.
static bool smallcluePasswdAvailable(void) {
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_SHADOW_AUTH)
    return true;
#else
    return false;
#endif
}

static bool smallclueVprocTestAvailable(void) {
#if defined(PSCAL_TARGET_IOS)
    return true;
#else
    return false;
#endif
}

static const SmallclueApplet kSmallclueApplets[] = {
    {"[", smallclueBracketCommand, "Evaluate expressions"},
    {"basename", smallclueBasenameCommand, "Strip directory prefix"},
    {"cal", smallclueCalCommand, "Show a simple calendar"},
    {"cat", smallclueCatCommand, "Concatenate files"},
    {"chmod", smallclueChmodCommand, "Change file mode bits"},
    {"chown", smallclueChownCommand, "Change file owner and group"},
    {"chgrp", smallclueChgrpCommand, "Change file group ownership"},
    {"chroot", smallclueChrootCommand, "Run a command with a new root directory"},
    {"clear", smallclueClearCommand, "Clear the terminal"},
    {"cls", smallclueClearCommand, "Clear the terminal"},
    {"cp", smallclueCpCommand, "Copy files and directories"},
    {"rsync", smallclueRsyncCommand, "Synchronize files and directories"},
    {"curl", smallclueCurlCommand, "Transfer data from URLs"},
    {"cut", smallclueCutCommand, "Extract fields from lines"},
    {"date", smallclueDateCommand, "Print or set the date and time"},
    {"dd", smallclueDdCommand, "Convert and copy a file block by block"},
    {"diff", smallclueDiffCommand, "Compare files line by line"},
    {"cmp", smallclueCmpCommand, "Compare two files byte by byte"},
    {"dirname", smallclueDirnameCommand, "Strip last path component"},
    {"du", smallclueDuCommand, "Summarize disk usage"},
#if defined(SMALLCLUE_WITH_DVTM)
    {"dvtm", smallclueDvtmCommand, "Dynamic virtual terminal manager"},
#endif
    {"echo", smallclueEchoCommand, "Print arguments"},
    {"micro", smallclueMicroCommand, "Micro text editor"},
    {"nextvi", smallclueEditorCommand, "Nextvi text editor"},
    {"env", smallclueEnvCommand, "Display or update environment"},
    {"expr", smallclueExprCommand, "Evaluate expressions"},
    {"false", smallclueFalseCommand, "Do nothing, unsuccessfully"},
    {"file", smallclueFileCommand, "Identify file types"},
    {"find", smallclueFindCommand, "Search for files"},
    {"grep", smallclueGrepCommand, "Print lines that match patterns"},
    {"free", smallclueFreeCommand, "Display amount of free and used memory"},
    {"who", smallclueWhoCommand, "Show who is logged in"},
    {"users", smallclueUsersCommand, "Print the names of users logged in"},
    {"w", smallclueWCommand, "Show who is logged in and what they are doing"},
    {"last", smallclueLastCommand, "Show the logins and reboots in /var/log/wtmp"},
    {"finger", smallclueFingerCommand, "Show who a user is and whether they are on"},
    {"git", smallclueGitCommand, "Git plumbing and porcelain"},
    {"gzip", smallclueGzipCommand, "Compress files"},
    {"gunzip", smallclueGunzipCommand, "Decompress files"},
    {"zcat", smallclueZcatCommand, "Decompress files to standard output"},
    {"head", smallclueHeadCommand, "Print the first part of files"},
    {"history", smallclueHistoryCommand, "Show command history"},
    {"id", smallclueIdCommand, "Print user identity information"},
#if SMALLCLUE_HAS_IFADDRS
    {"ipaddr", smallclueIpAddrCommand, "Show interface IP addresses"},
#endif
    {"halt", smallclueHaltCommand, "Halt the system"},
    {"host", smallclueHostCommand, "DNS lookup utility"},
    {"hostname", smallclueHostnameCommand, "Show or set system hostname"},
    {"init", smallclueInitCommand, "System initialization"},
    {"kill", smallclueKillCommand, "Send signals to processes"},
    {"less", smallcluePagerCommand, "Paginate file contents"},
    {"ln", smallclueLnCommand, "Create links"},
    {"login", smallclueLoginCommand, "Begin a session on the system"},
    {"ls", smallclueLsCommand, "List directory contents"},
    {"md", smallclueMarkdownCommand, "Read Markdown documents"},
    {"mdev", smallclueMdevCommand, "Device manager"},
    {"mkdir", smallclueMkdirCommand, "Create directories"},
    {"mkfifo", smallclueMkfifoCommand, "Create named pipes"},
    {"mknod", smallclueMknodCommand, "Create special files"},
    {"mount", smallclueMountCommand, "Mount filesystems"},
    {"umount", smallclueUmountCommand, "Unmount filesystems"},
    {"more", smallcluePagerCommand, "Paginate file contents"},
    {"mv", smallclueMvCommand, "Move or rename files"},
    {"install", smallclueInstallCommand, "Copy files and set attributes (or create directories)"},
    {"base64", smallclueBase64Command, "Base64 encode or decode"},
    {"md5sum", smallclueMd5sumCommand, "Compute or check MD5 digests"},
    {"sha1sum", smallclueSha1sumCommand, "Compute or check SHA-1 digests"},
    {"sha256sum", smallclueSha256sumCommand, "Compute or check SHA-256 digests"},
    {"od", smallclueOdCommand, "Dump files in octal/hex/decimal/character format"},
    {"seq", smallclueSeqCommand, "Print a sequence of numbers"},
    {"nl", smallclueNlCommand, "Number lines of files"},
    {"arch", smallclueArchCommand, "Print the machine's architecture"},
    {"cksum", smallclueCksumCommand, "Checksum and count the bytes of files"},
    {"column", smallclueColumnCommand, "Format a list in columns, or a table"},
    {"expand", smallclueExpandCommand, "Convert tabs to spaces"},
    {"factor", smallclueFactorCommand, "Print the prime factors of numbers"},
    {"groups", smallclueGroupsCommand, "Print the groups a user is in"},
    {"hd", smallclueHexdumpCommand, "Display a file in hexadecimal and ASCII, as hexdump -C"},
    {"hexdump", smallclueHexdumpCommand, "Display a file in hexadecimal, octal, decimal or ASCII"},
    {"join", smallclueJoinCommand, "Join the lines of two sorted files on a field"},
    {"mktemp", smallclueMktempCommand, "Create a temporary file or directory"},
    {"nice", smallclueNiceCommand, "Run a command with another scheduling priority"},
    {"nproc", smallclueNprocCommand, "Print the number of processors"},
    {"sha224sum", smallclueSha224sumCommand, "Compute or check SHA-224 digests"},
    {"sha384sum", smallclueSha384sumCommand, "Compute or check SHA-384 digests"},
    {"sha512sum", smallclueSha512sumCommand, "Compute or check SHA-512 digests"},
    {"shuf", smallclueShufCommand, "Shuffle lines"},
    {"strings", smallclueStringsCommand, "Print the printable characters in files"},
    {"sync", smallclueSyncCommand, "Write what is buffered to the disk"},
    {"truncate", smallclueTruncateCommand, "Shrink or extend files to a size"},
    {"tsort", smallclueTsortCommand, "Sort what has to come before what"},
    {"unexpand", smallclueUnexpandCommand, "Convert spaces to tabs"},
    {"uuidgen", smallclueUuidgenCommand, "Print a new UUID"},
    {"xxd", smallclueXxdCommand, "Make a hex dump, or turn one back"},
    {"tac", smallclueTacCommand, "Concatenate and print files in reverse"},
    {"rev", smallclueRevCommand, "Reverse the characters of each line"},
    {"fold", smallclueFoldCommand, "Wrap each line to a given width"},
    {"paste", smallcluePasteCommand, "Merge lines of files"},
    {"split", smallclueSplitCommand, "Split a file into pieces"},
    {"fmt", smallclueFmtCommand, "Reflow text into filled paragraphs"},
    {"comm", smallclueCommCommand, "Compare two sorted files line by line"},
    {"awk", smallclueAwkCommand, "Pattern scanning and processing language"},
    {"nslookup", smallclueNslookupCommand, "DNS lookup utility"},
    {"no", smallclueNoCommand, "Repeatedly print strings (exit 1)"},
    {"nohup", smallclueNohupCommand, "Run a command immune to hangups"},
    {"passwd", smallcluePasswdCommand, "Change user password", smallcluePasswdAvailable},
    {"patch", smallcluePatchCommand, "Apply a unified diff to files"},
    {"printenv", smallcluePrintenvCommand, "Print all or part of the environment"},
    {"printf", smallcluePrintfCommand, "Format and print data"},
    {"pbcopy", smallcluePbcopyCommand, "Copy stdin to the system clipboard"},
    {"pbpaste", smallcluePbpasteCommand, "Paste the system clipboard to stdout"},
    {"ping", smallcluePingCommand, "ICMP echo utility"},
    {"poweroff", smallclueHaltCommand, "Power off the system"},
    {"ps", smallcluePsCommand, "Show simple process information"},
    {"pwd", smallcluePwdCommand, "Print working directory"},
    {"reboot", smallclueHaltCommand, "Reboot the system"},
    {"reset", smallclueResetCommand, "Restore the terminal to a sane state"},
    {"resize", smallclueResizeCommand, "Synchronize terminal rows/columns"},
    {"readlink", smallclueReadlinkCommand, "Print resolved symbolic links or canonical paths"},
    {"realpath", smallclueRealpathCommand, "Print the canonicalized absolute path"},
    {"rm", smallclueRmCommand, "Remove files"},
    {"rmdir", smallclueRmdirCommand, "Remove empty directories"},
    {"runit", smallclueRunitCommand, "System service supervisor"},
    {"sed", smallclueSedCommand, "Stream editor"},
    {"sleep", smallclueSleepCommand, "Delay for a number of seconds"},
    {"sort", smallclueSortCommand, "Sort lines of text"},
    {"stat", smallclueStatCommand, "Display file status"},
    {"stty", smallclueSttyCommand, "Print or change terminal settings"},
#if defined(SMALLCLUE_WITH_EXSH)
    {"exsh", smallclueShCommand, "Run the PSCAL shell front end"},
    {"sh", smallclueShCommand, "Run the PSCAL shell front end"},
#if defined(PSCAL_TARGET_IOS)
    {"bash", smallclueShCommand, "Run the PSCAL shell front end"},
#endif
#elif defined(SMALLCLUE_WITH_SH)
    {"ash", smallclueNativeShCommand, "POSIX shell (BusyBox-ash compatible)"},
    {"sh", smallclueNativeShCommand, "POSIX shell (BusyBox-ash compatible)"},
#endif
    {"scp", smallclueScpCommand, "Securely copy files over SSH"},
    {"sftp", smallclueSftpCommand, "Interactive SFTP client"},
    {"script", smallclueScriptCommand, "Record terminal output to a file", smallclueScriptAvailable},
    {"ssh", smallclueSshCommand, "OpenSSH client"},
    {"ssh-keygen", smallclueSshKeygenCommand, "Generate SSH key pairs"},
    {"ssh-copy-id", smallclueSshCopyIdCommand, "Install SSH public keys on a remote host"},
    {"su", smallclueSuCommand, "Change user ID or become superuser"},
    {"sudo", smallclueSudoCommand, "Execute a command as another user"},
    {"tail", smallclueTailCommand, "Print the last part of files"},
    {"tar", smallclueTarCommand, "Create, extract, or list tar archives"},
    {"tee", smallclueTeeCommand, "Copy stdin to files and stdout"},
    {"telnet", smallclueTelnetCommand, "Simple TCP telnet client"},
    {"test", smallclueTestCommand, "Evaluate expressions"},
    {"time", smallclueTimeCommand, "Measure command runtime"},
    {"tset", smallclueTsetCommand, "Initialize terminal settings"},
    {"touch", smallclueTouchCommand, "Update file timestamps"},
    {"timeout", smallclueTimeoutCommand, "Run a command with a time limit"},
    {"tty", smallclueTtyCommand, "Print terminal name"},
    {"traceroute", smallclueTracerouteCommand, "Trace network path to a host"},
    {"tput", smallclueTputCommand, "Print terminal capabilities from terminfo"},
    {"tr", smallclueTrCommand, "Translate or delete characters"},
    {"true", smallclueTrueCommand, "Do nothing, successfully"},
    {"sv", smallclueSvCommand, "Control services supervised by runit"},
    {"sum", smallclueSumCommand, "Checksum (BSD/SysV)"},
    {"type", smallclueTypeCommand, "Describe command names"},
    {"uname", smallclueUnameCommand, "Show system information"},
    {"uniq", smallclueUniqCommand, "Report or omit repeated lines"},
    {"uptime", smallclueUptimeCommand, "Show app uptime (use -s for system uptime)"},
    {"version", smallclueVersionCommand, "Show app version"},
    {"vproc-test", smallclueVprocTestCommand, "Run vproc/terminal diagnostics", smallclueVprocTestAvailable},
    {"watch", smallclueWatchCommand, "Periodically run a command"},
    {"vi", smallclueEditorCommand, "Alias for Nextvi text editor"},
    {"wc", smallclueWcCommand, "Count lines/words/bytes"},
    {"wget", smallclueWgetCommand, "Download files via HTTP(S)"},
    {"which", smallclueWhichCommand, "Locate a command"},
    {"whoami", smallclueWhoamiCommand, "Print effective user name"},
    {"yes", smallclueYesCommand, "Repeatedly print strings"},
    {"xargs", smallclueXargsCommand, "Build and run command lines from input"},
    {"df", smallclueDfCommand, "Report filesystem usage"},
    {"dmesg", smallclueDmesgCommand, "Print the kernel ring buffer"},
    {"ip", smallclueIpCommand, "Show network interfaces, addresses and routes"},
    {"ifconfig", smallclueIfconfigCommand, "Show network interfaces, as net-tools' ifconfig"},
    {"smallclue-help", smallclueHelpCommand, "List available smallclue applets"},
    {"licenses", smallclueLicensesCommand, "View third-party licenses"},

    /* Only these are the app's alone: they drive the PSCAL app's own tabs and
     * Workspace. Every other command is on every platform. */
#if defined(PSCAL_TARGET_IOS)
    {"addt", smallclueAddTabCommand, "Open an additional shell tab"},
    {"tabadd", smallclueAddTabCommand, "Alias for addt: open an additional shell tab"},
    {"tadd", smallclueAddTabCommand, "Alias for addt: open an additional shell tab"},
    {"ws", smallclueWorkspaceCommand, "Open a Workspace applet, or list the ones open"},
    {"explore", smallclueExploreCommand, "Show a program's way from source to running bytecode"},
    {"top", smallclueTopCommand, "Show PSCAL virtual processes"},
#else
    {"top", smallclueTopCommand, "Show running processes (sorted by %CPU)"},
#endif
};

static const SmallclueAppletHelp kSmallclueAppletHelp[] = {
    {"[", "[ expression ]\n"
          "  Alias for test; see 'test' for operators"},
    {"basename", "basename PATH [SUFFIX] | basename -a|-s SUFFIX PATH...\n"
                 "  Strip directory prefix and optional suffix\n"
                 "  -a/--multiple: treat every operand as a PATH (no positional SUFFIX)\n"
                 "  -s/--suffix=SUFFIX: strip SUFFIX from every PATH (implies -a)\n"
                 "  -z/--zero: NUL-terminate output instead of newline"},
    {"cal", "cal [month] [year]\n"
            "  Show a simple calendar"},
    {"cat", "cat [OPTION]... [FILE]...\n"
           "  Concatenate files; GNU coreutils compatible\n"
           "  -A -b -e -E -n -s -t -T -u -v"},
    {"chmod", "chmod [OPTION]... MODE[,MODE]... FILE...\n"
           "  Change file mode bits; GNU chmod compatible\n"
           "  MODE: [ugoa]*([-+=]([rwxXst]*|[ugo]))+ or octal; -c -f -v -R --reference=FILE"},
    {"chown", "chown [-R] [-h] OWNER[:[GROUP]] FILE ...\n"
              "  Change owner (and optionally group) of each FILE\n"
              "  OWNER[:GROUP]: both numeric IDs and names accepted\n"
              "  \"user:\" changes owner only; \":group\" changes group only\n"
              "  -R recursive  -h affect symlinks themselves, not their targets"},
    {"chgrp", "chgrp [-R] [-h] GROUP FILE ...\n"
              "  Change group ownership of each FILE (numeric ID or name)\n"
              "  -R recursive  -h affect symlinks themselves, not their targets"},
    {"chroot", "chroot [-u USER] [-g GROUP] NEWROOT [COMMAND [ARG]...]\n"
               "  Run COMMAND (default: $SHELL or /bin/sh) with NEWROOT as its root\n"
               "  -u drop to USER (numeric ID or name) after chrooting\n"
               "  -g drop to GROUP (numeric ID or name) after chrooting"},
    {"clear", "clear\n"
              "  Clear the terminal"},
    {"cls", "cls\n"
            "  Clear the terminal (alias)"},
    {"cp", "cp [OPTION]... SOURCE... DEST (or -t DIR SOURCE...)\n"
           "  Copy files; GNU cp compatible\n"
           "  -r/-R -a -d -p --preserve -L/-P/-H -f -i -n -u -v -b/--backup -l -s -t -T -x --parents"},
    {"curl", "curl [options] URL...\n"
             "  -o FILE, -O (remote name), -L (follow redirects), -I (head), -i (headers too)\n"
             "  -f / --fail-with-body (error status fails), -s (silent), -S (errors anyway)\n"
             "  -w FORMAT (%{http_code} %{url_effective} %{content_type} %{size_download}\n"
             "  %{time_total} %{num_redirects} %{http_version}), -D FILE (headers)\n"
             "  -X METHOD, -H HEADER, -d DATA (@FILE; --data-raw, --data-binary,\n"
             "                       --data-urlencode), -G\n"
             "  -A AGENT, -e REFERER, -u USER:PASS, -k, --cacert FILE, -m SECS, --connect-timeout SECS\n"
             "  --retry N. Short options bundle (-fsSL). Exit status is curl's code"},
    {"cut", "cut -f LIST [-d DELIM] [-s] [FILE...]\n"
            "       cut -c LIST [FILE...]\n"
            "  -f fields, -c characters/bytes: LIST is N, N-M, N-, or -M,\n"
            "     comma-separated (e.g. 1,3-5)\n"
            "  -d delimiter (default tab)\n"
            "  -s suppress lines with no delimiter (default: print unchanged)"},
    {"date", "date [OPTION]... [+FORMAT]\n"
           "  Print or set the date; GNU date compatible\n"
           "  -d STRING (@N, ISO 8601, relative: '2 days ago', 'next monday'), -f FILE\n"
           "  -I[FMT] -R --rfc-3339=FMT -r FILE -s STRING -u; FORMAT takes %N %:z %-d %^a ..."},
    {"dd", "dd [if=FILE] [of=FILE] [bs=N] [count=N] [skip=N] [seek=N] [conv=notrunc]\n"
           "  Block-copy if= to of= (default stdin to stdout, bs=512)\n"
           "  N accepts k/M/G/b/w size suffixes\n"
           "  skip=N/seek=N: skip N input/output blocks before copying\n"
           "  conv=notrunc: don't truncate an existing output file first\n"
           "  Prints a records-in/records-out/bytes summary to stderr"},
    {"diff", "diff [OPTION]... FILE1 FILE2\n"
           "  Compare files line by line; GNU diff compatible (normal, -c, -u, -e, -n, -y)\n"
           "  -q -s -r -N -x PAT -i -b -w -B -E -Z -I RE -p -t -T --label -a"},
    {"cmp", "cmp [OPTION]... FILE1 [FILE2 [SKIP1 [SKIP2]]]\n"
           "  Compare two files byte by byte; GNU diffutils compatible\n"
           "  -b print differing bytes, -l list all, -s status only,\n"
           "  -i SKIP1[:SKIP2], -n LIMIT"},
    {"dirname", "dirname PATH...\n"
                "  Strip last path component from each PATH, one per line\n"
                "  -z/--zero: NUL-terminate output instead of newline"},
    {"du", "du [OPTION]... [FILE]...\n"
           "  Summarize disk usage; GNU coreutils compatible\n"
           "  -a -s -d N -c -S -l -x -L -b -h --si -k -m -B SIZE -t SIZE --exclude --inodes --time"},
#if defined(SMALLCLUE_WITH_DVTM)
    {"dvtm", "dvtm\n"
             "  Launch dvtm terminal multiplexer"},
#endif
    {"echo", "echo [-neE] [args...]\n"
             "  Print arguments\n"
             "  -n: suppress the trailing newline\n"
             "  -e: interpret backslash escapes (\\n \\t \\\\ \\0NNN \\xHH etc; \\c\n"
             "      stops all further output immediately)\n"
             "  -E: don't interpret backslash escapes (the default)"},
    {"env", "env [OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]\n"
           "  Run COMMAND in a modified environment; GNU coreutils compatible\n"
           "  -i -u NAME -0 -C DIR -S STRING -v, --default-signal/--ignore-signal/--block-signal"},
    {"expr", "expr EXPRESSION\n"
             "  Evaluate an expression: arithmetic (+ - * / %), string\n"
             "  comparison (= != < <= > >=), logical (& |), and string\n"
             "  operators (STR : REGEXP, match, substr, index, length)\n"
             "  Exit status: 0 if result is non-empty and non-zero, 1\n"
             "  if null/zero, 2 on error"},
    {"false", "false\n"
              "  Exit with status 1"},
    {"file", "file FILE...\n"
             "  Identify file types"},
    {"find", "find [-H|-L|-P] [PATH...] [EXPRESSION]\n"
           "  Search for files; GNU findutils compatible\n"
           "  tests: -name -path -regex -type -size -perm -newer -mtime -user -empty ...\n"
           "  actions: -print -print0 -printf -ls -exec CMD {} ; -exec CMD {} + -delete -prune"},
    {"gzip", "gzip [-c] [-k] [-f] [-d] FILE...\n"
             "  -c stdout  -k keep original  -f force overwrite  -d decompress"},
    {"gunzip", "gunzip [-c] [-k] [-f] FILE...\n"
               "  -c stdout  -k keep original  -f force overwrite"},
    {"zcat", "zcat FILE...\n"
             "  Decompress to standard output"},
    {"grep", "grep [OPTION]... PATTERNS [FILE]...\n"
           "  Print lines that match; GNU grep compatible\n"
           "  -E/-F/-G/-P, -e/-f, -i -v -w -x, -c -l -L -m -o -q -s, -b -H -h -n -T -Z\n"
           "  -A/-B/-C/-NUM context, -r/-R with --include/--exclude/--exclude-dir, --color"},
    {"who", "who [-bHmqru] [FILE | am i]\n"
            "  Who is logged in, from /var/run/utmp: name, terminal, login time,\n"
            "  host. -b boot time, -r runlevel, -q names and count, -H header,\n"
            "  -u idle time and pid, -m (or `who am i`) this terminal only"},
    {"users", "users [FILE]\n"
              "  The names of the users logged in, sorted, on one line"},
    {"w", "w [-hsf] [USER]\n"
          "  Uptime and load, then each login: terminal, host, login time, idle,\n"
          "  CPU time on the terminal (JCPU) and of what it is running (PCPU,\n"
          "  WHAT). -h no header, -s short, -f no FROM column. As procps-ng's w"},
    {"last", "last [-axwFR] [-n NUM | -NUM] [-f FILE] [USER | TTY ...]\n"
             "  Logins, logouts and reboots from /var/log/wtmp, newest first. -x\n"
             "  runlevels and shutdowns, -F full times, -R no host, -a host last,\n"
             "  -w full names, -n at most NUM lines. As util-linux's last"},
    {"finger", "finger [-lmps] [LOGIN ...]\n"
               "  With no LOGIN, who is on (-l in full). With one, the account: name,\n"
               "  office, home, shell, logins and idle time, mail, ~/.project and\n"
               "  ~/.plan (-p skips those). -s short. As Debian's bsd-finger"},
    {"free", "free [-b|-k|-m|-g|-h] [--si] [-w] [-l] [-t] [-s N] [-c N]\n"
             "  Memory and swap from /proc/meminfo, as procps-ng 4's free reports\n"
             "  them: used is total - available; buff/cache is buffers + cache"},
    {"git", "git [-C PATH] [--no-pager] [-c key=value] <subcommand> [args]\n"
            "  Supported in this build:\n"
            "  init,\n"
            "  clone (supports --depth N for a shallow clone),\n"
            "  submodule (status, update/init [--recursive] [path...]),\n"
            "  remote,\n"
            "  ls-remote,\n"
            "  fetch,\n"
            "  pull,\n"
            "  merge,\n"
            "  cherry,\n"
            "  cherry-pick,\n"
            "  revert,\n"
            "  rebase,\n"
            "  push,\n"
            "  add,\n"
            "  rm,\n"
            "  mv,\n"
            "  clean,\n"
            "  stash,\n"
            "  commit,\n"
            "  reset,\n"
            "  restore,\n"
            "  checkout,\n"
            "  switch,\n"
            "  config --get,\n"
            "  symbolic-ref,\n"
            "  rev-list,\n"
            "  merge-base,\n"
            "  show-ref,\n"
            "  ls-files,\n"
            "  ls-tree,\n"
            "  cat-file,\n"
            "  rev-parse,\n"
            "  status,\n"
            "  branch,\n"
            "  tag,\n"
            "  diff,\n"
            "  log,\n"
            "  show,\n"
            "  reflog,\n"
            "  blame,\n"
            "  describe"},
    {"halt", "halt|poweroff|reboot [-dfhHinpw]\n"
#if defined(PSCAL_TARGET_IOS)
             "  End this tab, as exit does: the app can't halt its device\n"
#else
             "  Ask init to halt, power off or reboot (SIGUSR1, SIGUSR2, SIGTERM)\n"
#endif
             "  -w only writes the record, which here is nothing, and halts nothing"},
    {"head", "head [-c [-]NUM | -n [-]NUM] [-q|-v] [-z] [FILE...]\n"
           "  Print the first 10 lines (or NUM lines/bytes) of each FILE\n"
           "  -c NUM bytes; -n NUM lines; a leading '-': all but the last NUM\n"
           "  -q never / -v always print file-name headers; -z NUL-terminated lines\n"
           "  NUM suffixes: b 512, kB 1000, K 1024, MB, M, GB, G, ..."},
    {"history", "history\n"
                "  Show command history"},
    {"id", "id\n"
           "  Show uid/gid info"},
    {"smallclue-help", "smallclue-help [command]\n"
                       "  Without arguments: list all applets\n"
                       "  With a command: show usage if available"},
    {"licenses", "licenses\n"
                 "  Browse PSCAL and third-party licenses; use arrows/enter to view"},
    {"init", "init [--service-mode|-S|--allow-non-pid1]\n"
             "  PID 1: run /etc/rc, reap orphans, and on SIGTERM (reboot), SIGUSR1\n"
             "  (halt) or SIGUSR2 (poweroff) run /etc/rc.shutdown and stop everything\n"
             "  --service-mode allows compatibility startup when PID != 1"},
    {"ifconfig", "ifconfig [-a] [-s] [IFACE]\n"
                 "  Show network interfaces, as net-tools' ifconfig\n"
                 "  -a  include interfaces that are down\n"
                 "  -s  a short list, like netstat -i\n"
                 "  Changes (up, down, addresses, mtu) are refused: the network\n"
                 "  is not configured from here"},
    {"ip", "ip [-4|-6|-0] [-br] [-j [-p]] [-o] OBJECT [COMMAND]\n"
           "  Show network interfaces, addresses and routes, as iproute2's ip\n"
           "  ip address [show [dev] IFNAME] [up]     (a, addr)\n"
           "  ip link [show [dev] IFNAME] [up]\n"
           "  ip route [show] [dev IFNAME] [default]  (r)\n"
           "  ip route get ADDRESS\n"
           "  Changes (link set, address add, route add) are refused: the\n"
           "  network is not configured from here"},
#if SMALLCLUE_HAS_IFADDRS
    {"ipaddr", "ipaddr [-4|-6] [-a]\n"
               "  Show interface IP addresses\n"
               "  ipaddr add|del ADDR/PREFIXLEN dev IFACE\n"
               "  ipaddr flush dev IFACE\n"
               "  ipaddr link set IFACE up|down\n"
               "  ipaddr route add|del DEST/PREFIXLEN|default [via GW] [dev IFACE]\n"
               "  (Linux only, needs CAP_NET_ADMIN; IPv4 only)"},
#endif
    {"kill", "kill [-SIGNAL] PID...\n"
             "  Signals: HUP INT TERM KILL etc."},
    {"less", "less [-FRS] [FILE...]\n"
             "  -R colours and links as they are, -S cut long lines, -F print what fits on the\n"
             "  screen and end; also from $LESS\n"
             "  Pager; navigation: j/k, /, n, g/G, q"},
    {"ln", "ln [OPTION]... [-T] TARGET LINK_NAME | TARGET | TARGET... DIRECTORY |\n"
           "   -t DIRECTORY TARGET...\n"
           "  GNU ln compatible: -s -f -n -T -t -v -i -r -L -P -d/-F, -b,\n"
           "  --backup[=CONTROL], -S SUFFIX; -f replaces atomically"},
    {"login", "login [-p] [-h host] [-f username | username]\n"
              "  Start a login session: authenticate (or -f, root only: already\n"
              "  authenticated), take the account's ids, a clean environment (-p keeps\n"
              "  it), its home directory and its shell as a login shell"},
    {"ls", "ls [OPTION]... [FILE]...\n"
           "  List directory contents; GNU ls compatible\n"
           "  -a -A -l -1 -C -x -m -R -d -F -p -i -s -h --si -t -S -X -v -U -r -c -u\n"
           "  -g -o -G -n -L -H -I/--hide -B -Q -b -N --quoting-style --time-style --color"},
    {"md", "md [-i] [-c] [FILE|URL]\n"
           "  View Markdown/HTML document; press 'o' to open links in-page\n"
           "  -i interactive mode.  Makes ~/Docs browsable\n"
           "  -c output raw markdown (convert if HTML)"},
    {"mdev", "mdev [-s]\n"
             "  Device manager (scan only)"},
    {"mkdir", "mkdir [-pv] [-m MODE] DIR...\n"
              "  -m set the mode of each named directory (octal)\n"
              "  -p create parents as needed\n"
              "  -v verbose"},
    {"mkfifo", "mkfifo [-m MODE] NAME...\n"
               "  Create named pipes. -m sets the mode outright, whatever the file mask;\n"
               "  otherwise it is 0666 less the mask"},
    {"mknod", "mknod [-m mode] NAME TYPE [MAJOR MINOR]\n"
              "  Create special files (b=block, c/u=char, p=fifo)"},
    {"mount", "mount [-p] [-t type] [-o options] [source] dir\n"
              "  Mount filesystems (iOS and Mac app: omit source to open folder picker; -p persists to /etc/fstab)"},
    {"umount", "umount [-p] [-l] [-f] dir\n"
               "  Unmount filesystems (iOS: -p also removes matching /etc/fstab entry)\n"
               "  Linux: -l lazy unmount (MNT_DETACH), -f force (MNT_FORCE)"},
    {"micro", "micro [FILE]\n"
              "  Micro editor"},
    {"more", "more [FILE...]\n"
             "  Pager (alias of less)"},
    {"mv", "mv [OPTION]... SOURCE... DEST (or -t DIR SOURCE...)\n"
           "  Move or rename files; GNU mv compatible\n"
           "  -f -i -n -u -v -b/--backup -S SUFFIX -t DIR -T"},
    {"install", "install [-m MODE] [-o OWNER] [-g GROUP] [-DpTv] SRC... DEST\n"
                "       install -t DIR [options] SRC...\n"
                "       install -d [-m MODE] [-o OWNER] [-g GROUP] DIRECTORY...\n"
                "  Copy SRC to DEST (or each SRC into DEST/ if it's a\n"
                "  directory) and chmod to MODE (default 0755)\n"
                "  -o set the owner, -g set the group (name or numeric id)\n"
                "  -D create DEST's parent directories first\n"
                "  -d create directories instead of copying files\n"
                "  -t copy every SRC into the named directory\n"
                "  -T treat DEST as a normal file, never a directory\n"
                "  -p preserve the source's access and modification times\n"
                "  -v verbose"},
    {"base64", "base64 [-d] [-i] [-w COLS] [FILE]\n"
               "  Encode FILE/stdin to base64 (default), or decode with -d\n"
               "  -i/--ignore-garbage: skip invalid characters when decoding\n"
               "  -w COLS: wrap encoded output at COLS columns (default 76, 0 disables)"},
    {"md5sum", "md5sum [-c] [FILE...]\n"
               "  -c verify against a checksums file (\"HEXDIGEST  path\" per line)"},
    {"sha1sum", "sha1sum [-c] [FILE...]\n"
                "  -c verify against a checksums file"},
    {"sha256sum", "sha256sum [-c] [FILE...]\n"
                  "  -c verify against a checksums file"},
    {"nohup", "nohup COMMAND [ARG...]\n"
              "  Run COMMAND immune to SIGHUP, so it survives the controlling\n"
              "  terminal hanging up. If stdout is a terminal, output is appended\n"
              "  to nohup.out (or $HOME/nohup.out); if stderr is also a terminal,\n"
              "  it goes to the same place."},
    {"nslookup", "nslookup [-v] host [server]\n"
                 "  DNS lookup utility; queries SERVER directly (port 53) if\n"
                 "  given, else uses the system resolver. IP-shaped queries\n"
                 "  auto-detect as PTR/reverse lookups.\n"
                 "  -v prints hosts lookup debugging."},
    {"od", "od [-A d|o|x|n] [-t TYPE] [-c] [-v] [FILE]\n"
           "  Dump FILE/stdin in the given format (default: 2-byte octal words)\n"
           "  -A: address radix (d/o/x) or n for no address column\n"
           "  -t TYPE: x1/x2/x4 (hex), o1/o2/o4 (octal), d1/d2/d4 (signed decimal),\n"
           "           u1/u2/u4 (unsigned decimal), c (character)\n"
           "  -c: shorthand for -t c\n"
           "  -v: accepted for compatibility (repeated lines are never collapsed)"},
    {"seq", "seq [OPTION]... [FIRST [INCREMENT]] LAST\n"
           "  Print a sequence of numbers; GNU coreutils compatible\n"
           "  -f FORMAT, -s STRING, -w; exact decimal stepping"},
    {"nl", "nl [OPTION]... [FILE]...\n"
           "  Number lines; GNU coreutils compatible\n"
           "  -b/-h/-f a|t|n|pBRE, -v N, -i N, -l N, -n ln|rn|rz, -w N, -s STR, -p, -d CC"},
    {"arch", "arch\n"
            "  Print what uname -m prints"},
    {"cksum", "cksum [-a TYPE] [-c] [FILE...]\n"
             "  POSIX's CRC and the number of bytes, or with -a md5, sha1, sha224, sha256,\n"
             "  sha384 or sha512; -c checks a list; GNU coreutils compatible"},
    {"column", "column [-t] [-s SEP] [-o SEP] [-N NAMES] [-R COLUMNS] [-H COLUMNS] [-c WIDTH] [-x] [FILE...]\n"
              "  Fill the width with a list, or with -t line up the fields of each line"},
    {"expand", "expand [-i] [-t N|LIST] [FILE...]\n"
              "  Tabs to spaces; GNU coreutils compatible"},
    {"factor", "factor [-h] [NUMBER...]\n"
              "  Prime factors, for numbers up to 2^64; -h prints powers as p^e"},
    {"groups", "groups [USER...]\n"
              "  Print the names of the groups that you or USER are in"},
    {"hd", "hd [-bcCdoxv] [-e FORMAT] [-f FILE] [-n LENGTH] [-s OFFSET] [FILE...]\n"
          "  hexdump -C: hexadecimal and ASCII side by side"},
    {"hexdump", "hexdump [-bcCdoxv] [-e FORMAT] [-f FILE] [-n LENGTH] [-s OFFSET] [FILE...]\n"
               "  -C: hexadecimal and ASCII side by side\n"
               "  -e: a format of one's own, such as '16/1 \"%02x \" \"\\n\"'"},
    {"join", "join [-1 N] [-2 N] [-j N] [-a N] [-v N] [-e STR] [-o FORMAT] [-t CHAR] [-i] FILE1 FILE2\n"
            "  Join lines with the same field; both files sorted on it; GNU coreutils compatible"},
    {"mktemp", "mktemp [-d] [-u] [-q] [-p DIR] [-t] [--suffix=SUFF] [TEMPLATE]\n"
              "  Create a file (-d: a directory) with a new name and print it;\n"
              "  the last X's of TEMPLATE, three or more, are replaced; GNU coreutils compatible"},
    {"nice", "nice [-n N] [COMMAND [ARG...]]\n"
            "  Add N (default 10) to the niceness and run COMMAND, or print the niceness.\n"
            "  In the PSCAL apps every command runs with the app's own priority"},
    {"nproc", "nproc [--all] [--ignore=N]\n"
             "  Print how many processors there are"},
    {"sha224sum", "sha224sum [-c] [--tag] [FILE...]\n"
                 "  -c verify against a checksums file"},
    {"sha384sum", "sha384sum [-c] [--tag] [FILE...]\n"
                 "  -c verify against a checksums file"},
    {"sha512sum", "sha512sum [-c] [--tag] [FILE...]\n"
                 "  -c verify against a checksums file"},
    {"shuf", "shuf [-n COUNT] [-r] [-e ARG... | -i LO-HI | FILE]\n"
            "  Print lines, arguments or numbers in a random order; GNU coreutils compatible"},
    {"strings", "strings [-n N] [-t o|d|x] [-f] [-e ENCODING] [FILE...]\n"
               "  Print the runs of at least N (default 4) printable characters"},
    {"sync", "sync [-d] [-f] [FILE...]\n"
            "  Write out everything that is still in memory, or only FILE"},
    {"truncate", "truncate -s [+-<>/%]SIZE [-c] [-r FILE] FILE...\n"
                "  Cut files off or extend them with zeros; GNU coreutils compatible"},
    {"tsort", "tsort [FILE]\n"
             "  Print a list in which the first of each pair of words comes before the second"},
    {"unexpand", "unexpand [-a] [-t N|LIST] [FILE...]\n"
                "  Spaces at the start of lines, or with -a all, to tabs; GNU coreutils compatible"},
    {"uuidgen", "uuidgen [-r]\n"
               "  Print a new random UUID"},
    {"xxd", "xxd [-abdeipru] [-c COLS] [-g BYTES] [-l LEN] [-s SEEK] [INFILE [OUTFILE]]\n"
           "  Hex dump; -p plain, -i as C, -b binary digits, -r back to bytes"},
    {"tac", "tac [FILE...]\n"
            "  Concatenate and print FILE/stdin with lines in reverse order"},
    {"rev", "rev [FILE...]\n"
            "  Reverse the characters of each line of FILE/stdin"},
    {"fold", "fold [-w WIDTH] [-s] [FILE...]\n"
             "  Wrap each line to WIDTH characters (default 80);\n"
             "  -s breaks at the last whitespace before the width"},
    {"paste", "paste [-d LIST] [-s] [FILE...]\n"
              "  Merge corresponding lines of FILE/stdin side by side\n"
              "  (default delimiter: tab, cycles through -d LIST's chars);\n"
              "  -s: join each file's own lines serially instead"},
    {"split", "split [-l LINES | -b BYTES] [FILE [PREFIX]]\n"
              "  Split FILE/stdin into PREFIXaa, PREFIXab, ... (default\n"
              "  PREFIX: x); -l 1000 lines/chunk by default, or -b BYTES"},
    {"fmt", "fmt [-w WIDTH] [FILE...]\n"
            "  Reflow text into filled paragraphs (default width 75);\n"
            "  blank lines are paragraph breaks"},
    {"comm", "comm [-1] [-2] [-3] FILE1 FILE2\n"
             "  Compare two SORTED files; 3 columns by default (unique to\n"
             "  FILE1, unique to FILE2, common); -N suppresses column N"},
    {"awk", "awk [-F sep] [-v var=val] [-f progfile | -e prog | 'prog'] [file ...]\n"
            "  Pattern scanning/processing: BEGIN/END, patterns+actions,\n"
            "  fields/arrays/functions/getline/printf (BusyBox awk feature set)"},
    {"nextvi", "nextvi [FILE]\n"
               "  Full-screen text editor"},
    {"passwd", "passwd [username]\n"
               "  Change user password"},
    {"patch", "patch [-p N] [-i PATCHFILE] [FILE]\n"
              "  Apply a unified diff (from stdin, or -i PATCHFILE)\n"
              "  -p N strip N leading path components (default 1)\n"
              "  FILE overrides the target path for a single-file patch\n"
              "  Context-diff/plain-diff formats are not supported, only unified"},
    {"printenv", "printenv [-0] [VARIABLE]...\n"
                 "  Print the environment, or each VARIABLE's value (exit 1 if one is unset)"},
    {"printf", "printf FORMAT [ARGUMENT...]\n"
               "  Format and print ARGUMENTs per FORMAT (like the shell builtin)\n"
               "  Conversions: %d %i %o %u %x %X %e %f %g %c %s %b %%\n"
               "  FORMAT escapes: \\n \\t \\r \\a \\b \\f \\v \\\\\n"
               "  If more ARGUMENTs remain than FORMAT consumes, FORMAT is reused"},
    {"host", "host [-4|-6] [-v] [-t TYPE] host [server]\n"
             "  -4 IPv4 only\n"
             "  -6 IPv6 only\n"
             "  -t A|AAAA select record type\n"
             "  -v verbose (hosts debug)\n"
             "  IP-shaped queries auto-detect as PTR/reverse lookups\n"
             "Server override is ignored."},
    {"hostname", "hostname [NAME]\n"
                 "  Show system hostname, or set it to NAME (requires CAP_SYS_ADMIN)"},
    {"pbcopy", "pbcopy\n"
               "  Copy stdin to system clipboard"},
    {"pbpaste", "pbpaste\n"
                "  Paste system clipboard to stdout"},
    {"ping", "ping [-46nqD] [-c COUNT] [-W SECS] [-w SECS] [-i SECS] [-s SIZE]\n"
             "     [-t TTL] [-I ADDRESS] HOST\n"
             "  ICMP echo ping (IPv4 and IPv6), with Linux ping's options:\n"
             "  -c COUNT  stop after COUNT echoes (default 4)\n"
             "  -W SECS   wait this long for each reply (default 3)\n"
             "  -w SECS   stop after this long, whatever the count\n"
             "  -i SECS   pause between echoes (default 1)\n"
             "  -s SIZE   data bytes in each echo (default 56)\n"
             "  -t TTL    time to live (over 255: a reply timeout in ms)\n"
             "  -q        only the summary;  -D  a timestamp on each line"},
    {"poweroff", "poweroff [-f]\n"
#if defined(PSCAL_TARGET_IOS)
             "  End this tab, as exit does: the app can't power off its device"},
#else
             "  Power off the system"},
#endif
    {"ps", "ps [OPTION]...\n"
           "  The processes on this terminal, or those asked for, with procps's\n"
           "  options: `ps aux`, `ps -ef`, `ps -C NAME -o pid=`, `ps --sort -rss`,\n"
           "  `ps axf`. `ps --help` lists them.\n"
           "  -e: all; a: also other users'; x: also without a terminal\n"
           "  -p PID, --ppid PID, -C NAME, -u USER, -t TTY: only those\n"
           "  -f, -l, -j, u, l, j, v, s: layouts; -o COLUMN[=HEADER],...: your own\n"
           "  --sort [+|-]COLUMN; f, --forest: a tree; -L, -T: threads"},
    {"pwd", "pwd\n"
            "  Print working directory"},
    {"reboot", "reboot [-f]\n"
#if defined(PSCAL_TARGET_IOS)
             "  End this tab, as exit does: the app can't reboot its device"},
#else
             "  Reboot the system"},
#endif
    {"reset", "reset\n"
              "  stty sane, then the terminal's reset strings and a visible cursor"},
    {"resize", "resize [COLUMNS ROWS]\n"
               "  Report or set terminal size"},
    {"readlink", "readlink [-f|-e|-m] [-nqsvz] PATH...\n"
                 "  No flag: print the immediate symlink target\n"
                 "  -f canonicalize (resolve all symlinks + ./..); -e requires\n"
                 "  every component to exist; -m allows a missing final component\n"
                 "  -n suppress trailing newline"},
    {"realpath", "realpath [-e|-m] PATH...\n"
                 "  Print the canonicalized absolute path\n"
                 "  -e require full existence  -m allow a missing final component (default)"},
    {"rm", "rm [-f] [-i|-I] [-r|-R] [-d] [-v] [--interactive[=WHEN]] [--one-file-system]\n"
           "   [--[no-]preserve-root] FILE...\n"
           "  GNU rm compatible: prompts, refusals, messages and status as GNU"},
    {"rmdir", "rmdir [OPTION]... DIRECTORY...\n"
           "  Remove empty directories; GNU coreutils compatible\n"
           "  -p, -v, --ignore-fail-on-non-empty"},
    {"rsync", "rsync [options] <source>... <destination>\n"
              "  Synchronize files and directories (OpenRsync-compatible applet)\n"
              "  Common: -a -v -z -r --delete --exclude PATTERN --include PATTERN\n"
              "  Remote paths use host:path syntax over SSH"},
    {"runit", "runit [DIR]\n"
             "  Supervise DIR/<name>/run (default /etc/service): start each, restart\n"
             "  one that dies (with a backoff), honour DIR/<name>/down. State in\n"
             "  /run/service/<name>/. Control it with sv"},
    {"sed", "sed [-nEsuz] [-i[SUFFIX]] [-l N] [-e SCRIPT]... [-f FILE]... [SCRIPT] [FILE...]\n"
            "  POSIX sed with GNU's extensions: {} = a b c d D F g G h H i l n N p P\n"
            "  q Q r R s t T w W x y z : #; addresses N, $, /re/I, first~step,\n"
            "  addr,+N, addr,~N, 0,/re/ and !; s flags g p N w i m and \\U \\L \\u \\l \\E.\n"
            "  -n quiet, -E/-r extended regexes, -i[SUFFIX] edit in place (mode and\n"
            "  owner kept), -s separate files, -z NUL-separated lines, -u unbuffered"},
    {"sleep", "sleep SECONDS\n"
              "  Pause execution"},
    {"sort", "sort [-bdfghiMnRrV] [-k KEYDEF]... [-t SEP] [-o FILE] [-u] [-s] [-m] [-c|-C] [-z] [FILE...]\n"
           "  Sort lines; GNU sort compatible (byte order)\n"
           "  -k F[.C][OPTS][,F[.C][OPTS]] keys; -n numeric, -g general, -h human (2K 1G),\n"
           "  -M month, -V version, -R random; -o FILE output; -m merge sorted files"},
    {"stat", "stat [OPTION]... FILE...\n"
           "  Display file or file system status; GNU coreutils compatible\n"
           "  -c FORMAT, --printf=FORMAT, -L, -f, -t"},
    {"stty", "stty [-F DEVICE] [-a|-g] [SETTING]...\n"
             "  Print or change terminal settings, compatible with GNU stty: every\n"
             "  mode, raw/cooked/sane/cbreak and the other combinations, control\n"
             "  characters, min/time, speed, rows/cols/size, and -g save/restore"},
#if defined(SMALLCLUE_WITH_EXSH)
    {"exsh", "exsh\n"
             "  Launch PSCAL shell front end"},
    {"sh", "sh\n"
           "  Launch PSCAL shell front end"},
#if defined(PSCAL_TARGET_IOS)
    {"bash", "bash\n"
             "  Launch PSCAL shell front end"},
#endif
#elif defined(SMALLCLUE_WITH_SH)
    {"sh", "sh [-eiuxvnfCam] [-c command | script | -s] [args]\n"
           "  POSIX shell (BusyBox-ash compatible): pipelines, functions,\n"
           "  expansions, job control, interactive line editing"},
    {"ash", "ash [-eiuxvnfCam] [-c command | script | -s] [args]\n"
            "  Alias for sh"},
#endif
    {"scp", "scp [-P PORT] SRC... DEST\n"
            "  Uses OpenSSH scp"},
    {"sftp", "sftp [-P PORT] [USER@]HOST\n"
             "  Interactive SFTP client"},
    {"script", "script [-a] [-e] [FILE]\n"
               "  Record terminal output to FILE (default: typescript)\n"
               "  -a append to FILE\n"
               "  -e stop active capture"},
    {"ssh", "ssh [-p PORT] [USER@]HOST [command]\n"
            "  OpenSSH client"},
    {"ssh-keygen", "ssh-keygen [-t TYPE] [-f FILE] [-C COMMENT]\n"
                   "  Generate SSH key pairs"},
    {"ssh-copy-id", "ssh-copy-id [-f] [-n] [-s] [-i [IDENTITY_FILE]] [USER@]HOST\n"
                    "  Install local public key(s) to remote authorized_keys"},
    {"su", "su [-lmp] [-c command] [-s shell] [-g group] [-] [user [argument ...]]\n"
           "  Change user ID or become superuser"},
    {"sudo", "sudo command [args...]\n"
             "  Execute a command as another user"},
    {"tail", "tail [-c [+]NUM | -n [+]NUM] [-f|-F] [-q|-v] [-z] [-s SECS] [--pid=PID] [FILE...]\n"
           "  Print the last 10 lines (or NUM lines/bytes) of each FILE\n"
           "  +NUM: start at line/byte NUM instead\n"
           "  -f follow appended data; -F follow by name and retry (log rotation)\n"
           "  -q never / -v always print file-name headers; -z NUL-terminated lines"},
    {"tar", "tar -c|-x|-t -f archive [-v] [-z] [-C dir] [file...]\n"
            "  -c create  -x extract  -t list\n"
            "  -f archive path (or - for stdin/stdout)\n"
            "  -v verbose  -z gzip (also auto-detected on read)\n"
            "  -C dir  chdir before create, or extract-destination dir\n"
            "  Bundled form also accepted: tar xzf archive.tar.gz"},
    {"tee", "tee [-a] FILE...\n"
            "  -a append"},
    {"telnet", "telnet [-p PORT] HOST\n"
               "  Connect to HOST over TCP (default port 23) and relay stdin/stdout;\n"
               "  handles IAC option negotiation (declines every DO/WILL request)\n"
               "  and subnegotiation blocks -- no actual options are supported"},
    {"traceroute", "traceroute HOST [PORT]\n"
                   "  Trace network path using the system traceroute command"},
    {"test", "test EXPRESSION\n"
             "  File: -f -d -e -r -w -x -s -L/-h\n"
             "  File compare: -nt -ot -ef\n"
             "  String: = != -z -n; Int: -eq -ne -lt -le -gt -ge\n"
             "  Combine: ! (not), -a (and), -o (or) -- -a binds tighter than -o"},
    {"time", "time command [args...]\n"
             "  Run a smallclue applet and print real/user/sys timing"},
    {"tset", "tset [-IQqs] [-e CH] [-i CH] [-k CH] [-r] [TERM]\n"
             "  Set TERM and initialize terminal\n"
             "  -s emit shell commands\n"
             "  -r report terminal type\n"
             "  -Q quiet, -I skip init\n"
             "  -e/-i/-k set erase/intr/kill chars"},
    {"touch", "touch [OPTION]... FILE...\n"
           "  Change file timestamps; GNU coreutils compatible\n"
           "  -a -m --time, -c, -h, -d DATE, -r FILE, -t [[CC]YY]MMDDhhmm[.ss]"},
    {"timeout", "timeout [-fpv] [-s SIGNAL] [-k DURATION] DURATION COMMAND [ARG...]\n"
                "  Run COMMAND, terminating it if it's still running after DURATION\n"
                "  DURATION accepts an optional s/m/h/d suffix (default seconds)\n"
                "  -s, --signal SIGNAL: signal to send on timeout (default TERM)\n"
                "  -k, --kill-after DURATION: send KILL after this additional time if still alive\n"
                "  -p, --preserve-status: exit with COMMAND's own status instead of 124\n"
                "  -f, --foreground: signal COMMAND only, not what it has started\n"
                "  -v, --verbose: tell on stderr of every signal sent\n"
                "  Exit 124 on timeout (unless --preserve-status), 125 on usage/setup\n"
                "  error, 126/127 if COMMAND can't be invoked, 137 if KILL was sent,\n"
                "  else COMMAND's status"},
    {"sv", "sv [-w SEC] status|up|down|restart|start|stop SERVICE...\n"
           "  Control a service runit supervises; SERVICE is a name under\n"
           "  /etc/service or a path. Waits up to SEC (7) for the change"},
    {"sum", "sum [OPTION]... [FILE]...\n"
           "  BSD (-r, default) or System V (-s) checksums; GNU coreutils compatible"},
    {"tty", "tty [-s]\n"
            "  Print terminal name"},
    {"tput", "tput [-T term] [-S] capname [parameters...]\n"
             "  Print a terminfo capability for $TERM (or -T term): a string\n"
             "  (setaf 1, cup 5 10, sgr0, clear...), a number (cols, lines, colors)\n"
             "  or, as the exit status, a flag (am, bce...). init and reset print the\n"
             "  terminal's initialisation strings; -S reads capnames from stdin.\n"
             "  Exit 1: absent; 2: usage; 3: unknown terminal; 4: unknown capability"},
    {"tr", "tr [OPTION]... STRING1 [STRING2]\n"
           "  Translate, squeeze or delete characters; GNU coreutils compatible\n"
           "  -c -d -s -t; \\NNN escapes, ranges, [:class:], [=c=], [c*n]"},
    {"true", "true\n"
             "  Exit status 0"},
    {"type", "type NAME...\n"
             "  Describe how a name is resolved"},
    {"uname", "uname [-asnrvmp]\n"
              "  -a show all fields\n"
              "  -s system name\n"
              "  -n nodename\n"
              "  -r release\n"
              "  -v version\n"
              "  -m machine\n"
              "  -p processor"},
    {"uniq", "uniq [OPTION]... [INPUT [OUTPUT]]\n"
           "  Filter adjacent matching lines; GNU coreutils compatible\n"
           "  -c -d -D --all-repeated[=METHOD] --group[=METHOD] -u -i -f N -s N -w N -z"},
    {"uptime", "uptime [-s]\n"
               "  Show app uptime since launch\n"
               "  -s show system uptime"},
    {"version", "version\n"
                "  Show PSCAL app marketing version"},
    {"vproc-test", "vproc-test [--help]\n"
                   "  Run vproc/session/spawn diagnostics\n"
                   "  --session  Only run session input checks\n"
                   "  --vproc    Only run vproc stdin checks\n"
                   "  --spawn    Only run vproc spawn checks\n"
                   "  --readpass Run an SSH-style passphrase read test"},
    {"vi", "vi [FILE]\n"
           "  Alias for nextvi"},
    {"watch", "watch [-n SECONDS] [-c COUNT|--count COUNT] command...\n"
              "  Periodically run a command"},
    {"wc", "wc [-l] [-w] [-c] [-m] [-L] [FILE...]\n"
           "  Count lines/words/bytes; -m chars (locale-aware),\n"
           "  -L max line length (tabs expand to 8-col stops)"},
    {"wget", "wget [options] URL...\n"
             "  -O FILE (- for stdout), -P DIR\n"
             "  -T SECS, --timeout=SECS (to connect, and between reads)\n"
             "  --connect-timeout=SECS, --read-timeout=SECS\n"
             "  -t N, --tries=N (0: for ever), --waitretry=SECS, --retry-connrefused\n"
             "  -U AGENT, --user-agent=AGENT\n"
             "  --spider (only ask whether it is there), -S (show the response headers)\n"
             "  --method=METHOD\n"
             "  --header=HEADER (repeatable)\n"
             "  --post-data=DATA\n"
             "  --user=USER --password=PASS\n"
             "  --no-check-certificate\n"
             "  -q, -nv, -o LOGFILE, -a LOGFILE\n"
             "  Exit status as wget's: 8 an error from the server, 4 the network, 5 TLS"},
    {"which", "which [-a] program ...\n"
              "  Locate a command"},
    {"whoami", "whoami\n"
               "  Print effective user name"},
    {"yes", "yes [STRING...]\n"
            "  Repeatedly print STRING (default: y)"},
    {"no", "no [STRING...]\n"
           "  Repeatedly print STRING (default: n) and exit 1 on stop"},
    {"xargs", "xargs [-0|-d DELIM] [-a FILE] [-E EOF] [-I R] [-L N] [-n N] [-P N] [-s N] [-r] [-t] [-p] [-x] [-o] [COMMAND [ARGS...]]\n"
           "  Build and run command lines from input; GNU xargs compatible\n"
           "  -n N args, -L N lines per command; -I R replace R; -P N in parallel\n"
           "  Exits 123 if a command failed, 124 if one exited 255, 125 if one was killed"},
    {"df", "df [-hkPiTa] [--output[=FIELD_LIST]] [path ...]\n"
           "  With no path, lists every mounted filesystem (like real df)\n"
           "  -h human-readable sizes    -k 1K blocks (the default)\n"
           "  -P POSIX output format     -i inode counts instead of blocks\n"
           "  -T show filesystem type\n"
           "  --output=LIST  pick columns: source,fstype,itotal,iused,iavail,\n"
           "                 ipcent,size,used,avail,pcent,file,target"},
    {"dmesg", "dmesg [-cTr] [-s BUFSIZE] [-n LEVEL]\n"
              "  Print or control the kernel ring buffer\n"
              "  -T  show human-readable timestamps (iOS only)"},
    {"nslookup", "nslookup [-v] host [server]\n"
                 "  DNS lookup utility; queries SERVER directly (port 53) if given,\n"
                 "  else uses the system resolver. IP-shaped queries auto-detect as\n"
                 "  PTR/reverse lookups. -v prints hosts lookup debugging."},
#if defined(PSCAL_TARGET_IOS)
    {"addt", "addt\n"
             "  Open an additional shell tab"},
    {"tabadd", "tabadd\n"
               "  Alias for addt"},
    {"tadd", "tadd\n"
             "  Alias for addt"},
    {"ws", "ws [status]\n"
           "ws applets\n"
           "ws open TOOL [PATH]\n"
           "  Talk to Workspace, the app's desktop of windows.\n"
           "  status lists whether this session is under Workspace and which\n"
           "  tools it can open. applets lists the applet windows open, one per\n"
           "  line: id, tool, Desktop (* for all), front, shown or hidden, age\n"
           "  in seconds, title. open opens TOOL, passing it PATH if given.\n"
           "  Success means the request was accepted, not that a window is up."},
    {"explore", "explore FILE\n"
                "  Open FILE in the Code Explorer: its source, tokens, syntax tree\n"
                "  and bytecode side by side. Pascal, CLike and Rea; Mac app only.\n"
                "  The front ends' --explore=OUT writes the same as JSON."},
    {"top", "top [-d SECONDS] [-n COUNT] [-b] [--tree|--flat] [--no-kernel]\n"
            "  Show PSCAL virtual processes and CPU ticks, refreshing until you quit\n"
            "  -d SECONDS refresh delay (default 3)\n"
            "  -n COUNT   exit after COUNT frames\n"
            "  -b         batch mode: never clear the screen, one frame unless -n\n"
            "  --flat     show a flat list instead of the process tree\n"
            "  --no-kernel hide the synthetic kernel row\n"
            "  Keys: q quit, space refresh now, t tree/flat, k kernel row"},
#else
    {"top", "top [-d SECONDS] [-n COUNT] [-b]\n"
            "  Show real system processes from /proc, sorted by %CPU\n"
            "  -d SECONDS refresh delay (default 3)\n"
            "  -n COUNT   exit after COUNT frames (default: run until interrupted)\n"
            "  -b         batch mode: never clear the screen, print every frame"},
#endif
    {NULL, NULL}
};

static size_t kSmallclueAppletCount = sizeof(kSmallclueApplets) / sizeof(kSmallclueApplets[0]);

const char *smallclueLookupAppletUsage(const char *name) {
    if (!name) {
        return NULL;
    }
    for (const SmallclueAppletHelp *h = kSmallclueAppletHelp; h && h->name; ++h) {
        if (strcmp(h->name, name) == 0) {
            return h->usage;
        }
    }
    return NULL;
}

static const char *pager_command_name(const char *name);
static int pager_read_key(void);
static int pager_terminal_cols(void);
static char *pagerReadLogicalLine(const PagerBuffer *buffer, size_t line_index, bool *had_newline);
static int pagerBufferFill(PagerBuffer *buffer, size_t want);
static void smallclueMenuStartFrameTo(FILE *out, bool *first_frame);
static void smallclueMenuEndFrameTo(FILE *out, char **frame, size_t *frame_len);

static void pagerBell(void) {
    fputc('\a', stdout);
    fflush(stdout);
}

static bool pagerBufferEnsureOffsetCapacity(size_t **offsets,
                                            size_t *capacity,
                                            size_t required) {
    if (!offsets || !capacity) {
        return false;
    }
    if (required <= *capacity) {
        return true;
    }
    size_t new_capacity = (*capacity == 0) ? 1024 : *capacity;
    while (new_capacity < required) {
        new_capacity *= 2;
    }
    size_t *resized = (size_t *)realloc(*offsets, new_capacity * sizeof(size_t));
    if (!resized) {
        return false;
    }
    *offsets = resized;
    *capacity = new_capacity;
    return true;
}

static void pagerBufferFree(PagerBuffer *buffer) {
    if (!buffer) {
        return;
    }
    if (buffer->file) {
        fclose(buffer->file);
    }
    free(buffer->offsets);
    buffer->file = NULL;
    buffer->offsets = NULL;
    buffer->offset_count = 0;
    buffer->offset_cap = 0;
    buffer->line_count = 0;
    buffer->length = 0;
    /* Dropped, never closed: pager_file's caller owns the stream, and for
     * stdin closing it would take the descriptor out from under whatever runs
     * next. */
    buffer->source = NULL;
    buffer->source_done = true;
}

static ssize_t smallclueReadStdin(void *buf, size_t count, int *out_errno) {
    if (out_errno) {
        *out_errno = 0;
    }
    if (!buf || count == 0) {
        return 0;
    }
    while (true) {
        ssize_t res = 0;
#if defined(PSCAL_TARGET_IOS)
        res = vprocReadShim(STDIN_FILENO, buf, count);
#else
        res = read(STDIN_FILENO, buf, count);
#endif
        if (res < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (out_errno) {
                *out_errno = errno ? errno : EIO;
            }
            return -1;
        }
        return res;
    }
}

static ssize_t smallclueReadStream(FILE *stream, void *buf, size_t count, int *out_errno) {
    if (out_errno) {
        *out_errno = 0;
    }
    if (!stream || !buf || count == 0) {
        return 0;
    }

#if defined(PSCAL_TARGET_IOS)
    if (stream == stdin) {
        return smallclueReadStdin(buf, count, out_errno);
    }
#endif
    size_t read_bytes = fread(buf, 1, count, stream);
    if (read_bytes < count && ferror(stream)) {
        if (out_errno) {
            *out_errno = errno ? errno : EIO;
        }
    }
    return (ssize_t)read_bytes;
}

static bool smallclueWriteFullyStream(FILE *stream, const void *buf, size_t count, int *out_errno) {
    if (out_errno) {
        *out_errno = 0;
    }
    if (!stream || (!buf && count > 0)) {
        if (out_errno) {
            *out_errno = EINVAL;
        }
        return false;
    }
    size_t off = 0;
    while (off < count) {
        errno = 0;
        size_t nw = fwrite((const char *)buf + off, 1, count - off, stream);
        if (nw > 0) {
            off += nw;
            continue;
        }
        if (ferror(stream)) {
            int err = errno ? errno : EIO;
            if (err == EINTR || err == EAGAIN) {
                clearerr(stream);
                continue;
            }
            if (out_errno) {
                *out_errno = err;
            }
            return false;
        }
        if (out_errno) {
            *out_errno = EIO;
        }
        return false;
    }
    return true;
}

static int smallclueGetcStream(FILE *stream, int *out_errno) {
    if (out_errno) {
        *out_errno = 0;
    }
    if (!stream) {
        if (out_errno) {
            *out_errno = EBADF;
        }
        errno = EBADF;
        return EOF;
    }

#if defined(PSCAL_TARGET_IOS)
    if (stream == stdin) {
        unsigned char ch = 0;
        int read_err = 0;
        ssize_t res = smallclueReadStdin(&ch, 1, &read_err);
        if (res <= 0) {
            if (read_err && out_errno) {
                *out_errno = read_err;
            }
            return EOF;
        }
        return (int)ch;
    }
#endif

    int ch = fgetc(stream);
    if (ch == EOF && ferror(stream)) {
        if (out_errno) {
            *out_errno = errno ? errno : EIO;
        }
    }
    return ch;
}

#if defined(PSCAL_TARGET_IOS)
int smallclueSedStdinGetc(int *out_errno) {
    return smallclueGetcStream(stdin, out_errno);
}
#endif

static ssize_t smallclueGetlineStream(char **line, size_t *cap, FILE *stream, int *out_errno) {
    if (out_errno) {
        *out_errno = 0;
    }
    if (!line || !cap || !stream) {
        if (out_errno) {
            *out_errno = EINVAL;
        }
        errno = EINVAL;
        return -1;
    }

#if defined(PSCAL_TARGET_IOS)
    if (stream == stdin) {
        if (!*line || *cap == 0) {
            size_t newcap = 128;
            char *buf = (char *)malloc(newcap);
            if (!buf) {
                if (out_errno) {
                    *out_errno = ENOMEM;
                }
                errno = ENOMEM;
                return -1;
            }
            *line = buf;
            *cap = newcap;
        }
        size_t len = 0;
        while (true) {
            unsigned char ch = 0;
            int read_err = 0;
            ssize_t res = smallclueReadStdin(&ch, 1, &read_err);
            if (res < 0) {
                if (out_errno) {
                    *out_errno = read_err ? read_err : (errno ? errno : EIO);
                }
                return -1;
            }
            if (res == 0) {
                if (len == 0) {
                    return -1;
                }
                break;
            }
            if (len + 1 >= *cap) {
                size_t newcap = (*cap) * 2;
                if (newcap < *cap + 2) {
                    newcap = *cap + 2;
                }
                char *resized = (char *)realloc(*line, newcap);
                if (!resized) {
                    if (out_errno) {
                        *out_errno = ENOMEM;
                    }
                    errno = ENOMEM;
                    return -1;
                }
                *line = resized;
                *cap = newcap;
            }
            (*line)[len++] = (char)ch;
            if (ch == '\n') {
                break;
            }
        }
        (*line)[len] = '\0';
        return (ssize_t)len;
    }
#endif

    ssize_t len = getline(line, cap, stream);
    if (len < 0 && ferror(stream)) {
        if (out_errno) {
            *out_errno = errno ? errno : EIO;
        }
    }
    return len;
}

static int smallcluePsCommand(int argc, char **argv) {
#if defined(PSCAL_TARGET_IOS)
    (void)argc;
    (void)argv;
    size_t cap = vprocSnapshot(NULL, 0);
    VProcSnapshot *snaps = (cap > 0) ? (VProcSnapshot *)gnuCalloc(cap, sizeof(VProcSnapshot)) : NULL;
    size_t count = snaps ? vprocSnapshot(snaps, cap) : 0;
    if (!snaps || count == 0) {
        free(snaps);
        if (smallclueColourWanted()) {
            printf("\033[1m  PID   PPID   PGID    SID STATE      COMMAND\033[0m\n");
        } else {
            puts("  PID   PPID   PGID    SID STATE      COMMAND");
        }
        puts(" <no virtual tasks>");
        return 0;
    }

    if (smallclueColourWanted()) {
        printf("\033[1m  PID   PPID   PGID    SID STATE      COMMAND\033[0m\n");
    } else {
        puts("  PID   PPID   PGID    SID STATE      COMMAND");
    }
    for (size_t i = 0; i < count; ++i) {
        const VProcSnapshot *s = &snaps[i];
        const char *state = "running";
        if (s->zombie) {
            state = "zombie";
        } else if (s->stopped) {
            state = "stopped";
        } else if (s->continued) {
            state = "continued";
        } else if (s->exited) {
            state = "exited";
        } else if (s->sigchld_pending) {
            state = "sigchld";
        }
        const char *cmd = (s->command[0] != '\0')
            ? s->command
            : ((s->comm[0] != '\0') ? s->comm : "?");
        printf("%5d %6d %6d %6d %-10s %s\n",
               s->pid,
               s->parent_pid,
               s->pgid,
               s->sid,
               state,
               cmd);
    }
    free(snaps);
    return 0;
#else
    bool no_proc = false;
    int status = smallcluePsMain(argc, argv, smallclueColourWanted(), &no_proc);
    if (no_proc) {
        /* No /proc to read (a plain macOS build): this process, at least. */
        struct passwd *pw = getpwuid(getuid());
        printf("  PID   PPID USER     COMMAND\n");
        printf("%5d %6d %-8s %s\n", (int)getpid(), (int)getppid(), pw ? pw->pw_name : "?",
               argv && argv[0] ? argv[0] : "ps");
        status = 0;
    }
    return status;
#endif
}

static size_t markdownUtf8Char(const unsigned char *s, size_t len, int *width);

/* One line of top as the screen can show it, without its newline; returns the
 * new length. Cut to cols columns, the last one a '+' so that a cut command is
 * not taken for a whole one: a line that wraps takes two rows, and enough of
 * them push the busiest processes off the top. cols <= 0 (a pipe, a file)
 * cuts nothing. A command line is whatever its program left there, so control
 * characters become blanks, and blanks at the end go. */
static size_t smallclueTopFitLine(char *line, int cols) {
    size_t len = strlen(line);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)line[i];
        if (c < 0x20 || c == 0x7f) {
            line[i] = ' ';
        } else if (c == 0xC2 && ((unsigned char)line[i + 1] & 0xE0) == 0x80) {
            line[i] = line[i + 1] = ' '; /* U+0080 to U+009F */
        }
    }
    while (len > 0 && line[len - 1] == ' ') {
        len--;
    }
    line[len] = '\0';
    if (cols <= 0) {
        return len;
    }
    size_t pos = 0, mark = 0; /* mark: where a '+' would still fit */
    int used = 0;
    while (pos < len) {
        int w;
        size_t n = markdownUtf8Char((const unsigned char *)line + pos, len - pos, &w);
        if (used + w > cols) {
            line[mark] = '+';
            line[mark + 1] = '\0';
            return mark + 1;
        }
        pos += n;
        used += w;
        if (used < cols) {
            mark = pos;
        }
    }
    return len;
}

/* Keyboard handling for the full-screen top.
 *
 * Keys do not come from STDIN_FILENO. In the app an applet's stdin belongs to
 * the shell's session reader, so a raw read() there blocks forever and never
 * sees the keystroke; on a host, stdin may be a pipe while the user is still
 * at a terminal. The pager solved this already, so top reads through the same
 * two helpers: `pager_control_fd()` (which finds /dev/tty, or the session pty
 * on iOS) and `pagerReadByteWithTimeout()` (poll with a timeout, falling back
 * to select for macOS's /dev/tty, or to the iOS session input queue). Both are
 * defined further down this file with the pager.
 *
 * Keys are read from that terminal only while top is the foreground process
 * group, because a background read would stop it with SIGTTIN; otherwise it
 * refreshes without them (in the app, through the session input queue).
 *
 * ISIG is deliberately left enabled, so ^C and ^Z keep working; only
 * line-buffering and echo are turned off, and they are put back when top
 * returns.
 */
#define SMALLCLUE_TOP_POLL_SECONDS 0.1

static int pager_control_fd(void);
static ssize_t pagerReadByteWithTimeout(int fd,
                                        bool use_session_queue,
                                        unsigned char *out,
                                        bool required,
                                        int timeout_ms);
#if defined(PSCAL_TARGET_IOS)
static bool pagerUseSessionInputQueue(void);
#endif

typedef struct {
    int fd;                   /* control fd for keys, -1 when there is none */
    bool use_session_queue;   /* iOS: read through the session input queue */
    bool have_termios;
    struct termios saved;
    bool have_flags;          /* O_NONBLOCK was added to fd and must come off */
    int saved_flags;
} SmallclueTopKeys;

/* Reading, or changing the mode of, a controlling terminal from a process
 * group that is not the foreground one raises SIGTTIN/SIGTTOU and stops the
 * caller. top must not stop: it keeps refreshing instead, and takes keys only
 * where they cannot cost it that. A terminal that cannot say who is in front
 * does not count as ours. */
static bool smallclueTopFdIsForeground(int fd) {
    pid_t fg = tcgetpgrp(fd);
    if (fg < 0) {
        return false;
    }
    pid_t self = getpgrp();
    return self >= 0 && fg == self;
}

static void smallclueTopSetupKeys(SmallclueTopKeys *keys) {
    keys->fd = -1;
    keys->use_session_queue = false;
    keys->have_termios = false;
    keys->have_flags = false;
    keys->saved_flags = 0;

    int fd = pager_control_fd();
    bool fd_is_tty = (fd >= 0 && pscalRuntimeFdIsInteractive(fd));
    bool direct = fd_is_tty && smallclueTopFdIsForeground(fd);
#if defined(PSCAL_TARGET_IOS)
    /* In the app an applet's keys normally arrive through the session input
     * queue, which does not go through the tty driver at all. */
    keys->use_session_queue = !direct && pagerUseSessionInputQueue();
#endif
    if (!direct && !keys->use_session_queue) {
        return;               /* nowhere to read keys from: top just refreshes */
    }
    keys->fd = direct ? fd : -1;
    if (keys->fd >= 0 && smallclueTcgetattr(keys->fd, &keys->saved) == 0) {
        struct termios raw = keys->saved;
        raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
        /* VMIN=0 matters: macOS reports /dev/tty readable when it is not, and
         * the pager's VMIN=1 then blocks in read() for a key that never comes.
         * A read that can return 0 keeps top refreshing. */
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        if (smallclueTcsetattr(keys->fd, TCSAFLUSH, &raw) == 0) {
            keys->have_termios = true;
        }
    }
    /* Belt and braces over VMIN: whatever mode the terminal is left in by the
     * shell, O_NONBLOCK on the descriptor keeps an idle read from blocking,
     * which is what lets top refresh while nobody is typing. */
    if (keys->fd >= 0) {
        int flags = fcntl(keys->fd, F_GETFL);
        if (flags != -1 && fcntl(keys->fd, F_SETFL, flags | O_NONBLOCK) == 0) {
            keys->saved_flags = flags;
            keys->have_flags = true;
        }
    }
}

static void smallclueTopRestoreKeys(SmallclueTopKeys *keys) {
    if (keys->have_flags) {
        (void)fcntl(keys->fd, F_SETFL, keys->saved_flags);
        keys->have_flags = false;
    }
    if (keys->have_termios) {
        (void)smallclueTcsetattr(keys->fd, TCSAFLUSH, &keys->saved);
        keys->have_termios = false;
    }
}

static bool smallclueTopKeysActive(const SmallclueTopKeys *keys) {
    return keys->fd >= 0 || keys->use_session_queue;
}

/* Wait up to timeout_ms for one key. Returns the key, or 0 when the wait ran
 * out with nothing typed; with no key source it just sleeps, so the caller's
 * refresh timing is the same either way.
 *
 * The control fd is read directly rather than through poll(): macOS answers
 * POLLNVAL for /dev/tty, and the select() the pager falls back to there does
 * not honour its timeout -- it returns only once a key arrives, which would
 * stop top refreshing. With VMIN=0 a read costs nothing when the terminal is
 * idle, so the waiting is done by sleeping instead. The iOS session queue has
 * no such problem and keeps its timeout read. */
static int smallclueTopWaitKey(SmallclueTopKeys *keys, int timeout_ms) {
    if (keys->use_session_queue) {
        unsigned char ch = 0;
        if (pagerReadByteWithTimeout(-1, true, &ch, false, timeout_ms) == 1) {
            return (int)ch;
        }
        return 0;
    }

    const uint64_t until = smallclueNowMonoNs() + (timeout_ms > 0 ? (uint64_t)timeout_ms * 1000000u : 0);
    while (true) {
        if (keys->fd >= 0) {
            /* A zero timeout asks only "is a key waiting?", which is the one
             * question select answers reliably for /dev/tty: with a timeout it
             * does not come back until a key arrives, and a plain read obeys
             * the terminal's own VMIN, which the shell may have left at 1. */
            bool ready = true;
            if (keys->fd < FD_SETSIZE) {
                fd_set rfds;
                FD_ZERO(&rfds);
                FD_SET(keys->fd, &rfds);
                struct timeval now = {0, 0};
                int rc = select(keys->fd + 1, &rfds, NULL, NULL, &now);
                ready = (rc > 0 && FD_ISSET(keys->fd, &rfds));
            }
            if (ready) {
                unsigned char ch = 0;
                ssize_t n = read(keys->fd, &ch, 1);
                if (n == 1) {
                    return (int)ch;
                }
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    keys->fd = -1;      /* the terminal went away: keep refreshing */
                }
            }
        }
        /* By the clock: a nap can last much longer than it should. */
        const uint64_t now_ns = smallclueNowMonoNs();
        if (now_ns >= until) {
            return 0;
        }
        const uint64_t left = until - now_ns;
        struct timespec nap = {0, 20 * 1000 * 1000};   /* 20ms: keys still feel instant */
        if (left < (uint64_t)nap.tv_nsec) {
            nap.tv_nsec = left > 1000000u ? (long)left : 1000000L;
        }
        (void)nanosleep(&nap, NULL);
    }
}

static bool smallclueTopQuitRequested(SmallclueTopKeys *keys) {
    int key = smallclueTopWaitKey(keys, 0);
    return key == 'q' || key == 'Q';
}

#if defined(PSCAL_TARGET_IOS)
#include "ios/vproc_tree.h"
static const char *smallclueTopState(const VProcSnapshot *snap) {
    if (!snap) {
        return "unknown";
    }
    if (snap->zombie) {
        return "zombie";
    }
    if (snap->stopped) {
        return "stopped";
    }
    if (snap->continued) {
        return "continued";
    }
    if (snap->exited) {
        return "exited";
    }
    if (snap->sigchld_pending) {
        return "sigchld";
    }
    return "running";
}

static const char *smallclueTopPtyLabel(const VProcSnapshot *snap, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) {
        return "-";
    }
    if (!snap || snap->tty_pty_num < 0) {
        snprintf(buf, buf_size, "-");
        return buf;
    }
    snprintf(buf, buf_size, "pts/%d", snap->tty_pty_num);
    return buf;
}

#if defined(__APPLE__)
static bool smallclueReadMemStats(size_t *used_kb, size_t *free_kb) {
    if (!used_kb || !free_kb) return false;
    uint64_t memsize = 0;
    size_t memlen = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &memlen, NULL, 0) != 0 || memsize == 0) {
        return false;
    }
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    vm_statistics64_data_t vmstat;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vmstat, &count) != KERN_SUCCESS) {
        return false;
    }
    vm_size_t page_size = 0;
    if (host_page_size(mach_host_self(), &page_size) != KERN_SUCCESS || page_size == 0) {
        return false;
    }
    uint64_t free_pages = vmstat.free_count + vmstat.speculative_count;
    uint64_t used_bytes = memsize - (free_pages * (uint64_t)page_size);
    uint64_t free_bytes = memsize - used_bytes;
    *free_kb = (size_t)(free_bytes / 1024);
    *used_kb = (size_t)(used_bytes / 1024);
    return true;
}

static bool smallclueReadCpuStats(double *usr, double *sys, double *nice, double *idle) {
    static _Thread_local uint64_t prev_user = 0, prev_sys = 0, prev_nice = 0, prev_idle = 0;
    host_cpu_load_info_data_t cpuinfo;
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    if (host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t)&cpuinfo, &count) != KERN_SUCCESS) {
        return false;
    }
    uint64_t user = cpuinfo.cpu_ticks[CPU_STATE_USER];
    uint64_t system = cpuinfo.cpu_ticks[CPU_STATE_SYSTEM];
    uint64_t nice_ticks = cpuinfo.cpu_ticks[CPU_STATE_NICE];
    uint64_t idle_ticks = cpuinfo.cpu_ticks[CPU_STATE_IDLE];
    if (prev_user == 0 && prev_sys == 0 && prev_nice == 0 && prev_idle == 0) {
        prev_user = user;
        prev_sys = system;
        prev_nice = nice_ticks;
        prev_idle = idle_ticks;
        return false;
    }
    uint64_t du = user - prev_user;
    uint64_t ds = system - prev_sys;
    uint64_t dn = nice_ticks - prev_nice;
    uint64_t di = idle_ticks - prev_idle;
    uint64_t total = du + ds + dn + di;
    prev_user = user;
    prev_sys = system;
    prev_nice = nice_ticks;
    prev_idle = idle_ticks;
    if (total == 0) {
        return false;
    }
    if (usr) *usr = (double)du * 100.0 / (double)total;
    if (sys) *sys = (double)ds * 100.0 / (double)total;
    if (nice) *nice = (double)dn * 100.0 / (double)total;
    if (idle) *idle = (double)di * 100.0 / (double)total;
    return true;
}
#endif

static int smallclueTopCommand(int argc, char **argv) {
    bool tree = true;
    bool hide_kernel = false;
    double delay = 3.0;
    long max_frames = -1;
    bool batch = false;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg) {
            continue;
        }
        if (strcmp(arg, "-d") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "top: option requires an argument -- 'd'\n");
                return 1;
            }
            char *end = NULL;
            errno = 0;
            double v = strtod(argv[++i], &end);
            if (errno != 0 || !end || *end != '\0' || !(v >= 0.0)) {
                fprintf(stderr, "top: invalid delay '%s'\n", argv[i]);
                return 1;
            }
            delay = v;
        } else if (strcmp(arg, "-n") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "top: option requires an argument -- 'n'\n");
                return 1;
            }
            char *end = NULL;
            errno = 0;
            long v = strtol(argv[++i], &end, 10);
            if (errno != 0 || !end || *end != '\0' || v < 1) {
                fprintf(stderr, "top: invalid count '%s'\n", argv[i]);
                return 1;
            }
            max_frames = v;
        } else if (strcmp(arg, "-b") == 0) {
            batch = true;
        } else if (strcmp(arg, "--flat") == 0) {
            tree = false;
        } else if (strcmp(arg, "--tree") == 0) {
            tree = true;
        } else if (strcmp(arg, "--no-kernel") == 0 || strcmp(arg, "--hide-kernel") == 0) {
            hide_kernel = true;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            const char *help =
                "top [-d SECONDS] [-n COUNT] [-b] [--tree|--flat] [--no-kernel]\n"
                "  Show PSCAL virtual processes, refreshing until you quit.\n"
                "  -d SECONDS refresh delay (default 3).\n"
                "  -n COUNT   exit after COUNT frames.\n"
                "  -b         batch mode: never clear the screen, one frame\n"
                "             unless -n says otherwise.\n"
                "  --tree (default) render parent/child tree.\n"
                "  --flat show a flat list.\n"
                "  --no-kernel hide the synthetic kernel row.\n"
                "  Keys while running: q quit, space refresh now,\n"
                "  t tree/flat, k show or hide the kernel row.\n";
            (void)gnuWriteAll(STDOUT_FILENO, help, strlen(help));
            return 0;
        } else {
            fprintf(stderr, "top: unsupported option '%s'\n", arg);
            return 1;
        }
    }
    VProc *self_vp = vprocCurrent();
    int self_pid = self_vp ? vprocPid(self_vp) : (int)vprocGetPidShim();

    /* Full-screen only on a terminal and only when -b was not asked for.
     * Anywhere else (a pipe, a file, a test harness) top keeps its old
     * single-frame behaviour unless -n asks for more. */
    bool fullscreen = !batch && isatty(STDOUT_FILENO);
    if (max_frames < 0) {
        max_frames = fullscreen ? -1 : 1;
    }

    SmallclueTopKeys keys;
    memset(&keys, 0, sizeof(keys));
    keys.fd = -1;
    if (fullscreen) {
        smallclueTopSetupKeys(&keys);
    }
    smallclueClearPendingSignals();

    size_t snapshot_cap = 0;
    VProcSnapshot *snapshots = NULL;

#if defined(__APPLE__)
    /* Prime CPU counters so a single render still shows utilization. */
    (void)smallclueReadCpuStats(NULL, NULL, NULL, NULL);
    struct timespec prime_sleep = {.tv_sec = 0, .tv_nsec = 100000000};
    nanosleep(&prime_sleep, &prime_sleep);
#endif

    int status = 0;
    for (long frame = 0; max_frames < 0 || frame < max_frames; ++frame) {
        int abort_status = 0;
        if (smallclueShouldAbort(&abort_status)) {
            status = abort_status;
            break;
        }
        size_t needed = vprocSnapshot(NULL, 0);
        if (needed > snapshot_cap) {
            VProcSnapshot *resized = (VProcSnapshot *)realloc(snapshots, needed * sizeof(VProcSnapshot));
            if (!resized) {
                free(snapshots);
                smallclueTopRestoreKeys(&keys);
                fprintf(stderr, "top: out of memory\n");
                return 1;
            }
            snapshots = resized;
            snapshot_cap = needed;
        }
        size_t snapshot_count = snapshots ? vprocSnapshot(snapshots, snapshot_cap) : 0;

        int screen_cols = -1; /* not a screen: lines stay whole */
        if (fullscreen) {
            smallclueGetTerminalSize(NULL, &screen_cols);
        }

        /* Clear and render. */
        if (fullscreen) {
            fputs("\x1b[2J\x1b[H", stdout);
        } else {
            fputc('\n', stdout);
        }

#if defined(__APPLE__)
        size_t mem_used_kb = 0, mem_free_kb = 0;
        if (smallclueReadMemStats(&mem_used_kb, &mem_free_kb)) {
            char mem_line[160];
            int mn;
            if (smallclueColourWanted()) {
                mn = snprintf(mem_line, sizeof(mem_line),
                              "\033[7mMem: %zuK used, %zuK free\033[0m\n",
                              mem_used_kb, mem_free_kb);
            } else {
                mn = snprintf(mem_line, sizeof(mem_line),
                              "Mem: %zuK used, %zuK free\n",
                              mem_used_kb, mem_free_kb);
            }
            if (mn > 0) {
                (void)gnuWriteAll(STDOUT_FILENO, mem_line, (size_t)mn);
            }
        }
        double cpu_usr = 0, cpu_sys = 0, cpu_nice = 0, cpu_idle = 0;
        if (smallclueReadCpuStats(&cpu_usr, &cpu_sys, &cpu_nice, &cpu_idle)) {
            char cpu_line[160];
            int cn;
            if (smallclueColourWanted()) {
                cn = snprintf(cpu_line, sizeof(cpu_line),
                              "\033[7mCPU: %3.0f%% usr %3.0f%% sys %3.0f%% nic %3.0f%% idle\033[0m\n\n",
                              cpu_usr, cpu_sys, cpu_nice, cpu_idle);
            } else {
                cn = snprintf(cpu_line, sizeof(cpu_line),
                              "CPU: %3.0f%% usr %3.0f%% sys %3.0f%% nic %3.0f%% idle\n\n",
                              cpu_usr, cpu_sys, cpu_nice, cpu_idle);
            }
            if (cn > 0) {
                (void)gnuWriteAll(STDOUT_FILENO, cpu_line, (size_t)cn);
            }
        }
#endif

        if (smallclueColourWanted()) {
            char raw_header[256];
            int raw_len = snprintf(raw_header, sizeof(raw_header), "%6s %6s %6s %6s %-3s %-8s %-10s %6s %6s %s", "PID", "PPID", "PGID", "SID", "FG", "PTY", "STATE", "UTIME", "STIME", "CMD");
            int cols = pscalRuntimeDetectWindowCols();
            if (cols <= 0) cols = 80;
            raw_len = (int)smallclueTopFitLine(raw_header, cols);
            int pad = cols - raw_len;
            if (pad < 0) pad = 0;
            /* Use a dynamically allocated buffer to safely fit terminal padding */
            char *dyn_header = malloc((size_t)cols + 256);
            if (dyn_header) {
                int dyn_hn = snprintf(dyn_header, (size_t)cols + 256, "\033[7m%s%*s\033[0m\n", raw_header, pad, "");
                if (dyn_hn > 0) {
                    (void)gnuWriteAll(STDOUT_FILENO, dyn_header, (size_t)dyn_hn);
                }
                free(dyn_header);
            }
        } else {
            char header[160];
            int hn = snprintf(header, sizeof(header),
                              "%6s %6s %6s %6s %-3s %-8s %-10s %6s %6s %s\n",
                              "PID", "PPID", "PGID", "SID", "FG", "PTY", "STATE", "UTIME", "STIME", "CMD");
            if (hn > 0) {
                (void)gnuWriteAll(STDOUT_FILENO, header, (size_t)hn);
            }
        }

        if (tree) {
            size_t row_cap = snapshot_count ? snapshot_count : 1;
            VProcTreeRow *rows = (VProcTreeRow *)calloc(row_cap, sizeof(VProcTreeRow));
            size_t row_count = rows ? vprocBuildTreeRows(snapshots, snapshot_count, rows, row_cap) : 0;
            if (rows && row_count > row_cap) {
                VProcTreeRow *grown = (VProcTreeRow *)realloc(rows, row_count * sizeof(VProcTreeRow));
                if (grown) {
                    rows = grown;
                    row_cap = row_count;
                }
                row_count = rows ? vprocBuildTreeRows(snapshots, snapshot_count, rows, row_cap) : 0;
            }
            if (rows) {
                for (size_t r = 0; r < row_count && r < row_cap; ++r) {
                    const VProcTreeRow *row = &rows[r];
                    if (!row || row->snapshot_index >= snapshot_count) {
                        continue;
                    }
                    VProcSnapshot *snap = &snapshots[row->snapshot_index];
                    if (!snap || snap->pid <= 0) {
                        continue;
                    }
                    if (hide_kernel &&
                        ((snap->command[0] && strcmp(snap->command, "kernel") == 0) ||
                         (snap->comm[0] && strcmp(snap->comm, "kernel") == 0))) {
                        continue;
                    }
                    const char *state = smallclueTopState(snap);
                    bool fg = (snap->fg_pgid > 0 && snap->pgid == snap->fg_pgid);
                    const char *cmd = snap->command[0] ? snap->command
                                    : (snap->comm[0] ? snap->comm
                                    : ((snap->pid == vprocGetShellSelfPid()) ? "shell" : "task"));
                    if (snap->pid == self_pid) {
                        cmd = "top";
                    }
                    char pty_label[16];
                    (void)smallclueTopPtyLabel(snap, pty_label, sizeof(pty_label));

                    char indent[96];
                    size_t used = 0;
                    for (int d = 0; d < row->depth && used + 2 < sizeof(indent); ++d) {
                        indent[used++] = ' ';
                        indent[used++] = ' ';
                    }
                    indent[used] = '\0';

                    double ut_s = 0.0, st_s = 0.0;
                    vprocFormatCpuTimes(snap->rusage_utime, snap->rusage_stime, &ut_s, &st_s);
                    char line[320];
                    int n = snprintf(line, sizeof(line),
                                     "%6d %6d %6d %6d %-3s %-8s %-10s %6.1f %6.1f %s%s",
                                     snap->pid, snap->parent_pid, snap->pgid, snap->sid,
                                     fg ? "fg" : "", pty_label, state, ut_s, st_s, indent, cmd);
                    if (n > 0) {
                        size_t len = smallclueTopFitLine(line, screen_cols);
                        line[len] = '\n';
                        (void)gnuWriteAll(STDOUT_FILENO, line, len + 1);
                    }
                }
                free(rows);
            }
        } else {
            for (size_t i = 0; i < snapshot_count; ++i) {
                VProcSnapshot *snap = &snapshots[i];
                if (!snap || snap->pid <= 0) {
                    continue;
                }
                if (hide_kernel &&
                    ((snap->command[0] && strcmp(snap->command, "kernel") == 0) ||
                     (snap->comm[0] && strcmp(snap->comm, "kernel") == 0))) {
                    continue;
                }
                const char *state = smallclueTopState(snap);
                bool fg = (snap->fg_pgid > 0 && snap->pgid == snap->fg_pgid);
                const char *cmd = snap->command[0] ? snap->command
                                : (snap->comm[0] ? snap->comm
                                : ((snap->pid == vprocGetShellSelfPid()) ? "shell" : "task"));
                if (snap->pid == self_pid) {
                    cmd = "top";
                }
                char pty_label[16];
                (void)smallclueTopPtyLabel(snap, pty_label, sizeof(pty_label));
                double ut_s = 0.0, st_s = 0.0;
                vprocFormatCpuTimes(snap->rusage_utime, snap->rusage_stime, &ut_s, &st_s);
                char line[320];
                int n = snprintf(line, sizeof(line),
                                 "%6d %6d %6d %6d %-3s %-8s %-10s %6.1f %6.1f %s",
                                 snap->pid, snap->parent_pid, snap->pgid, snap->sid,
                                 fg ? "fg" : "", pty_label, state, ut_s, st_s, cmd);
                if (n > 0) {
                    size_t len = smallclueTopFitLine(line, screen_cols);
                    line[len] = '\n';
                    (void)gnuWriteAll(STDOUT_FILENO, line, len + 1);
                }
            }
        }

        if (fullscreen && (max_frames < 0 || frame + 1 < max_frames)) {
            const char *hint = "\n(q quit, space refresh, t tree/flat, k kernel)\n";
            (void)gnuWriteAll(STDOUT_FILENO, hint, strlen(hint));
        }
        fflush(stdout);

        if (max_frames >= 0 && frame + 1 >= max_frames) {
            break;
        }

        /* Wait out the delay in short slices so a signal, or a key, is acted
         * on promptly rather than at the end of the frame. */
        bool quit = false;
        bool redraw = false;
        double elapsed = 0.0;
        const uint64_t drawn = smallclueNowMonoNs();
        while (elapsed < delay && !redraw && !quit) {
            double remaining = delay - elapsed;
            double slice = remaining > SMALLCLUE_TOP_POLL_SECONDS
                         ? SMALLCLUE_TOP_POLL_SECONDS : remaining;
            int slice_ms = (int)(slice * 1000.0);
            if (slice_ms < 1) {
                slice_ms = 1;
            }
            switch (smallclueTopWaitKey(&keys, slice_ms)) {
                case 'q':
                case 'Q':
                case 0x03:              /* ^C delivered as a byte, not a signal */
                    quit = true;
                    break;
                case ' ':
                case '\n':
                case '\r':
                    redraw = true;
                    break;
                case 't':
                case 'T':
                    tree = !tree;
                    redraw = true;
                    break;
                case 'k':
                case 'K':
                    hide_kernel = !hide_kernel;
                    redraw = true;
                    break;
                default:
                    break;
            }
            if (!quit && smallclueShouldAbort(&abort_status)) {
                status = abort_status;
                quit = true;
            }
            elapsed = (double)(smallclueNowMonoNs() - drawn) / 1e9;
        }
        if (quit) {
            break;
        }
    }

    if (fullscreen) {
        fputc('\n', stdout);
        fflush(stdout);
    }
    smallclueTopRestoreKeys(&keys);
    free(snapshots);
    return status;
}
#else
/* Real /proc-based top for the Linux/aarch64 guest target (and any other
 * non-iOS build with a /proc filesystem). Reuses the same /proc/[pid]/stat
 * parsing approach as ps_app.c, extended to
 * also pull utime/stime/rss so per-process %CPU/%MEM can be computed. */
typedef struct {
    int pid;
    int ppid;
    uid_t uid;
    char state;
    unsigned long long cpu_ticks;
    long rss_kb;
    char *command;
    double cpu_percent;
    double mem_percent;
} SmallclueTopEntry;

typedef struct {
    int pid;
    unsigned long long cpu_ticks;
} SmallclueTopPrevTicks;

static bool smallclueTopReadProcStatTotal(unsigned long long *total_out, unsigned long long *idle_out) {
    FILE *fp = fopen("/proc/stat", "r");
    if (!fp) return false;
    char line[512];
    bool ok = false;
    if (fgets(line, sizeof(line), fp)) {
        unsigned long long user = 0, nice_ = 0, system_ = 0, idle = 0;
        unsigned long long iowait = 0, irq = 0, softirq = 0, steal = 0;
        int n = sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                        &user, &nice_, &system_, &idle, &iowait, &irq, &softirq, &steal);
        if (n >= 4) {
            if (total_out) {
                *total_out = user + nice_ + system_ + idle + iowait + irq + softirq + steal;
            }
            if (idle_out) *idle_out = idle + iowait;
            ok = true;
        }
    }
    fclose(fp);
    return ok;
}

static bool smallclueTopReadMemInfo(size_t *total_kb, size_t *used_kb) {
    FILE *fp = fopen("/proc/meminfo", "r");
    if (!fp) return false;
    char line[256];
    unsigned long long total = 0, avail = 0, free_ = 0, buffers = 0, cached = 0;
    bool haveAvail = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long val = 0;
        if (sscanf(line, "MemTotal: %llu kB", &val) == 1) total = val;
        else if (sscanf(line, "MemAvailable: %llu kB", &val) == 1) { avail = val; haveAvail = true; }
        else if (sscanf(line, "MemFree: %llu kB", &val) == 1) free_ = val;
        else if (sscanf(line, "Buffers: %llu kB", &val) == 1) buffers = val;
        else if (sscanf(line, "Cached: %llu kB", &val) == 1) cached = val;
    }
    fclose(fp);
    if (total == 0) return false;
    unsigned long long availTotal = haveAvail ? avail : (free_ + buffers + cached);
    if (total_kb) *total_kb = (size_t)total;
    if (used_kb) *used_kb = (size_t)(total > availTotal ? total - availTotal : 0);
    return true;
}

static bool smallclueTopReadLoadAvg(double load[3]) {
    FILE *fp = fopen("/proc/loadavg", "r");
    if (!fp) return false;
    bool ok = (fscanf(fp, "%lf %lf %lf", &load[0], &load[1], &load[2]) == 3);
    fclose(fp);
    return ok;
}

static int smallclueTopCompareEntries(const void *a, const void *b) {
    const SmallclueTopEntry *ea = (const SmallclueTopEntry *)a;
    const SmallclueTopEntry *eb = (const SmallclueTopEntry *)b;
    if (ea->cpu_percent != eb->cpu_percent) {
        return (ea->cpu_percent > eb->cpu_percent) ? -1 : 1;
    }
    return ea->pid - eb->pid;
}

static size_t smallclueTopCollect(SmallclueTopEntry **out_entries) {
    *out_entries = NULL;
    DIR *dir = opendir("/proc");
    if (!dir) return 0;

    SmallclueTopEntry *entries = NULL;
    size_t count = 0, capacity = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        int pid = atoi(ent->d_name);
        char path[PATH_MAX];

        snprintf(path, sizeof(path), "/proc/%s/stat", ent->d_name);
        FILE *fp = fopen(path, "r");
        if (!fp) continue;
        char buf[1024];
        if (!fgets(buf, sizeof(buf), fp)) {
            fclose(fp);
            continue;
        }
        fclose(fp);

        char *open_paren = strchr(buf, '(');
        char *close_paren = strrchr(buf, ')');
        if (!open_paren || !close_paren || close_paren <= open_paren) continue;
        *close_paren = '\0';
        char *comm_short = open_paren + 1;
        char *rest = close_paren + 1;

        char state = '?';
        int ppid = 0;
        unsigned long utime = 0, stime = 0;
        long rss_pages = 0;
        int n = sscanf(rest,
                       " %c %d %*d %*d %*d %*d %*u %*lu %*lu %*lu %*lu"
                       " %lu %lu %*ld %*ld %*ld %*ld %*ld %*ld %*llu %*lu %ld",
                       &state, &ppid, &utime, &stime, &rss_pages);
        if (n < 5) continue;

        struct stat st;
        uid_t uid = 0;
        snprintf(path, sizeof(path), "/proc/%s", ent->d_name);
        if (stat(path, &st) == 0) uid = st.st_uid;

        char *command = NULL;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", ent->d_name);
        fp = fopen(path, "r");
        if (fp) {
            char cmdline[1024];
            size_t len = fread(cmdline, 1, sizeof(cmdline) - 1, fp);
            fclose(fp);
            if (len > 0) {
                cmdline[len] = '\0';
                for (size_t i = 0; i < len; ++i) {
                    if (cmdline[i] == '\0') cmdline[i] = ' ';
                }
                if (cmdline[len - 1] == ' ') cmdline[len - 1] = '\0';
                if (cmdline[0] != '\0') command = strdup(cmdline);
            }
        }
        if (!command) command = strdup(comm_short);
        if (!command) continue;

        if (count == capacity) {
            size_t new_cap = capacity ? capacity * 2 : 32;
            SmallclueTopEntry *resized = (SmallclueTopEntry *)realloc(entries, new_cap * sizeof(SmallclueTopEntry));
            if (!resized) {
                free(command);
                break;
            }
            entries = resized;
            capacity = new_cap;
        }
        entries[count].pid = pid;
        entries[count].ppid = ppid;
        entries[count].uid = uid;
        entries[count].state = state;
        entries[count].cpu_ticks = (unsigned long long)utime + (unsigned long long)stime;
        long page_kb = sysconf(_SC_PAGESIZE) / 1024;
        if (page_kb <= 0) page_kb = 4;
        entries[count].rss_kb = rss_pages * page_kb;
        entries[count].command = command;
        entries[count].cpu_percent = 0.0;
        entries[count].mem_percent = 0.0;
        count++;
    }
    closedir(dir);
    *out_entries = entries;
    return count;
}

static unsigned long long smallclueTopPrevTicksFor(const SmallclueTopPrevTicks *prev, size_t prev_count, int pid) {
    for (size_t i = 0; i < prev_count; ++i) {
        if (prev[i].pid == pid) return prev[i].cpu_ticks;
    }
    return 0;
}

static int smallclueTopCommand(int argc, char **argv) {
    SmallclueTopKeys keys;
    smallclueTopSetupKeys(&keys);
    smallclueResetGetopt();
    smallclueClearPendingSignals();
    double delay = 3.0;
    int max_iterations = -1;
    bool batch = !isatty(STDOUT_FILENO);

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-d") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "top: option requires an argument -- 'd'\n");
                return 1;
            }
            char *end = NULL;
            delay = strtod(argv[++i], &end);
            if (!end || *end != '\0' || delay <= 0.0) {
                fprintf(stderr, "top: invalid delay '%s'\n", argv[i]);
                return 1;
            }
        } else if (strcmp(arg, "-n") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "top: option requires an argument -- 'n'\n");
                return 1;
            }
            char *end = NULL;
            long count = strtol(argv[++i], &end, 10);
            if (!end || *end != '\0' || count <= 0 || count > INT_MAX) {
                fprintf(stderr, "top: invalid count '%s'\n", argv[i]);
                return 1;
            }
            max_iterations = (int)count;
        } else if (strcmp(arg, "-b") == 0) {
            batch = true;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            fputs("top [-d SECONDS] [-n COUNT] [-b]\n"
                  "  Show real system processes, sorted by %CPU.\n"
                  "  -d SECONDS refresh delay (default 3)\n"
                  "  -n COUNT   exit after COUNT frames (default: run until interrupted)\n"
                  "  -b         batch mode: never clear the screen, print every frame\n",
                  stdout);
            return 0;
        } else {
            fprintf(stderr, "top: unsupported option '%s'\n", arg);
            return 1;
        }
    }

    long ticks_per_sec = sysconf(_SC_CLK_TCK);
    if (ticks_per_sec <= 0) ticks_per_sec = 100;

    /* Take a throwaway baseline sample so the first displayed frame has a
     * meaningful (non-zero) %CPU instead of always reading 0.0 -- matters
     * for the common single-shot `top -b -n 1` scripted invocation, which
     * would otherwise never get a second sample to diff against. */
    SmallclueTopPrevTicks *prev = NULL;
    size_t prev_count = 0;
    unsigned long long prev_total_ticks = 0, prev_idle_ticks = 0;
    struct timespec prev_wall = {0, 0};
    {
        SmallclueTopEntry *baseline = NULL;
        size_t baseline_count = smallclueTopCollect(&baseline);
        prev = (SmallclueTopPrevTicks *)calloc(baseline_count ? baseline_count : 1, sizeof(SmallclueTopPrevTicks));
        if (prev) {
            for (size_t i = 0; i < baseline_count; ++i) {
                prev[i].pid = baseline[i].pid;
                prev[i].cpu_ticks = baseline[i].cpu_ticks;
            }
            prev_count = baseline_count;
        }
        for (size_t i = 0; i < baseline_count; ++i) free(baseline[i].command);
        free(baseline);
        smallclueTopReadProcStatTotal(&prev_total_ticks, &prev_idle_ticks);
        clock_gettime(CLOCK_MONOTONIC, &prev_wall);
        struct timespec primeSleep = {0, 200 * 1000 * 1000};
        nanosleep(&primeSleep, NULL);
    }

    int status = 0;
    int iterations = 0;
    while (1) {
        int abort_status = 0;
        if (smallclueShouldAbort(&abort_status)) {
            status = abort_status;
            break;
        }

        SmallclueTopEntry *entries = NULL;
        size_t count = smallclueTopCollect(&entries);

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double wall_delta = (double)(now.tv_sec - prev_wall.tv_sec) +
                             (double)(now.tv_nsec - prev_wall.tv_nsec) / 1e9;
        if (wall_delta <= 0.0) wall_delta = 0.001;

        unsigned long long total_ticks = 0, idle_ticks = 0;
        smallclueTopReadProcStatTotal(&total_ticks, &idle_ticks);
        unsigned long long total_delta = (total_ticks > prev_total_ticks) ? (total_ticks - prev_total_ticks) : 0;
        unsigned long long idle_delta = (idle_ticks > prev_idle_ticks) ? (idle_ticks - prev_idle_ticks) : 0;
        double aggregate_cpu_pct = (total_delta > 0)
            ? 100.0 * (double)(total_delta - idle_delta) / (double)total_delta
            : 0.0;

        size_t mem_total_kb = 0, mem_used_kb = 0;
        bool haveMem = smallclueTopReadMemInfo(&mem_total_kb, &mem_used_kb);

        for (size_t i = 0; i < count; ++i) {
            unsigned long long prevTicks = smallclueTopPrevTicksFor(prev, prev_count, entries[i].pid);
            unsigned long long deltaTicks = (entries[i].cpu_ticks > prevTicks) ? (entries[i].cpu_ticks - prevTicks) : 0;
            /* %CPU relative to a single core over the elapsed wall-clock
             * interval -- a fully busy single-threaded process reads
             * ~100%, matching real top/ps convention (can exceed 100% for
             * multi-threaded processes spanning multiple cores). */
            entries[i].cpu_percent = 100.0 * (double)deltaTicks / ((double)ticks_per_sec * wall_delta);
            if (haveMem && mem_total_kb > 0) {
                entries[i].mem_percent = 100.0 * (double)entries[i].rss_kb / (double)mem_total_kb;
            }
        }

        qsort(entries, count, sizeof(SmallclueTopEntry), smallclueTopCompareEntries);

        if (!batch && isatty(STDOUT_FILENO)) {
            fputs("\x1b[3J\x1b[H\x1b[2J", stdout);
        } else if (iterations > 0) {
            /* Frames one after another, a blank line apart, as procps
             * top -b writes them. */
            putchar('\n');
        }

        int rows = -1, cols = -1; /* not a screen: every process, lines whole */
        if (!batch && isatty(STDOUT_FILENO)) {
            smallclueGetTerminalSize(&rows, &cols);
        }

        char line[1200]; /* room for the longest command collected */
        double load[3] = {0, 0, 0};
        bool haveLoad = smallclueTopReadLoadAvg(load);
        if (haveLoad) {
            snprintf(line, sizeof(line), "Tasks: %zu total   load average: %.2f, %.2f, %.2f", count, load[0], load[1], load[2]);
        } else {
            snprintf(line, sizeof(line), "Tasks: %zu total", count);
        }
        (void)smallclueTopFitLine(line, cols);
        puts(line);
        snprintf(line, sizeof(line), "Cpu(s): %.1f%% used, %.1f%% idle", aggregate_cpu_pct, 100.0 - aggregate_cpu_pct);
        (void)smallclueTopFitLine(line, cols);
        puts(line);
        if (haveMem) {
            snprintf(line, sizeof(line), "Mem: %zuK total, %zuK used, %zuK free", mem_total_kb,
                     mem_used_kb, mem_total_kb > mem_used_kb ? mem_total_kb - mem_used_kb : 0);
            (void)smallclueTopFitLine(line, cols);
            puts(line);
        }
        if (smallclueColourWanted()) {
            fputs("\n\033[7m", stdout);
            int width = pscalRuntimeDetectWindowCols();
            if (width <= 0) width = 80;
            char head[96];
            snprintf(head, sizeof(head), "  %5s %5s %-8s %s %7s %6s %s", "PID", "PPID", "USER", "S", "%CPU", "%MEM", "COMMAND");
            int raw_len = (int)smallclueTopFitLine(head, width);
            fputs(head, stdout);
            int pad = width - raw_len;
            if (pad < 0) pad = 0;
            if (pad > 0) printf("%*s", pad, "");
            fputs("\033[0m\n", stdout);
        } else {
            printf("\n  %5s %5s %-8s %s %7s %6s %s\n", "PID", "PPID", "USER", "S", "%CPU", "%MEM", "COMMAND");
        }

        size_t visible = count;
        if (rows > 6) {
            size_t cap = (size_t)(rows - 6);
            if (cap < visible) visible = cap;
        }
        for (size_t i = 0; i < visible; ++i) {
            struct passwd *pw = getpwuid(entries[i].uid);
            char user_buf[32];
            if (pw) {
                snprintf(user_buf, sizeof(user_buf), "%s", pw->pw_name);
            } else {
                snprintf(user_buf, sizeof(user_buf), "%d", (int)entries[i].uid);
            }
            snprintf(line, sizeof(line), "  %5d %5d %-8s %c %7.1f %6.1f %s",
                     entries[i].pid, entries[i].ppid, user_buf, entries[i].state,
                     entries[i].cpu_percent, entries[i].mem_percent, entries[i].command);
            (void)smallclueTopFitLine(line, cols);
            puts(line);
        }
        fflush(stdout);

        /* Build next iteration's prev-ticks table directly from the
         * entries we already have in hand -- no need to re-walk /proc. */
        free(prev);
        prev = (SmallclueTopPrevTicks *)calloc(count ? count : 1, sizeof(SmallclueTopPrevTicks));
        if (prev) {
            for (size_t i = 0; i < count; ++i) {
                prev[i].pid = entries[i].pid;
                prev[i].cpu_ticks = entries[i].cpu_ticks;
            }
            prev_count = count;
        } else {
            prev_count = 0;
        }
        prev_total_ticks = total_ticks;
        prev_idle_ticks = idle_ticks;
        prev_wall = now;

        for (size_t i = 0; i < count; ++i) free(entries[i].command);
        free(entries);

        iterations++;
        if (max_iterations > 0 && iterations >= max_iterations) break;

        /* Sleep in slices so a keypress is noticed promptly, instead of one
         * long nanosleep that only ends on a signal. This is what makes 'q'
         * work: the interval is still `delay`, just checked in pieces. */
        const uint64_t drawn = smallclueNowMonoNs();
        double remaining = delay;
        bool quit = false;
        while (remaining > 0.0) {
            double slice = remaining < SMALLCLUE_TOP_POLL_SECONDS
                               ? remaining : SMALLCLUE_TOP_POLL_SECONDS;
            struct timespec ts;
            ts.tv_sec = (time_t)slice;
            ts.tv_nsec = (long)((slice - (double)ts.tv_sec) * 1e9);
            if (ts.tv_nsec < 0) ts.tv_nsec = 0;
            while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
                if (smallclueShouldAbort(&abort_status)) {
                    status = abort_status;
                    smallclueTopRestoreKeys(&keys);
                    free(prev);
                    return status;
                }
            }
            if (smallclueTopQuitRequested(&keys)) {
                quit = true;
                break;
            }
            remaining = delay - (double)(smallclueNowMonoNs() - drawn) / 1e9;
        }
        if (quit) break;
    }

    smallclueTopRestoreKeys(&keys);
    free(prev);
    return status;
}
#endif

typedef struct {
    const char *name;
    int value;
} SmallclueSignalName;

static const SmallclueSignalName kSignalNames[] = {
#ifdef SIGHUP
    {"HUP", SIGHUP},
#endif
#ifdef SIGINT
    {"INT", SIGINT},
#endif
#ifdef SIGQUIT
    {"QUIT", SIGQUIT},
#endif
#ifdef SIGILL
    {"ILL", SIGILL},
#endif
#ifdef SIGABRT
    {"ABRT", SIGABRT},
#endif
#ifdef SIGKILL
    {"KILL", SIGKILL},
#endif
#ifdef SIGALRM
    {"ALRM", SIGALRM},
#endif
#ifdef SIGTERM
    {"TERM", SIGTERM},
#endif
#ifdef SIGUSR1
    {"USR1", SIGUSR1},
#endif
#ifdef SIGUSR2
    {"USR2", SIGUSR2},
#endif
#ifdef SIGPIPE
    {"PIPE", SIGPIPE},
#endif
#ifdef SIGSTOP
    {"STOP", SIGSTOP},
#endif
#ifdef SIGCONT
    {"CONT", SIGCONT},
#endif
#ifdef SIGTSTP
    {"TSTP", SIGTSTP},
#endif
#ifdef SIGTTIN
    {"TTIN", SIGTTIN},
#endif
#ifdef SIGTTOU
    {"TTOU", SIGTTOU},
#endif
#ifdef SIGCHLD
    {"CHLD", SIGCHLD},
#endif
#ifdef SIGWINCH
    {"WINCH", SIGWINCH},
#endif
#ifdef SIGURG
    {"URG", SIGURG},
#endif
#ifdef SIGSEGV
    {"SEGV", SIGSEGV},
#endif
#ifdef SIGBUS
    {"BUS", SIGBUS},
#endif
#ifdef SIGFPE
    {"FPE", SIGFPE},
#endif
#ifdef SIGTRAP
    {"TRAP", SIGTRAP},
#endif
#ifdef SIGSYS
    {"SYS", SIGSYS},
#endif
#ifdef SIGIO
    {"IO", SIGIO},
#endif
#ifdef SIGVTALRM
    {"VTALRM", SIGVTALRM},
#endif
#ifdef SIGPROF
    {"PROF", SIGPROF},
#endif
#ifdef SIGXCPU
    {"XCPU", SIGXCPU},
#endif
#ifdef SIGXFSZ
    {"XFSZ", SIGXFSZ},
#endif
/* Linux's 16 and 30. AOK-Workstation pairs them with the host's two that Linux has not. */
#if defined(SIGSTKFLT)
    {"STKFLT", SIGSTKFLT},
#elif defined(NLIBC_SIGNAL_NUMBERS)
    {"STKFLT", SIGEMT},
#endif
#if defined(SIGPWR)
    {"PWR", SIGPWR},
#elif defined(NLIBC_SIGNAL_NUMBERS)
    {"PWR", SIGINFO},
#endif
/* Second names, which are read and not written. */
#ifdef SIGIO
    {"POLL", SIGIO},
#endif
#ifdef SIGABRT
    {"IOT", SIGABRT},
#endif
#ifdef SIGCHLD
    {"CLD", SIGCHLD},
#endif
};

/* The real-time signals, as a C library leaves them to programs; 0 and 0 where there are none. */
#if defined(NLIBC_SIGNAL_NUMBERS)
enum { kSignalRtMin = 34, kSignalRtMax = 64 };
#elif defined(SIGRTMIN) && defined(SIGRTMAX)
#define kSignalRtMin SIGRTMIN
#define kSignalRtMax SIGRTMAX
#else
enum { kSignalRtMin = 0, kSignalRtMax = 0 };
#endif

/* The name of a signal, by the number that people read; NULL for none. */
static const char *smallclueSignalName(int number, char *buf, size_t size) {
    if (number <= 0) {
        return NULL;
    }
    if (kSignalRtMin != 0 && number >= kSignalRtMin && number <= kSignalRtMax) {
        const int up = number - kSignalRtMin, down = kSignalRtMax - number;
        if (up == 0 || down == 0) {
            snprintf(buf, size, "%s", up == 0 ? "RTMIN" : "RTMAX");
        } else if (up <= (kSignalRtMax - kSignalRtMin) / 2) {
            snprintf(buf, size, "RTMIN+%d", up);
        } else {
            snprintf(buf, size, "RTMAX-%d", down);
        }
        return buf;
    }
    for (size_t i = 0; i < sizeof(kSignalNames) / sizeof(kSignalNames[0]); ++i) {
        if (gnuSignalNumber(kSignalNames[i].value) == number) {
            return kSignalNames[i].name;
        }
    }
    return NULL;
}

static bool smallclueParseSignal(const char *spec, int *out) {
    if (!spec || !*spec) {
        return false;
    }
    if (isdigit((unsigned char)spec[0])) {
        char *end = NULL;
        errno = 0;
        long val = strtol(spec, &end, 10);
        /* 0 is a real signal number to kill(2): it validates the pid and
         * permission and sends nothing, which is the standard "does this
         * process still exist" idiom (`kill -0 $pid`). Rejecting it made
         * that read as "kill: invalid signal '0'". timeout's parser shares
         * this function; `timeout -s 0` is merely useless there, not
         * dangerous, and kill(pid, 0) is what it would do. */
        if (errno != 0 || !end || *end != '\0' || val < 0 || (val >= NSIG && (val < kSignalRtMin || val > kSignalRtMax || val == 0))) {
            return false;
        }
        *out = gnuSignalFromNumber((int)val);
        return true;
    }
    if (strncasecmp(spec, "SIG", 3) == 0) {
        spec += 3;
    }
    for (size_t i = 0; i < sizeof(kSignalNames) / sizeof(kSignalNames[0]); ++i) {
        if (strcasecmp(spec, kSignalNames[i].name) == 0) {
            *out = kSignalNames[i].value;
            return true;
        }
    }
    const bool fromTop = strncasecmp(spec, "RTMAX", 5) == 0;
    if (kSignalRtMin != 0 && (fromTop || strncasecmp(spec, "RTMIN", 5) == 0)) {
        long by = 0;
        if (spec[5] != '\0') {
            char *end = NULL;
            if (spec[5] != (fromTop ? '-' : '+') || !isdigit((unsigned char)spec[6])) {
                return false;
            }
            by = strtol(spec + 6, &end, 10);
            if (*end != '\0') {
                return false;
            }
        }
        if (by < 0 || by > kSignalRtMax - kSignalRtMin) {
            return false;
        }
        *out = fromTop ? kSignalRtMax - (int)by : kSignalRtMin + (int)by;
        return true;
    }
    return false;
}

/* `kill -l` and `kill -L`: the names, and a table with the numbers. */
static void smallclueKillListSignals(bool table) {
    char buf[16];
    size_t width = 0, column = 0;
    for (int number = 1; number < NSIG; ++number) {
        const char *name = smallclueSignalName(number, buf, sizeof(buf));
        if (!name || (kSignalRtMin != 0 && number >= kSignalRtMin)) {
            continue;
        }
        if (table) {
            printf("%2d %-8s%s", number, name, ++column % 7 == 0 ? "\n" : "");
            continue;
        }
        size_t len = strlen(name);
        if (width != 0) {
            bool wrap = width + 1 + len > 78;
            putchar(wrap ? '\n' : ' ');
            width = wrap ? 0 : width + 1;
        }
        fputs(name, stdout);
        width += len;
    }
    if (!table || column % 7 != 0) {
        putchar('\n');
    }
}

/* `kill -l WHAT`: a number's name, a name's number. A status that a shell gave for a
 * command that a signal ended is that signal's (POSIX). */
static bool smallclueKillConvert(const char *what) {
    char buf[16];
    char *end = NULL;
    if (isdigit((unsigned char)what[0])) {
        long number = strtol(what, &end, 10);
        if (*end == '\0' && number > 128 && number < 256) {
            number -= 128;
        }
        const char *name = *end == '\0' && number > 0 && number < 256 ? smallclueSignalName((int)number, buf, sizeof(buf)) : NULL;
        if (name) {
            puts(name);
            return true;
        }
    } else {
        int signo = 0;
        if (smallclueParseSignal(what, &signo)) {
            printf("%d\n", gnuSignalNumber(signo));
            return true;
        }
    }
    fprintf(stderr, "kill: unknown signal name %s\n", what);
    return false;
}

static int smallclueKillCommandOriginal(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: kill [-SIGNAL] pid...\n");
        return 1;
    }
    int signo = SIGTERM;
    int idx = 1;
    if (strcmp(argv[idx], "--") == 0) {
        idx++;
    } else if (argv[idx][0] == '-') {
        const char *spec = argv[idx] + 1;
        if (strcmp(spec, "L") == 0 || strcmp(spec, "-table") == 0) {
            smallclueKillListSignals(true);
            return 0;
        }
        if (strncmp(spec, "-list=", 6) == 0) {
            return smallclueKillConvert(spec + 6) ? 0 : 1;
        }
        if (strcmp(spec, "l") == 0 || strcmp(spec, "-list") == 0) {
            int bad = 0;
            if (idx + 1 >= argc) {
                smallclueKillListSignals(false);
            }
            while (++idx < argc) {
                bad |= !smallclueKillConvert(argv[idx]);
            }
            return bad;
        }
        /* POSIX spells the signal as a separate argument: `kill -s TERM pid`.
         * Without this the 's' was parsed as the signal name itself and the
         * command failed with "invalid signal 's'". */
        if (strncmp(spec, "-signal=", 8) == 0) {
            if (!smallclueParseSignal(spec + 8, &signo)) {
                fprintf(stderr, "kill: invalid signal '%s'\n", spec + 8);
                return 1;
            }
            idx++;
        } else if (strcmp(spec, "s") == 0 || strcmp(spec, "n") == 0 || strcmp(spec, "-signal") == 0) {
            if (idx + 1 >= argc || !smallclueParseSignal(argv[idx + 1], &signo)) {
                fprintf(stderr, "kill: invalid signal '%s'\n",
                        (idx + 1 < argc) ? argv[idx + 1] : "");
                return 1;
            }
            idx += 2;
        } else if (!smallclueParseSignal(spec, &signo)) {
            fprintf(stderr, "kill: invalid signal '%s'\n", spec);
            return 1;
        } else {
            idx++;
        }
        if (idx < argc && strcmp(argv[idx], "--") == 0) {
            idx++;
        }
    }
    if (idx >= argc) {
        fprintf(stderr, "usage: kill [-SIGNAL] pid...\n");
        return 1;
    }
    int status = 0;
    for (; idx < argc; ++idx) {
        char *end = NULL;
        errno = 0;
        const char *arg = argv[idx];
        long pid_val = -1;
        bool is_job = false;

#if defined(PSCAL_TARGET_IOS)
        if (arg && arg[0] == '%') {
            is_job = true;
            const char *p = arg + 1;
            while (isspace((unsigned char)*p)) {
                ++p;
            }
            errno = 0;
            long vis = strtol(p, &end, 10);
            while (end && *end && isspace((unsigned char)*end)) {
                ++end;
            }
            bool ok = (errno == 0 && end && *end == '\0' && vis > 0);
            if (ok) {
                size_t cap = vprocSnapshot(NULL, 0);
                VProcSnapshot *snaps = (cap > 0) ? (VProcSnapshot *)gnuCalloc(cap, sizeof(VProcSnapshot)) : NULL;
                size_t count = snaps ? vprocSnapshot(snaps, cap) : 0;
                /* Prefer matching by synthetic job id to keep numbering stable. */
                for (size_t i = 0; i < count; ++i) {
                    const VProcSnapshot *s = &snaps[i];
                    if (!s || s->pid <= 0) {
                        continue;
                    }
                    int jid = vprocGetJobId(s->pid);
                    if (jid > 0 && jid == vis) {
                        pid_val = s->pid;
                        break;
                    }
                }
                size_t visible = 0;
                for (size_t i = 0; i < count; ++i) {
                    const VProcSnapshot *s = &snaps[i];
                    if (!s || s->pid <= 0) {
                        continue;
                    }
                    if (s->pid == vprocGetShellSelfPid() || pthread_equal(s->tid, pthread_self())) {
                        continue;
                    }
                    if (pid_val > 0) {
                        break;
                    }
                    ++visible;
                    if (visible == (size_t)vis) {
                        pid_val = s->pid;
                        break;
                    }
                }
                free(snaps);
                if (pid_val < 0) {
                    fprintf(stderr, "kill: invalid job '%s'\n", arg);
                    status = 1;
                    continue;
                }
            } else {
                fprintf(stderr, "kill: invalid pid '%s'\n", arg);
                status = 1;
                continue;
            }
        }
#endif

        /* 0 is the caller's own process group, -1 everybody, and below that a group. */
        if (!is_job) {
            pid_val = strtol(arg, &end, 10);
        }

        if (errno != 0 || !end || end == arg || *end != '\0' || (is_job && pid_val <= 0) ||
            pid_val != (long)(pid_t)pid_val) {
            fprintf(stderr, "kill: invalid pid '%s'\n", arg ? arg : "");
            status = 1;
            continue;
        }

#if defined(PSCAL_TARGET_IOS)
        if (vprocKillShim((pid_t)pid_val, signo) != 0) {
            fprintf(stderr, "kill: %s: %s\n", arg, strerror(errno));
            status = 1;
        }
#else
        if (kill((pid_t)pid_val, signo) != 0) {
            fprintf(stderr, "kill: %s: %s\n", arg, strerror(errno));
            status = 1;
        }
#endif
    }
    return status;
}

static int smallclueKillCommand(int argc, char **argv) {
    return smallclueKillCommandOriginal(argc, argv);
}

/* Parses a duration like "5", "2.5", "3s", "1m", "2h", "1d" into seconds. */
static bool smallclueTimeoutParseDuration(const char *s, double *out) {
    if (!s || !*s) return false;
    char *end = NULL;
    errno = 0;
    double v = strtod(s, &end);
    if (errno != 0 || end == s || v < 0) return false;
    double mult = 1.0;
    if (*end != '\0') {
        if (end[1] != '\0') return false;
        switch (*end) {
            case 's': mult = 1.0; break;
            case 'm': mult = 60.0; break;
            case 'h': mult = 3600.0; break;
            case 'd': mult = 86400.0; break;
            default: return false;
        }
    }
    *out = v * mult;
    return true;
}

typedef struct {
    int signal;
    double killAfter;
    bool foreground;
    bool preserveStatus;
    bool verbose;
    bool help;
} SmallclueTimeoutOptions;

/* Short options may share a word, a value may follow in the same word, and of a long option its beginning is
 * enough: no two begin alike. Returns the index of what comes after the options, or -1 after a complaint. */
static int smallclueTimeoutParseOptions(int argc, char **argv, SmallclueTimeoutOptions *options) {
    static const char *const kLongOptions[] = { "foreground", "help", "kill-after", "preserve-status", "signal", "verbose" };
    int argi = 1;
    for (; argi < argc && argv[argi][0] == '-' && argv[argi][1] != '\0'; ++argi) {
        const char *arg = argv[argi];
        const char *letters = arg + 1;
        const char *given = NULL;
        const bool isLong = arg[1] == '-';
        if (isLong) {
            const char *name = arg + 2;
            const size_t length = strcspn(name, "=");
            if (*name == '\0') {
                return argi + 1;
            }
            if (name[length] == '=') {
                given = name + length + 1;
            }
            letters = NULL;
            for (size_t i = 0; length > 0 && i < sizeof(kLongOptions) / sizeof(kLongOptions[0]); ++i) {
                if (strncmp(kLongOptions[i], name, length) == 0) {
                    letters = kLongOptions[i];
                }
            }
        }
        for (; letters && *letters; ++letters) {
            const char letter = *letters;
            if (letter == 's' || letter == 'k') {
                const char *value = given;
                if (!value && !isLong && letters[1] != '\0') {
                    value = letters + 1;
                } else if (!value && argi + 1 < argc) {
                    value = argv[++argi];
                }
                if (!value) {
                    fprintf(stderr, "timeout: option '%s' needs a value\n", arg);
                    return -1;
                }
                if (letter == 's' && !smallclueParseSignal(value, &options->signal)) {
                    fprintf(stderr, "timeout: invalid signal '%s'\n", value);
                    return -1;
                }
                if (letter == 'k' && !smallclueTimeoutParseDuration(value, &options->killAfter)) {
                    fprintf(stderr, "timeout: invalid duration '%s'\n", value);
                    return -1;
                }
                break;
            }
            if (letter == 'f' && !given) {
                options->foreground = true;
            } else if (letter == 'p' && !given) {
                options->preserveStatus = true;
            } else if (letter == 'v' && !given) {
                options->verbose = true;
            } else if (letter == 'h' && isLong && !given) {
                options->help = true;
            } else {
                letters = NULL;
                break;
            }
            if (isLong) {
                break;
            }
        }
        if (!letters) {
            fprintf(stderr, "timeout: unknown option '%s'\n", arg);
            return -1;
        }
    }
    return argi;
}

/* In an app, and where a child is not a process of the host, timeout is no process of its own either. */
#if !defined(PSCAL_TARGET_IOS) && !defined(SMALLCLUE_PLATFORM_SPAWN)
#define SMALLCLUE_TIMEOUT_HAS_ITS_PROCESS 1
#endif

/* What comes for timeout itself goes on to the command, which may have a trap to run, and timeout waits as before. In an
 * app a task takes its signals on its own thread, and several can be here at once. */
static _Thread_local volatile sig_atomic_t tSmallclueTimeoutHeard;

static void smallclueTimeoutHear(int sig) {
    tSmallclueTimeoutHeard = sig;
}

static const int kSmallclueTimeoutPassesOn[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM };
#define SMALLCLUE_TIMEOUT_PASSES_ON (sizeof(kSmallclueTimeoutPassesOn) / sizeof(kSmallclueTimeoutPassesOn[0]))

typedef struct {
    int signal[SMALLCLUE_TIMEOUT_PASSES_ON + 1];
    struct sigaction before[SMALLCLUE_TIMEOUT_PASSES_ON + 1];
    bool caught[SMALLCLUE_TIMEOUT_PASSES_ON + 1];
} SmallclueTimeoutSignals;

/* What is ignored stays ignored, for the command too, but not `limit`, by which the command ends when its time is up.
 * An exec gives what is caught its default action again. */
static void smallclueTimeoutCatch(SmallclueTimeoutSignals *signals, int limit) {
    tSmallclueTimeoutHeard = 0;
    for (size_t i = 0; i <= SMALLCLUE_TIMEOUT_PASSES_ON; ++i) {
        const int sig = i < SMALLCLUE_TIMEOUT_PASSES_ON ? kSmallclueTimeoutPassesOn[i] : limit;
        struct sigaction action;
        memset(&action, 0, sizeof(action));
        action.sa_handler = smallclueTimeoutHear;
        action.sa_flags = SA_RESTART;
        sigemptyset(&action.sa_mask);
        signals->signal[i] = sig;
        signals->caught[i] = sigaction(sig, NULL, &signals->before[i]) == 0 &&
                             (sig == limit || signals->before[i].sa_handler != SIG_IGN) &&
                             sigaction(sig, &action, NULL) == 0;
    }
}

/* In an app the task can go on after timeout, as a subshell's does. The last comes first: it may be one of the others. */
static void smallclueTimeoutLetGo(const SmallclueTimeoutSignals *signals) {
    for (size_t i = SMALLCLUE_TIMEOUT_PASSES_ON + 1; i-- > 0;) {
        if (signals->caught[i]) {
            (void)sigaction(signals->signal[i], &signals->before[i], NULL);
        }
    }
}

static int smallclueTimeoutSignalOnce(pid_t child, int sig, bool foreground) {
#if defined(PSCAL_TARGET_IOS)
    return foreground ? vprocKillShim(child, sig) : vprocKillTree(child, sig);
#elif defined(SMALLCLUE_TIMEOUT_HAS_ITS_PROCESS)
    /* The command itself is named too: it may have a group of its own by now. */
    int rc = kill(child, sig);
    if (!foreground) {
        signal(sig, SIG_IGN);
        (void)kill(0, sig);
    }
    return rc;
#else
    return kill(foreground ? child : -child, sig);
#endif
}

/* A command that is stopped, for instance because it wanted to read the terminal, takes a signal only when it goes on. */
static void smallclueTimeoutSignal(pid_t child, int sig, bool foreground) {
    (void)smallclueTimeoutSignalOnce(child, sig, foreground);
    if (sig != SIGKILL && sig != SIGCONT) {
        (void)smallclueTimeoutSignalOnce(child, SIGCONT, foreground);
    }
}

static void smallclueTimeoutTell(const SmallclueTimeoutOptions *options, int sig, const char *command) {
    if (!options->verbose) {
        return;
    }
    char buf[16];
    const char *name = smallclueSignalName(gnuSignalNumber(sig), buf, sizeof(buf));
    if (name) {
        fprintf(stderr, "timeout: sending signal %s to command '%s'\n", name, command);
        return;
    }
    fprintf(stderr, "timeout: sending signal %d to command '%s'\n", gnuSignalNumber(sig), command);
}

#if defined(PSCAL_TARGET_IOS)
/* A signal that can't be caught cancels timeout's thread, and the command must not outlive it. */
static void smallclueTimeoutCancelled(void *child) {
    smallclueTimeoutSignal(*(pid_t *)child, SIGKILL, false);
}
#endif

/* Runs COMMAND with a wall-clock time limit, sending it a signal (default TERM) if it hasn't exited by then, and
 * escalating to KILL after --kill-after if it's still alive. Polls with waitpid(WNOHANG) rather than relying on
 * SIGALRM/itimers, matching the simple portable style used elsewhere in this file (e.g. init's reap loop). */
static int smallclueTimeoutCommand(int argc, char **argv) {
    SmallclueTimeoutOptions options = { .signal = SIGTERM };
    int argi = smallclueTimeoutParseOptions(argc, argv, &options);
    if (argi < 0) {
        return 125;
    }
    if (options.help) {
        fputs("usage: timeout [-fpv] [-k DURATION] [-s SIGNAL] DURATION COMMAND [ARG...]\n", stdout);
        return 0;
    }
    if (argi >= argc) {
        fprintf(stderr, "timeout: missing duration\n");
        return 125;
    }
    double duration;
    if (!smallclueTimeoutParseDuration(argv[argi], &duration)) {
        fprintf(stderr, "timeout: invalid duration '%s'\n", argv[argi]);
        return 125;
    }
    argi++;
    if (argi >= argc) {
        fprintf(stderr, "timeout: missing command\n");
        return 125;
    }
    char **cmdArgv = &argv[argi];

    SmallclueSpawnAttempt timeoutAttempt = { cmdArgv[0], cmdArgv, 1 };
#if defined(PSCAL_TARGET_IOS)
    /* The command stays in timeout's process group: there it can read the terminal and
     * Ctrl-C reaches it. A group of its own would not reach any further here, because what
     * a shell runs has groups of its own anyway, so the signal goes down the task tree. */
    SmallclueSpawnRequest timeoutRequest = { &timeoutAttempt, 1, 0 };
#elif defined(SMALLCLUE_TIMEOUT_HAS_ITS_PROCESS)
    /* The group is timeout's, and the command is in it. An interactive shell has made it already, and given it the
     * terminal, which a group of the command's own could not read. */
    if (!options.foreground) {
        (void)setpgid(0, 0);
    }
    SmallclueSpawnRequest timeoutRequest = { &timeoutAttempt, 1, 0 };
#else
    SmallclueSpawnRequest timeoutRequest = { &timeoutAttempt, 1, !options.foreground };
#endif
    /* Before the start: a signal may come when the command runs already, and has said so, and timeout has not got
     * any further. */
    SmallclueTimeoutSignals signals;
    smallclueTimeoutCatch(&signals, options.signal);
    pid_t pid = smallclueSpawn(&timeoutRequest);
    if (pid < 0) {
        int spawnError = errno;
        smallclueTimeoutLetGo(&signals);
        fprintf(stderr, "timeout: %s: %s\n", cmdArgv[0], strerror(spawnError));
        /* The spawn looks the command up, or tells what its exec said. Without room for one it is timeout's own failure. */
        switch (spawnError) {
            case ENOENT:
                return 127;
            case EAGAIN:
            case ENOMEM:
            case EMFILE:
            case ENFILE:
                return 125;
            default:
                return 126;
        }
    }
#if defined(SMALLCLUE_TIMEOUT_HAS_ITS_PROCESS)
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);
#elif !defined(PSCAL_TARGET_IOS)
    if (!options.foreground) {
        setpgid(pid, pid);
    }
#endif

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    bool timedOut = false;
    bool signalSent = false;
    bool killSent = false;
    struct timespec signalSentAt = {0, 0};
    int status = 0;
    int waitError = 0;
#if defined(PSCAL_TARGET_IOS)
    int killedBy = 0;
    pthread_cleanup_push(smallclueTimeoutCancelled, &pid);
#endif
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (r < 0 && errno != EINTR) {
            waitError = errno;
            break;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double elapsed = (double)(now.tv_sec - start.tv_sec) +
                          (double)(now.tv_nsec - start.tv_nsec) / 1e9;
#if defined(PSCAL_TARGET_IOS)
        /* Neither of the waits here is a place where a handler runs, and on a thread that is the shell's own a kill
         * cancels nothing. */
        vprocDeliverSignalsHere();
        killedBy = vprocCurrentDyingSignal();
        if (killedBy != 0) {
            smallclueTimeoutCancelled(&pid);
            break;
        }
#endif
        int sig = tSmallclueTimeoutHeard;
        tSmallclueTimeoutHeard = 0;
        bool send = sig != 0;
        if (!send && !timedOut && duration > 0.0 && elapsed >= duration) {
            /* A duration of 0 means no limit, and signal 0 sends nothing. */
            sig = options.signal;
            send = timedOut = true;
        } else if (!send && signalSent && !killSent && options.killAfter > 0.0) {
            double sinceSignal = (double)(now.tv_sec - signalSentAt.tv_sec) +
                                   (double)(now.tv_nsec - signalSentAt.tv_nsec) / 1e9;
            if (sinceSignal >= options.killAfter) {
                sig = SIGKILL;
                send = timedOut = killSent = true;
            }
        }
        if (send) {
            smallclueTimeoutTell(&options, sig, cmdArgv[0]);
            smallclueTimeoutSignal(pid, sig, options.foreground);
            if (!signalSent) {
                signalSent = true;
                signalSentAt = now;
            }
        }
        struct timespec pollInterval = {0, 20 * 1000 * 1000};
        nanosleep(&pollInterval, NULL);
    }
    smallclueTimeoutLetGo(&signals);
#if defined(PSCAL_TARGET_IOS)
    pthread_cleanup_pop(0);
    if (killedBy != 0) {
        return 128 + gnuSignalNumber(killedBy);
    }
#endif
    if (waitError != 0) {
        fprintf(stderr, "timeout: waitpid: %s\n", strerror(waitError));
        return 125;
    }

    /* A command that had to be killed is told from one that went when it was asked to. */
    const bool wasKilled = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    if (timedOut && !options.preserveStatus && !wasKilled) {
        return 124;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (!WIFSIGNALED(status)) return 1;
#if defined(SMALLCLUE_TIMEOUT_HAS_ITS_PROCESS)
    if (!timedOut) {
        /* It ends by the command's signal: a shell stops its loop at Ctrl-C only if the command died of that. */
        const struct rlimit no_core = {0, 0};
        (void)setrlimit(RLIMIT_CORE, &no_core);
        signal(WTERMSIG(status), SIG_DFL);
        (void)raise(WTERMSIG(status));
    }
#endif
    return 128 + gnuSignalNumber(WTERMSIG(status));
}

static FILE *smallclueOpenTempFile(const char *tag) {
#if defined(PSCAL_TARGET_IOS)
    const char *tmp_root = getenv("TMPDIR");
    if (!tmp_root || !*tmp_root) {
        tmp_root = "/tmp";
    }
    const char *name = (tag && *tag) ? tag : "tmp";
    char tmpl[PATH_MAX];
    snprintf(tmpl, sizeof(tmpl), "%s/smallclue-%s-XXXXXX", tmp_root, name);
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return NULL;
    }
    int tracked_fd = vprocHostDup(fd);
    if (tracked_fd >= 0) {
        /* close() is the slot shim, and this is a host descriptor. */
        vprocHostClose(fd);
        fd = tracked_fd;
    }
    FILE *fp = fdopen(fd, "w+b");
    if (!fp) {
        vprocHostClose(fd);
        unlink(tmpl);
        return NULL;
    }
    unlink(tmpl);
    return fp;
#else
    (void)tag;
    return tmpfile();
#endif
}

/* Whether a full-size read on this stream is safe to make.
 *
 * A regular file always has its bytes ready, so an 8KiB read only comes back
 * short at EOF. A pipe, socket or terminal is the opposite: the read waits for
 * a producer, and the producer may be waiting for this pager to draw something
 * first. Those are read a byte at a time instead, which costs nothing that
 * matters -- the pager only ever reads as far as the reader has scrolled. */
static bool pagerStreamIsBulkReadable(FILE *stream) {
    if (!stream) {
        return false;
    }
#if defined(PSCAL_TARGET_IOS)
    if (stream == stdin) {
        return false;
    }
#endif
    int fd = fileno(stream);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode) != 0;
}

/* Opens the spool and takes the stream, reading NOTHING.
 *
 * This used to be pagerCollectLines, which read the whole input before its
 * caller drew a single line. Two things were wrong with that. The visible one
 * is that `less` on a big file showed nothing until the last byte was in.
 * The other is a deadlock: a producer that writes into a pipe and waits on its
 * pager before closing its end waits forever on a pager that will not draw
 * until the pipe closes. Reading is now driven by what the reader asks to see
 * -- pagerBufferFill below. */
static int pagerBufferOpen(const char *cmd_name, const char *path, FILE *stream, PagerBuffer *buffer) {
    if (!stream || !buffer) {
        return 1;
    }

    memset(buffer, 0, sizeof(*buffer));
    buffer->cmd_name = cmd_name;
    buffer->path = path;

    const char *tmp_root = getenv("TMPDIR");
    if (!tmp_root || !*tmp_root) {
        tmp_root = "/tmp";
    }
    char tmpl[PATH_MAX];
    snprintf(tmpl, sizeof(tmpl), "%s/smallclue-pager-XXXXXX", tmp_root);
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        fprintf(stderr, "%s: failed to allocate pager storage: %s\n",
                pager_command_name(cmd_name), strerror(errno));
        return 1;
    }
#if defined(PSCAL_TARGET_IOS)
    /*
     * mkstemp() may bypass vproc's open tracking on iOS. Move the descriptor
     * to a vproc-tracked duplicate so stdio writes are permitted by shim
     * fallback hardening.
     */
    int tracked_fd = vprocHostDup(fd);
    if (tracked_fd >= 0) {
        vprocHostClose(fd);
        fd = tracked_fd;
    }
#endif
    FILE *fp = fdopen(fd, "w+b");
    if (!fp) {
#if defined(PSCAL_TARGET_IOS)
        vprocHostClose(fd);
#else
        close(fd);
#endif
        unlink(tmpl);
        fprintf(stderr, "%s: failed to open pager storage: %s\n",
                pager_command_name(cmd_name), strerror(errno));
        return 1;
    }
    unlink(tmpl);

    if (!pagerBufferEnsureOffsetCapacity(&buffer->offsets, &buffer->offset_cap, 1)) {
        fprintf(stderr, "%s: out of memory\n", pager_command_name(cmd_name));
        fclose(fp);
        return 1;
    }
    buffer->offsets[buffer->offset_count++] = 0;
    buffer->file = fp;
    buffer->source = stream;
    buffer->source_bulk = pagerStreamIsBulkReadable(stream);
    return 0;
}

/* Adds `len` bytes to the spool and records where each line inside them
 * begins. offsets[] always ends with the start of the line currently being
 * read, so line_count -- one less than offset_count -- counts only the lines
 * that are complete. */
static int pagerBufferAppend(PagerBuffer *buffer, const char *data, size_t len) {
    if (len == 0) {
        return 0;
    }
    int write_err = 0;
    if (!smallclueWriteFullyStream(buffer->file, data, len, &write_err)) {
        fprintf(stderr, "%s: failed to buffer pager input: %s\n",
                pager_command_name(buffer->cmd_name),
                strerror(write_err ? write_err : EIO));
        return 1;
    }
    for (size_t i = 0; i < len; ++i) {
        if (data[i] != '\n') {
            continue;
        }
        if (!pagerBufferEnsureOffsetCapacity(&buffer->offsets, &buffer->offset_cap,
                                             buffer->offset_count + 1)) {
            fprintf(stderr, "%s: out of memory\n", pager_command_name(buffer->cmd_name));
            return 1;
        }
        buffer->offsets[buffer->offset_count++] = buffer->length + i + 1;
    }
    buffer->length += len;
    buffer->line_count = buffer->offset_count - 1;
    return 0;
}

/* The stream is over. A trailing line with no newline on it is a line too, and
 * it only becomes countable once nothing more can arrive to finish it. */
static void pagerBufferEndSource(PagerBuffer *buffer) {
    buffer->source = NULL;
    buffer->source_done = true;
    if (buffer->offset_count > 0 &&
        buffer->offsets[buffer->offset_count - 1] != buffer->length &&
        pagerBufferEnsureOffsetCapacity(&buffer->offsets, &buffer->offset_cap,
                                        buffer->offset_count + 1)) {
        buffer->offsets[buffer->offset_count++] = buffer->length;
    }
    buffer->line_count = (buffer->offset_count > 0) ? (buffer->offset_count - 1) : 0;
}

/* Reads until the buffer holds `want` complete lines, or until the stream
 * ends. Returns 0, or 1 once the failure has been reported -- and after a
 * failure the lines already read stay readable, which is more than the
 * read-it-all version offered. */
static int pagerBufferFill(PagerBuffer *buffer, size_t want) {
    if (!buffer || !buffer->file) {
        return 1;
    }
    if (buffer->source == NULL) {
        return buffer->source_failed ? 1 : 0;
    }
    if (buffer->line_count >= want) {
        return 0;
    }
    /* A stream opened for update needs a positioning call between a read and
     * the write after it, and pagerReadLogicalLine has very likely just read. */
    if (fseeko(buffer->file, 0, SEEK_END) != 0) {
        fprintf(stderr, "%s: pager storage: %s\n",
                pager_command_name(buffer->cmd_name), strerror(errno));
        buffer->source_failed = true;
        pagerBufferEndSource(buffer);
        return 1;
    }

    char chunk[8192];
    while (buffer->source != NULL && buffer->line_count < want) {
        size_t got = 0;
        bool at_end = false;
        if (buffer->source_bulk) {
            int read_err = 0;
            ssize_t n = smallclueReadStream(buffer->source, chunk, sizeof(chunk), &read_err);
            if (n < 0 || (read_err != 0 && read_err != EINTR)) {
                fprintf(stderr, "%s: %s: %s\n",
                        pager_command_name(buffer->cmd_name),
                        buffer->path ? buffer->path : "(stdin)",
                        strerror(read_err ? read_err : (errno ? errno : EIO)));
                buffer->source_failed = true;
                pagerBufferEndSource(buffer);
                return 1;
            }
            got = (size_t) n;
            /* SIGWINCH arrives during a fill now that filling happens inside
             * the session, and the handler is deliberately not SA_RESTART. */
            if (read_err == EINTR) {
                clearerr(buffer->source);
            } else {
                at_end = (n == 0);
            }
        } else {
            size_t staged_lines = 0;
            while (got < sizeof(chunk)) {
                int c = fgetc(buffer->source);
                if (c == EOF) {
                    if (ferror(buffer->source)) {
                        if (errno == EINTR) {
                            clearerr(buffer->source);
                            continue;
                        }
                        fprintf(stderr, "%s: %s: %s\n",
                                pager_command_name(buffer->cmd_name),
                                buffer->path ? buffer->path : "(stdin)",
                                strerror(errno ? errno : EIO));
                        buffer->source_failed = true;
                    }
                    at_end = true;
                    break;
                }
                chunk[got++] = (char) c;
                if (c == '\n' && ++staged_lines + buffer->line_count >= want) {
                    break;
                }
            }
        }
        if (got > 0 && pagerBufferAppend(buffer, chunk, got) != 0) {
            buffer->source_failed = true;
            pagerBufferEndSource(buffer);
            return 1;
        }
        if (at_end) {
            bool failed = buffer->source_failed;
            pagerBufferEndSource(buffer);
            return failed ? 1 : 0;
        }
    }
    return 0;
}

/* colour == false strips markers instead of expanding them, which is what a
 * redirected or NO_COLOR run wants: the text, with nothing added. */
static void smallclueSanitizeAndPrintEx(const char *data, size_t len, FILE *out,
                                        bool marks, bool colour) {
    if (!data) return;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)data[i];
        if (c == '\0') break;
        if (marks && c == MD_MARK && i + 1 < len) {
            const char *sgr = markdownSgrForMark(data[i + 1]);
            if (sgr) {
                if (colour) {
                    fputs(sgr, out);
                }
                i++;
                continue;
            }
        }
        if (c == 0x7F) {
            fputc('^', out);
            fputc('?', out);
        } else if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
            fputc('^', out);
            fputc(c + 0x40, out);
        } else {
            fputc(c, out);
        }
    }
}

/* What begins at s, in a line of len bytes: how many bytes it is, and (in *width) the columns it takes at column col.
 * An escape sequence takes none: that is a CSI such as a colour's, a string such as OSC 8's link up to its BEL or
 * ESC \\, or ESC and one character. Without raw it is shown as ^[ and the rest of it as text. */
static size_t pagerNextCell(const char *s, size_t len, const PagerBuffer *buffer, size_t col, size_t *width) {
    const unsigned char *u = (const unsigned char *)s;
    const bool raw = buffer->raw_mode;
    *width = 0;
    if (u[0] == MD_MARK && buffer->sgr_marks && len > 1 && markdownSgrForMark(s[1])) return MD_MARK_LEN;
    if (u[0] == 0x1b && raw) {
        size_t i = 1;
        if (len < 2) return len;
        if (u[1] == '[') {
            for (i = 2; i < len && u[i] >= 0x20 && u[i] < 0x40;) i++;
            return i < len ? i + 1 : len;
        }
        if (strchr("]P_^X", u[1])) {
            for (i = 2; i < len; i++) {
                if (u[i] == 0x07) return i + 1;
                if (u[i] == 0x1b) return i + 1 < len && u[i + 1] == '\\' ? i + 2 : i;
            }
            return len;
        }
        return 2;
    }
    if (u[0] == '\t') {
        *width = 8 - col % 8;
        return 1;
    }
    if (u[0] < 0x20 || u[0] == 0x7f) {
        *width = raw || u[0] == '\r' ? 0 : 2;
        return 1;
    }
    size_t n = gnuUtf8SeqLen(u, len);
    *width = 1;
    if (n < 2) return 1;
    unsigned long c = u[0] & (0x7f >> n);
    for (size_t i = 1; i < n; i++) c = c << 6 | (u[i] & 0x3f);
    if ((c >= 0x300 && c < 0x370) || (c >= 0x200b && c < 0x2010) || (c >= 0xfe00 && c < 0xfe10)) {
        *width = 0;
    } else if ((c >= 0x1100 && c < 0x1160) || (c >= 0x2e80 && c < 0xa4d0) || (c >= 0xac00 && c < 0xd7a4) ||
               (c >= 0xf900 && c < 0xfb00) || (c >= 0xff00 && c < 0xff61) || (c >= 0x1f300 && c < 0x1f650) ||
               (c >= 0x1f900 && c < 0x1fa00) || (c >= 0x20000 && c < 0x40000)) {
        *width = 2;
    }
    return n;
}

/* An escape sequence that ends or begins a colour or a link, for text that isn't shown itself. The others, such as the
 * CSI K of grep's colours, would change what is on the screen by then. */
static bool pagerIsStyle(const PagerBuffer *buffer, const char *s, size_t n) {
    if (s[0] == MD_MARK) return buffer->sgr_marks && n == MD_MARK_LEN;
    return buffer->raw_mode && s[0] == 0x1b && n > 2 && (s[1] == ']' || (s[1] == '[' && s[n - 1] == 'm'));
}

static void pagerPrintCell(const PagerBuffer *buffer, const char *s, size_t n, bool colour) {
    if (buffer->raw_mode) fwrite(s, 1, n, stdout);
    else smallclueSanitizeAndPrintEx(s, n, stdout, buffer->sgr_marks, colour);
}

/* A place in the text: a line, and which of the rows that it takes on the screen. */
typedef struct {
    size_t line, row;
} PagerPlace;

/* Goes one cell on in a line that wraps at cols. A tab ends at the edge at the latest. */
static size_t pagerStep(const PagerBuffer *buffer, const char *s, size_t len, size_t cols, size_t *col, size_t *row) {
    size_t width;
    size_t n = pagerNextCell(s, len, buffer, *col, &width);
    if (*s == '\t' && *col < cols && width > cols - *col) width = cols - *col;
    if (width && *col && *col + width > cols) {
        (*row)++;
        *col = 0;
        if (*s == '\t') width = cols < 8 ? cols : 8;
    }
    *col += width;
    return n;
}

static size_t pagerLineRows(const PagerBuffer *buffer, size_t index, size_t cols) {
    if (buffer->chop_lines) return 1;
    bool had_newline = false;
    char *line = pagerReadLogicalLine(buffer, index, &had_newline);
    size_t col = 0, row = 0, len = line ? strlen(line) : 0;
    for (size_t i = 0; i < len;) i += pagerStep(buffer, line + i, len - i, cols, &col, &row);
    free(line);
    return row + 1;
}

/* Prints the rows of a line from `first` on, `most` at most, and returns how many the line has. `target` in it, if any,
 * is marked. The terminal wraps, so that a long line can be copied from it in one piece. */
static size_t pagerPrintRows(const PagerBuffer *buffer, const char *line, size_t first, size_t most, size_t cols,
                             const char *target, bool colour_ok) {
    const bool colour = buffer->sgr_marks && colour_ok;
    const char *hit = target && *target && colour_ok ? strstr(line, target) : NULL;
    const char *hit_end = hit ? hit + strlen(target) : NULL;
    size_t col = 0, row = 0, len = strlen(line);
    for (size_t i = 0; i < len;) {
        const char *cell = line + i;
        size_t from = col, before = row;
        size_t n = pagerStep(buffer, cell, len - i, cols, &col, &row);
        const bool shown = row >= first && row - first < most;
        if (row != before) {
            /* What takes two columns doesn't begin in the last one. */
            for (; shown && before >= first && from < cols; from++) fputc(' ', stdout);
            from = 0;
        }
        if (cell == hit) fputs("\x1b[7m", stdout);
        if (*cell == '\t') {
            for (; shown && from < col; from++) fputc(' ', stdout);
        } else if (pagerIsStyle(buffer, cell, n) ||
                   /* At the edge a CSI K would take the last character with it. */
                   (shown && !(buffer->raw_mode && *cell == 0x1b && col >= cols && cell[n - 1] == 'K'))) {
            pagerPrintCell(buffer, cell, n, colour);
        }
        i += n;
        if (hit && line + i >= hit_end) {
            fputs("\x1b[0m", stdout);
            hit = NULL;
        }
    }
    return row + 1;
}

/* less -S: a line that is too long ends at the edge of the screen, with a > there. */
static void pagerPrintChopped(const PagerBuffer *buffer, const char *line, bool colour_ok, size_t cols) {
    size_t len = strlen(line), width = 0, w;
    for (size_t i = 0; i < len; width += w) i += pagerNextCell(line + i, len - i, buffer, width, &w);
    const bool chop = cols > 1 && width > cols;
    bool cut = false;
    width = 0;
    for (size_t i = 0; i < len;) {
        size_t n = pagerNextCell(line + i, len - i, buffer, width, &w);
        if (chop && !cut && width + w > cols - 1) {
            cut = true;
            while (width++ < cols - 1) fputc(' ', stdout);
            fputs(colour_ok ? "\x1b[7m>\x1b[27m" : ">", stdout);
        }
        if (!cut || pagerIsStyle(buffer, line + i, n)) pagerPrintCell(buffer, line + i, n, buffer->sgr_marks && colour_ok);
        width += w;
        i += n;
    }
}

/* Whether there is nothing at `place` or behind it. This reads on until it is known. */
static bool pagerAtEnd(PagerBuffer *buffer, PagerPlace place) {
    pagerBufferFill(buffer, place.line + 1);
    return place.line >= buffer->line_count;
}

/* Goes n rows on, or to the end; returns how many it went. */
static size_t pagerForward(PagerBuffer *buffer, PagerPlace *place, size_t n, size_t cols) {
    size_t gone = 0;
    while (gone < n && !pagerAtEnd(buffer, *place)) {
        size_t rows = pagerLineRows(buffer, place->line, cols);
        size_t left = rows > place->row ? rows - place->row : 1;
        if (left > n - gone) {
            place->row += n - gone;
            return n;
        }
        gone += left;
        place->line++;
        place->row = 0;
    }
    return gone;
}

static void pagerBack(const PagerBuffer *buffer, PagerPlace *place, size_t n, size_t cols) {
    while (n && (place->line || place->row)) {
        if (!place->row) place->row = pagerLineRows(buffer, --place->line, cols);
        size_t step = n < place->row ? n : place->row;
        place->row -= step;
        n -= step;
    }
}

/* less -F: all of the input fits on one screen. */
static bool pagerFitsOneScreen(PagerBuffer *buffer, int page_rows, size_t cols) {
    PagerPlace place = {0, 0};
    pagerForward(buffer, &place, (size_t)page_rows, cols);
    return pagerAtEnd(buffer, place) && !buffer->source_failed;
}

static void pagerRenderPage(PagerBuffer *buffer, PagerPlace place, int page_rows, size_t cols, const char *highlight_target) {
    if (!buffer || !buffer->file || !buffer->offsets) {
        return;
    }
    /* Whether this terminal takes SGR at all. It gates the reverse video that
     * marks the picked link, and the markers of a markdown render. */
    const bool colour_ok = smallclueColourWanted();
    if (page_rows == PAGER_WHOLE) {
        page_rows = INT_MAX; /* It all fits: it goes where the cursor is, and stays there. */
    } else if (isatty(STDOUT_FILENO)) {
        fputs("\x1b[2J\x1b[H", stdout);
    } else {
        fputc('\n', stdout);
    }
    for (size_t left = (size_t)page_rows; left && !pagerAtEnd(buffer, place); place.line++, place.row = 0) {
        bool had_newline = false;
        char *line = pagerReadLogicalLine(buffer, place.line, &had_newline);
        if (!line) {
            continue;
        }
        size_t rows = 1;
        if (buffer->chop_lines) {
            pagerPrintChopped(buffer, line, colour_ok, cols);
        } else {
            rows = pagerPrintRows(buffer, line, place.row, left, cols, highlight_target, colour_ok);
        }
        fputc('\n', stdout);
        rows = rows > place.row ? rows - place.row : 1;
        left -= rows < left ? rows : left;
        free(line);
    }
    fflush(stdout);
}

/* How many bytes of s fit in width columns, and (in *used) the columns they
 * take. A byte that does not decode counts as one column, as every byte does
 * in the C locale: there a non-ASCII name leaves the bar short, never wrapped. */
static size_t pagerFitColumns(const char *s, int width, int *used) {
    mbstate_t st;
    memset(&st, 0, sizeof(st));
    size_t len = strlen(s), pos = 0;
    int cols = 0;
    while (pos < len) {
        wchar_t wc;
        size_t n = mbrtowc(&wc, s + pos, len - pos, &st);
        int w = 1;
        if (n == (size_t)-1 || n == (size_t)-2) {
            memset(&st, 0, sizeof(st));
            n = 1;
        } else {
            if (n == 0) n = 1;
            w = wcwidth(wc);
            if (w < 0) w = 1;
        }
        if (cols + w > width) break;
        cols += w;
        pos += n;
    }
    *used = cols;
    return pos;
}

static int pagerPromptAndRead(const char *cmd_name, const char *detail) {
    const char *label = pager_command_name(cmd_name);
    bool md_mode = (label && strcmp(label, "md") == 0);
    bool color = smallclueColourWanted();
    const char *keys = md_mode ? "Space=advance, b=prev, arrows=scroll, [ ]=pick link, Enter=open, o=links, q=back, Q=quit"
                     : (detail && *detail) ? "Space=advance, b=prev, arrows=scroll, q=next file, Q=exit"
                     : "Space=advance, b=prev, arrows=scroll, q=quit";
    char prompt[512];
    if (detail && *detail) {
        snprintf(prompt, sizeof(prompt), "--%s %s-- (%s)", label, detail, keys);
    } else {
        snprintf(prompt, sizeof(prompt), "--%s-- (%s)", label, keys);
    }
    /* One line, cut short of the last column. A prompt the terminal wraps
     * scrolls the top of the page off the screen (md's is wider than a
     * phone's three times over), and the \r\x1b[K below clears only its last
     * line. With colour the reverse-video bar spans the window, as the
     * headers of top and watch do. */
    int cols = pscalRuntimeDetectWindowCols();
    if (cols <= 1) cols = 80;
    int used = 0;
    size_t fit = pagerFitColumns(prompt, cols - 1, &used);
    if (color) {
        fprintf(stdout, "\r\033[7m%.*s%*s\033[0m", (int)fit, prompt, cols - used, "");
    } else {
        fprintf(stdout, "\r%.*s ", (int)fit, prompt);
    }
    fflush(stdout);
    int key = pager_read_key();
    fputs("\r\x1b[K", stdout);
    fflush(stdout);
    return key;
}

static _Thread_local int pager_last_exit_key = 'q';
static _Thread_local int pager_last_md_link_index = -1;
static _Thread_local const MarkdownLinkList *pager_active_md_links = NULL;

static int pagerLastExitKey(void) {
    return pager_last_exit_key;
}

static int pagerLastMdLinkIndex(void) {
    return pager_last_md_link_index;
}

/* Armed immediately before the one pager_file call that renders markdown, and
 * cleared by it. Sticky would mean a later `less` of an arbitrary file
 * inherited the permission to expand markers. */
static _Thread_local bool pager_sgr_marks = false;

static void pagerSetSgrMarks(bool on) {
    pager_sgr_marks = on;
}

static void pagerSetActiveMarkdownLinks(const MarkdownLinkList *links) {
    pager_active_md_links = links;
}

static char *pagerReadLogicalLine(const PagerBuffer *buffer, size_t line_index, bool *had_newline) {
    if (!buffer || !buffer->file || !buffer->offsets || line_index >= buffer->line_count) {
        return NULL;
    }
    size_t begin = buffer->offsets[line_index];
    size_t finish = buffer->offsets[line_index + 1];
    if (finish > buffer->length) {
        finish = buffer->length;
    }
    size_t raw_len = (finish > begin) ? (finish - begin) : 0;
    char *line = (char *)malloc(raw_len + 1);
    if (!line) {
        return NULL;
    }
    if (had_newline) {
        *had_newline = false;
    }
    if (raw_len == 0) {
        line[0] = '\0';
        return line;
    }
    if (fseeko(buffer->file, (off_t)begin, SEEK_SET) != 0) {
        free(line);
        return NULL;
    }
    size_t read_bytes = fread(line, 1, raw_len, buffer->file);
    if (read_bytes != raw_len) {
        free(line);
        return NULL;
    }
    size_t len = raw_len;
    if (len > 0 && line[len - 1] == '\n') {
        len--;
        if (had_newline) {
            *had_newline = true;
        }
    }
    line[len] = '\0';
    return line;
}

static int markdownLinkListFindTargetIndex(const MarkdownLinkList *links, const char *target) {
    if (!links || !target || !*target) {
        return -1;
    }
    for (size_t i = 0; i < links->count; ++i) {
        if (links->items[i].target && strcmp(links->items[i].target, target) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static bool pagerIndexListContains(const size_t *items, size_t count, size_t value) {
    for (size_t i = 0; i < count; ++i) {
        if (items[i] == value) {
            return true;
        }
    }
    return false;
}

static size_t pagerFindIndexPosition(const size_t *items, size_t count, size_t value) {
    for (size_t i = 0; i < count; ++i) {
        if (items[i] == value) {
            return i;
        }
    }
    return SIZE_MAX;
}

static size_t *pagerCollectVisibleMdLinkIndices(const PagerBuffer *buffer,
                                                size_t start,
                                                int page_rows,
                                                const MarkdownLinkList *links,
                                                size_t *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!buffer || !links || !count_out || links->count == 0) {
        return NULL;
    }
    if (page_rows < 1) {
        page_rows = 1;
    }
    size_t end = start + (size_t)page_rows;
    if (end > buffer->line_count) {
        end = buffer->line_count;
    }

    size_t *indices = NULL;
    size_t count = 0;
    size_t capacity = 0;

    for (size_t line_index = start; line_index < end; ++line_index) {
        bool had_newline = false;
        char *line = pagerReadLogicalLine(buffer, line_index, &had_newline);
        if (!line) {
            continue;
        }
        const char *p = line;
        while (*p) {
            const char *open = strchr(p, '[');
            if (!open) {
                break;
            }
            const char *digits = open + 1;
            if (!isdigit((unsigned char)*digits)) {
                p = open + 1;
                continue;
            }
            char *endptr = NULL;
            long marker = strtol(digits, &endptr, 10);
            if (endptr && *endptr == ']' && marker > 0) {
                size_t link_index = (size_t)(marker - 1);
                if (link_index < links->count && !pagerIndexListContains(indices, count, link_index)) {
                    if (count == capacity) {
                        size_t new_capacity = (capacity == 0) ? 8 : capacity * 2;
                        size_t *resized = (size_t *)realloc(indices, new_capacity * sizeof(size_t));
                        if (!resized) {
                            free(line);
                            free(indices);
                            *count_out = 0;
                            return NULL;
                        }
                        indices = resized;
                        capacity = new_capacity;
                    }
                    indices[count++] = link_index;
                }
                p = endptr + 1;
                continue;
            }
            p = open + 1;
        }
        free(line);
    }
    *count_out = count;
    return indices;
}

/* Per task. This was deferred pending "which thread does a native program's
   signal arrive on?" -- the answer is the program's own: the shim records the
   handler and calls it from native_checkpoint -> nlibc_deliver_signals on the
   thread making the syscall (kernel/native.c, kernel/native_libc.c). So
   thread-local is correct rather than merely harmless, and two pagers resizing
   at once no longer share one flag. */
static __thread volatile sig_atomic_t g_pager_sigwinch_received = 0;

static void pagerSigwinchHandler(int signo) {
    if (signo == SIGWINCH) {
        g_pager_sigwinch_received = 1;
    }
}

static int pager_terminal_rows(void);
static size_t pagerCols(void) {
    int cols = pager_terminal_cols();
    return cols > 0 ? (size_t)cols : 1;
}

static int pagerInteractiveSession(const char *cmd_name,
                                   const char *detail,
                                   PagerBuffer *buffer,
                                   int page_rows) {
    if (page_rows < 1) {
        page_rows = 1;
    }
    /* Only what is drawn is read, a screenful to begin with: this is the whole
     * point of the change -- draw as soon as there is something to draw, and
     * let the reader pull the rest. */
    int ret = pagerBufferFill(buffer, 1);
    if (!buffer || buffer->line_count == 0) {
        pager_last_exit_key = 'q';
        pager_last_md_link_index = -1;
        return ret;
    }

    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = pagerSigwinchHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGWINCH, &sa, &old_sa);

    const char *label = pager_command_name(cmd_name);
    bool md_mode = (label && strcmp(label, "md") == 0);
    const MarkdownLinkList *md_links = md_mode ? pager_active_md_links : NULL;
    PagerPlace top = {0, 0}, bottom = top; /* of the page, and behind it */
    size_t cols = 1;
    bool redraw = true;
    size_t selected_md_link_index = SIZE_MAX;

    while (1) {
        if (redraw) {
            cols = pagerCols();
            if (top.row) { /* after a change of the width the line may have fewer */
                size_t rows = pagerLineRows(buffer, top.line, cols);
                if (top.row >= rows) top.row = rows - 1;
            }
            /* Whatever moved the view, the lines it now shows have to exist
             * before they can be drawn. */
            bottom = top;
            pagerForward(buffer, &bottom, (size_t) page_rows, cols);
            char *highlight = NULL;
            if (md_links && selected_md_link_index != SIZE_MAX &&
                selected_md_link_index < md_links->count) {
                char marker[32];
                snprintf(marker, sizeof(marker), "[%zu]", selected_md_link_index + 1);
                size_t marker_len = strlen(marker);
                highlight = (char *)malloc(marker_len + 1);
                if (highlight) {
                    memcpy(highlight, marker, marker_len + 1);
                }
            }
            pagerRenderPage(buffer, top, page_rows, cols, highlight);
            free(highlight);
            redraw = false;
        }
        /* Which link [ ] has landed on is normally said in reverse video by
         * pagerRenderPage. A terminal that refuses SGR gets told in words
         * instead -- without it Enter opens something the reader cannot see
         * they have selected, which is a worse answer than a little colour. */
        char detail_buf[160];
        const char *detail_shown = detail;
        if (md_links && selected_md_link_index != SIZE_MAX &&
            selected_md_link_index < md_links->count && !smallclueColourWanted()) {
            snprintf(detail_buf, sizeof(detail_buf), "%s%slink %zu/%zu",
                     detail ? detail : "",
                     (detail && *detail) ? " " : "",
                     selected_md_link_index + 1, md_links->count);
            detail_shown = detail_buf;
        }
        int key = pagerPromptAndRead(cmd_name, detail_shown);
        switch (key) {
            case PAGER_KEY_RESIZE:
                g_pager_sigwinch_received = 0;
                {
                    int new_rows = pager_terminal_rows();
                    page_rows = (new_rows > 1) ? new_rows - 1 : new_rows;
                    if (page_rows < 1) page_rows = 1;
                }
                redraw = true;
                break;
            case 'q':
            case 'Q':
            case 3:
            case 4:
                pager_last_exit_key = key;
                pager_last_md_link_index = -1;
                goto done;
            case 'o':
            case 'O':
                pager_last_exit_key = key;
                pager_last_md_link_index = -1;
                goto done;
            case ' ':
            case PAGER_KEY_PAGE_DOWN: {
                if (!pagerAtEnd(buffer, bottom)) {
                    /* The last page is a full one. */
                    top = bottom;
                    size_t have = pagerForward(buffer, &bottom, (size_t) page_rows, cols);
                    pagerBack(buffer, &top, (size_t) page_rows - have, cols);
                    redraw = true;
                } else if (key == ' ') {
                    pager_last_exit_key = ' ';
                    pager_last_md_link_index = -1;
                    goto done;
                } else {
                    pagerBell();
                }
                break;
            }
            case 'b':
            case 'B':
            case PAGER_KEY_PAGE_UP: {
                if (top.line || top.row) {
                    pagerBack(buffer, &top, (size_t) page_rows, cols);
                    redraw = true;
                } else {
                    pagerBell();
                }
                break;
            }
            case '[':
            case ']': {
                if (!md_links || md_links->count == 0) {
                    pagerBell();
                    break;
                }
                size_t visible_count = 0;
                size_t *visible = pagerCollectVisibleMdLinkIndices(buffer, top.line, (int)(bottom.line - top.line + (bottom.row != 0)), md_links, &visible_count);
                if (!visible || visible_count == 0) {
                    free(visible);
                    pagerBell();
                    break;
                }
                bool reverse = (key == '[');
                size_t pos = pagerFindIndexPosition(visible, visible_count, selected_md_link_index);
                if (pos == SIZE_MAX) {
                    pos = reverse ? (visible_count - 1) : 0;
                } else if (reverse) {
                    pos = (pos == 0) ? (visible_count - 1) : (pos - 1);
                } else {
                    pos = (pos + 1) % visible_count;
                }
                selected_md_link_index = visible[pos];
                pager_last_md_link_index = (int)selected_md_link_index;
                free(visible);
                redraw = true;
                break;
            }
            case '\n':
            case '\r':
                if (md_links &&
                    selected_md_link_index != SIZE_MAX &&
                    selected_md_link_index < md_links->count) {
                    pager_last_md_link_index = (int)selected_md_link_index;
                    pager_last_exit_key = 'o';
                    goto done;
                }
                /* fall through */
            case PAGER_KEY_ARROW_DOWN: {
                if (!pagerAtEnd(buffer, bottom)) {
                    pagerForward(buffer, &top, 1, cols);
                    redraw = true;
                } else {
                    pagerBell();
                }
                break;
            }
            case PAGER_KEY_ARROW_UP: {
                if (top.line || top.row) {
                    pagerBack(buffer, &top, 1, cols);
                    redraw = true;
                } else {
                    pagerBell();
                }
                break;
            }
            default:
                // Ignore other keys
                break;
        }
    }
    pager_last_exit_key = 'q';
    pager_last_md_link_index = -1;
done:
    sigaction(SIGWINCH, &old_sa, NULL);
    return buffer->source_failed ? 1 : ret;
}

static const char *pager_command_name(const char *name) {
    return (name && *name) ? name : "pager";
}

static bool pagerDebugEnabled(void) {
    /* Per task: the cache is cheap to rebuild and the environment it reads is
       the invoking program's, not the app's. */
    static __thread int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("PSCALI_PAGER_DEBUG");
        enabled = (env && *env && strcmp(env, "0") != 0) ? 1 : 0;
    }
    return enabled == 1;
}

static void pagerDebugLogf(const char *format, ...) {
    if (!pagerDebugEnabled() || !format) {
        return;
    }
    char buf[512];
    va_list args;
    va_start(args, format);
    vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
#if defined(PSCAL_TARGET_IOS)
    if (pscalRuntimeDebugLog) {
        pscalRuntimeDebugLog(buf);
        return;
    }
#endif
    fprintf(stderr, "%s\n", buf);
}

/* Per invocation. A native program is a C function on a guest task's thread,
   not a process, so a cached "already initialised" flag would make the SECOND
   pager in an app session skip its own setup and read the first one's cursor.
   Not deferred like g_pager_sigwinch_received -- there is no signal-delivery
   question here, this is ordinary per-run state. */
static __thread bool pager_test_input_initialized = false;
static __thread const char *pager_test_input_cursor = NULL;
static __thread size_t pager_test_input_remaining = 0;

static void pagerInitTestInput(void) {
    if (pager_test_input_initialized) {
        return;
    }
    pager_test_input_initialized = true;
    const char *env = getenv("PSCALI_PAGER_TEST_INPUT");
    if (env && *env) {
        pager_test_input_cursor = env;
        pager_test_input_remaining = strlen(env);
    }
}

static bool pagerTestInputHasData(void) {
    pagerInitTestInput();
    return pager_test_input_cursor && pager_test_input_remaining > 0;
}

static int pagerTestInputNext(void) {
    if (!pagerTestInputHasData()) {
        return EOF;
    }
    int ch = (unsigned char)*pager_test_input_cursor;
    pager_test_input_cursor++;
    pager_test_input_remaining--;
    return ch;
}

static _Thread_local int pager_control_fd_value = -2;
#if defined(PSCAL_TARGET_IOS)
static _Thread_local bool pager_session_queue_enabled = false;
#endif
static _Thread_local int pager_observed_rows = 0;
static _Thread_local int pager_observed_cols = 0;

// Duplicate an FD for pager control input only if it can be read from.
static int pagerDupForRead(int fd) {
    int dup_fd = dup(fd);
    if (dup_fd < 0) {
        return -1;
    }
    int flags = fcntl(dup_fd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_ACCMODE) != O_WRONLY) {
        return dup_fd;
    }
    close(dup_fd);
    return -1;
}

static int pager_control_fd(void) {
    if (pager_control_fd_value != -2) {
        return pager_control_fd_value;
    }
#ifdef _WIN32
    pager_control_fd_value = -1;
#else
    if (pagerDebugEnabled()) {
        pagerDebugLogf("[pager] control fd init stdin_tty=%d stdout_tty=%d",
                       pscalRuntimeStdinIsInteractive() ? 1 : 0,
                       pscalRuntimeStdoutIsInteractive() ? 1 : 0);
    }
    int fd = open("/dev/tty", O_RDONLY | O_CLOEXEC);
    if (pagerDebugEnabled()) {
        int err = (fd < 0) ? errno : 0;
        pagerDebugLogf("[pager] open /dev/tty fd=%d err=%d (%s)",
                       fd, err, (fd < 0) ? strerror(err) : "ok");
    }
#if defined(PSCAL_TARGET_IOS)
    if (fd >= 0 && !pscalRuntimeFdIsInteractive(fd)) {
        if (pagerDebugEnabled()) {
            pagerDebugLogf("[pager] /dev/tty not interactive, closing fd=%d", fd);
        }
        close(fd);
        fd = -1;
    }
    if (fd < 0) {
        char session_tty[64];
        if (smallclueSessionPtyName(session_tty, sizeof(session_tty))) {
            fd = open(session_tty, O_RDONLY | O_CLOEXEC);
            if (pagerDebugEnabled()) {
                int err = (fd < 0) ? errno : 0;
                pagerDebugLogf("[pager] open session tty %s fd=%d err=%d (%s)",
                               session_tty,
                               fd,
                               err,
                               (fd < 0) ? strerror(err) : "ok");
            }
            if (fd >= 0 && !pscalRuntimeFdIsInteractive(fd)) {
                if (pagerDebugEnabled()) {
                    pagerDebugLogf("[pager] session tty not interactive, closing fd=%d", fd);
                }
                close(fd);
                fd = -1;
            }
        }
    }
    bool try_stdout = true;
#else
    bool try_stdout = pscalRuntimeStdoutIsInteractive();
#endif
    if (fd < 0 && try_stdout) {
        const char *tty = ttyname(STDOUT_FILENO);
        if (pagerDebugEnabled()) {
            pagerDebugLogf("[pager] ttyname(stdout)=%s", tty ? tty : "(null)");
        }
        if (tty && *tty) {
            fd = open(tty, O_RDONLY | O_CLOEXEC);
            if (pagerDebugEnabled()) {
                int err = (fd < 0) ? errno : 0;
                pagerDebugLogf("[pager] open stdout tty fd=%d err=%d (%s)",
                               fd, err, (fd < 0) ? strerror(err) : "ok");
            }
        }
        if (fd < 0) {
            fd = pagerDupForRead(STDOUT_FILENO);
            if (pagerDebugEnabled()) {
                int err = (fd < 0) ? errno : 0;
                pagerDebugLogf("[pager] dup stdout fd=%d err=%d (%s)",
                               fd, err, (fd < 0) ? strerror(err) : "ok");
            }
        }
    }
#if defined(PSCAL_TARGET_IOS)
    if (fd >= 0 && !pscalRuntimeFdIsInteractive(fd)) {
        if (pagerDebugEnabled()) {
            pagerDebugLogf("[pager] stdout fallback not interactive, closing fd=%d", fd);
        }
        close(fd);
        fd = -1;
    }
    bool try_stdin = true;
#else
    bool try_stdin = pscalRuntimeStdinIsInteractive();
#endif
    if (fd < 0 && try_stdin) {
        const char *tty = ttyname(STDIN_FILENO);
        if (pagerDebugEnabled()) {
            pagerDebugLogf("[pager] ttyname(stdin)=%s", tty ? tty : "(null)");
        }
        if (tty && *tty) {
            fd = open(tty, O_RDONLY | O_CLOEXEC);
            if (pagerDebugEnabled()) {
                int err = (fd < 0) ? errno : 0;
                pagerDebugLogf("[pager] open stdin tty fd=%d err=%d (%s)",
                               fd, err, (fd < 0) ? strerror(err) : "ok");
            }
        }
        if (fd < 0) {
            fd = pagerDupForRead(STDIN_FILENO);
            if (pagerDebugEnabled()) {
                int err = (fd < 0) ? errno : 0;
                pagerDebugLogf("[pager] dup stdin fd=%d err=%d (%s)",
                               fd, err, (fd < 0) ? strerror(err) : "ok");
            }
        }
    }
#if defined(PSCAL_TARGET_IOS)
    if (fd >= 0 && !pscalRuntimeFdIsInteractive(fd)) {
        if (pagerDebugEnabled()) {
            pagerDebugLogf("[pager] stdin fallback not interactive, closing fd=%d", fd);
        }
        close(fd);
        fd = -1;
    }
#endif
    pager_control_fd_value = fd;
    if (pagerDebugEnabled()) {
        pagerDebugLogf("[pager] control fd resolved=%d", pager_control_fd_value);
    }
#endif
    return pager_control_fd_value;
}

static void pager_control_fd_reset(void) {
    if (pager_control_fd_value > STDERR_FILENO) {
        close(pager_control_fd_value);
    }
    pager_control_fd_value = -2;
}

#if defined(PSCAL_TARGET_IOS)
static bool pagerUseSessionInputQueue(void) {
    VProcSessionStdio *session = vprocSessionStdioCurrent();
    if (!session) {
        return false;
    }
    bool has_pscal_stdin = session->stdin_pscal_fd &&
                           session->stdin_pscal_fd->ops &&
                           session->stdin_pscal_fd->ops->read;
    bool has_session_stdin = (session->stdin_host_fd >= 0) || has_pscal_stdin;
    if (!has_session_stdin) {
        return false;
    }
    return pscalRuntimeStdinIsInteractive() ||
           pscalRuntimeStdoutIsInteractive() ||
           pscalRuntimeStderrIsInteractive() ||
           has_pscal_stdin;
}

static ssize_t pagerReadSessionByte(unsigned char *out, bool nonblocking) {
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return vprocSessionReadInputShimMode(out, 1, nonblocking);
}
#endif

static ssize_t pagerReadByteWithTimeout(int fd,
                                        bool use_session_queue,
                                        unsigned char *out,
                                        bool required,
                                        int timeout_ms) {
    if (!out) {
        errno = EINVAL;
        return -1;
    }
#if defined(PSCAL_TARGET_IOS)
    if (use_session_queue) {
        if (required) {
            for (;;) {
                if (g_pager_sigwinch_received) {
                    return -2;
                }
                ssize_t n = pagerReadSessionByte(out, false);
                if (n < 0 && errno == EINTR) {
                    if (g_pager_sigwinch_received) {
                        return -2;
                    }
                    continue;
                }
                return n;
            }
        }
        const uint64_t until = smallclueNowMonoNs() + (timeout_ms > 0 ? (uint64_t)timeout_ms * 1000000u : 0);
        while (true) {
            if (g_pager_sigwinch_received) {
                return -2;
            }
            ssize_t n = pagerReadSessionByte(out, true);
            if (n == 1) {
                return 1;
            }
            if (n < 0 && errno == EINTR) {
                if (g_pager_sigwinch_received) {
                    return -2;
                }
                continue;
            }
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                return n;
            }
            if (smallclueNowMonoNs() >= until) {
                return 0;
            }
            struct timespec nap = {0, 1000000L}; /* 1ms, or more: so the time is not counted in naps */
            (void)nanosleep(&nap, NULL);
        }
    }
#else
    (void)use_session_queue;
#endif
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    for (;;) {
        if (g_pager_sigwinch_received) {
            return -2;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int wait_ms = required ? -1 : timeout_ms;
        int poll_rc = poll(&pfd, 1, wait_ms);
        /* macOS's poll() does not support /dev/tty, which is the control fd
         * pager_control_fd() opens first: it answers POLLNVAL at once, for a
         * descriptor that is perfectly open. Reading that as "no key yet"
         * spun the pager without ever reading a key, so it ignored every
         * keypress until ^C. select() does support it, so wait there instead.
         * A descriptor that really is closed fails F_GETFD and stays an
         * error. */
        if (poll_rc > 0 && (pfd.revents & POLLNVAL) &&
            fcntl(fd, F_GETFD) != -1 && fd < FD_SETSIZE) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd, &rfds);
            struct timeval tv = { .tv_sec = wait_ms / 1000,
                                  .tv_usec = (wait_ms % 1000) * 1000 };
            poll_rc = select(fd + 1, &rfds, NULL, NULL, wait_ms < 0 ? NULL : &tv);
            pfd.revents = (poll_rc > 0) ? POLLIN : 0;
        }
        if (poll_rc < 0) {
            if (errno == EINTR) {
                if (g_pager_sigwinch_received) {
                    return -2;
                }
                continue;
            }
            return -1;
        }
        if (poll_rc == 0) {
            return 0;
        }
        if ((pfd.revents & (POLLIN | POLLHUP)) == 0) {
            /* Not a timeout -- poll_rc said something happened -- so an error
               here must end the read, not come back as "no key yet". */
            if (pfd.revents & (POLLERR | POLLNVAL)) {
                errno = (pfd.revents & POLLNVAL) ? EBADF : EIO;
                return -1;
            }
            return 0;
        }
        ssize_t n = read(fd, out, 1);
        if (n < 0 && errno == EINTR) {
            if (g_pager_sigwinch_received) {
                return -2;
            }
            continue;
        }
        return n;
    }
}

static int pagerDecodeCsiSequence(const char *seq) {
    if (!seq || !*seq) {
        return '\x1b';
    }
    size_t len = strlen(seq);
    char final = seq[len - 1];
    if (final == 'A' || final == 'B' || final == 'a' || final == 'b') {
        bool is_up = (final == 'A' || final == 'a');
        return is_up ? PAGER_KEY_ARROW_UP : PAGER_KEY_ARROW_DOWN;
    }
    if (final == '~') {
        int code = atoi(seq);
        if (code == 5) {
            return PAGER_KEY_PAGE_UP;
        }
        if (code == 6) {
            return PAGER_KEY_PAGE_DOWN;
        }
    }
    return '\x1b';
}

static int pager_read_key(void) {
    pagerInitTestInput();
    int scripted = pagerTestInputNext();
    if (scripted != EOF) {
        return scripted;
    }
    if (pager_test_input_cursor) {
        return 'q';
    }
    int fd = pager_control_fd();
    int fd_is_tty = (fd >= 0 && pscalRuntimeFdIsInteractive(fd)) ? 1 : 0;
#if defined(PSCAL_TARGET_IOS)
    bool have_session_queue = pagerUseSessionInputQueue();
    bool use_session_queue = have_session_queue &&
                             (pager_session_queue_enabled || fd < 0 || !fd_is_tty);
#else
    bool use_session_queue = false;
#endif
    if (fd < 0) {
        if (!use_session_queue) {
            return 'q';
        }
    }
    if (pagerDebugEnabled()) {
        pagerDebugLogf("[pager] read key fd=%d isatty=%d use_session=%d",
                       fd, fd_is_tty, use_session_queue ? 1 : 0);
    }
    if (!fd_is_tty && !use_session_queue) {
        return 'q';
    }
    struct termios orig;
    int tcget_rc = (fd >= 0) ? smallclueTcgetattr(fd, &orig) : -1;
    bool have_termios = (tcget_rc == 0);
    if (pagerDebugEnabled()) {
        int err = (tcget_rc != 0) ? errno : 0;
        pagerDebugLogf("[pager] tcgetattr rc=%d err=%d (%s)",
                       tcget_rc, err, (tcget_rc != 0) ? strerror(err) : "ok");
        if (have_termios) {
            pagerDebugLogf("[pager] termios orig iflag=0x%lx oflag=0x%lx lflag=0x%lx",
                           (unsigned long)orig.c_iflag,
                           (unsigned long)orig.c_oflag,
                           (unsigned long)orig.c_lflag);
        }
    }
    struct termios raw;
    if (have_termios) {
        raw = orig;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_iflag &= ~(IXON | ICRNL);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        int tcset_rc = smallclueTcsetattr(fd, TCSAFLUSH, &raw);
        if (pagerDebugEnabled()) {
            int err = (tcset_rc != 0) ? errno : 0;
            pagerDebugLogf("[pager] tcsetattr raw rc=%d err=%d (%s)",
                           tcset_rc, err, (tcset_rc != 0) ? strerror(err) : "ok");
        }
    }
    int result = 'q';
    const int seq_timeout_ms = 120;
    const int resize_poll_ms = 100;
    if (pager_observed_rows <= 0 || pager_observed_cols <= 0) {
        int initial_rows = pager_terminal_rows();
        int initial_cols = pager_terminal_cols();
        if (initial_rows > 0) {
            pager_observed_rows = initial_rows;
        }
        if (initial_cols > 0) {
            pager_observed_cols = initial_cols;
        }
    }
    for (;;) {
        unsigned char ch = 0;
        ssize_t n = pagerReadByteWithTimeout(fd, use_session_queue, &ch, false, resize_poll_ms);
        if (n == -2) {
            int rows_now = pager_terminal_rows();
            int cols_now = pager_terminal_cols();
            if (rows_now > 0) {
                pager_observed_rows = rows_now;
            }
            if (cols_now > 0) {
                pager_observed_cols = cols_now;
            }
            result = PAGER_KEY_RESIZE;
            break;
        }
        if (pagerDebugEnabled()) {
            if (n <= 0) {
                int err = errno;
                pagerDebugLogf("[pager] read rc=%zd err=%d (%s)",
                               n, err, strerror(err));
            } else {
                pagerDebugLogf("[pager] read ch=0x%02x", (unsigned int)ch);
            }
        }
        if (n <= 0) {
            int rows_now = pager_terminal_rows();
            int cols_now = pager_terminal_cols();
            if (rows_now > 0 && cols_now > 0) {
                if (pager_observed_rows <= 0 || pager_observed_cols <= 0) {
                    pager_observed_rows = rows_now;
                    pager_observed_cols = cols_now;
                } else if (rows_now != pager_observed_rows || cols_now != pager_observed_cols) {
                    pager_observed_rows = rows_now;
                    pager_observed_cols = cols_now;
                    result = PAGER_KEY_RESIZE;
                    break;
                }
            }
            if (n == 0) {
                continue;
            }
            break;
        }
        if (ch == '\x1b') {
            unsigned char leader = 0;
            ssize_t leader_n = pagerReadByteWithTimeout(fd, use_session_queue, &leader, false, seq_timeout_ms);
            if (leader_n != 1) {
                result = '\x1b';
            } else if (leader == '[') {
                char seq[32];
                size_t seq_len = 0;
                while (seq_len + 1 < sizeof(seq)) {
                    unsigned char next = 0;
                    ssize_t next_n = pagerReadByteWithTimeout(fd, use_session_queue, &next, false, seq_timeout_ms);
                    if (next_n != 1) {
                        break;
                    }
                    seq[seq_len++] = (char)next;
                    if (next >= 0x40 && next <= 0x7e) {
                        break;
                    }
                }
                seq[seq_len] = '\0';
                result = pagerDecodeCsiSequence(seq);
            } else if (leader == 'O') {
                unsigned char final = 0;
                ssize_t final_n = pagerReadByteWithTimeout(fd, use_session_queue, &final, false, seq_timeout_ms);
                if (final_n == 1 && final == 'A') {
                    result = PAGER_KEY_ARROW_UP;
                } else if (final_n == 1 && final == 'B') {
                    result = PAGER_KEY_ARROW_DOWN;
                } else {
                    result = '\x1b';
                }
            } else {
                result = '\x1b';
            }
        } else {
            result = ch;
        }
        break;
    }
    if (have_termios) {
        int tcset_rc = smallclueTcsetattr(fd, TCSAFLUSH, &orig);
        if (pagerDebugEnabled()) {
            int err = (tcset_rc != 0) ? errno : 0;
            pagerDebugLogf("[pager] tcsetattr restore rc=%d err=%d (%s)",
                           tcset_rc, err, (tcset_rc != 0) ? strerror(err) : "ok");
        }
    }
    return result;
}

static int pager_terminal_rows(void) {
    int parsed = 0;
    const char *lines = getenv("LINES");
    if (lines && *lines) {
        parsed = atoi(lines);
    }
    struct winsize ws;
    if (isatty(STDOUT_FILENO) && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_row > 0) {
            return ws.ws_row;
        }
    }
    int ctrl_fd = pager_control_fd();
    if (ctrl_fd >= 0 && ioctl(ctrl_fd, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_row > 0) {
            return ws.ws_row;
        }
    }
    if (parsed > 0) {
        return parsed;
    }
    int fallback = 24;
    char buf[16];
    snprintf(buf, sizeof(buf), "%d", parsed > 0 ? parsed : fallback);
    setenv("LINES", buf, 1);
    return (parsed > 0) ? parsed : fallback;
}

static int pager_terminal_cols(void) {
    int parsed = 0;
    const char *cols = getenv("COLUMNS");
    if (cols && *cols) {
        parsed = atoi(cols);
    }
    struct winsize ws;
    if (isatty(STDOUT_FILENO) && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_col > 0) {
            return ws.ws_col;
        }
    }
    int ctrl_fd = pager_control_fd();
    if (ctrl_fd >= 0 && ioctl(ctrl_fd, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_col > 0) {
            return ws.ws_col;
        }
    }
    if (parsed > 0) {
        return parsed;
    }
    int fallback = 80;
    char buf[16];
    snprintf(buf, sizeof(buf), "%d", parsed > 0 ? parsed : fallback);
    setenv("COLUMNS", buf, 1);
    return (parsed > 0) ? parsed : fallback;
}

static int pagerParseEnvBool(const char *value) {
    if (!value) {
        return -1;
    }
    while (*value && isspace((unsigned char)*value)) {
        value++;
    }
    if (*value == '\0') {
        return -1;
    }
    if (strcasecmp(value, "1") == 0 || strcasecmp(value, "true") == 0 ||
        strcasecmp(value, "yes") == 0 || strcasecmp(value, "on") == 0) {
        return 1;
    }
    if (strcasecmp(value, "0") == 0 || strcasecmp(value, "false") == 0 ||
        strcasecmp(value, "no") == 0 || strcasecmp(value, "off") == 0) {
        return 0;
    }
    return -1;
}

static int pagerPassthroughStream(FILE *stream) {
    if (!stream) {
        return 1;
    }
    char chunk[8192];
    while (true) {
        int read_err = 0;
        ssize_t n = smallclueReadStream(stream, chunk, sizeof(chunk), &read_err);
        if (n < 0) {
            if (read_err) {
                errno = read_err;
            }
            return 1;
        }
        if (n == 0) {
            break;
        }
        if (fwrite(chunk, 1, (size_t)n, stdout) != (size_t)n) {
            perror("pager: write error");
            return 1;
        }
    }
    return 0;
}

static bool pagerStreamIsInteractive(FILE *stream) {
    if (!stream) {
        return false;
    }
    int fd = fileno(stream);
    if (fd < 0) {
        return false;
    }
    return isatty(fd) != 0;
}

static int pager_file(const char *cmd_name,
                      const char *path,
                      const char *detail,
                      FILE *stream,
                      unsigned options) {
    pager_control_fd_reset();
    pager_last_exit_key = 'q';
    pager_last_md_link_index = -1;
    int force_env = pagerParseEnvBool(getenv("PSCALI_PAGER_FORCE"));
#if defined(PSCAL_TARGET_IOS)
    /* iOS safety: when pager input is a pipe and no control TTY is available,
     * fall back to passthrough to avoid wedging. If a control TTY is available,
     * keep normal interactive paging behavior. Set PSCALI_PAGER_FORCE=0 to
     * force passthrough, or PSCALI_PAGER_FORCE=1 to force interactive. */
    bool piped_stdin = (stream == stdin) && !pagerStreamIsInteractive(stream);
    int pre_ctrl_fd = pager_control_fd();
    bool pre_have_ctrl = (pre_ctrl_fd >= 0) && pscalRuntimeFdIsInteractive(pre_ctrl_fd);
    if (pagerDebugEnabled()) {
        pagerDebugLogf("[pager] iOS mode piped_stdin=%d force_env=%d pre_ctrl_fd=%d pre_have_ctrl=%d test_input=%d",
                       piped_stdin ? 1 : 0,
                       force_env,
                       pre_ctrl_fd,
                       pre_have_ctrl ? 1 : 0,
                       pagerTestInputHasData() ? 1 : 0);
    }
    if (piped_stdin && force_env == 0) {
        int status = pagerPassthroughStream(stream);
        pager_control_fd_reset();
        return status;
    }
    if (piped_stdin && force_env < 0 && !pre_have_ctrl && !pagerTestInputHasData()) {
        int status = pagerPassthroughStream(stream);
        pager_control_fd_reset();
        return status;
    }
#endif
    bool marks = pager_sgr_marks;
    pager_sgr_marks = false;   /* one buffer only; never sticky */

    int ctrl_fd = pager_control_fd();
    bool have_ctrl = (ctrl_fd >= 0) && pscalRuntimeFdIsInteractive(ctrl_fd);
    bool force_interactive = false;
    bool disable_interactive = false;
    if (force_env > 0) {
        force_interactive = true;
    } else if (force_env == 0) {
        disable_interactive = true;
    }
    if (pagerTestInputHasData()) {
        force_interactive = true;
    }
    if (disable_interactive) {
        force_interactive = false;
    }

    bool interactive = (have_ctrl || force_interactive) && !disable_interactive;
    /* If we have no viable control fd and no interactive stdio, force a
     * non-interactive dump so pipelines still produce output when no TTY. */
    if (!force_interactive) {
        if (!have_ctrl &&
            !pscalRuntimeStdinIsInteractive() &&
            !pscalRuntimeStdoutIsInteractive() &&
            !pscalRuntimeStderrIsInteractive()) {
            interactive = false;
        }
        /* And the rule real less states outright: "If the output is not a tty,
         * less acts like cat." Stdout was consulted only when there was no
         * control terminal at all, so inside a session `less file | head` drew
         * a page down a pipe nobody was watching and then waited for a
         * keystroke nobody was going to type. Every such pipeline hung. */
        if (!pscalRuntimeStdoutIsInteractive()) {
            interactive = false;
        }
    }
    if (!interactive) {
        /* Nothing will be paged, so nothing needs spooling: copy the stream
         * through. This used to read the whole input into a temp file and then
         * read the temp file back out, which is the same bytes and two extra
         * copies of them -- and it made `cmd | less > file` wait for the whole
         * of cmd before writing anything. */
        int status = pagerPassthroughStream(stream);
        if (status != 0) {
            fprintf(stderr, "%s: %s: %s\n",
                    pager_command_name(cmd_name),
                    path ? path : "(stdin)",
                    strerror(errno ? errno : EIO));
        }
        pager_control_fd_reset();
        return status;
    }

    PagerBuffer buffer = {0};
    if (pagerBufferOpen(cmd_name, path, stream, &buffer) != 0) {
        pager_control_fd_reset();
        return 1;
    }
    /* AFTER the open, not before: pagerBufferOpen memsets the struct, so
     * anything set here first is erased. raw_mode was assigned above that call
     * and had therefore never once reached pagerRenderPage -- `less -r` has
     * been sanitising its output for as long as the flag has existed. */
    buffer.raw_mode = (options & PAGER_RAW) != 0;
    buffer.chop_lines = (options & PAGER_CHOP) != 0;
    buffer.sgr_marks = marks;

    int rows = pager_terminal_rows();
    int page_rows = rows > 1 ? rows - 1 : rows;
    if (page_rows < 1) {
        page_rows = 1;
    }

    if ((options & PAGER_ONE_SCREEN) && pagerFitsOneScreen(&buffer, page_rows, pagerCols())) {
        pagerRenderPage(&buffer, (PagerPlace){0, 0}, PAGER_WHOLE, pagerCols(), NULL);
        pagerBufferFree(&buffer);
        pager_control_fd_reset();
        return 0;
    }

    int status = 0;
#if defined(PSCAL_TARGET_IOS)
    bool prev_session_queue = pager_session_queue_enabled;
    pager_session_queue_enabled = true;
    status = pagerInteractiveSession(cmd_name, detail, &buffer, page_rows);
    pager_session_queue_enabled = prev_session_queue;
#else
    status = pagerInteractiveSession(cmd_name, detail, &buffer, page_rows);
#endif
    pagerBufferFree(&buffer);
    pager_control_fd_reset();
    return status;
}

#define MARKDOWN_WRAP_WIDTH 78
#define MARKDOWN_MAX_TABLE_ROWS 500
#define MARKDOWN_MAX_TABLE_COLS 50
#define MARKDOWN_MIN_COL_WIDTH 10

typedef enum {
    MARKDOWN_INPUT_MODE_MARKDOWN = 0,
    MARKDOWN_INPUT_MODE_HTML,
    MARKDOWN_INPUT_MODE_AUTO
} MarkdownInputMode;

typedef struct {
    char *cells[MARKDOWN_MAX_TABLE_COLS];
    int col_count;
} MarkdownTableRow;

typedef struct {
    char *name;
    char *title;
    char *path;
} MarkdownDocEntry;

static _Thread_local MarkdownLinkList *gMarkdownActiveLinks = NULL;

static char *markdownExtractTitle(const char *path);

static void markdownDocEntryFree(MarkdownDocEntry *entry) {
    if (!entry) return;
    free(entry->name);
    free(entry->title);
    free(entry->path);
    entry->name = NULL;
    entry->title = NULL;
    entry->path = NULL;
}

static void markdownLinkListFree(MarkdownLinkList *links) {
    if (!links) {
        return;
    }
    for (size_t i = 0; i < links->count; ++i) {
        free(links->items[i].text);
        free(links->items[i].target);
        links->items[i].text = NULL;
        links->items[i].target = NULL;
    }
    free(links->items);
    links->items = NULL;
    links->count = 0;
    links->capacity = 0;
}

static char *markdownDupTrimmed(const char *text) {
    if (!text) {
        return gnuStrdup("");
    }
    const char *start = text;
    while (*start && isspace((unsigned char)*start)) {
        start++;
    }
    const char *end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) {
        end--;
    }
    size_t len = (size_t)(end - start);
    char *dup = (char *)malloc(len + 1);
    if (!dup) {
        return NULL;
    }
    if (len > 0) {
        memcpy(dup, start, len);
    }
    dup[len] = '\0';
    return dup;
}

static bool markdownLinkListContainsTarget(const MarkdownLinkList *links, const char *target) {
    if (!links || !target || !*target) {
        return false;
    }
    for (size_t i = 0; i < links->count; ++i) {
        if (links->items[i].target && strcmp(links->items[i].target, target) == 0) {
            return true;
        }
    }
    return false;
}

static bool markdownLinkListAppend(MarkdownLinkList *links, const char *text, const char *target) {
    if (!links || !target || !*target) {
        return false;
    }
    if (markdownLinkListContainsTarget(links, target)) {
        return true;
    }
    if (links->count == links->capacity) {
        size_t new_capacity = (links->capacity == 0) ? 8 : links->capacity * 2;
        MarkdownLinkEntry *resized = (MarkdownLinkEntry *)realloc(links->items, new_capacity * sizeof(MarkdownLinkEntry));
        if (!resized) {
            return false;
        }
        links->items = resized;
        links->capacity = new_capacity;
    }
    char *text_dup = markdownDupTrimmed(text ? text : "");
    char *target_dup = markdownDupTrimmed(target);
    if (!text_dup || !target_dup) {
        free(text_dup);
        free(target_dup);
        return false;
    }
    if (text_dup[0] == '\0') {
        free(text_dup);
        text_dup = strdup(target_dup);
        if (!text_dup) {
            free(target_dup);
            return false;
        }
    }
    links->items[links->count].text = text_dup;
    links->items[links->count].target = target_dup;
    links->count++;
    return true;
}

static bool markdownInlineAppendSpan(char **buffer, size_t *length, size_t *capacity, const char *text, size_t text_len);
static char *markdownSimplifyInlinePlain(const char *text);

static int markdownRegisterLinkAndGetDisplayNumber(MarkdownLinkList *links, const char *text, const char *target) {
    if (!links || !target || !*target) {
        return -1;
    }
    int existing = markdownLinkListFindTargetIndex(links, target);
    if (existing >= 0) {
        return existing + 1;
    }
    size_t before = links->count;
    if (!markdownLinkListAppend(links, text, target)) {
        return -1;
    }
    if (links->count > before) {
        return (int)links->count;
    }
    existing = markdownLinkListFindTargetIndex(links, target);
    return (existing >= 0) ? (existing + 1) : -1;
}

static bool markdownInlineAppendLinkMarker(char **buffer,
                                           size_t *length,
                                           size_t *capacity,
                                           int link_display_number) {
    if (!buffer || !length || !capacity) {
        return false;
    }
    char marker[48];
    if (link_display_number > 0) {
        snprintf(marker, sizeof(marker), " %s[%d]%s",
                 gMarkdownMarks ? MD_MARK_LINK : "", link_display_number,
                 gMarkdownMarks ? MD_MARK_RESET : "");
    } else {
        snprintf(marker, sizeof(marker), " %s[link]%s",
                 gMarkdownMarks ? MD_MARK_LINK : "",
                 gMarkdownMarks ? MD_MARK_RESET : "");
    }
    return markdownInlineAppendSpan(buffer, length, capacity, marker, strlen(marker));
}

// Where `md` looks for the documents it lists, and for a bare name like
// `md native-programs`.
//
// SMALLCLUE_MARKDOWN_DOCS_DIR lets a build point that at documentation it
// ships. AOK-Workstation sets it to /AOK/docs, which is compiled into the app and so is
// always present; without it the answer is $HOME/Docs exactly as before, and
// that stays the fallback when the configured directory is not there. So a
// build that defines nothing is unchanged, and one that defines a directory it
// then loses degrades to the old behaviour rather than to an error.
static int markdownDocsDir(char *out, size_t out_len) {
#ifdef SMALLCLUE_MARKDOWN_DOCS_DIR
    {
        struct stat st;
        if (stat(SMALLCLUE_MARKDOWN_DOCS_DIR, &st) == 0 && S_ISDIR(st.st_mode)) {
            int n = snprintf(out, out_len, "%s", SMALLCLUE_MARKDOWN_DOCS_DIR);
            if (n > 0 && (size_t) n < out_len) {
                return 0;
            }
        }
    }
#endif
    const char *home = getenv("HOME");
    if (!home || !*home) {
        return -1;
    }
    return smallclueBuildPath(out, out_len, home, "Docs") == 0 ? 0 : -1;
}

static int markdownEnumerateDocuments(MarkdownDocEntry **entries_out,
                                      size_t *count_out,
                                      char *docs_dir_out,
                                      size_t docs_dir_len) {
    if (entries_out) *entries_out = NULL;
    if (count_out) *count_out = 0;
    char docs_dir[PATH_MAX];
    if (markdownDocsDir(docs_dir, sizeof(docs_dir)) != 0) {
        fprintf(stderr, "md: unable to resolve the documents directory\n");
        return 1;
    }
    if (docs_dir_out && docs_dir_len > 0) {
        strncpy(docs_dir_out, docs_dir, docs_dir_len - 1);
        docs_dir_out[docs_dir_len - 1] = '\0';
    }
    DIR *dir = opendir(docs_dir);
    if (!dir) {
        fprintf(stderr, "md: %s: %s\n", docs_dir, strerror(errno));
        return 1;
    }
    MarkdownDocEntry *entries = NULL;
    size_t count = 0;
    size_t capacity = 0;
    struct dirent *dent;
    while ((dent = readdir(dir)) != NULL) {
        if (dent->d_name[0] == '.') {
            continue;
        }
        const char *dot = strrchr(dent->d_name, '.');
        if (!dot || strcasecmp(dot, ".md") != 0) {
            continue;
        }
        char path[PATH_MAX];
        if (smallclueBuildPath(path, sizeof(path), docs_dir, dent->d_name) != 0) {
            continue;
        }
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (count == capacity) {
            size_t new_cap = capacity == 0 ? 8 : capacity * 2;
            MarkdownDocEntry *resized = (MarkdownDocEntry *)realloc(entries, new_cap * sizeof(MarkdownDocEntry));
            if (!resized) {
                continue;
            }
            entries = resized;
            capacity = new_cap;
        }
        entries[count].name = strdup(dent->d_name);
        if (entries[count].name) {
            char *ext = strrchr(entries[count].name, '.');
            if (ext) *ext = '\0';
        }
        entries[count].title = markdownExtractTitle(path);
        entries[count].path = gnuStrdup(path);
        count++;
    }
    closedir(dir);
    if (entries_out) {
        *entries_out = entries;
    } else {
        for (size_t i = 0; i < count; ++i) {
            markdownDocEntryFree(&entries[i]);
        }
        free(entries);
    }
    if (count_out) {
        *count_out = count;
    }
    return 0;
}

static void markdownParagraphAppendWithSeparator(char **buffer,
                                                 size_t *length,
                                                 size_t *capacity,
                                                 const char *text,
                                                 const char *separator) {
    if (!text || !*text) {
        return;
    }
    if (!separator) {
        separator = " ";
    }
    size_t text_len = strlen(text);
    size_t sep_len = (*length > 0) ? strlen(separator) : 0;
    size_t needed = *length + sep_len + text_len + 1;
    if (needed > *capacity) {
        size_t new_capacity = (*capacity == 0) ? 128 : *capacity * 2;
        while (new_capacity < needed) {
            new_capacity *= 2;
        }
        char *resized = (char *)realloc(*buffer, new_capacity);
        if (!resized) {
            return;
        }
        *buffer = resized;
        *capacity = new_capacity;
    }
    if (*length > 0 && sep_len > 0) {
        memcpy(*buffer + *length, separator, sep_len);
        *length += sep_len;
    }
    memcpy(*buffer + *length, text, text_len);
    *length += text_len;
    (*buffer)[*length] = '\0';
}

static const char *markdownSkipSoftWhitespace(const char *text);
static bool markdownLooksLikeNewsMetaLine(const char *line);

/* True only while rendering text that came out of markdownConvertHtmlToMarkdownish.
 *
 * Every heuristic guarded by this one exists to clean up a scraped web page:
 * CSS and script fragments on their own lines, links split across lines by the
 * HTML converter, navigation furniture, and words run together because the
 * markup that separated them is gone. On a real .md file each of them is not
 * merely unnecessary but actively wrong, because the file already has the
 * structure they are trying to reconstruct.
 *
 * That was not theoretical. Rendering /AOK/docs, "iSH-AOK" came out as
 * "i SH-AOK" and "macOS" as "mac OS" -- camelCase splitting meant for
 * run-together scraped text -- and any ordinary sentence with two commas and a
 * filename in it ("small, synthetic, read-only filesystem (`aokfs`, see
 * `fs/aok.c`) that") was DELETED as a CSS selector list, because a '.' not
 * followed by a space looked like a class selector.
 *
 * A native program's globals outlive the call (kernel/native.h), so this is
 * saved and restored around each render rather than initialised once --
 * the same treatment gMarkdownActiveLinks gets, and for the same reason.
 */
static _Thread_local bool gMarkdownFromHtml = false;

static bool markdownLineLooksLikeLinkOnly(const char *line) {
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (!*probe) {
        return false;
    }
    if (!(probe[0] == '[' ||
          (probe[0] == '-' && probe[1] == ' ' && probe[2] == '[') ||
          (probe[0] == '*' && probe[1] == ' ' && probe[2] == '[') ||
          (probe[0] == '+' && probe[1] == ' ' && probe[2] == '[') ||
          ((unsigned char)probe[0] == 0xE2 && (unsigned char)probe[1] == 0x80 &&
           (unsigned char)probe[2] == 0xA2 && probe[3] == ' ' && probe[4] == '['))) {
        return false;
    }
    return strstr(probe, "](") != NULL;
}

static void markdownAppendTokenFixed(char *buffer, size_t *length, size_t capacity, const char *text) {
    if (!buffer || !length || capacity == 0 || !text || !*text) {
        return;
    }
    size_t text_len = strlen(text);
    size_t room = (capacity > *length) ? (capacity - *length - 1) : 0;
    if (room == 0) {
        return;
    }
    if (*length > 0) {
        if (room <= 1) {
            return;
        }
        buffer[(*length)++] = ' ';
        room--;
    }
    if (text_len > room) {
        text_len = room;
    }
    if (text_len > 0) {
        memcpy(buffer + *length, text, text_len);
        *length += text_len;
        buffer[*length] = '\0';
    }
}

static char *markdownTrimAsciiInPlace(char *text) {
    if (!text) {
        return text;
    }
    while (*text && isspace((unsigned char)*text)) {
        text++;
    }
    char *end = text + strlen(text);
    while (end > text && isspace((unsigned char)end[-1])) {
        *--end = '\0';
    }
    return text;
}

static bool markdownExtractFragmentLinkLabel(const char *line,
                                             char *label_out,
                                             size_t label_out_size,
                                             char *meta_out,
                                             size_t meta_out_size) {
    if (!line || !label_out || label_out_size == 0) {
        return false;
    }
    label_out[0] = '\0';
    if (meta_out && meta_out_size > 0) {
        meta_out[0] = '\0';
    }
    /* A working copy, because markdownTrimAsciiInPlace and the ####-splitting
     * below both write into it. It used to be filled by the display-spacing
     * pass, which is gone -- the boundary now comes from the HTML element (see
     * markdownHtmlTagKind), so the line arrives already spaced. */
    char normalized[4096];
    snprintf(normalized, sizeof(normalized), "%s", line);
    char *probe = markdownTrimAsciiInPlace(normalized);
    if (!*probe || strcmp(probe, "[") == 0 || strcmp(probe, "]") == 0) {
        return false;
    }

    char local_meta[512];
    local_meta[0] = '\0';
    const char *title = probe;
    char *heading = strstr(probe, "####");
    if (heading) {
        *heading = '\0';
        char *meta = markdownTrimAsciiInPlace(probe);
        title = markdownTrimAsciiInPlace(heading + 4);
        if (*meta && markdownLooksLikeNewsMetaLine(meta)) {
            snprintf(local_meta, sizeof(local_meta), "%s", meta);
        }
    } else {
        while (*title == '#') {
            title++;
        }
        while (*title && isspace((unsigned char)*title)) {
            title++;
        }
    }

    if (*title == '\0' && *probe) {
        title = probe;
    }
    if (markdownLooksLikeNewsMetaLine(title)) {
        if (meta_out && meta_out_size > 0) {
            snprintf(meta_out, meta_out_size, "%s", title);
        }
        return false;
    }

    if (meta_out && meta_out_size > 0 && local_meta[0]) {
        snprintf(meta_out, meta_out_size, "%s", local_meta);
    }
    snprintf(label_out, label_out_size, "%s", title);
    return label_out[0] != '\0';
}

static bool markdownIsFragmentedBulletLinkOpen(const char *line, const char **prefix_out) {
    if (!gMarkdownFromHtml) {
        return false;
    }
    if (prefix_out) {
        *prefix_out = NULL;
    }
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (strcmp(probe, "• [") == 0) {
        if (prefix_out) *prefix_out = "• ";
        return true;
    }
    if (strcmp(probe, "- [") == 0) {
        if (prefix_out) *prefix_out = "- ";
        return true;
    }
    if (strcmp(probe, "* [") == 0) {
        if (prefix_out) *prefix_out = "* ";
        return true;
    }
    if (strcmp(probe, "+ [") == 0) {
        if (prefix_out) *prefix_out = "+ ";
        return true;
    }
    return false;
}

static bool markdownIsFragmentedLinkOpen(const char *line, const char **prefix_out) {
    if (!gMarkdownFromHtml) {
        return false;
    }
    if (prefix_out) {
        *prefix_out = NULL;
    }
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (strcmp(probe, "[") == 0) {
        if (prefix_out) {
            *prefix_out = "";
        }
        return true;
    }
    return markdownIsFragmentedBulletLinkOpen(line, prefix_out);
}

static bool markdownParseFragmentedLinkClose(const char *line,
                                             char *target_out,
                                             size_t target_out_size,
                                             const char **suffix_out) {
    if (suffix_out) {
        *suffix_out = NULL;
    }
    if (!line || !target_out || target_out_size == 0) {
        return false;
    }
    target_out[0] = '\0';
    const char *probe = markdownSkipSoftWhitespace(line);
    if (strncmp(probe, "](", 2) != 0) {
        return false;
    }
    const char *target_start = probe + 2;
    const char *target_end = strchr(target_start, ')');
    if (!target_end || target_end == target_start) {
        return false;
    }
    size_t target_len = (size_t)(target_end - target_start);
    if (target_len >= target_out_size) {
        target_len = target_out_size - 1;
    }
    memcpy(target_out, target_start, target_len);
    target_out[target_len] = '\0';
    if (suffix_out) {
        const char *suffix = target_end + 1;
        while (*suffix && isspace((unsigned char)*suffix)) {
            suffix++;
        }
        *suffix_out = suffix;
    }
    return true;
}

static bool markdownInlineEnsureCapacity(char **buffer, size_t *capacity, size_t needed) {
    if (!buffer || !capacity) {
        return false;
    }
    if (needed <= *capacity) {
        return true;
    }
    size_t new_capacity = (*capacity == 0) ? 128 : *capacity;
    while (new_capacity < needed) {
        if (new_capacity > SIZE_MAX / 2) {
            return false;
        }
        new_capacity *= 2;
    }
    char *resized = (char *)realloc(*buffer, new_capacity);
    if (!resized) {
        return false;
    }
    *buffer = resized;
    *capacity = new_capacity;
    return true;
}

static bool markdownInlineAppendSpan(char **buffer, size_t *length, size_t *capacity, const char *text, size_t text_len) {
    if (!buffer || !length || !capacity || !text) {
        return false;
    }
    size_t needed = *length + text_len + 1;
    if (!markdownInlineEnsureCapacity(buffer, capacity, needed)) {
        return false;
    }
    if (text_len > 0) {
        memcpy(*buffer + *length, text, text_len);
        *length += text_len;
    }
    (*buffer)[*length] = '\0';
    return true;
}

static bool markdownInlineAppendChar(char **buffer, size_t *length, size_t *capacity, char ch) {
    return markdownInlineAppendSpan(buffer, length, capacity, &ch, 1);
}

static bool markdownHtmlExtractAttr(const char *attrs, const char *name, char *out, size_t out_size) {
    if (!attrs || !name || !out || out_size == 0) {
        return false;
    }
    out[0] = '\0';
    const size_t name_len = strlen(name);
    const char *p = attrs;

    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0' || *p == '/' || *p == '>') {
            break;
        }

        const char *key_start = p;
        while (*p && (isalnum((unsigned char)*p) || *p == '-' || *p == '_' || *p == ':')) {
            p++;
        }
        size_t key_len = (size_t)(p - key_start);
        if (key_len == 0) {
            p++;
            continue;
        }

        while (*p && isspace((unsigned char)*p)) {
            p++;
        }

        const char *value_start = "";
        size_t value_len = 0;
        if (*p == '=') {
            p++;
            while (*p && isspace((unsigned char)*p)) {
                p++;
            }
            if (*p == '"' || *p == '\'') {
                char quote = *p++;
                value_start = p;
                while (*p && *p != quote) {
                    p++;
                }
                value_len = (size_t)(p - value_start);
                if (*p == quote) {
                    p++;
                }
            } else {
                value_start = p;
                while (*p && !isspace((unsigned char)*p) && *p != '/' && *p != '>') {
                    p++;
                }
                value_len = (size_t)(p - value_start);
            }
        }

        if (key_len == name_len && strncasecmp(key_start, name, name_len) == 0) {
            if (value_len >= out_size) {
                value_len = out_size - 1;
            }
            memcpy(out, value_start, value_len);
            out[value_len] = '\0';
            return true;
        }
    }

    return false;
}

static bool markdownHtmlTagSupported(const char *name) {
    if (!name || !*name) {
        return false;
    }
    return strcmp(name, "a") == 0 ||
           strcmp(name, "img") == 0 ||
           strcmp(name, "p") == 0 ||
           strcmp(name, "div") == 0 ||
           strcmp(name, "span") == 0 ||
           strcmp(name, "strong") == 0 ||
           strcmp(name, "em") == 0 ||
           strcmp(name, "b") == 0 ||
           strcmp(name, "i") == 0 ||
           strcmp(name, "u") == 0 ||
           strcmp(name, "picture") == 0 ||
           strcmp(name, "source") == 0 ||
           strcmp(name, "br") == 0 ||
           strcmp(name, "hr") == 0 ||
           strcmp(name, "center") == 0 ||
           strcmp(name, "small") == 0 ||
           strcmp(name, "sub") == 0 ||
           strcmp(name, "sup") == 0 ||
           strcmp(name, "mark") == 0 ||
           strcmp(name, "code") == 0 ||
           strcmp(name, "kbd") == 0 ||
           strcmp(name, "blockquote") == 0;
}

/* Emphasis, enough of it.
 *
 * The renderer used to answer "every '*' and '_' is a delimiter" and delete
 * them all, which quietly rewrote the technical vocabulary these documents are
 * made of: TZ_NAME became TZNAME, kernel/native_libc.c became
 * kernel/nativelibc.c, and "5 * 3" became "5  3". This is not a CommonMark
 * parser and does not try to be one, but it borrows the two rules that matter
 * for prose about software:
 *
 *  - A delimiter run has to be matched. An opener is not followed by
 *    whitespace, a closer is not preceded by it, and an opener only counts if
 *    a closer of the same length actually turns up later. A lone asterisk is a
 *    multiplication sign.
 *  - '_' between two alphanumerics is literal -- CommonMark's own rule, and
 *    the one that lets snake_case through.
 *
 * State is needed rather than a lookahead: the closer of a span that was
 * already opened has no closer of its own ahead of it, so judging each run on
 * its own would strip "_open" and keep "close_".
 */
#define MARKDOWN_EMPHASIS_MAX_DEPTH 8

typedef struct {
    char ch;
    size_t run;
} MarkdownEmphasisFrame;

static size_t markdownInlineRunLength(const char *text, size_t at) {
    char ch = text[at];
    size_t run = 0;
    while (text[at + run] == ch) {
        run++;
    }
    return run;
}

static bool markdownInlineHasCloser(const char *text, size_t from, char ch, size_t run) {
    for (size_t j = from; text[j]; ++j) {
        if (text[j] != ch) {
            continue;
        }
        size_t here = markdownInlineRunLength(text, j);
        if (here == run && j > from && !isspace((unsigned char)text[j - 1])) {
            return true;
        }
        j += here - 1;
    }
    return false;
}

/* The entity references that turn up in prose, decoded to UTF-8.
 *
 * There is an HTML decoder further down, but it hands back a single char and
 * answers &copy; with the letter 'c', which is worse than leaving the entity
 * alone. This one writes the real character and is used from the markdown
 * inline pass, where CommonMark says entities are decoded too -- so a README
 * saying "AT&amp;T" reads as "AT&T" rather than showing its markup.
 *
 * Deliberately short. An unknown entity is left exactly as written, which is
 * the honest outcome: "&foo;" on screen says the document contains "&foo;". */
static bool markdownDecodeTextEntity(const char *text, size_t *index,
                                     char *out, size_t out_size) {
    static const struct { const char *name; const char *utf8; } table[] = {
        {"amp",    "&"}, {"lt",     "<"}, {"gt",     ">"},
        {"quot",   "\""}, {"apos",   "'"}, {"nbsp",   " "},
        {"copy",   "\u00a9"}, {"reg",    "\u00ae"}, {"trade",  "\u2122"},
        {"mdash",  "\u2014"}, {"ndash",  "\u2013"}, {"hellip", "\u2026"},
        {"laquo",  "\u00ab"}, {"raquo",  "\u00bb"}, {"deg",    "\u00b0"},
        {"lsquo",  "\u2018"}, {"rsquo",  "\u2019"},
        {"ldquo",  "\u201c"}, {"rdquo",  "\u201d"},
        {"middot", "\u00b7"}, {"bull",   "\u2022"}, {"times",  "\u00d7"},
    };
    size_t i = *index;
    if (text[i] != '&') {
        return false;
    }
    const char *semi = strchr(text + i + 1, ';');
    if (!semi) {
        return false;
    }
    size_t name_len = (size_t)(semi - (text + i + 1));
    if (name_len == 0 || name_len > 10) {
        return false;
    }
    const char *name = text + i + 1;

    if (name[0] == '#') {
        unsigned long cp = 0;
        if (name_len > 1 && (name[1] == 'x' || name[1] == 'X')) {
            for (size_t k = 2; k < name_len; ++k) {
                if (!isxdigit((unsigned char)name[k])) return false;
                cp = cp * 16 + (unsigned long)(isdigit((unsigned char)name[k])
                        ? name[k] - '0' : (tolower((unsigned char)name[k]) - 'a' + 10));
            }
        } else {
            for (size_t k = 1; k < name_len; ++k) {
                if (!isdigit((unsigned char)name[k])) return false;
                cp = cp * 10 + (unsigned long)(name[k] - '0');
            }
        }
        if (cp == 0 || cp > 0x10FFFF || out_size < 5) {
            return false;
        }
        size_t n = 0;
        if (cp < 0x80) {
            out[n++] = (char)cp;
        } else if (cp < 0x800) {
            out[n++] = (char)(0xC0 | (cp >> 6));
            out[n++] = (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out[n++] = (char)(0xE0 | (cp >> 12));
            out[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[n++] = (char)(0x80 | (cp & 0x3F));
        } else {
            out[n++] = (char)(0xF0 | (cp >> 18));
            out[n++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[n++] = (char)(0x80 | (cp & 0x3F));
        }
        out[n] = '\0';
        *index = (size_t)(semi - text) + 1;
        return true;
    }

    for (size_t t = 0; t < sizeof(table) / sizeof(table[0]); ++t) {
        if (strlen(table[t].name) == name_len &&
            strncmp(name, table[t].name, name_len) == 0) {
            snprintf(out, out_size, "%s", table[t].utf8);
            *index = (size_t)(semi - text) + 1;
            return true;
        }
    }
    return false;
}

/* <https://example.com> and <me@example.com>: a link written as itself. */
static bool markdownIsAutolink(const char *text, size_t at, size_t close) {
    if (close <= at + 1) {
        return false;
    }
    size_t len = close - at - 1;
    const char *body = text + at + 1;
    if (memchr(body, ' ', len) || memchr(body, '<', len)) {
        return false;
    }
    if (len > 8 && strncasecmp(body, "https://", 8) == 0) return true;
    if (len > 7 && strncasecmp(body, "http://", 7) == 0) return true;
    if (len > 7 && strncasecmp(body, "mailto:", 7) == 0) return true;
    if (len > 6 && strncasecmp(body, "ftp://", 6) == 0) return true;
    const char *at_sign = memchr(body, '@', len);
    return at_sign != NULL && at_sign != body && memchr(body, '.', len) != NULL;
}

/* Reference-style links: [text][label] and [label], defined elsewhere by a
 * line reading "[label]: target".
 *
 * Without these the syntax showed through -- "[link][ref]" on screen -- and
 * every definition line was rendered as a paragraph of its own, so a README
 * that keeps its URLs at the bottom ended with a block of them. Collected in a
 * pass over the source before rendering, which the input allows because it is
 * always a seekable temp file by the time it reaches the renderer.
 *
 * Freed and reset per render: a native program's globals outlive the call. */
typedef struct {
    char *label;
    char *target;
} MarkdownRefDef;

static _Thread_local MarkdownRefDef *gMarkdownRefs = NULL;
static _Thread_local size_t gMarkdownRefCount = 0;

static void markdownRefsClear(void) {
    for (size_t i = 0; i < gMarkdownRefCount; ++i) {
        free(gMarkdownRefs[i].label);
        free(gMarkdownRefs[i].target);
    }
    free(gMarkdownRefs);
    gMarkdownRefs = NULL;
    gMarkdownRefCount = 0;
}

/* "[label]: target" with up to three spaces of indent, and an optional title
 * after the target that is parsed only so it does not end up in the URL. */
static bool markdownParseRefDefinition(const char *line, char **label_out, char **target_out) {
    const char *p = line;
    int indent = 0;
    while (*p == ' ' && indent < 4) { p++; indent++; }
    if (*p != '[') {
        return false;
    }
    const char *close = strchr(p + 1, ']');
    if (!close || close == p + 1 || close[1] != ':') {
        return false;
    }
    const char *t = close + 2;
    while (*t == ' ' || *t == '\t') t++;
    if (*t == '\0') {
        return false;
    }
    const char *end = t;
    while (*end && *end != ' ' && *end != '\t') end++;
    size_t label_len = (size_t)(close - (p + 1));
    size_t target_len = (size_t)(end - t);
    char *label = (char *)malloc(label_len + 1);
    char *target = (char *)malloc(target_len + 1);
    if (!label || !target) {
        free(label);
        free(target);
        return false;
    }
    memcpy(label, p + 1, label_len); label[label_len] = '\0';
    memcpy(target, t, target_len);   target[target_len] = '\0';
    *label_out = label;
    *target_out = target;
    return true;
}

static void markdownRefsAdd(char *label, char *target) {
    MarkdownRefDef *grown = (MarkdownRefDef *)realloc(
        gMarkdownRefs, (gMarkdownRefCount + 1) * sizeof(*gMarkdownRefs));
    if (!grown) {
        free(label);
        free(target);
        return;
    }
    gMarkdownRefs = grown;
    gMarkdownRefs[gMarkdownRefCount].label = label;
    gMarkdownRefs[gMarkdownRefCount].target = target;
    gMarkdownRefCount++;
}

/* Labels match case-insensitively, as CommonMark specifies. */
static const char *markdownRefsLookup(const char *label, size_t len) {
    for (size_t i = 0; i < gMarkdownRefCount; ++i) {
        if (strlen(gMarkdownRefs[i].label) == len &&
            strncasecmp(gMarkdownRefs[i].label, label, len) == 0) {
            return gMarkdownRefs[i].target;
        }
    }
    return NULL;
}

static char *markdownSimplifyInline(const char *text) {
    if (!text) {
        return gnuStrdup("");
    }
    size_t len = strlen(text);
    size_t cap = len * 2 + 64;
    char *buffer = (char *)malloc(cap);
    if (!buffer) {
        return gnuStrdup(text);
    }
    size_t dst = 0;
    MarkdownEmphasisFrame emphasis_stack[MARKDOWN_EMPHASIS_MAX_DEPTH];
    size_t emphasis_depth = 0;
    bool anchor_active = false;
    size_t anchor_start = 0;
    char anchor_href[1024];
    anchor_href[0] = '\0';

    for (size_t i = 0; text[i]; ) {
        char ch = text[i];
        /* A backslash escape is the author saying "this punctuation is text".
         * It has to be handled before emphasis or the '*' in "\*" is taken as
         * a delimiter and deleted, which is what used to happen -- the
         * backslash survived and the asterisk did not, exactly backwards. */
        if (ch == '\\' && text[i + 1] && ispunct((unsigned char)text[i + 1])) {
            if (!markdownInlineAppendChar(&buffer, &dst, &cap, text[i + 1])) {
                free(buffer);
                return gnuStrdup(text);
            }
            i += 2;
            continue;
        }
        if (ch == '&') {
            char decoded[8];
            size_t next = i;
            if (markdownDecodeTextEntity(text, &next, decoded, sizeof(decoded))) {
                if (!markdownInlineAppendSpan(&buffer, &dst, &cap, decoded, strlen(decoded))) {
                    free(buffer);
                    return gnuStrdup(text);
                }
                i = next;
                continue;
            }
        }
        /* An image is a link whose target is not worth following. Rendering
         * the alt text alone beats "!alt [3]", which is what a stray '!' in
         * front of the link syntax used to produce. */
        if (ch == '!' && text[i + 1] == '[') {
            size_t close = i + 2;
            while (text[close] && text[close] != ']') {
                close++;
            }
            if (text[close] == ']' && text[close + 1] == '(') {
                size_t url_end = close + 2;
                while (text[url_end] && text[url_end] != ')') {
                    url_end++;
                }
                if (text[url_end] == ')') {
                    for (size_t j = i + 2; j < close; ++j) {
                        if (!markdownInlineAppendChar(&buffer, &dst, &cap, text[j])) {
                            free(buffer);
                            return gnuStrdup(text);
                        }
                    }
                    i = url_end + 1;
                    continue;
                }
            }
        }
        if (ch == '<') {
            size_t close = i + 1;
            while (text[close] && text[close] != '>') {
                close++;
            }
            if (text[close] == '>' && markdownIsAutolink(text, i, close)) {
                size_t body_len = close - (i + 1);
                char target[1024];
                size_t copy = body_len < sizeof(target) - 1 ? body_len : sizeof(target) - 1;
                memcpy(target, text + i + 1, copy);
                target[copy] = '\0';
                int number = gMarkdownActiveLinks
                    ? markdownRegisterLinkAndGetDisplayNumber(gMarkdownActiveLinks, target, target)
                    : -1;
                if (!markdownInlineAppendSpan(&buffer, &dst, &cap, target, strlen(target))) {
                    free(buffer);
                    return gnuStrdup(text);
                }
                if (number > 0 &&
                    !markdownInlineAppendLinkMarker(&buffer, &dst, &cap, number)) {
                    free(buffer);
                    return gnuStrdup(text);
                }
                i = close + 1;
                continue;
            }
            if (text[close] == '>') {
                char tag[1024];
                size_t raw_len = close - (i + 1);
                size_t copy_len = raw_len < sizeof(tag) - 1 ? raw_len : sizeof(tag) - 1;
                memcpy(tag, text + i + 1, copy_len);
                tag[copy_len] = '\0';

                char *work = tag;
                while (*work && isspace((unsigned char)*work)) {
                    work++;
                }
                bool closing = false;
                if (*work == '/') {
                    closing = true;
                    work++;
                    while (*work && isspace((unsigned char)*work)) {
                        work++;
                    }
                }

                if (isalpha((unsigned char)*work)) {
                    char *name_start = work;
                    while (*work && (isalnum((unsigned char)*work) || *work == '-' || *work == '_')) {
                        *work = (char)tolower((unsigned char)*work);
                        work++;
                    }
                    char *name_end = work;
                    while (*work && isspace((unsigned char)*work)) {
                        work++;
                    }
                    char *attrs = work;
                    char *tail = tag + strlen(tag);
                    while (tail > attrs && isspace((unsigned char)tail[-1])) {
                        *--tail = '\0';
                    }
                    bool self_closing = false;
                    if (tail > attrs && tail[-1] == '/') {
                        self_closing = true;
                        *--tail = '\0';
                        while (tail > attrs && isspace((unsigned char)tail[-1])) {
                            *--tail = '\0';
                        }
                    }

                    *name_end = '\0';
                    const char *name = name_start;

                    if (!markdownHtmlTagSupported(name)) {
                        size_t original_len = close - i + 1;
                        if (!markdownInlineAppendSpan(&buffer, &dst, &cap, text + i, original_len)) {
                            free(buffer);
                            return gnuStrdup(text);
                        }
                        i = close + 1;
                        continue;
                    }

                    if (strcmp(name, "a") == 0) {
                        if (closing) {
                            if (anchor_active && anchor_href[0] != '\0') {
                                size_t content_len = (dst > anchor_start) ? (dst - anchor_start) : 0;
                                char *anchor_label = NULL;
                                if (content_len > 0) {
                                    anchor_label = (char *)malloc(content_len + 1);
                                    if (anchor_label) {
                                        memcpy(anchor_label, buffer + anchor_start, content_len);
                                        anchor_label[content_len] = '\0';
                                    }
                                }
                                int link_display_number = -1;
                                if (gMarkdownActiveLinks) {
                                    link_display_number =
                                        markdownRegisterLinkAndGetDisplayNumber(gMarkdownActiveLinks,
                                                                                anchor_label ? anchor_label : anchor_href,
                                                                                anchor_href);
                                }
                                if (content_len == 0) {
                                    if (!markdownInlineAppendSpan(&buffer, &dst, &cap, "link", 4)) {
                                        free(anchor_label);
                                        free(buffer);
                                        return gnuStrdup(text);
                                    }
                                }
                                if (!markdownInlineAppendLinkMarker(&buffer, &dst, &cap, link_display_number)) {
                                    free(anchor_label);
                                    free(buffer);
                                    return gnuStrdup(text);
                                }
                                free(anchor_label);
                            }
                            anchor_active = false;
                            anchor_href[0] = '\0';
                        } else {
                            anchor_active = true;
                            anchor_start = dst;
                            if (!markdownHtmlExtractAttr(attrs, "href", anchor_href, sizeof(anchor_href))) {
                                anchor_href[0] = '\0';
                            }
                            if (self_closing) {
                                anchor_active = false;
                            }
                        }
                        i = close + 1;
                        continue;
                    }

                    if (!closing && strcmp(name, "img") == 0) {
                        char alt[512];
                        if (markdownHtmlExtractAttr(attrs, "alt", alt, sizeof(alt)) && alt[0] != '\0') {
                            if (!markdownInlineAppendSpan(&buffer, &dst, &cap, alt, strlen(alt))) {
                                free(buffer);
                                return gnuStrdup(text);
                            }
                        } else {
                            char src[1024];
                            if (markdownHtmlExtractAttr(attrs, "src", src, sizeof(src)) && src[0] != '\0') {
                                if (!markdownInlineAppendSpan(&buffer, &dst, &cap, src, strlen(src))) {
                                    free(buffer);
                                    return gnuStrdup(text);
                                }
                            }
                        }
                        i = close + 1;
                        continue;
                    }

                    if (!closing && (strcmp(name, "br") == 0 || strcmp(name, "hr") == 0)) {
                        if (!markdownInlineAppendChar(&buffer, &dst, &cap, ' ')) {
                            free(buffer);
                            return gnuStrdup(text);
                        }
                        i = close + 1;
                        continue;
                    }

                    /* Drop all other HTML tags but keep surrounding text. */
                    i = close + 1;
                    continue;
                }
            }
        }
        if (ch == '`') {
            /* A code span is verbatim. Nothing inside it is markup -- that is
             * the entire point of writing `a*b*c` or `TZ_NAME` -- and skipping
             * the backtick without tracking the span is what let emphasis and
             * link syntax run loose inside code. An unterminated backtick is
             * left as a literal, which is what every other renderer does. */
            size_t run = 1;
            while (text[i + run] == '`') {
                run++;
            }
            size_t scan = i + run;
            size_t close = 0;
            while (text[scan]) {
                if (text[scan] == '`') {
                    size_t close_run = 1;
                    while (text[scan + close_run] == '`') {
                        close_run++;
                    }
                    if (close_run == run) {
                        close = scan;
                        break;
                    }
                    scan += close_run;
                    continue;
                }
                scan++;
            }
            if (close == 0) {
                if (!markdownInlineAppendChar(&buffer, &dst, &cap, ch)) {
                    free(buffer);
                    return gnuStrdup(text);
                }
                i++;
                continue;
            }
            if (gMarkdownMarks &&
                !markdownInlineAppendSpan(&buffer, &dst, &cap, MD_MARK_CODE, MD_MARK_LEN)) {
                free(buffer);
                return gnuStrdup(text);
            }
            for (size_t j = i + run; j < close; ++j) {
                if (!markdownInlineAppendChar(&buffer, &dst, &cap, text[j])) {
                    free(buffer);
                    return gnuStrdup(text);
                }
            }
            if (gMarkdownMarks &&
                !markdownInlineAppendSpan(&buffer, &dst, &cap, MD_MARK_RESET, MD_MARK_LEN)) {
                free(buffer);
                return gnuStrdup(text);
            }
            i = close + run;
            continue;
        }
        if ((ch == '*' || ch == '_')) {
            size_t run = markdownInlineRunLength(text, i);
            bool prev_space = (i == 0) || isspace((unsigned char)text[i - 1]);
            bool next_space = (text[i + run] == '\0') || isspace((unsigned char)text[i + run]);
            bool prev_alnum = (i > 0) && isalnum((unsigned char)text[i - 1]);
            bool next_alnum = isalnum((unsigned char)text[i + run]);

            if (emphasis_depth > 0 &&
                emphasis_stack[emphasis_depth - 1].ch == ch &&
                emphasis_stack[emphasis_depth - 1].run == run &&
                !prev_space && !(ch == '_' && next_alnum)) {
                emphasis_depth--;
                if (gMarkdownMarks &&
                    !markdownInlineAppendSpan(&buffer, &dst, &cap, MD_MARK_RESET, MD_MARK_LEN)) {
                    free(buffer);
                    return gnuStrdup(text);
                }
                i += run;
                continue;
            }
            if (!next_space && !(ch == '_' && prev_alnum) &&
                emphasis_depth < MARKDOWN_EMPHASIS_MAX_DEPTH &&
                markdownInlineHasCloser(text, i + run, ch, run)) {
                emphasis_stack[emphasis_depth].ch = ch;
                emphasis_stack[emphasis_depth].run = run;
                emphasis_depth++;
                if (gMarkdownMarks &&
                    !markdownInlineAppendSpan(&buffer, &dst, &cap,
                                              run >= 2 ? MD_MARK_BOLD : MD_MARK_EM,
                                              MD_MARK_LEN)) {
                    free(buffer);
                    return gnuStrdup(text);
                }
                i += run;
                continue;
            }
            for (size_t j = 0; j < run; ++j) {
                if (!markdownInlineAppendChar(&buffer, &dst, &cap, ch)) {
                    free(buffer);
                    return gnuStrdup(text);
                }
            }
            i += run;
            continue;
        }
        if (ch == '[') {
            size_t close = i + 1;
            while (text[close] && text[close] != ']') {
                close++;
            }
            if (text[close] == ']' && text[close + 1] != '(' && gMarkdownRefCount > 0) {
                /* [text][label], or [label] on its own. */
                const char *ref = text + i + 1;
                size_t ref_len = close - (i + 1);
                size_t after = close + 1;
                size_t label_start = i + 1;
                size_t label_len = ref_len;
                if (text[after] == '[') {
                    size_t ref_close = after + 1;
                    while (text[ref_close] && text[ref_close] != ']') {
                        ref_close++;
                    }
                    if (text[ref_close] == ']') {
                        if (ref_close > after + 1) {
                            ref = text + after + 1;
                            ref_len = ref_close - (after + 1);
                        }
                        after = ref_close + 1;
                    }
                }
                const char *target = markdownRefsLookup(ref, ref_len);
                if (target) {
                    char label_buf[512];
                    size_t copy = label_len < sizeof(label_buf) - 1 ? label_len : sizeof(label_buf) - 1;
                    memcpy(label_buf, text + label_start, copy);
                    label_buf[copy] = '\0';
                    int number = gMarkdownActiveLinks
                        ? markdownRegisterLinkAndGetDisplayNumber(gMarkdownActiveLinks, label_buf, target)
                        : -1;
                    if (!markdownInlineAppendSpan(&buffer, &dst, &cap, label_buf, strlen(label_buf))) {
                        free(buffer);
                        return gnuStrdup(text);
                    }
                    if (number > 0 &&
                        !markdownInlineAppendLinkMarker(&buffer, &dst, &cap, number)) {
                        free(buffer);
                        return gnuStrdup(text);
                    }
                    i = after;
                    continue;
                }
            }
            if (text[close] == ']' && text[close + 1] == '(') {
                size_t url_start = close + 2;
                size_t url_end = url_start;
                while (text[url_end] && text[url_end] != ')') {
                    url_end++;
                }
                if (text[url_end] == ')') {
                    size_t link_label_len = close - (i + 1);
                    size_t link_url_len = url_end - url_start;
                    char *link_label = NULL;
                    char *link_url = NULL;
                    int link_display_number = -1;
                    if (gMarkdownActiveLinks) {
                        link_label = (char *)gnuAlloc(link_label_len + 1);
                        link_url = (char *)malloc(link_url_len + 1);
                        if (link_label && link_url) {
                            memcpy(link_label, text + i + 1, link_label_len);
                            link_label[link_label_len] = '\0';
                            memcpy(link_url, text + url_start, link_url_len);
                            link_url[link_url_len] = '\0';
                            link_display_number =
                                markdownRegisterLinkAndGetDisplayNumber(gMarkdownActiveLinks, link_label, link_url);
                        }
                    }
                    if (link_label_len > 0) {
                        for (size_t j = i + 1; j < close; ++j) {
                            if (!markdownInlineAppendChar(&buffer, &dst, &cap, text[j])) {
                                free(link_label);
                                free(link_url);
                                free(buffer);
                                return gnuStrdup(text);
                            }
                        }
                    } else if (!markdownInlineAppendSpan(&buffer, &dst, &cap, "link", 4)) {
                        free(link_label);
                        free(link_url);
                        free(buffer);
                        return gnuStrdup(text);
                    }
                    if (!markdownInlineAppendLinkMarker(&buffer, &dst, &cap, link_display_number)) {
                        free(link_label);
                        free(link_url);
                        free(buffer);
                        return gnuStrdup(text);
                    }
                    free(link_label);
                    free(link_url);
                    i = url_end + 1;
                    continue;
                }
            }
        }
        if (!markdownInlineAppendChar(&buffer, &dst, &cap, ch)) {
            free(buffer);
            return gnuStrdup(text);
        }
        i++;
    }
    buffer[dst] = '\0';
    return buffer;
}

/* Bytes a marker costs the buffer but not the screen. Wrapping to a column
 * count has to measure what the reader sees, or a coloured line wraps early by
 * exactly two characters per marker. */
static size_t markdownVisibleWidth(const char *text) {
    size_t width = 0;
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c == MD_MARK && text[i + 1] && markdownSgrForMark(text[i + 1])) {
            i++;
            continue;
        }
        /* A UTF-8 continuation byte is part of the character before it, not a
         * column of its own. Counting bytes made the bullet "• " four wide,
         * which the list prefixes then compensated for by indenting
         * continuation lines two spaces too far. */
        if ((c & 0xC0) == 0x80) {
            continue;
        }
        width++;
    }
    return width;
}

static void markdownWrapAndWrite(FILE *out, const char *text, const char *firstPrefix, const char *subPrefix, int width) {
    if (!out) {
        return;
    }
    if (!text || !*text) {
        if (firstPrefix && *firstPrefix) {
            fputs(firstPrefix, out);
        }
        fputc('\n', out);
        return;
    }
    const char *prefix_first = firstPrefix ? firstPrefix : "";
    const char *prefix_sub = subPrefix ? subPrefix : prefix_first;
    size_t prefix_first_len = markdownVisibleWidth(prefix_first);
    size_t prefix_sub_len = markdownVisibleWidth(prefix_sub);
    int wrap_width = width > 20 ? width : MARKDOWN_WRAP_WIDTH;

    char *copy = strdup(text);
    if (!copy) {
        return;
    }
    char *saveptr = NULL;
    char *token = strtok_r(copy, " \t\r\n", &saveptr);
    size_t current = prefix_first_len;
    fputs(prefix_first, out);
    bool first_word = true;
    while (token) {
        size_t tok_len = markdownVisibleWidth(token);
        size_t extra = first_word ? tok_len : tok_len + 1;
        if (!first_word && (int)(current + extra) > wrap_width) {
            fputc('\n', out);
            fputs(prefix_sub, out);
            current = prefix_sub_len;
            first_word = true;
            extra = tok_len;
        }
        if (!first_word) {
            fputc(' ', out);
            current++;
        }
        fputs(token, out);
        current += tok_len;
        first_word = false;
        token = strtok_r(NULL, " \t\r\n", &saveptr);
    }
    fputc('\n', out);
    free(copy);
}

static int markdownTermWidth(void) {
    struct winsize w;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_col > 0) {
        return w.ws_col;
    }
    const char *cols = getenv("COLUMNS");
    if (cols && *cols) {
        int parsed = atoi(cols);
        if (parsed > 0) {
            return parsed;
        }
    }
    return MARKDOWN_WRAP_WIDTH;
}

static int markdownPreferredWrapWidth(void) {
    int width = markdownTermWidth();
    if (width <= 20) {
        return MARKDOWN_WRAP_WIDTH;
    }
    if (width > 2) {
        width -= 2;
    }
    if (width < 20) {
        return MARKDOWN_WRAP_WIDTH;
    }
    return width;
}

static char *markdownTrimInline(char *str) {
    if (!str) return str;
    while (*str && isspace((unsigned char)*str)) {
        str++;
    }
    char *end = str + strlen(str);
    while (end > str && isspace((unsigned char)*(end - 1))) {
        *(--end) = '\0';
    }
    return str;
}

/* GFM: `\|` is a pipe inside the cell, code spans included, and only an
 * unescaped one separates cells. Splitting on every '|' cut `\|\|` into three
 * cells and gave the whole table two extra columns. */
static int markdownCountTablePipes(const char *line) {
    int count = 0;
    for (const char *p = line; p && *p; ++p) {
        if (*p == '\\' && p[1] == '|') {
            ++p;
        } else if (*p == '|') {
            count++;
        }
    }
    return count;
}

static void markdownParseTableRow(char *line, MarkdownTableRow *row) {
    if (!row) return;
    row->col_count = 0;
    if (!line) return;
    char *start = line;
    if (*start == '|') {
        start++;
    }
    /* Unescape in place: the write cursor never passes the read cursor. */
    char *cell = start;
    char *w = start;
    for (char *p = start;; ++p) {
        if (*p == '\\' && p[1] == '|') {
            *w++ = '|';
            ++p;
            continue;
        }
        if (*p != '|' && *p != '\0') {
            *w++ = *p;
            continue;
        }
        bool at_end = (*p == '\0');
        *w = '\0';
        char *text = markdownTrimInline(cell);
        /* The text after a closing pipe is not a cell. */
        if (!(at_end && *text == '\0' && cell != start) &&
            row->col_count < MARKDOWN_MAX_TABLE_COLS) {
            row->cells[row->col_count++] = markdownSimplifyInlinePlain(text);
        }
        if (at_end) {
            break;
        }
        cell = w = p + 1;
    }
}

static int markdownIsSeparatorRow(const MarkdownTableRow *row) {
    if (!row || row->col_count == 0) return 0;
    for (int i = 0; i < row->col_count; ++i) {
        const char *cell = row->cells[i];
        if (!cell) return 0;
        int has_dash = 0;
        for (const char *p = cell; *p; ++p) {
            if (*p == '-') {
                has_dash = 1;
            } else if (*p == ':' || isspace((unsigned char)*p)) {
                continue;
            } else {
                return 0;
            }
        }
        if (!has_dash) {
            return 0;
        }
    }
    return 1;
}

/* Inline markup resolved, but with no colour markers in the result.
 *
 * Table cells are wrapped and padded by display column, so a marker could be
 * cut off from its reset at a wrap boundary and would count against the
 * column width either way. Cells therefore get the text and not the colour -- which
 * still fixes the visible half of the problem, since cells used to print their
 * backticks while the same code span in a paragraph did not. */
static char *markdownSimplifyInlinePlain(const char *text) {
    bool previous = gMarkdownMarks;
    gMarkdownMarks = false;
    char *out = markdownSimplifyInline(text);
    gMarkdownMarks = previous;
    return out;
}

/* Terminal columns one code point takes. Locale-free on purpose: md never
 * calls setlocale(), and in the C locale it runs in, mbrtowc() and wcwidth()
 * count each byte of an arrow or an em dash as a column of its own -- which
 * is how table borders drifted on every row holding one. The ranges are the
 * usual zero-width (combining marks, joiners, variation selectors) and
 * double-width (East Asian wide, emoji) blocks; anything else is one. */
static int markdownCodepointWidth(uint32_t cp) {
    if ((cp >= 0x0300 && cp <= 0x036F) || (cp >= 0x1AB0 && cp <= 0x1AFF) ||
        (cp >= 0x1DC0 && cp <= 0x1DFF) || (cp >= 0x200B && cp <= 0x200F) ||
        (cp >= 0x2060 && cp <= 0x2064) || (cp >= 0x20D0 && cp <= 0x20FF) ||
        (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xFE20 && cp <= 0xFE2F) ||
        cp == 0xFEFF) {
        return 0;
    }
    if ((cp >= 0x1100 && cp <= 0x115F) || (cp >= 0x2E80 && cp <= 0x303E) ||
        (cp >= 0x3041 && cp <= 0x33FF) || (cp >= 0x3400 && cp <= 0x4DBF) ||
        (cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0xA000 && cp <= 0xA4CF) ||
        (cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0xF900 && cp <= 0xFAFF) ||
        (cp >= 0xFE30 && cp <= 0xFE4F) || (cp >= 0xFF00 && cp <= 0xFF60) ||
        (cp >= 0xFFE0 && cp <= 0xFFE6) || (cp >= 0x1F300 && cp <= 0x1F64F) ||
        (cp >= 0x1F900 && cp <= 0x1F9FF) || (cp >= 0x20000 && cp <= 0x3FFFD)) {
        return 2;
    }
    return 1;
}

/* Byte length of the UTF-8 character at s (len bytes left, len > 0), and the
 * columns it takes in *width. A byte that starts no valid sequence is one
 * byte and one column, so malformed input still advances. */
static size_t markdownUtf8Char(const unsigned char *s, size_t len, int *width) {
    unsigned char c = s[0];
    size_t n = (c < 0x80) ? 1
             : (c >= 0xC2 && c <= 0xDF) ? 2
             : (c >= 0xE0 && c <= 0xEF) ? 3
             : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
    if (n == 0 || n > len) {
        *width = 1;
        return 1;
    }
    uint32_t cp = (n == 1) ? c : (n == 2) ? (c & 0x1Fu) : (n == 3) ? (c & 0x0Fu) : (c & 0x07u);
    for (size_t i = 1; i < n; ++i) {
        if ((s[i] & 0xC0) != 0x80) {
            *width = 1;
            return 1;
        }
        cp = (cp << 6) | (s[i] & 0x3Fu);
    }
    *width = markdownCodepointWidth(cp);
    return n;
}

static int markdownDisplayWidth(const char *text) {
    const unsigned char *s = (const unsigned char *)text;
    size_t len = strlen(text);
    size_t pos = 0;
    int cols = 0;
    while (pos < len) {
        int w;
        pos += markdownUtf8Char(s + pos, len - pos, &w);
        cols += w;
    }
    return cols;
}

/* How much of text, from byte offset on, goes on one line of a column
 * max_width wide: returns the bytes to print, and the columns they take in
 * *used. Breaks at the last space that fits. Only a single word longer than
 * the column breaks elsewhere -- after its last '/', '-', '_', ',' or '.'
 * that fits, failing that at the column edge -- and always between
 * characters, never inside one. Preferring punctuation to spaces (as before)
 * gave "inventing ." / "equals(...)". */
static int markdownTableWrapLen(const char *text, int max_width, int offset, int *used) {
    const unsigned char *s = (const unsigned char *)text;
    size_t len = strlen(text);
    size_t start = (size_t)offset;
    size_t pos = start;
    int cols = 0;
    size_t space_end = 0, punct_end = 0;
    int space_cols = 0, punct_cols = 0;
    while (pos < len) {
        int w;
        size_t n = markdownUtf8Char(s + pos, len - pos, &w);
        if (cols + w > max_width) {
            break;
        }
        if (s[pos] == ' ' && pos > start) {
            space_end = pos;
            space_cols = cols;
        }
        pos += n;
        cols += w;
        if (n == 1 && strchr("/-_,.", s[pos - 1])) {
            punct_end = pos;
            punct_cols = cols;
        }
    }
    if (pos >= len || (s[pos] == ' ' && pos > start)) {
        *used = cols;
        return (int)(pos - start);
    }
    if (space_end > start) {
        *used = space_cols;
        return (int)(space_end - start);
    }
    if (punct_end > start) {
        *used = punct_cols;
        return (int)(punct_end - start);
    }
    if (pos == start) {
        /* One character wider than the whole column: print it anyway. */
        int w;
        size_t n = markdownUtf8Char(s + pos, len - pos, &w);
        *used = w;
        return (int)n;
    }
    *used = cols;
    return (int)(pos - start);
}

static void markdownPrintSeparator(FILE *out, const int *col_widths, int cols) {
    if (gMarkdownMarks) fputs(MD_MARK_RULE, out);
    fputs("  +", out);
    for (int j = 0; j < cols; ++j) {
        for (int k = 0; k < col_widths[j] + 2; ++k) {
            fputc('-', out);
        }
        fputc('+', out);
    }
    if (gMarkdownMarks) fputs(MD_MARK_RESET, out);
    fputc('\n', out);
}

static void markdownRenderTable(FILE *out, MarkdownTableRow *rows, int row_count) {
    if (!rows || row_count <= 0) return;
    if (!out) return;

    int term_width = markdownTermWidth();
    int col_widths[MARKDOWN_MAX_TABLE_COLS] = {0};
    int max_cols = 0;

    for (int i = 0; i < row_count; ++i) {
        if (rows[i].col_count > max_cols) {
            max_cols = rows[i].col_count;
        }
        if (!markdownIsSeparatorRow(&rows[i])) {
            for (int j = 0; j < rows[i].col_count; ++j) {
                int width = markdownDisplayWidth(rows[i].cells[j]);
                if (width > col_widths[j]) {
                    col_widths[j] = width;
                }
            }
        }
    }

    /* Each line is "  |" and then " cell |" per column: 3 + 3 per column
       besides the text. The last terminal column stays free too, or a table
       exactly as wide as the screen autowraps on every line. */
    int available = term_width - 1 - (3 + max_cols * 3);
    int current_total = 0;
    for (int j = 0; j < max_cols; ++j) current_total += col_widths[j];
    if (current_total > available && max_cols > 0) {
        /* Fair shares: a column narrower than its share keeps its width and
           leaves the rest to the wider ones, until every column left is
           wider than what it gets. Capping each column at the plain average
           (as before) left the narrow columns' slack unused, and the wide
           columns wrapped more than the screen required. */
        bool settled[MARKDOWN_MAX_TABLE_COLS] = {false};
        int remaining = available;
        int open = max_cols;
        bool changed = true;
        while (changed && open > 0) {
            changed = false;
            int share = remaining / open;
            for (int j = 0; j < max_cols; ++j) {
                if (!settled[j] && col_widths[j] <= share) {
                    settled[j] = true;
                    remaining -= col_widths[j];
                    open--;
                    changed = true;
                }
            }
        }
        if (open > 0) {
            int share = remaining / open;
            int extra = remaining % open;
            /* The usual floor, unless the screen cannot hold it: on a phone
               a 4-column table at 10 columns each is wider than the screen,
               and every line of it wraps. Narrower than 4 is unreadable
               either way, so stop there. */
            int floor_width = MARKDOWN_MIN_COL_WIDTH;
            if (available / max_cols < floor_width) {
                floor_width = available / max_cols;
            }
            if (floor_width < 4) {
                floor_width = 4;
            }
            for (int j = 0; j < max_cols; ++j) {
                if (settled[j]) continue;
                int width = share + (extra > 0 ? 1 : 0);
                if (extra > 0) extra--;
                if (width < floor_width) width = floor_width;
                if (width < col_widths[j]) col_widths[j] = width;
            }
        }
    }

    markdownPrintSeparator(out, col_widths, max_cols);
    for (int i = 0; i < row_count; ++i) {
        if (markdownIsSeparatorRow(&rows[i])) {
            markdownPrintSeparator(out, col_widths, max_cols);
            continue;
        }
        int offsets[MARKDOWN_MAX_TABLE_COLS] = {0};
        while (true) {
            bool has_remaining = false;
            for (int j = 0; j < max_cols; ++j) {
                const char *text = (j < rows[i].col_count && rows[i].cells[j]) ? rows[i].cells[j] : "";
                if (offsets[j] < (int)strlen(text)) {
                    has_remaining = true;
                    break;
                }
            }
            if (!has_remaining) {
                break;
            }
            if (gMarkdownMarks) fputs(MD_MARK_RULE, out);
            fputs("  |", out);
            if (gMarkdownMarks) fputs(MD_MARK_RESET, out);
            for (int j = 0; j < max_cols; ++j) {
                const char *text = (j < rows[i].col_count && rows[i].cells[j]) ? rows[i].cells[j] : "";
                int width = col_widths[j];
                int len = (int)strlen(text);
                int off = offsets[j];
                if (off < len) {
                    /* Padded by hand: printf's %-*s counts bytes, and a
                       UTF-8 cell takes fewer columns than it has bytes. */
                    int used = 0;
                    int take = markdownTableWrapLen(text, width, off, &used);
                    fputc(' ', out);
                    fwrite(text + off, 1, (size_t)take, out);
                    for (int k = used; k < width; ++k) {
                        fputc(' ', out);
                    }
                    offsets[j] += take;
                    if (offsets[j] < len && text[offsets[j]] == ' ') {
                        offsets[j]++;
                    }
                } else {
                    fprintf(out, " %-*s", width, "");
                }
                if (gMarkdownMarks) fputs(MD_MARK_RULE, out);
                fputs(" |", out);
                if (gMarkdownMarks) fputs(MD_MARK_RESET, out);
            }
            fputc('\n', out);
        }
    }
    markdownPrintSeparator(out, col_widths, max_cols);
    fputc('\n', out);

    for (int i = 0; i < row_count; ++i) {
        for (int j = 0; j < rows[i].col_count; ++j) {
            free(rows[i].cells[j]);
            rows[i].cells[j] = NULL;
        }
    }
}

static bool markdownIsHorizontalRule(const char *text) {
    if (!text) return false;
    size_t dash_count = 0;
    for (const char *p = text; *p; ++p) {
        if (*p == '-' || *p == '_' || *p == '*') {
            dash_count++;
        } else if (!isspace((unsigned char)*p)) {
            return false;
        }
    }
    return dash_count >= 3;
}

static int markdownHeadingLevel(const char *text) {
    if (!text) return 0;
    int level = 0;
    const char *p = text;
    while (*p == '#') {
        level++;
        p++;
    }
    if (level > 0 && (*p == ' ' || *p == '\t')) {
        return level;
    }
    return 0;
}

static int markdownSetextHeadingLevel(const char *text) {
    if (!text) return 0;
    char marker = 0;
    int count = 0;
    for (const char *p = text; *p; ++p) {
        if (isspace((unsigned char)*p)) {
            continue;
        }
        if (*p != '=' && *p != '-') {
            return 0;
        }
        if (marker == 0) {
            marker = *p;
        } else if (*p != marker) {
            return 0;
        }
        count++;
    }
    if (count < 3) {
        return 0;
    }
    return (marker == '=') ? 1 : 2;
}

static char markdownFenceMarker(const char *text) {
    if (!text || !*text) {
        return '\0';
    }
    if (*text != '`' && *text != '~') {
        return '\0';
    }
    char marker = *text;
    int count = 0;
    while (*text == marker) {
        count++;
        text++;
    }
    if (count >= 3) {
        return marker;
    }
    return '\0';
}

static void markdownWriteHeading(FILE *out, const char *text, int level, int wrap_width) {
    if (!text || !*text) return;
    char *formatted = markdownSimplifyInline(text);
    if (!formatted) return;
    if (gMarkdownMarks) {
        fprintf(out, "%s%s%s\n", MD_MARK_HEADING, formatted, MD_MARK_RESET);
    } else {
        fprintf(out, "%s\n", formatted);
    }
    char underline = (level == 1) ? '=' : '-';
    size_t len = markdownVisibleWidth(formatted);
    size_t underline_len = len > (size_t)wrap_width ? (size_t)wrap_width : len;
    if (gMarkdownMarks) {
        fputs(MD_MARK_RULE, out);
    }
    for (size_t i = 0; i < underline_len; ++i) {
        fputc(underline, out);
    }
    if (gMarkdownMarks) {
        fputs(MD_MARK_RESET, out);
    }
    fputc('\n', out);

    free(formatted);
}

static void markdownBuildPrefix(char *buffer, size_t buffer_size, int spaces, const char *suffix) {
    if (!buffer || buffer_size == 0) {
        return;
    }
    if (spaces < 0) spaces = 0;
    if ((size_t)(spaces + 1) > buffer_size) {
        spaces = (int)buffer_size - 1;
    }
    size_t suffix_len = suffix ? strlen(suffix) : 0;
    if ((size_t)spaces + suffix_len + 1 > buffer_size) {
        if (suffix_len + 1 > buffer_size) {
            suffix_len = buffer_size - 1;
        }
        spaces = 0;
    }
    memset(buffer, ' ', (size_t)spaces);
    if (suffix_len > 0) {
        memcpy(buffer + spaces, suffix, suffix_len);
    }
    buffer[spaces + suffix_len] = '\0';
}

static bool markdownExtractListItem(char *line, char **content, char *firstPrefix, size_t firstSize, char *subPrefix, size_t subSize) {
    if (!line || !content || !firstPrefix || !subPrefix) {
        return false;
    }
    char *p = line;
    int indent = 0;
    while (*p == ' ' || *p == '\t') {
        indent += (*p == '\t') ? 4 : 1;
        p++;
    }
    if ((*p == '-' || *p == '*' || *p == '+') && (p[1] == ' ' || p[1] == '\t')) {
        p++;
        while (*p == ' ' || *p == '\t') p++;
        if (p[0] == '[' &&
            (p[1] == ' ' || p[1] == 'x' || p[1] == 'X') &&
            p[2] == ']' &&
            (p[3] == ' ' || p[3] == '\t')) {
            const char *checkbox = (p[1] == ' ') ? "• [ ] " : "• [x] ";
            p += 4;
            while (*p == ' ' || *p == '\t') p++;
            *content = p;
            markdownBuildPrefix(firstPrefix, firstSize, indent, checkbox);
            markdownBuildPrefix(subPrefix, subSize, indent, "      ");
            return true;
        }
        *content = p;
        markdownBuildPrefix(firstPrefix, firstSize, indent, "• ");
        markdownBuildPrefix(subPrefix, subSize, indent, "  ");
        return true;
    }
    if (isdigit((unsigned char)*p)) {
        const char *start = p;
        while (isdigit((unsigned char)*p)) {
            p++;
        }
        if (*p == '.' && (p[1] == ' ' || p[1] == '\t')) {
            int value = atoi(start);
            p++;
            while (*p == ' ' || *p == '\t') p++;
            *content = p;
            char suffix[16];
            snprintf(suffix, sizeof(suffix), "%d. ", value);
            markdownBuildPrefix(firstPrefix, firstSize, indent, suffix);
            size_t suffix_len = strlen(suffix);
            markdownBuildPrefix(subPrefix, subSize, indent + (int)suffix_len, "");
            return true;
        }
    }
    return false;
}

/* Prefix for the paragraph currently being accumulated. Non-empty only for a
 * continuation paragraph inside a list item, so it lines up under the bullet
 * instead of jumping back to the margin. Cleared by the flush that spends it. */
static _Thread_local char gMarkdownParagraphPrefix[32] = "";
static _Thread_local char gMarkdownParagraphPrefixSub[32] = "";
/* The paragraph being accumulated is a list item, so it must not end with a
 * blank line of its own. A markdown list is tight or loose according to
 * whether ITS SOURCE has blank lines between the items, and the only way to
 * preserve that is to let the blank lines in the source produce the blank
 * lines in the output. Emitting one after every item made every list loose. */
static _Thread_local bool gMarkdownParagraphIsListItem = false;
/* A line ended with two spaces: markdown's hard break. The paragraph is
 * flushed early to honour it, so this flush must not also close the block. */
static _Thread_local bool gMarkdownParagraphHardBreak = false;

static void markdownFlushParagraph(FILE *out, char **paragraph, size_t *length, int wrap_width) {
    if (!paragraph || !*paragraph || !length || *length == 0) {
        return;
    }
    (*paragraph)[*length] = '\0';
    const char *text = *paragraph;
    /* Naive table detection: look for '|' separators with at least two columns. */
    int pipe_count = 0;
    for (const char *p = text; *p; ++p) {
        if (*p == '|') {
            pipe_count++;
        }
    }
    if (pipe_count >= 2 && strchr(text, '\n') == NULL) {
        /* Single-line paragraph that looks like a table row; just print it. */
        fprintf(out, "%s\n\n", text);
    } else {
        char *formatted = markdownSimplifyInline(text);
        if (formatted) {
            markdownWrapAndWrite(out, formatted, gMarkdownParagraphPrefix,
                                 gMarkdownParagraphPrefixSub, wrap_width);
            free(formatted);
        }
        if (!gMarkdownParagraphIsListItem && !gMarkdownParagraphHardBreak) {
            fputc('\n', out);
        }
    }
    gMarkdownParagraphIsListItem = false;
    gMarkdownParagraphPrefix[0] = '\0';
    gMarkdownParagraphPrefixSub[0] = '\0';
    *length = 0;
    **paragraph = '\0';
}

static bool markdownTextEnsureCapacity(char **buffer, size_t *capacity, size_t needed) {
    if (!buffer || !capacity) {
        return false;
    }
    if (needed <= *capacity) {
        return true;
    }
    size_t new_capacity = (*capacity == 0) ? 256 : *capacity;
    while (new_capacity < needed) {
        if (new_capacity > SIZE_MAX / 2) {
            return false;
        }
        new_capacity *= 2;
    }
    char *resized = (char *)realloc(*buffer, new_capacity);
    if (!resized) {
        return false;
    }
    *buffer = resized;
    *capacity = new_capacity;
    return true;
}

static bool markdownTextAppendSpan(char **buffer, size_t *length, size_t *capacity, const char *text, size_t text_len) {
    if (!buffer || !length || !capacity || (!text && text_len > 0)) {
        return false;
    }
    size_t needed = *length + text_len + 1;
    if (!markdownTextEnsureCapacity(buffer, capacity, needed)) {
        return false;
    }
    if (text_len > 0) {
        memcpy(*buffer + *length, text, text_len);
        *length += text_len;
    }
    (*buffer)[*length] = '\0';
    return true;
}

static bool markdownTextAppendChar(char **buffer, size_t *length, size_t *capacity, char ch) {
    return markdownTextAppendSpan(buffer, length, capacity, &ch, 1);
}

static bool markdownTextAppendNewlines(char **buffer, size_t *length, size_t *capacity, size_t count) {
    if (!buffer || !length || !capacity) {
        return false;
    }
    size_t existing = 0;
    while (existing < *length && (*buffer)[*length - existing - 1] == '\n') {
        existing++;
    }
    size_t required = (count > existing) ? (count - existing) : 0;
    for (size_t i = 0; i < required; ++i) {
        if (!markdownTextAppendChar(buffer, length, capacity, '\n')) {
            return false;
        }
    }
    return true;
}

static bool markdownHtmlDecodeEntity(const char *html, size_t *index, char *decoded) {
    if (!html || !index || !decoded) {
        return false;
    }
    size_t i = *index;
    if (html[i] != '&') {
        return false;
    }
    const char *p = html + i;
    if (strncmp(p, "&amp;", 5) == 0) {
        *decoded = '&';
        *index += 5;
        return true;
    }
    if (strncmp(p, "&lt;", 4) == 0) {
        *decoded = '<';
        *index += 4;
        return true;
    }
    if (strncmp(p, "&gt;", 4) == 0) {
        *decoded = '>';
        *index += 4;
        return true;
    }
    if (strncmp(p, "&quot;", 6) == 0) {
        *decoded = '"';
        *index += 6;
        return true;
    }
    if (strncmp(p, "&#39;", 5) == 0 || strncmp(p, "&apos;", 6) == 0) {
        *decoded = '\'';
        *index += (p[2] == '3') ? 5 : 6;
        return true;
    }
    if (strncmp(p, "&nbsp;", 6) == 0) {
        *decoded = ' ';
        *index += 6;
        return true;
    }
    if (strncmp(p, "&copy;", 6) == 0) {
        *decoded = 'c';
        *index += 6;
        return true;
    }
    if (strncmp(p, "&raquo;", 7) == 0 || strncmp(p, "&raquo", 6) == 0) {
        *decoded = '>';
        *index += (p[6] == ';') ? 7 : 6;
        return true;
    }
    if (strncmp(p, "&laquo;", 7) == 0 || strncmp(p, "&laquo", 6) == 0) {
        *decoded = '<';
        *index += (p[6] == ';') ? 7 : 6;
        return true;
    }
    if (strncmp(p, "&middot;", 8) == 0) {
        *decoded = '.';
        *index += 8;
        return true;
    }
    if (strncmp(p, "&bull;", 6) == 0) {
        *decoded = '*';
        *index += 6;
        return true;
    }
    if (strncmp(p, "&ndash;", 7) == 0 || strncmp(p, "&mdash;", 7) == 0) {
        *decoded = '-';
        *index += 7;
        return true;
    }
    if (p[1] == '#') {
        size_t j = 2;
        int base = 10;
        if (p[j] == 'x' || p[j] == 'X') {
            base = 16;
            j++;
        }
        unsigned value = 0;
        bool have_digit = false;
        while (p[j] && p[j] != ';') {
            unsigned digit;
            if (p[j] >= '0' && p[j] <= '9') {
                digit = (unsigned)(p[j] - '0');
            } else if (base == 16 && p[j] >= 'a' && p[j] <= 'f') {
                digit = (unsigned)(10 + (p[j] - 'a'));
            } else if (base == 16 && p[j] >= 'A' && p[j] <= 'F') {
                digit = (unsigned)(10 + (p[j] - 'A'));
            } else {
                have_digit = false;
                break;
            }
            have_digit = true;
            value = value * (unsigned)base + digit;
            if (value > 0x10FFFFu) {
                have_digit = false;
                break;
            }
            j++;
        }
        if (have_digit && p[j] == ';') {
            *index += j + 1;
            if (value == 0x27u) {
                *decoded = '\'';
                return true;
            }
            if (value == 0x22u) {
                *decoded = '"';
                return true;
            }
            if (value == 0x26u) {
                *decoded = '&';
                return true;
            }
            if (value == 0x3Cu) {
                *decoded = '<';
                return true;
            }
            if (value == 0x3Eu) {
                *decoded = '>';
                return true;
            }
            if (value == 0xA0u) {
                *decoded = ' ';
                return true;
            }
            if (value >= 32u && value <= 126u) {
                *decoded = (char)value;
                return true;
            }
            *decoded = ' ';
            return true;
        }
    }
    return false;
}

static bool markdownParseHtmlTag(const char *raw, char *name_out, size_t name_out_size,
                                 char *attrs_out, size_t attrs_out_size, bool *closing, bool *self_closing) {
    if (!raw || !name_out || name_out_size == 0 || !attrs_out || attrs_out_size == 0 || !closing || !self_closing) {
        return false;
    }
    name_out[0] = '\0';
    attrs_out[0] = '\0';
    *closing = false;
    *self_closing = false;

    const char *p = raw;
    while (*p && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '/') {
        *closing = true;
        p++;
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
    }
    if (!isalpha((unsigned char)*p)) {
        return false;
    }
    size_t name_len = 0;
    while (*p && (isalnum((unsigned char)*p) || *p == '-' || *p == '_')) {
        if (name_len + 1 < name_out_size) {
            name_out[name_len++] = (char)tolower((unsigned char)*p);
        }
        p++;
    }
    name_out[name_len] = '\0';

    while (*p && isspace((unsigned char)*p)) {
        p++;
    }
    size_t attrs_len = strlen(p);
    while (attrs_len > 0 && isspace((unsigned char)p[attrs_len - 1])) {
        attrs_len--;
    }
    if (attrs_len > 0 && p[attrs_len - 1] == '/') {
        *self_closing = true;
        attrs_len--;
        while (attrs_len > 0 && isspace((unsigned char)p[attrs_len - 1])) {
            attrs_len--;
        }
    }
    if (attrs_len >= attrs_out_size) {
        attrs_len = attrs_out_size - 1;
    }
    if (attrs_len > 0) {
        memcpy(attrs_out, p, attrs_len);
    }
    attrs_out[attrs_len] = '\0';
    return name_len > 0;
}

static int markdownHeadingLevelFromTag(const char *tag_name) {
    if (!tag_name || strlen(tag_name) != 2 || tag_name[0] != 'h') {
        return 0;
    }
    if (tag_name[1] >= '1' && tag_name[1] <= '6') {
        return tag_name[1] - '0';
    }
    return 0;
}

static bool markdownIsLikelyHtmlDocument(const char *content) {
    if (!content || !*content) {
        return false;
    }
    const char *scan = content;
    while (*scan && isspace((unsigned char)*scan)) {
        scan++;
    }
    if (strncasecmp(scan, "<!doctype html", 14) == 0) {
        return true;
    }
    if (strncasecmp(scan, "<html", 5) == 0) {
        return true;
    }
    if (strstr(content, "<html") || strstr(content, "<body") || strstr(content, "</html>")) {
        return true;
    }
    return false;
}

static const char *markdownFindIgnoreCase(const char *text, const char *needle) {
    if (!text || !needle || !*needle) {
        return text;
    }
    size_t needle_len = strlen(needle);
    for (const char *p = text; *p; ++p) {
        if (strncasecmp(p, needle, needle_len) == 0) {
            return p;
        }
    }
    return NULL;
}

static const char *markdownFindIgnoreCaseBounded(const char *text, const char *limit, const char *needle) {
    if (!text || !limit || !needle || !*needle || text >= limit) {
        return NULL;
    }
    size_t needle_len = strlen(needle);
    if (needle_len == 0) {
        return text;
    }
    for (const char *p = text; p < limit; ++p) {
        size_t remaining = (size_t)(limit - p);
        if (remaining < needle_len) {
            break;
        }
        if (strncasecmp(p, needle, needle_len) == 0) {
            return p;
        }
    }
    return NULL;
}

/* Does dropping this tag leave a word boundary behind?
 *
 * This is the honest version of a problem that used to be solved by guessing.
 * An HTML converter that removes tags without putting anything in their place
 * runs words together -- "<td>Some</td><td>Text</td>" becomes "SomeText" --
 * and the old answer was to look for a lowercase letter followed by an
 * uppercase one and insert a space there. That reconstructed the boundary in
 * scraped navigation bars and destroyed it everywhere else: macOS became "mac
 * OS", GitHub became "Git Hub", NSURLSession became "NSURL Session".
 *
 * A browser does not guess. It knows that <span> is inline and <td> is not,
 * and so does this: the boundary comes from the element, which is the only
 * place the information actually exists.
 *
 * The limit of that, stated so it is not mistaken for an oversight: CSS can
 * make an inline element a block one, and this does not read CSS. GitHub's
 * navigation is two <span>s inside one <a>, laid out as separate lines by a
 * stylesheet, and comes through as "GitHub CopilotWrite better code with AI".
 * That is wrong and it is not fixable from the element name -- and the cure of
 * guessing from letter case is worse, because it is wrong about macOS, GitHub
 * and NSURLSession in every document rather than about navigation furniture in
 * some of them. The article text on the same page is correct throughout.
 *
 * Only tags that reach the default case need classifying -- headings, links,
 * images, li, br, hr and the paragraph-level set are handled above. */
typedef enum {
    MD_HTML_TAG_INLINE = 0,   /* no boundary: <b>mac</b>OS really is "macOS" */
    MD_HTML_TAG_SPACED,       /* side by side on screen: cells, buttons */
    MD_HTML_TAG_LINE,         /* its own line */
    MD_HTML_TAG_BLOCK         /* its own paragraph */
} MarkdownHtmlTagKind;

static MarkdownHtmlTagKind markdownHtmlTagKind(const char *name) {
    static const char *spaced[] = {
        "td", "th", "button", "label", "option", "figcaption", "output",
        "meter", "progress", NULL
    };
    static const char *line[] = {
        "dt", "dd", "summary", "legend", "caption", "optgroup", "colgroup",
        "thead", "tbody", "tfoot", "col", NULL
    };
    static const char *block[] = {
        "main", "aside", "nav", "figure", "form", "fieldset", "dl", "pre",
        "address", "details", "dialog", "menu", "video", "audio", "picture",
        "map", "noframes", "frameset", "center", "marquee", NULL
    };
    for (const char **t = spaced; *t; ++t) if (strcmp(name, *t) == 0) return MD_HTML_TAG_SPACED;
    for (const char **t = line; *t; ++t) if (strcmp(name, *t) == 0) return MD_HTML_TAG_LINE;
    for (const char **t = block; *t; ++t) if (strcmp(name, *t) == 0) return MD_HTML_TAG_BLOCK;
    return MD_HTML_TAG_INLINE;
}

static char *markdownConvertHtmlToMarkdownish(const char *html) {
    if (!html) {
        return gnuStrdup("");
    }
    size_t len = strlen(html);
    size_t start_index = 0;
    size_t stop_index = len;
    const char *body_tag = markdownFindIgnoreCase(html, "<body");
    if (body_tag) {
        const char *body_open = strchr(body_tag, '>');
        if (body_open && body_open[1] != '\0') {
            start_index = (size_t)((body_open + 1) - html);
            const char *body_close = markdownFindIgnoreCase(body_open + 1, "</body");
            if (body_close && body_close > body_open) {
                stop_index = (size_t)(body_close - html);
            }
        }
    }
    size_t cap = len * 2 + 256;
    char *out = (char *)malloc(cap);
    if (!out) {
        return gnuStrdup("");
    }
    out[0] = '\0';
    size_t dst = 0;

    bool in_script = false;
    bool in_style = false;
    bool in_noscript = false;
    bool in_template = false;
    bool in_svg = false;
    bool in_iframe = false;
    bool in_canvas = false;
    bool in_object = false;
    bool in_embed = false;
    bool anchor_active = false;
    bool anchor_suppress_text = false;
    char anchor_href[2048];
    anchor_href[0] = '\0';

    for (size_t i = start_index; i < stop_index && html[i]; ) {
        if (in_script || in_style || in_noscript || in_template ||
            in_svg || in_iframe || in_canvas || in_object || in_embed) {
            const char *tag_name = NULL;
            if (in_script) tag_name = "script";
            else if (in_style) tag_name = "style";
            else if (in_noscript) tag_name = "noscript";
            else if (in_template) tag_name = "template";
            else if (in_svg) tag_name = "svg";
            else if (in_iframe) tag_name = "iframe";
            else if (in_canvas) tag_name = "canvas";
            else if (in_object) tag_name = "object";
            else if (in_embed) tag_name = "embed";

            char close_needle[64];
            snprintf(close_needle, sizeof(close_needle), "</%s", tag_name ? tag_name : "");
            const char *close_tag = markdownFindIgnoreCaseBounded(html + i,
                                                                  html + stop_index,
                                                                  close_needle);
            if (!close_tag) {
                break;
            }
            const char *close_gt = close_tag;
            while (close_gt < html + stop_index && *close_gt && *close_gt != '>') {
                close_gt++;
            }
            if (close_gt >= html + stop_index || !*close_gt) {
                break;
            }
            i = (size_t)(close_gt - html) + 1;
            in_script = false;
            in_style = false;
            in_noscript = false;
            in_template = false;
            in_svg = false;
            in_iframe = false;
            in_canvas = false;
            in_object = false;
            in_embed = false;
            continue;
        }
        if (html[i] == '<') {
            size_t close = i + 1;
            while (close < stop_index && html[close] && html[close] != '>') {
                close++;
            }
            if (close >= stop_index || !html[close]) {
                break;
            }
            size_t raw_len = close - (i + 1);
            char raw_tag[2048];
            size_t copy_len = raw_len < sizeof(raw_tag) - 1 ? raw_len : sizeof(raw_tag) - 1;
            memcpy(raw_tag, html + i + 1, copy_len);
            raw_tag[copy_len] = '\0';

            if (strncmp(raw_tag, "!--", 3) == 0) {
                const char *comment_end = strstr(html + i + 4, "-->");
                if (comment_end && (size_t)(comment_end - html) < stop_index) {
                    i = (size_t)(comment_end - html) + 3;
                } else {
                    i = close + 1;
                }
                continue;
            }

            char tag_name[64];
            char attrs[2048];
            bool closing = false;
            bool self_closing = false;
            if (!markdownParseHtmlTag(raw_tag, tag_name, sizeof(tag_name), attrs, sizeof(attrs), &closing, &self_closing)) {
                i = close + 1;
                continue;
            }

            if (!closing && strcmp(tag_name, "script") == 0) {
                in_script = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "style") == 0) {
                in_style = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "noscript") == 0) {
                in_noscript = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "template") == 0) {
                in_template = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "svg") == 0) {
                in_svg = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "iframe") == 0) {
                in_iframe = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "canvas") == 0) {
                in_canvas = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "object") == 0) {
                in_object = true;
                i = close + 1;
                continue;
            }
            if (!closing && strcmp(tag_name, "embed") == 0) {
                in_embed = true;
                i = close + 1;
                continue;
            }

            int heading_level = markdownHeadingLevelFromTag(tag_name);
            if (!closing && heading_level > 0) {
                if (!markdownTextAppendNewlines(&out, &dst, &cap, 2)) {
                    free(out);
                    return gnuStrdup("");
                }
                for (int h = 0; h < heading_level; ++h) {
                    if (!markdownTextAppendChar(&out, &dst, &cap, '#')) {
                        free(out);
                        return gnuStrdup("");
                    }
                }
                if (!markdownTextAppendChar(&out, &dst, &cap, ' ')) {
                    free(out);
                    return gnuStrdup("");
                }
                i = close + 1;
                continue;
            }
            if (closing && heading_level > 0) {
                if (!markdownTextAppendNewlines(&out, &dst, &cap, 2)) {
                    free(out);
                    return gnuStrdup("");
                }
                i = close + 1;
                continue;
            }

            if (!closing && strcmp(tag_name, "a") == 0) {
                if (markdownHtmlExtractAttr(attrs, "href", anchor_href, sizeof(anchor_href))) {
                    if (anchor_href[0] == '#' ||
                        strncasecmp(anchor_href, "javascript:", 11) == 0) {
                        anchor_active = false;
                        anchor_suppress_text = true;
                    } else {
                        anchor_active = true;
                        anchor_suppress_text = false;
                        if (!markdownTextAppendChar(&out, &dst, &cap, '[')) {
                            free(out);
                            return gnuStrdup("");
                        }
                    }
                } else {
                    anchor_active = false;
                    anchor_suppress_text = false;
                    anchor_href[0] = '\0';
                }
                i = close + 1;
                continue;
            }
            if (closing && strcmp(tag_name, "a") == 0) {
                if (anchor_active && anchor_href[0] != '\0') {
                    if (!markdownTextAppendSpan(&out, &dst, &cap, "](", 2) ||
                        !markdownTextAppendSpan(&out, &dst, &cap, anchor_href, strlen(anchor_href)) ||
                        !markdownTextAppendChar(&out, &dst, &cap, ')')) {
                        free(out);
                        return gnuStrdup("");
                    }
                }
                anchor_active = false;
                anchor_suppress_text = false;
                anchor_href[0] = '\0';
                i = close + 1;
                continue;
            }

            if (!closing && strcmp(tag_name, "img") == 0) {
                char alt[1024];
                if (markdownHtmlExtractAttr(attrs, "alt", alt, sizeof(alt)) && alt[0] != '\0') {
                    if (!markdownTextAppendSpan(&out, &dst, &cap, alt, strlen(alt))) {
                        free(out);
                        return gnuStrdup("");
                    }
                }
                i = close + 1;
                continue;
            }

            if (!closing && (strcmp(tag_name, "li") == 0)) {
                if (!markdownTextAppendNewlines(&out, &dst, &cap, 1) ||
                    !markdownTextAppendSpan(&out, &dst, &cap, "- ", 2)) {
                    free(out);
                    return gnuStrdup("");
                }
                i = close + 1;
                continue;
            }

            if (!closing && (strcmp(tag_name, "br") == 0 || strcmp(tag_name, "hr") == 0)) {
                if (!markdownTextAppendNewlines(&out, &dst, &cap, 1)) {
                    free(out);
                    return gnuStrdup("");
                }
                i = close + 1;
                continue;
            }

            if (!closing &&
                (strcmp(tag_name, "p") == 0 || strcmp(tag_name, "div") == 0 ||
                 strcmp(tag_name, "section") == 0 || strcmp(tag_name, "article") == 0 ||
                 strcmp(tag_name, "header") == 0 || strcmp(tag_name, "footer") == 0 ||
                 strcmp(tag_name, "blockquote") == 0 || strcmp(tag_name, "table") == 0 ||
                 strcmp(tag_name, "tr") == 0 || strcmp(tag_name, "ul") == 0 || strcmp(tag_name, "ol") == 0)) {
                if (!markdownTextAppendNewlines(&out, &dst, &cap, 2)) {
                    free(out);
                    return gnuStrdup("");
                }
                i = close + 1;
                continue;
            }

            if (closing &&
                (strcmp(tag_name, "p") == 0 || strcmp(tag_name, "div") == 0 ||
                 strcmp(tag_name, "section") == 0 || strcmp(tag_name, "article") == 0 ||
                 strcmp(tag_name, "header") == 0 || strcmp(tag_name, "footer") == 0 ||
                 strcmp(tag_name, "blockquote") == 0 || strcmp(tag_name, "table") == 0 ||
                 strcmp(tag_name, "tr") == 0)) {
                if (!markdownTextAppendNewlines(&out, &dst, &cap, 2)) {
                    free(out);
                    return gnuStrdup("");
                }
                i = close + 1;
                continue;
            }

            switch (markdownHtmlTagKind(tag_name)) {
                case MD_HTML_TAG_SPACED:
                    if (!markdownTextAppendChar(&out, &dst, &cap, ' ')) {
                        free(out);
                        return gnuStrdup("");
                    }
                    break;
                case MD_HTML_TAG_LINE:
                    if (!markdownTextAppendNewlines(&out, &dst, &cap, 1)) {
                        free(out);
                        return gnuStrdup("");
                    }
                    break;
                case MD_HTML_TAG_BLOCK:
                    if (!markdownTextAppendNewlines(&out, &dst, &cap, 2)) {
                        free(out);
                        return gnuStrdup("");
                    }
                    break;
                case MD_HTML_TAG_INLINE:
                    break;
            }
            i = close + 1;
            continue;
        }

        if (html[i] == '&') {
            char decoded = '\0';
            size_t next = i;
            if (markdownHtmlDecodeEntity(html, &next, &decoded)) {
                if (!markdownTextAppendChar(&out, &dst, &cap, decoded)) {
                    free(out);
                    return gnuStrdup("");
                }
                i = next;
                continue;
            }
        }

        char ch = html[i++];
        if (anchor_suppress_text) {
            continue;
        }
        if (!markdownTextAppendChar(&out, &dst, &cap, ch)) {
            free(out);
            return gnuStrdup("");
        }
    }

    if (anchor_active && anchor_href[0] != '\0') {
        (void)markdownTextAppendSpan(&out, &dst, &cap, "](", 2);
        (void)markdownTextAppendSpan(&out, &dst, &cap, anchor_href, strlen(anchor_href));
        (void)markdownTextAppendChar(&out, &dst, &cap, ')');
    }
    out[dst] = '\0';
    return out;
}

static int markdownReadAll(FILE *input, char **out_data, size_t *out_len) {
    if (!input || !out_data || !out_len) {
        return -1;
    }
    *out_data = NULL;
    *out_len = 0;
    size_t cap = 0;
    size_t len = 0;
    char chunk[8192];
    while (true) {
        int read_err = 0;
        ssize_t n = smallclueReadStream(input, chunk, sizeof(chunk), &read_err);
        if (n < 0) {
            free(*out_data);
            *out_data = NULL;
            *out_len = 0;
            errno = read_err ? read_err : errno;
            return -1;
        }
        if (n == 0) {
            break;
        }
        size_t needed = len + (size_t)n + 1;
        if (needed > cap) {
            size_t new_cap = (cap == 0) ? 16384 : cap;
            while (new_cap < needed) {
                if (new_cap > SIZE_MAX / 2) {
                    free(*out_data);
                    *out_data = NULL;
                    *out_len = 0;
                    errno = ENOMEM;
                    return -1;
                }
                new_cap *= 2;
            }
            char *resized = (char *)realloc(*out_data, new_cap);
            if (!resized) {
                free(*out_data);
                *out_data = NULL;
                *out_len = 0;
                errno = ENOMEM;
                return -1;
            }
            *out_data = resized;
            cap = new_cap;
        }
        memcpy(*out_data + len, chunk, (size_t)n);
        len += (size_t)n;
    }
    if (!*out_data) {
        *out_data = strdup("");
        if (!*out_data) {
            errno = ENOMEM;
            return -1;
        }
    } else {
        (*out_data)[len] = '\0';
    }
    *out_len = len;
    return 0;
}

static bool markdownContainsIgnoreCase(const char *text, const char *needle) {
    if (!text || !needle) {
        return false;
    }
    size_t needle_len = strlen(needle);
    if (needle_len == 0) {
        return true;
    }
    size_t text_len = strlen(text);
    if (needle_len > text_len) {
        return false;
    }
    for (size_t i = 0; i + needle_len <= text_len; ++i) {
        if (strncasecmp(text + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

static bool markdownLooksLikeNewsMetaLine(const char *line) {
    if (!gMarkdownFromHtml) {
        return false;
    }
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (!*probe) {
        return false;
    }
    if (markdownContainsIgnoreCase(probe, "announcement") ||
        markdownContainsIgnoreCase(probe, "press release") ||
        markdownContainsIgnoreCase(probe, "updated ")) {
        return true;
    }
    static const char *months[] = {
        "january", "february", "march", "april", "may", "june",
        "july", "august", "september", "october", "november", "december",
        "jan ", "feb ", "mar ", "apr ", "jun ", "jul ", "aug ", "sep ", "sept ", "oct ", "nov ", "dec "
    };
    bool month_hit = false;
    for (size_t i = 0; i < sizeof(months) / sizeof(months[0]); ++i) {
        if (markdownContainsIgnoreCase(probe, months[i])) {
            month_hit = true;
            break;
        }
    }
    if (!month_hit) {
        return false;
    }
    int digit_count = 0;
    for (const char *p = probe; *p; ++p) {
        if (isdigit((unsigned char)*p)) {
            digit_count++;
        }
    }
    return digit_count >= 3;
}

static bool markdownLooksLikeCssSelectorLine(const char *line) {
    if (!gMarkdownFromHtml) {
        return false;
    }
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (!*probe) {
        return false;
    }
    if (strstr(probe, "://") || strchr(probe, ';')) {
        return false;
    }
    const char *brace = strchr(probe, '{');
    if (!brace) {
        return false;
    }
    /* CSS keyframe selectors like 0%{ / 100%{ */
    if (brace > probe && brace[-1] == '%') {
        bool digits_only = true;
        for (const char *p = probe; p < brace - 1; ++p) {
            if (!isdigit((unsigned char)*p) && !isspace((unsigned char)*p)) {
                digits_only = false;
                break;
            }
        }
        if (digits_only) {
            return true;
        }
    }
    bool saw_alpha = false;
    for (const char *p = probe; p < brace; ++p) {
        unsigned char ch = (unsigned char)*p;
        if (isalpha(ch)) {
            saw_alpha = true;
            continue;
        }
        if (isdigit(ch) || isspace(ch) || ch == '.' || ch == '#' || ch == '[' || ch == ']' ||
            ch == ':' || ch == '-' || ch == '_' || ch == ',' || ch == '>' || ch == '+' ||
            ch == '~' || ch == '*' || ch == '(' || ch == ')' || ch == '%') {
            continue;
        }
        return false;
    }
    if (!saw_alpha) {
        return false;
    }
    for (const char *p = brace + 1; *p; ++p) {
        if (!isspace((unsigned char)*p) && *p != '}') {
            return false;
        }
    }
    return true;
}

static const char *markdownSkipSoftWhitespace(const char *text) {
    if (!text) {
        return "";
    }
    const unsigned char *p = (const unsigned char *)text;
    while (*p) {
        if (isspace(*p)) {
            p++;
            continue;
        }
        /* UTF-8 NBSP */
        if (p[0] == 0xC2 && p[1] == 0xA0) {
            p += 2;
            continue;
        }
        /* UTF-8 zero-width spaces */
        if (p[0] == 0xE2 && p[1] == 0x80 &&
            (p[2] == 0x8B || p[2] == 0x8C || p[2] == 0x8D)) {
            p += 3;
            continue;
        }
        break;
    }
    return (const char *)p;
}

static bool markdownLooksLikeWebNoiseLine(const char *line) {
    if (!gMarkdownFromHtml) {
        return false;
    }
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (!*probe) {
        return false;
    }

    if (markdownContainsIgnoreCase(probe, "<script") ||
        markdownContainsIgnoreCase(probe, "</script") ||
        markdownContainsIgnoreCase(probe, "<style") ||
        markdownContainsIgnoreCase(probe, "</style")) {
        return true;
    }

    if (strstr(probe, "localStorage.") ||
        strstr(probe, "document.") ||
        strstr(probe, "window.") ||
        strstr(probe, "getElement") ||
        strstr(probe, "w-mod-") ||
        strstr(probe, "intellimize") ||
        strstr(probe, "webflow") ||
        strstr(probe, "var(--") ||
        strstr(probe, "@media") ||
        strstr(probe, ":root") ||
        strstr(probe, "!important") ||
        strstr(probe, "minmax(") ||
        strstr(probe, "calc(") ||
        strstr(probe, "/*") ||
        strstr(probe, "*/")) {
        return true;
    }
    if (markdownLooksLikeCssSelectorLine(probe)) {
        return true;
    }

    size_t len = strlen(probe);
    if (strcmp(probe, "/") == 0) {
        return true;
    }
    if (strcmp(probe, "-") == 0) {
        return true;
    }
    if (markdownContainsIgnoreCase(probe, "skip to main content") ||
        markdownContainsIgnoreCase(probe, "skip to footer")) {
        return true;
    }
    if (strcmp(probe, "[") == 0 || strcmp(probe, "]") == 0) {
        return true;
    }
    if (strncmp(probe, "](#", 3) == 0 || strncmp(probe, "[#", 2) == 0) {
        return true;
    }
    if (strncmp(probe, "](", 2) == 0) {
        const char *target = probe + 2;
        const char *close = strchr(target, ')');
        if (close && close > target) {
            size_t target_len = (size_t)(close - target);
            if ((target_len >= 7 && strncasecmp(target, "http://", 7) == 0) ||
                (target_len >= 8 && strncasecmp(target, "https://", 8) == 0) ||
                (target_len >= 7 && strncasecmp(target, "mailto:", 7) == 0) ||
                target[0] == '/' || target[0] == '#') {
                return true;
            }
        }
    }
    if ((strcmp(probe, "- [") == 0 || strcmp(probe, "* [") == 0 || strcmp(probe, "• [") == 0)) {
        return true;
    }
    if (markdownContainsIgnoreCase(probe, "@-webkit-keyframes") ||
        markdownContainsIgnoreCase(probe, "@keyframes")) {
        return true;
    }
    if (probe[0] == '@' &&
        (markdownContainsIgnoreCase(probe, "keyframes") || markdownContainsIgnoreCase(probe, "media"))) {
        return true;
    }
    if (probe[0] == '/' && strchr(probe, ' ') && !strstr(probe, "://")) {
        return true;
    }
    if (strcmp(probe, "{") == 0 || strcmp(probe, "}") == 0 ||
        strcmp(probe, "};") == 0 || strcmp(probe, "{;") == 0) {
        return true;
    }
    if (len > 4 && probe[0] == '/' && strchr(probe, ' ') && strchr(probe + 1, '/')) {
        return true;
    }
    if (strstr(probe, ":where(") || strstr(probe, ":has(") || strstr(probe, "::")) {
        return true;
    }
    if (strchr(probe, '{') &&
        (strchr(probe, '.') || strchr(probe, '#') || strchr(probe, '[') || strchr(probe, ':') ||
         strchr(probe, '>') || strchr(probe, '~') || strchr(probe, '+') ||
         strstr(probe, "html") || strstr(probe, "body") || strstr(probe, "dialog") || strstr(probe, "button"))) {
        return true;
    }
    if (len > 8 && probe[len - 1] == ',' &&
        !strstr(probe, ". ") &&
        (strchr(probe, '.') || strchr(probe, '[') || strchr(probe, ':'))) {
        return true;
    }
    if (len > 1 && len <= 6 && probe[len - 1] == ',' &&
        (probe[0] == '.' || probe[0] == '#' || probe[0] == '[' || probe[0] == ':' || probe[0] == '@') &&
        !strstr(probe, "://")) {
        bool tiny_selector = true;
        for (size_t i = 0; i + 1 < len; ++i) {
            unsigned char ch = (unsigned char)probe[i];
            if (!(isalnum(ch) || ch == '-' || ch == '_' ||
                  ch == '.' || ch == '#' || ch == '[' || ch == ']' || ch == ':')) {
                tiny_selector = false;
                break;
            }
        }
        if (tiny_selector) {
            return true;
        }
    }
    int comma_count = 0;
    for (const char *p = probe; *p; ++p) {
        if (*p == ',') {
            comma_count++;
        }
    }
    if (comma_count >= 2 &&
        !strstr(probe, ". ") &&
        (strchr(probe, '.') || strchr(probe, '[') || strchr(probe, ':') || strstr(probe, "button") || strstr(probe, "html"))) {
        return true;
    }
    if (len > 2 && probe[0] == '-' && probe[1] == '-' && strchr(probe, ':')) {
        return true;
    }
    if ((probe[0] == '.' || probe[0] == '#' || probe[0] == '[' || probe[0] == ':' || probe[0] == '@') &&
        strchr(probe, '{')) {
        return true;
    }
    if (len < 28) {
        return false;
    }

    size_t visible = 0;
    size_t punctuation = 0;
    size_t letters = 0;
    for (const char *p = probe; *p; ++p) {
        unsigned char ch = (unsigned char)*p;
        if (isspace(ch)) {
            continue;
        }
        visible++;
        if (isalnum(ch)) {
            if (isalpha(ch)) {
                letters++;
            }
        } else {
            punctuation++;
        }
    }
    if (visible == 0) {
        return false;
    }

    bool css_shape = (strchr(probe, '{') && strchr(probe, '}') &&
                      strchr(probe, ':') && strchr(probe, ';'));
    bool js_shape = (strstr(probe, "=>") || strstr(probe, "function(") || strstr(probe, "||") || strstr(probe, "&&"));
    if (css_shape || js_shape) {
        return true;
    }

    const char *colon = strchr(probe, ':');
    const char *semi = strchr(probe, ';');
    if (colon && semi && colon < semi &&
        !strstr(probe, "http://") && !strstr(probe, "https://")) {
        const char *next_colon = strchr(semi + 1, ':');
        if (next_colon) {
            return true;
        }
        size_t prop_len = (size_t)(colon - probe);
        if (prop_len > 0 && prop_len <= 40) {
            bool prop_ok = true;
            bool has_letter = false;
            for (size_t i = 0; i < prop_len; ++i) {
                unsigned char ch = (unsigned char)probe[i];
                if (isspace(ch) || ch == '-' || ch == '_') {
                    continue;
                }
                if (isalpha(ch)) {
                    has_letter = true;
                    continue;
                }
                prop_ok = false;
                break;
            }
            if (prop_ok && has_letter) {
                return true;
            }
        }
    }

    int css_hits = 0;
    if (markdownContainsIgnoreCase(probe, "display:")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "margin-")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "padding")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "max-width")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "min-width")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "min-height")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "max-height")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "height:")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "width:")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "overflow")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "font-")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "line-height")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "letter-spacing")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "background")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "border")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "opacity:")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "transform:")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "position:")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "text-align")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "grid-")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "align-")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "justify-")) css_hits++;
    if (markdownContainsIgnoreCase(probe, "object-fit")) css_hits++;
    if (css_hits >= 2) {
        return true;
    }
    if (css_hits >= 1 && strchr(probe, ';') && strchr(probe, ':')) {
        return true;
    }

    /* Dense symbol-heavy lines with very low natural-language signal. */
    return (punctuation * 100 / visible) >= 28 && letters * 100 / visible < 60;
}

static bool markdownShouldStartCssNoiseBlock(const char *line) {
    if (!line || !*line) {
        return false;
    }
    const char *probe = markdownSkipSoftWhitespace(line);
    if (!*probe) {
        return false;
    }
    if (strstr(probe, "!important") ||
        strstr(probe, "var(--") ||
        strstr(probe, "@media") ||
        strstr(probe, "@keyframes") ||
        strstr(probe, "@-webkit-keyframes") ||
        strstr(probe, ":root") ||
        strstr(probe, "calc(") ||
        strstr(probe, "minmax(") ||
        strstr(probe, ":where(") ||
        strstr(probe, ":has(") ||
        strstr(probe, "::") ||
        strstr(probe, "/*") ||
        strstr(probe, "*/")) {
        return true;
    }
    if (markdownLooksLikeCssSelectorLine(probe)) {
        return true;
    }
    if ((probe[0] == '-' && probe[1] == '-') || probe[0] == '.' || probe[0] == '#' ||
        probe[0] == '[' || probe[0] == ':' || probe[0] == '@') {
        return true;
    }
    if (probe[0] == '/' && strchr(probe, ' ') && !strstr(probe, "://")) {
        return true;
    }
    size_t len = strlen(probe);
    if (len > 0 && probe[len - 1] == ',' &&
        (strchr(probe, '.') || strchr(probe, '[') || strchr(probe, ':'))) {
        return true;
    }
    return strchr(probe, '{') || strchr(probe, '}');
}

static int markdownRenderStream(const char *label, FILE *input, FILE *output) {
    if (!input || !output) {
        return 1;
    }
    char *line = NULL;
    size_t line_cap = 0;
    ssize_t line_len;
    /* Definitions first, because a reference may be used before it is defined
     * -- keeping them at the bottom is the whole point of the syntax. The
     * input is a temp file by the time it gets here, so a rewind is free. */
    markdownRefsClear();
    {
        char *scan = NULL;
        size_t scan_cap = 0;
        char scan_fence = '\0';
        ssize_t scan_len;
        int scan_err = 0;
        while ((scan_len = smallclueGetlineStream(&scan, &scan_cap, input, &scan_err)) >= 0) {
            while (scan_len > 0 && (scan[scan_len - 1] == '\n' || scan[scan_len - 1] == '\r')) {
                scan[--scan_len] = '\0';
            }
            const char *probe = scan;
            while (*probe == ' ') probe++;
            char fence = markdownFenceMarker(probe);
            if (fence != '\0') {
                scan_fence = (scan_fence == fence) ? '\0' : (scan_fence ? scan_fence : fence);
                continue;
            }
            if (scan_fence != '\0') {
                continue;
            }
            char *label = NULL;
            char *target = NULL;
            if (markdownParseRefDefinition(scan, &label, &target)) {
                markdownRefsAdd(label, target);
            }
        }
        free(scan);
        rewind(input);
    }

    char code_fence = '\0';
    bool in_indented_code = false;
    int indented_code_blanks = 0;
    bool in_list_block = false;
    gMarkdownParagraphPrefix[0] = '\0';
    gMarkdownParagraphPrefixSub[0] = '\0';
    gMarkdownParagraphIsListItem = false;
    bool in_table = false;
    char *paragraph = NULL;
    size_t paragraph_len = 0;
    size_t paragraph_cap = 0;
    MarkdownTableRow table_rows[MARKDOWN_MAX_TABLE_ROWS];
    int table_row_count = 0;
    bool has_blank_separator = false;
    bool suppress_script_block = false;
    bool suppress_style_block = false;
    bool suppress_css_noise_block = false;
    bool fragmented_link_active = false;
    char fragmented_link_prefix[8] = {0};
    char fragmented_link_text[4096] = {0};
    size_t fragmented_link_text_len = 0;
    int fragmented_link_line_count = 0;
    bool fragmented_link_label_locked = false;
    char fragmented_link_meta[512] = {0};
    bool paragraph_link_only_chain = false;
    int render_width = markdownPreferredWrapWidth();

    if (label && *label) {
        if (gMarkdownMarks) {
            fprintf(output, "%s%s%s\n", MD_MARK_HEADING, label, MD_MARK_RESET);
        } else {
            fprintf(output, "%s\n", label);
        }
        size_t underline_len = strlen(label);
        if (underline_len > (size_t)render_width) {
            underline_len = (size_t)render_width;
        }
        if (gMarkdownMarks) fputs(MD_MARK_RULE, output);
        for (size_t i = 0; i < underline_len; ++i) {
            fputc('=', output);
        }
        if (gMarkdownMarks) fputs(MD_MARK_RESET, output);
        fputc('\n', output);
        fputc('\n', output);
        has_blank_separator = true;
    }

    while (true) {
        int read_err = 0;
        line_len = smallclueGetlineStream(&line, &line_cap, input, &read_err);
        if (line_len < 0) {
            break;
        }
        while (line_len > 0 && (line[line_len - 1] == '\n' || line[line_len - 1] == '\r')) {
            line[--line_len] = '\0';
        }
        for (char *p = line; *p; ++p) {
            if (*p == '\t') {
                *p = ' ';
            }
        }
        bool hard_break = (line_len >= 2 && line[line_len - 1] == ' ' &&
                           line[line_len - 2] == ' ');
        char *trimmed = line;
        while (*trimmed && isspace((unsigned char)*trimmed)) {
            trimmed++;
        }
        char *end = trimmed + strlen(trimmed);
        while (end > trimmed && isspace((unsigned char)end[-1])) {
            *--end = '\0';
        }
        char reconstructed_line[8192];
        reconstructed_line[0] = '\0';
        const char *fragment_prefix = NULL;
        if (fragmented_link_active) {
            if (*trimmed == '\0') {
                continue;
            }
            if (markdownIsFragmentedLinkOpen(trimmed, &fragment_prefix)) {
                snprintf(fragmented_link_prefix, sizeof(fragmented_link_prefix), "%s", fragment_prefix ? fragment_prefix : "");
                fragmented_link_text[0] = '\0';
                fragmented_link_text_len = 0;
                fragmented_link_line_count = 0;
                fragmented_link_label_locked = false;
                fragmented_link_meta[0] = '\0';
                continue;
            }
            char close_target[2048];
            const char *close_suffix = NULL;
            if (markdownParseFragmentedLinkClose(trimmed, close_target, sizeof(close_target), &close_suffix)) {
                const char *suffix_probe = markdownSkipSoftWhitespace(close_suffix ? close_suffix : "");
                bool chained_open = (*suffix_probe == '[');
                bool suppress_target = (close_target[0] == '#') ||
                                       (strncasecmp(close_target, "javascript:", 11) == 0);
                if (!suppress_target && fragmented_link_text_len > 0) {
                    if (fragmented_link_meta[0] != '\0') {
                        if (in_table) {
                            markdownRenderTable(output, table_rows, table_row_count);
                            table_row_count = 0;
                            in_table = false;
                            has_blank_separator = true;
                            paragraph_link_only_chain = false;
                        }
                        if (paragraph_len > 0) {
                            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                            has_blank_separator = true;
                            paragraph_link_only_chain = false;
                        }
                        char *meta_formatted = markdownSimplifyInline(fragmented_link_meta);
                        if (meta_formatted && *meta_formatted) {
                            fprintf(output, "%s\n", meta_formatted);
                            has_blank_separator = false;
                        }
                        free(meta_formatted);
                    }
                    if (close_suffix && *close_suffix && !chained_open) {
                        snprintf(reconstructed_line, sizeof(reconstructed_line), "%s[%s](%s) %s",
                                 fragmented_link_prefix, fragmented_link_text, close_target, close_suffix);
                    } else {
                        snprintf(reconstructed_line, sizeof(reconstructed_line), "%s[%s](%s)",
                                 fragmented_link_prefix, fragmented_link_text, close_target);
                    }
                    trimmed = reconstructed_line;
                } else {
                    trimmed = "";
                }
                fragmented_link_active = chained_open;
                fragmented_link_prefix[0] = '\0';
                fragmented_link_text[0] = '\0';
                fragmented_link_text_len = 0;
                fragmented_link_line_count = 0;
                fragmented_link_label_locked = false;
                fragmented_link_meta[0] = '\0';
                if (*trimmed == '\0') {
                    continue;
                }
            } else {
                if (markdownIsHorizontalRule(trimmed) && fragmented_link_text_len > 0) {
                    fragmented_link_label_locked = true;
                    continue;
                }
                if (fragmented_link_label_locked) {
                    continue;
                }
                if (strcmp(trimmed, "[") != 0 && strcmp(trimmed, "]") != 0) {
                    char label_piece[4096];
                    char meta_piece[512];
                    if (!markdownExtractFragmentLinkLabel(trimmed,
                                                          label_piece, sizeof(label_piece),
                                                          meta_piece, sizeof(meta_piece))) {
                        if (meta_piece[0] != '\0' && fragmented_link_meta[0] == '\0') {
                            snprintf(fragmented_link_meta, sizeof(fragmented_link_meta), "%s", meta_piece);
                        }
                        continue;
                    }
                    if (meta_piece[0] != '\0' && fragmented_link_meta[0] == '\0') {
                        snprintf(fragmented_link_meta, sizeof(fragmented_link_meta), "%s", meta_piece);
                    }
                    if (fragmented_link_line_count < 1) {
                        markdownAppendTokenFixed(fragmented_link_text, &fragmented_link_text_len,
                                                 sizeof(fragmented_link_text), label_piece);
                        fragmented_link_line_count++;
                    }
                }
                continue;
            }
        } else {
            char close_target[2048];
            const char *close_suffix = NULL;
            if (markdownParseFragmentedLinkClose(trimmed, close_target, sizeof(close_target), &close_suffix)) {
                const char *suffix_probe = markdownSkipSoftWhitespace(close_suffix ? close_suffix : "");
                if (*suffix_probe == '[') {
                    fragmented_link_active = true;
                    fragmented_link_prefix[0] = '\0';
                    fragmented_link_text[0] = '\0';
                    fragmented_link_text_len = 0;
                    fragmented_link_line_count = 0;
                    fragmented_link_label_locked = false;
                    fragmented_link_meta[0] = '\0';
                }
                /* Drop dangling close fragments like ](/...) and ](/...)[ */
                continue;
            }
            if (markdownIsFragmentedLinkOpen(trimmed, &fragment_prefix)) {
                fragmented_link_active = true;
                snprintf(fragmented_link_prefix, sizeof(fragmented_link_prefix), "%s", fragment_prefix ? fragment_prefix : "");
                fragmented_link_text[0] = '\0';
                fragmented_link_text_len = 0;
                fragmented_link_line_count = 0;
                fragmented_link_label_locked = false;
                fragmented_link_meta[0] = '\0';
                continue;
            }
        }

        if (code_fence == '\0') {
        if (suppress_css_noise_block) {
            if (*trimmed == '\0') {
                suppress_css_noise_block = false;
                continue;
            }
            if (markdownLooksLikeWebNoiseLine(trimmed)) {
                continue;
            }
            suppress_css_noise_block = false;
        }

        if (suppress_script_block) {
            if (markdownContainsIgnoreCase(trimmed, "</script")) {
                suppress_script_block = false;
            }
            continue;
        }
        if (suppress_style_block) {
            if (markdownContainsIgnoreCase(trimmed, "</style")) {
                suppress_style_block = false;
            }
            continue;
        }
        if (markdownContainsIgnoreCase(trimmed, "<script")) {
            if (!markdownContainsIgnoreCase(trimmed, "</script")) {
                suppress_script_block = true;
            }
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (paragraph_len > 0) {
                markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            continue;
        }
        if (markdownContainsIgnoreCase(trimmed, "<style")) {
            if (!markdownContainsIgnoreCase(trimmed, "</style")) {
                suppress_style_block = true;
            }
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (paragraph_len > 0) {
                markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            continue;
        }
        /* A colon and a semicolon is a CSS declaration only in a page that
           was HTML. In markdown it is ordinary prose or code -- `let x: Int =
           0;` -- and dropping it lost 63 lines of one guide, among them a
           table row, which also split the table round it in two. */
        if (gMarkdownFromHtml &&
            strchr(trimmed, ':') && strchr(trimmed, ';') &&
            !strstr(trimmed, "http://") && !strstr(trimmed, "https://") &&
            !strstr(trimmed, "](")) {
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (paragraph_len > 0) {
                markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (markdownShouldStartCssNoiseBlock(trimmed)) {
                suppress_css_noise_block = true;
            }
            continue;
        }
        if (markdownLooksLikeWebNoiseLine(trimmed)) {
            if (markdownShouldStartCssNoiseBlock(trimmed)) {
                suppress_css_noise_block = true;
            }
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (paragraph_len > 0) {
                markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            continue;
        }
        }

        char fence = markdownFenceMarker(trimmed);
        if (fence != '\0') {
            bool had_paragraph = paragraph_len > 0;
            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
            if (had_paragraph) {
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (code_fence == '\0') {
                code_fence = fence;
                has_blank_separator = false;
            } else if (code_fence == fence) {
                code_fence = '\0';
                fputc('\n', output);
                has_blank_separator = true;
            }
            continue;
        }

        if (code_fence != '\0') {
            /* Preserve leading whitespace/tabs inside fenced code blocks. */
            if (gMarkdownMarks) fputs(MD_MARK_CODE, output);
            fprintf(output, "    %s", line);
            if (gMarkdownMarks) fputs(MD_MARK_RESET, output);
            fputc('\n', output);
            has_blank_separator = false;
            continue;
        }

        /* Indentation is measured on the raw line: `trimmed` has lost it, and
         * every decision below is about how far in the line starts. */
        size_t line_indent = 0;
        while (line[line_indent] == ' ') {
            line_indent++;
        }
        if (*trimmed != '\0' && line_indent == 0) {
            /* Back at the margin, so any list we were inside has ended. A list
             * item is itself at the margin and sets this again in its own
             * branch below, which is why clearing here is safe. */
            in_list_block = false;
        }

        /* Indented code block -- four spaces at a block boundary.
         *
         * Two conditions keep this from eating things that are not code.
         * paragraph_len == 0 means no paragraph is open: an indented chunk
         * cannot interrupt one, which is what stops a wrapped continuation
         * line from being read as code. And !in_list_block, because four
         * spaces under a bullet is that item's continuation paragraph -- far
         * commoner in real documents than an indented code block, and the
         * reason this was worth being careful about.
         *
         * Interior blank lines are held rather than emitted, so a block that
         * ends with one does not gain a trailing gap inside its own colour. */
        if (in_indented_code) {
            if (*trimmed == '\0') {
                indented_code_blanks++;
                continue;
            }
            if (line_indent >= 4) {
                while (indented_code_blanks > 0) {
                    fputc('\n', output);
                    indented_code_blanks--;
                }
                if (gMarkdownMarks) fputs(MD_MARK_CODE, output);
                fputs(line, output);
                if (gMarkdownMarks) fputs(MD_MARK_RESET, output);
                fputc('\n', output);
                has_blank_separator = false;
                continue;
            }
            in_indented_code = false;
            indented_code_blanks = 0;
            fputc('\n', output);
            has_blank_separator = true;
        } else if (*trimmed != '\0' && line_indent >= 4 && paragraph_len == 0 &&
                   !in_list_block && !in_table) {
            in_indented_code = true;
            indented_code_blanks = 0;
            if (gMarkdownMarks) fputs(MD_MARK_CODE, output);
            fputs(line, output);
            if (gMarkdownMarks) fputs(MD_MARK_RESET, output);
            fputc('\n', output);
            has_blank_separator = false;
            continue;
        }

        if (*trimmed == '\0') {
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (paragraph_len > 0) {
                bool was_item = gMarkdownParagraphIsListItem;
                markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                if (was_item) {
                    fputc('\n', output);
                }
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            } else if (!has_blank_separator) {
                fputc('\n', output);
                has_blank_separator = true;
            }
            paragraph_link_only_chain = false;
            continue;
        }

        int setext_heading = markdownSetextHeadingLevel(trimmed);
        if (setext_heading > 0 && paragraph_len > 0) {
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            paragraph[paragraph_len] = '\0';
            char *heading_text = markdownTrimInline(paragraph);
            if (heading_text && *heading_text) {
                markdownWriteHeading(output, heading_text, setext_heading, render_width);
                /* See the ATX site: has_blank_separator claims the output ends
                 * with a blank line, so emit the one it claims. */
                fputc('\n', output);
                has_blank_separator = true;
            }
            paragraph_len = 0;
            paragraph[0] = '\0';
            paragraph_link_only_chain = false;
            continue;
        }

        if (markdownIsHorizontalRule(trimmed)) {
            bool had_paragraph = paragraph_len > 0;
            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
            if (had_paragraph) {
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            if (gMarkdownMarks) fputs(MD_MARK_RULE, output);
            for (int i = 0; i < render_width; ++i) {
                fputc('-', output);
            }
            if (gMarkdownMarks) fputs(MD_MARK_RESET, output);
            fputc('\n', output);
            fputc('\n', output);
            has_blank_separator = true;
            continue;
        }

        int heading = markdownHeadingLevel(trimmed);
        if (heading > 0) {
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            bool had_paragraph = paragraph_len > 0;
            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
            if (had_paragraph) {
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            const char *heading_text = trimmed + heading;
            while (*heading_text == ' ' || *heading_text == '\t') heading_text++;
            markdownWriteHeading(output, heading_text, heading, render_width);
            fputc('\n', output);
            has_blank_separator = true;
            continue;
        }

        if (*trimmed == '>') {
            if (in_table) {
                markdownRenderTable(output, table_rows, table_row_count);
                table_row_count = 0;
                in_table = false;
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            bool had_paragraph = paragraph_len > 0;
            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
            if (had_paragraph) {
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            char *quote = trimmed + 1;
            while (*quote == ' ' || *quote == '\t') quote++;
            char *formatted = markdownSimplifyInline(quote);
            if (formatted) {
                markdownWrapAndWrite(output, formatted, "> ", "> ", render_width);
                free(formatted);
            }
            has_blank_separator = true;
            continue;
        }

        int pipe_count = markdownCountTablePipes(trimmed);
        if (pipe_count >= 2) {
            if (!in_table) {
                bool had_paragraph = paragraph_len > 0;
                markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
                if (had_paragraph) {
                    has_blank_separator = true;
                    paragraph_link_only_chain = false;
                }
                in_table = true;
                table_row_count = 0;
            }
            if (table_row_count < MARKDOWN_MAX_TABLE_ROWS) {
                char *dup = strdup(trimmed);
                if (dup) {
                    markdownParseTableRow(dup, &table_rows[table_row_count]);
                    free(dup);
                    table_row_count++;
                }
            }
            continue;
        } else if (in_table) {
            markdownRenderTable(output, table_rows, table_row_count);
            table_row_count = 0;
            in_table = false;
            has_blank_separator = true;
            paragraph_link_only_chain = false;
        }

        if (gMarkdownRefCount > 0) {
            char *ref_label = NULL;
            char *ref_target = NULL;
            if (markdownParseRefDefinition(line, &ref_label, &ref_target)) {
                /* Already collected in the pre-pass; it is a definition, not
                 * a paragraph, and rendering it put a block of bare URLs at
                 * the end of every document that keeps its links there. */
                free(ref_label);
                free(ref_target);
                continue;
            }
        }

        char *list_text = NULL;
        char prefix_first[32];
        char prefix_sub[32];
        if (markdownExtractListItem(line, &list_text, prefix_first, sizeof(prefix_first), prefix_sub, sizeof(prefix_sub))) {
            bool had_paragraph = paragraph_len > 0;
            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
            if (had_paragraph) {
                has_blank_separator = true;
                paragraph_link_only_chain = false;
            }
            /* Buffered, not written. A list item's text usually continues on
             * the following source lines -- indented under the marker, with no
             * blank line between -- and those are part of the item, not a new
             * block. Rendering the first line immediately wrapped it to the
             * margin and then started the rest again underneath, which is
             * where stray one-word lines like "    but" came from. Seeding the
             * paragraph with the item and letting the existing flush points
             * spend it means the whole item wraps once, under its own
             * prefix. */
            snprintf(gMarkdownParagraphPrefix, sizeof(gMarkdownParagraphPrefix), "%s", prefix_first);
            snprintf(gMarkdownParagraphPrefixSub, sizeof(gMarkdownParagraphPrefixSub), "%s", prefix_sub);
            gMarkdownParagraphIsListItem = true;
            markdownParagraphAppendWithSeparator(&paragraph, &paragraph_len,
                                                 &paragraph_cap, list_text, " ");
            /* Not freed: markdownExtractListItem points into `line`. */
            has_blank_separator = false;
            paragraph_link_only_chain = false;
            in_list_block = true;
            continue;
        }
        if (in_list_block && paragraph_len == 0 && line_indent >= 2) {
            snprintf(gMarkdownParagraphPrefix, sizeof(gMarkdownParagraphPrefix), "  ");
            snprintf(gMarkdownParagraphPrefixSub, sizeof(gMarkdownParagraphPrefixSub), "  ");
            gMarkdownParagraphIsListItem = false;
        }
        bool link_only_line = markdownLineLooksLikeLinkOnly(trimmed);
        const char *separator = " ";
        if (paragraph_len > 0 && paragraph_link_only_chain && link_only_line) {
            separator = " · ";
        }
        markdownParagraphAppendWithSeparator(&paragraph, &paragraph_len, &paragraph_cap, trimmed, separator);
        if (hard_break && paragraph_len > 0) {
            /* Flush what we have and carry the prefix on, so the next line
             * starts where a wrapped one would have. */
            char carry[32];
            snprintf(carry, sizeof(carry), "%s", gMarkdownParagraphPrefixSub);
            gMarkdownParagraphHardBreak = true;
            markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
            gMarkdownParagraphHardBreak = false;
            snprintf(gMarkdownParagraphPrefix, sizeof(gMarkdownParagraphPrefix), "%s", carry);
            snprintf(gMarkdownParagraphPrefixSub, sizeof(gMarkdownParagraphPrefixSub), "%s", carry);
        }
        paragraph_link_only_chain = link_only_line;
        has_blank_separator = false;
    }

    bool had_paragraph = paragraph_len > 0;
    markdownFlushParagraph(output, &paragraph, &paragraph_len, render_width);
    if (had_paragraph) {
        has_blank_separator = true;
        paragraph_link_only_chain = false;
    }
    if (in_table) {
        markdownRenderTable(output, table_rows, table_row_count);
        has_blank_separator = true;
    }
    markdownRefsClear();
    free(paragraph);
    free(line);
    return 0;
}

static int markdownResolvePath(const char *input, char *resolved, size_t resolved_size) {
    if (!input || !resolved || resolved_size == 0) {
        errno = EINVAL;
        return -1;
    }
    if (strcmp(input, "-") == 0) {
        errno = EINVAL;
        return -1;
    }
    struct stat st;
    if (stat(input, &st) == 0 && S_ISREG(st.st_mode)) {
        if (realpath(input, resolved)) {
            return 0;
        }
        strncpy(resolved, input, resolved_size - 1);
        resolved[resolved_size - 1] = '\0';
        return 0;
    }
    if (strchr(input, '/')) {
        return -1;
    }
    char docs_directory[PATH_MAX];
    if (markdownDocsDir(docs_directory, sizeof(docs_directory)) != 0) {
        return -1;
    }
    char candidate[PATH_MAX];
    if (smallclueBuildPath(candidate, sizeof(candidate), docs_directory, input) == 0 &&
        stat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
        strncpy(resolved, candidate, resolved_size - 1);
        resolved[resolved_size - 1] = '\0';
        return 0;
    }
    char with_ext[PATH_MAX];
    snprintf(with_ext, sizeof(with_ext), "%s.md", input);
    if (smallclueBuildPath(candidate, sizeof(candidate), docs_directory, with_ext) == 0 &&
        stat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
        strncpy(resolved, candidate, resolved_size - 1);
        resolved[resolved_size - 1] = '\0';
        return 0;
    }
    return -1;
}

static bool markdownHasHtmlExtension(const char *path) {
    if (!path) {
        return false;
    }
    const char *dot = strrchr(path, '.');
    if (!dot) {
        return false;
    }
    return strcasecmp(dot, ".html") == 0 || strcasecmp(dot, ".htm") == 0;
}

static MarkdownInputMode markdownInputModeForFilePath(const char *path) {
    return markdownHasHtmlExtension(path) ? MARKDOWN_INPUT_MODE_HTML : MARKDOWN_INPUT_MODE_MARKDOWN;
}

static int smallclueMarkdownDisplayDataEx(const char *label,
                                          const char *raw_data,
                                          MarkdownInputMode input_mode,
                                          MarkdownLinkList *links_out,
                                          int *exit_key_out,
                                          int *selected_link_index_out,
                                          bool output_raw) {
    if (exit_key_out) {
        *exit_key_out = 'q';
    }
    if (selected_link_index_out) {
        *selected_link_index_out = -1;
    }

    const char *source_data = raw_data ? raw_data : "";
    char *converted_html = NULL;
    const char *render_source = source_data;
    bool convert_html = (input_mode == MARKDOWN_INPUT_MODE_HTML) ||
                        (input_mode == MARKDOWN_INPUT_MODE_AUTO && markdownIsLikelyHtmlDocument(source_data));
    if (convert_html) {
        converted_html = markdownConvertHtmlToMarkdownish(source_data);
        if (converted_html) {
            render_source = converted_html;
        }
    }

    if (output_raw) {
        if (*render_source) {
            fputs(render_source, stdout);
        }
        free(converted_html);
        if (exit_key_out) {
            *exit_key_out = 'q';
        }
        return 0;
    }

    FILE *source = smallclueOpenTempFile("md-source");
    if (!source) {
        free(converted_html);
        return 1;
    }
    if (*render_source) {
        size_t source_len = strlen(render_source);
        if (fwrite(render_source, 1, source_len, source) != source_len) {
            fclose(source);
            free(converted_html);
            return 1;
        }
    }
    fflush(source);
    rewind(source);

    FILE *buffer = smallclueOpenTempFile("md-buffer");
    bool direct = false;
    if (!buffer) {
        buffer = stdout;
        direct = true;
    }

    MarkdownLinkList *previous_links = gMarkdownActiveLinks;
    bool previous_from_html = gMarkdownFromHtml;
    bool previous_marks = gMarkdownMarks;
    gMarkdownActiveLinks = links_out;
    gMarkdownFromHtml = (converted_html != NULL);
    /* Emitted only when something will expand them. A redirected run must not
     * see "^Ac" where a colour would have been, and the pager's strip-when-off
     * branch is then a second line of defence rather than the only one. */
    gMarkdownMarks = !direct && smallclueColourWanted();
    int render_status = markdownRenderStream(label, source, buffer);
    gMarkdownFromHtml = previous_from_html;
    gMarkdownMarks = previous_marks;
    gMarkdownActiveLinks = previous_links;
    fclose(source);
    free(converted_html);

    if (render_status != 0) {
        if (!direct) {
            fclose(buffer);
        }
        return 1;
    }
    if (direct) {
        fflush(buffer);
        if (exit_key_out) {
            *exit_key_out = 'q';
        }
        return 0;
    }
    fflush(buffer);
    rewind(buffer);
    const MarkdownLinkList *prev_active_links = pager_active_md_links;
    pagerSetActiveMarkdownLinks(links_out);
    pagerSetSgrMarks(true);
    int status = pager_file("md", label ? label : "(stdin)", NULL, buffer, 0);
    pagerSetActiveMarkdownLinks(prev_active_links);
    if (exit_key_out) {
        *exit_key_out = pagerLastExitKey();
    }
    if (selected_link_index_out) {
        *selected_link_index_out = pagerLastMdLinkIndex();
    }
    fclose(buffer);
    return status;
}

static int smallclueMarkdownDisplayStreamEx(const char *label,
                                            FILE *input,
                                            MarkdownInputMode input_mode,
                                            MarkdownLinkList *links_out,
                                            int *exit_key_out,
                                            int *selected_link_index_out,
                                            bool output_raw) {
    if (exit_key_out) {
        *exit_key_out = 'q';
    }
    if (selected_link_index_out) {
        *selected_link_index_out = -1;
    }
    if (!input) {
        return 1;
    }

    char *raw_data = NULL;
    size_t raw_len = 0;
    if (markdownReadAll(input, &raw_data, &raw_len) != 0) {
        return 1;
    }
    (void)raw_len;
    int status = smallclueMarkdownDisplayDataEx(label,
                                                raw_data,
                                                input_mode,
                                                links_out,
                                                exit_key_out,
                                                selected_link_index_out,
                                                output_raw);
    free(raw_data);
    return status;
}

static bool markdownIsRemoteTarget(const char *target) {
    if (!target) {
        return false;
    }
    return strncasecmp(target, "http://", 7) == 0 ||
           strncasecmp(target, "https://", 8) == 0;
}

static bool markdownLooksLikeUrl(const char *value) {
    if (!value) {
        return false;
    }
    return markdownIsRemoteTarget(value) ||
           strncasecmp(value, "mailto:", 7) == 0;
}

static int markdownFetchUrlToMemory(const char *url, char **data_out, size_t *len_out) {
    if (!url || !data_out || !len_out) {
        errno = EINVAL;
        return -1;
    }
    *data_out = NULL;
    *len_out = 0;
    if (smallclueHttpFetchToMemory("md", url, data_out, len_out, NULL) != 0) {
        if (*data_out) {
            free(*data_out);
            *data_out = NULL;
        }
        *len_out = 0;
        errno = EIO;
        return -1;
    }
    return 0;
}

static char *markdownResolveLinkTarget(const char *base, const char *href) {
    if (!href || !*href) {
        return NULL;
    }
    while (*href && isspace((unsigned char)*href)) {
        href++;
    }
    if (*href == '\0') {
        return NULL;
    }
    if (href[0] == '#') {
        return base ? gnuStrdup(base) : NULL;
    }
    if (markdownLooksLikeUrl(href)) {
        return gnuStrdup(href);
    }
    if (base && markdownIsRemoteTarget(base)) {
        const char *scheme_end = strstr(base, "://");
        if (!scheme_end) {
            return gnuStrdup(href);
        }
        if (strncmp(href, "//", 2) == 0) {
            size_t scheme_len = (size_t)(scheme_end - base);
            size_t href_len = strlen(href);
            char *combined = (char *)malloc(scheme_len + 1 + href_len + 1);
            if (!combined) {
                return NULL;
            }
            memcpy(combined, base, scheme_len);
            combined[scheme_len] = ':';
            memcpy(combined + scheme_len + 1, href, href_len + 1);
            return combined;
        }
        const char *origin_end = strchr(scheme_end + 3, '/');
        size_t origin_len = origin_end ? (size_t)(origin_end - base) : strlen(base);
        if (href[0] == '/') {
            size_t href_len = strlen(href);
            char *combined = (char *)malloc(origin_len + href_len + 1);
            if (!combined) {
                return NULL;
            }
            memcpy(combined, base, origin_len);
            memcpy(combined + origin_len, href, href_len + 1);
            return combined;
        }

        char base_copy[PATH_MAX * 2];
        strncpy(base_copy, base, sizeof(base_copy) - 1);
        base_copy[sizeof(base_copy) - 1] = '\0';
        char *query = strchr(base_copy, '?');
        if (query) *query = '\0';
        char *fragment = strchr(base_copy, '#');
        if (fragment) *fragment = '\0';
        char *last_slash = strrchr(base_copy, '/');
        if (!last_slash || (size_t)(last_slash - base_copy) < origin_len) {
            size_t copy_len = origin_len;
            if (copy_len + 1 >= sizeof(base_copy)) {
                return NULL;
            }
            base_copy[copy_len] = '/';
            base_copy[copy_len + 1] = '\0';
        } else {
            last_slash[1] = '\0';
        }
        size_t dir_len = strlen(base_copy);
        size_t href_len = strlen(href);
        char *combined = (char *)malloc(dir_len + href_len + 1);
        if (!combined) {
            return NULL;
        }
        memcpy(combined, base_copy, dir_len);
        memcpy(combined + dir_len, href, href_len + 1);
        return combined;
    }

    if (href[0] == '/') {
        return gnuStrdup(href);
    }

    if (base && *base) {
        char resolved_base[PATH_MAX];
        const char *base_path = base;
        if (!markdownIsRemoteTarget(base) && markdownResolvePath(base, resolved_base, sizeof(resolved_base)) == 0) {
            base_path = resolved_base;
        }
        char work[PATH_MAX];
        strncpy(work, base_path, sizeof(work) - 1);
        work[sizeof(work) - 1] = '\0';
        char *slash = strrchr(work, '/');
        if (slash) {
            slash[1] = '\0';
        } else {
            work[0] = '\0';
        }
        size_t work_len = strlen(work);
        size_t href_len = strlen(href);
        char *combined = (char *)malloc(work_len + href_len + 1);
        if (!combined) {
            return NULL;
        }
        memcpy(combined, work, work_len);
        memcpy(combined + work_len, href, href_len + 1);
        return combined;
    }
    return gnuStrdup(href);
}

static int markdownInteractiveSelectLink(const MarkdownLinkList *links, const char *source_label) {
    if (!links || links->count == 0) {
        return -1;
    }
    size_t cursor = 0;
    size_t top = 0;
    bool running = true;
    bool first_frame = true;
    const bool colour = smallclueColourWanted();
#if defined(PSCAL_TARGET_IOS)
    bool prev_session_queue = pager_session_queue_enabled;
    pager_session_queue_enabled = true;
#endif

    while (running) {
        int rows = pager_terminal_rows();
        int cols = pager_terminal_cols();
        if (rows < 1) rows = 1;
        size_t reserved = 2;
        size_t window = (size_t)rows > reserved ? (size_t)rows - reserved : 1;
        if (window > links->count) window = links->count;

        if (cursor < top) top = cursor;
        if (cursor >= top + window) top = cursor - window + 1;
        if (top + window > links->count) {
            top = (links->count > window) ? (links->count - window) : 0;
        }

        char *frame = NULL;
        size_t frame_len = 0;
        FILE *out = open_memstream(&frame, &frame_len);
        if (!out) {
            out = stdout;
        }
        smallclueMenuStartFrameTo(out, &first_frame);
        char header[256];
        if (source_label && *source_label) {
            snprintf(header, sizeof(header), "Links in %s (%zu/%zu)  [Arrows=move Enter=open q=cancel]",
                   source_label, cursor + 1, links->count);
        } else {
            snprintf(header, sizeof(header), "Links (%zu/%zu)  [Arrows=move Enter=open q=cancel]",
                   cursor + 1, links->count);
        }
        if (colour) {
            fputs("\x1b[7m", out);
        }
        int raw_len = (int)strlen(header);
        if (cols > 0 && raw_len > cols) {
            if (cols <= 3) { fwrite(header, 1, (size_t)cols, out); }
            else { fwrite(header, 1, (size_t)(cols - 3), out); fputs("...", out); }
        } else {
            fprintf(out, "%s", header);
            if (colour && cols > raw_len) {
                fprintf(out, "%*s", cols - raw_len, "");
            }
        }
        if (colour) {
            fputs("\x1b[0m", out);
        }
        fputc('\n', out);

        size_t end = top + window;
        if (end > links->count) end = links->count;
        for (size_t i = top; i < end; ++i) {
            bool active = (i == cursor);
            const char *text = links->items[i].text ? links->items[i].text : "(link)";
            const char *target = links->items[i].target ? links->items[i].target : "";
            char line[PATH_MAX * 3];
            /* Reverse video is what says "this one" when the terminal will draw
             * it. When it will not, something has to, or the menu is a list with
             * no cursor in it -- so the marker goes inside the line, before the
             * width arithmetic below measures it. */
            const char *marker = colour ? "" : (active ? "> " : "  ");
            snprintf(line, sizeof(line), "%s%3zu. %s (%s)", marker, i + 1, text, target);
            if (active && colour) fputs("\x1b[7m", out);
            int raw_line_len = (int)strlen(line);
            if (cols > 0 && raw_line_len > cols) {
                if (cols > 3) {
                    fwrite(line, 1, (size_t)(cols - 3), out);
                    fputs("...", out);
                } else {
                    fwrite(line, 1, (size_t)cols, out);
                }
                fputc('\n', out);
            } else {
                fprintf(out, "%s", line);
                if (active && colour && cols > raw_line_len) {
                    fprintf(out, "%*s", cols - raw_line_len, "");
                }
                fputc('\n', out);
            }
            if (active && colour) fputs("\x1b[0m", out);
        }
        smallclueMenuEndFrameTo(out, &frame, &frame_len);

        int key = pager_read_key();
        switch (key) {
            case PAGER_KEY_ARROW_DOWN:
                if (cursor + 1 < links->count) cursor++;
                else pagerBell();
                break;
            case PAGER_KEY_ARROW_UP:
                if (cursor > 0) cursor--;
                else pagerBell();
                break;
            case PAGER_KEY_PAGE_DOWN:
            case ' ':
                if (cursor + window < links->count) cursor += window;
                else if (cursor + 1 < links->count) cursor = links->count - 1;
                else pagerBell();
                break;
            case PAGER_KEY_PAGE_UP:
            case 'b':
            case 'B':
                if (cursor >= window) cursor -= window;
                else if (cursor > 0) cursor = 0;
                else pagerBell();
                break;
            case '\n':
            case '\r':
                if (isatty(STDOUT_FILENO)) {
                    printf("\x1b[2J\x1b[H");
                    fflush(stdout);
                }
#if defined(PSCAL_TARGET_IOS)
                pager_session_queue_enabled = prev_session_queue;
#endif
                return (int)cursor;
            case 'q':
            case 'Q':
            case 3:
                if (isatty(STDOUT_FILENO)) {
                    printf("\x1b[2J\x1b[H");
                    fflush(stdout);
                }
#if defined(PSCAL_TARGET_IOS)
                pager_session_queue_enabled = prev_session_queue;
#endif
                return -1;
            default:
                break;
        }
    }
#if defined(PSCAL_TARGET_IOS)
    pager_session_queue_enabled = prev_session_queue;
#endif
    return -1;
}

static int smallclueMarkdownBrowseTarget(const char *initial_target, bool output_raw) {
    if (!initial_target || !*initial_target) {
        return 1;
    }

    char **stack = NULL;
    size_t depth = 0;
    size_t capacity = 0;
    int overall_status = 0;

    char *root = strdup(initial_target);
    if (!root) {
        return 1;
    }
    capacity = 4;
    stack = (char **)calloc(capacity, sizeof(char *));
    if (!stack) {
        free(root);
        return 1;
    }
    stack[depth++] = root;

    while (depth > 0) {
        const char *current = stack[depth - 1];
        MarkdownLinkList links = {0};
        int exit_key = 'q';
        int selected_link_index = -1;
        int status = 0;

        if (markdownIsRemoteTarget(current)) {
            char *remote_data = NULL;
            size_t remote_len = 0;
            if (markdownFetchUrlToMemory(current, &remote_data, &remote_len) != 0) {
                status = 1;
            } else {
                (void)remote_len;
                status = smallclueMarkdownDisplayDataEx(current,
                                                        remote_data,
                                                        MARKDOWN_INPUT_MODE_AUTO,
                                                        &links,
                                                        &exit_key,
                                                        &selected_link_index,
                                                        output_raw);
                free(remote_data);
            }
        } else if (strcmp(current, "-") == 0) {
            status = smallclueMarkdownDisplayStreamEx("(stdin)",
                                                      stdin,
                                                      MARKDOWN_INPUT_MODE_MARKDOWN,
                                                      &links,
                                                      &exit_key,
                                                      &selected_link_index,
                                                      output_raw);
        } else {
            char resolved[PATH_MAX];
            if (markdownResolvePath(current, resolved, sizeof(resolved)) != 0) {
                fprintf(stderr, "md: %s: %s\n", current, strerror(errno));
                status = 1;
            } else {
                FILE *fp = fopen(resolved, "r");
                if (!fp) {
                    fprintf(stderr, "md: %s: %s\n", resolved, strerror(errno));
                    status = 1;
                } else {
                    status = smallclueMarkdownDisplayStreamEx(resolved,
                                                              fp,
                                                              markdownInputModeForFilePath(resolved),
                                                              &links,
                                                              &exit_key,
                                                              &selected_link_index,
                                                              output_raw);
                    fclose(fp);
                }
            }
        }

        if (status != 0) {
            markdownLinkListFree(&links);
            overall_status = 1;
            break;
        }

        if (output_raw) {
            markdownLinkListFree(&links);
            overall_status = 0;
            break;
        }

        if ((exit_key == 'o' || exit_key == 'O')) {
            if (links.count == 0) {
                pagerBell();
                markdownLinkListFree(&links);
                continue;
            }
            int selected = -1;
            if (selected_link_index >= 0 && (size_t)selected_link_index < links.count) {
                selected = selected_link_index;
            } else {
                selected = markdownInteractiveSelectLink(&links, current);
            }
            if (selected >= 0 && (size_t)selected < links.count) {
                char *next_target = markdownResolveLinkTarget(current, links.items[selected].target);
                if (!next_target || !*next_target) {
                    free(next_target);
                    pagerBell();
                    markdownLinkListFree(&links);
                    continue;
                }
                if (markdownLooksLikeUrl(next_target) && !markdownIsRemoteTarget(next_target)) {
                    fprintf(stderr, "md: unsupported link target: %s\n", next_target);
                    free(next_target);
                    markdownLinkListFree(&links);
                    continue;
                }
                if (!markdownIsRemoteTarget(next_target) && !markdownLooksLikeUrl(next_target)) {
                    char resolved_next[PATH_MAX];
                    if (markdownResolvePath(next_target, resolved_next, sizeof(resolved_next)) == 0) {
                        free(next_target);
                        next_target = strdup(resolved_next);
                    }
                }
                if (!next_target) {
                    markdownLinkListFree(&links);
                    overall_status = 1;
                    break;
                }
                if (depth == capacity) {
                    size_t new_capacity = capacity * 2;
                    char **resized = (char **)realloc(stack, new_capacity * sizeof(char *));
                    if (!resized) {
                        free(next_target);
                        markdownLinkListFree(&links);
                        overall_status = 1;
                        break;
                    }
                    stack = resized;
                    capacity = new_capacity;
                }
                stack[depth++] = next_target;
                markdownLinkListFree(&links);
                continue;
            }
            markdownLinkListFree(&links);
            continue;
        }

        markdownLinkListFree(&links);
        if (exit_key == 'q' && depth > 1) {
            free(stack[depth - 1]);
            stack[depth - 1] = NULL;
            depth--;
            continue;
        }
        break;
    }

    for (size_t i = 0; i < depth; ++i) {
        free(stack[i]);
    }
    free(stack);
    return overall_status;
}

static int smallclueMarkdownDisplayPath(const char *path) {
    return smallclueMarkdownBrowseTarget(path, false);
}

static char *markdownExtractTitle(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return NULL;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    char *title = NULL;
    while (true) {
        int read_err = 0;
        len = smallclueGetlineStream(&line, &cap, fp, &read_err);
        if (len < 0) {
            break;
        }
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        char *trimmed = line;
        while (*trimmed && isspace((unsigned char)*trimmed)) trimmed++;
        if (*trimmed == '\0') {
            continue;
        }
        if (trimmed[0] == '#') {
            while (*trimmed == '#') trimmed++;
            if (*trimmed == ' ' || *trimmed == '\t') trimmed++;
            char *formatted = markdownSimplifyInline(trimmed);
            title = formatted;
            break;
        }
    }
    free(line);
    fclose(fp);
    if (!title) {
        title = gnuStrdup("(untitled)");
    }
    return title;
}

static int markdownDocEntryCompare(const void *a, const void *b) {
    const MarkdownDocEntry *left = (const MarkdownDocEntry *)a;
    const MarkdownDocEntry *right = (const MarkdownDocEntry *)b;
    if (!left->name || !right->name) {
        return 0;
    }
    return strcasecmp(left->name, right->name);
}

static int smallclueMarkdownListDocuments(void) {
    MarkdownDocEntry *entries = NULL;
    size_t count = 0;
    char docs_dir[PATH_MAX];
    char docs_dir_display[PATH_MAX];
    const char *visible_docs_dir = NULL;
    if (markdownEnumerateDocuments(&entries, &count, docs_dir, sizeof(docs_dir)) != 0) {
        return 1;
    }
    visible_docs_dir = smallclueDisplayPath(docs_dir, docs_dir_display, sizeof(docs_dir_display));
    if (count == 0) {
        printf("No Markdown documents found in %s\n", visible_docs_dir);
        free(entries);
        return 1;
    }
    qsort(entries, count, sizeof(MarkdownDocEntry), markdownDocEntryCompare);

    bool use_color = smallclueColourWanted();
    if (use_color) {
        printf("Markdown documents in \033[1;34m%s\033[0m:\n\n", visible_docs_dir);
    } else {
        printf("Markdown documents in %s:\n\n", visible_docs_dir);
    }

    for (size_t i = 0; i < count; ++i) {
        const char *title = entries[i].title ? entries[i].title : "";
        const char *name = entries[i].name ? entries[i].name : "(unknown)";
        if (use_color) {
            printf("  \033[1m%-24s\033[0m %s\n", name, title);
        } else {
            printf("  %-24s %s\n", name, title);
        }
        markdownDocEntryFree(&entries[i]);
    }
    free(entries);
    return 0;
}

static void smallclueMenuStartFrameTo(FILE *out, bool *first_frame) {
    if (!out) {
        out = stdout;
    }
    /* Ask stdout, not `out`.  Two of the three callers build the frame in an
       open_memstream() FILE and fwrite() it to stdout once it is complete, and
       fileno() on a memstream is -1, so isatty(fileno(out)) was always false
       for them and those menus never cleared -- they just scrolled.  stdout is
       where the frame lands either way, which makes it the destination to
       test, and it is the test every other screen clear here already uses. */
    bool clear = isatty(STDOUT_FILENO);
    if (first_frame && *first_frame) {
        if (clear) {
            fputs("\x1b[2J\x1b[H", out);
        }
        *first_frame = false;
        return;
    }
    if (clear) {
        fputs("\x1b[H\x1b[J", out);
    }
}

/* Close a frame built in an open_memstream() FILE and put it on the screen.
   Drops one trailing newline when we are addressing the screen: these frames
   are sized to exactly fill the terminal (header + window + footer == rows),
   and a newline written on the bottom row scrolls everything up by one, which
   costs the header on the next \x1b[H.  When stdout is not a terminal there is
   no cursor to protect and the newline is the only thing separating frames, so
   it stays. */
static void smallclueMenuEndFrameTo(FILE *out, char **frame, size_t *frame_len) {
    if (!out || out == stdout) {
        fflush(stdout);
        return;
    }
    fflush(out);
    fclose(out);
    if (frame && *frame && frame_len && *frame_len > 0) {
        size_t len = *frame_len;
        if (isatty(STDOUT_FILENO) && (*frame)[len - 1] == '\n') {
            len--;
        }
        if (len > 0) {
            fwrite(*frame, 1, len, stdout);
        }
    }
    if (frame) {
        free(*frame);
        *frame = NULL;
    }
    fflush(stdout);
}

static void markdownInteractiveRenderList(MarkdownDocEntry *entries,
                                          size_t count,
                                          size_t top,
                                          size_t cursor,
                                          size_t window,
                                          const char *docs_dir,
                                          int term_cols,
                                          bool show_docs_dir,
                                          bool *first_frame) {
    const bool colour = smallclueColourWanted();
    char *frame = NULL;
    size_t frame_len = 0;
    FILE *out = open_memstream(&frame, &frame_len);
    if (!out) {
        out = stdout;
    }
    smallclueMenuStartFrameTo(out, first_frame);
    char header[256];
    snprintf(header, sizeof(header),
             "Markdown docs (Arrows=move, Enter=open, q=quit) [%zu/%zu]",
             cursor + 1, count);
    if (colour) {
        fputs("\x1b[7m", out);
    }
    int raw_len = (int)strlen(header);
    if (term_cols > 0 && raw_len > term_cols) {
        if (term_cols <= 3) {
            fwrite(header, 1, (size_t)term_cols, out);
        } else {
            fwrite(header, 1, (size_t)(term_cols - 3), out);
            fputs("...", out);
        }
    } else {
        fprintf(out, "%s", header);
        if (colour && term_cols > raw_len) {
            fprintf(out, "%*s", term_cols - raw_len, "");
        }
    }
    if (colour) {
        fputs("\x1b[0m", out);
    }
    fputc('\n', out);
    size_t end = top + window;
    if (end > count) {
        end = count;
    }
    for (size_t idx = top; idx < end; ++idx) {
        char line[PATH_MAX * 2];
        bool highlight = (idx == cursor);
        const char *name = entries[idx].name ? entries[idx].name : "(unknown)";
        const char *title = entries[idx].title ? entries[idx].title : "";
        /* The leading column is already in the format string, so without colour
         * it carries the cursor instead of a space and nothing shifts. */
        snprintf(line, sizeof(line), "%s%-24.24s %s",
                 (highlight && !colour) ? ">" : " ", name, title);
        if (highlight && colour) {
            fputs("\x1b[7m", out);
        }
        int raw_line_len = (int)strlen(line);
        if (term_cols > 0 && raw_line_len > term_cols) {
            if (term_cols <= 3) {
                fwrite(line, 1, (size_t)term_cols, out);
            } else {
                fwrite(line, 1, (size_t)(term_cols - 3), out);
                fputs("...", out);
            }
            fputc('\n', out);
        } else {
            fprintf(out, "%s", line);
            if (highlight && colour && term_cols > raw_line_len) {
                fprintf(out, "%*s", term_cols - raw_line_len, "");
            }
            fputc('\n', out);
        }
        if (highlight && colour) {
            fputs("\x1b[0m", out);
        }
    }
    if (show_docs_dir) {
        char docs_dir_display[PATH_MAX];
        const char *visible_docs_dir = smallclueDisplayPath(docs_dir, docs_dir_display, sizeof(docs_dir_display));
        char footer[PATH_MAX + 32];
        snprintf(footer, sizeof(footer), "Docs: %s", visible_docs_dir);
        if (term_cols > 0 && (int)strlen(footer) > term_cols) {
            if (term_cols <= 3) {
                fwrite(footer, 1, (size_t)term_cols, out);
            } else {
                fwrite(footer, 1, (size_t)(term_cols - 3), out);
                fputs("...", out);
            }
            fputc('\n', out);
        } else {
            fprintf(out, "%s\n", footer);
        }
    }
    smallclueMenuEndFrameTo(out, &frame, &frame_len);
}

static int markdownInteractiveSelectDocument(void) {
    MarkdownDocEntry *entries = NULL;
    size_t count = 0;
    char docs_dir[PATH_MAX];
    char docs_dir_display[PATH_MAX];
    const char *visible_docs_dir = NULL;
    if (markdownEnumerateDocuments(&entries, &count, docs_dir, sizeof(docs_dir)) != 0) {
        return 1;
    }
    visible_docs_dir = smallclueDisplayPath(docs_dir, docs_dir_display, sizeof(docs_dir_display));
    if (count == 0) {
        printf("No Markdown documents found in %s\n", visible_docs_dir);
        free(entries);
        return 1;
    }
    qsort(entries, count, sizeof(MarkdownDocEntry), markdownDocEntryCompare);
    if (!pscalRuntimeStdoutIsInteractive()) {
        printf("Markdown documents in %s:\n\n", visible_docs_dir);
        for (size_t i = 0; i < count; ++i) {
            const char *title = entries[i].title ? entries[i].title : "";
            printf("  %-24s %s\n", entries[i].name ? entries[i].name : "(unknown)", title);
            markdownDocEntryFree(&entries[i]);
        }
        free(entries);
        return 0;
    }

    pager_control_fd_reset();

    size_t cursor = 0;
    size_t top = 0;
    char selected[PATH_MAX];
    bool running = true;
    bool has_selection = false;
    bool first_frame = true;
#if defined(PSCAL_TARGET_IOS)
    bool prev_session_queue = pager_session_queue_enabled;
    pager_session_queue_enabled = true;
#endif

    while (running) {
        int rows = pager_terminal_rows();
        int cols = pager_terminal_cols();
        if (rows < 1) {
            rows = 1;
        }
        bool show_docs_dir = rows >= 4;
        size_t reserved_lines = show_docs_dir ? 2 : 1; /* header + optional docs footer */
        size_t window = 1;
        if ((size_t)rows > reserved_lines) {
            window = (size_t)rows - reserved_lines;
        }
        if (window > count) {
            window = count;
        }

        if (cursor < top) {
            top = cursor;
        } else if (cursor >= top + window) {
            top = cursor - window + 1;
        }
        if (top + window > count) {
            top = (count > window) ? (count - window) : 0;
        }

        markdownInteractiveRenderList(entries, count, top, cursor, window, docs_dir, cols, show_docs_dir, &first_frame);

        int key = pager_read_key();
        switch (key) {
            case PAGER_KEY_ARROW_DOWN:
                if (cursor + 1 < count) {
                    cursor++;
                } else {
                    pagerBell();
                }
                break;
            case PAGER_KEY_ARROW_UP:
                if (cursor > 0) {
                    cursor--;
                } else {
                    pagerBell();
                }
                break;
            case PAGER_KEY_PAGE_DOWN:
            case ' ':
                if (cursor + window < count) {
                    cursor += window;
                } else if (cursor != count - 1) {
                    cursor = count - 1;
                } else {
                    pagerBell();
                }
                break;
            case PAGER_KEY_PAGE_UP:
                if (cursor >= window) {
                    cursor -= window;
                } else if (cursor != 0) {
                    cursor = 0;
                } else {
                    pagerBell();
                }
                break;
            case '\r':
            case '\n':
                if (entries[cursor].path) {
                    strncpy(selected, entries[cursor].path, sizeof(selected) - 1);
                    selected[sizeof(selected) - 1] = '\0';
                    has_selection = true;
                }
                running = false;
                break;
            case 'q':
            case 'Q':
            case 0x03: // Ctrl-C
                running = false;
                break;
            default:
                break;
        }
    }

    if (isatty(STDOUT_FILENO)) {
        printf("\x1b[2J\x1b[H");
        fflush(stdout);
    }
    pager_control_fd_reset();
#if defined(PSCAL_TARGET_IOS)
    pager_session_queue_enabled = prev_session_queue;
#endif

    for (size_t i = 0; i < count; ++i) {
        markdownDocEntryFree(&entries[i]);
    }
    free(entries);

    if (!has_selection) {
        return 0;
    }
    int status = smallclueMarkdownBrowseTarget(selected, false);
    if (status == 0) {
        // After viewing a document, return to the list.
        return markdownInteractiveSelectDocument();
    }
    return status;
}

/* (Outside the libcurl block: curl and wget parse --cacert and
 * --ca-certificate in every build, with or without libcurl.) */
/* The whole of a certificate file for --cacert or wget's --ca-certificate, or NULL with errno set. */
static char *smallclueReadCaFile(const char *path, size_t *len_out) {
    *len_out = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    size_t cap = 8192, len = 0;
    char *buf = gnuAlloc(cap);
    while (buf) {
        if (len == cap) {
            char *grown = cap < (64u << 20) ? realloc(buf, cap * 2) : NULL;
            if (!grown) { free(buf); buf = NULL; errno = ENOMEM; break; }
            buf = grown;
            cap *= 2;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno; free(buf); buf = NULL; errno = e;
            break;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    if (!buf && errno == 0) errno = ENOMEM;
    int e = errno;
    close(fd);
    errno = e;
    if (buf) *len_out = len;
    return buf;
}

#if defined(PSCAL_HAS_LIBCURL)
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} SmallclueCurlMemory;

static void smallclueCurlApplyCommonOptions(CURL *curl, const char *url) {
    if (!curl) {
        return;
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "smallclue-http/1.0");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    /* Restrict protocols to HTTP/HTTPS to prevent SSRF via redirects to file:// etc. */
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
}

/* Applies -X/-H/-d (method override, custom headers, POST body) onto a
 * CURL handle. Returns the built curl_slist (or NULL if no headers were
 * given) -- caller must curl_slist_free_all() it after curl_easy_perform. */
static struct curl_slist *smallclueCurlApplyRequestOptions(CURL *curl, const SmallclueHttpRequestOptions *reqOpts) {
    if (!curl || !reqOpts) return NULL;
    struct curl_slist *headerList = NULL;
    for (int i = 0; i < reqOpts->headerCount; ++i) {
        headerList = curl_slist_append(headerList, reqOpts->headers[i]);
    }
    if (headerList) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headerList);
    }
    if (reqOpts->postData) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, reqOpts->postData);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(reqOpts->postData));
    }
    if (reqOpts->method && *reqOpts->method) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, reqOpts->method);
    }
    if (reqOpts->userpwd && *reqOpts->userpwd) {
        /* Real curl's default (without --anyauth/--digest/etc.) is
         * preemptive Basic auth, sent on the first request without
         * waiting for a 401 challenge -- CURLAUTH_ANY would instead defer
         * until challenged, which is wrong for the common case and was
         * caught by comparing against real curl's actual wire behavior. */
        curl_easy_setopt(curl, CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
        curl_easy_setopt(curl, CURLOPT_USERPWD, reqOpts->userpwd);
    }
    if (reqOpts->insecureTls) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    }
    if (reqOpts->caCert) {
        /* Handed over as bytes, not a path: libcurl would open the path itself, past the app's
         * path translation. libcurl keeps its own copy. */
        struct curl_blob blob = {(void *)reqOpts->caCert, reqOpts->caCertLen, CURL_BLOB_COPY};
        curl_easy_setopt(curl, CURLOPT_CAINFO_BLOB, &blob);
    }
    if (reqOpts->noFollow) {
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    }
    if (reqOpts->userAgent) {
        curl_easy_setopt(curl, CURLOPT_USERAGENT, reqOpts->userAgent);
    }
    if (reqOpts->maxTime > 0) {
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, reqOpts->maxTime);
    }
    if (reqOpts->connectTimeout > 0) {
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, reqOpts->connectTimeout);
    }
    if (reqOpts->idleTimeout > 0) {
        /* "Under a byte a second for this long": a read timeout, which is
         * not a limit on the whole transfer as CURLOPT_TIMEOUT is. */
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, reqOpts->idleTimeout);
    }
    if (reqOpts->nobody) {
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    }
    if (reqOpts->includeHeaders || reqOpts->nobody) {
        curl_easy_setopt(curl, CURLOPT_HEADER, 1L);
    }
    if (reqOpts->failOnError) {
        curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    }
    return headerList;
}

/* curl -w: %{variable} from the finished transfer, \n-style escapes, and
 * %{stderr}/%{stdout} to switch where the rest goes. */
static void smallclueCurlWriteOut(CURL *curl, const char *fmt, CURLcode res) {
    FILE *out = stdout;
    for (const char *p = fmt; *p; p++) {
        if (*p == '\\' && p[1]) {
            p++;
            fputc(*p == 'n' ? '\n' : *p == 't' ? '\t' : *p == 'r' ? '\r' : *p, out);
            continue;
        }
        if (*p == '%' && p[1] == '%') {
            fputc('%', out);
            p++;
            continue;
        }
        if (*p != '%' || p[1] != '{') {
            fputc(*p, out);
            continue;
        }
        const char *end = strchr(p + 2, '}');
        if (!end) {
            fputs(p, out);
            break;
        }
        char var[64];
        size_t n = (size_t)(end - (p + 2));
        if (n >= sizeof(var)) n = sizeof(var) - 1;
        memcpy(var, p + 2, n);
        var[n] = '\0';
        p = end;
        long l = 0;
        double d = 0;
        char *str = NULL;
        curl_off_t off = 0;
        if (!strcmp(var, "http_code") || !strcmp(var, "response_code")) {
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &l);
            fprintf(out, "%03ld", l);
        } else if (!strcmp(var, "url_effective") || !strcmp(var, "url")) {
            curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &str);
            fputs(str ? str : "", out);
        } else if (!strcmp(var, "content_type")) {
            curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &str);
            fputs(str ? str : "", out);
        } else if (!strcmp(var, "num_redirects")) {
            curl_easy_getinfo(curl, CURLINFO_REDIRECT_COUNT, &l);
            fprintf(out, "%ld", l);
        } else if (!strcmp(var, "size_download")) {
            curl_easy_getinfo(curl, CURLINFO_SIZE_DOWNLOAD_T, &off);
            fprintf(out, "%lld", (long long)off);
        } else if (!strcmp(var, "time_total")) {
            curl_easy_getinfo(curl, CURLINFO_TOTAL_TIME, &d);
            fprintf(out, "%.6f", d);
        } else if (!strcmp(var, "http_version")) {
            curl_easy_getinfo(curl, CURLINFO_HTTP_VERSION, &l);
            fputs(l == 3 ? "2" : l == 30 ? "3" : l == 1 ? "1" : l == 2 ? "1.1" : "0", out);
        } else if (!strcmp(var, "exitcode")) {
            fprintf(out, "%d", (int)res);
        } else if (!strcmp(var, "errormsg")) {
            fputs(res == CURLE_OK ? "" : curl_easy_strerror(res), out);
        } else if (!strcmp(var, "stderr")) {
            out = stderr;
        } else if (!strcmp(var, "stdout")) {
            out = stdout;
        }
    }
    fflush(stdout);
    fflush(stderr);
}

static size_t smallclueCurlHeaderFileCallback(char *contents, size_t size, size_t nmemb, void *userp) {
    FILE *f = (FILE *)userp;
    return f ? fwrite(contents, size, nmemb, f) : size * nmemb;
}

/* Where a transfer goes. A file is opened when there is something to put in it, so
 * one that is there already outlives a transfer that failed. */
typedef struct {
    const char *path;   /* NULL: `f` is stdout */
    FILE *f;
    int error;          /* errno of the open that failed */
} SmallclueCurlDest;

static bool smallclueCurlDestOpen(SmallclueCurlDest *dest) {
    if (!dest->f && !dest->error) {
        dest->f = fopen(dest->path, "wb");
        if (!dest->f) {
            dest->error = errno ? errno : EIO;
        }
    }
    return dest->f != NULL;
}

static size_t smallclueCurlWriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
    SmallclueCurlDest *dest = (SmallclueCurlDest *)userp;
    size_t bytes = size * nmemb;
    if (bytes == 0) return 0;
    if (!smallclueCurlDestOpen(dest) || fwrite(contents, 1, bytes, dest->f) != bytes) {
        return 0;
    }
    return bytes;
}

static size_t smallclueCurlWriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp) {
    SmallclueCurlMemory *buffer = (SmallclueCurlMemory *)userp;
    size_t bytes = size * nmemb;
    if (!buffer || bytes == 0) {
        return bytes;
    }
    size_t needed = buffer->len + bytes + 1;
    if (needed > buffer->cap) {
        size_t new_cap = (buffer->cap == 0) ? 16384 : buffer->cap;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2) {
                return 0;
            }
            new_cap *= 2;
        }
        char *resized = (char *)realloc(buffer->data, new_cap);
        if (!resized) {
            return 0;
        }
        buffer->data = resized;
        buffer->cap = new_cap;
    }
    memcpy(buffer->data + buffer->len, contents, bytes);
    buffer->len += bytes;
    buffer->data[buffer->len] = '\0';
    return bytes;
}

/* curl asks this while it works. *clientp gets the status to end with: Ctrl-C, or a kill. */
static int smallclueCurlStopCallback(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                                     curl_off_t ultotal, curl_off_t ulnow) {
    (void)dltotal;
    (void)dlnow;
    (void)ultotal;
    (void)ulnow;
    int *stopped = (int *)clientp;
    return *stopped != 0 || smallclueShouldAbort(stopped);
}

/* curl_easy_perform for a tool. *stopped is 0, or the status of a tool that is to end. */
static CURLcode smallclueCurlPerform(CURL *curl, int *stopped) {
    *stopped = 0;
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, smallclueCurlStopCallback);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, stopped);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    return curl_easy_perform(curl);
}
#endif

static void smallclueUrlSuggestFilename(const char *url, char *buffer, size_t buffer_size) {
    if (!buffer || buffer_size == 0) {
        return;
    }
    buffer[0] = '\0';
    if (!url || !*url) {
        strncpy(buffer, "index.html", buffer_size - 1);
        buffer[buffer_size - 1] = '\0';
        return;
    }
    const char *start = strstr(url, "://");
    start = start ? start + 3 : url;
    const char *leaf = strrchr(start, '/');
    leaf = (leaf && leaf[1] != '\0') ? leaf + 1 : start;
    while (*leaf == '/') {
        leaf++;
    }
    const char *end = leaf;
    while (*end && *end != '?' && *end != '#') {
        end++;
    }
    size_t len = (size_t)(end - leaf);
    if (len == 0) {
        strncpy(buffer, "index.html", buffer_size - 1);
        buffer[buffer_size - 1] = '\0';
        return;
    }
    if (len >= buffer_size) {
        len = buffer_size - 1;
    }
    memcpy(buffer, leaf, len);
    buffer[len] = '\0';
}

static int smallclueHttpFetchWork(const char *cmd_name, const char *url, const char *destinationPath,
                                  const SmallclueHttpRequestOptions *reqOpts) {
#if !defined(PSCAL_HAS_LIBCURL)
    (void)reqOpts;
    fprintf(stderr, "%s: networking support is unavailable in this build.\n", cmd_name ? cmd_name : "curl");
    return 1;
#else
    if (!url || !*url) {
        fprintf(stderr, "%s: missing URL\n", cmd_name ? cmd_name : "curl");
        return 1;
    }
    CURL *curl = curl_easy_init();
    if (!curl) {
        fprintf(stderr, "%s: failed to initialise libcurl\n", cmd_name ? cmd_name : "curl");
        return 1;
    }
    SmallclueCurlDest dest = { .f = stdout };
    if (destinationPath && destinationPath[0] != '\0' && strcmp(destinationPath, "-") != 0) {
        dest.path = destinationPath;
        dest.f = NULL;
    }
    smallclueCurlApplyCommonOptions(curl, url);
    struct curl_slist *headerList = smallclueCurlApplyRequestOptions(curl, reqOpts);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, smallclueCurlWriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &dest);
    FILE *headerFile = NULL;
    bool closeHeaderFile = false;
    if (reqOpts && reqOpts->dumpHeaderPath) {
        if (strcmp(reqOpts->dumpHeaderPath, "-") == 0) {
            headerFile = stdout;
        } else {
            headerFile = fopen(reqOpts->dumpHeaderPath, "wb");
            closeHeaderFile = headerFile != NULL;
        }
        if (headerFile) {
            curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, smallclueCurlHeaderFileCallback);
            curl_easy_setopt(curl, CURLOPT_HEADERDATA, headerFile);
        }
    }
    int stopped = 0;
    CURLcode res = smallclueCurlPerform(curl, &stopped);
    if (res == CURLE_OK && !stopped && !smallclueCurlDestOpen(&dest)) {
        res = CURLE_WRITE_ERROR;   /* an empty file is a file too */
    }
    if (dest.error && !(reqOpts && reqOpts->silent && !reqOpts->showError)) {
        fprintf(stderr, "%s: %s: %s\n", cmd_name ? cmd_name : "curl", dest.path, strerror(dest.error));
    }
    if (!dest.path) {
        fflush(dest.f);
    } else if (dest.f && fclose(dest.f) != 0 && res == CURLE_OK) {
        res = CURLE_WRITE_ERROR;
    }
    if (closeHeaderFile) {
        fclose(headerFile);
    }
    if (headerList) curl_slist_free_all(headerList);
    if (stopped) {
        curl_easy_cleanup(curl);
        return stopped;
    }
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
    char failDetail[96] = "";
    if (res == CURLE_OK && reqOpts && reqOpts->failWithBody && httpCode >= 400) {
        res = CURLE_HTTP_RETURNED_ERROR;
        snprintf(failDetail, sizeof(failDetail), "The requested URL returned error: %ld", httpCode);
    }
    if (reqOpts && reqOpts->writeOut) {
        smallclueCurlWriteOut(curl, reqOpts->writeOut, res);
    }
    if (reqOpts && reqOpts->resultCode) {
        *reqOpts->resultCode = (int)res;
    }
    if (res != CURLE_OK) {
        if (reqOpts && reqOpts->curlStatus) {
            /* curl's own shape: "curl: (6) Could not resolve host: x". */
            if (!reqOpts->silent || reqOpts->showError) {
                fprintf(stderr, "curl: (%d) %s\n", (int)res,
                        failDetail[0] ? failDetail : curl_easy_strerror(res));
            }
        } else if (!(reqOpts && reqOpts->silent)) {
            fprintf(stderr, "%s: %s: %s\n", cmd_name ? cmd_name : "curl", url, curl_easy_strerror(res));
        }
        curl_easy_cleanup(curl);
        return reqOpts && reqOpts->curlStatus ? (int)res : 1;
    }
    curl_easy_cleanup(curl);
    return 0;
#endif
}

/* curl can't be left half way: its locks are for every program in the app. So a kill waits until the
 * transfer is through, and smallclueCurlStopCallback makes that soon. 128 and more: the tool is to end. */
static int smallclueHttpFetch(const char *cmd_name, const char *url, const char *destinationPath,
                              const SmallclueHttpRequestOptions *reqOpts) {
#if defined(PSCAL_TARGET_IOS)
    int kills = vprocKillsWait();
#endif
    int status = smallclueHttpFetchWork(cmd_name, url, destinationPath, reqOpts);
#if defined(PSCAL_TARGET_IOS)
    vprocKillsAct(kills);
#endif
    return status;
}

static int smallclueHttpFetchToMemoryWork(const char *cmd_name, const char *url, char **data_out, size_t *len_out,
                                          const SmallclueHttpRequestOptions *reqOpts) {
#if !defined(PSCAL_HAS_LIBCURL)
    (void)data_out;
    (void)len_out;
    (void)reqOpts;
    fprintf(stderr, "%s: networking support is unavailable in this build.\n", cmd_name ? cmd_name : "curl");
    return 1;
#else
    if (!data_out || !len_out) {
        return 1;
    }
    *data_out = NULL;
    *len_out = 0;
    if (!url || !*url) {
        fprintf(stderr, "%s: missing URL\n", cmd_name ? cmd_name : "curl");
        return 1;
    }
    CURL *curl = curl_easy_init();
    if (!curl) {
        fprintf(stderr, "%s: failed to initialise libcurl\n", cmd_name ? cmd_name : "curl");
        return 1;
    }
    SmallclueCurlMemory buffer = {0};
    smallclueCurlApplyCommonOptions(curl, url);
    struct curl_slist *headerList = smallclueCurlApplyRequestOptions(curl, reqOpts);
    bool is_md_fetch = (cmd_name && strcmp(cmd_name, "md") == 0);
    if (is_md_fetch) {
        /* Keep md browsing responsive on problematic endpoints. */
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 25L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 64L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 10L);
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, smallclueCurlWriteMemoryCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buffer);
    int stopped = 0;
    CURLcode res = smallclueCurlPerform(curl, &stopped);
    if (headerList) curl_slist_free_all(headerList);
    if (res != CURLE_OK) {
        if (!stopped) {
            fprintf(stderr, "%s: %s: %s\n", cmd_name ? cmd_name : "curl", url, curl_easy_strerror(res));
        }
        curl_easy_cleanup(curl);
        free(buffer.data);
        return stopped ? stopped : 1;
    }
    if (!buffer.data) {
        buffer.data = strdup("");
        if (!buffer.data) {
            curl_easy_cleanup(curl);
            return 1;
        }
        buffer.len = 0;
    }
    *data_out = buffer.data;
    *len_out = buffer.len;
    curl_easy_cleanup(curl);
    return 0;
#endif
}

static int smallclueHttpFetchToMemory(const char *cmd_name, const char *url, char **data_out, size_t *len_out,
                                      const SmallclueHttpRequestOptions *reqOpts) {
#if defined(PSCAL_TARGET_IOS)
    int kills = vprocKillsWait();
#endif
    int status = smallclueHttpFetchToMemoryWork(cmd_name, url, data_out, len_out, reqOpts);
#if defined(PSCAL_TARGET_IOS)
    vprocKillsAct(kills);
#endif
    return status;
}

static void smallcluePrintAppletList(FILE *out, const char *heading, bool color) {
    if (!out) {
        return;
    }
    if (heading && *heading) {
        if (color) {
            fprintf(out, "\033[1m%s\033[0m\n", heading);
        } else {
            fprintf(out, "%s\n", heading);
        }
    }
    for (size_t i = 0; i < kSmallclueAppletCount; ++i) {
        const SmallclueApplet *applet = &kSmallclueApplets[i];
        if (applet->available && !applet->available()) {
            continue;
        }
        if (color) {
            fprintf(out, "  \033[36m%-16s\033[0m %s\n", applet->name, applet->description ? applet->description : "");
        } else {
            fprintf(out, "  %-16s %s\n", applet->name, applet->description ? applet->description : "");
        }
    }
}

static void print_usage(void) {
    fprintf(stderr, "This is smallclue. Usage:\n");
    fprintf(stderr, "  smallclue <applet> [arguments...]\n\n");
    fprintf(stderr, "Available applets:\n");
    smallcluePrintAppletList(stderr, NULL, smallclueColourWantedOn(STDERR_FILENO));
    fprintf(stderr, "\nYou can symlink applets to 'smallclue' or invoke them directly.\n");
}

/* Expands bash-echo-style backslash escapes (\a \b \e \f \n \r \t \v \\,
 * plus \0NNN octal and \xHH hex) while printing directly to stdout.
 * Returns true if \c was encountered, meaning the caller should stop all
 * further output immediately (no trailing space/newline, no more args). */
static bool smallclueEchoPrintExpanded(const char *s) {
    for (const char *p = s; *p; ++p) {
        if (*p == '\\' && p[1]) {
            switch (p[1]) {
                case 'a': putchar('\a'); p++; continue;
                case 'b': putchar('\b'); p++; continue;
                case 'c': return true;
                case 'e': putchar('\033'); p++; continue;
                case 'f': putchar('\f'); p++; continue;
                case 'n': putchar('\n'); p++; continue;
                case 'r': putchar('\r'); p++; continue;
                case 't': putchar('\t'); p++; continue;
                case 'v': putchar('\v'); p++; continue;
                case '\\': putchar('\\'); p++; continue;
                case '0': {
                    int val = 0, digits = 0;
                    const char *q = p + 2;
                    while (digits < 3 && *q >= '0' && *q <= '7') {
                        val = val * 8 + (*q - '0');
                        q++;
                        digits++;
                    }
                    putchar(val);
                    p = q - 1;
                    continue;
                }
                case 'x': {
                    int val = 0, digits = 0;
                    const char *q = p + 2;
                    while (digits < 2 && isxdigit((unsigned char)*q)) {
                        char hc = *q;
                        int hv = (hc >= '0' && hc <= '9') ? hc - '0' : (tolower((unsigned char)hc) - 'a' + 10);
                        val = val * 16 + hv;
                        q++;
                        digits++;
                    }
                    if (digits > 0) {
                        putchar(val);
                        p = q - 1;
                        continue;
                    }
                    break;
                }
                default:
                    break;
            }
        }
        putchar(*p);
    }
    return false;
}

static int smallclueEchoCommand(int argc, char **argv) {
    int print_newline = 1;
    bool interpret_escapes = false;
    int start_index = 1;

    /* Matches bash's builtin echo option scanning: a leading arg is only
     * an option cluster if EVERY character after the '-' is one of
     * n/e/E; anything else (including a bare "-") stops option scanning
     * and is treated as the first operand. */
    for (; start_index < argc; ++start_index) {
        const char *arg = argv[start_index];
        if (!arg || arg[0] != '-' || arg[1] == '\0') break;
        bool all_flags = true;
        for (const char *c = arg + 1; *c; ++c) {
            if (*c != 'n' && *c != 'e' && *c != 'E') {
                all_flags = false;
                break;
            }
        }
        if (!all_flags) break;
        for (const char *c = arg + 1; *c; ++c) {
            if (*c == 'n') print_newline = 0;
            else if (*c == 'e') interpret_escapes = true;
            else if (*c == 'E') interpret_escapes = false;
        }
    }

    bool stop = false;
    for (int i = start_index; i < argc && !stop; i++) {
        if (interpret_escapes) {
            stop = smallclueEchoPrintExpanded(argv[i]);
        } else {
            fputs(argv[i], stdout);
        }
        if (!stop && i < argc - 1) {
            putchar(' ');
        }
    }
    if (print_newline && !stop) {
        putchar('\n');
    }
    return 0;
}

static int smallcluePwdCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) {
        perror("pwd");
        return 1;
    }
    puts(cwd);
    return 0;
}

static bool smallclueChmodParseOctal(const char *spec, mode_t *out_mode) {
    if (!spec || !out_mode) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(spec, &end, 8);
    if (errno != 0 || !end || *end != '\0' || value < 0 || value > 07777) {
        return false;
    }
    *out_mode = (mode_t)value;
    return true;
}

static int smallclueTrueCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    return 0;
}

static int smallclueFalseCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    return 1;
}

static char *smallclueYesNoPayload(int argc, char **argv, const char *fallback) {
    if (!fallback) {
        fallback = "";
    }
    if (argc <= 1) {
        return gnuStrdup(fallback);
    }
    size_t total = 0;
    for (int i = 1; i < argc; ++i) {
        if (argv[i]) {
            total += strlen(argv[i]);
        }
        if (i + 1 < argc) {
            total += 1; /* space */
        }
    }
    char *buf = (char *)malloc(total + 1);
    if (!buf) {
        return NULL;
    }
    size_t pos = 0;
    for (int i = 1; i < argc; ++i) {
        const char *part = argv[i] ? argv[i] : "";
        size_t len = strlen(part);
        if (len > 0) {
            memcpy(buf + pos, part, len);
            pos += len;
        }
        if (i + 1 < argc) {
            buf[pos++] = ' ';
        }
    }
    buf[pos] = '\0';
    return buf;
}

/* GNU's: a failed write ends it with 1 and says so, except a reader that left while SIGPIPE has its
 * default action, where it is already dying of the signal. */
static int smallclueYesNoWriteFailed(int initial_status) {
    int err = errno;
    struct sigaction sa;
    if (!(err == EPIPE && sigaction(SIGPIPE, NULL, &sa) == 0 && sa.sa_handler == SIG_DFL)) {
        fprintf(stderr, "%s: standard output: %s\n", initial_status ? "no" : "yes", strerror(err));
    }
    return 1;
}

static int smallclueYesNoLoop(const char *text, int initial_status) {
    if (!text) {
        return initial_status;
    }
    size_t len = strlen(text);
    size_t buf_size = 64 * 1024;
    char *buffer = (char *)malloc(buf_size);
    if (!buffer) {
        return 1;
    }

    size_t filled = 0;
    while (filled + len + 1 <= buf_size) {
        memcpy(buffer + filled, text, len);
        buffer[filled + len] = '\n';
        filled += len + 1;
    }

    if (filled == 0) {
        /* Pattern too large for buffer, fall back to single line. */
        free(buffer);
        size_t line_len = len + 1;
        char *line = (char *)malloc(line_len + 1);
        if (!line) return 1;
        memcpy(line, text, len);
        line[len] = '\n';
        line[len + 1] = '\0';
        int status = initial_status;
        while (true) {
            if (smallclueShouldAbort(&status)) break;
            if (fwrite(line, 1, line_len, stdout) != line_len) {
                status = smallclueYesNoWriteFailed(initial_status);
                break;
            }
        }
        free(line);
        return status;
    }

    int status = initial_status;
    size_t iteration = 0;
    while (true) {
        if ((iteration++ & 127) == 0) {
            if (smallclueShouldAbort(&status)) {
                break;
            }
        }
        size_t total_written = 0;
        while (total_written < filled) {
            ssize_t n = write(STDOUT_FILENO, buffer + total_written, filled - total_written);
            if (n < 0) {
                if (errno == EINTR) continue;
                status = smallclueYesNoWriteFailed(initial_status);
                free(buffer);
                return status;
            }
            total_written += (size_t)n;
        }
    }
    free(buffer);
    return status;
}

static int smallclueYesCommand(int argc, char **argv) {
    smallclueClearPendingSignals();
    char *payload = smallclueYesNoPayload(argc, argv, "y");
    if (!payload) {
        return 1;
    }
    int status = smallclueYesNoLoop(payload, 0);
    free(payload);
    return status;
}

static int smallclueNoCommand(int argc, char **argv) {
    smallclueClearPendingSignals();
    char *payload = smallclueYesNoPayload(argc, argv, "n");
    if (!payload) {
        return 1;
    }
    int status = smallclueYesNoLoop(payload, 1);
    free(payload);
    return status;
}





static bool smallclueFormatBuildTimestamp(const char *programVersion, char *out, size_t out_len) {
    if (!out || out_len == 0) {
        return false;
    }
    out[0] = '\0';
    const char *p = programVersion;
    if (!p) {
        return false;
    }
    /* Expect YYYYMMDD.HHMM... */
    for (int i = 0; i < 8; ++i) {
        if (!isdigit((unsigned char)p[i])) {
            return false;
        }
    }
    if (p[8] != '.') {
        return false;
    }
    for (int i = 9; i < 13; ++i) {
        if (!isdigit((unsigned char)p[i])) {
            return false;
        }
    }
    int written = snprintf(out, out_len, "%c%c%c%c%c%c%c%c-%c%c:%c%c",
                           p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7],
                           p[9], p[10], p[11], p[12]);
    if (written < 0 || (size_t)written >= out_len) {
        out[0] = '\0';
        return false;
    }
    return true;
}

/* AOK-Workstation links its own copyBuildVersion(); a standalone smallclue has none.
 * A bare weak *declaration* leaves an undefined symbol that Mach-O refuses to
 * link, so carry a weak *definition* instead -- the shape src/integration.c
 * already uses for the runtime bridge. A strong definition wins at link time,
 * and weak definitions are never inlined, so the override still takes. */
__attribute__((weak))
char *copyBuildVersion(void) {
    return NULL;
}

static int smallclueVersionCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char *version = NULL;
#if defined(PSCAL_TARGET_IOS)
    extern char *pscalRuntimeCopyMarketingVersion(void) __attribute__((weak));
    if (pscalRuntimeCopyMarketingVersion) {
        version = pscalRuntimeCopyMarketingVersion();
    }
#endif
#ifdef PROGRAM_VERSION
    const char *fallback = PROGRAM_VERSION;
#else
    const char *fallback = NULL;
#endif
    if (!version && fallback) {
        version = gnuStrdup(fallback);
    }
    // AOK-Workstation compiles this in and has no PROGRAM_VERSION, so `version` had
    // nothing to report and said "unknown". Its own build string is the right
    // answer -- the same one /AOK/VERSION and `uname -v` give, so the three
    // agree -- and it is already malloc'd, which is what the free() below
    // wants. Weak, so a standalone smallclue still links without it.
    if (!version) {
        version = copyBuildVersion();
    }
    if (!version) {
        printf("version: unknown\n");
        return 1;
    }
    const char *programVersion = pscal_program_version_string();
    char buildStamp[32];
    if (smallclueFormatBuildTimestamp(programVersion, buildStamp, sizeof(buildStamp))) {
        printf("version: %s (%s)\n", version, buildStamp);
    } else {
        printf("version: %s\n", version);
    }
#if defined(PSCAL_HAS_LIBGIT2)
    int lg2_major = 0;
    int lg2_minor = 0;
    int lg2_rev = 0;
    git_libgit2_version(&lg2_major, &lg2_minor, &lg2_rev);
    printf("libgit2: %d.%d.%d\n", lg2_major, lg2_minor, lg2_rev);
#endif
    free(version);
    return 0;
}

typedef struct {
    const char *name;
    const char *filename;
} SmallclueLicense;

static const SmallclueLicense kSmallclueLicenses[] = {
    {"PSCAL", "pscal_LICENSE.txt"},
    {"libgit2", "libgit2_LICENSE.txt"},
    {"OpenSSH", "openssh_LICENSE.txt"},
    {"curl", "curl_LICENSE.txt"},
    {"OpenSSL", "openssl_LICENSE.txt"},
    {"SDL2", "sdl_LICENSE.txt"},
    {"Micro editor", "micro_LICENSE.txt"},
    {"Nextvi", "nextvi_LICENSE.txt"},
    {"yyjson", "yyjson_LICENSE.txt"},
    {"hterm", "hterm_LICENSE.txt"},
    {"openrsync", "openrsync_LICENSE.txt"},
    {"FreeType", "freetype_LICENSE.txt"},
    {"Roboto fonts", "roboto_LICENSE.txt"},
};

static size_t smallclueLicensesCount(void) {
    return sizeof(kSmallclueLicenses) / sizeof(kSmallclueLicenses[0]);
}

static bool smallclueLicensesResolvePath(const char *filename, char *out, size_t out_size) {
    if (!filename || !out || out_size == 0) {
        return false;
    }
    struct stat st;
    const char *docs_root = getenv("PSCALI_DOCS_ROOT");
    if (docs_root && *docs_root) {
        char docs_dir[PATH_MAX];
        if (smallclueBuildPath(docs_dir, sizeof(docs_dir), docs_root, "Licenses") == 0 &&
            smallclueBuildPath(out, out_size, docs_dir, filename) == 0 &&
            stat(out, &st) == 0 && S_ISREG(st.st_mode)) {
            return true;
        }
    }
    const char *home = getenv("HOME");
    if (home && *home) {
        char docs_dir[PATH_MAX];
        if (smallclueBuildPath(docs_dir, sizeof(docs_dir), home, "Docs") == 0 &&
            smallclueBuildPath(docs_dir, sizeof(docs_dir), docs_dir, "Licenses") == 0 &&
            smallclueBuildPath(out, out_size, docs_dir, filename) == 0 &&
            stat(out, &st) == 0 && S_ISREG(st.st_mode)) {
            return true;
        }
    }
    if (smallclueBuildPath(out, out_size, "/home/Docs/Licenses", filename) == 0 &&
        stat(out, &st) == 0 && S_ISREG(st.st_mode)) {
        return true;
    }
    /* A Linux system's place for them, where the PSCAL rootfs installs them. */
    if (smallclueBuildPath(out, out_size, "/usr/share/licenses/smallclue", filename) == 0 &&
        stat(out, &st) == 0 && S_ISREG(st.st_mode)) {
        return true;
    }
    return false;
}

/* The entries whose file is installed here. The app ships every one; a Linux
 * system has only what it was built with (no SDL2 or hterm in a rootfs), and a
 * menu of entries that all say "not found" is not a list of licences. */
static _Thread_local size_t gSmallclueLicensesShown[sizeof(kSmallclueLicenses) / sizeof(kSmallclueLicenses[0])];
static _Thread_local size_t gSmallclueLicensesShownCount = 0;

static void smallclueLicensesCollect(void) {
    gSmallclueLicensesShownCount = 0;
    char resolved[PATH_MAX];
    for (size_t i = 0; i < smallclueLicensesCount(); ++i) {
        if (smallclueLicensesResolvePath(kSmallclueLicenses[i].filename, resolved, sizeof(resolved))) {
            gSmallclueLicensesShown[gSmallclueLicensesShownCount++] = i;
        }
    }
}

static void smallclueLicensesRenderMenu(size_t selected, bool *first_frame) {
    smallclueMenuStartFrameTo(stdout, first_frame);
    printf("PSCAL & Third-Party Licenses\n");
    printf("Use arrows to navigate, Enter to view, q to quit.\n\n");
    for (size_t i = 0; i < gSmallclueLicensesShownCount; ++i) {
        const char *marker = (i == selected) ? ">" : " ";
        printf("%s %s\n", marker, kSmallclueLicenses[gSmallclueLicensesShown[i]].name);
    }
    fflush(stdout);
}

static int smallclueLicensesCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    pager_control_fd_reset();
    smallclueLicensesCollect();
    size_t total = gSmallclueLicensesShownCount;
    if (total == 0) {
        fprintf(stderr, "licenses: no licence files are installed\n");
        return 1;
    }
    size_t selected = 0;
    bool running = true;
    bool first_frame = true;
#if defined(PSCAL_TARGET_IOS)
    bool prev_session_queue = pager_session_queue_enabled;
    pager_session_queue_enabled = true;
#endif
    while (running) {
        smallclueLicensesRenderMenu(selected, &first_frame);
        int key = pager_read_key();
        switch (key) {
            case PAGER_KEY_ARROW_UP:
                selected = (selected == 0) ? (total - 1) : (selected - 1);
                break;
            case PAGER_KEY_ARROW_DOWN:
                selected = (selected + 1) % total;
                break;
            case '\r':
            case '\n': {
                const SmallclueLicense *entry = &kSmallclueLicenses[gSmallclueLicensesShown[selected]];
                char resolved[PATH_MAX];
                if (!smallclueLicensesResolvePath(entry->filename, resolved, sizeof(resolved))) {
                    smallclueLicensesRenderMenu(selected, &first_frame);
                    fprintf(stdout, "\nlicenses: %s: not found\n", entry->filename);
                    fprintf(stdout, "Press any key to continue.");
                    fflush(stdout);
                    (void)pager_read_key();
                    break;
                }
                (void)smallclueMarkdownDisplayPath(resolved);
                break;
            }
            case 'q':
            case 'Q':
            case 0x1b:
                running = false;
                break;
            default:
                break;
        }
    }
    if (isatty(STDOUT_FILENO)) {
        printf("\033[2J\033[H");
        fflush(stdout);
    }
    pager_control_fd_reset();
#if defined(PSCAL_TARGET_IOS)
    pager_session_queue_enabled = prev_session_queue;
#endif
    smallclueEmitTerminalSane();
    return 0;
}

static int smallclueHelpCommand(int argc, char **argv) {
    int status = 0;
    char *buffer = NULL;
    size_t buflen = 0;
    bool interactive_out = pscalRuntimeStdoutIsInteractive();
    /* Two questions, and only one of them is about colour. interactive_out
     * decides whether to page; colour decides whether to paint. NO_COLOR must
     * not cost the reader the pager. Both are answered about stdout before the
     * memstream exists, because open_memstream has no fd for isatty to ask. */
    bool colour_out = smallclueColourWanted();

    FILE *mem = open_memstream(&buffer, &buflen);
    if (!mem) {
        fprintf(stderr, "smallclue-help: unable to allocate buffer\n");
        return 1;
    }

    if (argc <= 1) {
        smallcluePrintAppletList(mem, "Available smallclue applets:", colour_out);
    } else {
        for (int i = 1; i < argc; ++i) {
            const char *target = argv[i];
            const SmallclueApplet *applet = smallclueFindApplet(target);
            if (!applet) {
                fprintf(mem, "smallclue-help: '%s' not found\n", target);
                status = 1;
                continue;
            }
            const char *usage = smallclueLookupAppletUsage(applet->name);
            fprintf(mem, "%s - %s\n", applet->name, applet->description ? applet->description : "");
            if (usage) {
                fprintf(mem, "Usage:\n%s\n", usage);
            } else {
                fprintf(mem, "(No detailed help available for this applet)\n\n");
            }
        }
    }
    fflush(mem);
    fclose(mem);

    if (!buffer) {
        return status;
    }

    if (interactive_out) {
        FILE *r = fmemopen(buffer, buflen, "r");
        if (!r) {
            interactive_out = false;
        } else {
            int rows = 0;
            int cols = 0;
            smallclueGetTerminalSize(&rows, &cols);
            if (rows <= 0) {
                rows = INT_MAX;
            }
            int line_count = 0;
            for (char *p = buffer; *p; ++p) {
                if (*p == '\n') line_count++;
            }
            if (line_count >= rows) {
                pager_file("smallclue-help", "(internal)", NULL, r, 0);
            } else {
                // Print directly if it fits on one screen
                fwrite(buffer, 1, buflen, stdout);
            }
            fclose(r);
        }
    } else {
        fwrite(buffer, 1, buflen, stdout);
    }
    free(buffer);
    return status;
}

#if defined(SMALLCLUE_WITH_EXSH)
static int smallclueShCommand(int argc, char **argv) {
    return exsh_main(argc, argv);
}
#elif defined(SMALLCLUE_WITH_SH)
/* smallclue's native POSIX shell (src/shell/). */
extern int shMain(int argc, char **argv);
static int smallclueNativeShCommand(int argc, char **argv) {
    return shMain(argc, argv);
}
#endif

#if defined(__APPLE__)
static bool smallclueUnameCopySysctl(const char *name, char *buffer, size_t buffer_len) {
    if (!name || !buffer || buffer_len == 0) {
        return false;
    }
    size_t len = buffer_len;
    if (sysctlbyname(name, buffer, &len, NULL, 0) != 0 || len == 0) {
        buffer[0] = '\0';
        return false;
    }
    buffer[buffer_len - 1] = '\0';
    return buffer[0] != '\0';
}

static const char *smallclueUnameMachine(char *buffer, size_t buffer_len) {
    const char *sim = getenv("SIMULATOR_MODEL_IDENTIFIER");
    if (sim && *sim) {
        snprintf(buffer, buffer_len, "%s", sim);
        return buffer;
    }
    if (smallclueUnameCopySysctl("hw.machine", buffer, buffer_len)) {
        return buffer;
    }
    return NULL;
}
#endif

#if defined(PSCAL_TARGET_IOS)
static const char *smallclueUnameIOSName(const char *machine) {
    if (machine) {
        if (strncmp(machine, "iPad", 4) == 0) {
            return "iPadOS_PSCAL";
        }
        if (strncmp(machine, "iPhone", 6) == 0 || strncmp(machine, "iPod", 4) == 0) {
            return "iOS_PSCAL";
        }
    }
    return "iOS_PSCAL";
}
#endif

static int smallclueUnameCommand(int argc, char **argv) {
    bool show_sysname = false;
    bool show_nodename = false;
    bool show_release = false;
    bool show_version = false;
    bool show_machine = false;
    bool show_processor = false;
    bool show_platform = false;
    bool show_os = false;
    bool show_all = false;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "asnrvmpio")) != -1) {
        switch (opt) {
            case 'a':
                show_all = true;
                break;
            case 's':
                show_sysname = true;
                break;
            case 'n':
                show_nodename = true;
                break;
            case 'r':
                show_release = true;
                break;
            case 'v':
                show_version = true;
                break;
            case 'm':
                show_machine = true;
                break;
            case 'p':
                show_processor = true;
                break;
            case 'i':
                show_platform = true;
                break;
            case 'o':
                show_os = true;
                break;
            default:
                fputs("usage: uname [-asnrvmpio]\n", stderr);
                return 1;
        }
    }

    if (!show_sysname && !show_nodename && !show_release &&
        !show_version && !show_machine && !show_processor &&
        !show_platform && !show_os) {
        show_sysname = true;
    }
    if (show_all) {
        show_sysname = true;
        show_nodename = true;
        show_release = true;
        show_version = true;
        show_machine = true;
    }

    struct utsname info;
    if (uname(&info) != 0) {
        fprintf(stderr, "uname: %s\n", strerror(errno));
        return 1;
    }

    const char *sysname = info.sysname;
    const char *nodename = info.nodename;
    const char *release = info.release;
    const char *version = info.version;
    const char *machine = info.machine;
    const char *processor = info.machine;
    const char *platform = "unknown";
#if defined(SMALLCLUE_UNAME_FROM_KERNEL)
    /* Hosted in a system whose uname() already describes it (AOK-Workstation: the
     * guest kernel, through the native-program shim). Report that, as
     * coreutils does on Linux -- -m is the guest's architecture, which is
     * what a script asks it for, never the host device's model (#622). */
    processor = "unknown";
    if (show_all)
        show_os = true;
#else
#if defined(__APPLE__)
    char machine_buf[64];
    if (smallclueUnameMachine(machine_buf, sizeof(machine_buf))) {
        machine = machine_buf;
        processor = machine_buf;
    }
#endif
#if defined(PSCAL_TARGET_IOS)
    const char *ios_name = smallclueUnameIOSName(machine);
    if (ios_name) {
        sysname = ios_name;
    }
#if defined(__APPLE__)
    char product_version[64];
    if (smallclueUnameCopySysctl("kern.osproductversion",
                                 product_version,
                                 sizeof(product_version))) {
        release = product_version;
    }
#endif
#endif
#endif /* SMALLCLUE_UNAME_FROM_KERNEL */
    const char *os = (sysname && !strcmp(sysname, "Linux")) ? "GNU/Linux" : sysname;
#if defined(SMALLCLUE_UNAME_FROM_KERNEL)
    /* The operating system is the kernel plus the userland around it, and
     * the userland is whoever's C library the root has: "GNU/Linux" where
     * glibc's loader is (Devuan, Arch -- what their own uname says), "Linux"
     * where musl's is (Alpine, as busybox says), and "AOK/Linux" where there
     * is neither: AOK-Workstation's native mode, whose userland is AOK-Workstation's own
     * programs. It used to be GNU/Linux for everything without a musl
     * loader, which named a root with no GNU in it after GNU. */
    if (sysname && !strcmp(sysname, "Linux")) {
        static const char *const glibc_loaders[] = {
            "/lib/ld-linux-aarch64.so.1", "/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux.so.2", "/lib/ld-linux-riscv64-lp64d.so.1",
            "/lib/ld-linux-armhf.so.3", "/lib64/ld-linux-aarch64.so.1",
        };
        static const char *const musl_loaders[] = {
            "/lib/ld-musl-aarch64.so.1", "/lib/ld-musl-x86_64.so.1", "/lib/ld-musl-i386.so.1",
            "/lib/ld-musl-riscv64.so.1", "/lib/ld-musl-armhf.so.1",
        };
        os = "AOK/Linux";
        for (size_t i = 0; i < sizeof(musl_loaders) / sizeof(musl_loaders[0]); i++) {
            if (access(musl_loaders[i], F_OK) == 0) {
                os = "Linux";
                break;
            }
        }
        for (size_t i = 0; i < sizeof(glibc_loaders) / sizeof(glibc_loaders[0]); i++) {
            if (access(glibc_loaders[i], F_OK) == 0) {
                os = "GNU/Linux";
                break;
            }
        }
    }
#endif

    bool first = true;
    if (show_sysname) {
        fputs(sysname && *sysname ? sysname : "unknown", stdout);
        first = false;
    }
    if (show_nodename) {
        if (!first) {
            putchar(' ');
        }
        fputs(nodename && *nodename ? nodename : "unknown", stdout);
        first = false;
    }
    if (show_release) {
        if (!first) {
            putchar(' ');
        }
        fputs(release && *release ? release : "unknown", stdout);
        first = false;
    }
    if (show_version) {
        if (!first) {
            putchar(' ');
        }
        fputs(version && *version ? version : "unknown", stdout);
        first = false;
    }
    if (show_machine) {
        if (!first) {
            putchar(' ');
        }
        fputs(machine && *machine ? machine : "unknown", stdout);
        first = false;
    }
    /* -a leaves out what is unknown, as coreutils does. */
    if (show_processor && !(show_all && processor && !strcmp(processor, "unknown"))) {
        if (!first) {
            putchar(' ');
        }
        fputs(processor && *processor ? processor : "unknown", stdout);
        first = false;
    }
    if (show_platform && !show_all) {
        if (!first) {
            putchar(' ');
        }
        fputs(platform, stdout);
        first = false;
    }
    if (show_os) {
        if (!first) {
            putchar(' ');
        }
        fputs(os && *os ? os : "unknown", stdout);
    }
    putchar('\n');
    return 0;
}

static int64_t smallclueSystemUptimeSeconds(void) {
#if defined(__APPLE__)
    struct timeval boottv;
    size_t len = sizeof(boottv);
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    if (sysctl(mib, 2, &boottv, &len, NULL, 0) == 0 && boottv.tv_sec > 0) {
        struct timeval now;
        gettimeofday(&now, NULL);
        time_t secs = now.tv_sec - boottv.tv_sec;
        if (secs < 0) {
            secs = 0;
        }
        return (int64_t)secs;
    }
#endif
    uint64_t now_ns = smallclueNowMonoNs();
    if (now_ns > 0) {
        return (int64_t)(now_ns / 1000000000ull);
    }
    return -1;
}

static int64_t smallclueAppUptimeSeconds(void) {
    uint64_t start_ns = gSmallclueProcessStartMonoNs;
    if (start_ns == 0) {
        start_ns = smallclueNowMonoNs();
        gSmallclueProcessStartMonoNs = start_ns;
    }
    uint64_t now_ns = smallclueNowMonoNs();
    if (now_ns < start_ns) {
        return 0;
    }
    return (int64_t)((now_ns - start_ns) / 1000000000ull);
}

/* The guest's /var/run/utmp is LINUX's layout, and a native program is Darwin
   code -- <utmpx.h> here would parse it with the wrong struct and produce
   nonsense. utmp_rec.c reads it by offset, in the record size the guest's
   glibc uses: 384 bytes on x86, 400 on aarch64 and riscv64. (This read 384
   everywhere, which on an arm64 root miscounted from the second record on.)
   Returns -1 when there is no utmp to read, which is different from "nobody is
   logged in" and is printed differently. */
static int smallclueUtmpUserCount(void) {
    static const char *paths[] = { SMALLCLUE_UTMP_PATH, "/run/utmp", NULL };
    for (int i = 0; paths[i]; i++) {
        SmallclueUtmp *recs = NULL;
        int n = smallclueUtmpReadAll(paths[i], &recs);
        if (n < 0) continue;
        int users = 0;
        for (int k = 0; k < n; k++) {
            if (recs[k].type == SMALLCLUE_UT_USER_PROCESS && recs[k].user[0] != '\0')
                users++;
        }
        free(recs);
        return users;
    }
    return -1;
}

/* Whatever the guest's kernel reports, which under AOK is the emulator's own
   figures rather than the device's. Returns false when /proc is not mounted. */
static bool smallclueReadLoadavg(double out[3]) {
    FILE *fp = fopen("/proc/loadavg", "r");
    if (!fp) return false;
    int n = fscanf(fp, "%lf %lf %lf", &out[0], &out[1], &out[2]);
    fclose(fp);
    return n == 3;
}

static int smallclueUptimeCommand(int argc, char **argv) {
    bool show_system = false;
    bool terse = false;
    int opt;
    optind = 1;
    while ((opt = getopt(argc, argv, "sp")) != -1) {
        switch (opt) {
            case 's':
                show_system = true;
                break;
            case 'p':
                terse = true;
                break;
            default:
                fprintf(stderr, "usage: uptime [-s] [-p]\n");
                return 1;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "usage: uptime [-s] [-p]\n");
        return 1;
    }

    int64_t seconds = show_system ? smallclueSystemUptimeSeconds() : smallclueAppUptimeSeconds();
    if (seconds < 0) {
        fprintf(stderr, "uptime: unavailable\n");
        return 1;
    }
    int days = (int)(seconds / 86400);
    int64_t rem = seconds % 86400;
    int hours = (int)(rem / 3600);
    int minutes = (int)((rem % 3600) / 60);

    if (terse) {   /* -p: "up 4 hours, 32 minutes", as procps prints it */
        printf("up");
        if (days)    printf(" %d day%s,", days, days == 1 ? "" : "s");
        if (hours)   printf(" %d hour%s,", hours, hours == 1 ? "" : "s");
        printf(" %d minute%s\n", minutes, minutes == 1 ? "" : "s");
        return 0;
    }

    /* procps' one-line form, field for field:
         01:38:50 up  4:32,  2 users,  load average: 4.48, 3.29, 1.64
       Under an hour it says "up 5 min" rather than "0:05". */
    char now[16] = "";
    time_t t = time(NULL);
    struct tm tmv;
    if (localtime_r(&t, &tmv))
        strftime(now, sizeof(now), "%H:%M:%S", &tmv);
    printf(" %s up ", now);
    if (days)
        printf("%d day%s, %2d:%02d", days, days == 1 ? "" : "s", hours, minutes);
    else if (hours)
        printf(" %2d:%02d", hours, minutes);
    else
        printf(" %d min", minutes);

    int users = smallclueUtmpUserCount();
    if (users >= 0)
        printf(",  %d user%s", users, users == 1 ? "" : "s");

    double load[3];
    if (smallclueReadLoadavg(load))
        printf(",  load average: %.2f, %.2f, %.2f", load[0], load[1], load[2]);
    printf("\n");
    return 0;
}

static double smallclueTimevalDiffSeconds(const struct timeval *end, const struct timeval *start) {
    if (!end || !start) {
        return 0.0;
    }
    double seconds = (double)(end->tv_sec - start->tv_sec);
    seconds += ((double)(end->tv_usec - start->tv_usec) / 1000000.0);
    if (seconds < 0.0) {
        return 0.0;
    }
    return seconds;
}

static void smallclueTimePrintMetric(const char *label, double seconds) {
    if (!label) {
        return;
    }
    if (seconds < 0.0) {
        seconds = 0.0;
    }
    long minutes = (long)(seconds / 60.0);
    double remainder = seconds - ((double)minutes * 60.0);
    if (remainder < 0.0) {
        remainder = 0.0;
    }
    printf("%s\t%ldm%.3fs\n", label, minutes, remainder);
}

/* Starts a program and waits for it. Returns its status, or says in `who`'s name why `name` didn't start.
 *
 * smallclueSpawnSimple rather than a fork: where all of this is one process, the app and AOK-Workstation, a program is a
 * task of its own. */
static int smallclueRunProgram(const char *who, const char *name, char **argv) {
    pid_t pid = smallclueSpawnSimple(argv[0], argv, 1);
    if (pid < 0) {
        int err = errno;
        fprintf(stderr, "%s: %s: %s\n", who, name, err == ENOENT ? "command not found" : strerror(err));
        return err == ENOENT ? 127 : 126;
    }
    int wait_status = 0;
    while (waitpid(pid, &wait_status, 0) < 0) {
        if (errno != EINTR) {
            fprintf(stderr, "%s: %s: %s\n", who, name, strerror(errno));
            return 126;
        }
    }
    return WIFSIGNALED(wait_status) ? 128 + gnuSignalNumber(WTERMSIG(wait_status)) : WEXITSTATUS(wait_status);
}

static int smallclueTimeRunCommand(int argc, char **argv) {
    if (argc <= 0 || !argv || !argv[0] || argv[0][0] == '\0') {
        return 127;
    }

    const SmallclueApplet *applet = smallclueFindApplet(argv[0]);
    if (applet) {
        return smallclueDispatchApplet(applet, argc, argv);
    }

    return smallclueRunProgram("time", argv[0], argv);
}

static int smallclueTimeCommand(int argc, char **argv) {
    if (argc < 2 || !argv[1] || argv[1][0] == '\0') {
        fprintf(stderr, "usage: time command [args...]\n");
        return 1;
    }

    struct timespec start_real = {0};
    struct timespec end_real = {0};
    struct rusage start_usage = {0};
    struct rusage end_usage = {0};
    bool have_real = (clock_gettime(CLOCK_MONOTONIC, &start_real) == 0);
    bool have_usage = (getrusage(RUSAGE_SELF, &start_usage) == 0);

    int status = smallclueTimeRunCommand(argc - 1, &argv[1]);

    if (have_real) {
        have_real = (clock_gettime(CLOCK_MONOTONIC, &end_real) == 0);
    }
    if (have_usage) {
        have_usage = (getrusage(RUSAGE_SELF, &end_usage) == 0);
    }

    double real_seconds = 0.0;
    if (have_real) {
        real_seconds = (double)(end_real.tv_sec - start_real.tv_sec);
        real_seconds += ((double)(end_real.tv_nsec - start_real.tv_nsec) / 1000000000.0);
        if (real_seconds < 0.0) {
            real_seconds = 0.0;
        }
    }
    double user_seconds = have_usage ? smallclueTimevalDiffSeconds(&end_usage.ru_utime, &start_usage.ru_utime) : 0.0;
    double sys_seconds = have_usage ? smallclueTimevalDiffSeconds(&end_usage.ru_stime, &start_usage.ru_stime) : 0.0;

    smallclueTimePrintMetric("real", real_seconds);
    smallclueTimePrintMetric("user", user_seconds);
    smallclueTimePrintMetric("sys", sys_seconds);
    return status;
}

#if defined(PSCAL_TARGET_IOS)
/* A script, a front end or a line for the shell. */
static int smallclueWatchRunExternalCommand(char **argv, char *line) {
    char *const name = argv[0];
    char beside[PATH_MAX];
    char *for_shell[] = { "sh", "-c", line, NULL };
    char **run = argv;
    if (!smallclueAppCanRun(name)) {
        /* `watch build.sh` finds the script in the current folder too. */
        if (!strchr(name, '/') && (size_t)snprintf(beside, sizeof(beside), "./%s", name) < sizeof(beside) &&
            smallclueAppCanRun(beside)) {
            argv[0] = beside;
        } else {
            run = for_shell;
        }
    }
    int status = smallclueRunProgram("watch", name, run);
    argv[0] = name;
    return status;
}

static int smallclueWatchRunCommand(int argc, char **argv, char *line) {
    if (argc <= 0 || !argv || !argv[0] || argv[0][0] == '\0') {
        return 127;
    }
    const SmallclueApplet *applet = smallclueFindApplet(argv[0]);
    if (!applet) {
        return smallclueWatchRunExternalCommand(argv, line);
    }
    const char *dbg = getenv("SMALLCLUE_DEBUG");
    char label[96] = {0};
    size_t used = 0;
    for (int i = 0; i < argc && used + 1 < sizeof(label); ++i) {
        const char *part = argv[i] ? argv[i] : "";
        size_t len = strlen(part);
        if (used + len + 1 >= sizeof(label)) {
            len = sizeof(label) - used - 1;
        }
        memcpy(label + used, part, len);
        used += len;
        if (used + 1 < sizeof(label) && i + 1 < argc) {
            label[used++] = ' ';
        }
    }
    label[used] = '\0';

    VProc *active_vp = vprocCurrent();
    int shell_pid = vprocGetShellSelfPid();
    bool force_new_vproc = !(active_vp && vprocPid(active_vp) > 0 && vprocPid(active_vp) != shell_pid);
    VProcCommandScope scope;
    bool scoped = vprocCommandScopeBegin(&scope,
                                         label[0] ? label : argv[0],
                                         force_new_vproc,
                                         false);
    int status = smallclueDispatchApplet(applet, argc, argv);
    if (scoped) {
        vprocCommandScopeEnd(&scope, status);
        if (dbg && *dbg) {
            fprintf(stderr, "[smallclue] vproc end pid=%d status=%d\n", scope.pid, status);
        }
    }
    return status;
}
#endif

static int smallclueWatchCommand(int argc, char **argv) {
    smallclueResetGetopt();
    smallclueClearPendingSignals();
    double interval = 2.0;
    int max_iterations = -1;
    int idx = 1;
    while (idx < argc) {
        const char *arg = argv[idx];
        if (!arg || arg[0] != '-') {
            break;
        }
        if (strcmp(arg, "--") == 0) {
            idx++;
            break;
        }
        if (strcmp(arg, "-n") == 0) {
            if (idx + 1 >= argc) {
                fprintf(stderr, "watch: option requires an argument -- n\n");
                return 1;
            }
            char *endptr = NULL;
            interval = strtod(argv[idx + 1], &endptr);
            if (!endptr || *endptr != '\0' || interval <= 0.0) {
                fprintf(stderr, "watch: invalid interval '%s'\n", argv[idx + 1]);
                return 1;
            }
            idx += 2;
            continue;
        }
        if (strcmp(arg, "-c") == 0 || strcmp(arg, "--count") == 0) {
            if (idx + 1 >= argc) {
                fprintf(stderr, "watch: option requires an argument -- count\n");
                return 1;
            }
            char *endptr = NULL;
            long count = strtol(argv[idx + 1], &endptr, 10);
            if (!endptr || *endptr != '\0' || count <= 0 || count > INT_MAX) {
                fprintf(stderr, "watch: invalid count '%s'\n", argv[idx + 1]);
                return 1;
            }
            max_iterations = (int)count;
            idx += 2;
            continue;
        }
        fprintf(stderr, "watch: unsupported option '%s'\n", arg);
        return 1;
    }

    int cmd_argc = argc - idx;
    if (cmd_argc < 1) {
        fprintf(stderr, "watch: command required\n");
        return 1;
    }
    char *cmdline = NULL;
    size_t cmdlen = 0;
    for (int i = idx; i < argc; ++i) {
        size_t part = strlen(argv[i]);
        char *next = (char *)realloc(cmdline, cmdlen + part + 2);
        if (!next) {
            free(cmdline);
            fprintf(stderr, "watch: out of memory\n");
            return 1;
        }
        cmdline = next;
        memcpy(cmdline + cmdlen, argv[i], part);
        cmdlen += part;
        cmdline[cmdlen++] = (i + 1 < argc) ? ' ' : '\0';
    }
#if defined(PSCAL_TARGET_IOS)
    /* Do not overwrite this process label with the watched command. The header
     * already displays the command line, and keeping the label stable ensures
     * vproc listings show both `watch` and the command it runs as distinct
     * synthetic tasks. */
#endif

    int status = 0;
    int iterations = 0;
    while (1) {
        int abort_status = 0;
        if (smallclueShouldAbort(&abort_status)) {
            status = abort_status;
            break;
        }
        /* Match the clear behavior of the standalone `clear` applet: clear
         * scrollback, home cursor, then clear the visible viewport. Clearing is
         * how watch works, not decoration, so it still asks only about the tty
         * -- and the leading newline belongs to that question, standing in for
         * the clear when there was none. The banner's reverse video is the only
         * decoration here, and it is the only thing gated on colour. */
        const bool cleared = isatty(STDOUT_FILENO) != 0;
        if (cleared) {
            fputs("\x1b[3J\x1b[H\x1b[2J", stdout);
        }
        if (smallclueColourWanted()) {
            fputs("\033[7m", stdout);
            int raw_len = printf("Every %.2fs: %s", interval, cmdline ? cmdline : argv[idx]);
            int cols = pscalRuntimeDetectWindowCols();
            if (cols <= 0) cols = 80;
            int pad = cols - raw_len;
            if (pad < 0) pad = 0;
            if (pad > 0) printf("%*s", pad, "");
            fputs("\033[0m\n\n", stdout);
        } else {
            printf("%sEvery %.2fs: %s\n\n", cleared ? "" : "\n", interval,
                   cmdline ? cmdline : argv[idx]);
        }
        fflush(stdout);
#if defined(PSCAL_TARGET_IOS)
        status = smallclueWatchRunCommand(cmd_argc, &argv[idx], cmdline ? cmdline : argv[idx]);
#else
        int sys_rc = system(cmdline ? cmdline : argv[idx]);
        if (sys_rc == -1) {
            status = 127;
        } else if (WIFEXITED(sys_rc)) {
            status = WEXITSTATUS(sys_rc);
        } else if (WIFSIGNALED(sys_rc)) {
            status = 128 + gnuSignalNumber(WTERMSIG(sys_rc));
        } else {
            status = 1;
        }
#endif
        fflush(stdout);
        if (status >= 128 && status < 128 + NSIG) {
            int sig = gnuSignalFromNumber(status - 128);
            if (sig == SIGINT || sig == SIGTSTP || sig == SIGSTOP ||
                sig == SIGTTIN || sig == SIGTTOU) {
                goto watch_done;
            }
        }
        if (smallclueShouldAbort(&abort_status)) {
            status = abort_status;
            goto watch_done;
        }
        if (max_iterations > 0) {
            iterations++;
            if (iterations >= max_iterations) {
                break;
            }
        }
        struct timespec ts;
        ts.tv_sec = (time_t)interval;
        ts.tv_nsec = (long)((interval - (double)ts.tv_sec) * 1e9);
        if (ts.tv_nsec < 0) {
            ts.tv_nsec = 0;
        }
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        if (smallclueShouldAbort(&abort_status)) {
            status = abort_status;
            goto watch_done;
        }
        continue;
    }
}

watch_done:
    free(cmdline);
#if defined(PSCAL_TARGET_IOS)
    /* label unchanged */
#endif
    return status;
}

static int smallclueSleepCommand(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: sleep seconds\n");
        return 1;
    }
    errno = 0;
    char *end = NULL;
    double seconds = strtod(argv[1], &end);
    if (errno != 0 || !end || *end != '\0' || seconds < 0) {
        fprintf(stderr, "sleep: invalid time interval '%s'\n", argv[1]);
        return 1;
    }
    struct timespec req;
    req.tv_sec = (time_t)seconds;
    req.tv_nsec = (long)((seconds - (double)req.tv_sec) * 1e9);
    if (req.tv_nsec < 0) {
        req.tv_nsec = 0;
    }
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        while (nanosleep(&req, &req) == -1 && errno == EINTR) {
            int abort_status = 0;
            if (smallclueShouldAbort(&abort_status)) {
                return abort_status;
            }
        }
        return 0;
    }
    struct timespec deadline = start;
    deadline.tv_sec += req.tv_sec;
    deadline.tv_nsec += req.tv_nsec;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    while (true) {
        int abort_status = 0;
        if (smallclueShouldAbort(&abort_status)) {
            return abort_status;
        }
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            break;
        }
        if (now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
            break;
        }
        double remaining = (double)(deadline.tv_sec - now.tv_sec) +
                           ((double)(deadline.tv_nsec - now.tv_nsec) / 1e9);
        if (remaining < 0.0) {
            break;
        }
        double slice = remaining > 0.1 ? 0.1 : remaining;
        struct timespec chunk;
        chunk.tv_sec = (time_t)slice;
        chunk.tv_nsec = (long)((slice - (double)chunk.tv_sec) * 1e9);
        if (chunk.tv_nsec < 0) {
            chunk.tv_nsec = 0;
        }
        (void)nanosleep(&chunk, NULL);
    }
    return 0;
}

static char *smallclueBasenameOne(const char *input, const char *suffix) {
    char *path = strdup(input);
    if (!path) return NULL;
    char *base = basename(path);
    char *result = strdup(base ? base : "");
    free(path);
    if (!result) return NULL;
    if (suffix && *suffix) {
        size_t blen = strlen(result);
        size_t slen = strlen(suffix);
        /* GNU basename: only strip if it wouldn't leave an empty result. */
        if (blen > slen && strcmp(result + blen - slen, suffix) == 0) {
            result[blen - slen] = '\0';
        }
    }
    return result;
}

static int smallclueBasenameCommand(int argc, char **argv) {
    bool multiple = false;
    const char *suffix = NULL;
    bool nul_terminate = false;
    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (strcmp(arg, "-a") == 0 || strcmp(arg, "--multiple") == 0) {
            multiple = true;
        } else if (strcmp(arg, "-s") == 0 || strcmp(arg, "--suffix") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "basename: option '%s' requires an argument\n", arg);
                return 1;
            }
            suffix = argv[++argi];
            multiple = true;
        } else if (strncmp(arg, "--suffix=", 9) == 0) {
            suffix = arg + 9;
            multiple = true;
        } else if (strcmp(arg, "-z") == 0 || strcmp(arg, "--zero") == 0) {
            nul_terminate = true;
        } else if (arg[0] == '-' && arg[1] != '\0') {
            fprintf(stderr, "basename: unsupported option '%s'\n", arg);
            return 1;
        } else {
            break;
        }
    }
    if (argi >= argc) {
        fprintf(stderr, "basename: missing operand\n");
        return 1;
    }

    if (!multiple) {
        const char *name = argv[argi++];
        const char *singleSuffix = suffix;
        if (argi < argc) {
            singleSuffix = argv[argi++];
        }
        if (argi < argc) {
            fprintf(stderr, "basename: extra operand '%s'\n", argv[argi]);
            return 1;
        }
        char *result = smallclueBasenameOne(name, singleSuffix);
        if (!result) {
            perror("basename");
            return 1;
        }
        fputs(result, stdout);
        putchar(nul_terminate ? '\0' : '\n');
        free(result);
        return 0;
    }

    for (; argi < argc; ++argi) {
        char *result = smallclueBasenameOne(argv[argi], suffix);
        if (!result) {
            perror("basename");
            return 1;
        }
        fputs(result, stdout);
        putchar(nul_terminate ? '\0' : '\n');
        free(result);
    }
    return 0;
}

static int smallclueDirnameCommand(int argc, char **argv) {
    bool nul_terminate = false;
    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (strcmp(arg, "-z") == 0 || strcmp(arg, "--zero") == 0) {
            nul_terminate = true;
        } else if (arg[0] == '-' && arg[1] != '\0') {
            fprintf(stderr, "dirname: unsupported option '%s'\n", arg);
            return 1;
        } else {
            break;
        }
    }
    if (argi >= argc) {
        fprintf(stderr, "dirname: missing operand\n");
        return 1;
    }
    for (; argi < argc; ++argi) {
        char *path = strdup(argv[argi]);
        if (!path) {
            perror("dirname");
            return 1;
        }
        char *dir = dirname(path);
        if (dir) {
            fputs(dir, stdout);
            putchar(nul_terminate ? '\0' : '\n');
        }
        free(path);
    }
    return 0;
}

static int smallclueTeeCommand(int argc, char **argv) {
    smallclueResetGetopt();
    int append = 0;
    int opt;
    while ((opt = getopt(argc, argv, "a")) != -1) {
        if (opt == 'a') {
            append = 1;
        } else {
            fprintf(stderr, "usage: tee [-a] [file...]\n");
            return 1;
        }
    }
    int file_count = argc - optind;
    int *files = NULL;
    if (file_count > 0) {
        files = (int *)calloc((size_t)file_count, sizeof(int));
        if (!files) {
            perror("tee");
            return 1;
        }
        for (int i = 0; i < file_count; ++i) {
            int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
            files[i] = open(argv[optind + i], flags, 0666);
            if (files[i] < 0) {
                fprintf(stderr, "tee: %s: %s\n", argv[optind + i], strerror(errno));
            }
        }
    }
    int status = 0;
    char buffer[65536];
    bool stdout_failed = false;
    fflush(stdout); /* flush before transitioning to direct fd writes */
    while (true) {
        ssize_t nread = read(STDIN_FILENO, buffer, sizeof(buffer));
        if (nread < 0) {
            if (errno == EINTR) continue;
            perror("tee");
            status = 1;
            break;
        }
        if (nread == 0) {
            break;
        }
        ssize_t total_written = 0;
        while (!stdout_failed && total_written < nread) {
            ssize_t nw = write(STDOUT_FILENO, buffer + total_written, (size_t)(nread - total_written));
            if (nw < 0) {
                if (errno == EINTR) continue;
                perror("tee: write error");
                status = 1;
                stdout_failed = true;
                break;
            }
            total_written += nw;
        }
        for (int i = 0; i < file_count; ++i) {
            if (files[i] < 0) {
                continue;
            }
            ssize_t file_written = 0;
            while (file_written < nread) {
                ssize_t nw = write(files[i], buffer + file_written, (size_t)(nread - file_written));
                if (nw < 0) {
                    if (errno == EINTR) continue;
                    fprintf(stderr, "tee: %s: %s\n", argv[optind + i], strerror(errno));
                    close(files[i]);
                    files[i] = -1;
                    status = 1;
                    break;
                }
                file_written += nw;
            }
        }
    }
    if (files) {
        for (int i = 0; i < file_count; ++i) {
            if (files[i] >= 0) {
                close(files[i]);
            }
        }
        free(files);
    }
    return status;
}

static int smallclueScriptCommand(int argc, char **argv) {
    smallclueResetGetopt();
    int append = 0;
    int stop = 0;
    int opt;
    while ((opt = getopt(argc, argv, "ae")) != -1) {
        if (opt == 'a') {
            append = 1;
        } else if (opt == 'e') {
            stop = 1;
        } else {
            fprintf(stderr, "usage: script [-a] [-e] [file]\n");
            return 1;
        }
    }

    const char *path = (optind < argc) ? argv[optind] : "typescript";

    if (stop) {
        if (&PSCALRuntimeEndScriptCapture) {
            PSCALRuntimeEndScriptCapture();
            printf("Script capture stopped\n");
            return 0;
        }
        fprintf(stderr, "script: capture not available on this platform\n");
        return 1;
    }

    if (!&PSCALRuntimeBeginScriptCapture) {
        fprintf(stderr, "script: capture not available on this platform\n");
        return 1;
    }

    PSCALRuntimeBeginScriptCapture(path, append);
    if (&PSCALRuntimeScriptCaptureActive && !PSCALRuntimeScriptCaptureActive()) {
        fprintf(stderr, "script: failed to start capture for %s\n", path);
        return 1;
    }
    printf("Script started, file is %s%s\n", path, append ? " (append)" : "");
    return 0;
}

static int smallclueEditorCommand(int argc, char **argv) {
    return smallclueRunEditor(argc, argv);
}
static int smallclueMicroCommand(int argc, char **argv) {
    return smallclueRunMicro(argc, argv);
}
#if defined(SMALLCLUE_WITH_DVTM)
static int smallclueDvtmCommand(int argc, char **argv) {
    return smallclueRunDvtm(argc, argv);
}
#endif
static int smallclueSshCommand(int argc, char **argv) {
    return smallclueRunSsh(argc, argv);
}
static int smallclueScpCommand(int argc, char **argv) {
    return smallclueRunScp(argc, argv);
}
static int smallclueSftpCommand(int argc, char **argv) {
    return smallclueRunSftp(argc, argv);
}
static int smallclueSshKeygenCommand(int argc, char **argv) {
    return smallclueRunSshKeygen(argc, argv);
}
static int smallclueSshCopyIdCommand(int argc, char **argv) {
    return smallclueRunSshCopyId(argc, argv);
}
#if defined(PSCAL_TARGET_IOS)
static int smallclueAddTabCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    if (!pscalRuntimeOpenShellTab) {
        fprintf(stderr, "addt: command unavailable\n");
        return 1;
    }
    int rc = pscalRuntimeOpenShellTab();
    if (rc != 0) {
        if (rc < 0) {
            errno = -rc;
        } else if (errno == 0) {
            errno = EIO;
        }
        fprintf(stderr, "addt: unable to open shell tab: %s\n", strerror(errno));
        return 1;
    }
    return 0;
}

static int smallcluePrintWorkspaceText(char *text) {
    if (!text) {
        fprintf(stderr, "ws: command unavailable\n");
        return 1;
    }
    fputs(text, stdout);
    free(text);
    return 0;
}

/* A path the app can use: the shell's directory isn't the app's, and may have changed by
 * the time the app looks. NULL when it can't be made. */
static const char *smallclueAbsolutePath(const char *path, char *absolute, size_t size) {
    char cwd[PATH_MAX];
    if (path[0] == '/') return path;
    if (!getcwd(cwd, sizeof(cwd)) || snprintf(absolute, size, "%s/%s", cwd, path) >= (int)size) return NULL;
    return absolute;
}

static int smallclueExploreCommand(int argc, char **argv) {
    if (argc != 2 || argv[1][0] == '-') {
        fputs("usage: explore FILE\n", stderr);
        return 2;
    }
    char absolute[PATH_MAX];
    const char *path = smallclueAbsolutePath(argv[1], absolute, sizeof(absolute));
    if (!path || access(path, R_OK) != 0) {
        fprintf(stderr, "explore: %s: %s\n", argv[1], strerror(path ? errno : ENAMETOOLONG));
        return 1;
    }
    int rc = pscalRuntimeExplore ? pscalRuntimeExplore(path) : -ENOSYS;
    if (rc == -ENOSYS) {
        fputs("explore: the Code Explorer is only in the Mac app\n", stderr);
    } else if (rc != 0) {
        fprintf(stderr, "explore: %s: %s\n", argv[1], strerror(-rc));
    }
    return rc == 0 ? 0 : 1;
}

/*
 * Returns as soon as the app has accepted a request and never waits on the
 * interface for one: this runs on the shell's own thread, and a shell whose
 * terminal is on screen would deadlock waiting for the main thread. That's why
 * success means accepted, not on screen.
 */
static int smallclueWorkspaceCommand(int argc, char **argv) {
    const char *verb = argc > 1 ? argv[1] : "status";
    if (strcmp(verb, "status") == 0 && argc <= 2) {
        return smallcluePrintWorkspaceText(pscalRuntimeWorkspaceStatus ? pscalRuntimeWorkspaceStatus() : NULL);
    }
    if (strcmp(verb, "applets") == 0 && argc == 2) {
        return smallcluePrintWorkspaceText(pscalRuntimeWorkspaceApplets ? pscalRuntimeWorkspaceApplets() : NULL);
    }
    if (strcmp(verb, "open") != 0 || argc < 3 || argc > 4) {
        fputs("usage: ws [status]\n"
              "       ws applets\n"
              "       ws open TOOL [PATH]\n", stderr);
        return 2;
    }
    if (!pscalRuntimeWorkspaceOpen) {
        fprintf(stderr, "ws: command unavailable\n");
        return 1;
    }
    const char *path = argc == 4 ? argv[3] : NULL;
    char absolute[PATH_MAX];
    /* An address isn't a path. */
    if (path && strncmp(path, "http://", 7) != 0 && strncmp(path, "https://", 8) != 0) {
        path = smallclueAbsolutePath(path, absolute, sizeof(absolute));
        if (!path) {
            fprintf(stderr, "ws: %s: can't resolve path\n", argv[3]);
            return 1;
        }
    }
    int rc = pscalRuntimeWorkspaceOpen(argv[2], path);
    if (rc == 0) {
        return 0;
    }
    if (rc == -EINVAL) {
        fprintf(stderr, "ws: no such tool: %s (ws status lists them)\n", argv[2]);
    } else if (rc == -EOPNOTSUPP) {
        fprintf(stderr, "ws: this session is not under Workspace\n");
    } else {
        fprintf(stderr, "ws: unable to open %s: %s\n", argv[2], strerror(rc < 0 ? -rc : EIO));
    }
    return 1;
}
#endif
#if SMALLCLUE_HAS_IFADDRS
static void smallclueIpAddrUsage(void) {
    fputs("usage: ipaddr [-4|-6] [-a]\n"
          "       ipaddr add|del ADDR/PREFIXLEN dev IFACE\n"
          "       ipaddr flush dev IFACE\n"
          "       ipaddr link set IFACE up|down\n"
          "       ipaddr route add|del DEST/PREFIXLEN|default [via GATEWAY] [dev IFACE]\n",
          stderr);
}

#if defined(__linux__) || defined(linux) || defined(__linux)
/* IPv4-only netlink RTM_NEWADDR/RTM_DELADDR sender for `ipaddr add/del`.
 * Uses a real NETLINK_ROUTE socket (not ioctl SIOCSIFADDR) specifically
 * because ioctl's single-primary-address model can't add a SECOND
 * address to an interface that already has one without clobbering it --
 * netlink supports proper multi-address semantics matching real `ip addr
 * add/del`. IPv6 and CIDR-notation validation beyond a plain prefix
 * length are out of scope. Requires CAP_NET_ADMIN. */
struct smallclueNlAddAddrReq {
    struct nlmsghdr nh;
    struct ifaddrmsg ifa;
    struct rtattr rta_local;
    uint32_t addr_local;
    struct rtattr rta_address;
    uint32_t addr_address;
};

static int smallclueIpAddrModify(const char *ifaceName, const char *addrSpec, bool isAdd) {
    char addrPart[64];
    const char *slash = strchr(addrSpec, '/');
    if (!slash) {
        fprintf(stderr, "ipaddr: %s: expected ADDR/PREFIXLEN\n", addrSpec);
        return 1;
    }
    size_t addrLen = (size_t)(slash - addrSpec);
    if (addrLen == 0 || addrLen >= sizeof(addrPart)) {
        fprintf(stderr, "ipaddr: %s: invalid address\n", addrSpec);
        return 1;
    }
    memcpy(addrPart, addrSpec, addrLen);
    addrPart[addrLen] = '\0';
    int prefixLen = atoi(slash + 1);
    if (prefixLen < 0 || prefixLen > 32) {
        fprintf(stderr, "ipaddr: %s: invalid prefix length\n", addrSpec);
        return 1;
    }
    struct in_addr addr4;
    if (inet_pton(AF_INET, addrPart, &addr4) != 1) {
        fprintf(stderr, "ipaddr: %s: not a valid IPv4 address\n", addrPart);
        return 1;
    }
    unsigned int ifindex = if_nametoindex(ifaceName);
    if (ifindex == 0) {
        fprintf(stderr, "ipaddr: %s: %s\n", ifaceName, strerror(errno));
        return 1;
    }

    int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (sock < 0) {
        fprintf(stderr, "ipaddr: netlink socket: %s\n", strerror(errno));
        return 1;
    }

    struct smallclueNlAddAddrReq req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = sizeof(req);
    req.nh.nlmsg_type = isAdd ? RTM_NEWADDR : RTM_DELADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    if (isAdd) {
        req.nh.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
    }
    req.nh.nlmsg_seq = 1;
    req.ifa.ifa_family = AF_INET;
    req.ifa.ifa_prefixlen = (unsigned char)prefixLen;
    req.ifa.ifa_scope = 0;
    req.ifa.ifa_index = ifindex;
    req.rta_local.rta_len = RTA_LENGTH(sizeof(req.addr_local));
    req.rta_local.rta_type = IFA_LOCAL;
    req.addr_local = addr4.s_addr;
    req.rta_address.rta_len = RTA_LENGTH(sizeof(req.addr_address));
    req.rta_address.rta_type = IFA_ADDRESS;
    req.addr_address = addr4.s_addr;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(sock, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        fprintf(stderr, "ipaddr: netlink send: %s\n", strerror(errno));
        close(sock);
        return 1;
    }

    char replyBuf[4096];
    ssize_t n = recv(sock, replyBuf, sizeof(replyBuf), 0);
    close(sock);
    if (n < 0) {
        fprintf(stderr, "ipaddr: netlink recv: %s\n", strerror(errno));
        return 1;
    }
    for (struct nlmsghdr *nh = (struct nlmsghdr *)replyBuf; NLMSG_OK(nh, (size_t)n); nh = NLMSG_NEXT(nh, n)) {
        if (nh->nlmsg_type == NLMSG_ERROR) {
            const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
            if (err->error != 0) {
                fprintf(stderr, "ipaddr: %s %s/%d on %s: %s\n",
                        isAdd ? "add" : "del", addrPart, prefixLen, ifaceName, strerror(-err->error));
                return 1;
            }
            return 0;
        }
    }
    fprintf(stderr, "ipaddr: no netlink ACK received\n");
    return 1;
}

/* Counts set bits in a netmask -- correct regardless of host/network
 * byte order, since only the bit *count* matters for a prefix length,
 * not which byte holds which bits. */
static int smallclueNetmaskToPrefixLen(uint32_t mask) {
    int count = 0;
    while (mask) {
        count += (int)(mask & 1);
        mask >>= 1;
    }
    return count;
}

/* `ipaddr flush dev IFACE`: enumerates every IPv4 address currently on
 * IFACE (via getifaddrs, matching the "show" path's enumeration) and
 * RTM_DELADDRs each one via the existing smallclueIpAddrModify(), the
 * same real netlink delete `ipaddr del` already uses. IPv6 is out of
 * scope, matching add/del's existing IPv4-only scope. Interfaces with
 * no addresses are a silent no-op success, matching real `ip addr
 * flush`. */
static int smallclueIpAddrFlush(const char *ifaceName) {
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) {
        fprintf(stderr, "ipaddr: getifaddrs failed: %s\n", strerror(errno));
        return 1;
    }
    int removed = 0;
    int failures = 0;
    for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_name || !ifa->ifa_netmask) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, ifaceName) != 0) continue;

        char addrStr[INET_ADDRSTRLEN];
        struct in_addr addr4 = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
        if (!inet_ntop(AF_INET, &addr4, addrStr, sizeof(addrStr))) continue;
        uint32_t mask = ((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;
        int prefixLen = smallclueNetmaskToPrefixLen(mask);

        char addrSpec[80];
        snprintf(addrSpec, sizeof(addrSpec), "%s/%d", addrStr, prefixLen);
        if (smallclueIpAddrModify(ifaceName, addrSpec, false) == 0) {
            removed++;
        } else {
            failures++;
        }
    }
    freeifaddrs(ifaddr);
    if (failures > 0) return 1;
    (void)removed;
    return 0;
}

/* Reads one netlink ACK/error reply and reports it; shared by the link
 * and route senders below (smallclueIpAddrModify above has its own
 * inline copy, predating this helper). */
static int smallclueNlReadAck(int sock, const char *context) {
    char replyBuf[4096];
    ssize_t n = recv(sock, replyBuf, sizeof(replyBuf), 0);
    if (n < 0) {
        fprintf(stderr, "ipaddr: netlink recv: %s\n", strerror(errno));
        return 1;
    }
    for (struct nlmsghdr *nh = (struct nlmsghdr *)replyBuf; NLMSG_OK(nh, (size_t)n); nh = NLMSG_NEXT(nh, n)) {
        if (nh->nlmsg_type == NLMSG_ERROR) {
            const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
            if (err->error != 0) {
                fprintf(stderr, "ipaddr: %s: %s\n", context, strerror(-err->error));
                return 1;
            }
            return 0;
        }
    }
    fprintf(stderr, "ipaddr: no netlink ACK received\n");
    return 1;
}

struct smallclueNlLinkReq {
    struct nlmsghdr nh;
    struct ifinfomsg ifi;
};

static int smallclueIpLinkSetUpDown(const char *ifaceName, bool up) {
    unsigned int ifindex = if_nametoindex(ifaceName);
    if (ifindex == 0) {
        fprintf(stderr, "ipaddr: %s: %s\n", ifaceName, strerror(errno));
        return 1;
    }
    int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (sock < 0) {
        fprintf(stderr, "ipaddr: netlink socket: %s\n", strerror(errno));
        return 1;
    }
    struct smallclueNlLinkReq req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = sizeof(req);
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nh.nlmsg_seq = 1;
    req.ifi.ifi_family = AF_UNSPEC;
    req.ifi.ifi_index = (int)ifindex;
    req.ifi.ifi_flags = up ? IFF_UP : 0;
    req.ifi.ifi_change = IFF_UP; /* only the UP bit is being changed */

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(sock, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        fprintf(stderr, "ipaddr: netlink send: %s\n", strerror(errno));
        close(sock);
        return 1;
    }
    char ctx[256];
    snprintf(ctx, sizeof(ctx), "link set %s %s", ifaceName, up ? "up" : "down");
    int rc = smallclueNlReadAck(sock, ctx);
    close(sock);
    return rc;
}

/* IPv4-only netlink RTM_NEWROUTE/RTM_DELROUTE sender for `ipaddr route
 * add/del`. Supports the common forms: a plain destination network
 * (DEST/PREFIXLEN or the "default" shorthand for 0.0.0.0/0), an
 * optional gateway (`via ADDR`), and/or an optional outgoing interface
 * (`dev IFACE`) -- at least one of the two must be given, matching real
 * `ip route`. */
struct smallclueNlRouteReq {
    struct nlmsghdr nh;
    struct rtmsg rt;
    struct rtattr rta_dst;
    uint32_t addr_dst;
    /* RTA_GATEWAY and RTA_OIF appended dynamically after this fixed part,
     * sized generously in the buffer below. */
};

static int smallclueIpRouteModify(const char *destSpec, const char *gateway, const char *iface, bool isAdd) {
    struct in_addr dstAddr;
    int prefixLen;
    if (strcmp(destSpec, "default") == 0) {
        dstAddr.s_addr = 0;
        prefixLen = 0;
    } else {
        char addrPart[64];
        const char *slash = strchr(destSpec, '/');
        if (!slash) {
            fprintf(stderr, "ipaddr: %s: expected DEST/PREFIXLEN or 'default'\n", destSpec);
            return 1;
        }
        size_t addrLen = (size_t)(slash - destSpec);
        if (addrLen == 0 || addrLen >= sizeof(addrPart)) {
            fprintf(stderr, "ipaddr: %s: invalid destination\n", destSpec);
            return 1;
        }
        memcpy(addrPart, destSpec, addrLen);
        addrPart[addrLen] = '\0';
        prefixLen = atoi(slash + 1);
        if (prefixLen < 0 || prefixLen > 32) {
            fprintf(stderr, "ipaddr: %s: invalid prefix length\n", destSpec);
            return 1;
        }
        if (inet_pton(AF_INET, addrPart, &dstAddr) != 1) {
            fprintf(stderr, "ipaddr: %s: not a valid IPv4 address\n", addrPart);
            return 1;
        }
    }
    struct in_addr gwAddr;
    bool haveGw = false;
    if (gateway) {
        if (inet_pton(AF_INET, gateway, &gwAddr) != 1) {
            fprintf(stderr, "ipaddr: %s: not a valid IPv4 gateway address\n", gateway);
            return 1;
        }
        haveGw = true;
    }
    unsigned int ifindex = 0;
    if (iface) {
        ifindex = if_nametoindex(iface);
        if (ifindex == 0) {
            fprintf(stderr, "ipaddr: %s: %s\n", iface, strerror(errno));
            return 1;
        }
    }
    if (!haveGw && ifindex == 0) {
        fprintf(stderr, "ipaddr: route needs at least 'via GATEWAY' or 'dev IFACE'\n");
        return 1;
    }

    int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (sock < 0) {
        fprintf(stderr, "ipaddr: netlink socket: %s\n", strerror(errno));
        return 1;
    }

    unsigned char buf[512];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nh = (struct nlmsghdr *)buf;
    struct rtmsg *rt = (struct rtmsg *)NLMSG_DATA(nh);
    nh->nlmsg_type = isAdd ? RTM_NEWROUTE : RTM_DELROUTE;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    if (isAdd) nh->nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
    nh->nlmsg_seq = 1;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(*rt));

    rt->rtm_family = AF_INET;
    rt->rtm_dst_len = (unsigned char)prefixLen;
    rt->rtm_src_len = 0;
    rt->rtm_tos = 0;
    rt->rtm_table = RT_TABLE_MAIN;
    rt->rtm_protocol = RTPROT_STATIC;
    rt->rtm_scope = haveGw ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    rt->rtm_type = RTN_UNICAST;
    rt->rtm_flags = 0;

    if (prefixLen > 0 || strcmp(destSpec, "default") != 0) {
        struct rtattr *rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
        rta->rta_type = RTA_DST;
        rta->rta_len = RTA_LENGTH(sizeof(uint32_t));
        memcpy(RTA_DATA(rta), &dstAddr.s_addr, sizeof(uint32_t));
        nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_LENGTH(sizeof(uint32_t));
    }
    if (haveGw) {
        struct rtattr *rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
        rta->rta_type = RTA_GATEWAY;
        rta->rta_len = RTA_LENGTH(sizeof(uint32_t));
        memcpy(RTA_DATA(rta), &gwAddr.s_addr, sizeof(uint32_t));
        nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_LENGTH(sizeof(uint32_t));
    }
    if (ifindex != 0) {
        struct rtattr *rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
        rta->rta_type = RTA_OIF;
        uint32_t idx = ifindex;
        rta->rta_len = RTA_LENGTH(sizeof(uint32_t));
        memcpy(RTA_DATA(rta), &idx, sizeof(uint32_t));
        nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_LENGTH(sizeof(uint32_t));
    }

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(sock, buf, nh->nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        fprintf(stderr, "ipaddr: netlink send: %s\n", strerror(errno));
        close(sock);
        return 1;
    }
    char ctx[256];
    snprintf(ctx, sizeof(ctx), "route %s %s", isAdd ? "add" : "del", destSpec);
    int rc = smallclueNlReadAck(sock, ctx);
    close(sock);
    return rc;
}
#endif

#if !defined(PSCAL_TARGET_IOS)
static bool smallclueShouldSkipInterface(const struct ifaddrs *ifa, int family, bool show_all) {
    if (show_all || !ifa) {
        return false;
    }
    if (ifa->ifa_flags & IFF_LOOPBACK) {
        return true;
    }
#if defined(AF_INET6)
    if (family == AF_INET6 && ifa->ifa_addr) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
        if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) || IN6_IS_ADDR_MULTICAST(&sin6->sin6_addr)) {
            return true;
        }
    }
#endif
    return false;
}
#endif

static int smallclueIpAddrCommand(int argc, char **argv) {
    if (argc >= 2 && (strcmp(argv[1], "add") == 0 || strcmp(argv[1], "del") == 0)) {
#if defined(__linux__) || defined(linux) || defined(__linux)
        bool isAdd = strcmp(argv[1], "add") == 0;
        /* ADDR/PREFIXLEN dev IFACE */
        if (argc != 5 || strcmp(argv[3], "dev") != 0) {
            smallclueIpAddrUsage();
            return 1;
        }
        return smallclueIpAddrModify(argv[4], argv[2], isAdd);
#else
        fprintf(stderr, "ipaddr: add/del is only supported on Linux (needs netlink)\n");
        return 1;
#endif
    }
    if (argc >= 2 && strcmp(argv[1], "flush") == 0) {
#if defined(__linux__) || defined(linux) || defined(__linux)
        /* flush dev IFACE */
        if (argc != 4 || strcmp(argv[2], "dev") != 0) {
            smallclueIpAddrUsage();
            return 1;
        }
        return smallclueIpAddrFlush(argv[3]);
#else
        fprintf(stderr, "ipaddr: flush is only supported on Linux (needs netlink)\n");
        return 1;
#endif
    }
    if (argc >= 2 && strcmp(argv[1], "link") == 0) {
#if defined(__linux__) || defined(linux) || defined(__linux)
        /* link set IFACE up|down */
        if (argc != 5 || strcmp(argv[2], "set") != 0 ||
            (strcmp(argv[4], "up") != 0 && strcmp(argv[4], "down") != 0)) {
            smallclueIpAddrUsage();
            return 1;
        }
        return smallclueIpLinkSetUpDown(argv[3], strcmp(argv[4], "up") == 0);
#else
        fprintf(stderr, "ipaddr: link set is only supported on Linux (needs netlink)\n");
        return 1;
#endif
    }
    if (argc >= 2 && strcmp(argv[1], "route") == 0) {
#if defined(__linux__) || defined(linux) || defined(__linux)
        /* route add|del DEST[/PREFIXLEN]|default [via GATEWAY] [dev IFACE] */
        if (argc < 4 || (strcmp(argv[2], "add") != 0 && strcmp(argv[2], "del") != 0)) {
            smallclueIpAddrUsage();
            return 1;
        }
        bool isAdd = strcmp(argv[2], "add") == 0;
        const char *dest = argv[3];
        const char *gateway = NULL;
        const char *iface = NULL;
        int i = 4;
        while (i < argc) {
            if (strcmp(argv[i], "via") == 0 && i + 1 < argc) {
                gateway = argv[i + 1];
                i += 2;
            } else if (strcmp(argv[i], "dev") == 0 && i + 1 < argc) {
                iface = argv[i + 1];
                i += 2;
            } else {
                smallclueIpAddrUsage();
                return 1;
            }
        }
        return smallclueIpRouteModify(dest, gateway, iface, isAdd);
#else
        fprintf(stderr, "ipaddr: route add/del is only supported on Linux (needs netlink)\n");
        return 1;
#endif
    }
    bool request_v4 = false;
    bool request_v6 = false;
    bool show_all = false;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "46ah")) != -1) {
        switch (opt) {
            case '4':
                request_v4 = true;
                break;
            case '6':
                request_v6 = true;
                break;
            case 'a':
                show_all = true;
                break;
            case 'h':
            default:
                smallclueIpAddrUsage();
                return 1;
        }
    }
    if (optind != argc) {
        smallclueIpAddrUsage();
        return 1;
    }
    bool show_v4 = request_v4 || (!request_v4 && !request_v6);
    bool show_v6 = request_v6 || (!request_v4 && !request_v6);

#if defined(PSCAL_TARGET_IOS)
    /* The app's one reading of the interfaces, the one ip and /proc/net use:
     * lo for lo0, and link-local addresses without Darwin's scope. */
    PscalNetSnapshot snap;
    if (!pscalNetSnapshotTake(&snap)) {
        pscalNetSnapshotFree(&snap);
        fprintf(stderr, "ipaddr: getifaddrs failed: %s\n", strerror(errno));
        return 1;
    }
    bool printed = false;
    for (size_t i = 0; i < snap.link_count; ++i) {
        const PscalNetLink *link = &snap.links[i];
        for (size_t j = 0; j < link->addr_count; ++j) {
            const PscalNetAddress *a = &link->addrs[j];
            if ((a->family == AF_INET && !show_v4) || (a->family == AF_INET6 && !show_v6)) {
                continue;
            }
            if (!show_all && ((link->flags & IFF_LOOPBACK) ||
                              (a->family == AF_INET6 && (strcmp(pscalNetAddressScope(a->family, a->addr), "link") == 0 ||
                                                         a->addr[0] == 0xff)))) {
                continue;
            }
            char host[INET6_ADDRSTRLEN];
            if (!inet_ntop(a->family, a->addr, host, sizeof(host))) {
                continue;
            }
            printf("%-12s %-4s %s\n", link->name, (a->family == AF_INET) ? "IPv4" : "IPv6", host);
            printed = true;
        }
    }
    pscalNetSnapshotFree(&snap);
    if (!printed) {
        fprintf(stderr, "ipaddr: no matching interfaces\n");
        return 1;
    }
    return 0;
#else
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) {
        fprintf(stderr, "ipaddr: getifaddrs failed: %s\n", strerror(errno));
        return 1;
    }

    bool printed = false;
    for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) {
            continue;
        }
        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET) {
            if (!show_v4) continue;
        }
#if defined(AF_INET6)
        else if (family == AF_INET6) {
            if (!show_v6) continue;
        }
#endif
        else {
            continue;
        }
        if (smallclueShouldSkipInterface(ifa, family, show_all)) {
            continue;
        }

        char host[NI_MAXHOST];
        socklen_t addrlen = (family == AF_INET) ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        int flags = NI_NUMERICHOST;
        if (getnameinfo(ifa->ifa_addr, addrlen, host, sizeof(host), NULL, 0, flags) != 0) {
            continue;
        }
        printf("%-12s %-4s %s\n",
            ifa->ifa_name ? ifa->ifa_name : "(unknown)",
            (family == AF_INET) ? "IPv4" : "IPv6",
            host);
        printed = true;
    }
    freeifaddrs(ifaddr);
    if (!printed) {
        fprintf(stderr, "ipaddr: no matching interfaces\n");
        return 1;
    }
    return 0;
#endif
}
#endif

typedef struct {
    unsigned long long total_bytes;
    unsigned long long free_bytes;
    unsigned long long avail_bytes;
    unsigned long long inodes_total;
    unsigned long long inodes_free;
    unsigned long long inodes_avail;
    char source[256];
    char fstype[64];
#if defined(SMALLCLUE_HAVE_STATFS) && defined(MNAMELEN)
    char mount_point[MNAMELEN];
#else
    char mount_point[PATH_MAX];
#endif
} SmallclueDfStats;

/* statvfs reports neither the backing device nor the filesystem type, and on a
 * Linux-shaped host not even the mount point -- df's first and last columns
 * come out of the mount table, not out of the stat call. Longest mount-point
 * prefix of the resolved path wins, which is how a mount table is read. Every
 * out parameter is optional and is left alone when no mount matches. */
static void smallclueDfLookupMount(const char *path,
                                   char *source, size_t sourceSize,
                                   char *fstype, size_t fstypeSize,
                                   char *target, size_t targetSize) {
    if (!path || !*path) {
        return;
    }
    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) {
        fp = fopen("/etc/mtab", "r");
    }
    if (!fp) {
        return;
    }
    char resolvedBuf[PATH_MAX];
    const char *want = realpath(path, resolvedBuf) ? resolvedBuf : path;
    size_t best = 0;
    bool found = false;
    char line[1024];
    while (fgets(line, sizeof line, fp)) {
        char device[512], mountpoint[512], type[64];
        if (sscanf(line, "%511s %511s %63s", device, mountpoint, type) != 3) {
            continue;
        }
        size_t mlen = strlen(mountpoint);
        if (mlen == 0 || strncmp(want, mountpoint, mlen) != 0) {
            continue;
        }
        /* "/usr" must not swallow "/usrlocal"; "/" is a prefix of everything. */
        if (mlen > 1 && want[mlen] != '\0' && want[mlen] != '/') {
            continue;
        }
        if (found && mlen < best) {
            continue;
        }
        best = mlen;
        found = true;
        if (source && sourceSize) snprintf(source, sourceSize, "%s", device);
        if (fstype && fstypeSize) snprintf(fstype, fstypeSize, "%s", type);
        if (target && targetSize) snprintf(target, targetSize, "%s", mountpoint);
    }
    fclose(fp);
}

static bool smallclueDfQuery(const char *path, SmallclueDfStats *out) {
    if (!path || !*path || !out) {
        errno = EINVAL;
        return false;
    }
    memset(out, 0, sizeof(*out));
    /* In the app statfs and realpath take the virtual path, and the mount
     * table below is the app's: a host path here would name host mounts. */
    const char *query_path = path;
#if defined(SMALLCLUE_HAVE_STATVFS)
    struct statvfs st;
    if (statvfs(query_path, &st) != 0) {
        return false;
    }
    unsigned long long block_size = st.f_frsize ? st.f_frsize : st.f_bsize;
#elif defined(SMALLCLUE_HAVE_STATFS)
    struct statfs st;
    if (statfs(query_path, &st) != 0) {
        return false;
    }
    unsigned long long block_size = st.f_bsize ? st.f_bsize : st.f_iosize;
#else
#error "Either statvfs or statfs must be available for df command"
#endif
    if (block_size == 0) {
        errno = EINVAL;
        return false;
    }
#if defined(SMALLCLUE_HAVE_STATVFS)
    unsigned long long total_blocks = st.f_blocks;
    unsigned long long free_blocks = st.f_bfree;
    unsigned long long avail_blocks = st.f_bavail;
#else
    unsigned long long total_blocks = st.f_blocks;
    unsigned long long free_blocks = st.f_bfree;
    unsigned long long avail_blocks = st.f_bavail;
#endif
    out->total_bytes = total_blocks * block_size;
    out->free_bytes = free_blocks * block_size;
    out->avail_bytes = avail_blocks * block_size;
    out->inodes_total = (unsigned long long) st.f_files;
    out->inodes_free = (unsigned long long) st.f_ffree;
#if defined(SMALLCLUE_HAVE_STATVFS)
    out->inodes_avail = (unsigned long long) st.f_favail;
#else
    out->inodes_avail = (unsigned long long) st.f_ffree;
#endif
#if !defined(SMALLCLUE_HAVE_STATVFS) && defined(SMALLCLUE_HAVE_STATFS) && defined(MNAMELEN)
    snprintf(out->source, sizeof(out->source), "%s", st.f_mntfromname);
    snprintf(out->fstype, sizeof(out->fstype), "%s", st.f_fstypename);
#endif
#if defined(SMALLCLUE_HAVE_STATFS) && defined(MNAMELEN)
    if (st.f_mntonname[0]) {
        strncpy(out->mount_point, st.f_mntonname, sizeof(out->mount_point) - 1);
        out->mount_point[sizeof(out->mount_point) - 1] = '\0';
    }
#endif
    /* Where there is a mount table it is the better authority: inside AOK-Workstation
     * this is the guest's, and it is what the real df reads. */
    smallclueDfLookupMount(query_path, out->source, sizeof(out->source),
                           out->fstype, sizeof(out->fstype),
                           out->mount_point, sizeof(out->mount_point));
    if (out->mount_point[0] == '\0') {
        const char *label = path;
        char resolved[PATH_MAX];
        if (realpath(query_path, resolved)) {
            label = resolved;
        }
        strncpy(out->mount_point, label, sizeof(out->mount_point) - 1);
        out->mount_point[sizeof(out->mount_point) - 1] = '\0';
    }
    return true;
}

/* Enumerates every mounted filesystem so bare `df` (no path arguments)
 * lists all mounts like the real tool, instead of only reporting the
 * current directory's filesystem. Returns a malloc'd array of malloc'd
 * mount-point strings; caller frees each element and the array. */
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(PSCAL_TARGET_IOS)
/* The app keeps a Linux /proc/mounts of its own, so it reads that too:
 * getmntinfo there would list the device's volumes. */
static char **smallclueDfEnumerateMounts(size_t *outCount) {
    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) fp = fopen("/etc/mtab", "r");
    if (!fp) {
        *outCount = 0;
        return NULL;
    }
    char **list = NULL;
    size_t count = 0, capacity = 0;
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        char device[256], mountpoint[512], fstype[64];
        if (sscanf(line, "%255s %511s %63s", device, mountpoint, fstype) != 3) continue;
        /* Skip pseudo/virtual filesystems with no meaningful disk usage,
         * matching real df's own dummy-filesystem exclusion. */
        static const char *skipTypes[] = {
            "proc", "sysfs", "devtmpfs", "cgroup", "cgroup2", "devpts",
            "securityfs", "debugfs", "tracefs", "pstore", "mqueue",
            "hugetlbfs", "configfs", "bpf", "autofs", "fusectl", "tmpfs",
            "overlay", "squashfs", "binfmt_misc", "efivarfs", "rpc_pipefs",
        };
        bool skip = false;
        for (size_t s = 0; s < sizeof(skipTypes) / sizeof(skipTypes[0]); ++s) {
            if (strcmp(fstype, skipTypes[s]) == 0) {
                skip = true;
                break;
            }
        }
        if (skip) continue;
        if (count == capacity) {
            capacity = capacity ? capacity * 2 : 16;
            char **resized = (char **)realloc(list, capacity * sizeof(char *));
            if (!resized) break;
            list = resized;
        }
        list[count] = strdup(mountpoint);
        if (list[count]) count++;
    }
    fclose(fp);
    *outCount = count;
    return list;
}
#elif defined(SMALLCLUE_HAVE_STATFS)
static char **smallclueDfEnumerateMounts(size_t *outCount) {
    struct statfs *mounts = NULL;
    int n = getmntinfo(&mounts, MNT_NOWAIT);
    if (n <= 0) {
        *outCount = 0;
        return NULL;
    }
    char **list = (char **)calloc((size_t)n, sizeof(char *));
    if (!list) {
        *outCount = 0;
        return NULL;
    }
    size_t count = 0;
    for (int i = 0; i < n; ++i) {
        list[count] = strdup(mounts[i].f_mntonname);
        if (list[count]) count++;
    }
    *outCount = count;
    return list;
}
#else
static char **smallclueDfEnumerateMounts(size_t *outCount) {
    *outCount = 0;
    return NULL;
}
#endif

static void smallclueDfFormatSize(char *buf, size_t bufsize,
                                  unsigned long long bytes, bool human) {
    if (!buf || bufsize == 0) {
        return;
    }
    if (!human) {
        unsigned long long blocks = (bytes + 1023ULL) / 1024ULL;
        snprintf(buf, bufsize, "%llu", blocks);
        return;
    }
    /* coreutils' human_readable, which df -h and ls -lh both render with: at
     * most three significant digits, a decimal place only below 10, and the
     * value always rounded UP. That last part is not a rounding preference --
     * 971298980 1K-blocks is 926.3 GiB and the real df prints 927G, so
     * truncating here under-reports a filesystem by a whole unit. Below 1024
     * the number is printed bare, with no unit letter.
     *
     * Kept in integer arithmetic: the values reach 2^63 and a long double
     * cannot carry them exactly, which would put the rounding a unit out
     * again at the top of the range. */
    static const char suffixes[] = "KMGTPE";
    unsigned long long divisor = 1;
    size_t idx = 0;
    while (bytes / divisor >= 1024ULL && idx + 1 < sizeof(suffixes)) {
        divisor *= 1024ULL;
        idx++;
    }
    if (idx == 0) {
        snprintf(buf, bufsize, "%llu", bytes);
        return;
    }
    unsigned long long whole = bytes / divisor;
    unsigned long long rem = bytes % divisor;
    if (whole < 10) {
        /* Round the tenth up without overflowing: the remainder is always
         * smaller than the divisor, so rem * 10 stays in range. */
        unsigned long long tenths = whole * 10ULL + (rem * 10ULL + divisor - 1ULL) / divisor;
        if (tenths < 100ULL) {
            snprintf(buf, bufsize, "%llu.%llu%c", tenths / 10ULL, tenths % 10ULL,
                     suffixes[idx - 1]);
            return;
        }
        /* Rounding carried it to 10.0 or past: it loses the decimal place. */
        whole = (tenths + 9ULL) / 10ULL;
        rem = 0;
    }
    unsigned long long rounded = whole + (rem != 0 ? 1ULL : 0ULL);
    if (rounded >= 1024ULL && idx < sizeof(suffixes) - 1) {
        /* Rounded up out of its own unit, e.g. 1023.5K becomes 1.0M. */
        snprintf(buf, bufsize, "1.0%c", suffixes[idx]);
        return;
    }
    snprintf(buf, bufsize, "%llu%c", rounded, suffixes[idx - 1]);
}

/* ---- df: GNU-compatible column selection ---------------------------------
 *
 * `-P`, `-i`, `-T` and `--output` are the shapes scripts parse, so they render
 * through the field machinery below rather than through the fixed table above.
 * Debian's mariadb init script is the case that forced it:
 *
 *     df_available_blocks="$(LC_ALL=C BLOCKSIZE='' df --output=avail "$dir" | tail -n 1)"
 *     if [ "$df_available_blocks" -lt "4096" ]
 *
 * so the last line has to be a bare 1K-block count.
 *
 * Widths follow coreutils: every field has a minimum, and the column becomes
 * max(minimum, header, widest value) -- which is why this buffers all the rows
 * before printing any of them. That is not cosmetic. `df -P` output is parsed
 * positionally often enough that the padding is part of the contract, and
 * these widths were checked column-for-column against the GNU df in the
 * project's devuan test root.
 *
 * Bare `df` and `df -h` keep the table above, colour header and all.
 */
typedef enum {
    SMALLCLUE_DF_SOURCE = 0,
    SMALLCLUE_DF_FSTYPE,
    SMALLCLUE_DF_ITOTAL,
    SMALLCLUE_DF_IUSED,
    SMALLCLUE_DF_IAVAIL,
    SMALLCLUE_DF_IPCENT,
    SMALLCLUE_DF_SIZE,
    SMALLCLUE_DF_USED,
    SMALLCLUE_DF_AVAIL,
    SMALLCLUE_DF_PCENT,
    SMALLCLUE_DF_FILE,
    SMALLCLUE_DF_TARGET,
    SMALLCLUE_DF_FIELD_COUNT
} SmallclueDfField;

typedef struct {
    const char *name;
    const char *header;      /* the default table's spelling */
    const char *shortHeader; /* --output abbreviates a couple of them */
    const char *posixHeader; /* -P renames a couple more */
    int minWidth;            /* coreutils' per-field minimum */
    bool rightAligned;
} SmallclueDfFieldInfo;

/* Order must track SmallclueDfField: a bare --output prints them all, in this
 * order, exactly as GNU does. */
static const SmallclueDfFieldInfo smallclueDfFields[SMALLCLUE_DF_FIELD_COUNT] = {
    { "source", "Filesystem", NULL,    NULL,          14, false },
    { "fstype", "Type",       NULL,    NULL,           4, false },
    { "itotal", "Inodes",     NULL,    NULL,           5, true  },
    { "iused",  "IUsed",      NULL,    NULL,           5, true  },
    { "iavail", "IFree",      NULL,    NULL,           5, true  },
    { "ipcent", "IUse%",      NULL,    NULL,           4, true  },
    { "size",   "1K-blocks",  NULL,    "1024-blocks",  5, true  },
    { "used",   "Used",       NULL,    NULL,           5, true  },
    { "avail",  "Available",  "Avail", "Available",    5, true  },
    { "pcent",  "Use%",       NULL,    "Capacity",     4, true  },
    { "file",   "File",       NULL,    NULL,           4, false },
    { "target", "Mounted on", NULL,    NULL,           4, false },
};

static const char *smallclueDfHeaderFor(int field, bool human, bool posix, bool outputMode) {
    const SmallclueDfFieldInfo *info = &smallclueDfFields[field];
    if (field == SMALLCLUE_DF_SIZE && human) {
        return "Size";
    }
    /* "Available" is spelled out only where the column is wide: -h and
     * --output both abbreviate it, exactly as the real df does. */
    if (field == SMALLCLUE_DF_AVAIL && human) {
        return info->shortHeader;
    }
    if (posix && info->posixHeader) {
        return info->posixHeader;
    }
    if (outputMode && info->shortHeader) {
        return info->shortHeader;
    }
    return info->header;
}

/* df rounds usage up: a filesystem with a single used block reads 1%, never 0%. */
static unsigned smallclueDfPercent(unsigned long long used, unsigned long long avail) {
    unsigned long long denom = used + avail;
    if (denom == 0) {
        return 0;
    }
    return (unsigned) ((used * 100ULL + denom - 1ULL) / denom);
}

static bool smallclueDfAppendField(int field, int *order, int *count, bool *seen) {
    if (seen[field]) {
        return false;
    }
    seen[field] = true;
    order[(*count)++] = field;
    return true;
}

static bool smallclueDfParseOutput(const char *list, int *order, int *count, bool *seen) {
    if (!list) {
        for (int f = 0; f < SMALLCLUE_DF_FIELD_COUNT; ++f) {
            smallclueDfAppendField(f, order, count, seen);
        }
        return true;
    }
    char *copy = strdup(list);
    if (!copy) {
        fprintf(stderr, "df: out of memory\n");
        return false;
    }
    bool ok = true;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        int found = -1;
        for (int f = 0; f < SMALLCLUE_DF_FIELD_COUNT; ++f) {
            if (strcmp(tok, smallclueDfFields[f].name) == 0) {
                found = f;
                break;
            }
        }
        if (found < 0) {
            fprintf(stderr, "df: option --output: field '%s' unknown\n", tok);
            fputs("Try 'df --help' for more information.\n", stderr);
            ok = false;
            break;
        }
        if (!smallclueDfAppendField(found, order, count, seen)) {
            fprintf(stderr, "df: option --output: field '%s' used more than once\n", tok);
            fputs("Try 'df --help' for more information.\n", stderr);
            ok = false;
            break;
        }
    }
    free(copy);
    return ok;
}

static void smallclueDfEmitCell(const char *text, int width, bool rightAligned, bool last) {
    if (rightAligned) {
        printf("%*s", width, text);
    } else if (last) {
        fputs(text, stdout);
    } else {
        printf("%-*s", width, text);
    }
    if (!last) {
        putchar(' ');
    }
}

static void smallclueDfFormatCell(const SmallclueDfStats *stats, int field, const char *path,
                                  bool named, bool human, char *buf, size_t bufsize) {
    unsigned long long used_bytes = (stats->total_bytes > stats->free_bytes)
                                        ? stats->total_bytes - stats->free_bytes : 0;
    unsigned long long iused = (stats->inodes_total > stats->inodes_free)
                                        ? stats->inodes_total - stats->inodes_free : 0;
    switch (field) {
        case SMALLCLUE_DF_SOURCE:
            snprintf(buf, bufsize, "%s", stats->source[0] ? stats->source
                     : (stats->mount_point[0] ? stats->mount_point : (path ? path : "-")));
            break;
        case SMALLCLUE_DF_FSTYPE:
            snprintf(buf, bufsize, "%s", stats->fstype[0] ? stats->fstype : "-");
            break;
        case SMALLCLUE_DF_FILE:
            /* "File" is the path the user asked about; a filesystem that came
             * out of the mount table was not asked about, so df prints "-". */
            snprintf(buf, bufsize, "%s", (named && path) ? path : "-");
            break;
        case SMALLCLUE_DF_TARGET:
            snprintf(buf, bufsize, "%s", stats->mount_point[0] ? stats->mount_point
                     : (path ? path : "-"));
            break;
        case SMALLCLUE_DF_SIZE:
            smallclueDfFormatSize(buf, bufsize, stats->total_bytes, human);
            break;
        case SMALLCLUE_DF_USED:
            smallclueDfFormatSize(buf, bufsize, used_bytes, human);
            break;
        case SMALLCLUE_DF_AVAIL:
            smallclueDfFormatSize(buf, bufsize, stats->avail_bytes, human);
            break;
        case SMALLCLUE_DF_PCENT:
            /* Nothing to divide by on a dummy filesystem: df prints "-". */
            if (used_bytes + stats->avail_bytes == 0) {
                snprintf(buf, bufsize, "-");
            } else {
                snprintf(buf, bufsize, "%u%%", smallclueDfPercent(used_bytes, stats->avail_bytes));
            }
            break;
        case SMALLCLUE_DF_ITOTAL:
            /* -h scales inode counts as well as blocks: 1139628297 reads 1.1G. */
            if (human) {
                smallclueDfFormatSize(buf, bufsize, stats->inodes_total, true);
            } else {
                snprintf(buf, bufsize, "%llu", stats->inodes_total);
            }
            break;
        case SMALLCLUE_DF_IUSED:
            /* -h scales inode counts as well as blocks: 1139628297 reads 1.1G. */
            if (human) {
                smallclueDfFormatSize(buf, bufsize, iused, true);
            } else {
                snprintf(buf, bufsize, "%llu", iused);
            }
            break;
        case SMALLCLUE_DF_IAVAIL:
            /* -h scales inode counts as well as blocks: 1139628297 reads 1.1G. */
            if (human) {
                smallclueDfFormatSize(buf, bufsize, stats->inodes_avail, true);
            } else {
                snprintf(buf, bufsize, "%llu", stats->inodes_avail);
            }
            break;
        case SMALLCLUE_DF_IPCENT:
            /* A filesystem with no inode accounting reports "-", not "0%". */
            if (stats->inodes_total == 0) {
                snprintf(buf, bufsize, "-");
            } else {
                snprintf(buf, bufsize, "%u%%", smallclueDfPercent(iused, stats->inodes_avail));
            }
            break;
        default:
            snprintf(buf, bufsize, "-");
            break;
    }
}

static int smallclueDfCommand(int argc, char **argv) {
    static const char *usage =
        "usage: df [-hkPiTa] [--output[=FIELD_LIST]] [path ...]\n"
        "  -h human-readable sizes      -k 1K blocks (the default)\n"
        "  -P POSIX output format       -i inode counts instead of blocks\n"
        "  -T show the filesystem type  -a include filesystems reporting 0 blocks\n"
        "  --output=LIST  comma-separated from: source,fstype,itotal,iused,\n"
        "                 iavail,ipcent,size,used,avail,pcent,file,target\n";
    bool human = false;
    bool posix = false;
    bool inodes = false;
    bool showType = false;
    bool outputMode = false;
    bool showAll = false;
    int order[SMALLCLUE_DF_FIELD_COUNT];
    bool seen[SMALLCLUE_DF_FIELD_COUNT];
    int fieldCount = 0;
    memset(seen, 0, sizeof seen);

    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (arg[1] == '-') {
            const char *lopt = arg + 2;
            if (strcmp(lopt, "human-readable") == 0) {
                human = true;
            } else if (strcmp(lopt, "portability") == 0) {
                posix = true;
            } else if (strcmp(lopt, "inodes") == 0) {
                inodes = true;
            } else if (strcmp(lopt, "print-type") == 0) {
                showType = true;
            } else if (strcmp(lopt, "all") == 0) {
                showAll = true;
            } else if (strcmp(lopt, "output") == 0 || strncmp(lopt, "output=", 7) == 0) {
                if (!smallclueDfParseOutput(lopt[6] == '=' ? lopt + 7 : NULL,
                                            order, &fieldCount, seen)) {
                    return 1;
                }
                outputMode = true;
            } else if (strcmp(lopt, "help") == 0) {
                fputs(usage, stdout);
                return 0;
            } else {
                fprintf(stderr, "df: unrecognized option '%s'\n", arg);
                fputs(usage, stderr);
                return 1;
            }
            continue;
        }
        for (const char *p = arg + 1; *p; ++p) {
            switch (*p) {
                case 'h': human = true; break;
                case 'k': human = false; break; /* 1K blocks: already the default */
                case 'P': posix = true; break;
                case 'i': inodes = true; break;
                case 'T': showType = true; break;
                case 'a': showAll = true; break;
                default:
                    fprintf(stderr, "df: illegal option -- %c\n", *p);
                    fputs(usage, stderr);
                    return 1;
            }
        }
    }

    /* -P, -i and -T vary the column set; --output already built one; with none
     * of them this is the default table. Every shape renders the same way. */
    if (!outputMode) {
        smallclueDfAppendField(SMALLCLUE_DF_SOURCE, order, &fieldCount, seen);
        if (showType) {
            smallclueDfAppendField(SMALLCLUE_DF_FSTYPE, order, &fieldCount, seen);
        }
        if (inodes) {
            smallclueDfAppendField(SMALLCLUE_DF_ITOTAL, order, &fieldCount, seen);
            smallclueDfAppendField(SMALLCLUE_DF_IUSED, order, &fieldCount, seen);
            smallclueDfAppendField(SMALLCLUE_DF_IAVAIL, order, &fieldCount, seen);
            smallclueDfAppendField(SMALLCLUE_DF_IPCENT, order, &fieldCount, seen);
        } else {
            smallclueDfAppendField(SMALLCLUE_DF_SIZE, order, &fieldCount, seen);
            smallclueDfAppendField(SMALLCLUE_DF_USED, order, &fieldCount, seen);
            smallclueDfAppendField(SMALLCLUE_DF_AVAIL, order, &fieldCount, seen);
            smallclueDfAppendField(SMALLCLUE_DF_PCENT, order, &fieldCount, seen);
        }
        smallclueDfAppendField(SMALLCLUE_DF_TARGET, order, &fieldCount, seen);
    }

    int path_start = argi;
    int path_count = (argi < argc) ? (argc - argi) : 0;
    int status = 0;

    char **allMounts = NULL;
    size_t allMountsCount = 0;
    if (path_count == 0) {
        allMounts = smallclueDfEnumerateMounts(&allMountsCount);
    }
    size_t iterCount = (path_count > 0) ? (size_t) path_count
                        : (allMountsCount > 0) ? allMountsCount
                        : 1;

    /* The field renderer needs every value before it can size a column, so it
     * collects rows first and prints once. The legacy table streams as before. */
    char ***rows = NULL;
    size_t rowCount = 0;
    rows = (char ***) calloc(iterCount, sizeof(*rows));
    if (!rows) {
        fprintf(stderr, "df: out of memory\n");
        if (allMounts) {
            for (size_t i = 0; i < allMountsCount; ++i) free(allMounts[i]);
            free(allMounts);
        }
        return 1;
    }

    for (size_t i = 0; i < iterCount; ++i) {
        const char *path;
        if (path_count > 0) {
            path = argv[path_start + i];
        } else if (allMountsCount > 0) {
            path = allMounts[i];
        } else {
            path = ".";
        }
        SmallclueDfStats stats;
        if (!smallclueDfQuery(path, &stats)) {
            fprintf(stderr, "df: %s: %s\n", path ? path : "(null)", strerror(errno));
            status = 1;
            continue;
        }
        /* A filesystem reporting no blocks at all is a dummy -- devpts, proc,
         * sysfs and the /AOK bind all answer that way -- and the real df
         * leaves them out of an unqualified listing. A filesystem named on the
         * command line is always shown, dummy or not, which is also what df
         * does. */
        if (path_count == 0 && !showAll && stats.total_bytes == 0) {
            continue;
        }
        char **cells = (char **) calloc((size_t) fieldCount, sizeof(*cells));
        if (!cells) {
            fprintf(stderr, "df: out of memory\n");
            status = 1;
            continue;
        }
        for (int f = 0; f < fieldCount; ++f) {
            char cell[PATH_MAX + 32];
            smallclueDfFormatCell(&stats, order[f], path, path_count > 0, human,
                                  cell, sizeof cell);
            cells[f] = gnuStrdup(cell);
        }
        rows[rowCount++] = cells;
    }

    if (rowCount > 0) {
        int widths[SMALLCLUE_DF_FIELD_COUNT];
        for (int f = 0; f < fieldCount; ++f) {
            const char *header = smallclueDfHeaderFor(order[f], human, posix, outputMode);
            int width = smallclueDfFields[order[f]].minWidth;
            int len = (int) strlen(header);
            if (len > width) {
                width = len;
            }
            for (size_t r = 0; r < rowCount; ++r) {
                if (!rows[r] || !rows[r][f]) {
                    continue;
                }
                len = (int) strlen(rows[r][f]);
                if (len > width) {
                    width = len;
                }
            }
            widths[f] = width;
        }
        bool colour = smallclueColourWanted();
        if (colour) {
            fputs("\033[1m", stdout);
        }
        for (int f = 0; f < fieldCount; ++f) {
            smallclueDfEmitCell(smallclueDfHeaderFor(order[f], human, posix, outputMode),
                                widths[f], smallclueDfFields[order[f]].rightAligned,
                                f + 1 == fieldCount);
        }
        if (colour) {
            fputs("\033[0m", stdout);
        }
        putchar('\n');
        for (size_t r = 0; r < rowCount; ++r) {
            for (int f = 0; f < fieldCount; ++f) {
                smallclueDfEmitCell(rows[r][f] ? rows[r][f] : "-", widths[f],
                                    smallclueDfFields[order[f]].rightAligned,
                                    f + 1 == fieldCount);
            }
            putchar('\n');
        }
        for (size_t r = 0; r < rowCount; ++r) {
            for (int f = 0; f < fieldCount; ++f) free(rows[r][f]);
            free(rows[r]);
        }
    }
    /* Freed outside the guard: with no rows the table is skipped, but the row
     * vector was still allocated, and an applet is a function call in a live
     * guest process -- nothing reclaims it on return. */
    free(rows);

    if (allMounts) {
        for (size_t i = 0; i < allMountsCount; ++i) free(allMounts[i]);
        free(allMounts);
    }
    return status;
}
enum {
    SMALLCLUE_PING_PAYLOAD_SIZE = 56,
    SMALLCLUE_PING_PAYLOAD_MAX = 65507
};

/* What the options ask of each echo beyond its address and timeout. */
typedef struct {
    size_t payload;                  /* -s: data bytes after the ICMP header */
    int ttl;                         /* -t: 0 = the system's own */
    struct sockaddr_storage source;  /* -I ADDRESS */
    socklen_t source_len;            /* 0 = none */
} SmallcluePingExtra;

static uint16_t smallclueInternetChecksum(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += (uint32_t)((bytes[0] << 8) | bytes[1]);
        bytes += 2;
        len -= 2;
    }
    if (len > 0) {
        sum += (uint32_t)(bytes[0] << 8);
    }
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    /* htons, because the loop above reads each 16-bit word BIG-endian
     * ((bytes[0] << 8) | bytes[1]) and so produces the sum in host order,
     * while icmp_cksum is a network-order field. Without this the two bytes
     * go out swapped on a little-endian host: the packet is well-formed and
     * send() succeeds, the far end silently discards it as corrupt, and
     * every reply times out -- which is exactly how `ping` presented on
     * AOK-Workstation (100% loss to a host that answers a system ping fine). */
    return htons((uint16_t)~sum);
}

/* Note on the `ident` parameter: Linux's unprivileged ICMP "ping socket"
 * (SOCK_DGRAM + IPPROTO_ICMP/IPPROTO_ICMPV6) rewrites the packet's id
 * field to the socket's kernel-assigned local port on send -- confirmed
 * against a real Linux kernel in Docker, where the reply's id never
 * matched the id we set. Validating the reply's id against our original
 * value is therefore unreliable and was a real (if previously untriggered
 * on this dev machine's non-Linux ping stack) bug. Each attempt already
 * uses a freshly connected, exclusive socket for exactly one request/
 * reply, so the OS itself guarantees this reply belongs to us; only the
 * sequence number (which the kernel does NOT rewrite) is checked here. */
static bool smallcluePingDecodeReply(const unsigned char *buf, size_t len,
        uint16_t seq, size_t *out_reply_len) {
    const struct icmp *icmp_hdr = NULL;
    size_t reply_len = len;

    if (len >= sizeof(struct ip)) {
        const struct ip *ip_hdr = (const struct ip *)buf;
        if (ip_hdr->ip_v == 4) {
            size_t ip_len = (size_t)ip_hdr->ip_hl << 2;
            if (ip_len >= sizeof(struct ip) && len >= ip_len + ICMP_MINLEN) {
                icmp_hdr = (const struct icmp *)(buf + ip_len);
                reply_len = len - ip_len;
            }
        }
    }
    if (!icmp_hdr && len >= ICMP_MINLEN) {
        icmp_hdr = (const struct icmp *)buf;
        reply_len = len;
    }
    if (!icmp_hdr) {
        errno = EPROTO;
        return false;
    }
    if (icmp_hdr->icmp_type != ICMP_ECHOREPLY) {
        errno = EPROTO;
        return false;
    }
    if (ntohs((uint16_t)icmp_hdr->icmp_seq) != seq) {
        errno = EPROTO;
        return false;
    }
    if (out_reply_len) {
        *out_reply_len = reply_len;
    }
    return true;
}

/* ICMPv6 "ping socket" (SOCK_DGRAM, IPPROTO_ICMPV6) replies deliver just
 * the ICMPv6 payload with no IPv6 header prepended (unlike the IPv4 path
 * above, which defensively handles both cases) -- verified against a real
 * Linux kernel in Docker. See smallcluePingDecodeReply's comment on why
 * the id field isn't checked. */
static bool smallcluePing6DecodeReply(const unsigned char *buf, size_t len,
        uint16_t seq, size_t *out_reply_len) {
    if (len < sizeof(struct icmp6_hdr)) {
        errno = EPROTO;
        return false;
    }
    const struct icmp6_hdr *icmp6 = (const struct icmp6_hdr *)buf;
    if (icmp6->icmp6_type != ICMP6_ECHO_REPLY) {
        errno = EPROTO;
        return false;
    }
    if (ntohs(icmp6->icmp6_seq) != seq) {
        errno = EPROTO;
        return false;
    }
    if (out_reply_len) {
        *out_reply_len = len;
    }
    return true;
}

static int smallcluePingAttempt(int family, const struct sockaddr *target_addr, socklen_t target_len,
        int timeout_ms, uint16_t ident, uint16_t seq, const SmallcluePingExtra *extra,
        double *out_ms, size_t *out_reply_len) {
    if (!target_addr) {
        errno = EINVAL;
        return -1;
    }
    size_t payload = extra ? extra->payload : SMALLCLUE_PING_PAYLOAD_SIZE;
    if (payload > SMALLCLUE_PING_PAYLOAD_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    /* SO_RCVTIMEO of zero is "wait for ever", the opposite of what a
     * timeout rounded down to nothing meant. */
    if (timeout_ms < 1) {
        timeout_ms = 1;
    }

    int proto = family == AF_INET6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    int sock = socket(family, SOCK_DGRAM, proto);
    /* A "ping socket" is for the groups net.ipv4.ping_group_range admits,
     * and a new network namespace's admits nobody: EACCES, to root too. In
     * a sandbox (unshare -n, bubblewrap) that left every ping at 100% loss.
     * iputils falls back to a raw socket there, which whoever holds
     * CAP_NET_RAW in the namespace may have, and so does this. A raw socket
     * hears the request it sent as well as the reply, and an IPv4 one hears
     * them under an IP header; the decoders below skip the one and step
     * over the other already. */
    if (sock < 0 && (errno == EACCES || errno == EPERM)) {
        sock = socket(family, SOCK_RAW, proto);
    }
    if (sock < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        close(sock);
        return -1;
    }

    if (extra && extra->ttl > 0) {
        int ttl = extra->ttl;
        int rc = (family == AF_INET6)
            ? setsockopt(sock, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl))
            : setsockopt(sock, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
        if (rc < 0) {
            close(sock);
            return -1;
        }
    }
    if (extra && extra->source_len > 0 && extra->source.ss_family == family &&
            bind(sock, (const struct sockaddr *)&extra->source, extra->source_len) < 0) {
        close(sock);
        return -1;
    }

    if (connect(sock, target_addr, target_len) < 0) {
        close(sock);
        return -1;
    }

    size_t hdrLen = (family == AF_INET6) ? sizeof(struct icmp6_hdr) : ICMP_MINLEN;
    size_t packetLen = hdrLen + payload;
    /* One block for the request and, after it, room for the reply (which on
     * some stacks comes with its IP header). */
    size_t replyCap = packetLen + 128;
    unsigned char *packet = (unsigned char *)calloc(1, packetLen + replyCap);
    if (!packet) {
        close(sock);
        errno = ENOMEM;
        return -1;
    }
    unsigned char *reply = packet + packetLen;
    for (size_t i = hdrLen; i < packetLen; ++i) {
        packet[i] = (unsigned char)(i & 0xffu);
    }
    if (family == AF_INET6) {
        struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)packet;
        icmp6->icmp6_type = ICMP6_ECHO_REQUEST;
        icmp6->icmp6_code = 0;
        icmp6->icmp6_id = htons(ident);
        icmp6->icmp6_seq = htons(seq);
        /* icmp6_cksum is left at 0: the kernel computes it for ICMPv6
         * ping sockets since only the kernel knows the real source
         * address needed for the IPv6 pseudo-header. */
    } else {
        struct icmp *icmp_hdr = (struct icmp *)packet;
        icmp_hdr->icmp_type = ICMP_ECHO;
        icmp_hdr->icmp_code = 0;
        icmp_hdr->icmp_id = htons(ident);
        icmp_hdr->icmp_seq = htons(seq);
        icmp_hdr->icmp_cksum = 0;
        icmp_hdr->icmp_cksum = smallclueInternetChecksum(packet, packetLen);
    }

    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        int saved = errno;
        free(packet);
        close(sock);
        errno = saved;
        return -1;
    }

    ssize_t sent = send(sock, packet, packetLen, 0);
    if (sent != (ssize_t)packetLen) {
        int saved = sent >= 0 ? EIO : errno;
        free(packet);
        close(sock);
        errno = saved;
        return -1;
    }

    for (;;) {
        ssize_t received = recv(sock, reply, replyCap, 0);
        if (received < 0) {
            int saved = errno;
            free(packet);
            close(sock);
            errno = saved;
            return -1;
        }

        struct timespec end;
        if (clock_gettime(CLOCK_MONOTONIC, &end) != 0) {
            int saved = errno;
            free(packet);
            close(sock);
            errno = saved;
            return -1;
        }

        size_t reply_len = 0;
        bool ok = (family == AF_INET6)
            ? smallcluePing6DecodeReply(reply, (size_t)received, seq, &reply_len)
            : smallcluePingDecodeReply(reply, (size_t)received, seq, &reply_len);
        if (!ok) {
            continue;
        }

        if (out_ms) {
            double start_ms = (double)start.tv_sec * 1000.0 + (double)start.tv_nsec / 1e6;
            double end_ms = (double)end.tv_sec * 1000.0 + (double)end.tv_nsec / 1e6;
            *out_ms = end_ms - start_ms;
        }
        if (out_reply_len) {
            *out_reply_len = reply_len;
        }
        free(packet);
        close(sock);
        return 0;
    }
}

static double smallcluePingNowMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

/* A count of seconds as ping's options give one: "2", "0.5", "1.25". */
static bool smallcluePingParseSeconds(const char *text, double min, double *out) {
    char *end = NULL;
    errno = 0;
    double v = strtod(text, &end);
    if (errno != 0 || end == text || *end != '\0' || !(v >= min) || v > 86400.0 * 365.0) {
        return false;
    }
    *out = v;
    return true;
}

static bool smallcluePingCandidate(const struct addrinfo *ai, int forceFamily) {
    if (forceFamily != AF_UNSPEC && ai->ai_family != forceFamily) return false;
    return (ai->ai_family == AF_INET && ai->ai_addrlen >= sizeof(struct sockaddr_in)) ||
           (ai->ai_family == AF_INET6 && ai->ai_addrlen >= sizeof(struct sockaddr_in6));
}

/* Whether the host has a route to AI's address: connect() a UDP socket to it,
 * which looks the route up and sends nothing. */
static bool smallcluePingRoutable(const struct addrinfo *ai) {
    int fd = socket(ai->ai_family, SOCK_DGRAM, 0);
    if (fd < 0) return true;   /* cannot tell; let the ping itself find out */
    struct sockaddr_storage to;
    memcpy(&to, ai->ai_addr, ai->ai_addrlen);
    if (ai->ai_family == AF_INET) ((struct sockaddr_in *)&to)->sin_port = htons(1025);
    else ((struct sockaddr_in6 *)&to)->sin6_port = htons(1025);
    int rc = connect(fd, (struct sockaddr *)&to, (socklen_t)ai->ai_addrlen);
    int saved = errno;
    close(fd);
    if (rc == 0) return true;
    return !(saved == ENETUNREACH || saved == EHOSTUNREACH || saved == EADDRNOTAVAIL ||
             saved == EAFNOSUPPORT);
}

static int smallcluePingCommand(int argc, char **argv) {
    const char *usage =
        "usage: ping [-46nqD] [-c count] [-W timeout] [-w deadline] [-i interval]\n"
        "            [-s size] [-t ttl] [-I address] host\n";
    if (argc <= 1) {
        fputs(usage, stderr);
        return 1;
    }

    smallclueResetGetopt();
    int count = 4;
    bool countGiven = false;
    int timeout_ms = 3000;
    double deadline_s = 0.0;   /* -w: 0 = none */
    double interval_s = 1.0;
    bool quiet = false;
    bool timestamps = false;
    int forceFamily = AF_UNSPEC;
    SmallcluePingExtra extra;
    memset(&extra, 0, sizeof(extra));
    extra.payload = SMALLCLUE_PING_PAYLOAD_SIZE;
    int opt;
    /* The option letters are iputils' (and BusyBox's), which is what a script
     * written for Linux passes: -W and -w and -i in seconds, -t a TTL. Those
     * that only change how ping paces or labels itself (-n, -v, -A, -U, -O,
     * -b, -a, -d, -r, -R, -L) are accepted and change nothing. */
    while ((opt = getopt(argc, argv, "46c:t:W:w:i:s:I:qnvDAUObadrRL")) != -1) {
        switch (opt) {
            case '4':
                forceFamily = AF_INET;
                break;
            case '6':
                forceFamily = AF_INET6;
                break;
            case 'c':
                count = atoi(optarg);
                if (count <= 0) {
                    fprintf(stderr, "ping: invalid argument: '%s': out of range: 1 <= value\n", optarg);
                    return 2;
                }
                countGiven = true;
                break;
            case 't': {
                /* A TTL, as on Linux. This option was once a timeout in
                 * milliseconds here, and no TTL is over 255, so a larger
                 * value still means that. */
                int v = atoi(optarg);
                if (v <= 0) {
                    fprintf(stderr, "ping: invalid argument: '%s'\n", optarg);
                    return 2;
                }
                if (v <= 255) {
                    extra.ttl = v;
                } else {
                    timeout_ms = v;
                }
                break;
            }
            case 'W': {
                double secs = 0.0;
                if (!smallcluePingParseSeconds(optarg, 0.0, &secs)) {
                    fprintf(stderr, "ping: invalid argument: '%s'\n", optarg);
                    return 2;
                }
                timeout_ms = secs * 1000.0 > (double)INT_MAX ? INT_MAX : (int)(secs * 1000.0 + 0.5);
                if (timeout_ms < 1) {
                    timeout_ms = 1;
                }
                break;
            }
            case 'w':
                if (!smallcluePingParseSeconds(optarg, 0.0, &deadline_s)) {
                    fprintf(stderr, "ping: invalid argument: '%s'\n", optarg);
                    return 2;
                }
                break;
            case 'i':
                if (!smallcluePingParseSeconds(optarg, 0.0, &interval_s)) {
                    fprintf(stderr, "ping: invalid argument: '%s'\n", optarg);
                    return 2;
                }
                break;
            case 's': {
                char *end = NULL;
                long v = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || v < 0 || v > SMALLCLUE_PING_PAYLOAD_MAX) {
                    fprintf(stderr, "ping: invalid argument: '%s': out of range: 0 <= value <= %d\n",
                            optarg, SMALLCLUE_PING_PAYLOAD_MAX);
                    return 2;
                }
                extra.payload = (size_t)v;
                break;
            }
            case 'I': {
                /* An address to send from is bound; an interface name is
                 * taken as said, there being one way out of here. */
                struct sockaddr_in *in4 = (struct sockaddr_in *)&extra.source;
                struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&extra.source;
                memset(&extra.source, 0, sizeof(extra.source));
                extra.source_len = 0;
                if (inet_pton(AF_INET, optarg, &in4->sin_addr) == 1) {
                    in4->sin_family = AF_INET;
                    extra.source_len = sizeof(*in4);
                } else {
                    memset(&extra.source, 0, sizeof(extra.source));
                    if (inet_pton(AF_INET6, optarg, &in6->sin6_addr) == 1) {
                        in6->sin6_family = AF_INET6;
                        extra.source_len = sizeof(*in6);
                    }
                }
                break;
            }
            case 'q':
                quiet = true;
                break;
            case 'D':
                timestamps = true;
                break;
            case 'n': case 'v': case 'A': case 'U': case 'O': case 'b':
            case 'a': case 'd': case 'r': case 'R': case 'L':
                break;
            default:
                fputs(usage, stderr);
                return 2;
        }
    }
    if (optind >= argc) {
        fputs(usage, stderr);
        return 2;
    }
    /* A deadline with no count is "until the deadline", as on Linux. */
    bool unlimited = deadline_s > 0.0 && !countGiven;

    const char *host = argv[optind];
#if defined(PSCAL_TARGET_IOS)
    if (PSCALRuntimePingHost) {
        char *output = NULL;
        int runtimeCount = count;
        if (unlimited) {
            double n = deadline_s / (interval_s > 0.01 ? interval_s : 0.01);
            runtimeCount = n < 1.0 ? 1 : (n > 1000.0 ? 1000 : (int)n);
        }
        int status = PSCALRuntimePingHost(host, runtimeCount, timeout_ms, &output);
        if (output) {
            fputs(output, stdout);
            free(output);
        }
        return status;
    }
#endif

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;

    struct addrinfo *res = NULL;
    int gai = pscalHostsGetAddrInfo(host, NULL, &hints, &res);
    if (gai != 0) {
        fprintf(stderr, "ping: %s: %s\n", host, gai_strerror(gai));
        return 2;
    }

    /* The first address this host can route to, as Linux's resolver orders
     * them (RFC 6724 rule 1, "avoid unusable destinations"): a connected UDP
     * socket sends nothing, and its connect() fails at once when there is no
     * route. An AAAA answer on a network with no IPv6 route otherwise wins
     * just by being first, and every packet is "No route to host". */
    struct addrinfo *selected = NULL;
    struct addrinfo *firstUsable = NULL;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (!smallcluePingCandidate(ai, forceFamily)) continue;
        if (!firstUsable) firstUsable = ai;
        if (smallcluePingRoutable(ai)) {
            selected = ai;
            break;
        }
    }
    if (!selected) {
        selected = firstUsable;
    }
    if (!selected) {
        fprintf(stderr, "ping: %s: no ICMP-capable address resolved\n", host);
        pscalHostsFreeAddrInfo(res);
        return 2;
    }

    struct sockaddr_storage target_addr;
    socklen_t target_len = (socklen_t)selected->ai_addrlen;
    memcpy(&target_addr, selected->ai_addr, target_len);
    int family = selected->ai_family;

    char addrbuf[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&target_addr, target_len,
            addrbuf, sizeof(addrbuf), NULL, 0, NI_NUMERICHOST) != 0) {
        strncpy(addrbuf, "unknown", sizeof(addrbuf));
        addrbuf[sizeof(addrbuf) - 1] = '\0';
    }

    printf("PING %s (%s): %zu data bytes\n", host, addrbuf, extra.payload);
    fflush(stdout);

    int transmitted = 0;
    int successes = 0;
    double min_ms = 0.0;
    double max_ms = 0.0;
    double total_ms = 0.0;
    uint16_t ident = (uint16_t)(getpid() & 0xffff);
    double began_ms = smallcluePingNowMs();
    double deadline_ms = deadline_s * 1000.0;

    for (int i = 0; unlimited || i < count; ++i) {
        int wait_ms = timeout_ms;
        if (deadline_s > 0.0) {
            double left = deadline_ms - (smallcluePingNowMs() - began_ms);
            if (left <= 0.0) {
                break;
            }
            /* No reply is waited for past the deadline. */
            if (left < (double)wait_ms) {
                wait_ms = (int)left;
            }
        }
        double elapsed_ms = 0.0;
        size_t reply_len = 0;
        transmitted++;
        int rc = smallcluePingAttempt(family, (struct sockaddr *)&target_addr, target_len,
            wait_ms, ident, (uint16_t)(i + 1), &extra, &elapsed_ms, &reply_len);
        int attemptErrno = errno;
        /* A route the probe could not see (it said yes and the send said no):
         * before anything has answered, move on to the next address, as
         * iputils' ping does, rather than report every packet lost. */
        if (rc != 0 && successes == 0 && i == 0 &&
            (attemptErrno == ENETUNREACH || attemptErrno == EHOSTUNREACH ||
             attemptErrno == EADDRNOTAVAIL)) {
            struct addrinfo *next = NULL;
            for (struct addrinfo *ai = selected->ai_next; ai; ai = ai->ai_next) {
                if (smallcluePingCandidate(ai, forceFamily) && ai->ai_family != family) {
                    next = ai;
                    break;
                }
            }
            if (next) {
                selected = next;
                target_len = (socklen_t)selected->ai_addrlen;
                memcpy(&target_addr, selected->ai_addr, target_len);
                family = selected->ai_family;
                if (getnameinfo((struct sockaddr *)&target_addr, target_len,
                        addrbuf, sizeof(addrbuf), NULL, 0, NI_NUMERICHOST) != 0) {
                    strncpy(addrbuf, "unknown", sizeof(addrbuf));
                    addrbuf[sizeof(addrbuf) - 1] = '\0';
                }
                printf("PING %s (%s): %zu data bytes\n", host, addrbuf, extra.payload);
                fflush(stdout);
                transmitted = 0;
                i = -1;
                continue;
            }
        }
        if (rc == 0) {
            successes++;
            if (successes == 1 || elapsed_ms < min_ms) {
                min_ms = elapsed_ms;
            }
            if (elapsed_ms > max_ms) {
                max_ms = elapsed_ms;
            }
            total_ms += elapsed_ms;
        }
        if (!quiet) {
            if (timestamps) {
                struct timeval now;
                gettimeofday(&now, NULL);
                printf("[%lld.%06d] ", (long long)now.tv_sec, (int)now.tv_usec);
            }
            if (rc == 0) {
                printf("%zu bytes from %s: icmp_seq=%d time=%.3f ms\n",
                    reply_len, addrbuf, i + 1, elapsed_ms);
            } else {
                printf("Request timeout for icmp_seq %d (%s)\n", i + 1, strerror(attemptErrno));
            }
            fflush(stdout);
        }
        if (!unlimited && i + 1 >= count) {
            break;
        }
        double pause_ms = interval_s * 1000.0;
        if (deadline_s > 0.0) {
            double left = deadline_ms - (smallcluePingNowMs() - began_ms);
            if (left <= 0.0) {
                break;
            }
            if (pause_ms > left) {
                pause_ms = left;
            }
        }
        if (pause_ms >= 1.0) {
            struct timespec pause;
            pause.tv_sec = (time_t)(pause_ms / 1000.0);
            pause.tv_nsec = (long)((pause_ms - (double)pause.tv_sec * 1000.0) * 1e6);
            nanosleep(&pause, NULL);
        }
    }

    /* The loss as Linux's ping writes it -- "0%", "50%", "33.3333%" -- which
     * is what `grep -o '[0-9]*% packet loss'` in a script is written for. */
    printf("--- %s ping statistics ---\n", host);
    printf("%d packets transmitted, %d packets received, %g%% packet loss\n",
        transmitted, successes,
        transmitted > 0 ? ((double)(transmitted - successes) * 100.0 / (double)transmitted) : 0.0);
    if (successes > 0) {
        printf("round-trip min/avg/max = %.3f/%.3f/%.3f ms\n",
            min_ms, total_ms / (double)successes, max_ms);
    }

    pscalHostsFreeAddrInfo(res);
    /* Linux's rule: no reply at all is 1, and so is a count that the deadline
     * cut short of its replies. */
    if (successes == 0) {
        return 1;
    }
    if (deadline_s > 0.0 && countGiven && successes < count) {
        return 1;
    }
    return 0;
}

#define TELNET_DEFAULT_PORT 23
#define TELNET_BUF_SIZE 4096

/* Telnet protocol constants (RFC 854) -- defined locally rather than
 * pulled from <arpa/telnet.h> since that header isn't guaranteed to
 * exist on every target libc (e.g. musl, used on the actual deployment
 * target). Only the handful this minimal client actually needs. */
#define TELNET_IAC  255
#define TELNET_DONT 254
#define TELNET_DO   253
#define TELNET_WONT 252
#define TELNET_WILL 251
#define TELNET_SB   250
#define TELNET_SE   240

typedef enum {
    TELNET_PARSE_DATA,
    TELNET_PARSE_IAC,
    TELNET_PARSE_CMD,   /* saw IAC DO/DONT/WILL/WONT, waiting for the option byte */
    TELNET_PARSE_SB,     /* inside IAC SB ... waiting for IAC SE to close it */
    TELNET_PARSE_SB_IAC, /* inside SB, saw an IAC, check if next is SE */
} SmallclueTelnetParseState;

typedef struct {
    SmallclueTelnetParseState state;
    unsigned char pendingCmd; /* the DO/DONT/WILL/WONT byte, valid in TELNET_PARSE_CMD */
} SmallclueTelnetParser;

/* Feeds one byte of server output through the telnet negotiation state
 * machine. Plain data bytes are appended to `out`; IAC-prefixed option
 * negotiation (DO/DONT/WILL/WONT <option>) is intercepted and answered
 * immediately on `sock` (this client declines every option: WONT in
 * reply to DO, DONT in reply to WILL -- the standard minimal-client
 * response when there's nothing to actually negotiate), and IAC SB ...
 * IAC SE subnegotiation blocks are consumed without being echoed. A
 * doubled IAC IAC in the data stream is the escape for a literal 0xFF
 * byte and is unescaped back to a single 0xFF. */
static void smallclueTelnetFeedByte(SmallclueTelnetParser *p, unsigned char c, int sock,
                                    unsigned char *out, size_t *outLen) {
    switch (p->state) {
        case TELNET_PARSE_DATA:
            if (c == TELNET_IAC) {
                p->state = TELNET_PARSE_IAC;
            } else {
                out[(*outLen)++] = c;
            }
            break;
        case TELNET_PARSE_IAC:
            if (c == TELNET_IAC) {
                out[(*outLen)++] = TELNET_IAC;
                p->state = TELNET_PARSE_DATA;
            } else if (c == TELNET_DO || c == TELNET_DONT || c == TELNET_WILL || c == TELNET_WONT) {
                p->pendingCmd = c;
                p->state = TELNET_PARSE_CMD;
            } else if (c == TELNET_SB) {
                p->state = TELNET_PARSE_SB;
            } else {
                /* Single-byte commands (NOP, AYT, etc.) and anything else
                 * unrecognized: consume and return to plain data. */
                p->state = TELNET_PARSE_DATA;
            }
            break;
        case TELNET_PARSE_CMD: {
            unsigned char reply[3] = { TELNET_IAC, 0, c };
            if (p->pendingCmd == TELNET_DO) {
                reply[1] = TELNET_WONT;
                (void)write(sock, reply, sizeof(reply));
            } else if (p->pendingCmd == TELNET_WILL) {
                reply[1] = TELNET_DONT;
                (void)write(sock, reply, sizeof(reply));
            }
            /* DONT/WONT from the server need no reply -- we already
             * aren't doing whatever it is. */
            p->state = TELNET_PARSE_DATA;
            break;
        }
        case TELNET_PARSE_SB:
            if (c == TELNET_IAC) {
                p->state = TELNET_PARSE_SB_IAC;
            }
            break;
        case TELNET_PARSE_SB_IAC:
            if (c == TELNET_SE) {
                p->state = TELNET_PARSE_DATA;
            } else {
                /* Not actually the closing IAC SE -- back into the
                 * subnegotiation body. */
                p->state = TELNET_PARSE_SB;
            }
            break;
    }
}

static int smallclueTelnetCommand(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    smallclueResetGetopt();
    int port = TELNET_DEFAULT_PORT;
    int opt;
    while ((opt = getopt(argc, argv, "p:")) != -1) {
        switch (opt) {
            case 'p':
                port = atoi(optarg);
                if (port <= 0 || port > 65535) {
                    fprintf(stderr, "telnet: invalid port '%s'\n", optarg);
                    return 1;
                }
                break;
            default:
                fprintf(stderr, "usage: telnet [-p PORT] HOST\n");
                return 1;
        }
    }
    if (optind >= argc) {
        fprintf(stderr, "usage: telnet [-p PORT] HOST [PORT]\n");
        return 1;
    }
    const char *host = argv[optind];
    /* `telnet HOST PORT` -- the form every telnet since 4.2BSD has taken, and
     * the one people actually type. Without it the port was silently ignored
     * and `telnet example.com 80` went to port 23 and hung, which reads as a
     * broken telnet rather than as an unsupported spelling. -p still works and
     * wins if both are given, since it was here first. */
    if (optind + 1 < argc && port == TELNET_DEFAULT_PORT) {
        const char *spec = argv[optind + 1];
        char *end = NULL;
        long parsed = strtol(spec, &end, 10);
        if (end == spec || *end != '\0' || parsed <= 0 || parsed > 65535) {
            fprintf(stderr, "telnet: invalid port '%s'\n", spec);
            return 1;
        }
        port = (int) parsed;
    }
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    struct addrinfo *res = NULL;
    int gai = pscalHostsGetAddrInfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "telnet: %s: %s\n", host, gai_strerror(gai));
        return 1;
    }

    int sock = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock < 0) {
            continue;
        }
        if (connect(sock, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }
    pscalHostsFreeAddrInfo(res);
    if (sock < 0) {
        fprintf(stderr, "telnet: unable to connect to %s:%d\n", host, port);
        return 1;
    }

    int status = 0;
    bool running = true;
    SmallclueTelnetParser parser;
    memset(&parser, 0, sizeof(parser));
    parser.state = TELNET_PARSE_DATA;
    while (running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        FD_SET(STDIN_FILENO, &rfds);
        int maxfd = (sock > STDIN_FILENO) ? sock : STDIN_FILENO;
        int rv = select(maxfd + 1, &rfds, NULL, NULL, NULL);
        if (rv < 0) {
            if (errno == EINTR) continue;
            status = 1;
            break;
        }
        if (FD_ISSET(sock, &rfds)) {
            unsigned char buf[TELNET_BUF_SIZE];
            ssize_t n = read(sock, buf, sizeof(buf));
            if (n <= 0) {
                running = false;
            } else {
                unsigned char plain[TELNET_BUF_SIZE];
                size_t plainLen = 0;
                for (ssize_t i = 0; i < n; ++i) {
                    smallclueTelnetFeedByte(&parser, buf[i], sock, plain, &plainLen);
                }
                ssize_t off = 0;
                while (off < (ssize_t)plainLen) {
                    ssize_t w = write(STDOUT_FILENO, plain + off, plainLen - (size_t)off);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        running = false;
                        status = 1;
                        break;
                    }
                    off += w;
                }
            }
        }
        if (FD_ISSET(STDIN_FILENO, &rfds)) {
            char buf[TELNET_BUF_SIZE];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) {
                shutdown(sock, SHUT_WR);
            } else {
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(sock, buf + off, (size_t)(n - off));
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        running = false;
                        status = 1;
                        break;
                    }
                    off += w;
                }
            }
        }
    }
    close(sock);
    return status;
}

static int smallclueTracerouteCommand(int argc, char **argv) {
    // Simple, in-process traceroute using UDP probes and ICMP replies (IPv4 only).
    smallclueResetGetopt();
    int max_hops = 30;
    int probes = 3;
    int timeout_ms = 1500;
    int dest_port = 33434;

    int opt;
    while ((opt = getopt(argc, argv, "m:q:w:p:")) != -1) {
        switch (opt) {
            case 'm': max_hops = atoi(optarg); break;
            case 'q': probes = atoi(optarg); break;
            case 'w': timeout_ms = atoi(optarg); break;
            case 'p': dest_port = atoi(optarg); break;
            default:
                fprintf(stderr, "usage: traceroute [-m max_hops] [-q probes] [-w timeout_ms] [-p port] HOST\n");
                return 1;
        }
    }
    if (optind >= argc) {
        fprintf(stderr, "usage: traceroute [-m max_hops] [-q probes] [-w timeout_ms] [-p port] HOST\n");
        return 1;
    }
    const char *host = argv[optind];
#if defined(PSCAL_TARGET_IOS)
    pthread_t bypass_tid = pthread_self();
    vprocRegisterInterposeBypassThread(bypass_tid);
#endif

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%d", dest_port);
    int gai = pscalHostsGetAddrInfo(host, portbuf, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "traceroute: %s: %s\n", host, gai_strerror(gai));
#if defined(PSCAL_TARGET_IOS)
        vprocUnregisterInterposeBypassThread(bypass_tid);
#endif
        return 1;
    }

    int recv_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (recv_sock < 0) {
        fprintf(stderr, "traceroute: unable to open ICMP socket: %s\n", strerror(errno));
        pscalHostsFreeAddrInfo(res);
#if defined(PSCAL_TARGET_IOS)
        vprocUnregisterInterposeBypassThread(bypass_tid);
#endif
        return 1;
    }

    int send_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (send_sock < 0) {
        fprintf(stderr, "traceroute: unable to open UDP socket: %s\n", strerror(errno));
        close(recv_sock);
        pscalHostsFreeAddrInfo(res);
#if defined(PSCAL_TARGET_IOS)
        vprocUnregisterInterposeBypassThread(bypass_tid);
#endif
        return 1;
    }

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(recv_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    printf("traceroute to %s (%s), %d hops max\n", host,
           inet_ntoa(((struct sockaddr_in *)res->ai_addr)->sin_addr), max_hops);

    bool reached = false;
    for (int ttl = 1; ttl <= max_hops && !reached; ttl++) {
        if (setsockopt(send_sock, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) < 0) {
            fprintf(stderr, "traceroute: setsockopt(IP_TTL) failed: %s\n", strerror(errno));
            break;
        }

        printf("%2d ", ttl);
        fflush(stdout);
        bool got_reply = false;

        for (int p = 0; p < probes; p++) {
            struct sockaddr_in dest;
            memcpy(&dest, res->ai_addr, sizeof(dest));
            dest.sin_port = htons((uint16_t)(dest_port + ttl + p));

            struct timeval start, end;
            gettimeofday(&start, NULL);
            sendto(send_sock, "", 0, 0, (struct sockaddr *)&dest, sizeof(dest));

            unsigned char buf[1500];
            struct sockaddr_in reply_addr;
            socklen_t rlen = sizeof(reply_addr);
            ssize_t n = recvfrom(recv_sock, buf, sizeof(buf), 0, (struct sockaddr *)&reply_addr, &rlen);
            if (n < (ssize_t)ICMP_MINLEN) {
                printf(" *");
                fflush(stdout);
                continue;
            }

            gettimeofday(&end, NULL);
            double rtt = (end.tv_sec - start.tv_sec) * 1000.0 + (end.tv_usec - start.tv_usec) / 1000.0;

            /* Whether the outer IP header comes with the datagram is a
             * property of the stack, not of the protocol: a BSD raw socket
             * delivers it, Linux's unprivileged ping socket strips it, and
             * AOK-Workstation strips it too (its kernel sets IP_STRIPHDR on every
             * AF_INET SOCK_DGRAM socket). This used to assume the BSD form
             * and require 48 bytes, so a stripped 36-byte ICMP
             * time-exceeded was discarded and EVERY hop printed `*`.
             *
             * Detected per packet rather than by #ifdef, and the same way
             * smallcluePingDecodeReply already does it: an IPv4 header
             * begins with version 4 in the high nibble, and no ICMP type
             * this reads (11 time-exceeded, 3 unreachable) can be mistaken
             * for one. */
            size_t icmp_off = 0;
            if (n >= (ssize_t)(sizeof(struct ip) + ICMP_MINLEN)) {
                const struct ip *ip_hdr = (const struct ip *)buf;
                if (ip_hdr->ip_v == 4) {
                    size_t ip_hdr_len = (size_t)ip_hdr->ip_hl << 2;
                    if (ip_hdr_len >= sizeof(struct ip) &&
                            n >= (ssize_t)(ip_hdr_len + ICMP_MINLEN)) {
                        icmp_off = ip_hdr_len;
                    }
                }
            }
            struct icmp *icmp_hdr = (struct icmp *)(buf + icmp_off);

            printf(" %s  %.3f ms", inet_ntoa(reply_addr.sin_addr), rtt);
            got_reply = true;

            if (icmp_hdr->icmp_type == ICMP_UNREACH && icmp_hdr->icmp_code == ICMP_UNREACH_PORT) {
                reached = true;
            }
        }

        if (!got_reply) {
            printf(" *");
        }
        printf("\n");
    }

    close(send_sock);
    close(recv_sock);
    pscalHostsFreeAddrInfo(res);
#if defined(PSCAL_TARGET_IOS)
    vprocUnregisterInterposeBypassThread(bypass_tid);
#endif
    return reached ? 0 : 1;
}

#if defined(PSCAL_TARGET_IOS)
static bool smallclueParseRuntimeLogLine(const char *line, time_t *out_seconds, int *out_millis, const char **out_message) {
    if (!line || line[0] != '[') {
        return false;
    }
    const char *end = strchr(line, ']');
    if (!end) {
        return false;
    }
    const char *ts_start = line + 1;
    const char *dot = memchr(ts_start, '.', (size_t)(end - ts_start));
    if (!dot) {
        return false;
    }
    errno = 0;
    char *sec_end = NULL;
    long long seconds = strtoll(ts_start, &sec_end, 10);
    if (errno != 0 || sec_end != dot) {
        return false;
    }
    const char *ms_start = dot + 1;
    if (ms_start >= end) {
        return false;
    }
    int millis = 0;
    int digits = 0;
    for (const char *p = ms_start; p < end; ++p) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
        if (digits < 3) {
            millis = (millis * 10) + (*p - '0');
        }
        digits++;
    }
    if (digits == 0) {
        return false;
    }
    if (digits == 1) {
        millis *= 100;
    } else if (digits == 2) {
        millis *= 10;
    }
    if (out_seconds) {
        *out_seconds = (time_t)seconds;
    }
    if (out_millis) {
        *out_millis = millis;
    }
    if (out_message) {
        const char *message = end + 1;
        if (*message == ' ') {
            message++;
        }
        *out_message = message;
    }
    return true;
}

static void smallclueDmesgPrintLineHuman(const char *line) {
    time_t seconds = 0;
    int millis = 0;
    const char *message = NULL;
    if (!smallclueParseRuntimeLogLine(line, &seconds, &millis, &message)) {
        fputs(line, stdout);
        fputc('\n', stdout);
        return;
    }
    struct tm tm_val;
    char time_buf[64];
    if (!localtime_r(&seconds, &tm_val) ||
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_val) == 0) {
        fputs(line, stdout);
        fputc('\n', stdout);
        return;
    }
    if (message && *message) {
        fprintf(stdout, "[%s.%03d] %s\n", time_buf, millis, message);
    } else {
        fprintf(stdout, "[%s.%03d]\n", time_buf, millis);
    }
}
#endif

static int smallclueDmesgCommand(int argc, char **argv) {
    static const char *usage =
        "usage: dmesg [-cTr] [-s BUFSIZE] [-n LEVEL]\n"
        "  -T human-readable timestamps   -c read then clear the buffer\n"
        "  -s read at most BUFSIZE bytes  -n set the console log level\n"
        "  -r raw output (already the default here)\n";
    int human = 0;
    int clear = 0;
    long consoleLevel = -1;
    long bufSize = 0;

    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (arg[1] == '-') {
            const char *lopt = arg + 2;
            const char *eq = strchr(lopt, '=');
            size_t nameLen = eq ? (size_t) (eq - lopt) : strlen(lopt);
            const char *value = eq ? eq + 1 : NULL;
            #define DMESG_LONG(n) (nameLen == strlen(n) && strncmp(lopt, n, nameLen) == 0)
            #define DMESG_NEED_VALUE(n) \
                do { \
                    if (!value) { \
                        if (argi + 1 >= argc) { \
                            fprintf(stderr, "dmesg: option '--%s' requires an argument\n", n); \
                            return 1; \
                        } \
                        value = argv[++argi]; \
                    } \
                } while (0)
            if (DMESG_LONG("ctime")) {
                human = 1;
            } else if (DMESG_LONG("clear") || DMESG_LONG("read-clear")) {
                clear = 1;
            } else if (DMESG_LONG("raw")) {
                /* This dmesg does not filter, so raw is what it already emits. */
            } else if (DMESG_LONG("buffer-size")) {
                DMESG_NEED_VALUE("buffer-size");
                bufSize = strtol(value, NULL, 10);
            } else if (DMESG_LONG("console-level")) {
                DMESG_NEED_VALUE("console-level");
                consoleLevel = strtol(value, NULL, 10);
            } else if (DMESG_LONG("help")) {
                fputs(usage, stdout);
                return 0;
            } else {
                fprintf(stderr, "dmesg: unrecognized option '%s'\n", arg);
                fputs(usage, stderr);
                return 1;
            }
            #undef DMESG_LONG
            #undef DMESG_NEED_VALUE
            continue;
        }
        bool consumedValue = false;
        for (const char *p = arg + 1; *p && !consumedValue; ++p) {
            const char *value = NULL;
            if (*p == 's' || *p == 'n') {
                if (p[1] != '\0') {
                    value = p + 1;
                } else if (argi + 1 < argc) {
                    value = argv[++argi];
                } else {
                    fprintf(stderr, "dmesg: option requires an argument -- %c\n", *p);
                    return 1;
                }
                consumedValue = true;
            }
            switch (*p) {
                case 'T': human = 1; break;
                case 'c': clear = 1; break;
                case 'r': break;
                case 's': bufSize = strtol(value, NULL, 10); break;
                case 'n': consoleLevel = strtol(value, NULL, 10); break;
                default:
                    fprintf(stderr, "dmesg: illegal option -- %c\n", *p);
                    fputs(usage, stderr);
                    return 1;
            }
        }
    }
    if (argi < argc) {
        fprintf(stderr, "dmesg: unexpected operand '%s'\n", argv[argi]);
        fputs(usage, stderr);
        return 1;
    }
    (void) clear;
    (void) consoleLevel;
    (void) bufSize;

#if defined(PSCAL_TARGET_IOS)
    if (pscalRuntimeCopySessionLog) {
        char *snapshot = pscalRuntimeCopySessionLog();
        if (snapshot) {
            if (!human) {
                fputs(snapshot, stdout);
                size_t len = strlen(snapshot);
                if (len > 0 && snapshot[len - 1] != '\n') {
                    fputc('\n', stdout);
                }
            } else {
                char *cursor = snapshot;
                while (cursor && *cursor) {
                    char *line_end = strchr(cursor, '\n');
                    if (line_end) {
                        *line_end = '\0';
                    }
                    if (*cursor != '\0') {
                        smallclueDmesgPrintLineHuman(cursor);
                    }
                    if (!line_end) {
                        break;
                    }
                    cursor = line_end + 1;
                }
            }
            fflush(stdout);
            free(snapshot);
            return 0;
        }
    }
    fprintf(stderr, "dmesg: session log unavailable\n");
    return 1;
/* SMALLCLUE_HAVE_KLOGCTL: the host is not Linux but klogctl reaches a Linux
   kernel anyway. AOK-Workstation compiles SmallCLUE as host (Darwin) code that runs
   against its own Linux guest, and routes klogctl to that guest's syslog(2) --
   so the question this branch asks is "can klogctl reach a ring buffer", not
   "was this compiled for Linux". Without it the #else below claimed dmesg was
   unsupported on a system whose own /usr/bin/dmesg worked. */
#elif defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HAVE_KLOGCTL)
    /* -n only sets the console level; it never prints, matching util-linux. */
    if (consoleLevel >= 0) {
        if (klogctl(8, NULL, (int) consoleLevel) < 0) { // SYSLOG_ACTION_CONSOLE_LEVEL
            perror("dmesg: klogctl console level");
            return 1;
        }
        return 0;
    }
    /* -s names the buffer to read into; without it, ask how big it needs to be. */
    int len = (bufSize > 0) ? (int) bufSize : klogctl(10, NULL, 0); // SYSLOG_ACTION_SIZE_BUFFER
    if (len < 0) {
        perror("dmesg: klogctl size");
        return 1;
    }
    char *buf = (char *)malloc((size_t)len + 1);
    if (!buf) {
        fprintf(stderr, "dmesg: out of memory\n");
        return 1;
    }
    int n = klogctl(clear ? 4 : 3, buf, len); // READ_CLEAR : READ_ALL
    if (n < 0) {
        perror("dmesg: klogctl read");
        free(buf);
        return 1;
    }
    buf[n] = 0;
    if (human) {
        /* -T: a line's "[Thu Oct  1 17:59:47 2026]" stamp is UTC (AOK-Workstation's
         * ring buffer writes it so); give it in the reader's zone. */
        for (char *line = buf; *line;) {
            char *end = strchr(line, '\n');
            if (end) *end = '\0';
            struct tm tm;
            memset(&tm, 0, sizeof(tm));
            const char *rest = line[0] == '[' ? strptime(line + 1, "%a %b %d %H:%M:%S %Y", &tm) : NULL;
            char stamp[64];
            time_t when;
            struct tm local;
            if (rest && *rest == ']' && (when = timegm(&tm)) != (time_t)-1 && localtime_r(&when, &local) &&
                strftime(stamp, sizeof(stamp), "%a %b %e %H:%M:%S %Y", &local)) {
                printf("[%s%s\n", stamp, rest);
            } else {
                printf("%s\n", line);
            }
            if (!end) break;
            line = end + 1;
        }
        free(buf);
        return 0;
    }
    fputs(buf, stdout);
    if (n > 0 && buf[n-1] != '\n') {
        putchar('\n');
    }
    free(buf);
    return 0;
#else
    fprintf(stderr, "dmesg: not supported on this platform\n");
    return 1;
#endif
}


static const char *smallcluePagerDisplayName(const char *path) {
    if (!path || !*path || strcmp(path, "(stdin)") == 0) {
        return "(stdin)";
    }
    const char *slash = strrchr(path, '/');
    if (slash && slash[1] != '\0') {
        return slash + 1;
    }
    return path;
}

/* less takes its default options from $LESS, and for this pager that is not a
 * nicety -- it is the only channel that exists. apt execs a bare pager name
 * with NO arguments (APT_PAGER, else PAGER, else `pager`), so -R can never
 * arrive on the command line. Debian sets LESS=-R -M -i, which is exactly why
 * `apt search` renders colour under the real less; without reading it here,
 * every SGR sequence came out as a literal ^[[32m.
 *
 * The string is read as less reads it: the dash of the first option may be left out, and systemd and git both do
 * (LESS=FRSXMK and LESS=FRX), an option that takes a string takes all up to a $, and -+X sets X back.
 *
 * Only -r, -R, -S and -F are acted on. The rest of what shows up in $LESS (-M, -i, -X, -K ...) selects behaviour
 * this pager does not have, and quietly ignoring a request for a status line beats refusing to page at all.
 *
 * Returns true if the last option still wants its string or number: on a command line that is the next argument. */
static bool pagerScanOptions(const char *p, unsigned *options) {
    static const struct {
        const char *name;
        unsigned option;
    } names[] = {
        {"RAW-CONTROL-CHARS", PAGER_RAW},
        {"raw-control-chars", PAGER_RAW},
        {"chop-long-lines", PAGER_CHOP},
        {"quit-if-one-screen", PAGER_ONE_SCREEN},
    };
    bool off = false;
    while (*p) {
        if (*p == ' ' || *p == '\t' || *p == '$') {
            off = false;
            p++;
        } else if (p[0] == '-' && p[1] == '-') {
            p += 2;
            off = *p == '+';
            p += off;
            size_t len = strcspn(p, " \t$=");
            for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
                if (strlen(names[i].name) == len && strncmp(p, names[i].name, len) == 0) {
                    *options = off ? *options & ~names[i].option : *options | names[i].option;
                }
            }
            p += p[len] == '=' ? strcspn(p, "$") : len;
            off = false;
        } else if (*p == '-') {
            off = p[1] == '+';
            p += 1 + off;
        } else if (*p == '+') {
            p += strcspn(p, " \t$"); /* a command to begin with, such as journalctl -e's +G */
        } else if (strchr("DkoOpPtT\"", *p)) {
            if (!p[1]) return true;
            p += strcspn(p, "$");
        } else if (strchr("bhjxyz#", *p)) {
            if (!p[1]) return true;
            p += 1 + strspn(p + 1, "0123456789.,");
        } else {
            unsigned option = *p == 'r' || *p == 'R' ? PAGER_RAW : *p == 'S' ? PAGER_CHOP : *p == 'F' ? PAGER_ONE_SCREEN : 0;
            *options = off ? *options & ~option : *options | option;
            p++;
        }
    }
    return false;
}

static int smallcluePagerCommand(int argc, char **argv) {
    const char *cmd_name = pager_command_name(argv && argc > 0 ? argv[0] : NULL);
    unsigned options = 0;
    const char *from_env = getenv("LESS");
    if (from_env) {
        pagerScanOptions(from_env, &options);
    }
    int first = 1;
    for (; first < argc && (argv[first][0] == '+' || (argv[first][0] == '-' && argv[first][1])); first++) {
        if (strcmp(argv[first], "--") == 0) {
            first++;
            break;
        }
        if (pagerScanOptions(argv[first], &options) && first + 1 < argc) {
            first++;
        }
    }
    if (argc - first > 1) {
        options &= ~(unsigned)PAGER_ONE_SCREEN; /* The next file would push this one away. */
    }

    int status = 0;
    int file_count = argc - first;
    if (first >= argc) {
        if (pscalRuntimeStdinIsInteractive()) {
            fprintf(stderr, "%s: missing filename\n", cmd_name);
            return 1;
        }
        return pager_file(cmd_name, "(stdin)", NULL, stdin, options);
    }
    for (int i = first; i < argc; ++i) {
        const char *path = argv[i];
        char detail[PATH_MAX + 32];
        const char *detail_ptr = NULL;
        if (file_count > 1) {
            snprintf(detail, sizeof(detail), "%s (%d/%d)",
                     smallcluePagerDisplayName(path && strcmp(path, "-") != 0 ? path : "(stdin)"),
                     (i - first) + 1,
                     file_count);
            detail_ptr = detail;
        }
        if (!path || strcmp(path, "-") == 0) {
            status |= pager_file(cmd_name, "(stdin)", detail_ptr, stdin, options);
            int exit_key = pagerLastExitKey();
            if (exit_key == 'Q' || exit_key == 3 || exit_key == 4) {
                break;
            }
            continue;
        }
        FILE *fp = fopen(path, "r");
        if (!fp) {
            fprintf(stderr, "%s: %s: %s\n", cmd_name, path, strerror(errno));
            status = 1;
            continue;
        }
        status |= pager_file(cmd_name, path, detail_ptr, fp, options);
        fclose(fp);
        {
            int exit_key = pagerLastExitKey();
            if (exit_key == 'Q' || exit_key == 3 || exit_key == 4) {
                break;
            }
        }
    }
    return status ? 1 : 0;
}

static int smallclueMarkdownCommand(int argc, char **argv) {
    smallclueResetGetopt();
    int list_only = 0;
    int interactive = 0;
    bool output_raw = false;
    int opt;
    while ((opt = getopt(argc, argv, "ilc")) != -1) {
        switch (opt) {
            case 'i':
                interactive = 1;
                break;
            case 'l':
                list_only = 1;
                break;
            case 'c':
                output_raw = true;
                break;
            default:
                fprintf(stderr, "usage: md [-i | -l | -c] [file|url ...]\n");
                return 1;
        }
    }
    if (interactive) {
        if (optind < argc) {
            fprintf(stderr, "md: -i cannot be combined with file arguments\n");
            return 1;
        }
        return markdownInteractiveSelectDocument();
    }
    if (list_only) {
        return smallclueMarkdownListDocuments();
    }
    if (optind >= argc) {
        if (!isatty(STDIN_FILENO)) {
            return smallclueMarkdownBrowseTarget("-", output_raw);
        }
        return smallclueMarkdownListDocuments();
    }
    int status = 0;
    int file_count = argc - optind;
    for (int i = optind; i < argc; ++i) {
        if (file_count > 1) {
            if (i > optind) {
                putchar('\n');
            }
            printf("==> %s <==\n", argv[i]);
        }
        status |= smallclueMarkdownBrowseTarget(argv[i], output_raw);
    }
    return status ? 1 : 0;
}

/* curl. Options as curl spells them, short ones bundled (-fsSL) and long ones
 * with or without "=": -o/-O, -L, -I, -i, -f, --fail-with-body, -s, -S, -w,
 * -D, -A, -e, -m, --connect-timeout, -X, -H, -d (and --data-raw,
 * --data-binary, --data-ascii, --data-urlencode, with @FILE), -G, -u, -k,
 * --retry, --url, -K, --create-dirs, --output-dir, --remote-name-all. The
 * first -o or -O belongs to the first URL, the second to the second and so on;
 * a URL without one goes to stdout.
 * Accepted and quiet: --compressed, -#, --progress-bar, -v (no trace),
 * --http1.1, --http2, --proto LIST, -N, -q, and -Z with its --parallel-max:
 * the transfers are made one after another. Exit status is curl's own code,
 * the last transfer's. */
static bool smallclueCurlAppend(char **buf, size_t *len, const char *add, size_t addLen, char sep) {
    size_t sepLen = (*len > 0 && sep) ? 1 : 0;
    char *grown = (char *)realloc(*buf, *len + sepLen + addLen + 1);
    if (!grown) {
        return false;
    }
    *buf = grown;
    if (sepLen) {
        (*buf)[(*len)++] = sep;
    }
    memcpy(*buf + *len, add, addLen);
    *len += addLen;
    (*buf)[*len] = '\0';
    return true;
}

/* -d @file reads the file (stripping CR and LF, as curl does for -d);
 * --data-binary @file reads it verbatim; @- is stdin. */
static char *smallclueCurlDataValue(const char *value, bool binary, bool raw, size_t *lenOut) {
    if (raw || value[0] != '@') {
        *lenOut = strlen(value);
        return gnuStrdup(value);
    }
    FILE *f = strcmp(value + 1, "-") == 0 ? stdin : fopen(value + 1, "rb");
    if (!f) {
        fprintf(stderr, "curl: Failed to open %s\n", value + 1);
        return NULL;
    }
    char *buf = NULL;
    size_t len = 0;
    char chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        for (size_t i = 0; i < n; i++) {
            if (!binary && (chunk[i] == '\n' || chunk[i] == '\r')) {
                continue;
            }
            if (!smallclueCurlAppend(&buf, &len, &chunk[i], 1, 0)) {
                break;
            }
        }
    }
    if (f != stdin) {
        fclose(f);
    }
    if (!buf) {
        buf = gnuStrdup("");
    }
    *lenOut = len;
    return buf;
}

/* --data-urlencode: "content", "=content", "name=content", "@file" or
 * "name@file". The name goes as it is and what follows it is encoded, a space
 * as "+", as curl does. */
static char *smallclueCurlUrlencodeValue(const char *value, size_t *lenOut) {
    const char *sep = strpbrk(value, "=@");
    size_t nameLen = sep ? (size_t)(sep - value) : 0;
    size_t contentLen = 0;
    char *content = sep && *sep == '@'
        ? smallclueCurlDataValue(sep, true, false, &contentLen)
        : smallclueCurlDataValue(sep ? sep + 1 : value, true, true, &contentLen);
    if (!content) {
        return NULL;
    }
    char *out = (char *)malloc(nameLen + 1 + contentLen * 3 + 1);
    if (!out) {
        free(content);
        return NULL;
    }
    size_t len = 0;
    if (nameLen > 0) {
        memcpy(out, value, nameLen);
        len = nameLen;
        out[len++] = '=';
    }
    for (size_t i = 0; i < contentLen; i++) {
        static const char hex[] = "0123456789ABCDEF";
        unsigned char c = (unsigned char)content[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~') {
            out[len++] = (char)c;
        } else if (c == ' ') {
            out[len++] = '+';
        } else {
            out[len++] = '%';
            out[len++] = hex[c >> 4];
            out[len++] = hex[c & 15];
        }
    }
    out[len] = '\0';
    free(content);
    *lenOut = len;
    return out;
}

/* Words made here rather than the caller's, or any list that grows. */
typedef struct {
    char **v;
    int n;
    int cap;
} SmallclueCurlWords;

static bool smallclueCurlWordsAdd(SmallclueCurlWords *w, char *word) {
    if (!word) {
        return false;
    }
    if (w->n == w->cap) {
        int cap = w->cap ? w->cap * 2 : 16;
        char **v = (char **)realloc(w->v, (size_t)cap * sizeof(char *));
        if (!v) {
            return false;
        }
        w->v = v;
        w->cap = cap;
    }
    w->v[w->n++] = word;
    return true;
}

/* The short options that take a value, and the long ones. */
static const char smallclueCurlShortValues[] = "oXHdueAwDmTK";

static bool smallclueCurlTakesValue(const char *name) {
    static const char *const takesValue[] = {
        "output", "request", "header", "data", "data-raw", "data-binary",
        "data-ascii", "data-urlencode", "user", "user-agent", "referer",
        "write-out", "proto", "dump-header", "max-time", "connect-timeout", "retry", "url",
        "retry-delay", "retry-max-time", "max-redirs", "cacert", "config", "output-dir",
        "parallel-max", NULL
    };
    for (int k = 0; takesValue[k]; k++) {
        if (!strcmp(name, takesValue[k])) return true;
    }
    return false;
}

/* -K: a file of options, one to a line. "url = value", "url: value" and
 * "url value" are --url value; -o value and --output value are written as on the
 * command line. A value with spaces is in quotes, where \" \\ \t \n \r \v mean
 * what they do in C. "#" begins a comment. The words the lines stand for are
 * added to `words`, a long option with its value as --name=value. False, having
 * said why, for a file that cannot be read or a line that cannot be right. */
static bool smallclueCurlReadConfig(const char *path, SmallclueCurlWords *words) {
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
    const char *wrong = NULL;
    char *line = NULL;
    size_t cap = 0;
    int number = 0;
    char *name = NULL;
    while (f && !wrong && getline(&line, &cap, f) >= 0) {
        number++;
        char *p = line;
        while (isspace((unsigned char)*p)) p++;
        if (!*p || *p == '#') {
            continue;
        }
        name = p;
        const bool dashed = *p == '-';
        while (*p && !isspace((unsigned char)*p) && (dashed || (*p != '=' && *p != ':'))) p++;
        char *nameEnd = p;
        while (*p && (isspace((unsigned char)*p) || (!dashed && (*p == '=' || *p == ':')))) p++;
        char *value = NULL;
        if (*p == '"') {
            char *to = value = ++p;
            for (; *p && *p != '"'; p++) {
                if (*p == '\\' && p[1]) {
                    p++;
                    *to++ = *p == 't' ? '\t' : *p == 'n' ? '\n' : *p == 'r' ? '\r' : *p == 'v' ? '\v' : *p;
                } else {
                    *to++ = *p;
                }
            }
            *to = '\0';
        } else if (*p && *p != '#') {
            value = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            *p = '\0';
        }
        *nameEnd = '\0';
        const bool isShort = dashed && name[1] != '-';
        const char *bare = dashed && !isShort ? name + 2 : name;
        /* -ofile and --output=file have theirs already. */
        const char *firstValued = isShort ? strpbrk(name + 1, smallclueCurlShortValues) : NULL;
        const bool takes = isShort ? firstValued && !firstValued[1] : smallclueCurlTakesValue(bare);
        if (takes && !value) {
            wrong = "requires parameter";
            break;
        }
        if (!takes && value) {
            wrong = "is unknown or takes no parameter";
            break;
        }
        bool ok;
        if (isShort) {
            ok = smallclueCurlWordsAdd(words, gnuStrdup(name)) &&
                 (!value || smallclueCurlWordsAdd(words, gnuStrdup(value)));
        } else {
            size_t l = strlen(bare) + (value ? strlen(value) : 0) + 4;
            char *word = (char *)malloc(l);
            if (word) {
                snprintf(word, l, "--%s%s%s", bare, value ? "=" : "", value ? value : "");
            }
            ok = smallclueCurlWordsAdd(words, word);
        }
        if (!ok) {
            wrong = "out of memory";
        }
    }
    if (wrong) {
        fprintf(stderr, "curl: %s:%d: '%s' %s\n", path, number, name, wrong);
    }
    const bool good = f && !wrong && !ferror(f);
    if (!good) {
        fprintf(stderr, "curl: cannot read config from '%s'\n", path);
    }
    if (f && f != stdin) {
        fclose(f);
    }
    free(line);
    return good;
}

/* --create-dirs: the directories on the way to `path`. */
static void smallclueCurlMakeDirs(const char *path) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    for (char *slash = dir + 1; *dir && *slash; slash++) {
        if (*slash == '/') {
            *slash = '\0';
            mkdir(dir, 0750);
            *slash = '/';
        }
    }
}

static int smallclueCurlCommand(int argc, char **argv) {
    /* The words to go through: the command line's, with a -K file's put in
     * where it was named. Those are `made`, and freed at the end. */
    SmallclueCurlWords args = {0}, made = {0}, urls = {0}, outputs = {0};
    int configEnd = 0, configCount = 0;
    /* Stands in `outputs` for -O. */
    char remoteName[] = ""; /* only its address counts */
    bool remoteNameAll = false, createDirs = false;
    const char *outputDir = NULL;
    const char *method = NULL;
    char **headers = NULL;
    int headerCount = 0, headerCap = 0;
    char *postData = NULL;
    size_t postDataLen = 0;
    const char *userpwd = NULL;
    bool insecureTls = false;
    char *caCert = NULL;
    size_t caCertLen = 0;
    bool getMode = false;
    int retries = 0;
    char *referer = NULL;
    SmallclueHttpRequestOptions reqOpts;
    memset(&reqOpts, 0, sizeof(reqOpts));
    reqOpts.noFollow = true;
    reqOpts.curlStatus = true;
    reqOpts.userAgent = "curl/8.24.0";
    int status = 0;

#define CURL_FAIL(code) do { status = (code); goto done; } while (0)
/* A mistake in the options: 2, or 26 for one in a -K file. */
#define CURL_USAGE() do { \
        if (i < configEnd) fprintf(stderr, "curl: option -K: error encountered when reading a file\n"); \
        CURL_FAIL(i < configEnd ? 26 : 2); \
    } while (0)
    for (int i = 0; i < argc; i++) {
        if (!smallclueCurlWordsAdd(&args, argv[i])) CURL_FAIL(27);
    }
    for (int i = 1; i < args.n; i++) {
        const char *arg = args.v[i];
        const char *config = NULL;
        if (arg[0] != '-' || arg[1] == '\0') {
            if (!smallclueCurlWordsAdd(&urls, args.v[i])) CURL_FAIL(27);
            continue;
        }
        /* Long options, as --name VALUE or --name=VALUE. */
        if (arg[1] == '-') {
            char name[64];
            const char *eq = strchr(arg, '=');
            size_t nlen = eq ? (size_t)(eq - arg - 2) : strlen(arg + 2);
            if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
            memcpy(name, arg + 2, nlen);
            name[nlen] = '\0';
            const char *value = eq ? eq + 1 : NULL;
            const bool needs = smallclueCurlTakesValue(name);
            if (needs && !value) {
                if (i + 1 >= args.n) {
                    fprintf(stderr, "curl: option --%s: requires parameter\n", name);
                    CURL_USAGE();
                }
                value = args.v[++i];
            }
            if (!strcmp(name, "output")) { if (!smallclueCurlWordsAdd(&outputs, (char *)value)) CURL_FAIL(27); }
            else if (!strcmp(name, "remote-name")) { if (!smallclueCurlWordsAdd(&outputs, remoteName)) CURL_FAIL(27); }
            else if (!strcmp(name, "remote-name-all")) remoteNameAll = true;
            else if (!strcmp(name, "output-dir")) outputDir = value;
            else if (!strcmp(name, "create-dirs")) createDirs = true;
            else if (!strcmp(name, "config")) config = value;
            else if (!strcmp(name, "location")) reqOpts.noFollow = false;
            else if (!strcmp(name, "head")) reqOpts.nobody = true;
            else if (!strcmp(name, "include")) reqOpts.includeHeaders = true;
            else if (!strcmp(name, "fail")) reqOpts.failOnError = true;
            else if (!strcmp(name, "fail-with-body")) reqOpts.failWithBody = true;
            else if (!strcmp(name, "silent")) reqOpts.silent = true;
            else if (!strcmp(name, "show-error")) reqOpts.showError = true;
            else if (!strcmp(name, "insecure")) insecureTls = true;
            else if (!strcmp(name, "cacert")) {
                free(caCert);
                caCert = smallclueReadCaFile(value, &caCertLen);
                if (!caCert) {
                    /* curl's own words and code for a CA file it cannot use. */
                    fprintf(stderr, "curl: (77) error setting certificate file: %s\n", value);
                    CURL_FAIL(77);
                }
            }
            else if (!strcmp(name, "get")) getMode = true;
            else if (!strcmp(name, "request")) method = value;
            else if (!strcmp(name, "user")) userpwd = value;
            else if (!strcmp(name, "user-agent")) reqOpts.userAgent = value;
            else if (!strcmp(name, "referer")) { free(referer); referer = NULL; size_t l = strlen(value) + 10; referer = malloc(l); if (referer) snprintf(referer, l, "Referer: %s", value); }
            else if (!strcmp(name, "write-out")) reqOpts.writeOut = value;
            else if (!strcmp(name, "dump-header")) reqOpts.dumpHeaderPath = value;
            else if (!strcmp(name, "max-time")) reqOpts.maxTime = (long)(strtod(value, NULL) + 0.999);
            else if (!strcmp(name, "connect-timeout")) reqOpts.connectTimeout = (long)(strtod(value, NULL) + 0.999);
            else if (!strcmp(name, "retry")) retries = atoi(value);
            else if (!strcmp(name, "url")) { if (!smallclueCurlWordsAdd(&urls, (char *)value)) CURL_FAIL(27); }
            else if (!strcmp(name, "header")) goto add_header_long;
            else if (!strcmp(name, "data") || !strcmp(name, "data-ascii") ||
                     !strcmp(name, "data-binary") || !strcmp(name, "data-raw") ||
                     !strcmp(name, "data-urlencode")) {
                bool binary = !strcmp(name, "data-binary");
                bool raw = !strcmp(name, "data-raw");
                size_t len = 0;
                char *v = !strcmp(name, "data-urlencode")
                    ? smallclueCurlUrlencodeValue(value, &len)
                    : smallclueCurlDataValue(value, binary, raw, &len);
                if (!v) CURL_FAIL(26);
                bool ok = smallclueCurlAppend(&postData, &postDataLen, v, len, '&');
                free(v);
                if (!ok) CURL_FAIL(27);
            }
            else if (!strcmp(name, "compressed") || !strcmp(name, "progress-bar") ||
                     !strcmp(name, "verbose") || !strcmp(name, "http1.1") ||
                     !strcmp(name, "http2") || !strcmp(name, "disable") ||
                     !strcmp(name, "parallel") || !strcmp(name, "parallel-max") ||
                     !strcmp(name, "parallel-immediate") ||
                     !strcmp(name, "no-buffer") || !strcmp(name, "globoff") ||
                     !strcmp(name, "retry-delay") || !strcmp(name, "retry-max-time") ||
                     !strcmp(name, "max-redirs") || !strcmp(name, "no-progress-meter") ||
                     !strcmp(name, "retry-connrefused") || !strcmp(name, "tlsv1.2") ||
                     !strcmp(name, "proto") || !strcmp(name, "ipv4") || !strcmp(name, "ipv6")) {
                /* nothing to do here */
            } else if (!strcmp(name, "help")) {
                fprintf(stdout, "usage: curl [options] url...\n");
                goto done;
            } else if (!strcmp(name, "version")) {
                printf("curl 8.24.0 (smallclue; NSURLSession)\nProtocols: http https\n");
                goto done;
            } else {
                fprintf(stderr, "curl: option --%s: is unknown\n", name);
                CURL_USAGE();
            }
            goto next;
add_header_long:
            if (headerCount == headerCap) {
                headerCap = headerCap ? headerCap * 2 : 8;
                char **resized = (char **)realloc(headers, (size_t)headerCap * sizeof(char *));
                if (!resized) CURL_FAIL(27);
                headers = resized;
            }
            headers[headerCount++] = (char *)value;
            continue;
        }
        /* Short options, bundled: -fsSL, -sSo file, -ofile. */
        for (const char *c = arg + 1; *c; c++) {
            char o = *c;
            const char *value = NULL;
            if (strchr(smallclueCurlShortValues, o)) {
                value = c[1] ? c + 1 : (i + 1 < args.n ? args.v[++i] : NULL);
                if (!value) {
                    fprintf(stderr, "curl: option -%c: requires parameter\n", o);
                    CURL_USAGE();
                }
            }
            switch (o) {
                case 'o': if (!smallclueCurlWordsAdd(&outputs, (char *)value)) CURL_FAIL(27); break;
                case 'O': if (!smallclueCurlWordsAdd(&outputs, remoteName)) CURL_FAIL(27); break;
                case 'K': config = value; break;
                case 'L': reqOpts.noFollow = false; break;
                case 'I': reqOpts.nobody = true; break;
                case 'i': reqOpts.includeHeaders = true; break;
                case 'f': reqOpts.failOnError = true; break;
                case 's': reqOpts.silent = true; break;
                case 'S': reqOpts.showError = true; break;
                case 'k': insecureTls = true; break;
                case 'G': getMode = true; break;
                case 'X': method = value; break;
                case 'u': userpwd = value; break;
                case 'A': reqOpts.userAgent = value; break;
                case 'w': reqOpts.writeOut = value; break;
                case 'D': reqOpts.dumpHeaderPath = value; break;
                case 'm': reqOpts.maxTime = (long)(strtod(value, NULL) + 0.999); break;
                case 'e': {
                    free(referer);
                    size_t l = strlen(value) + 10;
                    referer = malloc(l);
                    if (referer) snprintf(referer, l, "Referer: %s", value);
                    break;
                }
                case 'H':
                    if (headerCount == headerCap) {
                        headerCap = headerCap ? headerCap * 2 : 8;
                        char **resized = (char **)realloc(headers, (size_t)headerCap * sizeof(char *));
                        if (!resized) CURL_FAIL(27);
                        headers = resized;
                    }
                    headers[headerCount++] = (char *)value;
                    break;
                case 'd': {
                    size_t len = 0;
                    char *v = smallclueCurlDataValue(value, false, false, &len);
                    if (!v) CURL_FAIL(26);
                    bool ok = smallclueCurlAppend(&postData, &postDataLen, v, len, '&');
                    free(v);
                    if (!ok) CURL_FAIL(27);
                    break;
                }
                case 'T':
                    fprintf(stderr, "curl: -T (upload) is not supported by this curl\n");
                    CURL_USAGE();
                case '#': case 'v': case 'N': case 'g': case '4': case '6': case 'q': case 'Z': break;
                default:
                    fprintf(stderr, "curl: option -%c: is unknown\n", o);
                    CURL_USAGE();
            }
            if (value) {
                break;   /* the rest of this word was the value */
            }
        }
next:
        if (config) {
            /* Its words are next. (A file that names itself ends here too.) */
            const int before = made.n;
            if (++configCount > 16 || !smallclueCurlReadConfig(config, &made)) {
                fprintf(stderr, "curl: option -K: error encountered when reading a file\n");
                CURL_FAIL(26);
            }
            const int added = made.n - before, tail = args.n - (i + 1);
            for (int k = before; k < made.n; k++) {
                if (!smallclueCurlWordsAdd(&args, made.v[k])) CURL_FAIL(27);
            }
            memmove(args.v + i + 1 + added, args.v + i + 1, (size_t)tail * sizeof(char *));
            memcpy(args.v + i + 1, made.v + before, (size_t)added * sizeof(char *));
            configEnd = (configEnd > i + 1 ? configEnd : i + 1) + added;
        }
    }
    if (referer) {
        if (headerCount == headerCap) {
            headerCap = headerCap ? headerCap * 2 : 8;
            char **resized = (char **)realloc(headers, (size_t)headerCap * sizeof(char *));
            if (!resized) CURL_FAIL(27);
            headers = resized;
        }
        headers[headerCount++] = referer;
    }
    if (urls.n == 0) {
        fprintf(stderr, "curl: no URL specified\n");
        CURL_FAIL(2);
    }
    if (outputs.n > urls.n && !reqOpts.silent) {
        fprintf(stderr, "Warning: Got more output options than URLs\n");
    }
    reqOpts.method = method;
    reqOpts.headers = headers;
    reqOpts.headerCount = headerCount;
    reqOpts.postData = getMode ? NULL : postData;
    reqOpts.userpwd = userpwd;
    reqOpts.insecureTls = insecureTls;
    reqOpts.caCert = caCert;
    reqOpts.caCertLen = caCertLen;

    for (int u = 0; u < urls.n; ++u) {
        const char *url = urls.v[u];
        char *withQuery = NULL;
        if (getMode && postData) {
            /* -G: the data goes on the URL as a query string. */
            size_t l = strlen(url) + postDataLen + 2;
            withQuery = malloc(l);
            if (withQuery) {
                snprintf(withQuery, l, "%s%c%s", url, strchr(url, '?') ? '&' : '?', postData);
                url = withQuery;
            }
        }
        const char *destination = NULL;
        char derived[PATH_MAX];
        char placed[PATH_MAX * 2];
        if (u < outputs.n && outputs.v[u] != remoteName) {
            destination = outputs.v[u];
        } else if (u < outputs.n || remoteNameAll) {
            smallclueUrlSuggestFilename(urls.v[u], derived, sizeof(derived));
            destination = derived;
        }
        if (destination && strcmp(destination, "-") == 0) {
            destination = NULL;   /* stdout */
        }
        if (destination && outputDir) {
            snprintf(placed, sizeof(placed), "%s/%s", outputDir, destination);
            destination = placed;
        }
        if (destination && createDirs) {
            smallclueCurlMakeDirs(destination);
        }
        int rc = 0;
        for (int attempt = 0; attempt <= retries; attempt++) {
            rc = smallclueHttpFetch("curl", url, destination, &reqOpts);
            /* --retry: transient failures only, as curl's are. */
            if (rc != 6 && rc != 7 && rc != 28 && rc != 35 && rc != 56) {
                break;
            }
            if (attempt < retries) {
                sleep(1u << (attempt < 5 ? attempt : 5));
            }
        }
        free(withQuery);
        status = rc;
        if (rc >= 128) {
            break;
        }
    }
done:
#undef CURL_USAGE
#undef CURL_FAIL
    for (int k = 0; k < made.n; k++) {
        free(made.v[k]);
    }
    free(made.v);
    free(args.v);
    free(urls.v);
    free(outputs.v);
    free(headers);
    free(postData);
    free(referer);
    free(caCert);
    return status;
}

/* userpwdBuf holds "user:password" for --user/--password. It belongs to the
 * caller, which wipes it whichever way the download returns. */
static int smallclueWgetRun(int argc, char **argv, char *userpwdBuf, size_t userpwdSize) {
    const char *method = NULL;
    char **headers = NULL;
    int headerCount = 0, headerCap = 0;
    char *postData = NULL;
    const char *wgetUser = NULL;
    const char *wgetPassword = NULL;
    bool insecureTls = false;
    char *caCert = NULL;
    size_t caCertLen = 0;
    bool wgetQuiet = false;
    bool wgetSpider = false;
    bool wgetServerResponse = false;
    bool retryConnRefused = false;
    const char *userAgent = NULL;
    const char *prefixDir = NULL;
    const char *logPath = NULL;
    bool logAppend = false;
    /* Seconds; 0 = not given. --timeout is all three at once, as in wget. */
    long connectTimeout = 0, readTimeout = 0;
    int tries = 1;
    long waitRetry = 10;

    /* Real wget has no short forms for these, only --header=/--post-data=/
     * --method=/--user=/--password=/--no-check-certificate (repeated GNU
     * long options with no getopt()-friendly short equivalent) -- pull them
     * out before calling getopt(), gathering the survivors into a vector of
     * our own rather than compacting argv (see smallclueBorrowArgs). */
    int nargs = 0;
    /* Twice argc: --output-document=FILE becomes -O FILE, two words. */
    char **args = (char **)calloc((size_t)(argc > 0 ? argc : 0) * 2 + 1, sizeof(*args));
    if (!args) {
        fprintf(stderr, "wget: out of memory\n");
        do { free(caCert); return 1; } while (0);
    }
    if (argc > 0) {
        args[nargs++] = argv[0];
    }
    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--header=", 9) == 0) {
            if (headerCount == headerCap) {
                headerCap = headerCap ? headerCap * 2 : 8;
                char **resized = (char **)realloc(headers, (size_t)headerCap * sizeof(char *));
                if (!resized) {
                    fprintf(stderr, "wget: out of memory\n");
                    free(headers);
                    free(postData);
                    free(args);
                    do { free(caCert); return 1; } while (0);
                }
                headers = resized;
            }
            headers[headerCount++] = argv[i] + 9;
            continue;
        }
        if (strncmp(argv[i], "--post-data=", 12) == 0) {
            free(postData);
            postData = gnuStrdup(argv[i] + 12);
            continue;
        }
        if (strncmp(argv[i], "--method=", 9) == 0) {
            method = argv[i] + 9;
            continue;
        }
        if (strncmp(argv[i], "--user=", 7) == 0) {
            wgetUser = argv[i] + 7;
            continue;
        }
        if (strncmp(argv[i], "--password=", 11) == 0) {
            wgetPassword = argv[i] + 11;
            continue;
        }
        if (strcmp(argv[i], "--no-check-certificate") == 0) {
            insecureTls = true;
            continue;
        }
        if (strncmp(argv[i], "--ca-certificate=", 17) == 0) {
            free(caCert);
            caCert = smallclueReadCaFile(argv[i] + 17, &caCertLen);
            if (!caCert) {
                fprintf(stderr, "wget: cannot read the certificates in '%s': %s\n", argv[i] + 17, strerror(errno));
                do { free(caCert); return 1; } while (0);
            }
            continue;
        }
        /* Quietness and resumption, which this wget has no output or partial
         * files for -- accepted, so `wget -qO- URL | sh` works. */
        if (strcmp(argv[i], "--quiet") == 0) {
            wgetQuiet = true;
            continue;
        }
        if (strcmp(argv[i], "--no-verbose") == 0 ||
            strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "--continue") == 0 ||
            strcmp(argv[i], "--timestamping") == 0 || strcmp(argv[i], "--no-clobber") == 0 ||
            strcmp(argv[i], "--show-progress") == 0 || strncmp(argv[i], "--progress=", 11) == 0 ||
            /* Nothing here to switch off, or only one way to do it. */
            strcmp(argv[i], "--no-cache") == 0 || strcmp(argv[i], "--no-hsts") == 0 ||
            strcmp(argv[i], "--no-cookies") == 0 || strcmp(argv[i], "--no-proxy") == 0 ||
            strcmp(argv[i], "--no-dns-cache") == 0 || strcmp(argv[i], "--inet4-only") == 0 ||
            strcmp(argv[i], "--inet6-only") == 0 || strncmp(argv[i], "--max-redirect=", 15) == 0 ||
            strncmp(argv[i], "--wait=", 7) == 0) {
            continue;
        }
        if (strcmp(argv[i], "--spider") == 0) {
            wgetSpider = true;
            continue;
        }
        if (strcmp(argv[i], "--server-response") == 0) {
            wgetServerResponse = true;
            continue;
        }
        if (strcmp(argv[i], "--retry-connrefused") == 0) {
            retryConnRefused = true;
            continue;
        }
        if (strncmp(argv[i], "--waitretry=", 12) == 0) {
            waitRetry = strtol(argv[i] + 12, NULL, 10);
            if (waitRetry < 0) waitRetry = 0;
            continue;
        }
        /* The timeouts wget keeps apart; --timeout (-T below) is all of them. */
        if (strncmp(argv[i], "--connect-timeout=", 18) == 0 || strncmp(argv[i], "--dns-timeout=", 14) == 0) {
            long v = (long)(strtod(strchr(argv[i], '=') + 1, NULL) + 0.999);
            if (v > 0 && (connectTimeout == 0 || v > connectTimeout)) connectTimeout = v;
            continue;
        }
        if (strncmp(argv[i], "--read-timeout=", 15) == 0) {
            readTimeout = (long)(strtod(argv[i] + 15, NULL) + 0.999);
            continue;
        }
        {
            /* Long spellings of options getopt() takes below. */
            static const struct { const char *name; const char *shortOpt; } spelled[] = {
                {"--output-document=", "-O"}, {"--timeout=", "-T"}, {"--tries=", "-t"},
                {"--user-agent=", "-U"}, {"--directory-prefix=", "-P"},
                {"--output-file=", "-o"}, {"--append-output=", "-a"},
            };
            size_t k = 0;
            for (; k < sizeof(spelled) / sizeof(spelled[0]); k++) {
                size_t l = strlen(spelled[k].name);
                if (strncmp(argv[i], spelled[k].name, l) == 0) {
                    args[nargs++] = (char *)spelled[k].shortOpt;
                    args[nargs++] = argv[i] + l;
                    break;
                }
            }
            if (k < sizeof(spelled) / sizeof(spelled[0])) {
                continue;
            }
        }
        args[nargs++] = argv[i];
    }
    if (wgetUser) {
        snprintf(userpwdBuf, userpwdSize, "%s:%s", wgetUser, wgetPassword ? wgetPassword : "");
    }

    smallclueResetGetopt();
    const char *output_path = NULL;
    int opt;
    while ((opt = getopt(nargs, args, "O:qvncNT:t:U:P:o:a:w:S46")) != -1) {
        switch (opt) {
            case 'O':
                output_path = optarg;
                break;
            case 'q':
                wgetQuiet = true;
                break;
            case 'T': {
                /* Seconds for each wait on the network -- to connect, and
                 * for more of the answer -- not for the whole download. */
                char *end = NULL;
                double secs = strtod(optarg, &end);
                if (end == optarg || *end != '\0' || secs < 0) {
                    fprintf(stderr, "wget: invalid timeout '%s'\n", optarg);
                    free(headers);
                    free(postData);
                    free(args);
                    do { free(caCert); return 2; } while (0);
                }
                connectTimeout = readTimeout = (long)(secs + 0.999);
                break;
            }
            case 't': {
                char *end = NULL;
                long n = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || n < 0) {
                    fprintf(stderr, "wget: invalid number of tries '%s'\n", optarg);
                    free(headers);
                    free(postData);
                    free(args);
                    do { free(caCert); return 2; } while (0);
                }
                /* 0 is "for ever" to wget. */
                tries = (n == 0 || n > INT_MAX) ? INT_MAX : (int)n;
                break;
            }
            case 'U':
                userAgent = optarg;
                break;
            case 'P':
                prefixDir = optarg;
                break;
            case 'o': case 'a':
                logPath = optarg;
                logAppend = opt == 'a';
                break;
            case 'S':
                wgetServerResponse = true;
                break;
            case 'v': case 'n': case 'c': case 'N': case 'w': case '4': case '6':
                break;   /* -nv, -c, -N: see --no-verbose above */
            default:
                fprintf(stderr, "usage: wget [-q] [-O file] [-P dir] [-T seconds] [-t tries] [-U agent] [-S] [--spider]\n"
                                "            [--method=METHOD] [--header=HEADER]... [--post-data=DATA]\n"
                                "            [--user=USER] [--password=PASS] [--no-check-certificate] url...\n");
                free(headers);
                free(postData);
                free(args);
                do { free(caCert); return 2; } while (0);
        }
    }
    if (optind >= nargs) {
        fprintf(stderr, "wget: missing URL\n");
        free(headers);
        free(postData);
        free(args);
        do { free(caCert); return 1; } while (0);
    }
    if (output_path && (nargs - optind) != 1) {
        fprintf(stderr, "wget: -O is only supported with a single URL\n");
        free(headers);
        free(postData);
        free(args);
        do { free(caCert); return 1; } while (0);
    }

    SmallclueHttpRequestOptions reqOpts;
    memset(&reqOpts, 0, sizeof(reqOpts));
    reqOpts.method = method;
    reqOpts.headers = headers;
    reqOpts.headerCount = headerCount;
    reqOpts.postData = postData;
    reqOpts.userpwd = wgetUser ? userpwdBuf : NULL;
    reqOpts.insecureTls = insecureTls;
    reqOpts.caCert = caCert;
    reqOpts.caCertLen = caCertLen;
    reqOpts.userAgent = userAgent;
    reqOpts.connectTimeout = connectTimeout;
    reqOpts.idleTimeout = readTimeout;
    /* An error status is a failed download, as it is to wget (exit 8), not
     * the server's error page saved under the file's name. */
    reqOpts.failOnError = true;
    /* -q is quiet about failures too; the exit status says it. */
    reqOpts.silent = wgetQuiet;
    reqOpts.nobody = wgetSpider;
    if (wgetServerResponse) {
        reqOpts.dumpHeaderPath = "/dev/stderr";
    }
    int curlCode = 0;
    reqOpts.resultCode = &curlCode;

    /* -o/-a: wget's own lines go to a file. They are few here. */
    FILE *logFile = stderr;
    if (logPath) {
        logFile = fopen(logPath, logAppend ? "a" : "w");
        if (!logFile) {
            fprintf(stderr, "wget: %s: %s\n", logPath, strerror(errno));
            free(headers);
            free(postData);
            free(args);
            do { free(caCert); return 3; } while (0);
        }
    }
    if (prefixDir && *prefixDir && !output_path && !wgetSpider) {
        /* -P makes its directory, parents and all. */
        char dir[PATH_MAX];
        snprintf(dir, sizeof(dir), "%s", prefixDir);
        for (char *slash = dir + 1; *slash; slash++) {
            if (*slash == '/') {
                *slash = '\0';
                mkdir(dir, 0777);
                *slash = '/';
            }
        }
        mkdir(dir, 0777);
    }

    int status = 0;
    for (int i = optind; i < nargs; ++i) {
        const char *url = args[i];
        const char *destination = output_path;
        char derived[PATH_MAX];
        char prefixed[PATH_MAX];
        bool madeName = false;
        if (wgetSpider) {
            /* Only whether it is there: nothing is kept. */
            destination = "/dev/null";
        } else if (!destination) {
            smallclueUrlSuggestFilename(url, derived, sizeof(derived));
            destination = derived;
            if (prefixDir && *prefixDir) {
                snprintf(prefixed, sizeof(prefixed), "%s/%s", prefixDir, derived);
                destination = prefixed;
            }
            struct stat before;
            madeName = lstat(destination, &before) != 0;
        }
        int rc = 0;
        for (int attempt = 1; ; attempt++) {
            curlCode = 0;
            rc = smallclueHttpFetch("wget", url, destination, &reqOpts);
            if (rc == 0 || attempt >= tries) {
                break;
            }
            /* What wget tries again: the network letting go part-way or not
             * answering in time. An answer that is an error is final, and
             * so is a refused connection unless --retry-connrefused. */
            bool transient = curlCode == 6 || curlCode == 18 || curlCode == 28 || curlCode == 35 ||
                             curlCode == 52 || curlCode == 55 || curlCode == 56 ||
                             (curlCode == 7 && retryConnRefused);
            if (!transient) {
                break;
            }
            long pause = attempt < waitRetry ? attempt : waitRetry;
            if (pause > 0) {
                sleep((unsigned)pause);
            }
        }
        /* On stderr, as wget's own messages are: with -O- the download IS
         * stdout, and `wget -qO- URL | sh` must hand sh nothing else. */
        if (rc == 0 && !wgetQuiet) {
            if (wgetSpider) {
                fprintf(logFile, "Remote file exists: %s\n", url);
            } else {
                fprintf(logFile, "Saved %s -> %s\n", url,
                        destination && strcmp(destination, "-") != 0 ? destination : "(stdout)");
            }
        }
        if (rc != 0) {
            /* A name this run made for a download that did not happen is
             * not left behind empty. */
            struct stat after;
            if (madeName && lstat(destination, &after) == 0 && S_ISREG(after.st_mode) && after.st_size == 0) {
                unlink(destination);
            }
            if (rc >= 128) {
                status = rc;
                break;
            }
            /* wget's exit statuses: 8 the server said no, 5 TLS, 4 the
             * network; the first failure is the one reported. */
            int code = curlCode == 22 ? 8
                     : (curlCode == 35 || curlCode == 51 || curlCode == 58 || curlCode == 59 || curlCode == 60) ? 5
                     : (curlCode == 6 || curlCode == 7 || curlCode == 18 || curlCode == 28 ||
                        curlCode == 52 || curlCode == 55 || curlCode == 56) ? 4
                     : 1;
            if (status == 0) {
                status = code;
            }
        }
    }
    if (logFile != stderr) {
        fclose(logFile);
    }
    free(headers);
    free(postData);
    free(args);
    do { free(caCert); return status; } while (0);
}

static int smallclueWgetCommand(int argc, char **argv) {
    char userpwdBuf[512];
    userpwdBuf[0] = '\0';
    int status = smallclueWgetRun(argc, argv, userpwdBuf, sizeof(userpwdBuf));
    smallclueSecureMemzero(userpwdBuf, sizeof(userpwdBuf));
    return status;
}

static int smallclueClearCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    /* Clear screen and scrollback, then home cursor. */
    fputs("\x1b[3J\x1b[H\x1b[2J", stdout);
    fflush(stdout);
    return 0;
}

static bool smallclueParseInt(const char *text, int min, int max, int *out_value) {
    if (!text || !*text) {
        return false;
    }
    char *endptr = NULL;
    long value = strtol(text, &endptr, 10);
    if (!endptr || *endptr != '\0') {
        return false;
    }
    if (value < min || value > max) {
        return false;
    }
    if (out_value) {
        *out_value = (int)value;
    }
    return true;
}

static bool smallclueIsLeapYear(int year) {
    return ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0));
}

static int smallclueDaysInMonth(int month, int year) {
    static const int days_per_month[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 30;
    }
    if (month == 2 && smallclueIsLeapYear(year)) {
        return 29;
    }
    return days_per_month[month - 1];
}

/* Sakamoto's algorithm to determine the day of the week.
 * Returns 0 = Sunday, 1 = Monday, etc.
 * Replaces mktime() to avoid libc overhead and time zone dependencies.
 * Assumes m is 1-12. */
static int smallclueDayOfWeek(int d, int m, int y) {
    static const int t[] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    y -= m < 3;
    return (y + y/4 - y/100 + y/400 + t[m-1] + d) % 7;
}

static int smallclueFirstWeekdayOfMonth(int month, int year) {
    return smallclueDayOfWeek(1, month, year);
}

typedef struct {
    char lines[8][128]; /* Enough for text + ANSI codes */
} SmallclueCalMonthBlock;

static void smallclueCalRenderMonth(int month, int year, int highlight_day, SmallclueCalMonthBlock *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));

    struct tm tm_buf;
    memset(&tm_buf, 0, sizeof(tm_buf));
    tm_buf.tm_year = year - 1900;
    tm_buf.tm_mon = month - 1;
    tm_buf.tm_mday = 1;

    /* Line 0: Header (Month Year), centered in 20 chars */
    char header_text[64];
    if (strftime(header_text, sizeof(header_text), "%B %Y", &tm_buf) == 0) {
        snprintf(header_text, sizeof(header_text), "%d %d", month, year);
    }
    int len = (int)strlen(header_text);
    if (len > 20) len = 20;
    int pad_left = (20 - len) / 2;
    snprintf(out->lines[0], sizeof(out->lines[0]), "%*s%s", pad_left, "", header_text);

    /* Line 1: Day names */
    snprintf(out->lines[1], sizeof(out->lines[1]), "Su Mo Tu We Th Fr Sa");

    int first_wday = smallclueFirstWeekdayOfMonth(month, year);
    int days = smallclueDaysInMonth(month, year);

    int current_wday = 0;
    int line_idx = 2;
    char *ptr = out->lines[line_idx];
    size_t rem = sizeof(out->lines[line_idx]);

    /* Initial padding */
    for (current_wday = 0; current_wday < first_wday; ++current_wday) {
        int w = snprintf(ptr, rem, "   ");
        if (w > 0 && (size_t)w < rem) { ptr += w; rem -= w; }
    }

    /* Reverse video is the only thing that says "today", and when colour is
     * refused it goes away with nothing in its place. That is deliberate.
     *
     * A marker has nowhere to go. The block is exactly 20 columns wide and
     * smallclueCalPrintYear stacks three of them side by side, so a bracket or
     * a cursor character has to come out of a day's two columns or out of the
     * single separating space, and either one shifts a grid that readers and
     * parsers both expect. BSD cal's answer -- backspace overstrike, "_\b2_\b4"
     * -- would not survive that either: smallclueVisibleLength only skips CSI
     * sequences, so the extra bytes would count as visible and pull the year
     * layout apart.
     *
     * Dropping it also keeps a promise this applet has always kept. `cal | cat`
     * printed no marker before this change and prints none after, and macOS's
     * BSD cal drops its own marker off a terminal in the same way (both
     * measured). A reader who wants today's date has `date`. */
    int use_color = (highlight_day > 0 && smallclueColourWanted());
    for (int day = 1; day <= days; ++day) {
        char day_str[32];
        if (use_color && day == highlight_day) {
            snprintf(day_str, sizeof(day_str), "\x1b[7m%2d\x1b[0m", day);
        } else {
            snprintf(day_str, sizeof(day_str), "%2d", day);
        }

        int w = snprintf(ptr, rem, "%s", day_str);
        if (w > 0 && (size_t)w < rem) { ptr += w; rem -= w; }

        current_wday++;
        if (current_wday % 7 == 0) {
            /* End of week, move to next line */
            line_idx++;
            if (line_idx < 8) {
                ptr = out->lines[line_idx];
                rem = sizeof(out->lines[line_idx]);
            } else {
                break;
            }
        } else {
            /* Space between days */
            if (day < days) {
                int s = snprintf(ptr, rem, " ");
                if (s > 0 && (size_t)s < rem) { ptr += s; rem -= s; }
            }
        }
    }
}

static int smallclueVisibleLength(const char *s) {
    int len = 0;
    int in_esc = 0;
    if (!s) return 0;
    for (; *s; ++s) {
        if (*s == '\x1b') {
            in_esc = 1;
        } else if (in_esc) {
            if (*s == 'm') in_esc = 0;
        } else {
            len++;
        }
    }
    return len;
}

static void smallclueCalPrintYear(int year, int current_day, int current_month, int current_year) {
    /* Print year header centered.
       3 months side by side = 20*3 + 2*2 (padding) = 64 chars.
       Centered year: (64 - 4) / 2 = 30 spaces padding (approx)
    */
    if (year < 1 || year > 9999) return;

    /* 35 spaces seems about right to center 4 digits in 64 columns?
       64 - 4 = 60. 30 spaces.
    */
    printf("                              %d\n\n", year);

    for (int row = 0; row < 4; ++row) {
        int m_start = row * 3 + 1;
        SmallclueCalMonthBlock blocks[3];

        for (int i = 0; i < 3; ++i) {
            int m = m_start + i;
            int hl = (year == current_year && m == current_month) ? current_day : 0;
            smallclueCalRenderMonth(m, year, hl, &blocks[i]);
        }

        for (int line = 0; line < 8; ++line) {
            for (int i = 0; i < 3; ++i) {
                const char *text = blocks[i].lines[line];
                int vis_len = smallclueVisibleLength(text);
                fputs(text, stdout);
                if (i < 2) {
                    /* Pad to 20 chars, plus 2 spaces gap */
                    int pad = 20 - vis_len;
                    if (pad < 0) pad = 0;
                    for (int p = 0; p < pad + 2; ++p) putchar(' ');
                }
            }
            putchar('\n');
        }
        /* Extra newline between rows of months, if not last row */
        /* Standard cal doesn't seem to put extra lines, just the 8 lines of month grid?
           Wait, months have variable weeks (4-6).
           SmallclueCalRenderMonth puts lines into fixed 8 slots.
           If a month has 5 weeks, line 7 (index 6) might be empty.
           If a month has 6 weeks, line 8 (index 7) might be empty.
           We print all 8 lines to keep alignment.
        */
        /* Actually standard cal output separates rows of months by one empty line usually? */
        /* Let's see: reproduce_cal.sh output shows one empty line after the month. */
        /* I'll verify logic by running it. */
        /* A bit of vertical separation is good. */
        /* Note: standard cal output for year fits in terminal. */
    }
}

static int smallclueCalCommand(int argc, char **argv) {
    time_t now = time(NULL);
    struct tm tm_now_buf;
    struct tm *tm_now = localtime_r(&now, &tm_now_buf);

    int current_day = tm_now ? tm_now->tm_mday : 0;
    int current_month = tm_now ? tm_now->tm_mon + 1 : 0;
    int current_year_val = tm_now ? tm_now->tm_year + 1900 : 0;

    if (argc == 1) {
        /* cal: print current month */
        SmallclueCalMonthBlock block;
        smallclueCalRenderMonth(current_month, current_year_val, current_day, &block);
        for (int i = 0; i < 8; ++i) {
            /* Trim trailing whitespace for single month view? */
            /* Or just print. Standard cal trims trailing spaces. */
            printf("%s\n", block.lines[i]);
        }
        return 0;
    }

    if (argc == 2) {
        /* cal [year] */
        int year = 0;
        if (smallclueParseInt(argv[1], 1, 9999, &year)) {
            smallclueCalPrintYear(year, current_day, current_month, current_year_val);
            return 0;
        } else {
             fprintf(stderr, "cal: usage: cal [year] or cal [month] [year]\n");
             return 1;
        }
    }

    if (argc == 3) {
        /* cal [month] [year] */
        int month = 0;
        int year = 0;
        if (!smallclueParseInt(argv[1], 1, 12, &month) || !smallclueParseInt(argv[2], 1, 9999, &year)) {
            fprintf(stderr, "cal: usage: cal [month] [year]\n");
            return 1;
        }
        int hl = (year == current_year_val && month == current_month) ? current_day : 0;
        SmallclueCalMonthBlock block;
        smallclueCalRenderMonth(month, year, hl, &block);
        for (int i = 0; i < 8; ++i) {
            printf("%s\n", block.lines[i]);
        }
        return 0;
    }

    fprintf(stderr, "cal: usage: cal [year] or cal [month] [year]\n");
    return 1;
}

#if defined(PSCAL_TARGET_IOS)
static void smallclueLogPathExpansion(const char *label, const char *path) {
    if (!pscalRuntimeDebugLog) {
        return;
    }
    char expanded[PATH_MAX];
    const char *resolved = path;
    if (path && pathTruncateExpand(path, expanded, sizeof(expanded))) {
        resolved = expanded;
    }
    char logbuf[PATH_MAX * 2];
    snprintf(logbuf, sizeof(logbuf), "[smallclue][%s] path=%s resolved=%s",
             label ? label : "touch",
             path ? path : "(null)",
             resolved ? resolved : "(null)");
    pscalRuntimeDebugLog(logbuf);
}

#endif

/* The hooks app_hooks.h declares, for applets kept in their own files. */
FILE *smallclueAppOpenRead(const char *path) {
    char resolved[PATH_MAX];
    const char *open_path = smallclueResolvePath(path, resolved, sizeof(resolved));
    const char *target = (open_path && *open_path) ? open_path : path;
#if defined(PSCAL_TARGET_IOS)
    smallclueLogPathExpansion("open-read", path);
    return pscalPathVirtualized_fopen(target, "r");
#else
    return fopen(target, "r");
#endif
}

bool smallclueAppShouldAbort(int *status) {
    return smallclueShouldAbort(status);
}

void smallclueAppClearPendingSignals(void) {
    smallclueClearPendingSignals();
}

bool smallclueAppResolveExec(const char *name, char *resolved, size_t size) {
    return smallclueResolveCommandPathForExec(name, resolved, size);
}

#if defined(PSCAL_TARGET_IOS)
/* One stream per thread, so pipeline stages do not share read-ahead. */
static pthread_key_t gAppStdinKey;
static pthread_once_t gAppStdinKeyOnce = PTHREAD_ONCE_INIT;

static void smallclueAppStdinRelease(void *stream) {
    fclose((FILE *)stream);
}

static void smallclueAppStdinKeyInit(void) {
    pthread_key_create(&gAppStdinKey, smallclueAppStdinRelease);
}

static int smallclueAppStdinRead(void *cookie, char *buf, int size) {
    (void)cookie;
    return vprocStreamRead((FILE *)pthread_getspecific(gAppStdinKey), STDIN_FILENO, buf, size);
}

FILE *smallclueAppStdin(void) {
    pthread_once(&gAppStdinKeyOnce, smallclueAppStdinKeyInit);
    FILE *stream = (FILE *)pthread_getspecific(gAppStdinKey);
    if (!stream) {
        stream = funopen(NULL, smallclueAppStdinRead, NULL, NULL, NULL);
        if (!stream) {
            return __stdinp;
        }
        vprocStreamSkipFlushAll(stream);
        pthread_setspecific(gAppStdinKey, stream);
    }
    return stream;
}

int smallclueAppFileno(FILE *stream) {
    if (stream == smallclueAppStdin()) {
        return STDIN_FILENO;
    }
    return vprocFilenoShim(stream);
}

/* An applet on this thread starts clean: no end-of-file left by the last one,
 * and, unless it was called by another applet, none of that one's read-ahead. */
static void smallclueAppStdinReset(bool nested) {
    FILE *stream = smallclueAppStdin();
    clearerr(stream);
    if (!nested) {
        fpurge(stream);
    }
}
#endif

void smallclueAppClearEnv(void) {
    smallclueEnvClearAll();
}

bool smallclueAppRunInProcess(int argc, char **argv, int *status) {
#if defined(PSCAL_TARGET_IOS)
    const SmallclueApplet *target = smallclueFindApplet(argv[0]);
    if (target) {
        *status = smallclueDispatchApplet(target, argc, argv);
        return true;
    }
#else
    (void)argc;
    (void)argv;
    (void)status;
#endif
    return false;
}

#if defined(PSCAL_TARGET_IOS)
/* Set by the shell: this library is also linked into tools that have no shell. */
static int (*gAppCommandRunner)(int argc, char **argv);

static bool smallclueAppIsFrontend(const char *name);

/* What exec is asked to run, as the app names it. /usr/bin/id is the id applet, as it is one
 * program on Linux: the applets are in every system bin directory, files or not. */
static const char *smallclueExecProgramName(const char *path) {
    static const char *const kBinDirs[] = { "/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/" };
    const char *base = strrchr(path, '/');
    if (!base || base[1] == '\0') {
        return path;
    }
    base++;
    if (!smallclueFindApplet(base) && !smallclueAppIsFrontend(base)) {
        return path;
    }
    for (size_t i = 0; i < sizeof(kBinDirs) / sizeof(kBinDirs[0]); ++i) {
        size_t len = strlen(kBinDirs[i]);
        if ((size_t)(base - path) == len && strncmp(path, kBinDirs[i], len) == 0) {
            return base;
        }
    }
    /* The same directories as PATH lookup gives them: host paths under the app's root. */
    char stripped[PATH_MAX];
    if (pathTruncateStrip(path, stripped, sizeof(stripped)) && strcmp(stripped, path) != 0) {
        const char *sbase = strrchr(stripped, '/');
        for (size_t i = 0; sbase && i < sizeof(kBinDirs) / sizeof(kBinDirs[0]); ++i) {
            size_t len = strlen(kBinDirs[i]);
            if ((size_t)(sbase + 1 - stripped) == len && strncmp(stripped, kBinDirs[i], len) == 0) {
                return base;
            }
        }
    }
    /* A host's own /usr/bin/id, which PATH can find on an iOS-flavoured host build. */
    static const char *const kHostBinDirs[] = { "/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/" };
    for (size_t i = 0; i < sizeof(kHostBinDirs) / sizeof(kHostBinDirs[0]); ++i) {
        size_t len = strlen(kHostBinDirs[i]);
        if ((size_t)(base - path) == len && strncmp(path, kHostBinDirs[i], len) == 0) {
            return base;
        }
    }
    return path;
}

void smallclueAppSetCommandRunner(int (*runner)(int argc, char **argv)) {
    gAppCommandRunner = runner;
    /* exec is the kernel's, and this is how it starts a program: as a call. */
    vprocSetExecHooks(smallclueAppCanRun, smallclueAppChildMain);
}

static bool smallclueAppIsFrontend(const char *name) {
    static const char *const frontends[] = {
        "aether", "bash", "clike", "dascal", "exsh", "pascal", "pscalasm", "pscald", "pscaljson2bc", "pscalvm", "rea", "sh",
    };
    for (size_t i = 0; i < sizeof(frontends) / sizeof(frontends[0]); i++) {
        if (strcmp(name, frontends[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* NAME as exec or a command that starts another one is given it: `env /bin/sh`, `xargs /usr/bin/awk`. */
bool smallclueAppCanRun(const char *name) {
    name = smallclueExecProgramName(name);
    if (smallclueFindApplet(name) || smallclueAppIsFrontend(name)) {
        return true;
    }
    char resolved[PATH_MAX];
    return smallclueResolveCommandPathForExec(name, resolved, sizeof(resolved));
}

int smallclueAppChildMain(int argc, char **argv) {
    int status = 127;
    const char *name = smallclueExecProgramName(argv[0]);
    char **named = NULL;
    if (name != argv[0]) {
        /* A list of its own: a kill can end this thread in the program, and whoever made the words frees them. */
        named = (char **)malloc((size_t)(argc + 1) * sizeof(char *));
        if (!named) {
            return 126;
        }
        memcpy(named, argv, (size_t)argc * sizeof(char *));
        named[0] = (char *)name;
        named[argc] = NULL;
        argv = named;
    }
    /* A frontend or a script: the shell is what knows how to run those. */
    if (!smallclueAppRunInProcess(argc, argv, &status) && gAppCommandRunner) {
        status = gAppCommandRunner(argc, argv);
    }
    free(named);
    return status;
}
#endif

int smallclueAppExecvp(char **argv) {
#if defined(PSCAL_TARGET_IOS)
    int argc = 0;
    while (argv[argc]) {
        argc++;
    }
    if (smallclueAppCanRun(argv[0])) {
        return smallclueAppChildMain(argc, argv) & 0xff;
    }
    errno = strchr(argv[0], '/') && access(argv[0], F_OK) == 0 ? EACCES : ENOENT;
    return -1;
#else
    return execvp(argv[0], argv);
#endif
}




static long smallclueParseLong(const char *text) {
    if (!text) {
        return -1;
    }
    char *endptr = NULL;
    long value = strtol(text, &endptr, 10);
    if (!endptr || *endptr != '\0') {
        return -1;
    }
    return value;
}

static void smallclueEmitTerminalSane(void) {
    fputs("\x1b[0m\x1b[?7h\x1b[?25h", stdout); // reset attributes, enable wrap & cursor
    fflush(stdout);
}

static void smallcluePrintTsetUsage(FILE *out) {
    if (!out) {
        out = stderr;
    }
    fprintf(out,
            "Usage: tset [-IQqs] [-e CH] [-i CH] [-k CH] [-r] [TERM]\n"
            "  -s emit shell commands\n"
            "  -r report terminal type\n"
            "  -Q quiet, -I skip init\n"
            "  -e/-i/-k set erase/intr/kill chars\n");
}

static bool smallclueParseControlValue(const char *text, cc_t *out) {
    if (!text || !*text || !out) {
        return false;
    }
    if (strcasecmp(text, "undef") == 0 || strcasecmp(text, "disable") == 0) {
#ifdef _POSIX_VDISABLE
        *out = _POSIX_VDISABLE;
        return true;
#else
        return false;
#endif
    }
    if (text[0] == '^' && text[1] != '\0') {
        char c = text[1];
        if (c == '?') {
            *out = 127;
            return true;
        }
        if (c >= 'a' && c <= 'z') {
            c = (char)(c - 'a' + 'A');
        }
        *out = (cc_t)(c & 0x1f);
        return true;
    }
    if (text[0] == '\\' && text[1] != '\0' && text[2] == '\0') {
        switch (text[1]) {
            case 'n':
                *out = '\n';
                return true;
            case 'r':
                *out = '\r';
                return true;
            case 't':
                *out = '\t';
                return true;
            case 'b':
                *out = '\b';
                return true;
            case 'e':
                *out = 27;
                return true;
            case '0':
                *out = '\0';
                return true;
            default:
                break;
        }
    }
    if (text[1] == '\0') {
        *out = (unsigned char)text[0];
        return true;
    }
    char *endptr = NULL;
    long value = strtol(text, &endptr, 0);
    if (endptr && *endptr == '\0' && value >= 0 && value <= 255) {
        *out = (cc_t)value;
        return true;
    }
    return false;
}

static int smallclueApplyTsetControlChars(bool quiet,
                                          bool has_erase,
                                          cc_t erase_char,
                                          bool has_intr,
                                          cc_t intr_char,
                                          bool has_kill,
                                          cc_t kill_char) {
    if (!has_erase && !has_intr && !has_kill) {
        return 0;
    }
    if (!pscalRuntimeStdinHasRealTTY()) {
        if (!quiet) {
            fprintf(stderr, "tset: stdin is not a tty (cannot set control chars)\n");
        }
        return 0;
    }
    struct termios tio;
    if (smallclueTcgetattr(STDIN_FILENO, &tio) != 0) {
        if (!quiet) {
            perror("tset");
        }
        return 1;
    }
#ifdef VERASE
    if (has_erase) {
        tio.c_cc[VERASE] = erase_char;
    }
#else
    if (has_erase && !quiet) {
        fprintf(stderr, "tset: erase control not supported\n");
    }
#endif
#ifdef VINTR
    if (has_intr) {
        tio.c_cc[VINTR] = intr_char;
    }
#else
    if (has_intr && !quiet) {
        fprintf(stderr, "tset: intr control not supported\n");
    }
#endif
#ifdef VKILL
    if (has_kill) {
        tio.c_cc[VKILL] = kill_char;
    }
#else
    if (has_kill && !quiet) {
        fprintf(stderr, "tset: kill control not supported\n");
    }
#endif
    if (smallclueTcsetattr(STDIN_FILENO, TCSANOW, &tio) != 0) {
        if (!quiet) {
            perror("tset");
        }
        return 1;
    }
    return 0;
}

static int smallclueTsetCommand(int argc, char **argv) {
    bool quiet = false;
    bool emit_shell = false;
    bool report = false;
    bool do_init = true;
    bool has_erase = false;
    bool has_intr = false;
    bool has_kill = false;
    cc_t erase_char = 0;
    cc_t intr_char = 0;
    cc_t kill_char = 0;
    const char *term_override = NULL;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg || *arg == '\0') {
            continue;
        }
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            smallcluePrintTsetUsage(stdout);
            return 0;
        }
        if (strcmp(arg, "--") == 0) {
            if (i + 1 < argc) {
                term_override = argv[++i];
                if (i + 1 < argc) {
                    fprintf(stderr, "tset: unexpected argument '%s'\n", argv[i + 1]);
                    return 1;
                }
            }
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            if (!term_override) {
                term_override = arg;
                continue;
            }
            fprintf(stderr, "tset: unexpected argument '%s'\n", arg);
            return 1;
        }

        size_t len = strlen(arg);
        for (size_t pos = 1; pos < len; ++pos) {
            char opt = arg[pos];
            const char *value = NULL;
            switch (opt) {
                case 'Q':
                case 'q':
                    quiet = true;
                    break;
                case 's':
                    emit_shell = true;
                    break;
                case 'r':
                    report = true;
                    break;
                case 'I':
                    do_init = false;
                    break;
                case 'V':
                    printf("tset (smallclue)\n");
                    return 0;
                case 'e':
                case 'i':
                case 'k':
                case 'm':
                    if (pos + 1 < len) {
                        value = arg + pos + 1;
                        pos = len;
                    } else if (i + 1 < argc) {
                        value = argv[++i];
                    } else {
                        fprintf(stderr, "tset: option -%c requires an argument\n", opt);
                        return 1;
                    }
                    if (opt == 'm') {
                        break;
                    }
                    {
                        cc_t parsed = 0;
                        if (!smallclueParseControlValue(value, &parsed)) {
                            fprintf(stderr, "tset: invalid control char '%s'\n", value);
                            return 1;
                        }
                        if (opt == 'e') {
                            has_erase = true;
                            erase_char = parsed;
                        } else if (opt == 'i') {
                            has_intr = true;
                            intr_char = parsed;
                        } else if (opt == 'k') {
                            has_kill = true;
                            kill_char = parsed;
                        }
                    }
                    break;
                default:
                    fprintf(stderr, "tset: unsupported option '-%c'\n", opt);
                    return 1;
            }
        }
    }

    const char *term = term_override;
    if (!term || !*term) {
        term = getenv("TERM");
    }
    if (!term || !*term) {
        term = "xterm-256color";
    }
    setenv("TERM", term, 1);

    if (do_init && !emit_shell && isatty(STDOUT_FILENO)) {
        smallclueEmitTerminalSane();
    }

    if (emit_shell && !quiet) {
        printf("TERM=%s; export TERM;\n", term);
    }
    if (!quiet && (report || !emit_shell)) {
        FILE *out = emit_shell ? stderr : stdout;
        fprintf(out, "%s\n", term);
    }

    return smallclueApplyTsetControlChars(quiet, has_erase, erase_char, has_intr, intr_char,
                                          has_kill, kill_char);
}

#if defined(PSCAL_TARGET_IOS)
static bool smallclueSessionPtyName(char *buf, size_t buf_len) {
    if (!buf || buf_len == 0) {
        return false;
    }
    VProcSessionStdio *session = vprocSessionStdioCurrent();
    if (!session || !session->pty_active || !session->pty_slave || !session->pty_slave->tty) {
        return false;
    }
    int num = session->pty_slave->tty->num;
    if (num < 0) {
        return false;
    }
    int written = snprintf(buf, buf_len, "/dev/pts/%d", num);
    return written > 0 && (size_t)written < buf_len;
}
#endif

static int smallclueTtyCommand(int argc, char **argv) {
    bool silent = false;
    if (argc > 2) {
        fprintf(stderr, "tty: too many arguments\n");
        return 1;
    }
    if (argc == 2) {
        if (strcmp(argv[1], "-s") == 0 || strcmp(argv[1], "--silent") == 0) {
            silent = true;
        } else if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
            printf("Usage: tty [-s]\n");
            return 0;
        } else {
            fprintf(stderr, "tty: unsupported option '%s'\n", argv[1]);
            return 1;
        }
    }

    /* stdin's own answer: the session having a terminal is not stdin being one, so
     * `tty <&-` and `tty < /dev/null` named the session's. */
    if (!pscalRuntimeStdinIsInteractive()) {
        if (!silent) {
            printf("not a tty\n");
        }
        return 1;
    }

    const char *name = ttyname(STDIN_FILENO);
#if defined(PSCAL_TARGET_IOS)
    char session_name[64];
    if ((!name || !*name) && smallclueSessionPtyName(session_name, sizeof(session_name))) {
        name = session_name;
    }
#endif
    if (!name || !*name) {
        name = ttyname(STDOUT_FILENO);
    }
    if (!name || !*name) {
        name = "/dev/tty";
    }
    if (!silent) {
        printf("%s\n", name);
    }
    return 0;
}

static void smallclueGetTerminalSize(int *rows, int *cols) {
    int r = -1;
    int c = -1;
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        r = ws.ws_row;
        c = ws.ws_col;
    } else if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
        r = ws.ws_row;
        c = ws.ws_col;
    }
    if (r <= 0) {
        const char *env = getenv("LINES");
        if (env) {
            long val = smallclueParseLong(env);
            if (val > 0) r = (int)val;
        }
    }
    if (c <= 0) {
        const char *env = getenv("COLUMNS");
        if (env) {
            long val = smallclueParseLong(env);
            if (val > 0) c = (int)val;
        }
    }
    if (rows) *rows = r;
    if (cols) *cols = c;
}

static void smallclueApplyWindowSize(int rows, int cols) {
    if (rows > 0 && cols > 0) {
        char buffer[32];
        snprintf(buffer, sizeof(buffer), "%d", rows);
        setenv("LINES", buffer, 1);
        snprintf(buffer, sizeof(buffer), "%d", cols);
        setenv("COLUMNS", buffer, 1);

        if (isatty(STDOUT_FILENO)) {
            struct winsize ws;
            ws.ws_row = (unsigned short)rows;
            ws.ws_col = (unsigned short)cols;
            ws.ws_xpixel = 0;
            ws.ws_ypixel = 0;
            ioctl(STDOUT_FILENO, TIOCSWINSZ, &ws);
        }
        if (isatty(STDIN_FILENO)) {
            struct winsize ws;
            ws.ws_row = (unsigned short)rows;
            ws.ws_col = (unsigned short)cols;
            ws.ws_xpixel = 0;
            ws.ws_ypixel = 0;
            ioctl(STDIN_FILENO, TIOCSWINSZ, &ws);
        }
        printf("\x1b[8;%d;%dt", rows, cols);
        fflush(stdout);

#if defined(PSCAL_TARGET_IOS)
        // On iOS we drive the runtime through the bridge so the master PTY
        // and any downstream consumers see the updated geometry immediately.
        if (PSCALRuntimeUpdateWindowSize) {
            PSCALRuntimeUpdateWindowSize(cols, rows);
        }
#endif
    }
}

static int smallclueResizeCommand(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        fprintf(stderr, "resize: does not accept arguments\n");
        return 1;
    }
    int rows = pscalRuntimeDetectWindowRows();
    int cols = pscalRuntimeDetectWindowCols();
    if (rows <= 0 || cols <= 0) {
        fprintf(stderr, "resize: unable to determine current window size\n");
        return 1;
    }
    smallclueApplyWindowSize(rows, cols);
    return 0;
}







#define SMALLCLUE_CUT_MAX_RANGES 64

typedef struct {
    int start; /* 1-based, inclusive */
    int end;   /* 1-based, inclusive; -1 = unbounded ("N-") */
} SmallclueCutRange;

/* Parses a cut -f/-c LIST: comma-separated N, N-M, N-, or -M (meaning 1-M). */
static bool smallclueCutParseList(const char *spec, SmallclueCutRange *ranges, size_t *count, size_t maxRanges) {
    *count = 0;
    const char *p = spec;
    while (*p) {
        while (*p == ',') p++;
        if (!*p) break;
        if (*count >= maxRanges) return false;
        int start, end;
        if (*p == '-') {
            start = 1;
            p++;
            char *endp;
            end = (int)strtol(p, &endp, 10);
            if (endp == p) return false;
            p = endp;
        } else {
            char *endp;
            start = (int)strtol(p, &endp, 10);
            if (endp == p || start <= 0) return false;
            p = endp;
            if (*p == '-') {
                p++;
                if (*p == '\0' || *p == ',') {
                    end = -1; /* "N-" unbounded */
                } else {
                    char *endp2;
                    end = (int)strtol(p, &endp2, 10);
                    if (endp2 == p) return false;
                    p = endp2;
                }
            } else {
                end = start;
            }
        }
        ranges[*count].start = start;
        ranges[*count].end = end;
        (*count)++;
    }
    return *count > 0;
}

static bool smallclueCutRangesContain(const SmallclueCutRange *ranges, size_t count, int pos) {
    for (size_t i = 0; i < count; ++i) {
        if (pos >= ranges[i].start && (ranges[i].end == -1 || pos <= ranges[i].end)) {
            return true;
        }
    }
    return false;
}

static void smallclueCutPrintFields(const char *line, char delim, const SmallclueCutRange *ranges,
                                    size_t rangeCount, bool suppressNoDelim, bool complement,
                                    const char *outputDelim, char terminator) {
    if (!strchr(line, delim)) {
        /* A line with no delimiter is one whole field: cut passes it through
         * untouched unless -s says to drop it. */
        if (!suppressNoDelim) {
            fputs(line, stdout);
            putchar(terminator);
        }
        return;
    }
    int fieldNo = 1;
    const char *start = line;
    bool printedAny = false;
    for (const char *p = line;; ++p) {
        if (*p == delim || *p == '\0') {
            if (smallclueCutRangesContain(ranges, rangeCount, fieldNo) != complement) {
                if (printedAny) {
                    if (outputDelim) fputs(outputDelim, stdout);
                    else putchar(delim);
                }
                fwrite(start, 1, (size_t)(p - start), stdout);
                printedAny = true;
            }
            if (*p == '\0') break;
            fieldNo++;
            start = p + 1;
        }
    }
    putchar(terminator);
}

static void smallclueCutPrintChars(const char *line, const SmallclueCutRange *ranges,
                                   size_t rangeCount, bool complement, char terminator) {
    size_t len = strlen(line);
    for (size_t i = 0; i < len; ++i) {
        if (smallclueCutRangesContain(ranges, rangeCount, (int)(i + 1)) != complement) {
            putchar(line[i]);
        }
    }
    putchar(terminator);
}

static int smallclueCutCommand(int argc, char **argv) {
    static const char *usage =
        "usage: cut -b LIST | -c LIST | -f LIST [-d DELIM] [-sn z] [file ...]\n"
        "  -b/-c LIST  select bytes/characters   -f LIST  select fields\n"
        "  -d DELIM    field delimiter (default tab)\n"
        "  -s          skip lines with no delimiter\n"
        "  --complement           select the fields NOT listed\n"
        "  --output-delimiter=S   separate output fields with S\n"
        "  -z, --zero-terminated  lines end with NUL, not newline\n";
    char delimiter = '\t';
    bool haveFieldList = false, haveCharList = false, haveByteList = false;
    bool suppressNoDelim = false, complement = false;
    const char *outputDelim = NULL;
    char terminator = '\n';
    SmallclueCutRange ranges[SMALLCLUE_CUT_MAX_RANGES];
    size_t rangeCount = 0;

    /* Operands and options may interleave -- `cut file -f1` is as valid as
     * `cut -f1 file`, because GNU permutes. Stopping at the first non-option
     * left the field list unseen and reported "you must specify a list", which
     * looks like the script's fault and is not. So options are collected in one
     * pass and the operands are remembered by index. */
    int files[256];
    int fileCount = 0;
    bool endOfOptions = false;

    for (int index = 1; index < argc; ++index) {
        const char *arg = argv[index];
        if (!arg) {
            continue;
        }
        if (endOfOptions || arg[0] != '-' || arg[1] == '\0') {
            if (fileCount < (int) (sizeof(files) / sizeof(files[0]))) {
                files[fileCount++] = index;
            }
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            endOfOptions = true;
            continue;
        }
        if (arg[1] == '-') {
            const char *lopt = arg + 2;
            const char *eq = strchr(lopt, '=');
            size_t nameLen = eq ? (size_t) (eq - lopt) : strlen(lopt);
            const char *value = eq ? eq + 1 : NULL;
            #define CUT_LONG(n) (nameLen == strlen(n) && strncmp(lopt, n, nameLen) == 0)
            #define CUT_NEED_VALUE(n) \
                do { \
                    if (!value) { \
                        if (index + 1 >= argc) { \
                            fprintf(stderr, "cut: option '--%s' requires an argument\n", n); \
                            return 1; \
                        } \
                        value = argv[++index]; \
                    } \
                } while (0)
            int listKind = 0; /* 'b', 'c' or 'f' */
            if (CUT_LONG("bytes")) { CUT_NEED_VALUE("bytes"); listKind = 'b'; }
            else if (CUT_LONG("characters")) { CUT_NEED_VALUE("characters"); listKind = 'c'; }
            else if (CUT_LONG("fields")) { CUT_NEED_VALUE("fields"); listKind = 'f'; }
            else if (CUT_LONG("delimiter")) {
                CUT_NEED_VALUE("delimiter");
                if (!value[0]) {
                    fprintf(stderr, "cut: missing delimiter\n");
                    return 1;
                }
                delimiter = value[0];
            } else if (CUT_LONG("output-delimiter")) {
                CUT_NEED_VALUE("output-delimiter");
                outputDelim = value;
            } else if (CUT_LONG("only-delimited")) {
                suppressNoDelim = true;
            } else if (CUT_LONG("complement")) {
                complement = true;
            } else if (CUT_LONG("zero-terminated")) {
                terminator = '\0';
            } else if (CUT_LONG("help")) {
                fputs(usage, stdout);
                return 0;
            } else {
                fprintf(stderr, "cut: unrecognized option '%s'\n", arg);
                fputs("Try 'cut --help' for more information.\n", stderr);
                return 1;
            }
            #undef CUT_LONG
            #undef CUT_NEED_VALUE
            if (listKind) {
                if (!smallclueCutParseList(value, ranges, &rangeCount, SMALLCLUE_CUT_MAX_RANGES)) {
                    fprintf(stderr, "cut: invalid list '%s'\n", value);
                    return 1;
                }
                if (listKind == 'f') haveFieldList = true;
                else if (listKind == 'c') haveCharList = true;
                else haveByteList = true;
            }
            continue;
        }
        /* Short options bundle, and the ones taking a value may carry it
         * attached (-f1, -d:) or as the next word (-f 1, -d :). */
        bool consumedValue = false;
        for (const char *p = arg + 1; *p && !consumedValue; ++p) {
            if (*p == 'd' || *p == 'f' || *p == 'c' || *p == 'b') {
                const char *value;
                if (p[1] != '\0') {
                    value = p + 1;
                } else if (index + 1 < argc) {
                    value = argv[++index];
                } else {
                    fprintf(stderr, "cut: option requires an argument -- %c\n", *p);
                    return 1;
                }
                consumedValue = true;
                if (*p == 'd') {
                    if (!value[0]) {
                        fprintf(stderr, "cut: missing delimiter\n");
                        return 1;
                    }
                    delimiter = value[0];
                    continue;
                }
                if (!smallclueCutParseList(value, ranges, &rangeCount, SMALLCLUE_CUT_MAX_RANGES)) {
                    fprintf(stderr, "cut: invalid list '%s'\n", value);
                    return 1;
                }
                if (*p == 'f') haveFieldList = true;
                else if (*p == 'c') haveCharList = true;
                else haveByteList = true;
                continue;
            }
            switch (*p) {
                case 's': suppressNoDelim = true; break;
                case 'z': terminator = '\0'; break;
                case 'n': break; /* only meaningful with -b in a multibyte locale */
                default:
                    fprintf(stderr, "cut: unsupported option '-%c'\n", *p);
                    fputs("Try 'cut --help' for more information.\n", stderr);
                    return 1;
            }
        }
    }

    if (!haveFieldList && !haveCharList && !haveByteList) {
        fprintf(stderr, "cut: you must specify a list of bytes, characters, or fields\n");
        fputs("Try 'cut --help' for more information.\n", stderr);
        return 1;
    }
    if ((haveFieldList ? 1 : 0) + (haveCharList ? 1 : 0) + (haveByteList ? 1 : 0) > 1) {
        fprintf(stderr, "cut: only one list may be specified\n");
        fputs("Try 'cut --help' for more information.\n", stderr);
        return 1;
    }
    if (!haveFieldList && suppressNoDelim) {
        fprintf(stderr, "cut: suppressing non-delimited lines makes sense\n"
                        "\tonly when operating on fields\n");
        fputs("Try 'cut --help' for more information.\n", stderr);
        return 1;
    }
    /* This cut is byte-oriented, so -b and -c select the same units. That is
     * exact for single-byte data -- which is what shell pipelines carry -- and
     * the same approximation busybox makes; it is recorded here rather than
     * claimed as full multibyte support. */
    bool selectPositions = haveCharList || haveByteList;

    char *line = NULL;
    size_t cap = 0;
    int status = 0;
    for (int fi = 0; fi < (fileCount > 0 ? fileCount : 1); ++fi) {
        FILE *fp = stdin;
        const char *label = "-";
        if (fileCount > 0) {
            label = argv[files[fi]];
            if (strcmp(label, "-") != 0) {
                fp = fopen(label, "r");
                if (!fp) {
                    fprintf(stderr, "cut: %s: %s\n", label, strerror(errno));
                    status = 1;
                    continue;
                }
            }
        }
        while (true) {
            int read_err = 0;
            ssize_t len = smallclueGetlineStream(&line, &cap, fp, &read_err);
            if (len < 0) {
                if (read_err) {
                    fprintf(stderr, "cut: %s: %s\n", label, strerror(read_err));
                    status = 1;
                }
                break;
            }
            if (len > 0 && line[len - 1] == '\n') {
                line[len - 1] = '\0';
            }
            if (selectPositions) {
                smallclueCutPrintChars(line, ranges, rangeCount, complement, terminator);
            } else {
                smallclueCutPrintFields(line, delimiter, ranges, rangeCount,
                                        suppressNoDelim, complement, outputDelim, terminator);
            }
        }
        if (fp != stdin) fclose(fp);
    }
    free(line);
    return status;
}



/* Print one group, as a number or a name depending on -n. */
static void smallclueIdPrintGid(gid_t g, bool names) {
    struct group *gr = names ? getgrgid(g) : NULL;
    if (names && gr && gr->gr_name)
        printf("%s", gr->gr_name);
    else
        printf("%u", (unsigned)g);
}

/* The supplementary groups for a named user come from the guest's /etc/group
   via getgrouplist, which the shim routes. For the CURRENT user we ask the
   kernel with getgroups() instead: that reflects what the process actually
   holds, which is not always what /etc/group says it should. */
static int smallclueIdGroups(const struct passwd *pw, bool self,
                             gid_t primary, gid_t **out) {
    if (self) {
        int n = getgroups(0, NULL);
        if (n <= 0) {
            gid_t *one = (gid_t *)malloc(sizeof(gid_t));
            if (!one) return -1;
            one[0] = primary; *out = one; return 1;
        }
        gid_t *g = (gid_t *)malloc((size_t)n * sizeof(gid_t));
        if (!g) return -1;
        if (getgroups(n, g) < 0) { free(g); return -1; }
        *out = g;
        return n;
    }
    if (!pw || !pw->pw_name) return -1;
    int n = 32;
    for (;;) {
        int *tmp = (int *)malloc((size_t)n * sizeof(int));
        if (!tmp) return -1;
        int want = n;
        if (getgrouplist(pw->pw_name, (int)primary, tmp, &want) >= 0) {
            gid_t *g = (gid_t *)malloc((size_t)want * sizeof(gid_t));
            if (!g) { free(tmp); return -1; }
            for (int i = 0; i < want; ++i) g[i] = (gid_t)tmp[i];
            free(tmp);
            *out = g;
            return want;
        }
        free(tmp);
        if (want <= n) {          /* not a size problem; give up with the primary */
            gid_t *one = (gid_t *)malloc(sizeof(gid_t));
            if (!one) return -1;
            one[0] = primary; *out = one; return 1;
        }
        n = want;
    }
}

static int smallclueArchCommand(int argc, char **argv) {
    if (argc > 1) {
        const bool help = !strcmp(argv[1], "--help"), version = !strcmp(argv[1], "--version");
        if (help) puts("Usage: arch [OPTION]...\nPrint machine architecture.");
        else if (version) puts("arch (SmallCLUE) 9.4");
        else fprintf(stderr, "arch: extra operand '%s'\nTry 'arch --help' for more information.\n", argv[1]);
        return !help && !version;
    }
    char name[] = "uname", option[] = "-m";
    char *of_uname[] = {name, option, NULL};
    return smallclueUnameCommand(2, of_uname);
}

static int smallclueGroupsCommand(int argc, char **argv) {
    if (argc > 1 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "--version"))) {
        puts(argv[1][2] == 'h' ? "Usage: groups [OPTION]... [USERNAME]...\n"
                                 "Print group memberships for each USERNAME or, if no USERNAME is specified, for\n"
                                 "the current process (which may differ if the groups database has changed)."
                               : "groups (SmallCLUE) 9.4");
        return 0;
    }
    int status = 0;
    int i = argc > 1 && !strcmp(argv[1], "--") ? 2 : 1;
    const bool self = i >= argc;
    do {
        struct passwd *pw = self ? getpwuid(geteuid()) : getpwnam(argv[i]);
        if (!pw && !self) {
            fflush(stdout);
            fprintf(stderr, "groups: '%s': no such user\n", argv[i]);
            status = 1;
            continue;
        }
        const gid_t primary = self ? getegid() : pw->pw_gid;
        gid_t *groups = NULL;
        const int count = smallclueIdGroups(pw, self, primary, &groups);
        if (!self) printf("%s : ", argv[i]);
        smallclueIdPrintGid(primary, true);
        for (int k = 0; k < count; k++) {
            if (groups[k] == primary) continue;
            putchar(' ');
            smallclueIdPrintGid(groups[k], true);
        }
        putchar('\n');
        free(groups);
    } while (++i < argc);
    return status;
}

static int smallclueIdCommand(int argc, char **argv) {
    smallclueResetGetopt();
    bool want_u = false, want_g = false, want_G = false;
    bool names = false, real = false;
    int opt;
    while ((opt = getopt(argc, argv, "ugGnr")) != -1) {
        switch (opt) {
            case 'u': want_u = true; break;
            case 'g': want_g = true; break;
            case 'G': want_G = true; break;
            case 'n': names = true; break;
            case 'r': real = true; break;
            default:
                fprintf(stderr, "usage: id [-u|-g|-G] [-nr] [user]\n");
                return 1;
        }
    }
    if ((int)want_u + (int)want_g + (int)want_G > 1) {
        fprintf(stderr, "id: cannot print only one of -u, -g, -G at a time\n");
        return 1;
    }
    if ((names || real) && !(want_u || want_g || want_G)) {
        fprintf(stderr, "id: -n and -r require one of -u, -g or -G\n");
        return 1;
    }
    if (argc - optind > 1) {
        fprintf(stderr, "usage: id [-u|-g|-G] [-nr] [user]\n");
        return 1;
    }

    const char *who = (optind < argc) ? argv[optind] : NULL;
    struct passwd *pw;
    bool self = (who == NULL);

    if (self) {
        /* -r asks for the real ids, otherwise the effective ones -- which is
           what a caller checking "who am I really" versus "what am I running
           as" needs, and the two differ under su and setuid. */
        pw = getpwuid(real ? getuid() : geteuid());
    } else {
        pw = getpwnam(who);
        if (!pw) {
            /* A bare number is a uid, as coreutils accepts. */
            char *endp = NULL;
            unsigned long n = strtoul(who, &endp, 10);
            if (endp && *endp == '\0' && who[0] != '\0')
                pw = getpwuid((uid_t)n);
        }
        if (!pw) {
            fprintf(stderr, "id: '%s': no such user\n", who);
            return 1;
        }
    }

    uid_t uid = self ? (real ? getuid()  : geteuid()) : pw->pw_uid;
    gid_t gid = self ? (real ? getgid()  : getegid()) : pw->pw_gid;

    if (want_u) {
        if (names) {
            struct passwd *p = self ? getpwuid(uid) : pw;
            printf("%s\n", (p && p->pw_name) ? p->pw_name : "");
        } else {
            printf("%u\n", (unsigned)uid);
        }
        return 0;
    }
    if (want_g) {
        smallclueIdPrintGid(gid, names);
        putchar('\n');
        return 0;
    }
    if (want_G) {
        gid_t *groups = NULL;
        int n = smallclueIdGroups(pw, self, gid, &groups);
        if (n < 0) { fprintf(stderr, "id: cannot determine groups\n"); return 1; }
        smallclueIdPrintGid(gid, names); /* The primary one comes first and once. */
        for (int i = 0; i < n; ++i) {
            if (groups[i] == gid) continue;
            putchar(' ');
            smallclueIdPrintGid(groups[i], names);
        }
        free(groups);
        putchar('\n');
        return 0;
    }

    /* The default line, in coreutils' order and shape. */
    uid_t ruid = self ? getuid()  : pw->pw_uid;
    uid_t euid = self ? geteuid() : pw->pw_uid;
    gid_t rgid = self ? getgid()  : pw->pw_gid;
    gid_t egid = self ? getegid() : pw->pw_gid;
    struct passwd *rpw = self ? getpwuid(ruid) : pw;
    struct group  *rgr = getgrgid(rgid);

    printf("uid=%u", (unsigned)ruid);
    if (rpw && rpw->pw_name) printf("(%s)", rpw->pw_name);
    printf(" gid=%u", (unsigned)rgid);
    if (rgr && rgr->gr_name) printf("(%s)", rgr->gr_name);
    if (euid != ruid) {
        struct passwd *ep = getpwuid(euid);
        printf(" euid=%u", (unsigned)euid);
        if (ep && ep->pw_name) printf("(%s)", ep->pw_name);
    }
    if (egid != rgid) {
        struct group *eg = getgrgid(egid);
        printf(" egid=%u", (unsigned)egid);
        if (eg && eg->gr_name) printf("(%s)", eg->gr_name);
    }

    gid_t *groups = NULL;
    int n = smallclueIdGroups(pw, self, rgid, &groups);
    if (n > 0) {
        printf(" groups=");
        for (int i = 0; i < n; ++i) {
            struct group *gg = getgrgid(groups[i]);
            if (i) putchar(',');
            printf("%u", (unsigned)groups[i]);
            if (gg && gg->gr_name) printf("(%s)", gg->gr_name);
        }
    }
    free(groups);
    putchar('\n');
    return 0;
}

static int smallclueWhoamiCommand(int argc, char **argv) {
    (void)argc;
    (void)argv;
    uid_t uid = geteuid();
    struct passwd *pw = getpwuid(uid);
    if (pw && pw->pw_name) {
        puts(pw->pw_name);
    } else {
        printf("%u\n", (unsigned)uid);
    }
    return 0;
}

typedef struct {
    uint64_t lines;
    uint64_t words;
    uint64_t bytes;
    uint64_t chars;
    uint64_t max_line_length;
} SmallclueWcCounts;

static int smallclueWcProcessFileFast(const char *path, FILE *fp, SmallclueWcCounts *counts) {
    uint64_t lines = 0;
    uint64_t words = 0;
    uint64_t bytes = 0;
    int in_word = 0;
    int read_err = 0;
    char buf[16384];
    ssize_t n;

    while ((n = smallclueReadStream(fp, buf, sizeof(buf), &read_err)) > 0) {
        bytes += (uint64_t)n;
        ssize_t i = 0;
        /* Bolt optimization: loop unrolling for wc */
        #define PROCESS_CHAR(idx) do { \
            unsigned char c = (unsigned char)buf[idx]; \
            lines += (c == '\n'); \
            if ((c == ' ') || (c >= '\t' && c <= '\r')) { \
                in_word = 0; \
            } else if (!in_word) { \
                words++; \
                in_word = 1; \
            } \
        } while (0)

        for (; i + 15 < n; i += 16) {
            PROCESS_CHAR(i);
            PROCESS_CHAR(i+1);
            PROCESS_CHAR(i+2);
            PROCESS_CHAR(i+3);
            PROCESS_CHAR(i+4);
            PROCESS_CHAR(i+5);
            PROCESS_CHAR(i+6);
            PROCESS_CHAR(i+7);
            PROCESS_CHAR(i+8);
            PROCESS_CHAR(i+9);
            PROCESS_CHAR(i+10);
            PROCESS_CHAR(i+11);
            PROCESS_CHAR(i+12);
            PROCESS_CHAR(i+13);
            PROCESS_CHAR(i+14);
            PROCESS_CHAR(i+15);
        }
        #undef PROCESS_CHAR
        for (; i < n; ++i) {
            unsigned char c = (unsigned char)buf[i];
            if (c == '\n') {
                lines++;
            }

            /* Bolt optimization: inline space check instead of isspace() to avoid function call overhead */
            int is_sp = (c == ' ') || (c >= '\t' && c <= '\r');
            if (is_sp) {
                in_word = 0;
            } else if (!in_word) {
                words++;
                in_word = 1;
            }
        }
    }

    counts->lines = lines;
    counts->words = words;
    counts->bytes = bytes;
    counts->chars = bytes;
    counts->max_line_length = 0;
    return read_err ? 1 : 0;
}

/* Slower path used only when -m/-L are requested: decodes multibyte
 * characters via mbrtowc (honoring the process locale) so -m's character
 * count and -L's column-based max-line-length match GNU wc under a UTF-8
 * locale, instead of just approximating them as raw byte counts. -L expands
 * tabs to the next multiple of 8 columns, matching GNU coreutils' actual
 * behavior (verified against Linux wc). */
static int smallclueWcProcessFileWide(const char *path, FILE *fp, SmallclueWcCounts *counts) {
    uint64_t lines = 0;
    uint64_t words = 0;
    uint64_t bytes = 0;
    uint64_t chars = 0;
    uint64_t max_line_length = 0;
    uint64_t cur_line_length = 0;
    int in_word = 0;
    int read_err = 0;
    char buf[16384];
    ssize_t n;
    mbstate_t mbs;
    memset(&mbs, 0, sizeof(mbs));
    unsigned char carry[16];
    size_t carryLen = 0;

    while ((n = smallclueReadStream(fp, buf, sizeof(buf), &read_err)) > 0) {
        bytes += (uint64_t)n;

        for (int i = 0; i < n; ++i) {
            unsigned char c = (unsigned char)buf[i];
            if (c == '\n') {
                lines++;
            }
            int is_sp = (c == ' ') || (c >= '\t' && c <= '\r');
            if (is_sp) {
                in_word = 0;
            } else if (!in_word) {
                words++;
                in_word = 1;
            }
        }

        /* Character decode: work off a carry buffer so a multibyte
         * sequence split across two reads still decodes correctly. */
        size_t avail = carryLen + (size_t)n;
        unsigned char scratch[sizeof(buf) + sizeof(carry)];
        if (carryLen) memcpy(scratch, carry, carryLen);
        memcpy(scratch + carryLen, buf, (size_t)n);

        size_t pos = 0;
        while (pos < avail) {
            wchar_t wc;
            mbstate_t before = mbs;
            size_t rc = mbrtowc(&wc, (const char *)scratch + pos, avail - pos, &mbs);
            if (rc == (size_t)-2) {
                /* Incomplete sequence at the end of the buffer -- carry the
                 * remaining bytes over to the next read. mbrtowc has taken
                 * them into the state already, and they are fed again from
                 * the carry, so the state goes back to before them: fed
                 * twice, the lead byte is taken for an invalid continuation
                 * and one character counts as three. */
                mbs = before;
                size_t remain = avail - pos;
                if (remain > sizeof(carry)) remain = sizeof(carry);
                memcpy(carry, scratch + pos, remain);
                carryLen = remain;
                pos = avail;
                break;
            }
            if (rc == (size_t)-1) {
                /* Invalid sequence -- count the single byte as one
                 * character and resync, matching GNU wc's behavior. */
                memset(&mbs, 0, sizeof(mbs));
                chars++;
                cur_line_length++;
                pos++;
                carryLen = 0;
                continue;
            }
            if (rc == 0) rc = 1; /* embedded NUL still counts as a character */
            chars++;
            if (wc == L'\n') {
                if (cur_line_length > max_line_length) max_line_length = cur_line_length;
                cur_line_length = 0;
            } else if (wc == L'\t') {
                cur_line_length = (cur_line_length / 8 + 1) * 8;
            } else {
                cur_line_length++;
            }
            pos += rc;
            carryLen = 0;
        }
    }

    if (cur_line_length > max_line_length) max_line_length = cur_line_length;

    counts->lines = lines;
    counts->words = words;
    counts->bytes = bytes;
    counts->chars = chars;
    counts->max_line_length = max_line_length;
    return read_err ? 1 : 0;
}

static int smallclueWcProcessFile(const char *path, SmallclueWcCounts *counts, bool needWide) {
    FILE *fp = NULL;
    if (path) {
        fp = fopen(path, "r");
        if (!fp) {
            fprintf(stderr, "wc: %s: %s\n", path, strerror(errno));
            return 1;
        }
    } else {
        fp = stdin;
    }

    int rc = needWide ? smallclueWcProcessFileWide(path, fp, counts)
                       : smallclueWcProcessFileFast(path, fp, counts);

    int read_errno = errno;
    if (fp != stdin) {
        fclose(fp);
    }
    if (rc != 0) {
        /* GNU still prints the counts it has (zeros for a directory), then
         * the reason: "wc: dir: Is a directory". The caller does both. */
        memset(counts, 0, sizeof(*counts));
        errno = read_errno ? read_errno : EIO;
        return 2;
    }
    return 0;
}

/* GNU's layout: each count right-aligned in `width` columns, one space
 * between them and before the name. The width is GNU's compute_number_width
 * (see smallclueWcCommand), not a fixed 12: `wc -l < f` prints "12", and
 * scripts compare that text. */
static void smallclueWcPrint(const SmallclueWcCounts *counts, int show_lines, int show_words,
                              int show_chars, int show_bytes, int show_maxline, const char *label,
                              int width) {
    const char *sep = "";
    if (show_lines) {
        printf("%s%*" PRIu64, sep, width, counts->lines);
        sep = " ";
    }
    if (show_words) {
        printf("%s%*" PRIu64, sep, width, counts->words);
        sep = " ";
    }
    if (show_chars) {
        printf("%s%*" PRIu64, sep, width, counts->chars);
        sep = " ";
    }
    if (show_bytes) {
        printf("%s%*" PRIu64, sep, width, counts->bytes);
        sep = " ";
    }
    if (show_maxline) {
        printf("%s%*" PRIu64, sep, width, counts->max_line_length);
    }
    if (label) {
        printf(" %s", label);
    }
    putchar('\n');
}

static int smallclueWcCommand(int argc, char **argv) {
    int show_lines = 0, show_words = 0, show_bytes = 0, show_chars = 0, show_maxline = 0;
    /* GNU's --total=WHEN: auto (more than one file), always, only, never. */
    int total_mode = 0; /* 0 auto, 1 always, 2 only, 3 never */
    int index = 1;
    while (index < argc) {
        const char *arg = argv[index];
        if (!arg || arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (strcmp(arg, "--") == 0) {
            index++;
            break;
        }
        if (strncmp(arg, "--", 2) == 0) {
            if (!strcmp(arg, "--lines")) show_lines = 1;
            else if (!strcmp(arg, "--words")) show_words = 1;
            else if (!strcmp(arg, "--bytes")) show_bytes = 1;
            else if (!strcmp(arg, "--chars")) show_chars = 1;
            else if (!strcmp(arg, "--max-line-length")) show_maxline = 1;
            else if (!strcmp(arg, "--total=auto")) total_mode = 0;
            else if (!strcmp(arg, "--total=always")) total_mode = 1;
            else if (!strcmp(arg, "--total=only")) total_mode = 2;
            else if (!strcmp(arg, "--total=never")) total_mode = 3;
            else {
                fprintf(stderr, "wc: unrecognized option '%s'\nTry 'wc --help' for more information.\n", arg);
                return 1;
            }
            index++;
            continue;
        }
        for (const char *opt = arg + 1; *opt; ++opt) {
            if (*opt == 'l') show_lines = 1;
            else if (*opt == 'w') show_words = 1;
            else if (*opt == 'c') show_bytes = 1;
            else if (*opt == 'm') show_chars = 1;
            else if (*opt == 'L') show_maxline = 1;
            else {
                fprintf(stderr, "wc: invalid option -- '%c'\nTry 'wc --help' for more information.\n", *opt);
                return 1;
            }
        }
        index++;
    }
    if (!show_lines && !show_words && !show_bytes && !show_chars && !show_maxline) {
        show_lines = show_words = show_bytes = 1;
    }
    bool needWide = show_chars || show_maxline;
    if (needWide) {
        setlocale(LC_CTYPE, "");
    }
    int paths = argc - index;
    int status = 0;
    SmallclueWcCounts counts;
    SmallclueWcCounts total = {0, 0, 0, 0, 0};

    /* GNU's compute_number_width: one count of one input prints bare; else
     * the digits of the regular files' total size, at least 7 when any
     * input is not a regular file (stdin from a pipe, a device). */
    int nshown = show_lines + show_words + show_chars + show_bytes + show_maxline;
    int width = 1;
    if (!(nshown == 1 && paths <= 1) && total_mode != 2) {
        int minimum = 1;
        uint64_t regular_total = 0;
        bool any = false;
        for (int i = (paths <= 0 ? argc : index); i <= argc; ++i) {
            struct stat st;
            const char *name = i < argc ? argv[i] : NULL;
            if (paths > 0 && i == argc) break;
            int r = (!name || !strcmp(name, "-")) ? fstat(STDIN_FILENO, &st) : stat(name, &st);
            if (r != 0) continue;
            any = true;
            if (!S_ISREG(st.st_mode)) minimum = 7;
            else regular_total += (uint64_t)st.st_size;
        }
        if (any) {
            for (; regular_total >= 10; regular_total /= 10) width++;
            if (width < minimum) width = minimum;
        }
    }

    bool print_each = total_mode != 2;
    if (paths <= 0) {
        if (smallclueWcProcessFile(NULL, &counts, needWide) != 0) {
            /* GNU's: the counts it has, then why. `wc -l <&-` said nothing. */
            int err = errno;
            smallclueWcPrint(&counts, show_lines, show_words, show_chars, show_bytes, show_maxline, NULL, width);
            fflush(stdout);
            fprintf(stderr, "wc: 'standard input': %s\n", strerror(err));
            return 1;
        }
        if (total_mode == 2) {
            smallclueWcPrint(&counts, show_lines, show_words, show_chars, show_bytes, show_maxline, NULL, width);
        } else {
            smallclueWcPrint(&counts, show_lines, show_words, show_chars, show_bytes, show_maxline, NULL, width);
            if (total_mode == 1)
                smallclueWcPrint(&counts, show_lines, show_words, show_chars, show_bytes, show_maxline, "total", width);
        }
    } else {
        for (int i = index; i < argc; ++i) {
            const char *name = argv[i];
            int prc = smallclueWcProcessFile(strcmp(name, "-") ? name : NULL, &counts, needWide);
            if (prc == 1) {
                status = 1;
                continue;
            }
            if (prc == 2) {
                int err = errno;
                status = 1;
                if (print_each)
                    smallclueWcPrint(&counts, show_lines, show_words, show_chars, show_bytes, show_maxline, name, width);
                fflush(stdout);
                fprintf(stderr, "wc: %s: %s\n", name, strerror(err));
                continue;
            }
            if (print_each)
                smallclueWcPrint(&counts, show_lines, show_words, show_chars, show_bytes, show_maxline, name, width);
            total.lines += counts.lines;
            total.words += counts.words;
            total.bytes += counts.bytes;
            total.chars += counts.chars;
            if (counts.max_line_length > total.max_line_length) {
                total.max_line_length = counts.max_line_length;
            }
        }
        if (total_mode == 2)
            smallclueWcPrint(&total, show_lines, show_words, show_chars, show_bytes, show_maxline, NULL, width);
        else if ((paths > 1 && total_mode == 0) || total_mode == 1)
            smallclueWcPrint(&total, show_lines, show_words, show_chars, show_bytes, show_maxline, "total", width);
    }
    return status;
}




static const char *smallclueLeafName(const char *path) {
    if (!path) {
        return "";
    }
    const char *start = path;
    const char *end = path + strlen(path);
    while (end > start && end[-1] == '/') {
        --end;
    }
    if (end == start) {
        return path;
    }
    const char *leaf = end;
    while (leaf > start && leaf[-1] != '/') {
        --leaf;
    }
    return leaf;
}

static int smallclueBuildPath(char *buf, size_t buf_size, const char *dir, const char *leaf) {
    if (!buf || buf_size == 0 || !dir || !leaf) {
        errno = EINVAL;
        return -1;
    }
    size_t dir_len = strlen(dir);
    int need_slash = (dir_len > 0 && dir[dir_len - 1] != '/');
    int written = snprintf(buf, buf_size, need_slash ? "%s/%s" : "%s%s", dir, leaf);
    if (written < 0 || (size_t)written >= buf_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static void smallclueTrimTrailingSlashes(char *path) {
    if (!path) {
        return;
    }
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        path[--len] = '\0';
    }
    if (len == 1 && path[0] == '/') {
        path[1] = '\0';
    }
}

static bool smallclueChopParentDirectory(char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    smallclueTrimTrailingSlashes(path);
    size_t len = strlen(path);
    if (len == 0) {
        return false;
    }
    char *slash = strrchr(path, '/');
    if (!slash) {
        path[0] = '\0';
        return false;
    }
    if (slash == path) {
        return false;
    }
    *slash = '\0';
    smallclueTrimTrailingSlashes(path);
    return path[0] != '\0';
}

static bool smallclueConfirmDelete(const char *label, const char *path) {
    if (!isatty(STDIN_FILENO)) {
        fprintf(stderr, "%s: cannot prompt on non-interactive input for '%s' (use -f to force)\n",
                label, path);
        return false;
    }
    /* The prompt goes to stderr, so it asks about stderr: `rm -i * >list`
     * still has a terminal to warn at. The path is the message either way --
     * only the red is gated. */
    if (smallclueColourWantedOn(STDERR_FILENO)) {
        fprintf(stderr, "%s: remove '\033[1;31m%s\033[0m'? [y/N] ", label, path);
    } else {
        fprintf(stderr, "%s: remove '%s'? [y/N] ", label, path);
    }
    fflush(stderr);
    int c = getchar();
    /* consume the rest of the line */
    int d;
    while ((d = getchar()) != '\n' && d != EOF) { }
    return c == 'y' || c == 'Y';
}

static int smallclueRemovePathWithLabel(const char *label, const char *path, bool recursive, bool force, bool interactive) {
    const char *target = path;
#if defined(PSCAL_TARGET_IOS)
    char expanded[PATH_MAX];
    if (path && pathTruncateExpand(path, expanded, sizeof(expanded))) {
        target = expanded;
    }
#endif
    struct stat st;
    if (lstat(target, &st) != 0) {
        if (!force) {
            fprintf(stderr, "%s: %s: %s\n", label, target, strerror(errno));
        }
        return force ? 0 : -1;
    }

    /* Interactive mode check: prompt for all files */
    if (interactive && !force) {
        if (!smallclueConfirmDelete(label, target)) {
            return 0;
        }
    }

    if (S_ISDIR(st.st_mode)) {
        if (!recursive) {
            fprintf(stderr, "%s: %s: is a directory\n", label, target);
            return -1;
        }
        /* When interactive, the "prompt for all files" check above already
         * confirmed this exact same path -- asking again here would prompt
         * the user twice for one directory. Only prompt here for the bare
         * `rm -r DIR` case (neither -i nor -f given), which is intended as
         * a lightweight safety net before recursing. */
        if (!interactive && !force && !smallclueConfirmDelete(label, target)) {
            return 1;
        }
        DIR *dir = opendir(target);
        if (!dir) {
            fprintf(stderr, "%s: %s: %s\n", label, target, strerror(errno));
            return -1;
        }
        struct dirent *entry;
        int status = 0;
        while ((entry = readdir(dir)) != NULL) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char child_path[PATH_MAX];
            if (smallclueBuildPath(child_path, sizeof(child_path), path, entry->d_name) != 0) {
                fprintf(stderr, "%s: %s/%s: %s\n", label, target, entry->d_name, strerror(errno));
                status = -1;
                break;
            }
            if (smallclueRemovePathWithLabel(label, child_path, true, force, interactive) != 0) {
                status = -1;
            }
        }
        closedir(dir);
        if (status != 0) {
            return -1;
        }
        if (rmdir(target) != 0) {
            fprintf(stderr, "%s: %s: %s\n", label, target, strerror(errno));
            return -1;
        }
        return 0;
    }
    /* No separate confirm here: the "prompt for all files" check at the
     * top of this function already asked about this exact path and
     * would have returned early if declined -- re-asking here was a
     * second, redundant prompt for the same plain-file removal. */
    if (unlink(target) != 0) {
        if (!force) {
            fprintf(stderr, "%s: %s: %s\n", label, target, strerror(errno));
            return -1;
        }
        return 0;
    }
    return 0;
}

static int smallclueCopyFile(const char *label, const char *src, const char *dst) {
    char resolved_src[PATH_MAX];
    char resolved_dst[PATH_MAX];
    const char *src_path = smallclueResolvePath(src, resolved_src, sizeof(resolved_src));
    const char *dst_path = smallclueResolvePath(dst, resolved_dst, sizeof(resolved_dst));

    int in_fd = open(src_path, O_RDONLY);
    if (in_fd < 0) {
        fprintf(stderr, "%s: %s: %s\n", label, src, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(in_fd, &st) != 0) {
        fprintf(stderr, "%s: %s: %s\n", label, src, strerror(errno));
        close(in_fd);
        return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        fprintf(stderr, "%s: %s: is a directory\n", label, src);
        close(in_fd);
        return -1;
    }
    mode_t mode = st.st_mode & 0777;
    int out_fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (out_fd < 0) {
        fprintf(stderr, "%s: %s: %s\n", label, dst, strerror(errno));
        close(in_fd);
        return -1;
    }
    char buffer[16384];
    ssize_t nread;
    int status = 0;
    while ((nread = read(in_fd, buffer, sizeof(buffer))) > 0) {
        ssize_t written = 0;
        while (written < nread) {
            ssize_t nwrite = write(out_fd, buffer + written, (size_t)(nread - written));
            if (nwrite < 0) {
                fprintf(stderr, "%s: %s: %s\n", label, dst, strerror(errno));
                status = -1;
                break;
            }
            written += nwrite;
        }
        if (status != 0) {
            break;
        }
    }
    if (nread < 0) {
        fprintf(stderr, "%s: %s: %s\n", label, src, strerror(errno));
        status = -1;
    }
    if (close(out_fd) != 0) {
        fprintf(stderr, "%s: %s: %s\n", label, dst, strerror(errno));
        status = -1;
    }
    close(in_fd);
    if (status != 0) {
        unlink(dst);
    }
    return status;
}

static int smallclueMkdirParents(const char *path, mode_t mode, bool verbose) {
    if (!path || !*path) {
        errno = EINVAL;
        return -1;
    }
    char *mutable_path = strdup(path);
    if (!mutable_path) {
        errno = ENOMEM;
        return -1;
    }
    size_t len = strlen(mutable_path);
    while (len > 1 && mutable_path[len - 1] == '/') {
        mutable_path[len - 1] = '\0';
        len--;
    }
    if (len == 0) {
        free(mutable_path);
        errno = EINVAL;
        return -1;
    }
    for (char *cursor = mutable_path + 1; *cursor; ++cursor) {
        if (*cursor == '/') {
            *cursor = '\0';
            if (mutable_path[0] != '\0') {
                if (mkdir(mutable_path, mode) == 0) {
                    if (verbose) {
                        printf("mkdir: created directory '%s'\n", mutable_path);
                    }
                } else if (errno != EEXIST) {
                    int err = errno;
                    free(mutable_path);
                    errno = err;
                    return -1;
                }
            }
            *cursor = '/';
            while (*(cursor + 1) == '/') {
                cursor++;
            }
        }
    }
    if (mkdir(path, mode) != 0) {
        if (errno == EEXIST) {
            struct stat st;
            if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
                free(mutable_path);
                return 0;
            }
        }
        int err = errno;
        free(mutable_path);
        errno = err;
        return -1;
    } else if (verbose) {
        printf("mkdir: created directory '%s'\n", path);
    }
    free(mutable_path);
    return 0;
}



static int smallclueMkdirCommand(int argc, char **argv) {
    static const char *usage = "usage: mkdir [-pv] [-m MODE] DIR...\n";
    bool parents = false;
    bool verbose = false;
    bool haveMode = false;
    mode_t mode = 0777;

    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (arg[1] == '-') {
            const char *lopt = arg + 2;
            const char *eq = strchr(lopt, '=');
            size_t nameLen = eq ? (size_t) (eq - lopt) : strlen(lopt);
            const char *value = eq ? eq + 1 : NULL;
            #define MKDIR_LONG(n) (nameLen == strlen(n) && strncmp(lopt, n, nameLen) == 0)
            if (MKDIR_LONG("mode")) {
                if (!value) {
                    if (argi + 1 >= argc) {
                        fprintf(stderr, "mkdir: option '--mode' requires an argument\n");
                        return 1;
                    }
                    value = argv[++argi];
                }
                if (!smallclueChmodParseOctal(value, &mode)) {
                    fprintf(stderr, "mkdir: invalid mode '%s'\n", value);
                    return 1;
                }
                haveMode = true;
            } else if (MKDIR_LONG("parents")) {
                parents = true;
            } else if (MKDIR_LONG("verbose")) {
                verbose = true;
            } else if (MKDIR_LONG("context") || MKDIR_LONG("Z")) {
                /* No SELinux here; see -Z above. */
            } else if (MKDIR_LONG("help")) {
                fputs(usage, stdout);
                return 0;
            } else {
                fprintf(stderr, "mkdir: unrecognized option '%s'\n", arg);
                fputs(usage, stderr);
                return 1;
            }
            #undef MKDIR_LONG
            continue;
        }
        bool consumedValue = false;
        for (const char *p = arg + 1; *p && !consumedValue; ++p) {
            switch (*p) {
                case 'p': parents = true; break;
                case 'v': verbose = true; break;
                /* -Z asks for an SELinux context. This guest has no SELinux,
                 * so there is nothing to label and nothing to fail at. */
                case 'Z': break;
                case 'm': {
                    const char *value;
                    if (p[1] != '\0') {
                        value = p + 1;
                    } else if (argi + 1 < argc) {
                        value = argv[++argi];
                    } else {
                        fprintf(stderr, "mkdir: option requires an argument -- m\n");
                        return 1;
                    }
                    consumedValue = true;
                    if (!smallclueChmodParseOctal(value, &mode)) {
                        fprintf(stderr, "mkdir: invalid mode '%s'\n", value);
                        return 1;
                    }
                    haveMode = true;
                    break;
                }
                default:
                    fprintf(stderr, "mkdir: illegal option -- %c\n", *p);
                    fputs(usage, stderr);
                    return 1;
            }
        }
    }

    if (argi >= argc) {
        fprintf(stderr, "mkdir: missing operand\n");
        return 1;
    }
    int status = 0;
    for (int i = argi; i < argc; ++i) {
        const char *target = argv[i];
        if (parents) {
            /* -m applies to the directory named on the command line only;
             * any parents this creates along the way keep the default mode,
             * which is what the real mkdir does. */
            if (smallclueMkdirParents(target, 0777, verbose) != 0) {
                fprintf(stderr, "mkdir: %s: %s\n", target, strerror(errno));
                status = 1;
                continue;
            }
        } else {
            if (mkdir(target, haveMode ? mode : 0777) != 0) {
                fprintf(stderr, "mkdir: %s: %s\n", target, strerror(errno));
                status = 1;
                continue;
            }
            if (verbose) {
                printf("mkdir: created directory '%s'\n", target);
            }
        }
        /* mkdir() filters the mode through the umask, so an explicit -m has to
         * be applied afterwards or `mkdir -m 755` under a restrictive umask
         * silently produces something narrower. */
        if (haveMode && chmod(target, mode) != 0) {
            fprintf(stderr, "mkdir: cannot set permissions on '%s': %s\n",
                    target, strerror(errno));
            status = 1;
        }
    }
    return status;
}

static int smallclueMkfifoCommand(int argc, char **argv) {
    const char *modeText = NULL;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "m:")) != -1) {
        if (opt != 'm') {
            fprintf(stderr, "usage: mkfifo [-m MODE] NAME...\n");
            return 1;
        }
        modeText = optarg;
    }
    if (optind >= argc) {
        fprintf(stderr, "mkfifo: missing operand\n");
        return 1;
    }
    mode_t mode = 0666;
    if (modeText) {
        GnuMode change = {0};
        if (!gnuModeCompile(modeText, &change)) {
            fprintf(stderr, "mkfifo: invalid mode '%s'\n", modeText);
            return 1;
        }
        mode_t mask = umask(0);
        umask(mask);
        mode = gnuModeAdjust(0666, false, mask, &change, NULL);
        gnuModeFree(&change);
    }
    int status = 0;
    for (int i = optind; i < argc; ++i) {
        if (mkfifo(argv[i], 0666) != 0) {
            fprintf(stderr, "mkfifo: cannot create fifo '%s': %s\n", argv[i], strerror(errno));
            status = 1;
        } else if (modeText && chmod(argv[i], mode) != 0) {
            fprintf(stderr, "mkfifo: cannot set permissions of '%s': %s\n", argv[i], strerror(errno));
            status = 1;
        }
    }
    return status;
}

static int smallclueMknodCommand(int argc, char **argv) {
    mode_t mode = 0666;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "m:")) != -1) {
        switch (opt) {
            case 'm':
                {
                    char *endptr = NULL;
                    long val = strtol(optarg, &endptr, 8);
                    if (endptr && *endptr == '\0' && val >= 0 && val <= 07777) {
                        mode = (mode_t)val;
                    } else {
                        fprintf(stderr, "mknod: invalid mode '%s'\n", optarg);
                        return 1;
                    }
                }
                break;
            default:
                fprintf(stderr, "usage: mknod [-m mode] NAME TYPE [MAJOR MINOR]\n");
                return 1;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, "mknod: missing operand\n");
        return 1;
    }

    const char *name = argv[optind];
    if (optind + 1 >= argc) {
        fprintf(stderr, "mknod: missing type operand\n");
        return 1;
    }
    const char *type_str = argv[optind + 1];
    char type = type_str[0];

    dev_t dev = 0;

    if (type == 'b' || type == 'c' || type == 'u') {
        if (optind + 3 >= argc) {
            fprintf(stderr, "mknod: missing major/minor operands\n");
            return 1;
        }
        int major = atoi(argv[optind + 2]);
        int minor = atoi(argv[optind + 3]);
        dev = makedev(major, minor);
    }

    if (type == 'b') {
        mode |= S_IFBLK;
    } else if (type == 'c' || type == 'u') {
        mode |= S_IFCHR;
    } else if (type == 'p') {
        mode |= S_IFIFO;
    } else {
        fprintf(stderr, "mknod: invalid type '%c'\n", type);
        return 1;
    }

    if (mknod(name, mode, dev) != 0) {
        perror("mknod");
        return 1;
    }

    return 0;
}

#if defined(PSCAL_TARGET_IOS)
static bool smallclueFstabEncodeField(const char *input, char *out, size_t out_size) {
    if (!input || !out || out_size == 0) {
        errno = EINVAL;
        return false;
    }
    size_t out_len = 0;
    for (size_t i = 0; input[i] != '\0'; ++i) {
        unsigned char ch = (unsigned char)input[i];
        if (ch == '\\' || isspace(ch) || ch == '#') {
            if (out_len + 4 >= out_size) {
                errno = ENAMETOOLONG;
                return false;
            }
            out[out_len++] = '\\';
            out[out_len++] = (char)('0' + ((ch >> 6) & 0x07));
            out[out_len++] = (char)('0' + ((ch >> 3) & 0x07));
            out[out_len++] = (char)('0' + (ch & 0x07));
            continue;
        }
        if (out_len + 1 >= out_size) {
            errno = ENAMETOOLONG;
            return false;
        }
        out[out_len++] = (char)ch;
    }
    out[out_len] = '\0';
    return true;
}

static bool smallclueFstabBufferAppend(char **buffer,
                                       size_t *length,
                                       size_t *capacity,
                                       const char *data,
                                       size_t data_len) {
    if (!buffer || !length || !capacity) {
        errno = EINVAL;
        return false;
    }
    if (data_len == 0) {
        return true;
    }
    if (!data) {
        errno = EINVAL;
        return false;
    }
    if (*length > SIZE_MAX - data_len) {
        errno = EOVERFLOW;
        return false;
    }
    size_t needed = *length + data_len + 1;
    if (needed > *capacity) {
        size_t new_capacity = (*capacity > 0) ? *capacity : 1024;
        while (new_capacity < needed) {
            if (new_capacity > SIZE_MAX / 2) {
                new_capacity = needed;
                break;
            }
            new_capacity *= 2;
        }
        char *resized = (char *)realloc(*buffer, new_capacity);
        if (!resized) {
            errno = ENOMEM;
            return false;
        }
        *buffer = resized;
        *capacity = new_capacity;
    }
    memcpy(*buffer + *length, data, data_len);
    *length += data_len;
    (*buffer)[*length] = '\0';
    return true;
}

static bool smallclueFstabReadWholeFile(int fd, char **out_data, size_t *out_len) {
    if (fd < 0 || !out_data || !out_len) {
        errno = EINVAL;
        return false;
    }
    if (vprocHostLseek(fd, 0, SEEK_SET) < 0) {
        return false;
    }

    char *buffer = NULL;
    size_t length = 0;
    size_t capacity = 0;
    char chunk[2048];
    while (true) {
        ssize_t read_bytes = vprocHostRead(fd, chunk, sizeof(chunk));
        if (read_bytes < 0) {
            int saved_errno = errno;
            free(buffer);
            errno = saved_errno;
            return false;
        }
        if (read_bytes == 0) {
            break;
        }
        if (!smallclueFstabBufferAppend(&buffer,
                                        &length,
                                        &capacity,
                                        chunk,
                                        (size_t)read_bytes)) {
            int saved_errno = errno;
            free(buffer);
            errno = saved_errno;
            return false;
        }
    }

    if (!buffer) {
        buffer = (char *)calloc(1, 1);
        if (!buffer) {
            errno = ENOMEM;
            return false;
        }
    }
    buffer[length] = '\0';
    *out_data = buffer;
    *out_len = length;
    return true;
}

static bool smallclueFstabRewriteWholeFile(int fd, const char *data, size_t data_len) {
    if (fd < 0 || (!data && data_len > 0)) {
        errno = EINVAL;
        return false;
    }
    if (vprocHostLseek(fd, 0, SEEK_SET) < 0) {
        return false;
    }
    if (ftruncate(fd, 0) != 0) {
        return false;
    }
    if (vprocHostLseek(fd, 0, SEEK_SET) < 0) {
        return false;
    }
    size_t written = 0;
    while (written < data_len) {
        ssize_t rc = vprocHostWrite(fd, data + written, data_len - written);
        if (rc <= 0) {
            if (rc == 0) {
                errno = EIO;
            }
            return false;
        }
        written += (size_t)rc;
    }
    (void)vprocHostFsync(fd);
    return true;
}

static bool smallclueFstabLineEquals(const char *line, size_t line_len, const char *value) {
    if (!line || !value) {
        return false;
    }
    while (line_len > 0 && (line[line_len - 1] == '\n' || line[line_len - 1] == '\r')) {
        line_len--;
    }
    size_t value_len = strlen(value);
    return line_len == value_len && memcmp(line, value, value_len) == 0;
}

static bool smallclueFstabLineMatchesTarget(const char *line,
                                            size_t line_len,
                                            const char *target_encoded) {
    if (!line || !target_encoded) {
        return false;
    }
    while (line_len > 0 && (line[line_len - 1] == '\n' || line[line_len - 1] == '\r')) {
        line_len--;
    }
    char *scratch = (char *)malloc(line_len + 1);
    if (!scratch) {
        return false;
    }
    memcpy(scratch, line, line_len);
    scratch[line_len] = '\0';

    char *cursor = scratch;
    while (*cursor && isspace((unsigned char)*cursor)) {
        cursor++;
    }
    if (*cursor == '\0' || *cursor == '#') {
        free(scratch);
        return false;
    }

    char *saveptr = NULL;
    char *source_field = strtok_r(cursor, " \t", &saveptr);
    char *target_field = strtok_r(NULL, " \t", &saveptr);
    (void)source_field;
    bool match = (target_field && strcmp(target_field, target_encoded) == 0);
    free(scratch);
    return match;
}

static bool smallclueMountPersistFstabEntry(const char *source,
                                            const char *target,
                                            const char *type,
                                            const char *options) {
    if (!source || (source[0] != '/' && strncmp(source, "UUID=", 5) != 0) ||
        !target || target[0] != '/' ||
        !type || type[0] == '\0' ||
        !options || options[0] == '\0') {
        errno = EINVAL;
        return false;
    }

    char source_encoded[PATH_MAX * 4];
    char target_encoded[PATH_MAX * 4];
    char type_encoded[sizeof(((PathTruncateMountEntry *)0)->type) * 4];
    char options_encoded[sizeof(((PathTruncateMountEntry *)0)->options) * 4];
    if (!smallclueFstabEncodeField(source, source_encoded, sizeof(source_encoded)) ||
        !smallclueFstabEncodeField(target, target_encoded, sizeof(target_encoded)) ||
        !smallclueFstabEncodeField(type, type_encoded, sizeof(type_encoded)) ||
        !smallclueFstabEncodeField(options, options_encoded, sizeof(options_encoded))) {
        return false;
    }

    char entry_line[(PATH_MAX * 8) + 128];
    int written = snprintf(entry_line,
                           sizeof(entry_line),
                           "%s %s %s %s 0 0",
                           source_encoded,
                           target_encoded,
                           type_encoded,
                           options_encoded);
    if (written < 0 || (size_t)written >= sizeof(entry_line)) {
        errno = ENAMETOOLONG;
        return false;
    }

    int fd = vprocHostOpen("/etc/fstab", O_RDWR | O_CREAT, 0666);
    if (fd < 0) {
        return false;
    }

    char *existing = NULL;
    size_t existing_len = 0;
    if (!smallclueFstabReadWholeFile(fd, &existing, &existing_len)) {
        int saved_errno = errno;
        vprocHostClose(fd);
        errno = saved_errno;
        return false;
    }

    bool exists = false;
    const char *cursor = existing;
    const char *end = existing + existing_len;
    while (cursor < end) {
        const char *newline = memchr(cursor, '\n', (size_t)(end - cursor));
        size_t raw_len = newline ? (size_t)(newline - cursor + 1) : (size_t)(end - cursor);
        size_t line_len = newline ? raw_len - 1 : raw_len;
        if (smallclueFstabLineEquals(cursor, line_len, entry_line)) {
            exists = true;
            break;
        }
        cursor += raw_len;
    }

    if (!exists) {
        char *updated = NULL;
        size_t updated_len = 0;
        size_t updated_capacity = 0;
        if (!smallclueFstabBufferAppend(&updated,
                                        &updated_len,
                                        &updated_capacity,
                                        existing,
                                        existing_len)) {
            int saved_errno = errno;
            free(existing);
            vprocHostClose(fd);
            errno = saved_errno;
            return false;
        }
        if (updated_len > 0 && updated[updated_len - 1] != '\n') {
            if (!smallclueFstabBufferAppend(&updated,
                                            &updated_len,
                                            &updated_capacity,
                                            "\n",
                                            1)) {
                int saved_errno = errno;
                free(updated);
                free(existing);
                vprocHostClose(fd);
                errno = saved_errno;
                return false;
            }
        }
        if (!smallclueFstabBufferAppend(&updated,
                                        &updated_len,
                                        &updated_capacity,
                                        entry_line,
                                        strlen(entry_line)) ||
            !smallclueFstabBufferAppend(&updated,
                                        &updated_len,
                                        &updated_capacity,
                                        "\n",
                                        1)) {
            int saved_errno = errno;
            free(updated);
            free(existing);
            vprocHostClose(fd);
            errno = saved_errno;
            return false;
        }
        if (!smallclueFstabRewriteWholeFile(fd, updated, updated_len)) {
            int saved_errno = errno;
            free(updated);
            free(existing);
            vprocHostClose(fd);
            errno = saved_errno;
            return false;
        }
        free(updated);
    }

    free(existing);
    vprocHostClose(fd);
    return true;
}

static bool smallclueMountRemoveFstabEntry(const char *target) {
    if (!target || target[0] != '/') {
        errno = EINVAL;
        return false;
    }

    char target_encoded[PATH_MAX * 4];
    if (!smallclueFstabEncodeField(target, target_encoded, sizeof(target_encoded))) {
        return false;
    }

    int fd = vprocHostOpen("/etc/fstab", O_RDWR | O_CREAT, 0666);
    if (fd < 0) {
        return false;
    }

    char *existing = NULL;
    size_t existing_len = 0;
    if (!smallclueFstabReadWholeFile(fd, &existing, &existing_len)) {
        int saved_errno = errno;
        vprocHostClose(fd);
        errno = saved_errno;
        return false;
    }

    bool removed = false;
    char *updated = NULL;
    size_t updated_len = 0;
    size_t updated_capacity = 0;
    const char *cursor = existing;
    const char *end = existing + existing_len;
    while (cursor < end) {
        const char *newline = memchr(cursor, '\n', (size_t)(end - cursor));
        size_t raw_len = newline ? (size_t)(newline - cursor + 1) : (size_t)(end - cursor);
        size_t line_len = newline ? raw_len - 1 : raw_len;
        if (!smallclueFstabLineMatchesTarget(cursor, line_len, target_encoded)) {
            if (!smallclueFstabBufferAppend(&updated,
                                            &updated_len,
                                            &updated_capacity,
                                            cursor,
                                            raw_len)) {
                int saved_errno = errno;
                free(updated);
                free(existing);
                vprocHostClose(fd);
                errno = saved_errno;
                return false;
            }
        } else {
            removed = true;
        }
        cursor += raw_len;
    }

    if (!removed) {
        free(updated);
        free(existing);
        vprocHostClose(fd);
        errno = ENOENT;
        return false;
    }

    if (!smallclueFstabRewriteWholeFile(fd, updated ? updated : "", updated_len)) {
        int saved_errno = errno;
        free(updated);
        free(existing);
        vprocHostClose(fd);
        errno = saved_errno;
        return false;
    }

    free(updated);
    free(existing);
    vprocHostClose(fd);
    return true;
}
#endif


static int smallclueMountCommand(int argc, char **argv) {
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HOST_LINUX_MOUNT)
    /* mount_app.c: util-linux's interface over Linux's mount(2). */
    return smallclueMountLinux(argc, argv);
#elif defined(PSCAL_TARGET_IOS)
    const char *usage = "usage: mount [-p] [-t type] [-o options] [source] dir\n";
    const char *type = NULL;
    char *options = NULL;
    char *picked_source = NULL;
    bool persist_to_fstab = false;
    unsigned long flags = 0;
    enum {
        SMALLCLUE_MOUNT_RDONLY = 1ul << 0,
        SMALLCLUE_MOUNT_NOSUID = 1ul << 1,
        SMALLCLUE_MOUNT_NODEV = 1ul << 2,
        SMALLCLUE_MOUNT_NOEXEC = 1ul << 3,
        SMALLCLUE_MOUNT_REMOUNT = 1ul << 4,
        SMALLCLUE_MOUNT_BIND = 1ul << 5
    };

    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "pt:o:")) != -1) {
        switch (opt) {
            case 'p':
                persist_to_fstab = true;
                break;
            case 't':
                type = optarg;
                break;
            case 'o':
                if (options) {
                    size_t old_len = strlen(options);
                    size_t new_len = old_len + 1 + strlen(optarg) + 1;
                    char *new_opts = (char *)realloc(options, new_len);
                    if (new_opts) {
                        options = new_opts;
                        strcat(options, ",");
                        strcat(options, optarg);
                    }
                } else {
                    options = gnuStrdup(optarg);
                }
                break;
            default:
                free(options);
                fputs(usage, stderr);
                return 1;
        }
    }

    if (options) {
        char *opts = strdup(options);
        if (opts) {
            char *saveptr = NULL;
            char *token = strtok_r(opts, ",", &saveptr);
            while (token) {
                if (strcmp(token, "ro") == 0) flags |= SMALLCLUE_MOUNT_RDONLY;
                else if (strcmp(token, "rw") == 0) flags &= ~SMALLCLUE_MOUNT_RDONLY;
                else if (strcmp(token, "nosuid") == 0) flags |= SMALLCLUE_MOUNT_NOSUID;
                else if (strcmp(token, "suid") == 0) flags &= ~SMALLCLUE_MOUNT_NOSUID;
                else if (strcmp(token, "nodev") == 0) flags |= SMALLCLUE_MOUNT_NODEV;
                else if (strcmp(token, "dev") == 0) flags &= ~SMALLCLUE_MOUNT_NODEV;
                else if (strcmp(token, "noexec") == 0) flags |= SMALLCLUE_MOUNT_NOEXEC;
                else if (strcmp(token, "exec") == 0) flags &= ~SMALLCLUE_MOUNT_NOEXEC;
                else if (strcmp(token, "remount") == 0) flags |= SMALLCLUE_MOUNT_REMOUNT;
                else if (strcmp(token, "bind") == 0) flags |= SMALLCLUE_MOUNT_BIND;
                token = strtok_r(NULL, ",", &saveptr);
            }
            free(opts);
        }
    }

    if (optind >= argc) {
        /* The app's mount table, the one /proc/mounts lists, in util-linux's form. */
        size_t mount_count = pathTruncateMountTable(NULL, 0);
        PathTruncateMountEntry *entries =
            (PathTruncateMountEntry *)gnuCalloc(mount_count ? mount_count : 1, sizeof(PathTruncateMountEntry));
        if (!entries) {
            free(options);
            fprintf(stderr, "mount: out of memory\n");
            return 1;
        }
        size_t capacity = mount_count;
        mount_count = pathTruncateMountTable(entries, capacity);
        if (mount_count > capacity) {
            mount_count = capacity; /* a mount made in between */
        }
        for (size_t i = 0; i < mount_count; ++i) {
            if (type && strcmp(entries[i].type, type) != 0) {
                continue;
            }
            printf("%s on %s type %s (%s)\n",
                   entries[i].source,
                   entries[i].target,
                   entries[i].type,
                   entries[i].options);
        }
        free(entries);
        free(options);
        return 0;
    }

    if (optind + 2 < argc) {
        free(options);
        free(picked_source);
        fputs(usage, stderr);
        return 1;
    }

    const char *source = NULL;
    const char *target = NULL;
    if (optind + 1 < argc) {
        source = argv[optind];
        target = argv[optind + 1];
    } else {
        target = argv[optind];
        if (!pscalRuntimePickMountSourceDirectory) {
            free(options);
            fputs("mount: interactive picker unavailable on this runtime\n", stderr);
            return 1;
        }
        picked_source = pscalRuntimePickMountSourceDirectory();
        if (!picked_source || picked_source[0] == '\0') {
            int pick_errno = errno ? errno : ECANCELED;
            free(options);
            free(picked_source);
            fprintf(stderr, "mount: source picker: %s\n", strerror(pick_errno));
            return 1;
        }
        source = picked_source;
    }

    char source_real[PATH_MAX];
    bool source_resolved_ok = false;
    char source_resolved[PATH_MAX];
    const char *source_path = smallclueResolvePath(source, source_resolved, sizeof(source_resolved));
    if (source_path && source_path[0] != '\0' &&
        smallclueHostRealpathPath(source_path, source_real, sizeof(source_real))) {
        source_resolved_ok = true;
    } else if (source[0] == '/' &&
               smallclueHostRealpathPath(source, source_real, sizeof(source_real))) {
        source_resolved_ok = true;
    }
    if (!source_resolved_ok) {
        fprintf(stderr, "mount: %s: %s\n", source, strerror(errno));
        free(options);
        free(picked_source);
        return 1;
    }
    struct stat source_st;
    if (smallclueHostStatPath(source_real, &source_st) != 0) {
        fprintf(stderr, "mount: %s: %s\n", source, strerror(errno));
        free(options);
        free(picked_source);
        return 1;
    }
    if (!S_ISDIR(source_st.st_mode)) {
        fprintf(stderr, "mount: %s: not a directory\n", source);
        free(options);
        free(picked_source);
        return 1;
    }

    char target_virtual[PATH_MAX];
    if (!realpath(target, target_virtual)) {
        fprintf(stderr, "mount: %s: %s\n", target, strerror(errno));
        free(options);
        free(picked_source);
        return 1;
    }

    char target_host[PATH_MAX];
    if (!pathTruncateExpand(target_virtual, target_host, sizeof(target_host))) {
        fprintf(stderr, "mount: %s: %s\n", target, strerror(errno));
        free(options);
        free(picked_source);
        return 1;
    }

    char target_real[PATH_MAX];
    if (!smallclueHostRealpathPath(target_host, target_real, sizeof(target_real))) {
        fprintf(stderr, "mount: %s: %s\n", target, strerror(errno));
        free(options);
        free(picked_source);
        return 1;
    }
    struct stat target_st;
    if (smallclueHostStatPath(target_real, &target_st) != 0) {
        fprintf(stderr, "mount: %s: %s\n", target, strerror(errno));
        free(options);
        free(picked_source);
        return 1;
    }
    if (!S_ISDIR(target_st.st_mode)) {
        fprintf(stderr, "mount: %s: not a directory\n", target);
        free(options);
        free(picked_source);
        return 1;
    }

    /* /etc/fstab is the app's: a source in its storage by its path there, one outside it by
     * the label the runtime keeps for it, as Linux names a disk UUID=. Never the host's path,
     * unless no runtime gives labels (a host build), where that is all there is. Named before
     * the mount, which would otherwise name the source by its own new mount point. */
    char source_virtual[PATH_MAX];
    char *source_label = NULL;
    const char *entry_source = source_real;
    if (persist_to_fstab) {
        if (pathTruncateStrip(source_real, source_virtual, sizeof(source_virtual)) &&
            strcmp(source_virtual, source_real) != 0) {
            entry_source = source_virtual;
        } else if ((source_label = pscalRuntimeMountSourceLabel(source_real)) != NULL) {
            entry_source = source_label;
        }
    }

    if (!pathTruncateMountAdd(source_real,
                              target_virtual,
                              type ? type : "bind",
                              options,
                              flags)) {
#if defined(PSCAL_MAC_APP)
        if (errno == EPERM) {
            fprintf(stderr, "mount: %s: not a folder you have picked; \"mount DIR\" asks for one\n", source);
        } else
#endif
        perror("mount");
        free(source_label);
        free(options);
        free(picked_source);
        return 1;
    }

    if (persist_to_fstab) {
        const char *entry_type = (type && type[0] != '\0') ? type : "bind";
        const char *entry_options = (options && options[0] != '\0') ? options : "rw";
        bool persisted = smallclueMountPersistFstabEntry(entry_source, target_virtual, entry_type, entry_options);
        int persist_errno = errno;
        free(source_label);
        errno = persist_errno;
        if (!persisted) {
            int saved_errno = errno;
            fprintf(stderr,
                    "mount: mounted but failed to persist in /etc/fstab: %s\n",
                    strerror(saved_errno ? saved_errno : EIO));
            free(options);
            free(picked_source);
            return 1;
        }
    }

    free(options);
    free(picked_source);
    return 0;
#else
    (void)argc;
    (void)argv;
    fprintf(stderr, "mount: not supported on this platform\n");
    return 1;
#endif
}

static int smallclueUmountCommand(int argc, char **argv) {
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(SMALLCLUE_HOST_LINUX_MOUNT)
    return smallclueUmountLinux(argc, argv);
#elif defined(PSCAL_TARGET_IOS)
    const char *usage = "usage: umount [-p] dir\n";
    bool persist_to_fstab = false;

    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "p")) != -1) {
        switch (opt) {
            case 'p':
                persist_to_fstab = true;
                break;
            default:
                fputs(usage, stderr);
                return 1;
        }
    }
    if (optind + 1 != argc) {
        fputs(usage, stderr);
        return 1;
    }

    const char *target = argv[optind];
    char target_virtual[PATH_MAX];
    bool have_target_virtual = false;
    if (realpath(target, target_virtual)) {
        have_target_virtual = true;
    } else {
        if (target[0] == '/') {
            int n = snprintf(target_virtual, sizeof(target_virtual), "%s", target);
            if (n > 0 && (size_t)n < sizeof(target_virtual)) {
                have_target_virtual = true;
            }
        } else {
            char cwd[PATH_MAX];
            if (getcwd(cwd, sizeof(cwd))) {
                int n = snprintf(target_virtual, sizeof(target_virtual), "%s/%s", cwd, target);
                if (n > 0 && (size_t)n < sizeof(target_virtual)) {
                    have_target_virtual = true;
                }
            }
        }
    }
    if (!have_target_virtual) {
        fprintf(stderr, "umount: %s: %s\n", target, strerror(errno));
        return 1;
    }

    if (!pathTruncateMountRemove(target_virtual)) {
        int saved_errno = errno;
        fprintf(stderr,
                "umount: %s: %s\n",
                target,
                strerror(saved_errno ? saved_errno : EINVAL));
        return 1;
    }

    if (persist_to_fstab) {
        if (!smallclueMountRemoveFstabEntry(target_virtual)) {
            int saved_errno = errno;
            fprintf(stderr,
                    "umount: unmounted but failed to update /etc/fstab: %s\n",
                    strerror(saved_errno ? saved_errno : EIO));
            return 1;
        }
    }
    return 0;
#else
    (void)argc;
    (void)argv;
    fprintf(stderr, "umount: not supported on this platform\n");
    return 1;
#endif
}

static int smallclueFileCommand(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "file: missing operand\n");
        return 1;
    }
    int status = 0;
    unsigned char buffer[512];
    for (int i = 1; i < argc; ++i) {
        const char *path = argv[i];
        struct stat st;
        if (lstat(path, &st) != 0) {
            fprintf(stderr, "file: %s: %s\n", path, strerror(errno));
            status = 1;
            continue;
        }
        printf("%s: ", path);
        if (S_ISDIR(st.st_mode)) {
            printf("directory\n");
        } else if (S_ISLNK(st.st_mode)) {
            char target[PATH_MAX];
            ssize_t len = readlink(path, target, sizeof(target) - 1);
            if (len >= 0) {
                target[len] = '\0';
                printf("symbolic link to '%s'\n", target);
            } else {
                printf("symbolic link (unreadable target)\n");
            }
        } else if (S_ISCHR(st.st_mode)) {
            printf("character device\n");
        } else if (S_ISBLK(st.st_mode)) {
            printf("block device\n");
        } else if (S_ISFIFO(st.st_mode)) {
            printf("named pipe\n");
        } else if (S_ISSOCK(st.st_mode)) {
            printf("socket\n");
        } else if (S_ISREG(st.st_mode)) {
            FILE *fp = fopen(path, "rb");
            if (!fp) {
                printf("regular file (unreadable)\n");
                status = 1;
                continue;
            }
            size_t read_bytes = fread(buffer, 1, sizeof(buffer), fp);
            fclose(fp);
            int is_text = 1;
            for (size_t b = 0; b < read_bytes; ++b) {
                unsigned char c = buffer[b];
                if (c == 0 || (c < 0x09) || (c > 0x0D && c < 0x20 && c != 0x1B)) {
                    is_text = 0;
                    break;
                }
            }
            printf(is_text ? "ASCII text\n" : "binary data\n");
        } else {
            printf("unknown file type\n");
        }
    }
    return status;
}








static char *smallclueSearchPath(const char *name) {
    if (!name || !*name) {
        return NULL;
    }
    char resolved[PATH_MAX];
    if (!smallclueResolveCommandPathForExec(name, resolved, sizeof(resolved))) {
        return NULL;
    }
#if defined(PSCAL_TARGET_IOS)
    char display[PATH_MAX];
    if (pathTruncateStrip(resolved, display, sizeof(display)) &&
        strcmp(display, resolved) != 0) {
        return gnuStrdup(display);
    }
#endif
    return gnuStrdup(resolved);
}

static int smallclueWhichCommand(int argc, char **argv) {
    bool all = false;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "a")) != -1) {
        switch (opt) {
            case 'a':
                all = true;
                break;
            default:
                fprintf(stderr, "usage: which [-a] program ...\n");
                return 1;
        }
    }

    if (optind >= argc) {
        return 1;
    }

    int status = 0;
    const char *env = getenv("PATH");

    for (int i = optind; i < argc; ++i) {
        const char *name = argv[i];
        if (strchr(name, '/')) {
            char *path = smallclueSearchPath(name);
            if (path) {
                puts(path);
                free(path);
            } else {
                status = 1;
            }
            continue;
        }

        bool found = false;
        if (env && *env) {
            char *path_copy = strdup(env);
            if (path_copy) {
                char *saveptr = NULL;
                char *token = strtok_r(path_copy, ":", &saveptr);
                while (token) {
                    char candidate[PATH_MAX];
                    int w = snprintf(candidate, sizeof(candidate), "%s/%s", token, name);
                    char resolved_candidate[PATH_MAX];
                    if (w > 0 && (size_t)w < sizeof(candidate) &&
                        smallclueResolveExecutableCandidate(candidate,
                                                            resolved_candidate,
                                                            sizeof(resolved_candidate))) {
#if defined(PSCAL_TARGET_IOS)
                        char display[PATH_MAX];
                        if (pathTruncateStrip(resolved_candidate, display, sizeof(display)) &&
                            strcmp(display, resolved_candidate) != 0) {
                            puts(display);
                        } else {
                            puts(resolved_candidate);
                        }
#else
                        puts(resolved_candidate);
#endif
                        found = true;
                        if (!all) {
                            break;
                        }
                    }
                    token = strtok_r(NULL, ":", &saveptr);
                }
                free(path_copy);
            }
        }

        if (!found) {
            status = 1;
        }
    }

    return status;
}

static int smallclueTypeCommand(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "type: missing operand\n");
        return 1;
    }
    int status = 0;
    for (int i = 1; i < argc; ++i) {
        const char *name = argv[i];
        const SmallclueApplet *applet = smallclueFindApplet(name);
        if (applet) {
            printf("%s is a smallclue applet\n", name);
            continue;
        }
        char *path = smallclueSearchPath(name);
        if (path) {
            printf("%s is %s\n", name, path);
            free(path);
        } else {
            fprintf(stderr, "type: %s not found\n", name);
            status = 1;
        }
    }
    return status;
}

/* install(1): `make install` targets very commonly invoke this directly
 * rather than cp+chmod+mkdir -p, so its absence is a real gap for a
 * self-hosted build environment. Supports the common subset: copying
 * (optionally into a directory, or with -D creating the destination's
 * parent directories first) with a settable mode, and -d for creating
 * directories outright instead of copying files. -o/-g (owner/group) are
 * not implemented -- they require root in the common case and add scope
 * without being load-bearing for a single-user guest. */
/* install's -o/-g take a user or group by name or by numeric id, the same way
 * chown does. A bare number is an id even when a user of that name exists,
 * which is what the real tool does and what init scripts depend on. */
static bool smallclueInstallLookupUser(const char *spec, uid_t *out) {
    if (!spec || !*spec) {
        fprintf(stderr, "install: invalid user ''\n");
        return false;
    }
    if (strspn(spec, "0123456789") == strlen(spec)) {
        *out = (uid_t) strtoul(spec, NULL, 10);
        return true;
    }
    struct passwd *pw = getpwnam(spec);
    if (!pw) {
        fprintf(stderr, "install: invalid user '%s'\n", spec);
        return false;
    }
    *out = pw->pw_uid;
    return true;
}

static bool smallclueInstallLookupGroup(const char *spec, gid_t *out) {
    if (!spec || !*spec) {
        fprintf(stderr, "install: invalid group ''\n");
        return false;
    }
    if (strspn(spec, "0123456789") == strlen(spec)) {
        *out = (gid_t) strtoul(spec, NULL, 10);
        return true;
    }
    struct group *gr = getgrnam(spec);
    if (!gr) {
        fprintf(stderr, "install: invalid group '%s'\n", spec);
        return false;
    }
    *out = gr->gr_gid;
    return true;
}

/* Applies the -m/-o/-g attributes to one freshly installed path. mkdir() and
 * the copy both go through the umask, so the mode is set explicitly rather
 * than merely requested -- `install -m 755 -d` under a 077 umask has to yield
 * 755, and that is exactly the shape init scripts use to build /run entries. */
static int smallclueInstallApplyAttrs(const char *path, mode_t mode,
                                      bool haveUid, uid_t uid,
                                      bool haveGid, gid_t gid) {
    int status = 0;
    if (chmod(path, mode) != 0) {
        fprintf(stderr, "install: cannot change permissions of '%s': %s\n",
                path, strerror(errno));
        status = 1;
    }
    if (haveUid || haveGid) {
        if (chown(path, haveUid ? uid : (uid_t) -1, haveGid ? gid : (gid_t) -1) != 0) {
            fprintf(stderr, "install: cannot change ownership of '%s': %s\n",
                    path, strerror(errno));
            status = 1;
        }
    }
    return status;
}

static int smallclueInstallCommand(int argc, char **argv) {
    static const char *usage =
        "usage: install [-m MODE] [-o OWNER] [-g GROUP] [-DpTv] SRC... DEST\n"
        "       install -t DIR [options] SRC...\n"
        "       install -d [-m MODE] [-o OWNER] [-g GROUP] DIRECTORY...\n";
    mode_t mode = 0755;
    bool makeDirs = false;       /* -d: create directories, don't copy files */
    bool makeParentDirs = false; /* -D: create DEST's parent dirs first */
    bool verbose = false;
    bool preserveTimes = false;  /* -p */
    bool noTargetDir = false;    /* -T */
    const char *targetDir = NULL;/* -t */
    bool haveUid = false, haveGid = false;
    uid_t uid = 0;
    gid_t gid = 0;

    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (arg[1] == '-') {
            const char *lopt = arg + 2;
            const char *eq = strchr(lopt, '=');
            size_t nameLen = eq ? (size_t) (eq - lopt) : strlen(lopt);
            const char *value = eq ? eq + 1 : NULL;
            /* A long option's argument may be attached with = or be the next
             * word; take the next word only for options that need one. */
            #define INSTALL_LONG(n) (nameLen == strlen(n) && strncmp(lopt, n, nameLen) == 0)
            #define INSTALL_NEED_VALUE(n) \
                do { \
                    if (!value) { \
                        if (argi + 1 >= argc) { \
                            fprintf(stderr, "install: option '--%s' requires an argument\n", n); \
                            return 1; \
                        } \
                        value = argv[++argi]; \
                    } \
                } while (0)
            if (INSTALL_LONG("mode")) {
                INSTALL_NEED_VALUE("mode");
                mode_t parsed;
                if (!smallclueChmodParseOctal(value, &parsed)) {
                    fprintf(stderr, "install: invalid mode '%s'\n", value);
                    return 1;
                }
                mode = parsed;
            } else if (INSTALL_LONG("owner")) {
                INSTALL_NEED_VALUE("owner");
                if (!smallclueInstallLookupUser(value, &uid)) return 1;
                haveUid = true;
            } else if (INSTALL_LONG("group")) {
                INSTALL_NEED_VALUE("group");
                if (!smallclueInstallLookupGroup(value, &gid)) return 1;
                haveGid = true;
            } else if (INSTALL_LONG("target-directory")) {
                INSTALL_NEED_VALUE("target-directory");
                targetDir = value;
            } else if (INSTALL_LONG("directory")) {
                makeDirs = true;
            } else if (INSTALL_LONG("no-target-directory")) {
                noTargetDir = true;
            } else if (INSTALL_LONG("preserve-timestamps")) {
                preserveTimes = true;
            } else if (INSTALL_LONG("verbose")) {
                verbose = true;
            } else if (INSTALL_LONG("compare")) {
                /* GNU's -C is an optimisation, never a behaviour change. */
            } else if (INSTALL_LONG("help")) {
                fputs(usage, stdout);
                return 0;
            } else {
                fprintf(stderr, "install: unrecognized option '%s'\n", arg);
                fputs(usage, stderr);
                return 1;
            }
            #undef INSTALL_LONG
            #undef INSTALL_NEED_VALUE
            continue;
        }
        bool consumedValue = false;
        for (const char *p = arg + 1; *p && !consumedValue; ++p) {
            /* -m, -o, -g and -t take a value: attached (-m755) or the next word. */
            const char *value = NULL;
            if (*p == 'm' || *p == 'o' || *p == 'g' || *p == 't') {
                if (p[1] != '\0') {
                    value = p + 1;
                } else if (argi + 1 < argc) {
                    value = argv[++argi];
                } else {
                    fprintf(stderr, "install: option requires an argument -- %c\n", *p);
                    return 1;
                }
                consumedValue = true;
            }
            switch (*p) {
                case 'm': {
                    mode_t parsed;
                    if (!smallclueChmodParseOctal(value, &parsed)) {
                        fprintf(stderr, "install: invalid mode '%s'\n", value);
                        return 1;
                    }
                    mode = parsed;
                    break;
                }
                case 'o':
                    if (!smallclueInstallLookupUser(value, &uid)) return 1;
                    haveUid = true;
                    break;
                case 'g':
                    if (!smallclueInstallLookupGroup(value, &gid)) return 1;
                    haveGid = true;
                    break;
                case 't': targetDir = value; break;
                case 'd': makeDirs = true; break;
                case 'D': makeParentDirs = true; break;
                case 'T': noTargetDir = true; break;
                case 'p': preserveTimes = true; break;
                case 'v': verbose = true; break;
                case 'c': case 'C': break; /* accepted: neither changes the result */
                default:
                    fprintf(stderr, "install: unsupported option '-%c'\n", *p);
                    fputs(usage, stderr);
                    return 1;
            }
        }
    }

    if (makeDirs) {
        if (argi >= argc) {
            fprintf(stderr, "install: -d requires at least one directory\n");
            return 1;
        }
        int status = 0;
        for (int i = argi; i < argc; ++i) {
            if (verbose) {
                printf("install: creating directory %s\n", argv[i]);
            }
            if (smallclueMkdirParents(argv[i], mode, verbose) != 0) {
                fprintf(stderr, "install: %s: %s\n", argv[i], strerror(errno));
                status = 1;
                continue;
            }
            if (smallclueInstallApplyAttrs(argv[i], mode, haveUid, uid, haveGid, gid) != 0) {
                status = 1;
            }
        }
        return status;
    }

    const char *dest;
    int sourceCount;
    if (targetDir) {
        if (argi >= argc) {
            fprintf(stderr, "install: missing file operand\n");
            return 1;
        }
        dest = targetDir;
        sourceCount = argc - argi;
    } else {
        if (argc - argi < 2) {
            fprintf(stderr, "install: missing file operand\n");
            return 1;
        }
        dest = argv[argc - 1];
        sourceCount = (argc - 1) - argi;
    }

    struct stat destStat;
    bool destIsDir = !noTargetDir && targetDir == NULL &&
                     stat(dest, &destStat) == 0 && S_ISDIR(destStat.st_mode);
    if (targetDir) {
        destIsDir = true;
    }
    if (sourceCount > 1 && !destIsDir) {
        fprintf(stderr, "install: target '%s' is not a directory\n", dest);
        return 1;
    }

    int status = 0;
    for (int i = argi; i < argi + sourceCount; ++i) {
        const char *src = argv[i];
        char targetPath[PATH_MAX];
        const char *target = dest;
        if (destIsDir) {
            if (smallclueBuildPath(targetPath, sizeof(targetPath), dest, smallclueLeafName(src)) != 0) {
                fprintf(stderr, "install: %s/%s: %s\n", dest, smallclueLeafName(src), strerror(errno));
                status = 1;
                continue;
            }
            target = targetPath;
        } else if (makeParentDirs) {
            char parentBuf[PATH_MAX];
            snprintf(parentBuf, sizeof(parentBuf), "%s", dest);
            char *slash = strrchr(parentBuf, '/');
            if (slash && slash != parentBuf) {
                *slash = '\0';
                if (smallclueMkdirParents(parentBuf, 0777, verbose) != 0) {
                    fprintf(stderr, "install: %s: %s\n", parentBuf, strerror(errno));
                    status = 1;
                    continue;
                }
            }
        }
        struct stat srcStat;
        bool haveSrcStat = preserveTimes && stat(src, &srcStat) == 0;
        if (verbose) {
            printf("install: %s -> %s\n", src, target);
        }
        if (smallclueCopyFile("install", src, target) != 0) {
            status = 1;
            continue;
        }
        if (smallclueInstallApplyAttrs(target, mode, haveUid, uid, haveGid, gid) != 0) {
            status = 1;
        }
        if (haveSrcStat) {
            struct timeval times[2];
            times[0].tv_sec = srcStat.st_atime;
            times[0].tv_usec = 0;
            times[1].tv_sec = srcStat.st_mtime;
            times[1].tv_usec = 0;
            if (utimes(target, times) != 0) {
                fprintf(stderr, "install: cannot set times on '%s': %s\n",
                        target, strerror(errno));
                status = 1;
            }
        }
    }
    return status;
}

typedef struct {
    bool recursive;
    bool verbose;
    bool compress;
    bool preserve_mode;
    bool preserve_times;
    bool dry_run;
    bool delete_extra;
    bool update_only;
    bool checksum;
    char **include_patterns;
    size_t include_count;
    size_t include_capacity;
    char **exclude_patterns;
    size_t exclude_count;
    size_t exclude_capacity;
    const char *filter_root;
    const char *filter_dest_root;
} SmallclueRsyncOptions;

static bool smallclueRsyncLegacyFallbackEnabled(void) {
    int parsed = pagerParseEnvBool(getenv("PSCALI_RSYNC_LEGACY"));
    return parsed == 1;
}

static void smallclueRsyncUsage(FILE *out) {
    if (!out) {
        out = stderr;
    }
    fprintf(out,
            "usage: rsync [options] <source>... <destination>\n"
            "  -a, --archive          archive mode (implies -rpt)\n"
            "  -r, --recursive        recurse into directories\n"
            "  -p, --perms            preserve permissions\n"
            "  -t, --times            preserve modification times\n"
            "  -u, --update           skip files newer on receiver\n"
            "  -c, --checksum         use checksum to detect changes\n"
            "  -v, --verbose          verbose output\n"
            "  -z, --compress         enable compression for remote transfer (scp -C)\n"
            "  -n, --dry-run          show what would change without writing\n"
            "      --delete           delete destination entries not present in source\n"
            "      --include=PATTERN  include files matching pattern\n"
            "      --exclude=PATTERN  exclude files matching pattern\n");
}

static int smallclueRsyncAddPattern(char ***patterns,
                                    size_t *count,
                                    size_t *capacity,
                                    const char *value) {
    if (!patterns || !count || !capacity || !value || value[0] == '\0') {
        return -1;
    }
    if (*count == *capacity) {
        size_t next_capacity = *capacity ? (*capacity * 2) : 8;
        char **resized = (char **)realloc(*patterns, next_capacity * sizeof(char *));
        if (!resized) {
            return -1;
        }
        *patterns = resized;
        *capacity = next_capacity;
    }
    (*patterns)[*count] = gnuStrdup(value);
    if (!(*patterns)[*count]) {
        return -1;
    }
    (*count)++;
    return 0;
}

static void smallclueRsyncFreePatterns(char **patterns, size_t count) {
    if (!patterns) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        free(patterns[i]);
    }
    free(patterns);
}

static bool smallclueRsyncHasTrailingSlash(const char *path) {
    if (!path) {
        return false;
    }
    size_t len = strlen(path);
    return len > 1 && path[len - 1] == '/';
}

static bool smallclueRsyncLooksRemote(const char *path) {
    if (!path || !*path) {
        return false;
    }
    if (strncmp(path, "rsync://", 8) == 0) {
        return true;
    }
    if (strstr(path, "://") != NULL) {
        return false;
    }
    const char *colon = strchr(path, ':');
    if (!colon || colon == path) {
        return false;
    }
    const char *slash = strchr(path, '/');
    if (slash && slash < colon) {
        return false;
    }
    if (path[0] == '/' || path[0] == '.') {
        return false;
    }
    return true;
}

static void smallclueRsyncStatTimes(const struct stat *st, struct timeval tv[2]) {
    if (!st || !tv) {
        return;
    }
#if defined(__APPLE__)
    tv[0].tv_sec = st->st_atimespec.tv_sec;
    tv[0].tv_usec = (suseconds_t)(st->st_atimespec.tv_nsec / 1000);
    tv[1].tv_sec = st->st_mtimespec.tv_sec;
    tv[1].tv_usec = (suseconds_t)(st->st_mtimespec.tv_nsec / 1000);
#else
    tv[0].tv_sec = st->st_atim.tv_sec;
    tv[0].tv_usec = (suseconds_t)(st->st_atim.tv_nsec / 1000);
    tv[1].tv_sec = st->st_mtim.tv_sec;
    tv[1].tv_usec = (suseconds_t)(st->st_mtim.tv_nsec / 1000);
#endif
}

static int smallclueRsyncCompareMtime(const struct stat *lhs, const struct stat *rhs) {
#if defined(__APPLE__)
    if (lhs->st_mtimespec.tv_sec != rhs->st_mtimespec.tv_sec) {
        return (lhs->st_mtimespec.tv_sec < rhs->st_mtimespec.tv_sec) ? -1 : 1;
    }
    if (lhs->st_mtimespec.tv_nsec != rhs->st_mtimespec.tv_nsec) {
        return (lhs->st_mtimespec.tv_nsec < rhs->st_mtimespec.tv_nsec) ? -1 : 1;
    }
#else
    if (lhs->st_mtim.tv_sec != rhs->st_mtim.tv_sec) {
        return (lhs->st_mtim.tv_sec < rhs->st_mtim.tv_sec) ? -1 : 1;
    }
    if (lhs->st_mtim.tv_nsec != rhs->st_mtim.tv_nsec) {
        return (lhs->st_mtim.tv_nsec < rhs->st_mtim.tv_nsec) ? -1 : 1;
    }
#endif
    return 0;
}

static bool smallclueRsyncSameMtime(const struct stat *a, const struct stat *b) {
    return smallclueRsyncCompareMtime(a, b) == 0;
}

static int smallclueRsyncFileChecksum(const char *path, uint64_t *out_hash) {
    if (!path || !out_hash) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    uint64_t hash = 1469598103934665603ULL;
    unsigned char buffer[16384];
    for (;;) {
        ssize_t nread = read(fd, buffer, sizeof(buffer));
        if (nread == 0) {
            break;
        }
        if (nread < 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        for (ssize_t i = 0; i < nread; ++i) {
            hash ^= (uint64_t)buffer[i];
            hash *= 1099511628211ULL;
        }
    }
    close(fd);
    *out_hash = hash;
    return 0;
}

static bool smallclueRsyncParentPath(const char *path, char *out, size_t out_size) {
    if (!path || !out || out_size == 0) {
        return false;
    }
    if (!smallclueCopyPath(out, out_size, path)) {
        return false;
    }
    smallclueTrimTrailingSlashes(out);
    char *slash = strrchr(out, '/');
    if (!slash) {
        if (out_size < 2) {
            return false;
        }
        out[0] = '.';
        out[1] = '\0';
        return true;
    }
    if (slash == out) {
        out[1] = '\0';
        return true;
    }
    *slash = '\0';
    return true;
}

static const char *smallclueRsyncLeafName(const char *path, char *scratch, size_t scratch_size) {
    if (!path || !scratch || scratch_size == 0 || !smallclueCopyPath(scratch, scratch_size, path)) {
        return path;
    }
    smallclueTrimTrailingSlashes(scratch);
    return smallclueLeafName(scratch);
}

static const char *smallclueRsyncRelativePath(const char *root,
                                              const char *path,
                                              char *out,
                                              size_t out_size) {
    if (!path || !out || out_size == 0) {
        return "";
    }
    out[0] = '\0';
    if (!root || root[0] == '\0') {
        const char *leaf = smallclueLeafName(path);
        smallclueCopyPath(out, out_size, leaf ? leaf : path);
        return out;
    }
    char root_buf[PATH_MAX];
    if (!smallclueCopyPath(root_buf, sizeof(root_buf), root)) {
        const char *leaf = smallclueLeafName(path);
        smallclueCopyPath(out, out_size, leaf ? leaf : path);
        return out;
    }
    smallclueTrimTrailingSlashes(root_buf);
    size_t root_len = strlen(root_buf);
    if (strncmp(path, root_buf, root_len) == 0 &&
        (path[root_len] == '\0' || path[root_len] == '/')) {
        const char *suffix = path + root_len;
        if (*suffix == '/') {
            suffix++;
        }
        if (*suffix == '\0') {
            smallclueCopyPath(out, out_size, ".");
        } else {
            smallclueCopyPath(out, out_size, suffix);
        }
        return out;
    }
    const char *leaf = smallclueLeafName(path);
    smallclueCopyPath(out, out_size, leaf ? leaf : path);
    return out;
}

static bool smallclueRsyncPatternMatch(const char *pattern,
                                       const char *relative_path,
                                       const char *leaf_name,
                                       bool is_dir) {
    if (!pattern || !*pattern) {
        return false;
    }
    if (relative_path && fnmatch(pattern, relative_path, FNM_PATHNAME) == 0) {
        return true;
    }
    if (leaf_name && fnmatch(pattern, leaf_name, 0) == 0) {
        return true;
    }
    if (is_dir && relative_path) {
        char rel_dir[PATH_MAX];
        int written = snprintf(rel_dir, sizeof(rel_dir), "%s/", relative_path);
        if (written > 0 && (size_t)written < sizeof(rel_dir) &&
            fnmatch(pattern, rel_dir, FNM_PATHNAME) == 0) {
            return true;
        }
    }
    return false;
}

static bool smallclueRsyncMatchesAny(const char *relative_path,
                                     const char *leaf_name,
                                     bool is_dir,
                                     char **patterns,
                                     size_t pattern_count) {
    for (size_t i = 0; i < pattern_count; ++i) {
        if (smallclueRsyncPatternMatch(patterns[i], relative_path, leaf_name, is_dir)) {
            return true;
        }
    }
    return false;
}

static bool smallclueRsyncPathSelected(const SmallclueRsyncOptions *opts,
                                       const char *path,
                                       bool is_dir,
                                       bool use_dest_root) {
    if (!opts) {
        return true;
    }
    if (opts->include_count == 0 && opts->exclude_count == 0) {
        return true;
    }
    char relbuf[PATH_MAX];
    char leafbuf[PATH_MAX];
    const char *relative = smallclueRsyncRelativePath(use_dest_root ? opts->filter_dest_root : opts->filter_root,
                                                      path,
                                                      relbuf,
                                                      sizeof(relbuf));
    const char *leaf = smallclueRsyncLeafName(path, leafbuf, sizeof(leafbuf));
    bool excluded = smallclueRsyncMatchesAny(relative, leaf, is_dir, opts->exclude_patterns, opts->exclude_count);
    if (excluded) {
        return false;
    }
    if (opts->include_count == 0) {
        return true;
    }
    if (is_dir) {
        return true;
    }
    return smallclueRsyncMatchesAny(relative, leaf, false, opts->include_patterns, opts->include_count);
}

static int smallclueRsyncApplyMetadata(const char *dst,
                                       const struct stat *src_stat,
                                       const SmallclueRsyncOptions *opts,
                                       bool allow_chmod) {
    if (!dst || !src_stat || !opts || opts->dry_run) {
        return 0;
    }
    int status = 0;
    if (opts->preserve_mode && allow_chmod) {
        mode_t mode = src_stat->st_mode & 07777;
        if (chmod(dst, mode) != 0) {
            fprintf(stderr, "rsync: chmod %s: %s\n", dst, strerror(errno));
            status = -1;
        }
    }
    if (opts->preserve_times) {
        struct timeval tv[2];
        smallclueRsyncStatTimes(src_stat, tv);
        if (utimes(dst, tv) != 0) {
            fprintf(stderr, "rsync: utimes %s: %s\n", dst, strerror(errno));
            status = -1;
        }
    }
    return status;
}

static int smallclueRsyncEnsureDir(const char *path, mode_t mode, const SmallclueRsyncOptions *opts) {
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            return 0;
        }
        if (opts->dry_run) {
            if (opts->verbose) {
                printf("delete %s\n", path);
                printf("mkdir %s\n", path);
            }
            return 0;
        }
        if (smallclueRemovePathWithLabel("rsync", path, true, true, false) != 0) {
            return -1;
        }
    } else if (errno != ENOENT) {
        fprintf(stderr, "rsync: %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (opts->dry_run) {
        if (opts->verbose) {
            printf("mkdir %s\n", path);
        }
        return 0;
    }
    if (smallclueMkdirParents(path, mode, false) != 0) {
        fprintf(stderr, "rsync: mkdir %s: %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int smallclueRsyncEnsureParentDir(const char *path, const SmallclueRsyncOptions *opts) {
    char parent[PATH_MAX];
    if (!smallclueCopyPath(parent, sizeof(parent), path)) {
        errno = ENAMETOOLONG;
        fprintf(stderr, "rsync: %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (!smallclueChopParentDirectory(parent)) {
        return 0;
    }
    return smallclueRsyncEnsureDir(parent, 0777, opts);
}

static int smallclueRsyncRemovePath(const char *path, const SmallclueRsyncOptions *opts) {
    if (opts->dry_run) {
        if (opts->verbose) {
            printf("delete %s\n", path);
        }
        return 0;
    }
    return smallclueRemovePathWithLabel("rsync", path, true, true, false);
}

static int smallclueRsyncSyncEntry(const char *src, const char *dst, const SmallclueRsyncOptions *opts);

static int smallclueRsyncDeleteExtraneous(const char *src_dir,
                                          const char *dst_dir,
                                          const SmallclueRsyncOptions *opts) {
    DIR *dir = opendir(dst_dir);
    if (!dir) {
        fprintf(stderr, "rsync: %s: %s\n", dst_dir, strerror(errno));
        return -1;
    }
    int status = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char src_child[PATH_MAX];
        char dst_child[PATH_MAX];
        if (smallclueBuildPath(src_child, sizeof(src_child), src_dir, entry->d_name) != 0 ||
            smallclueBuildPath(dst_child, sizeof(dst_child), dst_dir, entry->d_name) != 0) {
            fprintf(stderr, "rsync: path too long while deleting '%s'\n", entry->d_name);
            status = -1;
            continue;
        }
        struct stat dst_st;
        if (lstat(dst_child, &dst_st) != 0) {
            continue;
        }
        if (!smallclueRsyncPathSelected(opts, dst_child, S_ISDIR(dst_st.st_mode), true)) {
            continue;
        }
        struct stat src_st;
        if (lstat(src_child, &src_st) == 0) {
            continue;
        }
        if (errno != ENOENT) {
            fprintf(stderr, "rsync: %s: %s\n", src_child, strerror(errno));
            status = -1;
            continue;
        }
        if (smallclueRsyncRemovePath(dst_child, opts) != 0) {
            status = -1;
        }
    }
    closedir(dir);
    return status;
}

static int smallclueRsyncSyncDirectoryContents(const char *src_dir,
                                               const char *dst_dir,
                                               const SmallclueRsyncOptions *opts,
                                               bool delete_extra) {
    struct stat src_st;
    if (lstat(src_dir, &src_st) != 0) {
        fprintf(stderr, "rsync: %s: %s\n", src_dir, strerror(errno));
        return -1;
    }
    if (smallclueRsyncEnsureDir(dst_dir, src_st.st_mode & 0777, opts) != 0) {
        return -1;
    }

    DIR *dir = opendir(src_dir);
    if (!dir) {
        fprintf(stderr, "rsync: %s: %s\n", src_dir, strerror(errno));
        return -1;
    }

    int status = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char src_child[PATH_MAX];
        char dst_child[PATH_MAX];
        if (smallclueBuildPath(src_child, sizeof(src_child), src_dir, entry->d_name) != 0 ||
            smallclueBuildPath(dst_child, sizeof(dst_child), dst_dir, entry->d_name) != 0) {
            fprintf(stderr, "rsync: path too long while syncing '%s'\n", entry->d_name);
            status = -1;
            continue;
        }
        if (smallclueRsyncSyncEntry(src_child, dst_child, opts) != 0) {
            status = -1;
        }
    }
    closedir(dir);

    if (delete_extra && opts->delete_extra) {
        if (smallclueRsyncDeleteExtraneous(src_dir, dst_dir, opts) != 0) {
            status = -1;
        }
    }
    return status;
}

static int smallclueRsyncSyncEntry(const char *src, const char *dst, const SmallclueRsyncOptions *opts) {
    struct stat src_st;
    if (lstat(src, &src_st) != 0) {
        fprintf(stderr, "rsync: %s: %s\n", src, strerror(errno));
        return -1;
    }
    bool src_is_dir = S_ISDIR(src_st.st_mode);
    if (!smallclueRsyncPathSelected(opts, src, src_is_dir, false)) {
        if (opts->verbose) {
            printf("exclude %s\n", src);
        }
        return 0;
    }

    if (src_is_dir) {
        if (!opts->recursive) {
            fprintf(stderr, "rsync: skipping directory '%s' (use -r)\n", src);
            return -1;
        }
        int status = smallclueRsyncSyncDirectoryContents(src, dst, opts, true);
        if (status == 0 && smallclueRsyncApplyMetadata(dst, &src_st, opts, true) != 0) {
            status = -1;
        }
        return status;
    }

    if (S_ISLNK(src_st.st_mode)) {
        char link_target[PATH_MAX];
        ssize_t link_len = readlink(src, link_target, sizeof(link_target) - 1);
        if (link_len < 0) {
            fprintf(stderr, "rsync: readlink %s: %s\n", src, strerror(errno));
            return -1;
        }
        link_target[link_len] = '\0';

        bool needs_update = true;
        struct stat dst_st;
        if (lstat(dst, &dst_st) == 0 && S_ISLNK(dst_st.st_mode)) {
            char existing_target[PATH_MAX];
            ssize_t existing_len = readlink(dst, existing_target, sizeof(existing_target) - 1);
            if (existing_len >= 0) {
                existing_target[existing_len] = '\0';
                if (strcmp(existing_target, link_target) == 0) {
                    needs_update = false;
                }
            }
        }

        if (!needs_update) {
            if (opts->verbose) {
                printf("skip %s\n", dst);
            }
            return 0;
        }

        if (smallclueRsyncEnsureParentDir(dst, opts) != 0) {
            return -1;
        }

        if (opts->verbose) {
            printf("link %s -> %s\n", src, dst);
        }
        if (opts->dry_run) {
            return 0;
        }

        if (lstat(dst, &dst_st) == 0) {
            if (smallclueRemovePathWithLabel("rsync", dst, true, true, false) != 0) {
                return -1;
            }
        } else if (errno != ENOENT) {
            fprintf(stderr, "rsync: %s: %s\n", dst, strerror(errno));
            return -1;
        }

        if (symlink(link_target, dst) != 0) {
            fprintf(stderr, "rsync: symlink %s -> %s: %s\n", dst, link_target, strerror(errno));
            return -1;
        }
        return 0;
    }

    if (!S_ISREG(src_st.st_mode)) {
        if (opts->verbose) {
            printf("skip %s (unsupported file type)\n", src);
        }
        return 0;
    }

    struct stat dst_st;
    bool dst_exists = (lstat(dst, &dst_st) == 0);
    bool needs_copy = true;
    if (dst_exists && S_ISREG(dst_st.st_mode)) {
        if (opts->update_only && smallclueRsyncCompareMtime(&dst_st, &src_st) > 0) {
            needs_copy = false;
        } else if (opts->checksum) {
            if (src_st.st_size == dst_st.st_size) {
                uint64_t src_hash = 0;
                uint64_t dst_hash = 0;
                if (smallclueRsyncFileChecksum(src, &src_hash) != 0 ||
                    smallclueRsyncFileChecksum(dst, &dst_hash) != 0) {
                    fprintf(stderr, "rsync: checksum failed for '%s' or '%s': %s\n", src, dst, strerror(errno));
                    return -1;
                }
                if (src_hash == dst_hash) {
                    needs_copy = false;
                }
            }
        } else {
            bool same_size = src_st.st_size == dst_st.st_size;
            bool same_mtime = smallclueRsyncSameMtime(&src_st, &dst_st);
            bool same_mode = ((src_st.st_mode & 07777) == (dst_st.st_mode & 07777));
            if (same_size && same_mtime && (!opts->preserve_mode || same_mode)) {
                needs_copy = false;
            }
        }
    }

    if (!needs_copy) {
        if (opts->verbose) {
            printf("skip %s\n", dst);
        }
        if (smallclueRsyncApplyMetadata(dst, &src_st, opts, true) != 0) {
            return -1;
        }
        return 0;
    }

    if (smallclueRsyncEnsureParentDir(dst, opts) != 0) {
        return -1;
    }
    if (opts->verbose) {
        printf("copy %s -> %s\n", src, dst);
    }
    if (opts->dry_run) {
        return 0;
    }

    if (dst_exists && !S_ISREG(dst_st.st_mode)) {
        if (smallclueRemovePathWithLabel("rsync", dst, true, true, false) != 0) {
            return -1;
        }
    }
    if (smallclueCopyFile("rsync", src, dst) != 0) {
        return -1;
    }
    return smallclueRsyncApplyMetadata(dst, &src_st, opts, true);
}

static char *smallclueRsyncBuildRemoteSourceArg(const char *arg, bool recursive) {
    if (!arg) {
        return NULL;
    }
    if (!recursive || !smallclueRsyncHasTrailingSlash(arg)) {
        return gnuStrdup(arg);
    }

    size_t len = strlen(arg);
    while (len > 1 && arg[len - 1] == '/') {
        len--;
    }

    bool already_dot = false;
    if (len >= 2 && arg[len - 2] == '/' && arg[len - 1] == '.') {
        already_dot = true;
    }
    if (already_dot) {
        return gnuStrdup(arg);
    }

    size_t out_len = len + 2; /* "/." */
    char *out = (char *)malloc(out_len + 1);
    if (!out) {
        return NULL;
    }
    memcpy(out, arg, len);
    out[len] = '/';
    out[len + 1] = '.';
    out[len + 2] = '\0';
    return out;
}

static int smallclueRsyncRemoteDryRun(int argc, char **argv, int operand_index) {
    if (!argv || operand_index >= argc) {
        return 1;
    }
    const char *dest = argv[argc - 1];
    for (int i = operand_index; i < argc - 1; ++i) {
        if (!argv[i]) {
            continue;
        }
        printf("copy %s -> %s\n", argv[i], dest ? dest : "");
    }
    return 0;
}

static int smallclueRsyncRunRemoteScp(int argc,
                                      char **argv,
                                      int operand_index,
                                      int remote_count,
                                      const SmallclueRsyncOptions *opts) {
    if (remote_count > 1) {
        fprintf(stderr, "rsync: remote-to-remote copy is not supported\n");
        return 1;
    }
    if (opts->delete_extra) {
        fprintf(stderr, "rsync: --delete is only supported for local paths\n");
        return 1;
    }
    if (opts->update_only || opts->checksum || opts->include_count > 0 || opts->exclude_count > 0) {
        fprintf(stderr, "rsync: -u/-c/--include/--exclude are not supported for remote transfers yet\n");
        return 1;
    }
    if (opts->dry_run) {
        return smallclueRsyncRemoteDryRun(argc, argv, operand_index);
    }

    size_t max_args = (size_t)(argc - operand_index) + 8;
    char **scp_argv = (char **)calloc(max_args + 1, sizeof(char *));
    if (!scp_argv) {
        fprintf(stderr, "rsync: out of memory\n");
        return 1;
    }

    int scp_argc = 0;
    scp_argv[scp_argc++] = strdup("scp");
    if (opts->recursive) {
        scp_argv[scp_argc++] = strdup("-r");
    }
    if (opts->preserve_mode || opts->preserve_times) {
        scp_argv[scp_argc++] = strdup("-p");
    }
    if (opts->compress) {
        scp_argv[scp_argc++] = strdup("-C");
    }
    for (int i = operand_index; i < argc; ++i) {
        if (i < argc - 1) {
            scp_argv[scp_argc++] = smallclueRsyncBuildRemoteSourceArg(argv[i], opts->recursive);
        } else {
            scp_argv[scp_argc++] = strdup(argv[i]);
        }
    }

    int rc = 0;
    for (int i = 0; i < scp_argc; ++i) {
        if (!scp_argv[i]) {
            fprintf(stderr, "rsync: out of memory\n");
            rc = 1;
            goto rsync_remote_cleanup;
        }
    }

    if (opts->verbose) {
        const char *dest = argv[argc - 1];
        for (int i = operand_index; i < argc - 1; ++i) {
            if (!argv[i]) {
                continue;
            }
            printf("copy %s -> %s\n", argv[i], dest ? dest : "");
        }
    }

    setenv("PSCALI_SCP_NO_FOLLOW_SYMLINK_DIRS", "1", 1);
    rc = smallclueRunScp(scp_argc, scp_argv);
    unsetenv("PSCALI_SCP_NO_FOLLOW_SYMLINK_DIRS");

rsync_remote_cleanup:
    for (int i = 0; i < scp_argc; ++i) {
        free(scp_argv[i]);
    }
    free(scp_argv);
    return rc;
}

static int smallclueRsyncCommand(int argc, char **argv) {
    if (!smallclueRsyncLegacyFallbackEnabled()) {
        return smallclueRunRsync(argc, argv);
    }

    SmallclueRsyncOptions opts;
    memset(&opts, 0, sizeof(opts));

    int argi = 1;
    while (argi < argc) {
        const char *arg = argv[argi];
        if (!arg || arg[0] != '-' || strcmp(arg, "-") == 0) {
            break;
        }
        if (strcmp(arg, "--") == 0) {
            argi++;
            break;
        }
        if (strcmp(arg, "--help") == 0) {
            smallclueRsyncUsage(stdout);
            smallclueRsyncFreePatterns(opts.include_patterns, opts.include_count);
            smallclueRsyncFreePatterns(opts.exclude_patterns, opts.exclude_count);
            return 0;
        }
        if (strcmp(arg, "--delete") == 0) {
            opts.delete_extra = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--dry-run") == 0) {
            opts.dry_run = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--archive") == 0) {
            opts.recursive = true;
            opts.preserve_mode = true;
            opts.preserve_times = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--recursive") == 0) {
            opts.recursive = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--verbose") == 0) {
            opts.verbose = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--compress") == 0) {
            opts.compress = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--perms") == 0) {
            opts.preserve_mode = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--times") == 0) {
            opts.preserve_times = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--update") == 0) {
            opts.update_only = true;
            argi++;
            continue;
        }
        if (strcmp(arg, "--checksum") == 0) {
            opts.checksum = true;
            argi++;
            continue;
        }
        if (strncmp(arg, "--include=", 10) == 0) {
            if (smallclueRsyncAddPattern(&opts.include_patterns,
                                         &opts.include_count,
                                         &opts.include_capacity,
                                         arg + 10) != 0) {
                fprintf(stderr, "rsync: unable to add include pattern\n");
                goto rsync_parse_fail;
            }
            argi++;
            continue;
        }
        if (strcmp(arg, "--include") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "rsync: --include requires a pattern\n");
                goto rsync_parse_fail;
            }
            if (smallclueRsyncAddPattern(&opts.include_patterns,
                                         &opts.include_count,
                                         &opts.include_capacity,
                                         argv[argi + 1]) != 0) {
                fprintf(stderr, "rsync: unable to add include pattern\n");
                goto rsync_parse_fail;
            }
            argi += 2;
            continue;
        }
        if (strncmp(arg, "--exclude=", 10) == 0) {
            if (smallclueRsyncAddPattern(&opts.exclude_patterns,
                                         &opts.exclude_count,
                                         &opts.exclude_capacity,
                                         arg + 10) != 0) {
                fprintf(stderr, "rsync: unable to add exclude pattern\n");
                goto rsync_parse_fail;
            }
            argi++;
            continue;
        }
        if (strcmp(arg, "--exclude") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "rsync: --exclude requires a pattern\n");
                goto rsync_parse_fail;
            }
            if (smallclueRsyncAddPattern(&opts.exclude_patterns,
                                         &opts.exclude_count,
                                         &opts.exclude_capacity,
                                         argv[argi + 1]) != 0) {
                fprintf(stderr, "rsync: unable to add exclude pattern\n");
                goto rsync_parse_fail;
            }
            argi += 2;
            continue;
        }
        if (arg[1] == '-') {
            fprintf(stderr, "rsync: unknown option '%s'\n", arg);
            goto rsync_parse_fail;
        }
        for (const char *cursor = arg + 1; *cursor; ++cursor) {
            switch (*cursor) {
                case 'a':
                    opts.recursive = true;
                    opts.preserve_mode = true;
                    opts.preserve_times = true;
                    break;
                case 'r':
                    opts.recursive = true;
                    break;
                case 'v':
                    opts.verbose = true;
                    break;
                case 'z':
                    opts.compress = true;
                    break;
                case 'p':
                    opts.preserve_mode = true;
                    break;
                case 't':
                    opts.preserve_times = true;
                    break;
                case 'n':
                    opts.dry_run = true;
                    break;
                case 'u':
                    opts.update_only = true;
                    break;
                case 'c':
                    opts.checksum = true;
                    break;
                default:
                    fprintf(stderr, "rsync: invalid option -- %c\n", *cursor);
                    goto rsync_parse_fail;
            }
        }
        argi++;
    }

    {
        int operand_count = argc - argi;
        if (operand_count < 2) {
            smallclueRsyncUsage(stderr);
            goto rsync_parse_fail;
        }

        int source_count = operand_count - 1;
        bool has_remote = false;
        int remote_count = 0;
        for (int i = argi; i < argc; ++i) {
            if (strncmp(argv[i], "rsync://", 8) == 0) {
                fprintf(stderr, "rsync: rsync:// URLs are not supported; use host:path syntax\n");
                goto rsync_parse_fail;
            }
            if (smallclueRsyncLooksRemote(argv[i])) {
                has_remote = true;
                remote_count++;
            }
        }
        if (has_remote) {
            int rc = smallclueRsyncRunRemoteScp(argc, argv, argi, remote_count, &opts);
            smallclueRsyncFreePatterns(opts.include_patterns, opts.include_count);
            smallclueRsyncFreePatterns(opts.exclude_patterns, opts.exclude_count);
            return rc;
        }

        if (opts.delete_extra && source_count != 1) {
            fprintf(stderr, "rsync: --delete currently requires exactly one source\n");
            goto rsync_parse_fail;
        }

        const char *dest_arg = argv[argc - 1];
        char resolved_dest[PATH_MAX];
        const char *dest = smallclueResolvePath(dest_arg, resolved_dest, sizeof(resolved_dest));
        struct stat dest_st;
        bool dest_exists = lstat(dest, &dest_st) == 0;
        bool dest_is_dir = dest_exists && S_ISDIR(dest_st.st_mode);

        if (source_count > 1) {
            if (dest_exists && !dest_is_dir) {
                fprintf(stderr, "rsync: destination '%s' is not a directory\n", dest_arg);
                goto rsync_parse_fail;
            }
            if (!dest_exists) {
                if (smallclueRsyncEnsureDir(dest, 0777, &opts) != 0) {
                    goto rsync_parse_fail;
                }
                dest_exists = true;
                dest_is_dir = true;
            }
        }

        int status = 0;
        for (int i = 0; i < source_count; ++i) {
            const char *src_arg = argv[argi + i];
            bool src_trailing_slash = smallclueRsyncHasTrailingSlash(src_arg);

            char resolved_src[PATH_MAX];
            const char *src = smallclueResolvePath(src_arg, resolved_src, sizeof(resolved_src));

            struct stat src_st;
            if (lstat(src, &src_st) != 0) {
                fprintf(stderr, "rsync: %s: %s\n", src_arg, strerror(errno));
                status = 1;
                continue;
            }

            const char *target = dest;
            char target_path[PATH_MAX];
            bool copy_dir_contents = false;

            if (source_count > 1 || dest_is_dir) {
                if (S_ISDIR(src_st.st_mode) && src_trailing_slash) {
                    copy_dir_contents = true;
                    target = dest;
                } else {
                    char leaf_scratch[PATH_MAX];
                    const char *leaf = smallclueRsyncLeafName(src_arg, leaf_scratch, sizeof(leaf_scratch));
                    if (smallclueBuildPath(target_path, sizeof(target_path), dest, leaf) != 0) {
                        fprintf(stderr, "rsync: %s/%s: %s\n", dest, leaf, strerror(errno));
                        status = 1;
                        continue;
                    }
                    target = target_path;
                }
            } else if (S_ISDIR(src_st.st_mode) && src_trailing_slash) {
                copy_dir_contents = true;
                target = dest;
            }

            char src_root_buf[PATH_MAX];
            char dst_root_buf[PATH_MAX];
            if (copy_dir_contents) {
                opts.filter_root = src;
                opts.filter_dest_root = target;
            } else {
                if (!smallclueRsyncParentPath(src, src_root_buf, sizeof(src_root_buf)) ||
                    !smallclueRsyncParentPath(target, dst_root_buf, sizeof(dst_root_buf))) {
                    fprintf(stderr, "rsync: unable to derive filter roots for '%s'\n", src_arg);
                    status = 1;
                    continue;
                }
                opts.filter_root = src_root_buf;
                opts.filter_dest_root = dst_root_buf;
            }

            int rc;
            if (copy_dir_contents) {
                rc = smallclueRsyncSyncDirectoryContents(src, target, &opts, opts.delete_extra);
            } else {
                rc = smallclueRsyncSyncEntry(src, target, &opts);
            }
            if (rc != 0) {
                status = 1;
            }
        }

        smallclueRsyncFreePatterns(opts.include_patterns, opts.include_count);
        smallclueRsyncFreePatterns(opts.exclude_patterns, opts.exclude_count);
        return status;
    }

rsync_parse_fail:
    smallclueRsyncFreePatterns(opts.include_patterns, opts.include_count);
    smallclueRsyncFreePatterns(opts.exclude_patterns, opts.exclude_count);
    return 1;
}

const SmallclueApplet *smallclueGetApplets(size_t *count) {
    if (count) {
        *count = kSmallclueAppletCount;
    }
    return kSmallclueApplets;
}

const SmallclueApplet *smallclueFindApplet(const char *name) {
    if (!name || !*name) {
        return NULL;
    }
    for (size_t i = 0; i < kSmallclueAppletCount; ++i) {
        if (strcasecmp(kSmallclueApplets[i].name, name) == 0) {
            return &kSmallclueApplets[i];
        }
    }
    return NULL;
}

/* The shell keeps what the process's ids told it, and su, sudo, login and chroot come back with
 * new ones when their exec fails. */
__attribute__((weak)) void shellRuntimeIdsMayHaveChanged(void) { }

/* As GNU's close_stdout: an applet that never looked still fails if its output was lost. */
static int smallclueFinishOutput(const SmallclueApplet *applet, int status) {
    if (fflush(stdout) == 0 && !ferror(stdout)) {
        return status;
    }
    int err = errno;
    clearerr(stdout);
    if (status != 0) {
        return status;
    }
    gnuWriteError(applet->name, err);
    return 1;
}

int smallclueDispatchApplet(const SmallclueApplet *applet, int argc, char **argv) {
    if (!applet || !applet->entry) {
        return 127;
    }
    optind = 1;
    clearerr(stdout);
#if defined(PSCAL_TARGET_IOS)
    void *const guard = gnuGuardHere();
    smallclueAppStdinReset(guard != NULL);
    /* Where the applet comes out when it is killed on a thread that has to go on without it, or when a
     * program it became by exec has ended. */
    VProcProgramFrame programFrame;
    programFrame.pushed = false;
    volatile int appletStatus = 0;
    int jumped = setjmp(programFrame.env);
    if (jumped == 0) {
        vprocProgramFramePush(&programFrame);
        appletStatus = gnuRunGuarded(applet->name, applet->entry, argc, argv);
        if (!guard) {
            vprocStreamGiveBack(smallclueAppStdin(), STDIN_FILENO);
        }
    } else {
        appletStatus = vprocProgramFrameStatus(&programFrame, jumped);
        gnuGuardReturnTo(guard);
    }
    vprocProgramFramePop(&programFrame);
    shellRuntimeIdsMayHaveChanged();
    int finishedStatus = smallclueFinishOutput(applet, appletStatus);
    /* Its task was killed on a thread that can't be cancelled, by its own write to a pipe whose
     * reader had gone too (SIGPIPE), the last flush's included: on Linux it would have died
     * there, so the status is the signal's. */
    int dyingSignal = vprocCurrentDyingSignal();
    return dyingSignal > 0 ? 128 + gnuSignalNumber(dyingSignal) : finishedStatus;
#else
    int appletStatus = gnuRunGuarded(applet->name, applet->entry, argc, argv);
#endif
    shellRuntimeIdsMayHaveChanged();
    return smallclueFinishOutput(applet, appletStatus);
}

static void smallclueRedirectFromEnv(void) {
    const char *stdout_path = getenv("PSCALI_BG_STDOUT");
    const char *stdout_append = getenv("PSCALI_BG_STDOUT_APPEND");
    const char *stderr_path = getenv("PSCALI_BG_STDERR");
    const char *stderr_append = getenv("PSCALI_BG_STDERR_APPEND");

    if (stdout_path && *stdout_path) {
        int flags = O_CREAT | O_WRONLY | ((stdout_append && strcmp(stdout_append, "1") == 0) ? O_APPEND : O_TRUNC);
        int fd = open(stdout_path, flags, 0666);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            close(fd);
        }
    }
    if (stderr_path && *stderr_path) {
        int flags = O_CREAT | O_WRONLY | ((stderr_append && strcmp(stderr_append, "1") == 0) ? O_APPEND : O_TRUNC);
        int fd = open(stderr_path, flags, 0666);
        if (fd >= 0) {
            dup2(fd, STDERR_FILENO);
            close(fd);
        }
    }
}

static int levenshtein_distance(const char *s1, const char *s2) {
    size_t len1 = strlen(s1);
    size_t len2 = strlen(s2);
    if (len1 == 0) return (int)len2;
    if (len2 == 0) return (int)len1;

    int *matrix = (int *)malloc((len1 + 1) * (len2 + 1) * sizeof(int));
    if (!matrix) return -1;

    for (size_t i = 0; i <= len1; i++) matrix[i * (len2 + 1)] = (int)i;
    for (size_t j = 0; j <= len2; j++) matrix[j] = (int)j;

    for (size_t i = 1; i <= len1; i++) {
        for (size_t j = 1; j <= len2; j++) {
            int cost = (s1[i - 1] == s2[j - 1]) ? 0 : 1;
            int delete_op = matrix[(i - 1) * (len2 + 1) + j] + 1;
            int insert_op = matrix[i * (len2 + 1) + (j - 1)] + 1;
            int substitute_op = matrix[(i - 1) * (len2 + 1) + (j - 1)] + cost;
            int min = delete_op;
            if (insert_op < min) min = insert_op;
            if (substitute_op < min) min = substitute_op;
            matrix[i * (len2 + 1) + j] = min;
        }
    }

    int result = matrix[len1 * (len2 + 1) + len2];
    free(matrix);
    return result;
}

static const char *smallclueSuggestCommand(const char *typo) {
    if (!typo || !*typo) return NULL;

    const char *best_match = NULL;
    int best_dist = -1;
    size_t typo_len = strlen(typo);

    for (size_t i = 0; i < kSmallclueAppletCount; ++i) {
        const char *name = kSmallclueApplets[i].name;
        if (!name) continue;

        int dist = levenshtein_distance(typo, name);
        if (dist < 0) continue;

        if (best_dist == -1 || dist < best_dist) {
            best_dist = dist;
            best_match = name;
        }
    }

    if (best_match && best_dist != -1) {
        if (best_dist <= 2 && best_dist < (int)typo_len) {
            return best_match;
        }
    }
    return NULL;
}

int smallclueMain(int argc, char **argv) {
    smallclueRedirectFromEnv();
    const SmallclueApplet *applet = NULL;
    char *call_name = basename(argv[0]);
    const char *direct_url_target = NULL;
    bool invoked_via_smallclue_name = false;

    if (strcmp(call_name, "smallclue") == 0 || strcmp(call_name, "smallclu") == 0) {
        invoked_via_smallclue_name = true;
        if (argc < 2) {
            print_usage();
            return 1;
        }
        if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
            print_usage();
            return 0;
        }
        if (markdownIsRemoteTarget(argv[1])) {
            direct_url_target = argv[1];
        }
        call_name = argv[1];
        argv++;
        argc--;
    }

    applet = smallclueFindApplet(call_name);
    if (!applet && invoked_via_smallclue_name && direct_url_target) {
        applet = smallclueFindApplet("md");
        if (applet) {
            char *md_argv[3];
            md_argv[0] = (char *)"md";
            md_argv[1] = (char *)direct_url_target;
            md_argv[2] = NULL;
            return smallclueDispatchApplet(applet, 2, md_argv);
        }
    }
    if (!applet) {
        fprintf(stderr, "smallclue: '%s' applet not found.\n", call_name);
        const char *suggestion = smallclueSuggestCommand(call_name);
        if (suggestion) {
            fprintf(stderr, "Did you mean '%s'?\n", suggestion);
        }
        /* Not the whole list: a hundred lines of it scroll the error and the
         * suggestion off the screen. */
        fprintf(stderr, "Run 'smallclue --help' to see the available applets.\n");
        return 127;
    }

    return smallclueDispatchApplet(applet, argc, argv);
}
static bool smallclueIsInteger(const char *s, long long *out) {
    if (!s || !*s) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    long long value = strtoll(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') {
        return false;
    }
    if (out) {
        *out = value;
    }
    return true;
}

static bool smallclueTestIsBinaryOp(const char *op) {
    static const char *const kOps[] = {"=", "==", "!=", "-nt", "-ot", "-ef", "-eq", "-ne", "-gt", "-ge", "-lt", "-le"};
    for (size_t i = 0; i < sizeof(kOps) / sizeof(kOps[0]); ++i) {
        if (strcmp(op, kOps[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* Evaluates a single atomic expression: no -a/-o splitting (that's handled
 * one level up, by smallclueTestEvaluateOr/And below), just !expr, a bare
 * string, a unary op + operand, or a binary op between two operands. With three
 * words a binary op comes first, so a value that happens to be ! is a value. */
static bool smallclueTestEvaluate(int argc, char **argv) {
    if (argc <= 0) {
        return false;
    }
    if (strcmp(argv[0], "!") == 0 && !(argc == 3 && smallclueTestIsBinaryOp(argv[1]))) {
        return !smallclueTestEvaluate(argc - 1, argv + 1);
    }
    if (argc == 1) {
        return argv[0][0] != '\0';
    }
    if (argc == 2) {
        const char *op = argv[0];
        const char *arg = argv[1];
        if (strcmp(op, "-z") == 0) {
            return arg[0] == '\0';
        }
        if (strcmp(op, "-n") == 0) {
            return arg[0] != '\0';
        }
        if (strcmp(op, "-e") == 0) {
            return access(arg, F_OK) == 0;
        }
        if (strcmp(op, "-f") == 0) {
            struct stat st;
            return stat(arg, &st) == 0 && S_ISREG(st.st_mode);
        }
        if (strcmp(op, "-d") == 0) {
            struct stat st;
            return stat(arg, &st) == 0 && S_ISDIR(st.st_mode);
        }
        if (strcmp(op, "-r") == 0) {
            return access(arg, R_OK) == 0;
        }
        if (strcmp(op, "-w") == 0) {
            return access(arg, W_OK) == 0;
        }
        if (strcmp(op, "-x") == 0) {
            return access(arg, X_OK) == 0;
        }
        if (strcmp(op, "-s") == 0) {
            struct stat st;
            return stat(arg, &st) == 0 && st.st_size > 0;
        }
        if (strcmp(op, "-L") == 0 || strcmp(op, "-h") == 0) {
            struct stat st;
            return lstat(arg, &st) == 0 && S_ISLNK(st.st_mode);
        }
    }
    if (argc == 3) {
        const char *left = argv[0];
        const char *op = argv[1];
        const char *right = argv[2];
        if (strcmp(op, "=") == 0 || strcmp(op, "==") == 0) {
            return strcmp(left, right) == 0;
        }
        if (strcmp(op, "!=") == 0) {
            return strcmp(left, right) != 0;
        }
        if (strcmp(op, "-nt") == 0 || strcmp(op, "-ot") == 0) {
            struct stat lst, rst;
            bool haveLeft = stat(left, &lst) == 0;
            bool haveRight = stat(right, &rst) == 0;
            if (!haveLeft || !haveRight) {
                /* POSIX: -nt is true if left exists and right doesn't. */
                return strcmp(op, "-nt") == 0 && haveLeft && !haveRight;
            }
            if (strcmp(op, "-nt") == 0) return lst.st_mtime > rst.st_mtime;
            return lst.st_mtime < rst.st_mtime;
        }
        if (strcmp(op, "-ef") == 0) {
            struct stat lst, rst;
            return stat(left, &lst) == 0 && stat(right, &rst) == 0 &&
                   lst.st_dev == rst.st_dev && lst.st_ino == rst.st_ino;
        }
        long long lhs, rhs;
        if (smallclueIsInteger(left, &lhs) && smallclueIsInteger(right, &rhs)) {
            if (strcmp(op, "-eq") == 0) return lhs == rhs;
            if (strcmp(op, "-ne") == 0) return lhs != rhs;
            if (strcmp(op, "-gt") == 0) return lhs > rhs;
            if (strcmp(op, "-ge") == 0) return lhs >= rhs;
            if (strcmp(op, "-lt") == 0) return lhs < rhs;
            if (strcmp(op, "-le") == 0) return lhs <= rhs;
        }
    }
    fprintf(stderr, "test: unsupported expression\n");
    return false;
}

/* -a/-o support: scans for the first top-level "-a"/"-o" token and splits
 * there, recursing on each side. -o has lower precedence than -a (matches
 * POSIX: "expr1 -a expr2 -o expr3" groups as "(expr1 -a expr2) -o expr3"),
 * so the OR-split happens first/outermost and the AND-split is tried only
 * within an OR-free segment. Neither operator is looked for as the very
 * first or very last token (that position can only be a genuine operand,
 * e.g. `test -a foo` bare-unary-checks "foo" being non-empty via the
 * single-arg fallback in smallclueTestEvaluate, not an empty left-hand AND
 * side) -- this matches how real test(1) resolves the ambiguity. */
static bool smallclueTestEvaluateAnd(int argc, char **argv) {
    for (int i = 1; i < argc - 1; ++i) {
        if (strcmp(argv[i], "-a") == 0) {
            return smallclueTestEvaluateAnd(i, argv) && smallclueTestEvaluateAnd(argc - i - 1, argv + i + 1);
        }
    }
    return smallclueTestEvaluate(argc, argv);
}

static bool smallclueTestEvaluateOr(int argc, char **argv) {
    for (int i = 1; i < argc - 1; ++i) {
        if (strcmp(argv[i], "-o") == 0) {
            return smallclueTestEvaluateOr(i, argv) || smallclueTestEvaluateOr(argc - i - 1, argv + i + 1);
        }
    }
    return smallclueTestEvaluateAnd(argc, argv);
}

static int smallclueTestWithArgs(int argc, char **argv) {
    if (argc <= 0) {
        return 1;
    }
    bool result = smallclueTestEvaluateOr(argc, argv);
    return result ? 0 : 1;
}

static int smallclueTestCommand(int argc, char **argv) {
    return smallclueTestWithArgs(argc - 1, argv + 1);
}

static int smallclueBracketCommand(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[argc - 1], "]") != 0) {
        fprintf(stderr, "[: missing ']'\n");
        return 1;
    }
    return smallclueTestWithArgs(argc - 2, argv + 1);
}

static int smallcluePbcopyCommand(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        fprintf(stderr, "pbcopy: takes no arguments\n");
        return 1;
    }
    smallclueResetGetopt();
    char buf[4096];
    size_t total = 0;
    size_t cap = 4096;
    char *data = (char *)malloc(cap);
    if (!data) {
        fprintf(stderr, "pbcopy: out of memory\n");
        return 1;
    }
    ssize_t n;
    while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
        if (total + (size_t)n > cap) {
            size_t newcap = cap * 2;
            while (newcap < total + (size_t)n) newcap *= 2;
            char *tmp = (char *)realloc(data, newcap);
            if (!tmp) {
                free(data);
                fprintf(stderr, "pbcopy: out of memory\n");
                return 1;
            }
            data = tmp;
            cap = newcap;
        }
        memcpy(data + total, buf, (size_t)n);
        total += (size_t)n;
    }
    int rc = runtimeClipboardSet(data, total);
    free(data);
    if (rc != 0) {
        fprintf(stderr, "pbcopy: clipboard unavailable\n");
        return 1;
    }
    return 0;
}

static int smallcluePbpasteCommand(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        fprintf(stderr, "pbpaste: takes no arguments\n");
        return 1;
    }
    smallclueResetGetopt();
    size_t len = 0;
    char *text = runtimeClipboardGet(&len);
    if (!text) {
        fprintf(stderr, "pbpaste: clipboard unavailable\n");
        return 1;
    }
    ssize_t written = write(STDOUT_FILENO, text, len);
    free(text);
    return written < 0 ? 1 : 0;
}


static int smallclueMdevCommand(int argc, char **argv) {
    int scan = 0;
    smallclueResetGetopt();
    int opt;
    while ((opt = getopt(argc, argv, "s")) != -1) {
        if (opt == 's') {
            scan = 1;
        } else {
            fprintf(stderr, "usage: mdev [-s]\n");
            return 1;
        }
    }

    if (scan) {
        printf("mdev: scanning /sys...\n");
        // In a real implementation, we would traverse /sys and populate /dev.
        // For SmallClue/iOS, devices are typically static or virtualized.
        return 0;
    }

    // mdev hotplug mode (called by kernel)
    // Needs environment variables like ACTION, DEVPATH, SUBSYSTEM.
    const char *action = getenv("ACTION");
    const char *devpath = getenv("DEVPATH");
    if (action && devpath) {
        printf("mdev: action=%s devpath=%s\n", action, devpath);
    } else {
        fprintf(stderr, "mdev: missing ACTION or DEVPATH env\n");
        return 1;
    }

    return 0;
}


