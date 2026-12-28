#include "nextvi_app.h"
#include "gnu_util.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <termios.h>
#include <limits.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <pthread.h>
#include "termios_shim.h"
#if defined(PSCAL_TARGET_IOS)
#include "common/path_virtualization.h"
#include "common/path_truncate.h"
#include "ios/vproc.h"
#if defined(__APPLE__)
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak_import));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak_import));
#else
extern void *PSCALRuntimeGetCurrentRuntimeContext(void) __attribute__((weak));
extern void PSCALRuntimeSetCurrentRuntimeContext(void *ctx) __attribute__((weak));
#endif
#endif

extern int nextvi_main_entry(int argc, char **argv);
void nextvi_reset_state(void);

#if defined(PSCAL_TARGET_IOS)
void pscalRuntimeDebugLog(const char *message);
#else
static void pscalRuntimeDebugLog(const char *message) {
    (void)message;
}
#endif

// Track active editor sessions so we can block duplicate edits of the same file
// while still allowing different files to be open in other tabs/windows.
static pthread_mutex_t s_nextvi_sessions_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    pthread_t thread;
    char *path;  // canonicalized path; NULL when unknown
} NextviSession;

static NextviSession *s_nextvi_sessions = NULL;
static size_t s_nextvi_session_count = 0;
static size_t s_nextvi_session_cap = 0;

static void nextviFreeSession(NextviSession *session) {
    if (!session) {
        return;
    }
    free(session->path);
    session->path = NULL;
    session->thread = (pthread_t)0;
}

static bool nextviSessionPathExists(const char *path) {
    if (!path) {
        return false;
    }
    for (size_t i = 0; i < s_nextvi_session_count; ++i) {
        if (s_nextvi_sessions[i].path && strcmp(s_nextvi_sessions[i].path, path) == 0) {
            return true;
        }
    }
    return false;
}

static int nextviSessionEnsureCapacity(void) {
    if (s_nextvi_session_count < s_nextvi_session_cap) {
        return 0;
    }
    size_t new_cap = (s_nextvi_session_cap == 0) ? 4 : s_nextvi_session_cap * 2;
    NextviSession *resized = realloc(s_nextvi_sessions, new_cap * sizeof(NextviSession));
    if (!resized) {
        return -1;
    }
    // Zero new slots to keep free() safe.
    memset(resized + s_nextvi_session_cap, 0, (new_cap - s_nextvi_session_cap) * sizeof(NextviSession));
    s_nextvi_sessions = resized;
    s_nextvi_session_cap = new_cap;
    return 0;
}

static void nextviSessionUnregisterByThread(pthread_t thread) {
    for (size_t i = 0; i < s_nextvi_session_count; ++i) {
        if (pthread_equal(s_nextvi_sessions[i].thread, thread)) {
            nextviFreeSession(&s_nextvi_sessions[i]);
            // Compact array.
            if (i + 1 < s_nextvi_session_count) {
                s_nextvi_sessions[i] = s_nextvi_sessions[s_nextvi_session_count - 1];
            }
            --s_nextvi_session_count;
            return;
        }
    }
}

static void nextviSessionRemoveIndex(size_t idx) {
    if (idx >= s_nextvi_session_count) {
        return;
    }
    nextviFreeSession(&s_nextvi_sessions[idx]);
    if (idx + 1 < s_nextvi_session_count) {
        s_nextvi_sessions[idx] = s_nextvi_sessions[s_nextvi_session_count - 1];
    }
    --s_nextvi_session_count;
}

static char *smallclueCanonicalizePath(const char *input) {
    if (!input || !*input) {
        return NULL;
    }
    char resolved[PATH_MAX];
    if (realpath(input, resolved)) {
        return strdup(resolved);
    }
    // Fall back to building an absolute path if possible.
    if (input[0] == '/') {
        return strdup(input);
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd))) {
        char joined[PATH_MAX];
        int written = snprintf(joined, sizeof(joined), "%s/%s", cwd, input);
        if (written > 0 && written < (int)sizeof(joined)) {
            return strdup(joined);
        }
    }
    return strdup(input);
}

static char *smallclueDetectTargetPath(int argc, char **argv) {
    // Find the first non-option argument; treat it as the primary file.
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg || !*arg) {
            continue;
        }
        // Skip flags (-x, -abc) and vi's +cmd.
        if (arg[0] == '-' || arg[0] == '+') {
            continue;
        }
        return smallclueCanonicalizePath(arg);
    }
    return NULL;
}

typedef struct {
    int saved_fds[3];
    bool saved_valid[3];
} SmallclueStdFdBackup;

static void smallclueSaveStandardFds(SmallclueStdFdBackup *backup) {
    if (!backup) {
        return;
    }
    memset(backup, 0, sizeof(*backup));
    int targets[3] = { STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO };
    for (int i = 0; i < 3; ++i) {
        int fd = dup(targets[i]);
        if (fd >= 0) {
            fcntl(fd, F_SETFD, FD_CLOEXEC);
            backup->saved_fds[i] = fd;
            backup->saved_valid[i] = true;
        } else {
            backup->saved_fds[i] = -1;
            backup->saved_valid[i] = false;
        }
    }
}

static void smallclueRestoreStandardFds(SmallclueStdFdBackup *backup) {
    if (!backup) {
        return;
    }
    int targets[3] = { STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO };
    for (int i = 0; i < 3; ++i) {
        if (!backup->saved_valid[i] || backup->saved_fds[i] < 0) {
            continue;
        }
        (void)dup2(backup->saved_fds[i], targets[i]);
        close(backup->saved_fds[i]);
        backup->saved_fds[i] = -1;
        backup->saved_valid[i] = false;
    }
}

static void smallclueResetNextviGlobals(void) {
    /* nextvi_reset_state() is called inside nextvi_main_entry; avoid double-free */
}

typedef struct {
    int argc;
    char **argv;
#if defined(PSCAL_TARGET_IOS)
    VProc *vp;
    VProcSessionStdio *session_stdio;
    void *runtime_ctx;
#endif
} NextviThreadArgs;

#if defined(PSCAL_TARGET_IOS)
static bool smallclueResolveEditorCwd(char *out, size_t out_len) {
    if (!out || out_len == 0) {
        return false;
    }
    out[0] = '\0';
    {
        const char *pwd = getenv("PWD");
        if (pwd && pwd[0] == '/') {
            char stripped[PATH_MAX];
            if (pathTruncateStrip(pwd, stripped, sizeof(stripped)) && stripped[0] == '/') {
                snprintf(out, out_len, "%s", stripped);
            } else {
                snprintf(out, out_len, "%s", pwd);
            }
            return out[0] == '/';
        }
    }
    if (vprocShellGetcwdShim(out, out_len) != NULL && out[0] == '/') {
        return true;
    }
    if (getcwd(out, out_len) != NULL && out[0] == '/') {
        char stripped[PATH_MAX];
        if (pathTruncateStrip(out, stripped, sizeof(stripped)) && stripped[0] == '/') {
            snprintf(out, out_len, "%s", stripped);
        }
        return true;
    }
    if (out_len > 1) {
        out[0] = '/';
        out[1] = '\0';
        return true;
    }
    return false;
}

static void smallclueNormalizeEditorArgPaths(NextviThreadArgs *args) {
    if (!args || args->argc <= 1 || !args->argv) {
        return;
    }
    char cwd[PATH_MAX];
    if (!smallclueResolveEditorCwd(cwd, sizeof(cwd))) {
        return;
    }
    bool parse_options = true;
    for (int i = 1; i < args->argc; ++i) {
        char *arg = args->argv[i];
        if (!arg || arg[0] == '\0') {
            continue;
        }
        if (parse_options) {
            if (strcmp(arg, "--") == 0) {
                parse_options = false;
                continue;
            }
            if (arg[0] == '-' && arg[1] != '\0') {
                continue;
            }
            if (arg[0] == '+') {
                continue;
            }
            parse_options = false;
        }
        if (arg[0] == '+') {
            continue;
        }
        char resolved[PATH_MAX];
        if (arg[0] == '/') {
            char stripped[PATH_MAX];
            if (pathTruncateStrip(arg, stripped, sizeof(stripped)) && stripped[0] == '/') {
                snprintf(resolved, sizeof(resolved), "%s", stripped);
            } else {
                snprintf(resolved, sizeof(resolved), "%s", arg);
            }
        } else {
            int written = snprintf(resolved, sizeof(resolved), "%s/%s",
                                   (strcmp(cwd, "/") == 0) ? "" : cwd,
                                   arg);
            if (written <= 0 || written >= (int)sizeof(resolved)) {
                continue;
            }
        }
        char *replacement = strdup(resolved);
        if (!replacement) {
            continue;
        }
        free(args->argv[i]);
        args->argv[i] = replacement;
    }
}
#endif

static char **smallclueCopyArgv(int argc, char **argv) {
    if (argc <= 0 || !argv) {
        return NULL;
    }
    char **copy = calloc((size_t)argc + 1, sizeof(char *));
    if (!copy) {
        return NULL;
    }
    for (int i = 0; i < argc; ++i) {
        if (argv[i]) {
            copy[i] = gnuStrdup(argv[i]);
            if (!copy[i]) {
                for (int j = 0; j < i; ++j) {
                    free(copy[j]);
                }
                free(copy);
                return NULL;
            }
        }
    }
    copy[argc] = NULL;
    return copy;
}

static void smallclueFreeThreadArgs(NextviThreadArgs *args) {
    if (!args) {
        return;
    }
    if (args->argv) {
        for (int i = 0; i < args->argc; ++i) {
            free(args->argv[i]);
        }
        free(args->argv);
    }
    free(args);
}

#if defined(PSCAL_TARGET_IOS)
static int smallclueOpenPty(void) {
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) {
        return -1;
    }
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        close(master);
        return -1;
    }
    char slave_name[128];
    if (ptsname_r(master, slave_name, sizeof(slave_name)) != 0) {
        close(master);
        return -1;
    }
    int slave = open(slave_name, O_RDWR | O_NOCTTY);
    if (slave < 0) {
        close(master);
        return -1;
    }
    if (dup2(slave, STDIN_FILENO) < 0 ||
        dup2(slave, STDOUT_FILENO) < 0 ||
        dup2(slave, STDERR_FILENO) < 0) {
        close(slave);
        close(master);
        return -1;
    }
    if (slave != STDIN_FILENO && slave != STDOUT_FILENO && slave != STDERR_FILENO) {
        close(slave);
    }
    close(master);
    return STDIN_FILENO;
}
#endif

static int smallclueSetupTty(void) {
    int fd = open("/dev/tty", O_RDWR);
    if (fd >= 0) {
        if (fd != STDIN_FILENO) {
            dup2(fd, STDIN_FILENO);
        }
        if (fd != STDOUT_FILENO) {
            dup2(fd, STDOUT_FILENO);
        }
        if (fd != STDERR_FILENO) {
            dup2(fd, STDERR_FILENO);
        }
    }
#if defined(PSCAL_TARGET_IOS)
    if (fd < 0) {
        fd = smallclueOpenPty();
    }
#endif
    return fd;
}

static int smallclueRunEditorChild(int argc, char **argv) {
    /* nextvi expects xterm-ish behavior; advertise xterm-256color so SGR works. */
    const char *term = getenv("TERM");
    char *saved_term = term ? strdup(term) : NULL;
    setenv("TERM", "xterm-256color", 1);

    smallclueResetNextviGlobals();

    int dup_fd = -1;
#if !defined(PSCAL_TARGET_IOS)
    SmallclueStdFdBackup stdio_backup;
    /*
     * Non-iOS builds may need to rebind stdio to a controlling tty for nextvi.
     * On iOS this is process-global and can corrupt other tab sessions.
     */
    smallclueSaveStandardFds(&stdio_backup);
    dup_fd = smallclueSetupTty();
#endif
    struct termios saved_ios;
    bool saved_ios_valid = false;
    int tty_fd = STDIN_FILENO;
    bool have_tty = false;
    if (smallclueTcgetattr(tty_fd, &saved_ios) != 0) {
#if !defined(PSCAL_TARGET_IOS)
        tty_fd = dup_fd >= 0 ? dup_fd : open("/dev/tty", O_RDWR);
        if (tty_fd >= 0 && smallclueTcgetattr(tty_fd, &saved_ios) == 0) {
            have_tty = true;
            saved_ios_valid = true;
        }
#endif
    } else {
        have_tty = true;
        saved_ios_valid = true;
    }
    if (have_tty) {
        struct termios raw = saved_ios;
        raw.c_lflag &= ~(ICANON | ECHO | IEXTEN | ISIG);
        raw.c_iflag &= ~(ICRNL | IXON);
        raw.c_oflag &= ~(OPOST);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        smallclueTcsetattr(tty_fd, TCSAFLUSH, &raw);
        tcflush(tty_fd, TCIFLUSH);
    }

    pscalRuntimeDebugLog("[smallclue] launching nextvi");
    int status = nextvi_main_entry(argc, argv);

    char resultBuf[128];
    snprintf(resultBuf, sizeof(resultBuf), "[smallclue] nextvi returned %d", status);
    pscalRuntimeDebugLog(resultBuf);

    if (have_tty && saved_ios_valid) {
        /* Restore both the descriptor we toggled and STDIN_FILENO in case they differ. */
        /* What was typed as vi ended is for the shell, so nothing is flushed. */
        smallclueTcsetattr(tty_fd, TCSADRAIN, &saved_ios);
        if (tty_fd != STDIN_FILENO) {
            smallclueTcsetattr(STDIN_FILENO, TCSADRAIN, &saved_ios);
        }
        if (tty_fd != STDIN_FILENO) {
            close(tty_fd);
        }
    }
    if (isatty(STDOUT_FILENO)) {
        /* Reset scroll region, cursor keys, cursor visibility, exit alt screens, and clear display. */
        static const char reset_seq[] = "\033[r\033[?1l\033>\033[?25h\033[?1049l\033[?47l";
        static const char clear_seq[] = "\033[2J\033[H\r\n";
        (void)write(STDOUT_FILENO, reset_seq, sizeof(reset_seq) - 1);
        (void)write(STDOUT_FILENO, clear_seq, sizeof(clear_seq) - 1);
        (void)tcdrain(STDOUT_FILENO);
    }
    if (dup_fd >= 0 && dup_fd != STDIN_FILENO && dup_fd != tty_fd) {
        close(dup_fd);
    }
#if !defined(PSCAL_TARGET_IOS)
    smallclueRestoreStandardFds(&stdio_backup);
#endif
    if (saved_term) {
        setenv("TERM", saved_term, 1);
        free(saved_term);
    } else {
        unsetenv("TERM");
    }
    return status;
}

static int smallclueRunEditorIsolated(int argc, char **argv) {
    int status = smallclueRunEditorChild(argc, argv);
    return status;
}

typedef struct {
    NextviThreadArgs *args;
#if defined(PSCAL_TARGET_IOS)
    bool activated;
    bool stdio_swapped;
    bool runtime_ctx_swapped;
    VProcSessionStdio *prev_stdio;
    void *prev_runtime_ctx;
#endif
} NextviThreadState;

/* Also when a kill or its tab's end stops the editor: its file must not count as open for ever. */
static void smallclueEditorThreadEnd(void *opaque) {
    NextviThreadState *state = (NextviThreadState *)opaque;
#if defined(PSCAL_TARGET_IOS)
    if (state->stdio_swapped) {
        vprocSessionStdioActivate(state->prev_stdio);
    }
    if (state->activated) {
        vprocUnregisterThread(state->args->vp, pthread_self());
        vprocDeactivate();
    }
    if (state->runtime_ctx_swapped && PSCALRuntimeSetCurrentRuntimeContext) {
        PSCALRuntimeSetCurrentRuntimeContext(state->prev_runtime_ctx);
    }
#endif
    pthread_mutex_lock(&s_nextvi_sessions_lock);
    nextviSessionUnregisterByThread(pthread_self());
    pthread_mutex_unlock(&s_nextvi_sessions_lock);

    smallclueFreeThreadArgs(state->args);
}

static void *smallclueRunEditorThread(void *opaque) {
    NextviThreadArgs *args = (NextviThreadArgs *)opaque;
    NextviThreadState state = { .args = args };
#if defined(PSCAL_TARGET_IOS)
    int kills = vprocKillsWait();
#endif
    pthread_cleanup_push(smallclueEditorThreadEnd, &state);
#if defined(PSCAL_TARGET_IOS)
    if (PSCALRuntimeGetCurrentRuntimeContext) {
        state.prev_runtime_ctx = PSCALRuntimeGetCurrentRuntimeContext();
    }
    if (PSCALRuntimeSetCurrentRuntimeContext && args->runtime_ctx) {
        PSCALRuntimeSetCurrentRuntimeContext(args->runtime_ctx);
        state.runtime_ctx_swapped = true;
    }
    if (args->vp) {
        vprocActivate(args->vp);
        vprocRegisterThread(args->vp, pthread_self());
        state.activated = true;
        /*
         * Keep editor relative-path resolution pinned to the invoking shell's
         * cwd. Without this, reused command-scope vprocs can drift and nextvi
         * may reopen relative targets as empty "new" files from a different cwd.
         */
        {
            char shell_cwd[PATH_MAX];
            if (smallclueResolveEditorCwd(shell_cwd, sizeof(shell_cwd)) &&
                shell_cwd[0] == '/') {
                (void)vprocChdirShim(shell_cwd);
                setenv("PWD", shell_cwd, 1);
            }
        }
    }
    if (args->session_stdio) {
        state.prev_stdio = vprocSessionStdioCurrent();
        vprocSessionStdioActivate(args->session_stdio);
        state.stdio_swapped = true;
    }
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGWINCH);
    (void)pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
    vprocKillsAct(kills);
#endif
    (void)smallclueRunEditorIsolated(args->argc, args->argv);
    pthread_cleanup_pop(1);
    return NULL;
}

int smallclueRunEditor(int argc, char **argv) {
#if defined(SMALLCLUE_NEXTVI_DIRECT)
    /*
     * iSH kernels can expose partial futex behavior for some pthread paths.
     * Run nextvi directly in the caller thread to avoid pthread_create/join.
     */
    return smallclueRunEditorIsolated(argc, argv);
#else
    const char *tool_name = (argc > 0 && argv && argv[0]) ? argv[0] : "nextvi";

    NextviThreadArgs *args = calloc(1, sizeof(*args));
    if (!args) {
        fprintf(stderr, "%s: unable to allocate editor args\n", tool_name);
        return 1;
    }
    args->argc = argc;
    args->argv = smallclueCopyArgv(argc, argv);
    if (!args->argv) {
        fprintf(stderr, "%s: unable to copy argv\n", tool_name);
        smallclueFreeThreadArgs(args);
        return 1;
    }
#if defined(PSCAL_TARGET_IOS)
    smallclueNormalizeEditorArgPaths(args);
    args->vp = vprocCurrent();
    args->session_stdio = vprocSessionStdioCurrent();
    args->runtime_ctx = PSCALRuntimeGetCurrentRuntimeContext
        ? PSCALRuntimeGetCurrentRuntimeContext()
        : NULL;
#endif

    // Identify target file and reserve a session slot to block duplicates.
    char *target_path = smallclueDetectTargetPath(argc, argv);
    pthread_mutex_lock(&s_nextvi_sessions_lock);
    if (target_path && nextviSessionPathExists(target_path)) {
        /* Before the message: a kill ends the thread where it writes. */
        pthread_mutex_unlock(&s_nextvi_sessions_lock);
        fprintf(stderr, "%s: %s is already open in another window\n", tool_name, target_path);
        smallclueFreeThreadArgs(args);
        free(target_path);
        return 1;
    }

    if (nextviSessionEnsureCapacity() != 0) {
        pthread_mutex_unlock(&s_nextvi_sessions_lock);
        fprintf(stderr, "%s: unable to track editor session\n", tool_name);
        smallclueFreeThreadArgs(args);
        free(target_path);
        return 1;
    }

#if defined(PSCAL_TARGET_IOS)
    /* A kill ends the editor's thread, and this one after it: until then the editor uses this one's task. */
    int kills = vprocKillsWait();
#endif
    size_t slot_idx = s_nextvi_session_count++;
    s_nextvi_sessions[slot_idx].thread = (pthread_t)0;
    s_nextvi_sessions[slot_idx].path = target_path;
    target_path = NULL;

    pthread_t tid;

    /* nextvi uses a regex-based highlighter that can recurse deeply; the default
     * pthread stack on iOS is small (~512 KB) and can overflow on modest files.
     * Bump the stack to 2 MB to avoid crashes when opening larger documents. */
    pthread_attr_t attr;
    int attr_init_res = pthread_attr_init(&attr);
    if (attr_init_res == 0) {
        size_t stack_size = 2 * 1024 * 1024; /* 2 MB */
        if (stack_size < PTHREAD_STACK_MIN) {
            stack_size = PTHREAD_STACK_MIN;
        }
        (void)pthread_attr_setstacksize(&attr, stack_size);
    }

    int create_res = pthread_create(&tid,
                                    (attr_init_res == 0 ? &attr : NULL),
                                    smallclueRunEditorThread,
                                    args);
    if (attr_init_res == 0) {
        (void)pthread_attr_destroy(&attr);
    }
    if (create_res != 0) {
        nextviSessionRemoveIndex(slot_idx);
        pthread_mutex_unlock(&s_nextvi_sessions_lock);
        fprintf(stderr, "%s: unable to start editor thread (%s)\n", tool_name, strerror(create_res));
        smallclueFreeThreadArgs(args);
#if defined(PSCAL_TARGET_IOS)
        vprocKillsAct(kills);
#endif
        return 1;
    }

    s_nextvi_sessions[slot_idx].thread = tid;
    pthread_mutex_unlock(&s_nextvi_sessions_lock);

    /* Block until the editor thread finishes so the caller's TTY is not reused prematurely. */
    (void)pthread_join(tid, NULL);
#if defined(PSCAL_TARGET_IOS)
    vprocKillsAct(kills);
#endif
    return 0;
#endif
}
