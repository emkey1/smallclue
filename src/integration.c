#include "smallclue.h"

#include "backend_ast/builtin.h"
#include "core/utils.h"
#include "vm/vm.h"
#include "gnu_util.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#if defined(PSCAL_TARGET_IOS)
#include "ios/vproc.h"
#endif

#if defined(PSCAL_TARGET_IOS)
#if defined(__APPLE__)
extern jmp_buf *PSCALRuntimeSwapExitJumpBuffer(jmp_buf *buffer) __attribute__((weak_import));
extern int PSCALRuntimePushExitOverride(jmp_buf *buffer) __attribute__((weak_import));
extern void PSCALRuntimePopExitOverride(void) __attribute__((weak_import));
extern int PSCALRuntimePushExitOverrideWithStatus(jmp_buf *buffer, volatile int *status_out) __attribute__((weak_import));
extern void PSCALRuntimePopExitOverrideWithStatus(void) __attribute__((weak_import));
#else
extern jmp_buf *PSCALRuntimeSwapExitJumpBuffer(jmp_buf *buffer) __attribute__((weak));
extern int PSCALRuntimePushExitOverride(jmp_buf *buffer) __attribute__((weak));
extern void PSCALRuntimePopExitOverride(void) __attribute__((weak));
extern int PSCALRuntimePushExitOverrideWithStatus(jmp_buf *buffer, volatile int *status_out) __attribute__((weak));
extern void PSCALRuntimePopExitOverrideWithStatus(void) __attribute__((weak));
#endif
/* Provide weak fallbacks so standalone smallclue builds without the runtime
 * bridge still link cleanly on iOS. The real runtime implementation overrides
 * these when available. */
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
#endif

#if defined(__APPLE__)
extern void shellRuntimeSetLastStatus(int status) __attribute__((weak_import));
#elif defined(__GNUC__)
extern void shellRuntimeSetLastStatus(int status) __attribute__((weak));
#else
void shellRuntimeSetLastStatus(int status);
#endif

#if defined(PSCAL_TARGET_IOS)
/* An applet is a program: it reads what the shell would have passed to one. */
#if defined(__APPLE__)
extern void *shellRuntimeProgramEnvEnter(void) __attribute__((weak_import));
extern void shellRuntimeProgramEnvLeave(void *scope) __attribute__((weak_import));
#else
extern void *shellRuntimeProgramEnvEnter(void) __attribute__((weak));
extern void shellRuntimeProgramEnvLeave(void *scope) __attribute__((weak));
#endif
#endif

static char *smallclueDuplicateArg(const Value *value) {
    if (!value) {
        return strdup("");
    }
    if (VALUE_TYPE(*value) == TYPE_STRING && AS_STRING(*value)) {
        return strdup(AS_STRING(*value));
    }
    if (IS_INTLIKE(*value)) {
        char buf[32];
        snprintf(buf, sizeof(buf), "%lld", (long long)AS_INTEGER(*value));
        return strdup(buf);
    }
    if (isRealType(VALUE_TYPE(*value))) {
        char buf[64];
        long double real = AS_REAL(*value);
        snprintf(buf, sizeof(buf), "%.17Lg", real);
        return strdup(buf);
    }
    return strdup("");
}

static void smallclueFormatLabel(int argc, char **argv, char *out, size_t out_sz) {
    if (!out || out_sz == 0) {
        return;
    }
    out[0] = '\0';
    if (!argv || argc <= 0) {
        return;
    }
    size_t used = 0;
    for (int i = 0; i < argc && used + 1 < out_sz; ++i) {
        const char *part = argv[i] ? argv[i] : "";
        size_t len = strlen(part);
        if (used + len + 1 >= out_sz) {
            len = out_sz - used - 1;
        }
        memcpy(out + used, part, len);
        used += len;
        if (used + 1 < out_sz && i + 1 < argc) {
            out[used++] = ' ';
        }
    }
    out[used] = '\0';
}

#if defined(PSCAL_TARGET_IOS)
/* The programs a Linux system installs set-user-id root. The kernel gives them root as they
 * start (vprocExecApplyCredentials), since applets have no files to carry the bit. */
static bool smallclueAppletIsSetuid(const char *name) {
    return name && (strcmp(name, "su") == 0 || strcmp(name, "sudo") == 0 ||
                    strcmp(name, "passwd") == 0 || strcmp(name, "login") == 0);
}
#endif

static Value smallclueInvokeBuiltin(VM *vm, int arg_count, Value *args, const char *name) {
    const SmallclueApplet *applet = smallclueFindApplet(name);
    if (!applet) {
        if (shellRuntimeSetLastStatus) {
            shellRuntimeSetLastStatus(127);
        }
        return makeVoid();
    }

    int arg_start = 0;
    if (arg_count > 0 && VALUE_TYPE(args[0]) == TYPE_STRING && AS_STRING(args[0])) {
        if (strcasecmp(AS_STRING(args[0]), applet->name) == 0) {
            arg_start = 1;
        }
    }
    int argc = (arg_count - arg_start) + 1;
    if (argc < 1) {
        argc = 1;
    }
    char **argv = (char **)calloc((size_t)(argc + 1), sizeof(char *));
    if (!argv) {
        if (shellRuntimeSetLastStatus) {
            shellRuntimeSetLastStatus(1);
        }
        return makeVoid();
    }

    bool ok = true;
    argv[0] = strdup(applet->name);
    if (!argv[0]) {
        ok = false;
    }
    for (int i = arg_start; ok && i < arg_count; ++i) {
        argv[(i - arg_start) + 1] = smallclueDuplicateArg(&args[i]);
        if (!argv[(i - arg_start) + 1]) {
            ok = false;
        }
    }

    const char *debug_env = getenv("SMALLCLUE_DEBUG_ARGS");
    if (debug_env && *debug_env) {
        fprintf(stderr, "[smallclue] %s argc=%d\n", applet->name, argc);
        for (int i = 0; i < argc; ++i) {
            fprintf(stderr, "  argv[%d]=%s\n", i, argv[i] ? argv[i] : "(null)");
        }
    }

    int status = 1;
    if (ok) {
#if defined(PSCAL_TARGET_IOS)
        VProcCommandScope vproc_scope;
        bool vproc_scope_active = false;
        char label[96];
        int saved_fg_pgid = -1;
        bool took_foreground = false;
        int session_sid = -1;
        int execution_pid = -1;
        bool cooperative_stop_guard = false;
        VProc *active_vp = vprocCurrent();
        int shell_pid = vprocGetShellSelfPid();
        int owner_pid = (active_vp && vprocPid(active_vp) > 0) ? vprocPid(active_vp) : shell_pid;
        bool force_new_vproc = !(active_vp && vprocPid(active_vp) > 0 && vprocPid(active_vp) != shell_pid);
        bool is_watch_applet = (applet && applet->name && strcmp(applet->name, "watch") == 0);
        if (is_watch_applet) {
            /* Keep watch in its own command scope so Ctrl-Z/bg/fg target a
             * stable synthetic job even when invoked from a stage vproc. */
            force_new_vproc = true;
        }
        /* A set-user-id program is a process of its own, as on Linux: the root it gets ends with
         * it, even when it runs inside a subshell's or a stage's task. */
        bool is_setuid_applet = smallclueAppletIsSetuid(applet->name);
        if (is_setuid_applet) {
            force_new_vproc = true;
        }
        smallclueFormatLabel(argc, argv, label, sizeof(label));
        if (label[0]) {
            vproc_scope_active = vprocCommandScopeBegin(&vproc_scope, label, force_new_vproc, false);
        } else {
            vproc_scope_active = vprocCommandScopeBegin(&vproc_scope, applet->name, force_new_vproc, false);
        }
        if (is_setuid_applet && vproc_scope_active) {
            (void)vprocCommandScopeTakeDescriptors(&vproc_scope);
            vprocExecApplyCredentials(applet->name);
        }
        if (vproc_scope_active) {
            execution_pid = vproc_scope.pid;
            int scope_pgid = vprocGetPgid(vproc_scope.pid);
            if (scope_pgid <= 0) {
                scope_pgid = vproc_scope.pid;
            }
            if (shell_pid > 0) {
                session_sid = vprocGetSid(shell_pid);
            }
            if (session_sid <= 0 && owner_pid > 0) {
                session_sid = vprocGetSid(owner_pid);
            }
            if (session_sid <= 0) {
                session_sid = vprocGetSid(vproc_scope.pid);
            }
            /* Only a program its terminal is running takes the terminal, as on Linux, where a
             * background job never does. Taking it, and on the way out giving it to the tab's
             * shell, in a background job gave the terminal away while a script still ran in the
             * foreground: Ctrl-C then reached the tab's shell and the script went on. */
            const int owner_pgid = (owner_pid > 0) ? vprocGetPgid(owner_pid) : -1;
            if (session_sid > 0) {
                saved_fg_pgid = vprocGetForegroundPgid(session_sid);
                const bool owner_in_foreground = saved_fg_pgid <= 0 || owner_pgid <= 0 ||
                                                 saved_fg_pgid == owner_pgid;
                if (saved_fg_pgid <= 0 && shell_pid > 0) {
                    saved_fg_pgid = vprocGetPgid(shell_pid);
                }
                if (scope_pgid > 0 && owner_in_foreground) {
                    (void)vprocSetForegroundPgid(session_sid, scope_pgid);
                    took_foreground = true;
                }
            }
        } else if (active_vp && vprocPid(active_vp) > 0) {
            execution_pid = vprocPid(active_vp);
        }
        bool in_stage_vproc = (active_vp &&
                               vprocPid(active_vp) > 0 &&
                               shell_pid > 0 &&
                               vprocPid(active_vp) != shell_pid);
        if (execution_pid > 0 && execution_pid != shell_pid &&
            vprocIsShellSelfThread() &&
            (!in_stage_vproc || is_watch_applet) &&
            !vprocGetStopUnsupported(execution_pid)) {
            /* Builtins can execute inside an already-scoped stage vproc (no new
             * command scope created). Keep Ctrl-Z cooperative in that case too. */
            vprocSetStopUnsupported(execution_pid, true);
            cooperative_stop_guard = true;
        }

        void *program_env = shellRuntimeProgramEnvEnter ? shellRuntimeProgramEnvEnter() : NULL;
        void *program_locale = vprocLocaleSave();
        void *const guard = gnuGuardHere();
        jmp_buf exit_env;
        volatile int exit_status_sink = 0;
        bool override_active = false;
        if (PSCALRuntimePushExitOverrideWithStatus &&
            PSCALRuntimePushExitOverrideWithStatus(&exit_env, &exit_status_sink) == 0) {
            override_active = true;
            int jump_code = setjmp(exit_env);
            if (jump_code != 0) {
                status = (jump_code == 1) ? exit_status_sink : jump_code;
                goto smallclue_dispatch_done;
            }
        } else if (PSCALRuntimePushExitOverride && PSCALRuntimePushExitOverride(&exit_env) == 0) {
            override_active = true;
            int jump_code = setjmp(exit_env);
            if (jump_code != 0) {
                status = (jump_code == 1) ? 0 : jump_code;
                goto smallclue_dispatch_done;
            }
        }
        /* A kill this program sends itself, if its thread has to go on without it. */
        VProcProgramFrame program_frame;
        program_frame.pushed = false;
        {
            int killed_status = setjmp(program_frame.env);
            if (killed_status != 0) {
                /* A signal it sent itself or looked for, or a program it exec'd that has ended. */
                status = vprocProgramFrameStatus(&program_frame, killed_status);
                goto smallclue_dispatch_done;
            }
        }
        vprocProgramFramePush(&program_frame);
#endif
        status = smallclueDispatchApplet(applet, argc, argv);
#if defined(PSCAL_TARGET_IOS)
smallclue_dispatch_done:
        gnuGuardReturnTo(guard);
        vprocProgramFramePop(&program_frame);
        vprocLocaleRestore(program_locale);
        if (shellRuntimeProgramEnvLeave) {
            shellRuntimeProgramEnvLeave(program_env);
        }
        if (vproc_scope_active) {
            vprocCommandScopeEnd(&vproc_scope, status);
            vproc_scope_active = false;
        } else if (cooperative_stop_guard && execution_pid > 0) {
            vprocSetStopUnsupported(execution_pid, false);
        }
        /* Gives back only what it took: a program run in a stage or a background job never had
         * the terminal, and giving it to the tab's shell took it from whoever had it. */
        if (took_foreground && session_sid > 0 && saved_fg_pgid > 0) {
            vprocSetForegroundPgid(session_sid, saved_fg_pgid);
        }
        if (override_active) {
            if (PSCALRuntimePopExitOverrideWithStatus) {
                PSCALRuntimePopExitOverrideWithStatus();
            } else if (PSCALRuntimePopExitOverride) {
                PSCALRuntimePopExitOverride();
            }
        }
#endif
    }
    if (shellRuntimeSetLastStatus) {
        shellRuntimeSetLastStatus(status);
    }

    for (int i = 0; i < argc; ++i) {
        free(argv[i]);
    }
    free(argv);

    (void)vm;
    return makeVoid();
}

#define DEFINE_SMALLCLUE_WRAPPER(name_literal, ident)                                        \
    static Value vmBuiltinSmallclue_##ident(VM *vm, int arg_count, Value *args) {            \
        return smallclueInvokeBuiltin(vm, arg_count, args, name_literal);                    \
    }

DEFINE_SMALLCLUE_WRAPPER("cat", cat)
DEFINE_SMALLCLUE_WRAPPER("echo", echo)
DEFINE_SMALLCLUE_WRAPPER("clear", clear)
DEFINE_SMALLCLUE_WRAPPER("cls", cls)
DEFINE_SMALLCLUE_WRAPPER("date", date)
DEFINE_SMALLCLUE_WRAPPER("cal", cal)
DEFINE_SMALLCLUE_WRAPPER("head", head)
DEFINE_SMALLCLUE_WRAPPER("tail", tail)
DEFINE_SMALLCLUE_WRAPPER("touch", touch)
DEFINE_SMALLCLUE_WRAPPER("grep", grep)
DEFINE_SMALLCLUE_WRAPPER("wc", wc)
DEFINE_SMALLCLUE_WRAPPER("du", du)
DEFINE_SMALLCLUE_WRAPPER("find", find)
DEFINE_SMALLCLUE_WRAPPER("stty", stty)
DEFINE_SMALLCLUE_WRAPPER("tset", tset)
DEFINE_SMALLCLUE_WRAPPER("tty", tty)
DEFINE_SMALLCLUE_WRAPPER("resize", resize)
DEFINE_SMALLCLUE_WRAPPER("sort", sort)
DEFINE_SMALLCLUE_WRAPPER("stat", stat)
DEFINE_SMALLCLUE_WRAPPER("sum", sum)
DEFINE_SMALLCLUE_WRAPPER("uniq", uniq)
DEFINE_SMALLCLUE_WRAPPER("sed", sed)
DEFINE_SMALLCLUE_WRAPPER("cut", cut)
DEFINE_SMALLCLUE_WRAPPER("curl", curl)
DEFINE_SMALLCLUE_WRAPPER("git", git)
DEFINE_SMALLCLUE_WRAPPER("tr", tr)
DEFINE_SMALLCLUE_WRAPPER("id", id)
DEFINE_SMALLCLUE_WRAPPER("pbcopy", pbcopy)
DEFINE_SMALLCLUE_WRAPPER("pbpaste", pbpaste)

DEFINE_SMALLCLUE_WRAPPER("init", init)
DEFINE_SMALLCLUE_WRAPPER("runit", runit)
DEFINE_SMALLCLUE_WRAPPER("mdev", mdev)
DEFINE_SMALLCLUE_WRAPPER("mkfifo", mkfifo)
DEFINE_SMALLCLUE_WRAPPER("mknod", mknod)
DEFINE_SMALLCLUE_WRAPPER("mount", mount)
DEFINE_SMALLCLUE_WRAPPER("umount", umount)
DEFINE_SMALLCLUE_WRAPPER("halt", halt)

#if SMALLCLUE_HAS_IFADDRS
DEFINE_SMALLCLUE_WRAPPER("ipaddr", ipaddr)
#endif
DEFINE_SMALLCLUE_WRAPPER("df", df)
DEFINE_SMALLCLUE_WRAPPER("pwd", pwd)
DEFINE_SMALLCLUE_WRAPPER("chmod", chmod)
DEFINE_SMALLCLUE_WRAPPER("true", truecmd)
DEFINE_SMALLCLUE_WRAPPER("false", falsecmd)
DEFINE_SMALLCLUE_WRAPPER("yes", yes)
DEFINE_SMALLCLUE_WRAPPER("no", no)
DEFINE_SMALLCLUE_WRAPPER("version", version)
DEFINE_SMALLCLUE_WRAPPER("vproc-test", vproc_test)
DEFINE_SMALLCLUE_WRAPPER("sleep", sleepcmd)
DEFINE_SMALLCLUE_WRAPPER("time", timecmd)
DEFINE_SMALLCLUE_WRAPPER("basename", basename)
DEFINE_SMALLCLUE_WRAPPER("dirname", dirname)
DEFINE_SMALLCLUE_WRAPPER("tee", tee)
DEFINE_SMALLCLUE_WRAPPER("test", testcmd)
DEFINE_SMALLCLUE_WRAPPER("[", bracket)
DEFINE_SMALLCLUE_WRAPPER("xargs", xargs)
DEFINE_SMALLCLUE_WRAPPER("ps", ps)
DEFINE_SMALLCLUE_WRAPPER("kill", kill)
#if defined(SMALLCLUE_WITH_EXSH)
DEFINE_SMALLCLUE_WRAPPER("exsh", exsh)
DEFINE_SMALLCLUE_WRAPPER("sh", sh)
#endif
DEFINE_SMALLCLUE_WRAPPER("uptime", uptime)
DEFINE_SMALLCLUE_WRAPPER("uname", uname)
DEFINE_SMALLCLUE_WRAPPER("type", type)
DEFINE_SMALLCLUE_WRAPPER("file", file)
DEFINE_SMALLCLUE_WRAPPER("su", su)
DEFINE_SMALLCLUE_WRAPPER("sudo", sudo)
DEFINE_SMALLCLUE_WRAPPER("passwd", passwd)
DEFINE_SMALLCLUE_WRAPPER("login", login)
DEFINE_SMALLCLUE_WRAPPER("scp", scp)
DEFINE_SMALLCLUE_WRAPPER("sftp", sftp)
DEFINE_SMALLCLUE_WRAPPER("rsync", rsync)
DEFINE_SMALLCLUE_WRAPPER("script", script)
DEFINE_SMALLCLUE_WRAPPER("ssh", ssh)
DEFINE_SMALLCLUE_WRAPPER("ssh-keygen", sshkeygen)
DEFINE_SMALLCLUE_WRAPPER("ssh-copy-id", sshcopyid)
#if defined(PSCAL_TARGET_IOS)
DEFINE_SMALLCLUE_WRAPPER("mkdir", mkdir)
DEFINE_SMALLCLUE_WRAPPER("cp", cp)
DEFINE_SMALLCLUE_WRAPPER("mv", mv)
DEFINE_SMALLCLUE_WRAPPER("rm", rm)
DEFINE_SMALLCLUE_WRAPPER("rmdir", rmdir)
DEFINE_SMALLCLUE_WRAPPER("ln", ln)
DEFINE_SMALLCLUE_WRAPPER("ping", ping)
DEFINE_SMALLCLUE_WRAPPER("env", env)
DEFINE_SMALLCLUE_WRAPPER("telnet", telnet)
DEFINE_SMALLCLUE_WRAPPER("traceroute", traceroute)
DEFINE_SMALLCLUE_WRAPPER("nslookup", nslookup)
DEFINE_SMALLCLUE_WRAPPER("host", host)
DEFINE_SMALLCLUE_WRAPPER("addt", addt)
DEFINE_SMALLCLUE_WRAPPER("tabadd", tabadd)
DEFINE_SMALLCLUE_WRAPPER("tadd", tadd)
DEFINE_SMALLCLUE_WRAPPER("ws", ws)
DEFINE_SMALLCLUE_WRAPPER("explore", explore)
DEFINE_SMALLCLUE_WRAPPER("dmesg", dmesg)
DEFINE_SMALLCLUE_WRAPPER("licenses", licenses)
DEFINE_SMALLCLUE_WRAPPER("top", top)
#endif
#if defined(PSCAL_TARGET_IOS)
DEFINE_SMALLCLUE_WRAPPER("nextvi", nextvi)
DEFINE_SMALLCLUE_WRAPPER("micro", micro)
#endif
DEFINE_SMALLCLUE_WRAPPER("less", less)
DEFINE_SMALLCLUE_WRAPPER("ls", ls)
DEFINE_SMALLCLUE_WRAPPER("md", md)
#if defined(SMALLCLUE_WITH_DVTM)
DEFINE_SMALLCLUE_WRAPPER("dvtm", dvtm)
#endif
DEFINE_SMALLCLUE_WRAPPER("wget", wget)
DEFINE_SMALLCLUE_WRAPPER("watch", watch)
DEFINE_SMALLCLUE_WRAPPER("more", more)
#if defined(PSCAL_TARGET_IOS)
DEFINE_SMALLCLUE_WRAPPER("smallclue-help", smallclue_help)
#endif

#undef DEFINE_SMALLCLUE_WRAPPER

static pthread_once_t g_smallclue_builtin_once = PTHREAD_ONCE_INIT;

static const char **g_smallclue_registered_names = NULL;
static size_t g_smallclue_registered_count = 0;

static void smallclueRecordRegisteredName(const char *name) {
    if (!name || !*name) {
        return;
    }
    for (size_t i = 0; i < g_smallclue_registered_count; ++i) {
        if (strcmp(g_smallclue_registered_names[i], name) == 0) {
            return;
        }
    }
    const char **resized =
        (const char **)realloc(g_smallclue_registered_names,
                               (g_smallclue_registered_count + 1) * sizeof(*g_smallclue_registered_names));
    if (!resized) {
        return;
    }
    g_smallclue_registered_names = resized;
    g_smallclue_registered_names[g_smallclue_registered_count] = name;
    g_smallclue_registered_count++;
}

static void registerSmallclueBuiltin(const char *name,
                                     VmBuiltinFn handler,
                                     const char *display_name) {
    VmBuiltinFn existing = getVmBuiltinHandler(name);
    if (existing != NULL) {
        /* Preserve any existing handler (e.g., shell builtins); only register when missing. */
        return;
    }
    /* Busybox-style CLI tools (cat/ls/wget/watch/...): filesystem, process,
     * and (wget) network side effects. Blanket-classify conservatively rather
     * than auditing each of the ~30 wrapped tools (Docs/pscal_vm2_plan.md
     * §6.3's default for ext_builtins categories). */
    registerShellVmBuiltin(name, handler, BUILTIN_TYPE_PROCEDURE, display_name,
                           FX_PROC | FX_IO | FX_NET);
    smallclueRecordRegisteredName(name);
}

static void smallclueRegisterBuiltinsOnce(void) {
    registerSmallclueBuiltin("cat", vmBuiltinSmallclue_cat, "cat");
    registerSmallclueBuiltin("echo", vmBuiltinSmallclue_echo, "echo");
    registerSmallclueBuiltin("ls", vmBuiltinSmallclue_ls, "ls");
    registerSmallclueBuiltin("md", vmBuiltinSmallclue_md, "md");
    registerSmallclueBuiltin("less", vmBuiltinSmallclue_less, "less");
    registerSmallclueBuiltin("more", vmBuiltinSmallclue_more, "more");
    registerSmallclueBuiltin("clear", vmBuiltinSmallclue_clear, "clear");
    registerSmallclueBuiltin("cls", vmBuiltinSmallclue_cls, "cls");
    registerSmallclueBuiltin("date", vmBuiltinSmallclue_date, "date");
    registerSmallclueBuiltin("cal", vmBuiltinSmallclue_cal, "cal");
    registerSmallclueBuiltin("head", vmBuiltinSmallclue_head, "head");
    registerSmallclueBuiltin("tail", vmBuiltinSmallclue_tail, "tail");
    registerSmallclueBuiltin("touch", vmBuiltinSmallclue_touch, "touch");
    registerSmallclueBuiltin("grep", vmBuiltinSmallclue_grep, "grep");
    registerSmallclueBuiltin("wc", vmBuiltinSmallclue_wc, "wc");
    registerSmallclueBuiltin("du", vmBuiltinSmallclue_du, "du");
    registerSmallclueBuiltin("find", vmBuiltinSmallclue_find, "find");
    registerSmallclueBuiltin("stty", vmBuiltinSmallclue_stty, "stty");
    registerSmallclueBuiltin("tset", vmBuiltinSmallclue_tset, "tset");
    registerSmallclueBuiltin("tty", vmBuiltinSmallclue_tty, "tty");
    registerSmallclueBuiltin("resize", vmBuiltinSmallclue_resize, "resize");
    registerSmallclueBuiltin("sort", vmBuiltinSmallclue_sort, "sort");
    registerSmallclueBuiltin("stat", vmBuiltinSmallclue_stat, "stat");
    registerSmallclueBuiltin("sum", vmBuiltinSmallclue_sum, "sum");
    registerSmallclueBuiltin("uniq", vmBuiltinSmallclue_uniq, "uniq");
    registerSmallclueBuiltin("sed", vmBuiltinSmallclue_sed, "sed");
    registerSmallclueBuiltin("cut", vmBuiltinSmallclue_cut, "cut");
    registerSmallclueBuiltin("curl", vmBuiltinSmallclue_curl, "curl");
    registerSmallclueBuiltin("git", vmBuiltinSmallclue_git, "git");
    registerSmallclueBuiltin("tr", vmBuiltinSmallclue_tr, "tr");
    registerSmallclueBuiltin("id", vmBuiltinSmallclue_id, "id");
    registerSmallclueBuiltin("pbcopy", vmBuiltinSmallclue_pbcopy, "pbcopy");
    registerSmallclueBuiltin("pbpaste", vmBuiltinSmallclue_pbpaste, "pbpaste");

    registerSmallclueBuiltin("init", vmBuiltinSmallclue_init, "init");
    registerSmallclueBuiltin("runit", vmBuiltinSmallclue_runit, "runit");
    registerSmallclueBuiltin("mdev", vmBuiltinSmallclue_mdev, "mdev");
    registerSmallclueBuiltin("mkfifo", vmBuiltinSmallclue_mkfifo, "mkfifo");
    registerSmallclueBuiltin("mknod", vmBuiltinSmallclue_mknod, "mknod");
    registerSmallclueBuiltin("mount", vmBuiltinSmallclue_mount, "mount");
    registerSmallclueBuiltin("umount", vmBuiltinSmallclue_umount, "umount");
    registerSmallclueBuiltin("halt", vmBuiltinSmallclue_halt, "halt");
    registerSmallclueBuiltin("poweroff", vmBuiltinSmallclue_halt, "poweroff");
    registerSmallclueBuiltin("reboot", vmBuiltinSmallclue_halt, "reboot");

#if SMALLCLUE_HAS_IFADDRS
    registerSmallclueBuiltin("ipaddr", vmBuiltinSmallclue_ipaddr, "ipaddr");
#endif
    registerSmallclueBuiltin("df", vmBuiltinSmallclue_df, "df");
    registerSmallclueBuiltin("file", vmBuiltinSmallclue_file, "file");
    registerSmallclueBuiltin("pwd", vmBuiltinSmallclue_pwd, "pwd");
    registerSmallclueBuiltin("chmod", vmBuiltinSmallclue_chmod, "chmod");
    registerSmallclueBuiltin("true", vmBuiltinSmallclue_truecmd, "true");
    registerSmallclueBuiltin("false", vmBuiltinSmallclue_falsecmd, "false");
    registerSmallclueBuiltin("yes", vmBuiltinSmallclue_yes, "yes");
    registerSmallclueBuiltin("no", vmBuiltinSmallclue_no, "no");
    registerSmallclueBuiltin("sleep", vmBuiltinSmallclue_sleepcmd, "sleep");
    registerSmallclueBuiltin("basename", vmBuiltinSmallclue_basename, "basename");
    registerSmallclueBuiltin("dirname", vmBuiltinSmallclue_dirname, "dirname");
    registerSmallclueBuiltin("tee", vmBuiltinSmallclue_tee, "tee");
    registerSmallclueBuiltin("test", vmBuiltinSmallclue_testcmd, "test");
    registerSmallclueBuiltin("[", vmBuiltinSmallclue_bracket, "[");
    registerSmallclueBuiltin("xargs", vmBuiltinSmallclue_xargs, "xargs");
    registerSmallclueBuiltin("ps", vmBuiltinSmallclue_ps, "ps");
    registerSmallclueBuiltin("kill", vmBuiltinSmallclue_kill, "kill");
#if defined(SMALLCLUE_WITH_EXSH)
    registerSmallclueBuiltin("exsh", vmBuiltinSmallclue_exsh, "exsh");
    registerSmallclueBuiltin("sh", vmBuiltinSmallclue_sh, "sh");
#endif
    registerSmallclueBuiltin("uptime", vmBuiltinSmallclue_uptime, "uptime");
    registerSmallclueBuiltin("uname", vmBuiltinSmallclue_uname, "uname");
    registerSmallclueBuiltin("type", vmBuiltinSmallclue_type, "type");
    registerSmallclueBuiltin("scp", vmBuiltinSmallclue_scp, "scp");
    registerSmallclueBuiltin("sftp", vmBuiltinSmallclue_sftp, "sftp");
    registerSmallclueBuiltin("rsync", vmBuiltinSmallclue_rsync, "rsync");
    registerSmallclueBuiltin("su", vmBuiltinSmallclue_su, "su");
    registerSmallclueBuiltin("sudo", vmBuiltinSmallclue_sudo, "sudo");
    registerSmallclueBuiltin("passwd", vmBuiltinSmallclue_passwd, "passwd");
    registerSmallclueBuiltin("login", vmBuiltinSmallclue_login, "login");
    registerSmallclueBuiltin("ssh", vmBuiltinSmallclue_ssh, "ssh");
    registerSmallclueBuiltin("ssh-keygen", vmBuiltinSmallclue_sshkeygen, "ssh-keygen");
    registerSmallclueBuiltin("ssh-copy-id", vmBuiltinSmallclue_sshcopyid, "ssh-copy-id");
#if defined(PSCAL_TARGET_IOS)
    registerSmallclueBuiltin("mkdir", vmBuiltinSmallclue_mkdir, "mkdir");
    registerSmallclueBuiltin("cp", vmBuiltinSmallclue_cp, "cp");
    registerSmallclueBuiltin("mv", vmBuiltinSmallclue_mv, "mv");
    registerSmallclueBuiltin("rm", vmBuiltinSmallclue_rm, "rm");
    registerSmallclueBuiltin("rmdir", vmBuiltinSmallclue_rmdir, "rmdir");
    registerSmallclueBuiltin("ln", vmBuiltinSmallclue_ln, "ln");
    registerSmallclueBuiltin("ls", vmBuiltinSmallclue_ls, "ls"); /* critical: keep smallclue ls available on iOS */
    registerSmallclueBuiltin("ping", vmBuiltinSmallclue_ping, "ping");
    registerSmallclueBuiltin("env", vmBuiltinSmallclue_env, "env");
    registerSmallclueBuiltin("telnet", vmBuiltinSmallclue_telnet, "telnet");
    registerSmallclueBuiltin("traceroute", vmBuiltinSmallclue_traceroute, "traceroute");
    registerSmallclueBuiltin("nslookup", vmBuiltinSmallclue_nslookup, "nslookup");
    registerSmallclueBuiltin("host", vmBuiltinSmallclue_host, "host");
    registerSmallclueBuiltin("script", vmBuiltinSmallclue_script, "script");
    registerSmallclueBuiltin("nextvi", vmBuiltinSmallclue_nextvi, "nextvi");
    registerSmallclueBuiltin("vi", vmBuiltinSmallclue_nextvi, "vi");
    registerSmallclueBuiltin("micro", vmBuiltinSmallclue_micro, "micro");
    registerSmallclueBuiltin("addt", vmBuiltinSmallclue_addt, "addt");
    registerSmallclueBuiltin("tabadd", vmBuiltinSmallclue_tabadd, "tabadd");
    registerSmallclueBuiltin("tadd", vmBuiltinSmallclue_tadd, "tadd");
    registerSmallclueBuiltin("ws", vmBuiltinSmallclue_ws, "ws");
    registerSmallclueBuiltin("explore", vmBuiltinSmallclue_explore, "explore");
    registerSmallclueBuiltin("dmesg", vmBuiltinSmallclue_dmesg, "dmesg");
    registerSmallclueBuiltin("licenses", vmBuiltinSmallclue_licenses, "licenses");
    registerSmallclueBuiltin("top", vmBuiltinSmallclue_top, "top");
    registerSmallclueBuiltin("vproc-test", vmBuiltinSmallclue_vproc_test, "vproc-test");
#endif
    registerSmallclueBuiltin("wget", vmBuiltinSmallclue_wget, "wget");
    registerSmallclueBuiltin("watch", vmBuiltinSmallclue_watch, "watch");
#if defined(SMALLCLUE_WITH_DVTM)
    registerSmallclueBuiltin("dvtm", vmBuiltinSmallclue_dvtm, "dvtm");
#endif
    registerSmallclueBuiltin("version", vmBuiltinSmallclue_version, "version");
    registerSmallclueBuiltin("time", vmBuiltinSmallclue_timecmd, "time");
#if defined(PSCAL_TARGET_IOS)
    registerSmallclueBuiltin("smallclue-help", vmBuiltinSmallclue_smallclue_help, "smallclue-help");
#endif
}

void smallclueRegisterBuiltins(void) {
    pthread_once(&g_smallclue_builtin_once, smallclueRegisterBuiltinsOnce);
}

bool smallclueIsRegisteredBuiltinName(const char *name) {
    if (!name || !*name) {
        return false;
    }
    smallclueRegisterBuiltins();
    for (size_t i = 0; i < g_smallclue_registered_count; ++i) {
        if (strcmp(g_smallclue_registered_names[i], name) == 0) {
            return true;
        }
    }
    return false;
}
