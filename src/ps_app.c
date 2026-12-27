/* ps -- the processes there are, from /proc.
 *
 * Options, columns, widths and layouts are procps's (measured against procps-ng
 * 4.0.4 on the same /proc): the UNIX ones with a dash, the BSD ones without, and
 * the GNU long ones. `ps` alone shows the caller's processes on the caller's
 * terminal; `ps aux`, `ps -ef`, `ps -C name -o pid=`, `ps --ppid`, `--sort`,
 * `--forest` and threads (-L, -T, H) are all here.
 *
 * Nothing is kept in statics: in AOK-Workstation several ps run at once as
 * threads of one process. */

#include "ps_app.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PS_COLUMNS_MAX 64
#define PS_SORT_MAX 16
#define PS_CELL_MAX 131072

typedef enum {
    K_NONE,         /* a column Linux has nothing for either: "-" */
    K_UNKNOWN,      /* ... and one that says "?" */
    K_PID, K_TID, K_PPID, K_PGRP, K_SESS, K_TPGID, K_TTY, K_TTY4,
    K_EUID, K_RUID, K_SUID, K_FUID, K_EGID, K_RGID, K_SGID, K_FGID,
    K_EUSER, K_RUSER, K_SUSER, K_FUSER, K_EGROUP, K_RGROUP, K_SGROUP, K_FGROUP,
    K_SUPGID, K_SUPGRP, K_LUID,
    K_COMM, K_FNAME, K_ARGS, K_EXE,
    K_S, K_STAT, K_FLAGS, K_NI, K_NLWP, K_WCHAN,
    K_PRI, K_PRI_FOO, K_PRI_BAR, K_PRI_BAZ, K_PRI_API, K_PRI_OLD, K_PRIORITY,
    K_CLS, K_SCHED, K_RTPRIO, K_PSR,
    K_PCPU, K_CP, K_UTIL, K_CUU, K_CUC, K_PMEM,
    K_TIME, K_TIMES, K_BSDTIME, K_ETIME, K_ETIMES,
    K_LSTART, K_START, K_STIME, K_BSDSTART,
    K_VSZ, K_RSS, K_SZ, K_SIZE, K_DRS, K_TRS, K_LIM, K_PSS, K_USS,
    K_MAJFLT, K_MINFLT,
    K_SIG_THREAD, K_SIG_PEND, K_SIG_BLOCK, K_SIG_IGNORE, K_SIG_CATCH,
    K_STACKP, K_ESP, K_EIP,
    K_OOM, K_OOMADJ, K_CGROUP, K_LABEL,
    K_NS_CGROUP, K_NS_IPC, K_NS_MNT, K_NS_NET, K_NS_PID, K_NS_TIME, K_NS_USER, K_NS_UTS,
    K_RCHARS, K_WCHARS, K_ROPS, K_WOPS, K_RBYTES, K_WBYTES, K_WCBYTES,
    K_AGID, K_AGNI, K_NUMA,
} PsKind;

enum {
    C_LEFT = 1,     /* text: padded on the right, and cut at the column's width */
    C_PIDW = 2,     /* as wide as the largest process number */
    C_NAME = 4,     /* a user or group: one that is cut ends in + */
};

typedef struct {
    const char *name, *header;
    short width, flags, kind;
} PsSpec;

static const PsSpec kSpecs[] = {
    {"%cpu", "%CPU", 4, 0, K_PCPU}, {"%mem", "%MEM", 4, 0, K_PMEM},
    {"ag_id", "AGID", 5, 0, K_AGID}, {"ag_nice", "AGNI", 4, 0, K_AGNI},
    {"args", "COMMAND", 27, C_LEFT, K_ARGS}, {"atime", "TIME", 8, 0, K_TIME},
    {"blocked", "BLOCKED", 16, 0, K_SIG_BLOCK}, {"bsdstart", "START", 6, 0, K_BSDSTART},
    {"bsdtime", "TIME", 6, 0, K_BSDTIME}, {"c", "C", 2, 0, K_UTIL},
    {"caught", "CAUGHT", 16, 0, K_SIG_CATCH}, {"cgname", "CGNAME", 27, C_LEFT, K_CGROUP},
    {"cgroup", "CGROUP", 27, C_LEFT, K_CGROUP}, {"cgroupns", "CGROUPNS", 10, 0, K_NS_CGROUP},
    {"class", "CLS", 3, C_LEFT, K_CLS}, {"cls", "CLS", 3, 0, K_CLS},
    {"cmd", "CMD", 27, C_LEFT, K_ARGS}, {"comm", "COMMAND", 15, C_LEFT, K_COMM},
    {"command", "COMMAND", 27, C_LEFT, K_ARGS}, {"context", "CONTEXT", 31, C_LEFT, K_LABEL},
    {"cp", "CP", 3, 0, K_CP}, {"cpuid", "CPUID", 5, 0, K_PSR},
    {"cputime", "TIME", 8, 0, K_TIME}, {"cputimes", "TIME", 8, 0, K_TIMES},
    {"cuc", "%CUC", 7, 0, K_CUC}, {"cuu", "%CUU", 6, 0, K_CUU},
    {"drs", "DRS", 5, 0, K_DRS}, {"dsiz", "DSIZ", 4, 0, K_DRS},
    {"egid", "EGID", 5, 0, K_EGID}, {"egroup", "EGROUP", 8, C_LEFT | C_NAME, K_EGROUP},
    {"eip", "EIP", 16, 0, K_EIP}, {"esp", "ESP", 16, 0, K_ESP},
    {"etime", "ELAPSED", 11, 0, K_ETIME}, {"etimes", "ELAPSED", 7, 0, K_ETIMES},
    {"euid", "EUID", 5, 0, K_EUID}, {"euser", "EUSER", 8, C_LEFT | C_NAME, K_EUSER},
    {"exe", "EXE", 27, C_LEFT, K_EXE}, {"f", "F", 1, 0, K_FLAGS},
    {"fgid", "FGID", 5, 0, K_FGID}, {"fgroup", "FGROUP", 8, C_LEFT | C_NAME, K_FGROUP},
    {"flag", "F", 1, 0, K_FLAGS}, {"flags", "F", 1, 0, K_FLAGS},
    {"fname", "COMMAND", 8, C_LEFT, K_FNAME}, {"fsgid", "FSGID", 5, 0, K_FGID},
    {"fsgroup", "FSGROUP", 8, C_LEFT | C_NAME, K_FGROUP}, {"fsuid", "FSUID", 5, 0, K_FUID},
    {"fsuser", "FSUSER", 8, C_LEFT | C_NAME, K_FUSER}, {"fuid", "FUID", 5, 0, K_FUID},
    {"fuser", "FUSER", 8, C_LEFT | C_NAME, K_FUSER}, {"gid", "GID", 5, 0, K_EGID},
    {"group", "GROUP", 8, C_LEFT | C_NAME, K_EGROUP}, {"ignored", "IGNORED", 16, 0, K_SIG_IGNORE},
    {"intpri", "PRI", 3, 0, K_PRI_OLD}, {"ipcns", "IPCNS", 10, 0, K_NS_IPC},
    {"label", "LABEL", 31, C_LEFT, K_LABEL}, {"lastcpu", "C", 3, 0, K_PSR},
    {"lim", "LIM", 5, 0, K_LIM}, {"longtname", "TTY", 8, C_LEFT, K_TTY},
    {"lsession", "SESSION", 11, C_LEFT, K_UNKNOWN}, {"lstart", "STARTED", 24, 0, K_LSTART},
    {"luid", "LUID", 5, 0, K_LUID}, {"lwp", "LWP", 5, C_PIDW, K_TID},
    {"lxc", "LXC", 8, C_LEFT, K_NONE}, {"m_drs", "DRS", 5, 0, K_DRS},
    {"m_trs", "TRS", 5, 0, K_TRS}, {"machine", "MACHINE", 31, C_LEFT, K_UNKNOWN},
    {"maj_flt", "MAJFL", 6, 0, K_MAJFLT}, {"majflt", "MAJFLT", 6, 0, K_MAJFLT},
    {"min_flt", "MINFL", 6, 0, K_MINFLT}, {"minflt", "MINFLT", 6, 0, K_MINFLT},
    {"mntns", "MNTNS", 10, 0, K_NS_MNT}, {"netns", "NETNS", 10, 0, K_NS_NET},
    {"ni", "NI", 3, 0, K_NI}, {"nice", "NI", 3, 0, K_NI}, {"nlwp", "NLWP", 4, 0, K_NLWP},
    {"numa", "NUMA", 4, 0, K_NUMA}, {"oom", "OOM", 4, 0, K_OOM}, {"oomadj", "OOMADJ", 5, 0, K_OOMADJ},
    {"opri", "PRI", 3, 0, K_PRI_OLD}, {"ouid", "OWNER", 5, C_LEFT, K_UNKNOWN},
    {"pagein", "PAGEIN", 6, 0, K_MAJFLT}, {"pcpu", "%CPU", 4, 0, K_PCPU},
    {"pending", "PENDING", 16, 0, K_SIG_PEND}, {"pgid", "PGID", 5, C_PIDW, K_PGRP},
    {"pgrp", "PGRP", 5, C_PIDW, K_PGRP}, {"pid", "PID", 5, C_PIDW, K_PID},
    {"pidns", "PIDNS", 10, 0, K_NS_PID}, {"pmem", "%MEM", 4, 0, K_PMEM},
    {"policy", "POL", 3, C_LEFT, K_CLS}, {"ppid", "PPID", 5, C_PIDW, K_PPID},
    {"pri", "PRI", 3, 0, K_PRI}, {"pri_api", "API", 3, 0, K_PRI_API},
    {"pri_bar", "BAR", 3, 0, K_PRI_BAR}, {"pri_baz", "BAZ", 3, 0, K_PRI_BAZ},
    {"pri_foo", "FOO", 3, 0, K_PRI_FOO}, {"priority", "PRI", 3, 0, K_PRIORITY},
    {"psr", "PSR", 3, 0, K_PSR}, {"pss", "PSS", 5, 0, K_PSS},
    {"rbytes", "RBYTES", 5, 0, K_RBYTES}, {"rchars", "RCHARS", 5, 0, K_RCHARS},
    {"rgid", "RGID", 5, 0, K_RGID}, {"rgroup", "RGROUP", 8, C_LEFT | C_NAME, K_RGROUP},
    {"rops", "ROPS", 5, 0, K_ROPS}, {"rss", "RSS", 5, 0, K_RSS}, {"rssize", "RSS", 5, 0, K_RSS},
    {"rsz", "RSZ", 5, 0, K_RSS}, {"rtprio", "RTPRIO", 6, 0, K_RTPRIO},
    {"ruid", "RUID", 5, 0, K_RUID}, {"ruser", "RUSER", 8, C_LEFT | C_NAME, K_RUSER},
    {"s", "S", 1, 0, K_S}, {"sched", "SCH", 3, 0, K_SCHED}, {"seat", "SEAT", 11, C_LEFT, K_UNKNOWN},
    {"sess", "SESS", 5, C_PIDW, K_SESS}, {"session", "SESS", 5, C_PIDW, K_SESS},
    {"sgid", "SGID", 5, 0, K_SGID}, {"sgroup", "SGROUP", 8, C_LEFT | C_NAME, K_SGROUP},
    {"sid", "SID", 5, C_PIDW, K_SESS}, {"sig", "PENDING", 16, 0, K_SIG_PEND},
    {"sig_block", "BLOCKED", 16, 0, K_SIG_BLOCK}, {"sig_catch", "CATCHED", 16, 0, K_SIG_CATCH},
    {"sig_ignore", "IGNORED", 16, 0, K_SIG_IGNORE}, {"sig_pend", "SIGNAL", 16, 0, K_SIG_PEND},
    {"sigcatch", "CAUGHT", 16, 0, K_SIG_CATCH}, {"sigignore", "IGNORED", 16, 0, K_SIG_IGNORE},
    {"sigmask", "BLOCKED", 16, 0, K_SIG_BLOCK}, {"size", "SIZE", 5, 0, K_SIZE},
    {"slice", "SLICE", 31, C_LEFT, K_UNKNOWN}, {"spid", "SPID", 5, C_PIDW, K_TID},
    {"stackp", "STACKP", 16, 0, K_STACKP}, {"start", "STARTED", 8, 0, K_START},
    {"start_stack", "STACKP", 16, 0, K_STACKP}, {"start_time", "START", 5, 0, K_STIME},
    {"stat", "STAT", 4, C_LEFT, K_STAT}, {"state", "S", 1, 0, K_S}, {"stime", "STIME", 5, 0, K_STIME},
    {"suid", "SUID", 5, 0, K_SUID}, {"supgid", "SUPGID", 20, C_LEFT, K_SUPGID},
    {"supgrp", "SUPGRP", 40, C_LEFT, K_SUPGRP}, {"suser", "SUSER", 8, C_LEFT | C_NAME, K_SUSER},
    {"svgid", "SVGID", 5, 0, K_SGID}, {"svgroup", "SVGROUP", 8, C_LEFT | C_NAME, K_SGROUP},
    {"svuid", "SVUID", 5, 0, K_SUID}, {"svuser", "SVUSER", 8, C_LEFT | C_NAME, K_SUSER},
    {"sz", "SZ", 5, 0, K_SZ}, {"tgid", "TGID", 5, C_PIDW, K_PID}, {"thcount", "THCNT", 5, 0, K_NLWP},
    {"tid", "TID", 5, C_PIDW, K_TID}, {"time", "TIME", 8, 0, K_TIME},
    {"timens", "TIMENS", 10, 0, K_NS_TIME}, {"times", "TIME", 8, 0, K_TIMES},
    {"tname", "TTY", 8, C_LEFT, K_TTY}, {"tpgid", "TPGID", 5, C_PIDW, K_TPGID},
    {"trs", "TRS", 4, 0, K_TRS}, {"trss", "TRSS", 4, 0, K_TRS}, {"tsig", "PENDING", 16, 0, K_SIG_THREAD},
    {"tsiz", "TSIZ", 4, 0, K_TRS}, {"tt", "TT", 8, C_LEFT, K_TTY}, {"tty", "TT", 8, C_LEFT, K_TTY},
    {"tty4", "TTY", 4, C_LEFT, K_TTY4}, {"tty8", "TTY", 8, C_LEFT, K_TTY},
    {"ucmd", "CMD", 15, C_LEFT, K_COMM}, {"ucomm", "COMMAND", 15, C_LEFT, K_COMM},
    {"uid", "UID", 5, 0, K_EUID}, {"uid_hack", "UID", 8, C_LEFT | C_NAME, K_EUSER},
    {"uname", "USER", 8, C_LEFT | C_NAME, K_EUSER}, {"unit", "UNIT", 31, C_LEFT, K_UNKNOWN},
    {"user", "USER", 8, C_LEFT | C_NAME, K_EUSER}, {"userns", "USERNS", 10, 0, K_NS_USER},
    {"uss", "USS", 5, 0, K_USS}, {"util", "C", 2, 0, K_UTIL}, {"utsns", "UTSNS", 10, 0, K_NS_UTS},
    {"uunit", "UUNIT", 31, C_LEFT, K_UNKNOWN}, {"vsize", "VSZ", 6, 0, K_VSZ}, {"vsz", "VSZ", 6, 0, K_VSZ},
    {"wbytes", "WBYTES", 5, 0, K_WBYTES}, {"wcbytes", "WCBYTES", 5, 0, K_WCBYTES},
    {"wchan", "WCHAN", 6, C_LEFT, K_WCHAN}, {"wchars", "WCHARS", 5, 0, K_WCHARS},
    {"wname", "WCHAN", 6, C_LEFT, K_WCHAN}, {"wops", "WOPS", 5, 0, K_WOPS},
    {"zone", "ZONE", 31, C_LEFT, K_LABEL},
    /* ADDR, which has said "-" since there were no more addresses to give. */
    {"addr", "ADDR", 1, C_LEFT, K_NONE},
};

typedef struct {
    const PsSpec *spec;
    int width;
    char *header;
} PsColumn;

typedef struct {
    int pid, tid, ppid, pgrp, sess, tty, tpgid;
    char state, comm[64];
    unsigned long long flags, minflt, majflt, utime, stime, cutime, cstime, start;
    long long priority, nice, nlwp;
    unsigned long long stackp, esp, eip;
    int psr, rtprio, policy;
    unsigned uid[4], gid[4];                /* real, effective, saved, filesystem */
    unsigned long long vsz, rss, data, stack, locked; /* KiB */
    unsigned long long pages, text, resident;   /* statm, in pages */
    char sig[5][17];
    char *groups;
    char *art;                              /* what a forest puts before the command */
    char *key[PS_SORT_MAX];
    long long number[PS_SORT_MAX];
    enum { ROW_WHOLE, ROW_PROCESS, ROW_THREAD } row; /* the last two with m */
    bool thread;                            /* its own figures, not its process's */
    bool shown;
} PsProc;

typedef struct {
    const PsSpec *spec;
    bool down;
} PsSort;

typedef enum { L_PID, L_PPID, L_SESS, L_EUID, L_RUID, L_EGID, L_RGID, L_COMM, L_TTY, L_SESS_OR_GROUP } PsListKind;
typedef struct PsWanted {
    struct PsWanted *next;
    PsListKind kind;
    long long number;
    char *text;
} PsWanted;

struct Block {
    struct Block *next;
};
typedef struct {
    unsigned id;
    bool group;
    char name[64];
} PsName;

typedef struct {
    struct Block *blocks;
    char error[256];

    PsColumn columns[PS_COLUMNS_MAX];
    int column_count;
    PsSort sort[PS_SORT_MAX];
    int sort_count;
    PsWanted *wanted;

    bool all, unix_a, unix_d, negate;               /* -e, -a, -d, -N */
    bool bsd, bsd_a, bsd_x, bsd_T, running;         /* a, x, T, r */
    bool f, F, l, j, y, M, cls, P;                  /* -f and the rest */
    char bsd_format;                                /* u, l, j, v, s, X */
    bool threads_L, threads_T, threads_H, threads_m;    /* m: under their process */
    bool forest, indent;
    bool sum_children, only_comm, environment, numeric;
    bool no_header, help, version, list_columns, utf8;
    int wide, width;

    PsProc *procs;
    size_t count, room;
    PsName names[64];
    int name_count;
    char *cell;

    int pid_width, our_tty, page_kb;
    unsigned our_uid;
    long hz;
    double uptime;
    time_t now, boot;
    unsigned long long mem_total;
} Ps;

static void *psAlloc(Ps *ps, size_t size) {
    struct Block *block = calloc(1, sizeof(struct Block) + 16 + size);
    if (block == NULL)
        return NULL;
    block->next = ps->blocks;
    ps->blocks = block;
    return (char *) block + 16;
}
static char *psCopy(Ps *ps, const char *text, size_t len) {
    char *copy = psAlloc(ps, len + 1);
    if (copy != NULL)
        memcpy(copy, text, len);
    return copy;
}
static bool psError(Ps *ps, const char *format, ...) __attribute__((format(printf, 2, 3)));
static bool psError(Ps *ps, const char *format, ...) {
    if (ps->error[0] == '\0') {
        va_list args;
        va_start(args, format);
        vsnprintf(ps->error, sizeof(ps->error), format, args);
        va_end(args);
    }
    return false;
}

/* ---- /proc ---- */

/* The whole of a small file, ended with a NUL. -1: not there or not ours. */
static ssize_t psRead(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t at = 0;
    while (at < size - 1) {
        ssize_t n = read(fd, buf + at, size - 1 - at);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        at += (size_t) n;
    }
    close(fd);
    buf[at] = '\0';
    return (ssize_t) at;
}

static void psPath(const PsProc *p, const char *file, char *path, size_t size) {
    if (p->thread)
        snprintf(path, size, "/proc/%d/task/%d/%s", p->pid, p->tid, file);
    else
        snprintf(path, size, "/proc/%d/%s", p->pid, file);
}
static ssize_t psReadOf(const PsProc *p, const char *file, char *buf, size_t size) {
    char path[96];
    psPath(p, file, path, sizeof(path));
    return psRead(path, buf, size);
}

/* The number on the line of a "Name: number" file that starts with `name`. */
static unsigned long long psField(const char *text, const char *name) {
    size_t len = strlen(name);
    for (const char *line = text; line != NULL && *line != '\0';) {
        if (strncmp(line, name, len) == 0)
            return strtoull(line + len, NULL, 10);
        line = strchr(line, '\n');
        if (line != NULL)
            line++;
    }
    return 0;
}

static bool psLoad(Ps *ps, int pid, int tid, bool thread, PsProc *p) {
    char buf[8192];
    memset(p, 0, sizeof(*p));
    p->pid = pid;
    p->tid = tid;
    p->thread = thread;
    if (psReadOf(p, "stat", buf, sizeof(buf)) <= 0)
        return false;
    char *open = strchr(buf, '('), *close = strrchr(buf, ')');
    if (open == NULL || close == NULL || close < open || close[1] == '\0')
        return false;
    size_t len = (size_t) (close - open - 1);
    if (len >= sizeof(p->comm))
        len = sizeof(p->comm) - 1;
    memcpy(p->comm, open + 1, len);

    /* The fields after the name, the state being number 3. */
    char *at = close + 2;
    p->state = *at++;
    unsigned long long field[53] = {0};
    for (int i = 4; i <= 52 && *at != '\0'; i++) {
        char *end;
        while (*at == ' ')
            at++;
        field[i] = *at == '-' ? (unsigned long long) strtoll(at, &end, 10) : strtoull(at, &end, 10);
        if (end == at)
            break;
        at = end;
    }
    p->ppid = (int) field[4];
    p->pgrp = (int) field[5];
    p->sess = (int) field[6];
    p->tty = (int) field[7];
    p->tpgid = (int) field[8];
    p->flags = field[9];
    p->minflt = field[10];
    p->majflt = field[12];
    p->utime = field[14];
    p->stime = field[15];
    p->cutime = field[16];
    p->cstime = field[17];
    p->priority = (long long) field[18];
    p->nice = (long long) field[19];
    p->nlwp = field[20] != 0 ? (long long) field[20] : 1;   /* (0 of one that has ended) */
    p->start = field[22];
    p->stackp = field[28];
    p->esp = field[29];
    p->eip = field[30];
    p->psr = (int) field[39];
    p->rtprio = (int) field[40];
    p->policy = (int) field[41];

    for (int i = 0; i < 5; i++)
        strcpy(p->sig[i], "0000000000000000");
    if (psReadOf(p, "status", buf, sizeof(buf)) > 0) {
        static const struct {
            const char *name;
            int which;
        } masks[] = {{"SigPnd:", 0}, {"ShdPnd:", 1}, {"SigBlk:", 2}, {"SigIgn:", 3}, {"SigCgt:", 4}};
        char *rest = NULL;
        for (char *line = strtok_r(buf, "\n", &rest); line != NULL; line = strtok_r(NULL, "\n", &rest)) {
            if (strncmp(line, "Uid:", 4) == 0)
                sscanf(line + 4, "%u %u %u %u", &p->uid[0], &p->uid[1], &p->uid[2], &p->uid[3]);
            else if (strncmp(line, "Gid:", 4) == 0)
                sscanf(line + 4, "%u %u %u %u", &p->gid[0], &p->gid[1], &p->gid[2], &p->gid[3]);
            else if (strncmp(line, "Groups:", 7) == 0)
                p->groups = psCopy(ps, line + 7, strlen(line + 7));
            else if (strncmp(line, "VmSize:", 7) == 0)
                p->vsz = strtoull(line + 7, NULL, 10);
            else if (strncmp(line, "VmRSS:", 6) == 0)
                p->rss = strtoull(line + 6, NULL, 10);
            else if (strncmp(line, "VmData:", 7) == 0)
                p->data = strtoull(line + 7, NULL, 10);
            else if (strncmp(line, "VmStk:", 6) == 0)
                p->stack = strtoull(line + 6, NULL, 10);
            else if (strncmp(line, "VmLck:", 6) == 0)
                p->locked = strtoull(line + 6, NULL, 10);
            for (size_t i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
                if (strncmp(line, masks[i].name, 7) == 0)
                    sscanf(line + 7, "%16s", p->sig[masks[i].which]);
            }
        }
    }
    if (psReadOf(p, "statm", buf, sizeof(buf)) > 0)
        sscanf(buf, "%llu %llu %*u %llu", &p->pages, &p->resident, &p->text);
    /* The guest's pages, which a program running on the host cannot ask for. */
    if (ps->page_kb == 0 && p->pages != 0 && p->vsz >= p->pages)
        ps->page_kb = (int) ((p->vsz + p->pages / 2) / p->pages);
    return true;
}

static bool psAdd(Ps *ps, int pid, int tid, bool thread) {
    if (ps->count == ps->room) {
        size_t room = ps->room != 0 ? ps->room * 2 : 64;
        PsProc *grown = realloc(ps->procs, room * sizeof(PsProc));
        if (grown == NULL)
            return false;
        ps->procs = grown;
        ps->room = room;
    }
    if (psLoad(ps, pid, tid, thread, &ps->procs[ps->count]))
        ps->count++;
    return true;
}

static int psNumberOrder(const void *a, const void *b) {
    const PsProc *x = a, *y = b;
    if (x->pid != y->pid)
        return x->pid < y->pid ? -1 : 1;
    return x->tid < y->tid ? -1 : x->tid > y->tid;
}

static bool psCollect(Ps *ps) {
    DIR *dir = opendir("/proc");
    if (dir == NULL)
        return false;
    bool threads = !ps->threads_m && (ps->threads_L || ps->threads_T || ps->threads_H);
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char) entry->d_name[0]))
            continue;
        int pid = atoi(entry->d_name);
        if (!threads) {
            psAdd(ps, pid, pid, false);
            continue;
        }
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/task", pid);
        DIR *tasks = opendir(path);
        if (tasks == NULL)
            continue;
        struct dirent *task;
        while ((task = readdir(tasks)) != NULL) {
            if (isdigit((unsigned char) task->d_name[0]))
                psAdd(ps, pid, atoi(task->d_name), true);
        }
        closedir(tasks);
    }
    closedir(dir);
    if (ps->count > 1)
        qsort(ps->procs, ps->count, sizeof(PsProc), psNumberOrder);
    return true;
}

/* ---- What a cell says ---- */

static const char *psName(Ps *ps, unsigned id, bool group) {
    for (int i = 0; i < ps->name_count; i++) {
        if (ps->names[i].id == id && ps->names[i].group == group)
            return ps->names[i].name;
    }
    PsName *name = &ps->names[ps->name_count < 64 ? ps->name_count++ : 63];
    name->id = id;
    name->group = group;
    const char *found = NULL;
    if (!ps->numeric && group) {
        struct group *gr = getgrgid((gid_t) id);
        found = gr != NULL ? gr->gr_name : NULL;
    } else if (!ps->numeric) {
        struct passwd *pw = getpwuid((uid_t) id);
        found = pw != NULL ? pw->pw_name : NULL;
    }
    if (found != NULL)
        snprintf(name->name, sizeof(name->name), "%s", found);
    else
        snprintf(name->name, sizeof(name->name), "%u", id);
    return name->name;
}

static void psTty(const PsProc *p, char *out, size_t size) {
    unsigned dev = (unsigned) p->tty;
    unsigned major = (dev >> 8) & 0xfff, minor = (dev & 0xff) | ((dev >> 12) & 0xfff00);
    if (dev == 0) {
        snprintf(out, size, "?");
        return;
    }
    if (major >= 136 && major <= 143) {
        snprintf(out, size, "pts/%u", minor + (major - 136) * 256);
        return;
    }
    if (major == 4) {
        snprintf(out, size, minor < 64 ? "tty%u" : "ttyS%u", minor < 64 ? minor : minor - 64);
        return;
    }
    if (major == 5 && minor <= 2) {
        snprintf(out, size, "%s", minor == 0 ? "tty" : minor == 1 ? "console" : "ptmx");
        return;
    }
    /* Any other: what one of its first descriptors is called. */
    static const char *const files[] = {"fd/2", "fd/255"};
    for (int i = 0; i < 2; i++) {
        char path[96], link[256];
        psPath(p, files[i], path, sizeof(path));
        ssize_t n = readlink(path, link, sizeof(link) - 1);
        if (n > 5 && memcmp(link, "/dev/", 5) == 0) {
            link[n] = '\0';
            snprintf(out, size, "%s", link + 5);
            return;
        }
    }
    snprintf(out, size, "?");
}

/* How many bytes the UTF-8 character here has; 0 if it is not one. */
static int psCharacter(const unsigned char *c) {
    int len = *c < 0x80 ? 1 : *c >= 0xc2 && *c < 0xe0 ? 2 : *c >= 0xe0 && *c < 0xf0 ? 3 : *c >= 0xf0 && *c < 0xf5 ? 4 : 0;
    for (int i = 1; i < len; i++) {
        if ((c[i] & 0xc0) != 0x80)
            return 0;
    }
    return len;
}

/* What came from a program, made safe to show. */
static void psClean(const Ps *ps, char *text) {
    unsigned char *c = (unsigned char *) text;
    while (*c != '\0') {
        int len = psCharacter(c);
        if (*c < 0x20 || *c == 0x7f)
            *c = ps->utf8 ? '?' : '.';
        else if (len == 0 || (len > 1 && !ps->utf8))
            *c = '?', len = 1;
        c += len;
    }
}

static double psSeconds(const Ps *ps, const PsProc *p) {
    double seconds = ps->uptime - (double) p->start / (double) ps->hz;
    return seconds > 0 ? seconds : 0;
}
static unsigned long long psTicks(const Ps *ps, const PsProc *p) {
    return p->utime + p->stime + (ps->sum_children ? p->cutime + p->cstime : 0);
}
/* Of a processor, since it started. */
static double psShare(const Ps *ps, const PsProc *p, bool children) {
    double seconds = psSeconds(ps, p);
    unsigned long long ticks = p->utime + p->stime + (children ? p->cutime + p->cstime : 0);
    return seconds > 0 ? (double) ticks / (double) ps->hz / seconds : 0;
}
static time_t psStarted(const Ps *ps, const PsProc *p) {
    return ps->boot + (time_t) (p->start / (unsigned long long) ps->hz);
}
/* Has it a policy whose priority is not nice's? */
static bool psRealTime(const PsProc *p) {
    return p->policy == 1 || p->policy == 2 || p->policy == 6;
}

static void psArgs(Ps *ps, const PsProc *p, char *out, size_t size) {
    size_t at = 0;
    if (p->art != NULL)
        at = (size_t) snprintf(out, size, "%s", p->art);
    if (at >= size)
        at = size - 1;
    char *start = out + at;
    bool dead = p->state == 'Z';
    ssize_t n = ps->only_comm || dead ? 0 : psReadOf(p, "cmdline", start, size - at);
    while (n > 0 && start[n - 1] == '\0')
        n--;
    if (n <= 0) {
        snprintf(start, size - at, ps->only_comm ? "%s%s" : "[%s]%s", p->comm, dead && !ps->only_comm ? " <defunct>" : "");
    } else {
        for (ssize_t i = 0; i < n; i++) {
            if (start[i] == '\0')
                start[i] = ' ';
        }
        start[n] = '\0';
    }
    if (ps->environment && !dead) {
        size_t len = strlen(out);
        if (len + 2 < size) {
            ssize_t more = psReadOf(p, "environ", out + len + 1, size - len - 1);
            if (more > 0) {
                out[len] = ' ';
                for (ssize_t i = 0; i < more; i++) {
                    if (out[len + 1 + (size_t) i] == '\0')
                        out[len + 1 + (size_t) i] = i == more - 1 ? '\0' : ' ';
                }
            }
        }
    }
    psClean(ps, out);
}

static void psDuration(unsigned long long seconds, bool short_form, char *out, size_t size) {
    unsigned s = (unsigned) (seconds % 60), m = (unsigned) (seconds / 60 % 60), h = (unsigned) (seconds / 3600 % 24);
    unsigned long long days = seconds / 86400;
    int at = days != 0 ? snprintf(out, size, "%llu-", days) : 0;
    if (!short_form || days != 0 || h != 0)
        at += snprintf(out + at, size - (size_t) at, "%02u:", h);
    snprintf(out + at, size - (size_t) at, "%02u:%02u", m, s);
}

/* A column that is a number, as one, to sort by. */
static bool psNumber(Ps *ps, const PsProc *p, int kind, long long *n) {
    char buf[4096];
    unsigned long long pages = 0;
    switch (kind) {
        case K_PID: *n = p->pid; return true;
        case K_TID: *n = p->tid; return true;
        case K_PPID: *n = p->ppid; return true;
        case K_PGRP: *n = p->pgrp; return true;
        case K_SESS: *n = p->sess; return true;
        case K_TPGID: *n = p->tpgid; return true;
        case K_RUID: *n = p->uid[0]; return true;
        case K_EUID: *n = p->uid[1]; return true;
        case K_SUID: *n = p->uid[2]; return true;
        case K_FUID: *n = p->uid[3]; return true;
        case K_RGID: *n = p->gid[0]; return true;
        case K_EGID: *n = p->gid[1]; return true;
        case K_SGID: *n = p->gid[2]; return true;
        case K_FGID: *n = p->gid[3]; return true;
        case K_FLAGS: *n = (long long) (p->flags >> 6 & 7); return true;
        case K_NLWP: *n = p->nlwp; return true;
        case K_NI: *n = p->nice; return true;
        case K_PRI: *n = 39 - p->priority; return true;
        case K_PRI_FOO: *n = p->priority - 20; return true;
        case K_PRI_BAR: *n = p->priority + 1; return true;
        case K_PRI_BAZ: *n = p->priority + 100; return true;
        case K_PRI_API: *n = -1 - p->priority; return true;
        case K_PRI_OLD: *n = p->priority + 60; return true;
        case K_PRIORITY: *n = p->priority; return true;
        case K_SCHED: *n = p->policy; return true;
        case K_RTPRIO: *n = p->rtprio; return true;
        case K_PSR: *n = p->psr; return true;
        case K_CP: case K_PCPU: case K_UTIL: case K_CUU:
            *n = (long long) (psShare(ps, p, ps->sum_children) * 100000);
            return true;
        case K_CUC: *n = (long long) (psShare(ps, p, true) * 100000); return true;
        case K_PMEM: case K_RSS: *n = (long long) p->rss; return true;
        case K_TIME: case K_TIMES: case K_BSDTIME: *n = (long long) psTicks(ps, p); return true;
        case K_ETIME: case K_ETIMES: *n = (long long) psSeconds(ps, p); return true;
        case K_LSTART: case K_START: case K_STIME: case K_BSDSTART: *n = (long long) p->start; return true;
        case K_VSZ: *n = (long long) p->vsz; return true;
        case K_SZ: *n = (long long) p->pages; return true;
        case K_SIZE: *n = (long long) (p->data + p->stack); return true;
        case K_DRS: pages = p->pages - p->text; *n = (long long) pages * ps->page_kb; return true;
        case K_TRS: *n = (long long) p->text * ps->page_kb; return true;
        case K_MAJFLT: *n = (long long) p->majflt; return true;
        case K_MINFLT: *n = (long long) p->minflt; return true;
        case K_PSS: case K_USS:
            if (psReadOf(p, "smaps_rollup", buf, sizeof(buf)) <= 0) {
                *n = 0;
                return true;
            }
            *n = (long long) (kind == K_PSS ? psField(buf, "Pss:") :
                psField(buf, "Private_Clean:") + psField(buf, "Private_Dirty:"));
            return true;
        case K_OOM: case K_OOMADJ:
            *n = psReadOf(p, kind == K_OOM ? "oom_score" : "oom_score_adj", buf, sizeof(buf)) > 0 ? atoll(buf) : 0;
            return true;
        case K_RCHARS: case K_WCHARS: case K_ROPS: case K_WOPS: case K_RBYTES: case K_WBYTES: case K_WCBYTES: {
            static const char *const names[] = {"rchar:", "wchar:", "syscr:", "syscw:", "read_bytes:",
                "write_bytes:", "cancelled_write_bytes:"};
            *n = psReadOf(p, "io", buf, sizeof(buf)) > 0 ? (long long) psField(buf, names[kind - K_RCHARS]) : 0;
            return true;
        }
        case K_NS_CGROUP: case K_NS_IPC: case K_NS_MNT: case K_NS_NET:
        case K_NS_PID: case K_NS_TIME: case K_NS_USER: case K_NS_UTS: {
            static const char *const names[] = {"ns/cgroup", "ns/ipc", "ns/mnt", "ns/net", "ns/pid", "ns/time",
                "ns/user", "ns/uts"};
            char path[96];
            psPath(p, names[kind - K_NS_CGROUP], path, sizeof(path));
            ssize_t len = readlink(path, buf, sizeof(buf) - 1);
            buf[len > 0 ? len : 0] = '\0';
            const char *number = strchr(buf, '[');
            *n = number != NULL ? atoll(number + 1) : 0;
            return true;
        }
    }
    return false;
}

/* With m, what is a thread's is not said of its process, and the other way. */
static bool psNotOfRow(const PsProc *p, int kind) {
    switch (kind) {
        case K_CLS: case K_PSR: case K_TID: case K_NI: case K_OOM: case K_OOMADJ: case K_RTPRIO:
        case K_PRI: case K_PRI_OLD: case K_PRI_API: case K_PRI_BAR: case K_PRI_BAZ: case K_PRI_FOO:
        case K_PRIORITY: case K_S: case K_STAT: case K_SCHED: case K_WCHAN: case K_RBYTES: case K_RCHARS:
        case K_ROPS: case K_WBYTES: case K_WCBYTES: case K_WCHARS: case K_WOPS:
            return p->row == ROW_PROCESS;
        case K_PID: case K_PPID: case K_PGRP: case K_SESS: case K_TPGID: case K_TTY: case K_TTY4: case K_NLWP:
        case K_ARGS: case K_COMM: case K_FNAME: case K_EXE: case K_PMEM: case K_RSS: case K_VSZ: case K_SZ:
        case K_SIZE: case K_DRS: case K_TRS: case K_PSS: case K_USS: case K_CGROUP: case K_SUPGID: case K_SUPGRP:
            return p->row == ROW_THREAD;
        default:
            return false;
    }
}

static void psCell(Ps *ps, const PsProc *p, int kind, char *out, size_t size) {
    long long n = 0;
    char buf[4096];
    struct tm tm;
    time_t when;
    if (p->row != ROW_WHOLE && psNotOfRow(p, kind)) {
        snprintf(out, size, "-");
        return;
    }
    switch (kind) {
        case K_NONE:
            snprintf(out, size, "-");
            return;
        case K_NUMA:
            snprintf(out, size, "-1");
            return;
        case K_AGID: case K_AGNI: {
            /* "/autogroup-123 nice 0", where the kernel has them. */
            int id = -1, level = 0;
            if (psReadOf(p, "autogroup", buf, sizeof(buf)) > 0)
                sscanf(buf, "/autogroup-%d nice %d", &id, &level);
            snprintf(out, size, "%d", kind == K_AGID ? id : level);
            return;
        }
        case K_UNKNOWN:
            snprintf(out, size, "?");
            return;
        case K_TTY:
            psTty(p, out, size);
            return;
        case K_TTY4:
            psTty(p, buf, sizeof(buf));
            snprintf(out, size, "%s", strncmp(buf, "tty", 3) == 0 && buf[3] != '\0' ? buf + 3 :
                strncmp(buf, "pts/", 4) == 0 ? buf + 4 : buf);
            return;
        case K_RUSER: case K_EUSER: case K_SUSER: case K_FUSER: {
            static const int which[] = {1, 0, 2, 3};
            snprintf(out, size, "%s", psName(ps, p->uid[which[kind - K_EUSER]], false));
            return;
        }
        case K_RGROUP: case K_EGROUP: case K_SGROUP: case K_FGROUP: {
            static const int which[] = {1, 0, 2, 3};
            snprintf(out, size, "%s", psName(ps, p->gid[which[kind - K_EGROUP]], true));
            return;
        }
        case K_SUPGID: case K_SUPGRP: {
            size_t at = 0;
            out[0] = '\0';
            for (const char *g = p->groups; g != NULL && at < size;) {
                char *end;
                unsigned long id = strtoul(g, &end, 10);
                if (end == g)
                    break;
                g = end;
                at += (size_t) (kind == K_SUPGID ? snprintf(out + at, size - at, at != 0 ? ",%lu" : "%lu", id) :
                    snprintf(out + at, size - at, at != 0 ? ",%s" : "%s", psName(ps, (unsigned) id, true)));
            }
            if (out[0] == '\0')
                snprintf(out, size, "-");
            return;
        }
        case K_LUID: {
            unsigned long id = psReadOf(p, "loginuid", buf, sizeof(buf)) > 0 ? strtoul(buf, NULL, 10) : 0xffffffffUL;
            if (id == 0xffffffffUL)
                snprintf(out, size, "-");
            else
                snprintf(out, size, "%lu", id);
            return;
        }
        case K_COMM: case K_FNAME:
            snprintf(out, size, "%s%s", p->art != NULL && kind == K_COMM ? p->art : "", p->comm);
            psClean(ps, out);
            return;
        case K_ARGS:
            psArgs(ps, p, out, size);
            return;
        case K_EXE: {
            char path[96];
            psPath(p, "exe", path, sizeof(path));
            ssize_t len = readlink(path, out, size - 1);
            if (len <= 0)
                snprintf(out, size, "-");
            else
                out[len] = '\0';
            psClean(ps, out);
            return;
        }
        case K_S:
            snprintf(out, size, "%c", p->state);
            return;
        case K_STAT: {
            int at = snprintf(out, size, "%c", p->state);
            if (p->nice < 0) out[at++] = '<';
            if (p->nice > 0) out[at++] = 'N';
            if (p->locked != 0) out[at++] = 'L';
            if (p->sess == p->pid) out[at++] = 's';
            if (p->nlwp > 1) out[at++] = 'l';
            if (p->pgrp == p->tpgid) out[at++] = '+';
            out[at] = '\0';
            return;
        }
        case K_FLAGS:
            snprintf(out, size, "%llo", p->flags >> 6 & 7);
            return;
        case K_NI:
            if (psRealTime(p))
                snprintf(out, size, "-");
            else
                snprintf(out, size, "%lld", p->nice);
            return;
        case K_WCHAN:
            if (psReadOf(p, "wchan", out, size) <= 0 || strcmp(out, "0") == 0)
                snprintf(out, size, "-");
            psClean(ps, out);
            return;
        case K_CLS: {
            static const char *const names[] = {"TS", "FF", "RR", "B", "ISO", "IDL", "DLN"};
            snprintf(out, size, "%s", p->policy >= 0 && p->policy < 7 ? names[p->policy] : "?");
            return;
        }
        case K_RTPRIO:
            if (p->policy != 1 && p->policy != 2)
                snprintf(out, size, "-");
            else
                snprintf(out, size, "%d", p->rtprio);
            return;
        case K_PCPU: case K_PMEM: {
            unsigned tenths = kind == K_PCPU ? (unsigned) (psShare(ps, p, ps->sum_children) * 1000) :
                ps->mem_total != 0 ? (unsigned) (p->rss * 1000 / ps->mem_total) : 0;
            if (kind == K_PMEM && tenths > 999)
                tenths = 999;
            if (tenths > 999)
                snprintf(out, size, "%u", tenths / 10);
            else
                snprintf(out, size, "%u.%u", tenths / 10, tenths % 10);
            return;
        }
        case K_CP: case K_UTIL: {
            unsigned share = (unsigned) (psShare(ps, p, ps->sum_children) * (kind == K_CP ? 1000 : 100));
            unsigned most = kind == K_CP ? 999 : 99;
            snprintf(out, size, "%u", share > most ? most : share);
            return;
        }
        case K_CUU: case K_CUC: {
            double share = psShare(ps, p, kind == K_CUC || ps->sum_children) * 100;
            snprintf(out, size, "%.3f", share);
            if (strlen(out) > 6)
                snprintf(out, size, "%.*f", share < 1000 ? 2 : 0, share);
            return;
        }
        case K_TIME:
            psDuration(psTicks(ps, p) / (unsigned long long) ps->hz, false, out, size);
            return;
        case K_TIMES:
            snprintf(out, size, "%llu", psTicks(ps, p) / (unsigned long long) ps->hz);
            return;
        case K_BSDTIME: {
            unsigned long long s = psTicks(ps, p) / (unsigned long long) ps->hz;
            snprintf(out, size, "%3llu:%02llu", s / 60, s % 60);
            return;
        }
        case K_ETIME:
            psDuration((unsigned long long) psSeconds(ps, p), true, out, size);
            return;
        case K_LSTART: case K_START: case K_STIME: case K_BSDSTART: {
            when = psStarted(ps, p);
            struct tm today;
            localtime_r(&ps->now, &today);
            localtime_r(&when, &tm);
            const char *format = "%a %b %e %H:%M:%S %Y";
            bool within_a_day = when > ps->now || ps->now - when < 24 * 60 * 60;
            if (kind == K_START)
                format = within_a_day ? "%H:%M:%S" : "  %b %d";
            else if (kind == K_BSDSTART)
                format = within_a_day ? " %H:%M" : "%b %d";
            else if (kind == K_STIME)
                format = tm.tm_year != today.tm_year ? "%Y" : tm.tm_yday != today.tm_yday ? "%b%d" : "%H:%M";
            if (strftime(out, size, format, &tm) == 0)
                out[0] = '\0';
            return;
        }
        case K_LIM:
            snprintf(out, size, "xx");
            return;
        case K_SIG_THREAD: case K_SIG_PEND: case K_SIG_BLOCK: case K_SIG_IGNORE: case K_SIG_CATCH:
            snprintf(out, size, "%s", p->sig[kind - K_SIG_THREAD]);
            return;
        case K_STACKP: case K_ESP: case K_EIP:
            snprintf(out, size, "%016llx", kind == K_STACKP ? p->stackp : kind == K_ESP ? p->esp : p->eip);
            return;
        case K_CGROUP:
            /* The groups it is in, the top one of a hierarchy being none. */
            out[0] = '\0';
            if (psReadOf(p, "cgroup", buf, sizeof(buf)) > 0) {
                char *rest = NULL;
                for (char *line = strtok_r(buf, "\n", &rest); line != NULL; line = strtok_r(NULL, "\n", &rest)) {
                    size_t len = strlen(line), at = strlen(out);
                    if (len < 2 || strcmp(line + len - 2, ":/") != 0)
                        snprintf(out + at, size - at, "%s%s", at != 0 ? "," : "", line);
                }
            }
            if (out[0] == '\0')
                snprintf(out, size, "-");
            psClean(ps, out);
            return;
        case K_LABEL:
            if (psReadOf(p, "attr/current", out, size) <= 0)
                snprintf(out, size, "-");
            out[strcspn(out, "\n")] = '\0';
            psClean(ps, out);
            return;
        case K_NS_CGROUP: case K_NS_IPC: case K_NS_MNT: case K_NS_NET:
        case K_NS_PID: case K_NS_TIME: case K_NS_USER: case K_NS_UTS:
            psNumber(ps, p, kind, &n);
            if (n == 0)
                snprintf(out, size, "-");
            else
                snprintf(out, size, "%lld", n);
            return;
    }
    if (psNumber(ps, p, kind, &n))
        snprintf(out, size, "%lld", n);
    else
        snprintf(out, size, "-");
}

/* ---- Lines ---- */

/* How many places on the screen, and the bytes the first `most` of them take. */
static int psPlaces(const char *text, int most, size_t *bytes) {
    int places = 0;
    const unsigned char *c = (const unsigned char *) text;
    while (*c != '\0' && places < most) {
        c++;
        while ((*c & 0xc0) == 0x80)
            c++;
        places++;
    }
    *bytes = (size_t) ((const char *) c - text);
    return places;
}

/* A header (p NULL) or a process. A column wider than it should be borrows from
 * the padding of those after it, so that the rest stay in line. */
static void psLine(Ps *ps, const PsProc *p) {
    int should = 0, is = 0;
    for (int i = 0; i < ps->column_count; i++) {
        const PsColumn *column = &ps->columns[i];
        bool last = i == ps->column_count - 1, left = column->spec->flags & C_LEFT;
        const char *text = column->header;
        int most = INT_MAX;
        if (p != NULL) {
            psCell(ps, p, column->spec->kind, ps->cell, PS_CELL_MAX);
            text = ps->cell;
            if (left && !last)
                most = column->width;
        }
        /* The last may fill the line of the screen it starts on. */
        if (p != NULL && last && ps->width != 0) {
            most = ps->width - (should > is ? should : is) % ps->width;
            if (most < 3)
                most += ps->width;
        }
        size_t bytes;
        if (p != NULL && (column->spec->flags & C_NAME) && !(last && ps->width == 0)) {
            int most_name = last ? (most < column->width ? most : column->width) : column->width;
            if (psPlaces(text, INT_MAX, &bytes) > most_name && most_name > 1) {
                (void) psPlaces(text, most_name - 1, &bytes);
                strcpy(ps->cell + bytes, "+");
            }
        }
        int places = psPlaces(text, most, &bytes);
        int pad = should - is + (left ? 0 : column->width - places > 0 ? column->width - places : 0);
        if (pad < 1)
            pad = i != 0;
        if (pad > 0)
            printf("%*s", pad, "");
        fwrite(text, 1, bytes, stdout);
        is += pad + places;
        should += column->width + 1;
    }
    putchar('\n');
}

/* ---- Which ones ---- */

static bool psNamedTty(const PsProc *p, const char *want) {
    char tty[256];
    psTty(p, tty, sizeof(tty));
    if (strncmp(want, "/dev/", 5) == 0)
        want += 5;
    if (strcmp(want, "-") == 0 || strcmp(want, "?") == 0)
        return p->tty == 0;
    return strcmp(tty, want) == 0 || (strncmp(tty, "tty", 3) == 0 && strcmp(tty + 3, want) == 0) ||
        (strncmp(tty, "pts/", 4) == 0 && strcmp(tty + 4, want) == 0);
}
static bool psIsTty(const char *want) {
    char path[PATH_MAX];
    struct stat st;
    if (strncmp(want, "/dev/", 5) == 0)
        want += 5;
    if (strcmp(want, "-") == 0 || strcmp(want, "?") == 0)
        return true;
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), i == 0 ? "/dev/%s" : i == 1 ? "/dev/tty%s" : "/dev/pts/%s", want);
        if (stat(path, &st) == 0 && S_ISCHR(st.st_mode))
            return true;
    }
    return false;
}

static bool psWanted(Ps *ps, const PsProc *p) {
    if (ps->all)
        return true;
    if (ps->unix_a && p->tty != 0 && p->sess != p->pid)
        return true;
    if (ps->unix_d && p->sess != p->pid)
        return true;
    if (ps->bsd_T && p->tty == ps->our_tty)
        return true;
    if ((ps->bsd_a || ps->bsd_x) && (ps->bsd_a || p->uid[1] == ps->our_uid) && (ps->bsd_x || p->tty != 0))
        return true;
    for (const PsWanted *w = ps->wanted; w != NULL; w = w->next) {
        bool hit = false;
        switch (w->kind) {
            case L_PID: hit = p->pid == w->number || p->tid == w->number; break;
            case L_PPID: hit = p->ppid == w->number; break;
            case L_SESS: hit = p->sess == w->number; break;
            case L_EUID: hit = p->uid[1] == w->number; break;
            case L_RUID: hit = p->uid[0] == w->number; break;
            case L_EGID: hit = p->gid[1] == w->number; break;
            case L_RGID: hit = p->gid[0] == w->number; break;
            case L_COMM: hit = strcmp(p->comm, w->text) == 0 ||
                (strlen(p->comm) == 15 && strncmp(p->comm, w->text, 15) == 0); break;
            case L_TTY: hit = psNamedTty(p, w->text); break;
            case L_SESS_OR_GROUP: break;
        }
        if (hit)
            return true;
    }
    if (ps->unix_a || ps->unix_d || ps->bsd_T || ps->bsd_a || ps->bsd_x || ps->wanted != NULL)
        return false;
    if (ps->bsd)
        return p->uid[1] == ps->our_uid && p->tty != 0;
    return p->uid[1] == ps->our_uid && p->tty == ps->our_tty;
}

/* ---- Sorting, and trees ---- */

static int psKeyOrder(const Ps *ps, const PsProc *a, const PsProc *b) {
    for (int i = 0; i < ps->sort_count; i++) {
        int order = a->key[i] != NULL && b->key[i] != NULL ? strcmp(a->key[i], b->key[i]) :
            a->number[i] < b->number[i] ? -1 : a->number[i] > b->number[i];
        if (order != 0)
            return ps->sort[i].down ? -order : order;
    }
    return 0;
}

/* Kept in the order they were in where the keys say nothing. */
static void psSortMerge(const Ps *ps, PsProc *procs, PsProc *spare, size_t count) {
    if (count < 2)
        return;
    size_t half = count / 2, a = 0, b = half, at = 0;
    psSortMerge(ps, procs, spare, half);
    psSortMerge(ps, procs + half, spare, count - half);
    while (a < half && b < count)
        spare[at++] = psKeyOrder(ps, &procs[a], &procs[b]) <= 0 ? procs[a++] : procs[b++];
    while (a < half)
        spare[at++] = procs[a++];
    while (b < count)
        spare[at++] = procs[b++];
    memcpy(procs, spare, count * sizeof(*procs));
}

static bool psSortAll(Ps *ps) {
    if (ps->sort_count == 0 || ps->count < 2)
        return true;
    for (size_t i = 0; i < ps->count; i++) {
        for (int k = 0; k < ps->sort_count; k++) {
            PsProc *p = &ps->procs[i];
            int kind = ps->sort[k].spec->kind;
            if (!psNumber(ps, p, kind, &p->number[k])) {
                psCell(ps, p, kind, ps->cell, PS_CELL_MAX);
                p->key[k] = psCopy(ps, ps->cell, strlen(ps->cell));
            }
        }
    }
    PsProc *spare = malloc(ps->count * sizeof(PsProc));
    if (spare == NULL)
        return false;
    psSortMerge(ps, ps->procs, spare, ps->count);
    free(spare);
    return true;
}

typedef struct {
    PsProc *out;
    size_t count;
    char prefix[512];
} PsTree;

static void psGrow(Ps *ps, PsTree *tree, size_t at, int depth, bool last) {
    PsProc *p = &ps->procs[at];
    p->shown = true;
    size_t len = strlen(tree->prefix);
    /* (What process 1 has adopted is at the left again, in the tree with lines.) */
    if (depth > 0 && (ps->indent || p->ppid != 1) && len + 5 < sizeof(tree->prefix)) {
        char art[sizeof(tree->prefix) + 8];
        snprintf(art, sizeof(art), "%s%s", tree->prefix, ps->indent ? "" : " \\_ ");
        if (ps->indent)
            strcat(art, "  ");
        p->art = psCopy(ps, art, strlen(art));
        strcat(tree->prefix, ps->indent ? "  " : last ? "    " : " |  ");
    }
    tree->out[tree->count++] = *p;
    size_t next = ps->count;
    /* (A thread has no children of its own, and stands with its process.) */
    for (size_t i = 0; i <= ps->count; i++) {
        bool child = i < ps->count && !ps->procs[i].shown && ps->procs[i].ppid == p->pid &&
            ps->procs[i].pid != p->pid;
        if (!child && i < ps->count)
            continue;
        if (next < ps->count && !ps->procs[next].shown)
            psGrow(ps, tree, next, depth + 1, i == ps->count);
        next = i;
    }
    tree->prefix[len] = '\0';
}

static bool psForest(Ps *ps) {
    PsTree tree = {.out = malloc((ps->count + 1) * sizeof(PsProc))};
    if (tree.out == NULL)
        return false;
    /* Those without a parent here, the last first, as procps has them. */
    for (size_t i = ps->count; i-- > 0;) {
        bool root = true;
        for (size_t j = 0; j < ps->count && root; j++)
            root = ps->procs[j].pid != ps->procs[i].ppid || ps->procs[j].pid == ps->procs[i].pid;
        if (root && !ps->procs[i].shown)
            psGrow(ps, &tree, i, 0, true);
    }
    for (size_t i = 0; i < ps->count; i++) {
        if (!ps->procs[i].shown)
            psGrow(ps, &tree, i, 0, true);
    }
    free(ps->procs);
    ps->procs = tree.out;
    return true;
}

/* ---- The command line ---- */

static const PsSpec *psSpec(const char *name, size_t len) {
    for (size_t i = 0; i < sizeof(kSpecs) / sizeof(kSpecs[0]); i++) {
        if (strlen(kSpecs[i].name) == len && strncasecmp(kSpecs[i].name, name, len) == 0)
            return &kSpecs[i];
    }
    return NULL;
}

static bool psPush(Ps *ps, const char *name, const char *header) {
    const PsSpec *spec = psSpec(name, strlen(name));
    if (spec == NULL || ps->column_count == PS_COLUMNS_MAX)
        return psError(ps, "too many columns");
    PsColumn *column = &ps->columns[ps->column_count++];
    column->spec = spec;
    column->width = spec->width;
    if (header == NULL)
        header = spec->header;
    column->header = psCopy(ps, header, strlen(header));
    return column->header != NULL;
}

/* pid,user:20,comm=NAME */
static bool psFormat(Ps *ps, const char *list) {
    if (*list == '\0')
        return psError(ps, "improper AIX field descriptor");
    while (*list != '\0') {
        size_t len = strcspn(list, " ,\t\n:=");
        const PsSpec *spec = psSpec(list, len);
        if (spec == NULL)
            return psError(ps, "unknown user-defined format specifier \"%.*s\"", (int) len, list);
        if (!psPush(ps, spec->name, NULL))
            return false;
        PsColumn *column = &ps->columns[ps->column_count - 1];
        list += len;
        if (*list == ':') {
            char *end;
            long width = strtol(list + 1, &end, 10);
            if (end == list + 1 || width < 1 || width > 131072)
                return psError(ps, "column widths must be unsigned decimal numbers");
            column->width = (int) width;
            list = end;
        }
        if (*list == '=') {
            len = strcspn(list + 1, " ,\t\n");
            column->header = psCopy(ps, list + 1, len);
            if (column->header == NULL)
                return false;
            size_t bytes;
            int places = psPlaces(column->header, INT_MAX, &bytes);
            if (places > column->width)
                column->width = places;
            list += 1 + len;
        }
        if (*list != '\0' && strchr(" ,\t\n", *list) == NULL)
            return psError(ps, "improper format list");
        list += *list != '\0';
    }
    return true;
}

static bool psSortBy(Ps *ps, const char *list) {
    while (*list != '\0') {
        bool down = *list == '-';
        if (*list == '-' || *list == '+')
            list++;
        size_t len = strcspn(list, ",");
        const PsSpec *spec = psSpec(list, len);
        /* (Names that are only for sorting.) */
        static const struct {
            const char *name, *is;
        } old[] = {{"cmdline", "args"}, {"start_time", "stime"}, {"resident", "rss"}, {"ppid", "ppid"},
            {"utime", "time"}, {"priority", "priority"}, {"tty", "tname"}};
        for (size_t i = 0; spec == NULL && i < sizeof(old) / sizeof(old[0]); i++) {
            if (strlen(old[i].name) == len && strncmp(old[i].name, list, len) == 0)
                spec = psSpec(old[i].is, strlen(old[i].is));
        }
        if (spec == NULL || len == 0)
            return psError(ps, "unknown sort specifier");
        if (ps->sort_count < PS_SORT_MAX) {
            ps->sort[ps->sort_count].spec = spec;
            ps->sort[ps->sort_count++].down = down;
        }
        list += len;
        list += *list == ',';
    }
    return true;
}

static bool psWant(Ps *ps, PsListKind kind, const char *list) {
    static const char *const bad[] = {"process ID list syntax error", "process ID list syntax error",
        "session ID list syntax error", "user name does not exist", "user name does not exist",
        "group name does not exist", "group name does not exist", "list of command names must follow -C",
        "TTY could not be found", "list of session leaders OR effective group names must follow -g"};
    bool any = false;
    while (*list != '\0') {
        size_t len = strcspn(list, kind == L_COMM ? "," : ", \t\n");
        char *text = psCopy(ps, list, len);
        PsWanted *w = psAlloc(ps, sizeof(*w));
        if (text == NULL || w == NULL)
            return psError(ps, "out of memory");
        list += len;
        list += *list != '\0';
        if (len == 0)
            continue;
        any = true;
        w->kind = kind;
        w->text = text;
        char *end;
        w->number = strtoll(text, &end, 10);
        bool number = *end == '\0' && w->number >= 0;
        if (kind == L_SESS_OR_GROUP)
            w->kind = number ? L_SESS : L_EGID;
        if (w->kind == L_PID || w->kind == L_PPID || w->kind == L_SESS) {
            if (!number || (w->kind != L_PPID && w->number == 0) || w->number > INT_MAX)
                return psError(ps, "%s", number ? "process ID out of range" : bad[kind]);
        } else if ((w->kind == L_EUID || w->kind == L_RUID) && !number) {
            struct passwd *pw = getpwnam(text);
            if (pw == NULL)
                return psError(ps, "%s", bad[kind]);
            w->number = pw->pw_uid;
        } else if ((w->kind == L_EGID || w->kind == L_RGID) && !number) {
            struct group *gr = getgrnam(text);
            if (gr == NULL)
                return psError(ps, "%s", bad[kind]);
            w->number = gr->gr_gid;
        } else if (w->kind == L_TTY && !psIsTty(text)) {
            return psError(ps, "%s", bad[kind]);
        }
        w->next = ps->wanted;
        ps->wanted = w;
    }
    return any || psError(ps, "%s", bad[kind]);
}

typedef struct {
    int argc, at;
    char **argv;
} PsArgs;

/* An option's argument: the rest of its word, or the next one. */
static const char *psTake(PsArgs *args, const char **letter) {
    if ((*letter)[1] != '\0') {
        const char *rest = *letter + 1;
        *letter = rest + strlen(rest) - 1;
        return rest;
    }
    return args->at + 1 < args->argc ? args->argv[++args->at] : NULL;
}

static bool psUnix(Ps *ps, PsArgs *args) {
    const char *word = args->argv[args->at] + 1;
    if (isdigit((unsigned char) *word))
        return psWant(ps, L_SESS, word);
    for (const char *c = word; *c != '\0'; c++) {
        static const struct {
            char letter;
            PsListKind kind;
            const char *missing;
        } lists[] = {
            {'p', L_PID, "list of process IDs must follow -p"}, {'q', L_PID, "list of process IDs must follow -q"},
            {'s', L_SESS, "list of session IDs must follow -s"}, {'u', L_EUID, "list of users must follow -u"},
            {'U', L_RUID, "list of real users must follow -U"}, {'G', L_RGID, "list of real groups must follow -G"},
            {'g', L_SESS_OR_GROUP, "list of session leaders OR effective group names must follow -g"},
            {'C', L_COMM, "list of command names must follow -C"}, {'t', L_TTY, "list of terminals (pty, tty...) must follow -t"},
        };
        bool list = false;
        for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]) && !list; i++) {
            if (lists[i].letter != *c)
                continue;
            const char *arg = psTake(args, &c);
            if (arg == NULL || *arg == '\0')
                return psError(ps, "%s", lists[i].missing);
            if (!psWant(ps, lists[i].kind, arg))
                return false;
            list = true;
        }
        if (list)
            continue;
        switch (*c) {
            case 'A': case 'e': ps->all = true; break;
            case 'a': ps->unix_a = true; break;
            case 'd': ps->unix_d = true; break;
            case 'N': ps->negate = !ps->negate; break;
            case 'f': ps->f = true; break;
            case 'F': ps->f = ps->F = true; break;
            case 'l': ps->l = true; break;
            case 'j': ps->j = true; break;
            case 'y': ps->y = true; break;
            case 'M': case 'Z': ps->M = true; break;
            case 'c': ps->cls = true; break;
            case 'P': ps->P = true; break;
            case 'L': ps->threads_L = true; break;
            case 'T': ps->threads_T = true; break;
            case 'm': ps->threads_m = true; break;
            case 'H': ps->forest = ps->indent = true; break;
            case 'w': ps->wide++; break;
            case 'V': ps->version = true; break;
            case 'n':
                if (psTake(args, &c) == NULL)
                    return psError(ps, "alternate System.map file must follow -n");
                break;
            case 'o': case 'O': {
                bool around = *c == 'O';
                const char *arg = psTake(args, &c);
                if (arg == NULL)
                    return psError(ps, "format specification must follow -%c", around ? 'O' : 'o');
                if (around && !psPush(ps, "pid", NULL))
                    return false;
                if (!psFormat(ps, arg))
                    return false;
                if (around && !(psPush(ps, "state", NULL) && psPush(ps, "tname", NULL) &&
                        psPush(ps, "time", NULL) && psPush(ps, "command", NULL)))
                    return false;
                break;
            }
            default:
                return psError(ps, "unsupported SysV option");
        }
    }
    return *word != '\0' || psError(ps, "unsupported SysV option");
}

static bool psBsd(Ps *ps, PsArgs *args, const char *word) {
    ps->bsd = true;
    if (isdigit((unsigned char) *word))
        return psWant(ps, L_PID, word);
    for (const char *c = word; *c != '\0'; c++) {
        const char *arg;
        switch (*c) {
            case 'a': ps->bsd_a = true; break;
            case 'x': ps->bsd_x = true; break;
            case 'g': break;
            case 'T': ps->bsd_T = true; break;
            case 'r': ps->running = true; break;
            case 'u': case 'l': case 'j': case 'v': case 's': case 'X':
                if (ps->bsd_format != 0 && ps->bsd_format != *c)
                    return psError(ps, "conflicting format options");
                ps->bsd_format = *c;
                break;
            case 'c': ps->only_comm = true; break;
            case 'e': ps->environment = true; break;
            case 'f': ps->forest = true; break;
            case 'S': ps->sum_children = true; break;
            case 'n': ps->numeric = true; break;
            case 'H': ps->threads_H = true; break;
            case 'm': ps->threads_m = true; break;
            case 'Z': case 'M': ps->M = true; break;
            case 'w': ps->wide++; break;
            case 'h': ps->no_header = true; break;
            case 'V': ps->version = true; break;
            case 'L': ps->list_columns = true; break;
            case 'p': case 'q': case 'U': case 'o': case 'O': case 'k': {
                char letter = *c;
                arg = psTake(args, &c);
                if (arg == NULL || *arg == '\0')
                    return psError(ps, letter == 'k' ? "long sort specification must follow 'k'" :
                        letter == 'U' ? "list of users must follow U" :
                        letter == 'p' || letter == 'q' ? "list of process IDs must follow p" :
                        "format specification must follow o");
                if (!(letter == 'k' ? psSortBy(ps, arg) : letter == 'U' ? psWant(ps, L_EUID, arg) :
                        letter == 'p' || letter == 'q' ? psWant(ps, L_PID, arg) : true))
                    return false;
                if (letter == 'O' && !psPush(ps, "pid", NULL))
                    return false;
                if ((letter == 'o' || letter == 'O') && !psFormat(ps, arg))
                    return false;
                if (letter == 'O' && !(psPush(ps, "state", NULL) && psPush(ps, "tname", NULL) &&
                        psPush(ps, "time", NULL) && psPush(ps, "command", NULL)))
                    return false;
                break;
            }
            case 't':
                if (c[1] != '\0' || (args->at + 1 < args->argc && args->argv[args->at + 1][0] != '-')) {
                    arg = psTake(args, &c);
                    if (!psWant(ps, L_TTY, arg))
                        return false;
                } else {
                    ps->bsd_T = true;
                }
                break;
            default:
                return psError(ps, "unsupported option (BSD syntax)");
        }
    }
    return true;
}

static bool psLong(Ps *ps, PsArgs *args) {
    const char *word = args->argv[args->at] + 2;
    size_t len = strcspn(word, "=");
    const char *value = word[len] == '=' ? word + len + 1 : NULL;
    enum { O_PLAIN, O_LIST, O_NUMBER, O_FORMAT, O_SORT };
    static const struct {
        const char *name;
        char type, what;
    } options[] = {
        {"pid", O_LIST, L_PID}, {"quick-pid", O_LIST, L_PID}, {"ppid", O_LIST, L_PPID}, {"sid", O_LIST, L_SESS},
        {"user", O_LIST, L_EUID}, {"User", O_LIST, L_RUID}, {"group", O_LIST, L_EGID}, {"Group", O_LIST, L_RGID},
        {"tty", O_LIST, L_TTY}, {"format", O_FORMAT, 0}, {"sort", O_SORT, 0},
        {"cols", O_NUMBER, 'w'}, {"columns", O_NUMBER, 'w'}, {"width", O_NUMBER, 'w'},
        {"lines", O_NUMBER, 'r'}, {"rows", O_NUMBER, 'r'},
        {"forest", O_PLAIN, 'f'}, {"deselect", O_PLAIN, 'N'}, {"cumulative", O_PLAIN, 'S'},
        {"headers", O_PLAIN, 'R'}, {"heading", O_PLAIN, 'R'}, {"headings", O_PLAIN, 'R'}, {"header", O_PLAIN, 'R'},
        {"no-headers", O_PLAIN, 'h'}, {"noheaders", O_PLAIN, 'h'}, {"no-header", O_PLAIN, 'h'},
        {"noheader", O_PLAIN, 'h'}, {"no-heading", O_PLAIN, 'h'}, {"noheading", O_PLAIN, 'h'},
        {"no-headings", O_PLAIN, 'h'}, {"noheadings", O_PLAIN, 'h'},
        {"context", O_PLAIN, 'M'}, {"help", O_PLAIN, '?'}, {"version", O_PLAIN, 'V'}, {"info", O_PLAIN, 'V'},
    };
    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
        if (strlen(options[i].name) != len || strncmp(options[i].name, word, len) != 0)
            continue;
        if (options[i].type != O_PLAIN && value == NULL) {
            if (args->at + 1 >= args->argc)
                return psError(ps, "%s must follow --%s", options[i].type == O_FORMAT ? "format specification" :
                    options[i].type == O_SORT ? "long sort specification" : options[i].type == O_NUMBER ? "number" :
                    "list", options[i].name);
            value = args->argv[++args->at];
        }
        switch (options[i].type) {
            case O_LIST: return psWant(ps, (PsListKind) options[i].what, value);
            case O_FORMAT: return psFormat(ps, value);
            case O_SORT: return psSortBy(ps, value);
            case O_NUMBER: {
                char *end;
                long number = strtol(value, &end, 10);
                if (*value == '\0' || *end != '\0' || number < 1 || number > 1000000)
                    return psError(ps, "number of columns must follow --cols, --width, or --columns");
                if (options[i].what == 'w')
                    ps->width = (int) number;
                return true;
            }
        }
        switch (options[i].what) {
            case 'f': ps->forest = true; break;
            case 'N': ps->negate = !ps->negate; break;
            case 'S': ps->sum_children = true; break;
            case 'h': ps->no_header = true; break;
            case 'M': ps->M = true; break;
            case '?': ps->help = true; break;
            case 'V': ps->version = true; break;
        }
        return true;
    }
    return psError(ps, "unknown gnu long option");
}

/* `ps -aux` is not `ps aux`, but where it is nothing else, it is taken for it. */
static bool psParse(Ps *ps, int argc, char **argv, bool all_bsd) {
    PsArgs args = {.argc = argc, .argv = argv};
    for (args.at = 1; args.at < argc; args.at++) {
        const char *word = argv[args.at];
        bool ok;
        if (word[0] == '-' && word[1] == '-')
            ok = psLong(ps, &args);
        else if (word[0] == '-' && !all_bsd)
            ok = psUnix(ps, &args);
        else
            ok = psBsd(ps, &args, word + (word[0] == '-'));
        if (!ok)
            return psError(ps, "improper list");
    }
    return true;
}

/* The columns of the layouts that have a letter. */
static bool psLayout(Ps *ps) {
    if (ps->column_count != 0)
        return true;
    if (ps->threads_m && ps->threads_H)
        return psError(ps, "thread flags conflict; can't use H with m or -m");
    if (ps->forest && (ps->threads_L || ps->threads_T || ps->threads_H || ps->threads_m))
        return psError(ps, "thread display conflicts with forest display");
    const char *bsd = ps->bsd_format == 'u' ? "user,pid,%cpu,%mem,vsz,rss,tname,stat,start_time,bsdtime,args" :
        ps->bsd_format == 'l' ? "f,uid,pid,ppid,priority,ni,vsz,rss,wchan,stat,tname,bsdtime,args" :
        ps->bsd_format == 'j' ? "ppid,pid,pgid,sid,tname,tpgid,stat,uid,bsdtime,args" :
        ps->bsd_format == 'v' ? "pid,tname,stat,bsdtime,maj_flt,m_trs,m_drs,rss,%mem,args" :
        ps->bsd_format == 's' ? "uid,pid,pending,blocked,ignored,caught,stat,tname,bsdtime,args" :
        ps->bsd_format == 'X' ? "pid,stackp,esp,eip,stat,tname,bsdtime,args" : NULL;
    if (bsd != NULL && (ps->f || ps->l || ps->j))
        return psError(ps, "conflicting format options");
    if (ps->M && !psPush(ps, "label", NULL))
        return false;
    if (bsd != NULL) {
        /* A thread's own number after its process's, and how many there are. */
        char list[160] = "";
        for (const char *c = bsd; *c != '\0';) {
            size_t len = strcspn(c, ",");
            snprintf(list + strlen(list), sizeof(list) - strlen(list), "%s%.*s", list[0] != '\0' ? "," : "", (int) len, c);
            if ((ps->threads_L || ps->threads_T) && len == 3 && strncmp(c, "pid", 3) == 0)
                strcat(list, ps->threads_L ? ",lwp" : ",spid");
            if (ps->threads_L && len == 4 && strncmp(c, "%cpu", 4) == 0)
                strcat(list, ",nlwp");
            c += len;
            c += *c == ',';
        }
        return psFormat(ps, list);
    }
    bool ok = true;
    if (ps->l) {
        if (!ps->y)
            ok &= psPush(ps, "f", NULL);
        ok &= psPush(ps, "s", NULL);
    }
    if (ps->f || ps->l)
        ok &= psPush(ps, ps->f ? "uid_hack" : "uid", NULL);
    ok &= psPush(ps, "pid", NULL);
    if (ps->threads_T)
        ok &= psPush(ps, "spid", NULL);
    if (ps->f || ps->l)
        ok &= psPush(ps, "ppid", NULL);
    if (ps->j)
        ok &= psPush(ps, "pgid", NULL) && psPush(ps, "sid", NULL);
    if (ps->threads_L)
        ok &= psPush(ps, "lwp", NULL);
    if (ps->cls)
        ok &= psPush(ps, "class", NULL) && psPush(ps, "pri", NULL);
    else if (ps->f || ps->l)
        ok &= psPush(ps, "c", NULL);
    if (ps->threads_L && ps->f)
        ok &= psPush(ps, "nlwp", NULL);
    if (ps->l) {
        if (!ps->cls)
            ok &= psPush(ps, "opri", NULL) && psPush(ps, "ni", NULL);
        ok &= psPush(ps, ps->y ? "rss" : "addr", NULL);
        ok &= psPush(ps, "sz", NULL) && psPush(ps, "wchan", NULL);
    }
    if (ps->F && !ps->l)
        ok &= psPush(ps, "sz", NULL) && psPush(ps, "rss", NULL);
    if (ps->F || ps->P)
        ok &= psPush(ps, "psr", NULL);
    if (ps->f)
        ok &= psPush(ps, "stime", NULL);
    ok &= psPush(ps, "tname", NULL);
    if (!ps->bsd)
        return ok && psPush(ps, "time", NULL) && psPush(ps, ps->f ? "cmd" : "ucmd", NULL);
    /* With a BSD option as well, more is said. */
    if (!ps->l)
        ok &= psPush(ps, "stat", NULL);
    return ok && psPush(ps, "bsdtime", NULL) && psPush(ps, ps->f || ps->l ? "cmd" : "args", NULL);
}

/* How far a line may go: the terminal's width, and no limit where there is no
 * terminal to be read on. */
static void psWidth(Ps *ps) {
    if (ps->wide > 1) {
        ps->width = 0;
        return;
    }
    if (ps->width == 0) {
        const char *columns = getenv("COLUMNS");
        struct winsize size = {0};
        if (columns != NULL && atoi(columns) > 0)
            ps->width = atoi(columns);
        else if (!isatty(STDOUT_FILENO))
            return;
        else
            ps->width = ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0 ? size.ws_col : 80;
    }
    if (ps->wide == 1 && ps->width < 132)
        ps->width = 132;
}

static bool psMachine(Ps *ps) {
    char buf[4096];
    if (psRead("/proc/uptime", buf, sizeof(buf)) <= 0)
        return false;
    ps->uptime = atof(buf);
    ps->now = time(NULL);
    ps->boot = ps->now - (time_t) ps->uptime;
    ps->mem_total = psRead("/proc/meminfo", buf, sizeof(buf)) > 0 ? psField(buf, "MemTotal:") : 0;
    ps->hz = 100; /* what /proc counts in, whatever this program's own clock does */
    ps->pid_width = 5;
    if (psRead("/proc/sys/kernel/pid_max", buf, sizeof(buf)) > 0) {
        int digits = (int) strcspn(buf, "\n");
        if (digits > 5 && digits < 11)
            ps->pid_width = digits;
    }
    const char *locale = NULL;
    static const char *const names[] = {"LC_ALL", "LC_CTYPE", "LANG"};
    for (int i = 0; i < 3 && (locale == NULL || *locale == '\0'); i++)
        locale = getenv(names[i]);
    ps->utf8 = locale != NULL && (strcasestr(locale, "utf-8") != NULL || strcasestr(locale, "utf8") != NULL);
    ps->our_uid = (unsigned) geteuid();
    PsProc self;
    int pid = (int) getpid();
    ps->our_tty = psLoad(ps, pid, pid, false, &self) ? self.tty : 0;
    return true;
}

/* What m puts under a process. */
static void psThreadLines(Ps *ps, int pid) {
    char path[64];
    struct dirent *entry;
    PsProc thread;
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *dir = opendir(path);
    while (dir != NULL && (entry = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char) entry->d_name[0]) || !psLoad(ps, pid, atoi(entry->d_name), true, &thread))
            continue;
        thread.row = ROW_THREAD;
        psLine(ps, &thread);
    }
    if (dir != NULL)
        closedir(dir);
}

static int psRun(Ps *ps, int argc, char **argv, bool bold, bool *no_proc) {
    if (!psParse(ps, argc, argv, false)) {
        /* Once more, with every word a BSD one. Its complaint is the first's. */
        char error[sizeof(ps->error)];
        memcpy(error, ps->error, sizeof(error));
        struct Block *blocks = ps->blocks;
        memset(ps, 0, sizeof(*ps));
        ps->blocks = blocks;
        if (!psParse(ps, argc, argv, true)) {
            fprintf(stderr, "error: %s\n\nUsage:\n ps [options]\n\n See `ps --help'.\n", error);
            return 1;
        }
    }
    if (ps->version) {
        puts("ps from SmallCLUE, with procps-ng's options");
        return 0;
    }
    if (ps->list_columns) {
        for (size_t i = 0; i + 1 < sizeof(kSpecs) / sizeof(kSpecs[0]); i++)
            printf("%-12s %-8s\n", kSpecs[i].name, kSpecs[i].header);
        return 0;
    }
    if (ps->help) {
        fputs("Usage:\n ps [options]\n\n"
            "Which:\n"
            " -A, -e               all processes\n"
            " -a                   all with a terminal, except session leaders\n"
            " -d                   all except session leaders\n"
            "  a                   all with a terminal, also other users'\n"
            "  x                   those without a terminal too\n"
            "  T                   those on this terminal\n"
            "  r                   only running ones\n"
            " -N, --deselect       the others\n"
            " -p, p, --pid LIST    process numbers\n"
            " --ppid LIST          their parent's\n"
            " -C LIST              command names\n"
            " -u, U, --user LIST   effective user; -U, --User the real one\n"
            " -G, --Group LIST     real group; --group the effective one\n"
            " -s, --sid LIST       sessions\n"
            " -t, t, --tty LIST    terminals\n\n"
            "What:\n"
            " -f, -F, -l, -j       full, extra full, long, jobs\n"
            "  u, l, j, v, s       by user, long, jobs, memory, signals\n"
            " -o, o, --format LIST columns: NAME, NAME:WIDTH, NAME=HEADER\n"
            " -L, -T, H, -m, m     threads; with m, under their process\n"
            " -H, f, --forest      as a tree\n"
            "  e, c, n, S          environment, command name only, numbers for users,\n"
            "                      times with those of children that are gone\n"
            " k, --sort LIST       by [+|-]column, ...\n"
            " -w, w                wide; twice, unlimited; --cols N\n"
            "  h, --no-headers     no header\n", stdout);
        return 0;
    }
    if (!psMachine(ps)) {
        *no_proc = true;
        return 1;
    }
    ps->cell = malloc(PS_CELL_MAX);
    if (ps->cell == NULL || !psLayout(ps)) {
        fprintf(stderr, "error: %s\n", ps->error[0] != '\0' ? ps->error : "out of memory");
        return 1;
    }
    psWidth(ps);
    bool heading = false;
    for (int i = 0; i < ps->column_count; i++) {
        PsColumn *column = &ps->columns[i];
        if ((column->spec->flags & C_PIDW) && column->width < ps->pid_width && column->width == column->spec->width)
            column->width = ps->pid_width;
        heading |= column->header[0] != '\0';
    }
    if (!psCollect(ps)) {
        *no_proc = true;
        return 1;
    }
    size_t kept = 0;
    for (size_t i = 0; i < ps->count; i++) {
        PsProc *p = &ps->procs[i];
        if (psWanted(ps, p) == ps->negate || (ps->running && p->state != 'R' && p->state != 'D'))
            continue;
        ps->procs[kept++] = *p;
    }
    ps->count = kept;
    if (!psSortAll(ps) || (ps->forest && !psForest(ps))) {
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }
    if (heading && !ps->no_header) {
        if (bold)
            fputs("\033[1m", stdout);
        psLine(ps, NULL);
        if (bold)
            fputs("\033[0m", stdout);
    }
    for (size_t i = 0; i < ps->count; i++) {
        PsProc *p = &ps->procs[i];
        if (ps->threads_m)
            p->row = ROW_PROCESS;
        psLine(ps, p);
        if (ps->threads_m && ps->sort_count == 0)   /* (procps leaves them out of a sorted one) */
            psThreadLines(ps, p->pid);
    }
    return ps->count == 0;
}

int smallcluePsMain(int argc, char **argv, bool bold, bool *no_proc) {
    *no_proc = false;
    Ps *ps = calloc(1, sizeof(*ps));
    if (ps == NULL) {
        fprintf(stderr, "ps: out of memory\n");
        return 1;
    }
    int status = psRun(ps, argc, argv, bold, no_proc);
    while (ps->blocks != NULL) {
        struct Block *next = ps->blocks->next;
        free(ps->blocks);
        ps->blocks = next;
    }
    free(ps->procs);
    free(ps->cell);
    free(ps);
    return status;
}
