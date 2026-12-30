/*
 * patch: applies unified diffs (diff -u, git diff) and plain ones (diff). GNU patch 2.7 compatible in how a file is found,
 * in looking for a hunk's place with an offset and with fuzz, in .rej and .orig files, in files made, removed, renamed and
 * made executable, and in what it says. Context diffs and ed scripts aren't read.
 */

#include "patch_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    const char *s;
    size_t n; /* with its newline, if it has one */
} PatchLine;

typedef struct {
    char *bytes;
    size_t length;
    PatchLine *lines;
    size_t count;
} PatchText;

typedef struct {
    char kind; /* ' ', '-' or '+' */
    PatchLine line;
} PatchEdit;

typedef struct {
    long old_at, new_at, old_count, new_count;
    PatchEdit *edits;
    size_t count, room;
    const char *remark; /* behind the second @@ */
    size_t remark_length;
} PatchHunk;

typedef struct {
    char *old_name, *new_name, *index_name; /* as written, NULL without one */
    PatchLine old_header, new_header;
    bool old_none, new_none, old_empty, new_empty, git, plain; /* empty: a hunk at line 0, so there may be no file */
    char *rename_from, *rename_to;
    int new_mode;
    size_t first_line, header_line;
    char *trouble; /* what is wrong with the text behind the last of the hunks */
    PatchHunk *hunks;
    size_t count, room;
} PatchSection;

typedef struct {
    bool reverse, dry, backup, batch, force, forward, quiet, verbose, loose, remove_empty, no_mismatch_backup;
    long strip, fuzz;
    const char *output, *rejects, *suffix, *target;
    int status;
    char *output_made; /* -o has been begun */
} Patch;

static void patchSay(const Patch *p, const char *format, ...) __attribute__((format(printf, 2, 3)));
static void patchSay(const Patch *p, const char *format, ...) {
    if (p->quiet) return;
    va_list args;
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
}

static void patchSplit(PatchText *t) {
    size_t room = 0;
    for (size_t at = 0; at < t->length;) {
        const char *end = memchr(t->bytes + at, '\n', t->length - at);
        size_t n = end ? (size_t)(end - (t->bytes + at)) + 1 : t->length - at;
        if (t->count == room) t->lines = gnuGrow(t->lines, (room = room * 2 + 64) * sizeof(*t->lines));
        t->lines[t->count++] = (PatchLine){t->bytes + at, n};
        at += n;
    }
}

static bool patchLoad(FILE *in, PatchText *t) {
    size_t room = 0, got;
    memset(t, 0, sizeof(*t));
    do {
        if (room - t->length < 32768) t->bytes = gnuGrow(t->bytes, room = room * 2 + 65536);
        t->length += got = fread(t->bytes + t->length, 1, room - t->length - 1, in);
    } while (got);
    if (ferror(in)) return false;
    t->bytes[t->length] = '\0';
    patchSplit(t);
    return true;
}

static void patchDrop(PatchText *t) {
    free(t->bytes);
    free(t->lines);
    memset(t, 0, sizeof(*t));
}

static bool patchStarts(const PatchLine *line, const char *with) {
    const size_t n = strlen(with);
    return line->n >= n && !memcmp(line->s, with, n);
}

/* The name in a header, up to a tab or, before a date, a blank. In quotes it can have anything. */
static char *patchName(const char *s, size_t n) {
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r')) n--;
    while (n && *s == ' ') s++, n--;
    GnuBuf name = {0};
    gnuBufPut(&name, "", 0);
    if (n && *s == '"') {
        for (size_t i = 1; i < n && s[i] != '"'; i++) {
            char c = s[i];
            if (c == '\\' && i + 1 < n) {
                c = s[++i];
                if (c >= '0' && c <= '3' && i + 2 < n) {
                    c = (char)((c - '0') * 64 + (s[i + 1] - '0') * 8 + (s[i + 2] - '0'));
                    i += 2;
                } else {
                    c = c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c == 'a' ? '\a' : c == 'b' ? '\b' : c == 'f' ? '\f' : c == 'v' ? '\v' : c;
                }
            }
            gnuBufPutc(&name, c);
        }
    } else {
        const char *tab = memchr(s, '\t', n);
        if (tab) n = (size_t)(tab - s);
        /* "name 2026-01-01 ..." has no tab in some programs' diffs. */
        for (size_t i = 1; !tab && i + 11 <= n; i++) {
            if (s[i] == ' ' && isdigit((unsigned char)s[i + 1]) && isdigit((unsigned char)s[i + 4]) && s[i + 5] == '-' && s[i + 8] == '-') n = i;
        }
        while (n && s[n - 1] == ' ') n--;
        gnuBufPut(&name, s, n);
    }
    return name.s ? name.s : gnuStrdup("");
}

/* The date that stands for "there is no such file": the first second of 1970, in any zone. */
static bool patchNoFile(const PatchLine *header, const char *name) {
    if (name && !strcmp(name, "/dev/null")) return true;
    const char *tab = memchr(header->s, '\t', header->n);
    if (!tab) return false;
    char date[64];
    size_t n = header->n - (size_t)(tab + 1 - header->s);
    if (n >= sizeof(date)) n = sizeof(date) - 1;
    memcpy(date, tab + 1, n);
    date[n] = '\0';
    int year, month, day, hour, minute, second, zone = 0;
    const char *space = strrchr(date, ' ');
    if (sscanf(date, "%d-%d-%d %d:%d:%d", &year, &month, &day, &hour, &minute, &second) != 6) return false;
    if (!space || (space[1] != '+' && space[1] != '-') || sscanf(space, " %d", &zone) != 1) { /* Without a zone it is ours. */
        struct tm tm = {.tm_year = year - 1900, .tm_mon = month - 1, .tm_mday = day, .tm_hour = hour, .tm_min = minute,
                        .tm_sec = second, .tm_isdst = -1};
        return mktime(&tm) == 0;
    }
    long at = (year == 1969 && month == 12 && day == 31 ? -86400L : year == 1970 && month == 1 && day == 1 ? 0L : 1000000L) +
              hour * 3600L + minute * 60L + second - (zone / 100 * 3600L + zone % 100 * 60L);
    return !at;
}

static void patchAddEdit(PatchHunk *h, char kind, PatchLine line) {
    if (h->count == h->room) h->edits = gnuGrow(h->edits, (h->room = h->room * 2 + 16) * sizeof(*h->edits));
    h->edits[h->count++] = (PatchEdit){kind, line};
}

static PatchHunk *patchAddHunk(PatchSection *s) {
    if (s->count == s->room) s->hunks = gnuGrow(s->hunks, (s->room = s->room * 2 + 4) * sizeof(*s->hunks));
    PatchHunk *h = &s->hunks[s->count++];
    memset(h, 0, sizeof(*h));
    return h;
}

static bool patchRange(const char **at, long *start, long *count) {
    char *end;
    if (!isdigit((unsigned char)**at)) return false;
    *start = strtol(*at, &end, 10);
    *count = 1;
    if (*end == ',') {
        if (!isdigit((unsigned char)end[1])) return false;
        *count = strtol(end + 1, &end, 10);
    }
    *at = end;
    return true;
}

/* "3,4c3", with the second numbers turned into counts. */
static bool patchPlainCommand(const PatchLine *line, PatchHunk *h, char *what) {
    const char *p = line->s;
    char *end;
    if (!isdigit((unsigned char)*p)) return false;
    long a = strtol(p, &end, 10), b = a, c, d;
    if (*end == ',') b = strtol(end + 1, &end, 10);
    *what = *end;
    if (*end != 'a' && *end != 'c' && *end != 'd') return false;
    p = end + 1;
    if (!isdigit((unsigned char)*p)) return false;
    c = d = strtol(p, &end, 10);
    if (*end == ',') d = strtol(end + 1, &end, 10);
    if (*end == '\r') end++;
    if (*end != '\n' && *end) return false;
    h->old_at = a;
    h->old_count = *what == 'a' ? 0 : b - a + 1;
    h->new_at = c;
    h->new_count = *what == 'd' ? 0 : d - c + 1;
    return true;
}

/* Told once the hunks in front of it have been, as they are read one by one there. */
static bool patchBroken(PatchSection *s, const char *format, ...) __attribute__((format(printf, 2, 3)));
static bool patchBroken(PatchSection *s, const char *format, ...) {
    va_list args;
    va_start(args, format);
    if (vasprintf(&s->trouble, format, args) < 0) (void)gnuAlloc(SIZE_MAX / 2);
    va_end(args);
    return true;
}

static void patchTrouble(Patch *p, const char *format, ...) __attribute__((format(printf, 2, 3)));
static void patchTrouble(Patch *p, const char *format, ...) {
    va_list args;
    fflush(stdout);
    fputs("patch: **** ", stderr);
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fputc('\n', stderr);
    p->status = 2;
}

/* The next diff in the text from line *at on. False at the end, or with the status 2 for one that is broken. */
static bool patchNext(Patch *p, PatchText *t, size_t *at, PatchSection *s) {
    memset(s, 0, sizeof(*s));
    s->first_line = *at;
    size_t i = *at;
    char what;
    PatchHunk probe = {0};
    bool found = false;
    for (; i < t->count && !found; i++) {
        PatchLine *line = &t->lines[i];
        if (patchStarts(line, "diff --git ")) {
            if (s->git && (s->rename_from || s->new_mode || s->old_none || s->new_none)) break; /* The one before has no hunks. */
            s->git = true;
            s->header_line = i;
        } else if (s->git && patchStarts(line, "rename from ")) {
            s->rename_from = patchName(line->s + 12, line->n - 12);
        } else if (s->git && patchStarts(line, "rename to ")) {
            s->rename_to = patchName(line->s + 10, line->n - 10);
        } else if (s->git && patchStarts(line, "new file mode ")) {
            s->new_mode = (int)strtol(line->s + 14, NULL, 8);
            s->old_none = true;
        } else if (s->git && patchStarts(line, "new mode ")) {
            s->new_mode = (int)strtol(line->s + 9, NULL, 8);
        } else if (s->git && patchStarts(line, "deleted file mode ")) {
            s->new_none = true;
        } else if (patchStarts(line, "Index: ")) {
            free(s->index_name);
            s->index_name = patchName(line->s + 7, line->n - 7);
        } else if (patchStarts(line, "--- ") && i + 2 < t->count && patchStarts(line + 1, "+++ ") && patchStarts(line + 2, "@@ -")) {
            s->old_header = line[0];
            s->new_header = line[1];
            s->header_line = i;
            s->old_name = patchName(line[0].s + 4, line[0].n - 4);
            s->new_name = patchName(line[1].s + 4, line[1].n - 4);
            s->old_none = s->old_none || patchNoFile(&line[0], s->old_name);
            s->new_none = s->new_none || patchNoFile(&line[1], s->new_name);
            i++;
            found = true;
        } else if (patchStarts(line, "*** ") && i + 2 < t->count && patchStarts(line + 1, "--- ") && patchStarts(line + 2, "***************")) {
            patchTrouble(p, "Context diffs aren't read here, line %zu: make a unified one with diff -u.", i + 1);
            return false;
        } else if (patchPlainCommand(line, &probe, &what) && i + 1 < t->count && (patchStarts(line + 1, "< ") || patchStarts(line + 1, "> "))) {
            s->plain = true;
            s->header_line = i--;
            found = true;
        }
    }
    if (!found && !(s->git && (s->rename_from || s->new_mode || s->old_none || s->new_none))) {
        *at = t->count;
        return false;
    }
    /* From DOS: the patch's own lines end in a CR that the file's may not have. */
    if (s->old_header.n > 1 && s->old_header.s[s->old_header.n - 2] == '\r') {
        patchSay(p, "(Stripping trailing CRs from patch; use --binary to disable.)\n");
        for (size_t k = i; k < t->count; k++) {
            PatchLine *line = &t->lines[k];
            if (line->n > 1 && line->s[line->n - 1] == '\n' && line->s[line->n - 2] == '\r') {
                ((char *)line->s)[line->n - 2] = '\n';
                line->n--;
            }
        }
    }
    while (found && i < t->count && s->plain) {
        PatchHunk h = {0};
        if (!patchPlainCommand(&t->lines[i], &h, &what)) break;
        i++;
        PatchHunk *into = patchAddHunk(s);
        *into = h;
        for (int side = 0; side < 2; side++) {
            const long lines = side ? h.new_count : h.old_count;
            if (side && what == 'c' && i < t->count && patchStarts(&t->lines[i], "---")) i++;
            for (long k = 0; k < lines; k++, i++) {
                if (i == t->count || !patchStarts(&t->lines[i], side ? "> " : "< ")) {
                    return patchBroken(s, "'%c' expected at line %zu of patch", side ? '>' : '<', i + 1);
                }
                PatchLine line = {t->lines[i].s + 2, t->lines[i].n - 2};
                if (k + 1 == lines && i + 1 < t->count && t->lines[i + 1].s[0] == '\\') {
                    line.n--;
                    i++;
                }
                patchAddEdit(into, side ? '+' : '-', line);
            }
        }
        if (!h.old_count) into->old_at++;
        if (!h.new_count) into->new_at++;
    }
    while (found && !s->plain && i < t->count && patchStarts(&t->lines[i], "@@ -")) {
        const char *q = t->lines[i].s + 4;
        PatchHunk h = {0};
        if (!patchRange(&q, &h.old_at, &h.old_count) || q[0] != ' ' || q[1] != '+' || (q += 2, !patchRange(&q, &h.new_at, &h.new_count)) ||
            strncmp(q, " @", 2)) {
            return patchBroken(s, "malformed patch at line %zu: %.*s", i + 1, (int)t->lines[i].n, t->lines[i].s);
        }
        q += q[2] == '@' ? 3 : 2;
        h.remark = q;
        h.remark_length = t->lines[i].n - (size_t)(q - t->lines[i].s);
        if (h.remark_length && h.remark[h.remark_length - 1] == '\n') h.remark_length--;
        i++;
        s->old_empty = s->old_empty || !(h.old_at + h.old_count);
        s->new_empty = s->new_empty || !(h.new_at + h.new_count);
        if (!h.old_count) h.old_at++; /* The line that it comes before. */
        if (!h.new_count) h.new_at++;
        PatchHunk *into = patchAddHunk(s);
        *into = h;
        for (long old = h.old_count, new = h.new_count; old > 0 || new > 0; i++) {
            if (i == t->count) {
                if (old == new && old < 3) { /* Blank lines at the end get lost in the mail. */
                    for (; old > 0; old--) patchAddEdit(into, ' ', (PatchLine){"\n", 1});
                    break;
                }
                return patchBroken(s, "unexpected end of file in patch");
            }
            PatchLine line = t->lines[i];
            char kind = line.s[0];
            if (kind == '\n' || kind == '\t') kind = ' '; /* A blank line, or its blank got lost. */
            else line.s++, line.n--;
            if ((kind != ' ' && kind != '-' && kind != '+') || (kind != '+' && old <= 0) || (kind != '-' && new <= 0)) {
                return patchBroken(s, "malformed patch at line %zu: %.*s", i + 1, (int)t->lines[i].n, t->lines[i].s);
            }
            if (i + 1 < t->count && t->lines[i + 1].s[0] == '\\') {
                if (line.n && line.s[line.n - 1] == '\n') line.n--;
                i++;
            }
            patchAddEdit(into, kind, line);
            old -= kind != '+';
            new -= kind != '-';
        }
    }
    *at = i;
    return true;
}

static void patchFreeSection(PatchSection *s) {
    for (size_t i = 0; i < s->count; i++) free(s->hunks[i].edits);
    free(s->hunks);
    free(s->old_name);
    free(s->new_name);
    free(s->index_name);
    free(s->rename_from);
    free(s->rename_to);
    free(s->trouble);
}

static void patchReverse(PatchSection *s) {
    char *name = s->old_name;
    s->old_name = s->new_name;
    s->new_name = name;
    PatchLine header = s->old_header;
    s->old_header = s->new_header;
    s->new_header = header;
    bool none = s->old_none;
    s->old_none = s->new_none;
    s->new_none = none;
    name = s->rename_from;
    s->rename_from = s->rename_to;
    s->rename_to = name;
    if (s->git) s->new_mode = 0;
    for (size_t i = 0; i < s->count; i++) {
        PatchHunk *h = &s->hunks[i];
        long n = h->old_at;
        h->old_at = h->new_at;
        h->new_at = n;
        n = h->old_count;
        h->old_count = h->new_count;
        h->new_count = n;
        PatchEdit *turned = gnuAlloc((h->count + 1) * sizeof(*turned));
        size_t out = 0;
        for (size_t k = 0; k < h->count;) {
            if (h->edits[k].kind == ' ') {
                turned[out++] = h->edits[k++];
                continue;
            }
            size_t end = k;
            while (end < h->count && h->edits[end].kind != ' ') end++;
            for (size_t m = k; m < end; m++) if (h->edits[m].kind == '+') turned[out++] = (PatchEdit){'-', h->edits[m].line};
            for (size_t m = k; m < end; m++) if (h->edits[m].kind == '-') turned[out++] = (PatchEdit){'+', h->edits[m].line};
            k = end;
        }
        free(h->edits);
        h->edits = turned;
        h->room = h->count + 1;
    }
}

static bool patchSame(const Patch *p, const PatchLine *a, const PatchLine *b) {
    if (!p->loose) return a->n == b->n && !memcmp(a->s, b->s, a->n);
    size_t i = 0, k = 0;
    for (;;) {
        bool blank_a = false, blank_b = false;
        while (i < a->n && isspace((unsigned char)a->s[i])) i++, blank_a = true;
        while (k < b->n && isspace((unsigned char)b->s[k])) k++, blank_b = true;
        if (i == a->n || k == b->n) return i == a->n && k == b->n;
        if (blank_a != blank_b || a->s[i++] != b->s[k++]) return false;
    }
}

/* Whether the hunk's old lines stand from line `where` on, without that many at either end. */
static bool patchFits(const Patch *p, const PatchText *t, const PatchHunk *h, long where, long before, long after) {
    long k = 0;
    for (size_t i = 0; i < h->count; i++) {
        if (h->edits[i].kind == '+') continue;
        if (k >= before && k < h->old_count - after) {
            long line = where + k;
            if (line < 1 || line > (long)t->count || !patchSame(p, &h->edits[i].line, &t->lines[line - 1])) return false;
        }
        k++;
    }
    return true;
}

/* The line the hunk goes to, 0 for none. `used` is the last line that an earlier hunk has settled. */
static long patchPlace(const Patch *p, const PatchText *t, const PatchHunk *h, long fuzz, long offset, long used) {
    long before = 0, after = 0;
    while (before < (long)h->count && h->edits[before].kind == ' ') before++;
    while (after < (long)h->count && h->edits[h->count - 1 - (size_t)after].kind == ' ') after++;
    const long most = before > after ? before : after, total = (long)t->count, lines = h->old_count;
    long front = fuzz + before - most, back = fuzz + after - most;
    const long guess = h->old_at + offset;
    if (!lines) return guess;
    const long last = total - (lines - (back > 0 ? back : 0)) + 1, first = used + 1;
    if (front < 0 && h->old_at <= 1) { /* It begins where the file does. */
        if (back < 0 && lines != total) return 0;
        return used <= before && 1 <= last && patchFits(p, t, h, 1, 0, back > 0 ? back : 0) ? 1 : 0;
    }
    if (front < 0) front = 0;
    if (back < 0) { /* It ends where the file does. */
        const long where = total - lines + 1;
        return where >= first && where >= 1 && patchFits(p, t, h, where, front, 0) ? where : 0;
    }
    const long lowest = first > 1 ? first : 1;
    for (long by = 0; guess + by <= last || guess - by >= lowest; by++) {
        if (guess + by <= last && guess + by >= lowest && patchFits(p, t, h, guess + by, front, back)) return guess + by;
        if (by && guess - by >= lowest && guess - by <= last && patchFits(p, t, h, guess - by, front, back)) return guess - by;
        if (!(by & 0xfff)) gnuKillPoint();
    }
    return 0;
}

/* What the person at the terminal says; "" without one. */
static char patchAsk(const char *question) {
    char answer[64] = "";
    fputs(question, stdout);
    fflush(stdout);
    FILE *terminal = fopen("/dev/tty", "r");
    if (!terminal || !isatty(fileno(terminal)) || !fgets(answer, sizeof(answer), terminal)) putchar('\n');
    if (terminal) fclose(terminal);
    return (char)tolower((unsigned char)answer[0]);
}

/* -pN takes N folders off; without -p only the last name counts. NULL if there are fewer. */
static char *patchStripped(const char *name, long strip) {
    if (!name || !*name) return NULL;
    if (strip < 0) {
        const char *slash = strrchr(name, '/');
        return gnuStrdup(slash ? slash + 1 : name);
    }
    for (; strip > 0; strip--) {
        name = strchr(name, '/');
        if (!name) return NULL;
        while (*name == '/') name++;
    }
    return *name ? gnuStrdup(name) : NULL;
}

static bool patchExists(const char *name) {
    struct stat st;
    return name && stat(name, &st) == 0 && S_ISREG(st.st_mode);
}

/* A name that leaves this folder is not taken from a patch. */
static bool patchSafe(const char *name) {
    if (*name == '/') return false;
    for (const char *p = name; p; p = strchr(p, '/')) {
        while (*p == '/') p++;
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || !p[2])) return false;
    }
    return true;
}

static size_t patchDepth(const char *name) {
    size_t n = 0;
    for (; *name; name++) n += *name == '/';
    return n;
}

/* The file that a diff is for: of its names the one that there is, the shortest first. */
static char *patchTarget(Patch *p, const PatchSection *s, bool makes, long strip, bool again) {
    const char *written[3] = {s->old_name, s->new_name, s->index_name};
    if (s->git && s->rename_from) written[0] = written[1] = NULL;
    char *best = NULL;
    for (int pass = 0; pass < 2 && !best; pass++) {
        for (int i = 0; i < 3; i++) {
            if (!written[i] || !strcmp(written[i], "/dev/null")) continue;
            char *name = patchStripped(written[i], strip);
            if (!name) continue;
            if (!patchSafe(name)) {
                if (!again && !pass && (!i || !written[i - 1] || strcmp(written[i], written[i - 1]))) {
                    patchSay(p, "Ignoring potentially dangerous file name %s\n", name);
                }
                free(name);
                continue;
            }
            /* One that isn't there will do only for a new file. */
            const bool there = patchExists(name);
            if (pass ? !makes : !there) {
                free(name);
                continue;
            }
            const char *base = best ? strrchr(best, '/') : NULL, *own = strrchr(name, '/');
            const size_t best_base = best ? strlen(base ? base + 1 : best) : 0, own_base = strlen(own ? own + 1 : name);
            if (!best || patchDepth(name) < patchDepth(best) ||
                (patchDepth(name) == patchDepth(best) && (own_base < best_base || (own_base == best_base && strlen(name) < strlen(best))))) {
                free(best);
                best = name;
            } else {
                free(name);
            }
        }
    }
    return best;
}

static bool patchMakeFolders(const char *name) {
    char *copy = gnuStrdup(name);
    bool ok = true;
    for (char *p = strchr(copy + 1, '/'); ok && p; p = strchr(p + 1, '/')) {
        *p = '\0';
        ok = mkdir(copy, 0777) == 0 || errno == EEXIST;
        *p = '/';
    }
    free(copy);
    return ok;
}

static bool patchCopy(const char *from, const char *to, mode_t mode) {
    FILE *in = fopen(from, "rb");
    int fd = in ? open(to, O_WRONLY | O_CREAT | O_TRUNC, mode & 0777) : -1;
    bool ok = fd >= 0;
    char buffer[32768];
    size_t n;
    while (ok && (n = fread(buffer, 1, sizeof(buffer), in)) > 0) ok = gnuWriteAll(fd, buffer, n);
    if (fd >= 0 && close(fd) != 0) ok = false;
    if (in) fclose(in);
    return ok;
}

static void patchPutRange(FILE *out, char sign, long at, long count) {
    fprintf(out, " %c%ld", sign, count ? at : at - 1);
    if (count != 1) fprintf(out, ",%ld", count);
}

static void patchPutHunk(FILE *out, const PatchHunk *h) {
    fputs("@@", out);
    patchPutRange(out, '-', h->old_at, h->old_count);
    patchPutRange(out, '+', h->new_at, h->new_count);
    fprintf(out, " @@%.*s\n", (int)h->remark_length, h->remark ? h->remark : "");
    for (size_t i = 0; i < h->count; i++) {
        const PatchLine *line = &h->edits[i].line;
        putc(h->edits[i].kind, out);
        fwrite(line->s, 1, line->n, out);
        if (!line->n || line->s[line->n - 1] != '\n') fputs("\n\\ No newline at end of file\n", out);
    }
}

static void patchFail(Patch *p, const char *what, const char *name) {
    char q[PATH_MAX];
    const int error = errno;
    fflush(stdout);
    fprintf(stderr, "patch: **** Can't %s file %s : %s\n", what, gnuQuoteMaybe(name, q, sizeof(q)), strerror(error));
    p->status = 2;
}

static void patchSection(Patch *p, PatchSection *s, const PatchText *text) {
    char q[PATH_MAX], q2[PATH_MAX];
    char *name = NULL;
    const bool makes = p->reverse ? s->new_none || s->new_empty : s->old_none || s->old_empty;
    bool skip = false;
    if (p->target) {
        name = gnuStrdup(p->target);
    } else if (s->rename_from) {
        name = patchStripped(p->reverse ? s->rename_to : s->rename_from, p->strip == -1 ? 0 : p->strip > 0 ? p->strip - 1 : 0);
        if (name && !patchSafe(name)) {
            free(name);
            name = NULL;
        }
    } else {
        name = patchTarget(p, s, makes, p->strip, false);
        /* git's names start with a/ and b/, and few remember -p1. */
        if (!name && p->strip == -1) name = patchTarget(p, s, makes, 0, true);
        if (!name && p->strip == -1) name = patchTarget(p, s, makes, 1, true);
    }
    if (p->reverse) patchReverse(s);
    if (!name || (!makes && !patchExists(name) && !p->target)) {
        free(name);
        name = NULL;
        patchSay(p, "can't find file to patch at input line %zu\n", s->header_line + (s->plain ? 1 : 3));
        patchSay(p, p->strip == -1 ? "Perhaps you should have used the -p or --strip option?\n"
                                   : "Perhaps you used the wrong -p or --strip option?\n");
        if (!p->quiet && s->header_line + 2 > s->first_line) {
            puts("The text leading up to this was:\n--------------------------");
            const size_t end = s->plain ? s->header_line : s->header_line + 2;
            for (size_t i = s->first_line; i < end && i < text->count; i++) printf("|%.*s", (int)text->lines[i].n, text->lines[i].s);
            puts("--------------------------");
        }
        if (!p->batch && !p->force) {
            /* Whoever is there can name it. */
            char answer[PATH_MAX] = "";
            fputs("File to patch: ", stdout);
            fflush(stdout);
            FILE *terminal = fopen("/dev/tty", "r");
            if (!terminal || !isatty(fileno(terminal)) || !fgets(answer, sizeof(answer), terminal)) putchar('\n');
            if (terminal) fclose(terminal);
            answer[strcspn(answer, "\n")] = '\0';
            if (*answer && patchExists(answer)) name = gnuStrdup(answer);
            else if (patchAsk("Skip this patch? [y] ") == 'n') p->status = 2;
        } else {
            patchSay(p, "No file to patch.  ");
        }
        if (!name) {
            patchSay(p, "Skipping patch.\n");
            patchSay(p, "%zu out of %zu hunk%s ignored\n", s->count, s->count, s->count == 1 ? "" : "s");
            if (p->status < 1) p->status = 1;
            return;
        }
    }

    PatchText in = {0};
    struct stat st = {.st_mode = 0666};
    const bool there = stat(name, &st) == 0;
    if (there && !S_ISREG(st.st_mode)) {
        patchSay(p, "File %s is not a regular file -- refusing to patch\n", gnuQuoteMaybe(name, q, sizeof(q)));
        p->status = 1;
        free(name);
        return;
    }
    if (there) {
        FILE *f = smallclueAppOpenRead(name);
        if (!f || !patchLoad(f, &in)) {
            patchFail(p, "open", name);
            if (f) fclose(f);
            free(name);
            patchDrop(&in);
            return;
        }
        fclose(f);
    }
    char *result = s->rename_to ? patchStripped(s->rename_to, p->strip > 0 ? p->strip - 1 : 0) : gnuStrdup(name);
    if (!result || (s->rename_to && !patchSafe(result))) {
        patchTrouble(p, "the name to rename to can't be used");
        free(result);
        patchDrop(&in);
        free(name);
        return;
    }
    patchSay(p, "%s file %s", p->dry ? "checking" : "patching", gnuQuoteMaybe(p->output ? p->output : result, q, sizeof(q)));
    if (p->output && strcmp(p->output, "-")) patchSay(p, " (read from %s)", gnuQuoteMaybe(name, q2, sizeof(q2)));
    else if (strcmp(result, name)) patchSay(p, " (renamed from %s)", gnuQuoteMaybe(name, q2, sizeof(q2)));
    patchSay(p, "\n");

    GnuBuf out = {0}, rejected = {0};
    gnuBufPut(&out, "", 0);
    long used = 0, offset = 0, new_offset = 0;
    size_t failed = 0;
    bool mismatch = false, reversed_here = false;
    char *reject_text = NULL;
    size_t reject_length = 0;
    FILE *rejects = NULL;
    for (size_t i = 0; i < s->count; i++) {
        PatchHunk *h = &s->hunks[i];
        long before = 0, after = 0, where = 0, fuzz = 0;
        while (before < (long)h->count && h->edits[before].kind == ' ') before++;
        while (after < (long)h->count && h->edits[h->count - 1 - (size_t)after].kind == ' ') after++;
        long most = before > after ? before : after;
        if (most > p->fuzz) most = p->fuzz;
        for (; !skip; fuzz++) {
            where = patchPlace(p, &in, h, fuzz, offset, used);
            /* A file to be made that is there already with something in it. */
            if (where && !i && !h->old_count && s->old_none && in.count) where = 0;
            if (where) break;
            if (!i && !p->force && !reversed_here && !fuzz) {
                patchReverse(s);
                const long back = patchPlace(p, &in, h, 0, offset, used);
                const bool other = back && (h->old_count || !in.count);
                if (!other) {
                    patchReverse(s);
                } else {
                    const char *kind = p->reverse ? "Unreversed" : "Reversed (or previously applied)";
                    patchSay(p, "%s patch detected!", kind);
                    if (p->forward) {
                        patchSay(p, "  Skipping patch.\n");
                        patchReverse(s);
                        skip = true;
                        break;
                    }
                    if (p->batch) {
                        patchSay(p, p->reverse ? "  Ignoring -R.\n" : "  Assuming -R.\n");
                        where = back;
                        reversed_here = true;
                        break;
                    }
                    if (patchAsk(p->reverse ? "  Ignore -R? [n] " : "  Assume -R? [n] ") == 'y') {
                        where = back;
                        reversed_here = true;
                        break;
                    }
                    patchReverse(s);
                    if (patchAsk("Apply anyway? [n] ") != 'y') {
                        patchSay(p, "Skipping patch.\n");
                        skip = true;
                        break;
                    }
                    reversed_here = true;
                }
            }
            if (fuzz >= most) break;
        }
        if (skip || !where) {
            if (!skip) {
                Patch blind = *p;
                blind.loose = true;
                const bool endings = h->old_count && in.count && patchPlace(&blind, &in, h, 0, offset, used) &&
                                     (in.lines[0].n > 1 && in.lines[0].s[in.lines[0].n - 2] == '\r') !=
                                         (h->edits[0].line.n > 1 && h->edits[0].line.s[h->edits[0].line.n - 2] == '\r');
                patchSay(p, "Hunk #%zu FAILED at %ld%s.\n", i + 1, h->old_at + offset, endings ? " (different line endings)" : "");
            }
            if (!rejects) {
                rejects = open_memstream(&reject_text, &reject_length);
                if (!rejects) (void)gnuAlloc(SIZE_MAX / 2);
                if (s->old_header.n && !s->plain) {
                    fwrite(s->old_header.s, 1, s->old_header.n, rejects);
                    fwrite(s->new_header.s, 1, s->new_header.n, rejects);
                } else {
                    fprintf(rejects, "--- %s\n+++ %s\n", name, result);
                }
            }
            /* Where it would have gone in the file as it is now. */
            PatchHunk moved = *h;
            moved.new_at += new_offset;
            patchPutHunk(rejects, p->reverse || reversed_here ? h : &moved);
            failed++;
            continue;
        }
        const long moved = where - h->old_at;
        offset = moved;
        if (moved || fuzz || p->verbose) {
            patchSay(p, "Hunk #%zu succeeded at %ld", i + 1, where + new_offset);
            if (fuzz) patchSay(p, " with fuzz %ld", fuzz);
            if (moved) patchSay(p, " (offset %ld line%s)", moved, moved == 1 ? "" : "s");
            patchSay(p, ".\n");
            mismatch = mismatch || moved || fuzz;
        }
        long line = where;
        for (long k = used + 1; k < line && k <= (long)in.count; k++) gnuBufPut(&out, in.lines[k - 1].s, in.lines[k - 1].n);
        for (size_t k = 0; k < h->count; k++) {
            const PatchEdit *e = &h->edits[k];
            if (e->kind == '+') {
                if (out.n && out.s[out.n - 1] != '\n') gnuBufPutc(&out, '\n');
                gnuBufPut(&out, e->line.s, e->line.n);
                continue;
            }
            /* The file's own line: with fuzz or -l it isn't the patch's. */
            if (e->kind == ' ' && line >= 1 && line <= (long)in.count) gnuBufPut(&out, in.lines[line - 1].s, in.lines[line - 1].n);
            line++;
        }
        if (line - 1 > used) used = line - 1;
        new_offset += h->new_count - h->old_count;
    }
    for (long k = used + 1; k <= (long)in.count; k++) gnuBufPut(&out, in.lines[k - 1].s, in.lines[k - 1].n);
    if (rejects) {
        fclose(rejects);
        gnuBufPut(&rejected, reject_text, reject_length);
        free(reject_text);
    }

    if (s->trouble) {
        patchTrouble(p, "%s", s->trouble);
        goto done;
    }
    const bool wants_removal = (s->new_none || (p->remove_empty && !out.n)) && !p->output;
    if (s->new_none && out.n && !p->output && !failed) {
        patchSay(p, "Not deleting file %s as content differs from patch\n", gnuQuoteMaybe(name, q, sizeof(q)));
        if (p->status < 1) p->status = 1;
    }
    const bool removes = wants_removal && !out.n;
    if (!p->dry && !skip) {
        const char *to = p->output ? p->output : result;
        const mode_t mode = s->new_mode ? (mode_t)(s->new_mode & 0777) : st.st_mode & 0777;
        /* Something has been changed, or there are other reasons to keep the old one. */
        if (there && !p->output && (p->backup || (mismatch && !p->no_mismatch_backup) || (failed && !p->no_mismatch_backup)) && failed <= s->count) {
            char *kept = gnuAlloc(strlen(name) + strlen(p->suffix) + 1);
            strcpy(kept, name);
            strcat(kept, p->suffix);
            if (!patchCopy(name, kept, st.st_mode)) patchFail(p, "create", kept);
            free(kept);
        }
        if (p->status > 1) {
        } else if (removes) {
            if (there && unlink(name) != 0) patchFail(p, "remove", name);
        } else if (p->output && !strcmp(p->output, "-")) {
            fwrite(out.s, 1, out.n, stdout);
        } else if (failed == s->count && s->count && there && !p->output) {
            /* As it was. */
        } else if (p->output) {
            FILE *f = fopen(to, p->output_made ? "ab" : "wb");
            if (!f || fwrite(out.s, 1, out.n, f) != out.n || fclose(f) != 0) patchFail(p, "create", to);
            p->output_made = (char *)to;
        } else {
            char *temporary = gnuAlloc(strlen(to) + 12);
            const char *slash = strrchr(to, '/');
            const size_t folder = slash ? (size_t)(slash + 1 - to) : 0;
            snprintf(temporary, strlen(to) + 12, "%.*spoXXXXXX", (int)folder, to);
            int fd = -1;
            if (!patchMakeFolders(to) || (fd = gnuTemp(temporary, 0, 6, GNU_TEMP_FILE)) < 0) {
                patchFail(p, "create", to);
            } else {
                mode_t mask = 0;
                if (!there) {
                    mask = umask(0);
                    umask(mask);
                }
                bool ok = gnuWriteAll(fd, out.s, out.n);
                if (ok) (void)fchmod(fd, mode & ~mask);
                if (there) (void)fchown(fd, st.st_uid, st.st_gid);
                if (close(fd) != 0) ok = false;
                if (!ok || rename(temporary, to) != 0) {
                    patchFail(p, "create", to);
                    unlink(temporary);
                } else if (strcmp(to, name) && there) {
                    unlink(name);
                }
            }
            free(temporary);
        }
    }
    if (failed) {
        if (p->status < 1) p->status = 1;
        patchSay(p, "%zu out of %zu hunk%s %s", failed, s->count, s->count == 1 ? "" : "s", skip ? "ignored" : "FAILED");
        if (!p->dry && !(p->rejects && !strcmp(p->rejects, "-"))) {
            char *to = p->rejects ? gnuStrdup(p->rejects) : gnuAlloc(strlen(p->output ? p->output : result) + 5);
            if (!p->rejects) {
                strcpy(to, p->output ? p->output : result);
                strcat(to, ".rej");
            }
            patchSay(p, " -- saving rejects to file %s", gnuQuoteMaybe(to, q, sizeof(q)));
            FILE *f = fopen(to, "wb");
            if (!f || fwrite(rejected.s, 1, rejected.n, f) != rejected.n || fclose(f) != 0) {
                patchSay(p, "\n");
                patchFail(p, "create", to);
            }
            free(to);
        }
        patchSay(p, "\n");
    }
done:
    free(out.s);
    free(rejected.s);
    free(result);
    free(name);
    patchDrop(&in);
}

static const GnuLongOpt patchLongs[] = {
    {"backup", GNU_NO_ARG, 'b'}, {"batch", GNU_NO_ARG, 't'}, {"binary", GNU_NO_ARG, 5}, {"directory", GNU_REQ_ARG, 'd'},
    {"dry-run", GNU_NO_ARG, 3}, {"force", GNU_NO_ARG, 'f'}, {"forward", GNU_NO_ARG, 'N'}, {"fuzz", GNU_REQ_ARG, 'F'},
    {"help", GNU_NO_ARG, 1}, {"ignore-whitespace", GNU_NO_ARG, 'l'}, {"input", GNU_REQ_ARG, 'i'},
    {"no-backup-if-mismatch", GNU_NO_ARG, 6}, {"backup-if-mismatch", GNU_NO_ARG, 7}, {"normal", GNU_NO_ARG, 'n'}, {"output", GNU_REQ_ARG, 'o'},
    {"quiet", GNU_NO_ARG, 's'}, {"reject-file", GNU_REQ_ARG, 'r'}, {"remove-empty-files", GNU_NO_ARG, 'E'},
    {"reverse", GNU_NO_ARG, 'R'}, {"silent", GNU_NO_ARG, 's'}, {"strip", GNU_REQ_ARG, 'p'}, {"suffix", GNU_REQ_ARG, 'z'},
    {"unified", GNU_NO_ARG, 'u'}, {"verbose", GNU_NO_ARG, 4}, {"version", GNU_NO_ARG, 'v'},
};

int smallcluePatchCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "patch", "bd:EfF:i:lnNo:p:r:Rstuvz:", patchLongs, sizeof(patchLongs) / sizeof(patchLongs[0]));
    Patch p = {.strip = -1, .fuzz = 2, .suffix = ".orig"};
    const char *input = NULL, *folder = NULL;
    PatchText text = {0};
    int c;
    while ((c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'b': p.backup = true; break;
        case 'd': folder = g.arg; break;
        case 'E': p.remove_empty = true; break;
        case 'f': p.force = true; break;
        case 'i': input = g.arg; break;
        case 'l': p.loose = true; break;
        case 'n': case 'u': case 5: break;
        case 'N': p.forward = true; break;
        case 'o': p.output = g.arg; break;
        case 'F': case 'p': {
            char *end;
            long n = strtol(g.arg, &end, 10);
            if (!isdigit((unsigned char)*g.arg) || *end) {
                patchTrouble(&p, "%s %s is not a number", c == 'p' ? "strip count" : "fuzz factor", g.arg);
                goto done;
            }
            if (c == 'p') p.strip = n;
            else p.fuzz = n;
            break;
        }
        case 'r': p.rejects = g.arg; break;
        case 'R': p.reverse = true; break;
        case 's': p.quiet = true; break;
        case 't': p.batch = true; break;
        case 'z': p.suffix = g.arg; break;
        case 3: p.dry = true; break;
        case 4: p.verbose = true; break;
        case 6: p.no_mismatch_backup = true; break;
        case 7: p.no_mismatch_backup = false; break;
        case 'v': puts("patch (SmallCLUE) 2.7"); goto done;
        case 1:
            fputs("Usage: patch [OPTION]... [ORIGFILE [PATCHFILE]]\n\n"
                  "Input options:\n\n"
                  "  -p NUM  --strip=NUM  Strip NUM leading components from file names.\n"
                  "  -F LINES  --fuzz LINES  Set the fuzz factor to LINES for inexact matching.\n"
                  "  -l  --ignore-whitespace  Ignore white space changes between patch and input.\n"
                  "  -u  --unified  Interpret the patch as a unified difference (it is recognized).\n"
                  "  -n  --normal  Interpret the patch as a normal difference (it is recognized).\n"
                  "  -N  --forward  Ignore patches that appear to be reversed or already applied.\n"
                  "  -R  --reverse  Assume patches were created with old and new files swapped.\n"
                  "  -i PATCHFILE  --input=PATCHFILE  Read patch from PATCHFILE instead of stdin.\n\n"
                  "Output options:\n\n"
                  "  -o FILE  --output=FILE  Output patched files to FILE.\n"
                  "  -r FILE  --reject-file=FILE  Output rejects to FILE.\n"
                  "  -E  --remove-empty-files  Remove output files that are empty after patching.\n"
                  "  -b  --backup  Back up the original contents of each file.\n"
                  "  -z SUFFIX  --suffix=SUFFIX  Append SUFFIX to backup file names.\n"
                  "  --no-backup-if-mismatch  Back up mismatches only if otherwise requested.\n\n"
                  "Miscellaneous options:\n\n"
                  "  -t  --batch  Ask no questions; skip bad-Prereq patches; assume reversed.\n"
                  "  -f  --force  Like -t, but ignore bad-Prereq patches, and assume unreversed.\n"
                  "  -s  --quiet  --silent  Work silently unless an error occurs.\n"
                  "  --verbose  Output extra information about the work being done.\n"
                  "  --dry-run  Do not actually change any files; just print what would happen.\n"
                  "  -d DIR  --directory=DIR  Change the working directory to DIR first.\n"
                  "  -v  --version  Output version info.\n"
                  "  --help  Output this help.\n", stdout);
            goto done;
        default:
            fputs("patch: Try 'patch --help' for more information.\n", stderr);
            p.status = 2;
            goto done;
        }
    }
    if (g.nops > 2) {
        fprintf(stderr, "patch: %s: extra operand\npatch: Try 'patch --help' for more information.\n", g.ops[2]);
        p.status = 2;
        goto done;
    }
    if (g.nops > 0) p.target = g.ops[0];
    if (g.nops > 1) input = g.ops[1];
    if (folder && chdir(folder) != 0) {
        patchTrouble(&p, "Can't change to directory %s : %s", folder, strerror(errno));
        goto done;
    }
    FILE *in = !input || !strcmp(input, "-") ? stdin : smallclueAppOpenRead(input);
    if (!in) {
        patchTrouble(&p, "Can't open patch file %s : %s", input, strerror(errno));
        goto done;
    }
    const bool loaded = patchLoad(in, &text);
    if (!loaded) patchTrouble(&p, "read error : %s", strerror(errno));
    if (in == stdin) clearerr(stdin);
    else fclose(in);
    size_t at = 0, sections = 0;
    PatchSection s;
    while (loaded && p.status < 2 && at < text.count) {
        const bool more = patchNext(&p, &text, &at, &s);
        if (more) {
            sections++;
            patchSection(&p, &s, &text);
        }
        patchFreeSection(&s);
        if (!more) break;
    }
    if (loaded && !sections && p.status < 2 && text.length) patchTrouble(&p, "Only garbage was found in the patch input.");
done:
    patchDrop(&text);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && p.status == 0) {
        gnuWriteError("patch", errno);
        p.status = 2;
    }
    return p.status;
}
