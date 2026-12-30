/*
 * join: GNU coreutils 9 compatible. Joins the lines of two files that are sorted on a field: -1 -2 -j, -a -v, -e, -o
 * (and -o auto), -t, -i, -z, --header, and the check that the input is in order. Bytes are compared as they are, the
 * way sort does here.
 */

#include "join_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <strings.h>

typedef struct {
    const char *s;
    size_t n;
} JoinField;

typedef struct {
    char *text;
    size_t length, room;
    JoinField *fields;
    size_t count, fields_room;
} JoinLine;

typedef struct {
    JoinLine *lines;
    size_t count, room;
} JoinGroup;

typedef struct {
    int file; /* 0: the join field */
    size_t field;
} JoinOut;

typedef struct {
    FILE *in[2];
    const char *name[2];
    size_t key[2];
    uintmax_t line_number[2];
    JoinLine previous[2];
    bool has_previous[2], told[2];
    bool unpaired_seen, lone[2], pairs, ignore_case, check, no_check, auto_format, any_tab, whole_line, stop;
    int separator; /* -1: blanks */
    char end;
    const char *empty;
    JoinOut *out;
    size_t out_count;
    size_t auto_count[2];
} Join;

static const JoinLine kJoinNone;

static void joinSplit(const Join *j, JoinLine *line) {
    line->count = 0;
    const char *p = line->text, *end = line->text + line->length;
    if (!line->length) return;
    if (j->separator < 0 && !j->whole_line) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n')) p++;
        if (p == end) return;
    }
    for (;;) {
        const char *q = p;
        if (j->whole_line) q = end;
        else if (j->separator >= 0) while (q < end && (unsigned char)*q != j->separator) q++;
        else while (q < end && *q != ' ' && *q != '\t' && *q != '\n') q++;
        if (line->count == line->fields_room) {
            line->fields_room = line->fields_room ? line->fields_room * 2 : 8;
            line->fields = gnuGrow(line->fields, line->fields_room * sizeof(*line->fields));
        }
        line->fields[line->count++] = (JoinField){p, (size_t)(q - p)};
        if (q == end) return;
        p = q + 1;
        if (j->separator < 0) {
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\n')) p++;
            if (p == end) return;
        }
    }
}

static int joinCompare(const Join *j, const JoinLine *a, const JoinLine *b, int file_a, int file_b) {
    JoinField x = {"", 0}, y = {"", 0};
    bool has_x = j->key[file_a] < a->count, has_y = j->key[file_b] < b->count;
    if (has_x) x = a->fields[j->key[file_a]];
    if (has_y) y = b->fields[j->key[file_b]];
    if (!x.n) return y.n ? -1 : 0;
    if (!y.n) return 1;
    size_t shorter = x.n < y.n ? x.n : y.n;
    int difference = j->ignore_case ? 0 : memcmp(x.s, y.s, shorter);
    for (size_t i = 0; j->ignore_case && !difference && i < shorter; i++) {
        difference = toupper((unsigned char)x.s[i]) - toupper((unsigned char)y.s[i]);
    }
    return difference ? difference : x.n < y.n ? -1 : x.n > y.n;
}

/* The next line of FILE. `keep` holds what the check needs of the one before. */
static bool joinRead(Join *j, int file, JoinLine *line) {
    ssize_t n = getdelim(&line->text, &line->room, j->end, j->in[file]);
    if (n < 0) return false;
    if (n > 0 && line->text[n - 1] == j->end) n--;
    line->length = (size_t)n;
    joinSplit(j, line);
    j->line_number[file]++;
    if (j->no_check) return true;
    if (j->has_previous[file] && !j->told[file] && (j->check || j->unpaired_seen) &&
        joinCompare(j, &j->previous[file], line, file, file) > 0) {
        fflush(stdout);
        fprintf(stderr, "join: %s:%ju: is not sorted: %.*s\n", j->name[file], j->line_number[file], (int)n, line->text);
        j->told[file] = true;
        if (j->check) { /* Asked for, it is the end. */
            j->stop = true;
            return false;
        }
    }
    JoinLine *kept = &j->previous[file];
    if (kept->room < line->length + 1) {
        kept->room = line->length * 2 + 64;
        kept->text = gnuGrow(kept->text, kept->room);
    }
    memcpy(kept->text, line->text, line->length);
    kept->length = line->length;
    joinSplit(j, kept);
    j->has_previous[file] = true;
    return true;
}

/* One more line in the group. False at the end of the file. */
static bool joinTake(Join *j, int file, JoinGroup *group) {
    if (group->count == group->room) {
        size_t room = group->room ? group->room * 2 : 4;
        group->lines = gnuGrow(group->lines, room * sizeof(*group->lines));
        memset(group->lines + group->room, 0, (room - group->room) * sizeof(*group->lines));
        group->room = room;
    }
    if (!joinRead(j, file, &group->lines[group->count])) return false;
    group->count++;
    return true;
}

static void joinPutField(const Join *j, const JoinLine *line, size_t field) {
    if (field < line->count && line->fields[field].n) fwrite(line->fields[field].s, 1, line->fields[field].n, stdout);
    else if (j->empty) fputs(j->empty, stdout);
}

static void joinPutOthers(const Join *j, const JoinLine *line, int file, int separator) {
    size_t count = j->auto_format ? j->auto_count[file] : line->count;
    for (size_t i = 0; i < count; i++) {
        if (i == j->key[file]) continue;
        putchar(separator);
        joinPutField(j, line, i);
    }
}

static void joinPut(const Join *j, const JoinLine *a, const JoinLine *b) {
    const int separator = j->separator < 0 ? ' ' : j->separator;
    int key_file = a == &kJoinNone;
    const JoinLine *key_line = key_file ? b : a;
    if (j->out_count) {
        for (size_t i = 0; i < j->out_count; i++) {
            if (i) putchar(separator);
            if (!j->out[i].file) joinPutField(j, key_line, j->key[key_file]);
            else joinPutField(j, j->out[i].file == 1 ? a : b, j->out[i].field);
        }
    } else {
        joinPutField(j, key_line, j->key[key_file]);
        joinPutOthers(j, a, 0, separator);
        joinPutOthers(j, b, 1, separator);
    }
    putchar(j->end);
}

static void joinFiles(Join *j, bool header) {
    JoinGroup group[2] = {{0}};
    joinTake(j, 0, &group[0]);
    joinTake(j, 1, &group[1]);
    if (j->auto_format) {
        for (int f = 0; f < 2; f++) j->auto_count[f] = group[f].count ? group[f].lines[0].count : 0;
    }
    if (header && (group[0].count || group[1].count)) {
        joinPut(j, group[0].count ? &group[0].lines[0] : &kJoinNone, group[1].count ? &group[1].lines[0] : &kJoinNone);
        for (int f = 0; f < 2; f++) {
            j->has_previous[f] = false;
            if (group[f].count) {
                group[f].count = 0;
                joinTake(j, f, &group[f]);
            }
        }
    }
    while (group[0].count && group[1].count && !j->stop) {
        int difference = joinCompare(j, &group[0].lines[0], &group[1].lines[0], 0, 1);
        if (difference) {
            int f = difference > 0;
            if (j->lone[f]) joinPut(j, f ? &kJoinNone : &group[0].lines[0], f ? &group[1].lines[0] : &kJoinNone);
            group[f].count = 0;
            joinTake(j, f, &group[f]);
            j->unpaired_seen = true;
            continue;
        }
        bool ended[2];
        for (int f = 0; f < 2; f++) {
            do {
                ended[f] = !joinTake(j, f, &group[f]);
            } while (!ended[f] && !joinCompare(j, &group[f].lines[group[f].count - 1], &group[!f].lines[0], f, !f));
        }
        if (j->pairs && !j->stop) {
            for (size_t a = 0; a < group[0].count - !ended[0]; a++) {
                for (size_t b = 0; b < group[1].count - !ended[1]; b++) {
                    joinPut(j, &group[0].lines[a], &group[1].lines[b]);
                }
            }
        }
        for (int f = 0; f < 2; f++) {
            if (ended[f]) {
                group[f].count = 0;
            } else { /* The last one begins the next group. */
                JoinLine next = group[f].lines[group[f].count - 1];
                group[f].lines[group[f].count - 1] = group[f].lines[0];
                group[f].lines[0] = next;
                group[f].count = 1;
            }
        }
    }
    /* What is left of one of them has no partner, and shows whether it is in order. */
    const bool check_rest = !j->no_check && !(j->told[0] && j->told[1]);
    for (int f = 0; f < 2; f++) {
        if (!(j->lone[f] || check_rest) || !group[f].count || j->stop) continue;
        JoinLine *line = &group[f].lines[0];
        if (j->lone[f]) joinPut(j, f ? &kJoinNone : line, f ? line : &kJoinNone);
        if (group[!f].count || !f) j->unpaired_seen = j->unpaired_seen || group[!f].count;
        while (joinRead(j, f, line)) {
            if (j->lone[f]) joinPut(j, f ? &kJoinNone : line, f ? line : &kJoinNone);
            if (j->told[f] && !j->lone[f]) break;
        }
    }
    for (int f = 0; f < 2; f++) {
        for (size_t i = 0; i < group[f].room; i++) {
            free(group[f].lines[i].text);
            free(group[f].lines[i].fields);
        }
        free(group[f].lines);
        free(j->previous[f].text);
        free(j->previous[f].fields);
    }
}

static bool joinNumber(const char *text, size_t *out) {
    char *end;
    errno = 0;
    unsigned long long n = strtoull(text, &end, 10);
    if (!isdigit((unsigned char)*text) || *end || !n) {
        char q[256];
        fprintf(stderr, "join: invalid field number: %s\n", gnuQuoteLocale(text, q, sizeof(q)));
        return false;
    }
    *out = errno == ERANGE || n > SIZE_MAX ? SIZE_MAX - 1 : (size_t)n - 1;
    return true;
}

static bool joinSetKey(Join *j, bool *set, int file, const char *text) {
    size_t field;
    if (!joinNumber(text, &field)) return false;
    if (set[file] && j->key[file] != field) {
        fprintf(stderr, "join: incompatible join fields %zu, %zu\n", j->key[file] + 1, field + 1);
        return false;
    }
    j->key[file] = field;
    set[file] = true;
    return true;
}

static bool joinAddFormat(Join *j, const char *list) {
    char *copy = gnuStrdup(list), *save = NULL;
    bool ok = true;
    char q[256];
    for (char *spec = strtok_r(copy, ", \t", &save); ok && spec; spec = strtok_r(NULL, ", \t", &save)) {
        JoinOut out = {0, 0};
        if (spec[0] == '0') {
            if (spec[1]) {
                fprintf(stderr, "join: invalid field specifier: %s\n", gnuQuoteLocale(spec, q, sizeof(q)));
                ok = false;
            }
        } else if (spec[0] == '1' || spec[0] == '2') {
            if (spec[1] != '.') {
                fprintf(stderr, "join: invalid field specifier: %s\n", gnuQuoteLocale(spec, q, sizeof(q)));
                ok = false;
            } else {
                out.file = spec[0] - '0';
                ok = joinNumber(spec + 2, &out.field);
            }
        } else {
            fprintf(stderr, "join: invalid file number in field spec: %s\n", gnuQuoteLocale(spec, q, sizeof(q)));
            ok = false;
        }
        if (ok) {
            j->out = gnuGrow(j->out, (j->out_count + 1) * sizeof(*j->out));
            j->out[j->out_count++] = out;
        }
    }
    free(copy);
    return ok;
}

static const GnuLongOpt joinLongs[] = {
    {"ignore-case", GNU_NO_ARG, 'i'}, {"check-order", GNU_NO_ARG, 3}, {"nocheck-order", GNU_NO_ARG, 4},
    {"zero-terminated", GNU_NO_ARG, 'z'}, {"header", GNU_NO_ARG, 5}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

int smallclueJoinCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "join", "a:e:i1:2:j:o:t:v:z", joinLongs, sizeof(joinLongs) / sizeof(joinLongs[0]));
    Join j = {.pairs = true, .separator = -1, .end = '\n'};
    bool set[2] = {false, false}, header = false, usage = false;
    int c, status = 0;
    char q[256];
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'v': j.pairs = false; /* fall through */
        case 'a':
            if ((g.arg[0] != '1' && g.arg[0] != '2') || g.arg[1]) {
                fprintf(stderr, "join: invalid field number: %s\n", gnuQuoteLocale(g.arg, q, sizeof(q)));
                status = 1;
            } else {
                j.lone[g.arg[0] - '1'] = true;
            }
            break;
        case 'e':
            if (j.empty && strcmp(j.empty, g.arg)) {
                fputs("join: conflicting empty-field replacement strings\n", stderr);
                status = 1;
            }
            j.empty = g.arg;
            break;
        case 'i': j.ignore_case = true; break;
        case '1': case '2': status = !joinSetKey(&j, set, c - '1', g.arg); break;
        case 'j': status = !joinSetKey(&j, set, 0, g.arg) || !joinSetKey(&j, set, 1, g.arg); break;
        case 'o':
            if (!strcmp(g.arg, "auto")) j.auto_format = true;
            else status = !joinAddFormat(&j, g.arg);
            break;
        case 't': {
            int separator = (unsigned char)g.arg[0];
            j.whole_line = !g.arg[0];
            if (g.arg[0] && g.arg[1]) {
                if (!strcmp(g.arg, "\\0")) {
                    separator = 0;
                } else {
                    fprintf(stderr, "join: multi-character tab %s\n", gnuQuoteLocale(g.arg, q, sizeof(q)));
                    status = 1;
                }
            }
            if (!status && j.any_tab && j.separator != separator) {
                fputs("join: incompatible tabs\n", stderr);
                status = 1;
            }
            j.any_tab = true;
            j.separator = j.whole_line ? '\n' : separator;
            break;
        }
        case 'z': j.end = '\0'; break;
        case 3: j.check = true; j.no_check = false; break;
        case 4: j.check = false; j.no_check = true; break;
        case 5: header = true; break;
        case 1:
            fputs("Usage: join [OPTION]... FILE1 FILE2\n"
                  "For each pair of input lines with identical join fields, write a line to\n"
                  "standard output.  The default join field is the first, delimited by blanks.\n\n"
                  "When FILE1 or FILE2 (not both) is -, read standard input.\n\n"
                  "  -a FILENUM             also print unpairable lines from file FILENUM, where\n"
                  "                           FILENUM is 1 or 2, corresponding to FILE1 or FILE2\n"
                  "  -e STRING              replace missing (empty) input fields with STRING;\n"
                  "                           I.e., missing fields specified with '-12jo' options\n"
                  "  -i, --ignore-case      ignore differences in case when comparing fields\n"
                  "  -j FIELD               equivalent to '-1 FIELD -2 FIELD'\n"
                  "  -o FORMAT              obey FORMAT while constructing output line\n"
                  "  -t CHAR                use CHAR as input and output field separator\n"
                  "  -v FILENUM             like -a FILENUM, but suppress joined output lines\n"
                  "  -1 FIELD               join on this FIELD of file 1\n"
                  "  -2 FIELD               join on this FIELD of file 2\n"
                  "      --check-order      check that the input is correctly sorted, even\n"
                  "                           if all input lines are pairable\n"
                  "      --nocheck-order    do not check that the input is correctly sorted\n"
                  "      --header           treat the first line in each file as field headers,\n"
                  "                           print them without trying to pair them\n"
                  "  -z, --zero-terminated  line delimiter is NUL, not newline\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n\n"
                  "FORMAT is one or more comma or blank separated specifications, each being\n"
                  "'FILENUM.FIELD' or '0'.  If FORMAT is the keyword 'auto', then the first\n"
                  "line of each file determines the number of fields output for each line.\n"
                  "FILE1 and FILE2 must be sorted on the join fields (see sort -k).\n", stdout);
            goto done;
        case 2: puts("join (SmallCLUE) 9.4"); goto done;
        default: usage = true; status = 1;
        }
    }
    if (!status && g.nops != 2) {
        if (!g.nops) fputs("join: missing operand\n", stderr);
        else if (g.nops == 1) fprintf(stderr, "join: missing operand after %s\n", gnuQuoteLocale(g.ops[0], q, sizeof(q)));
        else fprintf(stderr, "join: extra operand %s\n", gnuQuote(g.ops[2], q, sizeof(q)));
        usage = true;
        status = 1;
    }
    if (usage) fputs("Try 'join --help' for more information.\n", stderr);
    if (!status && !strcmp(g.ops[0], "-") && !strcmp(g.ops[1], "-")) {
        fputs("join: both files cannot be standard input\n", stderr);
        status = 1;
    }
    for (int f = 0; !status && f < 2; f++) {
        j.name[f] = g.ops[f];
        j.in[f] = !strcmp(g.ops[f], "-") ? stdin : smallclueAppOpenRead(g.ops[f]);
        if (!j.in[f]) {
            fprintf(stderr, "join: %s: %s\n", gnuQuoteMaybe(g.ops[f], q, sizeof(q)), strerror(errno));
            status = 1;
        }
    }
    if (!status) {
        joinFiles(&j, header);
        for (int f = 0; f < 2; f++) {
            if (ferror(j.in[f])) {
                fprintf(stderr, "join: read error: %s\n", strerror(errno));
                status = 1;
            }
        }
        if (!status && (j.told[0] || j.told[1])) {
            fflush(stdout);
            if (!j.stop) fputs("join: input is not in sorted order\n", stderr);
            status = 1;
        }
    }
    for (int f = 0; f < 2; f++) {
        if (!j.in[f]) continue;
        if (strcmp(j.name[f], "-")) fclose(j.in[f]);
        else clearerr(stdin);
    }
done:
    free(j.out);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("join", errno);
        status = 1;
    }
    return status;
}
