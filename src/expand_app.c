/*
 * expand and unexpand: GNU coreutils 9 compatible. -t with one width, a list, and +N or /N as its last; -i, and -a and
 * --first-only; the old -N. Bytes are counted, as there.
 */

#include "expand_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <stdint.h>

typedef struct {
    const char *prog;
    uintmax_t *stops;
    size_t count, room;
    uintmax_t every, repeat, step; /* one width; /N after the list; +N after it */
} TabStops;

static bool tabsAdd(TabStops *t, const char *list) {
    char q[256];
    bool in_number = false, multiple = false, relative = false;
    uintmax_t n = 0;
    const char *start = list;
    for (const char *p = list;; p++) {
        if (*p == ',' || *p == ' ' || *p == '\t' || !*p) {
            if (in_number) {
                if (multiple || relative) {
                    uintmax_t *into = multiple ? &t->repeat : &t->step;
                    if (*into) {
                        fprintf(stderr, "%s: %s specifier only allowed with the last value\n", t->prog, multiple ? "'/'" : "'+'");
                        return false;
                    }
                    *into = n;
                } else {
                    if (t->count == t->room) t->stops = gnuGrow(t->stops, (t->room = t->room * 2 + 8) * sizeof(*t->stops));
                    t->stops[t->count++] = n;
                }
            }
            in_number = false;
            if (!*p) return true;
        } else if (*p == '/' || *p == '+') {
            if (in_number) {
                fprintf(stderr, "%s: %s specifier not at start of number: %s\n", t->prog, *p == '/' ? "'/'" : "'+'",
                        gnuQuoteLocale(p, q, sizeof(q)));
                return false;
            }
            multiple = *p == '/';
            relative = !multiple;
        } else if (isdigit((unsigned char)*p)) {
            if (!in_number) {
                n = 0;
                in_number = true;
                start = p;
            }
            if (n > (UINTMAX_MAX - 9) / 10) {
                size_t digits = strspn(start, "0123456789");
                char *number = gnuStrndup(start, digits);
                fprintf(stderr, "%s: tab stop is too large %s\n", t->prog, gnuQuoteLocale(number, q, sizeof(q)));
                free(number);
                return false;
            }
            n = n * 10 + (uintmax_t)(*p - '0');
        } else {
            fprintf(stderr, "%s: tab size contains invalid character(s): %s\n", t->prog, gnuQuoteLocale(p, q, sizeof(q)));
            return false;
        }
    }
}

static bool tabsFinish(TabStops *t) {
    uintmax_t before = 0;
    for (size_t i = 0; i < t->count; i++) {
        if (!t->stops[i]) {
            fprintf(stderr, "%s: tab size cannot be 0\n", t->prog);
            return false;
        }
        if (t->stops[i] <= before) {
            fprintf(stderr, "%s: tab sizes must be ascending\n", t->prog);
            return false;
        }
        before = t->stops[i];
    }
    if (t->step && t->repeat) {
        fprintf(stderr, "%s: '/' specifier is mutually exclusive with '+'\n", t->prog);
        return false;
    }
    if (!t->count) t->every = t->repeat ? t->repeat : t->step ? t->step : 8;
    else if (t->count == 1 && !t->repeat && !t->step) t->every = t->stops[0];
    return true;
}

static uintmax_t tabsNext(const TabStops *t, uintmax_t column, size_t *at, bool *past) {
    *past = false;
    if (t->every) return column + (t->every - column % t->every);
    for (; *at < t->count; ++*at) {
        if (column < t->stops[*at]) return t->stops[*at];
    }
    if (t->repeat) return column + (t->repeat - column % t->repeat);
    if (t->step) return column + (t->step - (column - t->stops[t->count - 1]) % t->step);
    *past = true;
    return 0;
}

typedef struct {
    const char *prog;
    char **names;
    int count, at;
    FILE *in;
    int status;
} TabInput;

/* The next byte of all the files, one after the other. */
static int tabsRead(TabInput *t) {
    for (;;) {
        if (t->in) {
            int c = getc(t->in);
            if (c != EOF) return c;
            if (ferror(t->in)) {
                fprintf(stderr, "%s: %s: %s\n", t->prog, t->names[t->at - 1], strerror(errno));
                t->status = 1;
            }
            if (strcmp(t->names[t->at - 1], "-")) fclose(t->in);
            else clearerr(t->in);
            t->in = NULL;
        }
        if (t->at == t->count) return EOF;
        const char *name = t->names[t->at++];
        t->in = !strcmp(name, "-") ? stdin : smallclueAppOpenRead(name);
        if (!t->in) {
            char q[256];
            fprintf(stderr, "%s: %s: %s\n", t->prog, gnuQuoteMaybe(name, q, sizeof(q)), strerror(errno));
            t->status = 1;
        }
    }
}

static void expandAll(TabInput *in, const TabStops *stops, bool initial) {
    int c;
    do {
        bool convert = true;
        uintmax_t column = 0;
        size_t at = 0;
        do {
            c = tabsRead(in);
            if (c == EOF) return;
            if (convert) {
                if (c == '\t') {
                    bool past;
                    uintmax_t next = tabsNext(stops, column, &at, &past);
                    if (past) next = column + 1;
                    while (++column < next) putchar(' ');
                    c = ' ';
                } else if (c == '\b') {
                    column -= !!column;
                    at -= !!at;
                } else {
                    column++;
                }
                convert = convert && (!initial || c == ' ' || c == '\t');
            }
            putchar(c);
        } while (c != '\n' && !ferror(stdout));
    } while (!ferror(stdout));
}

static void unexpandAll(TabInput *in, const TabStops *stops, bool everywhere) {
    GnuBuf waiting = {0}; /* blanks that may yet become a tab */
    int c = 0;
    while (c != EOF && !ferror(stdout)) {
        bool convert = true, one_before_stop = false, after_blank = true;
        uintmax_t column = 0, next = 0;
        size_t at = 0;
        waiting.n = 0;
        do {
            c = tabsRead(in);
            if (convert) {
                bool blank = c == ' ' || c == '\t';
                if (blank) {
                    bool past;
                    next = tabsNext(stops, column, &at, &past);
                    if (past) convert = false;
                    if (convert) {
                        if (c == '\t') {
                            column = next;
                            if (waiting.n) waiting.s[0] = '\t';
                        } else {
                            column++;
                            if (!(after_blank && column == next)) {
                                if (column == next) one_before_stop = true;
                                gnuBufPutc(&waiting, (char)c);
                                after_blank = true;
                                continue;
                            }
                            if (waiting.n) waiting.s[0] = '\t';
                            c = '\t';
                        }
                        waiting.n = one_before_stop && waiting.n ? 1 : 0;
                    }
                } else if (c == '\b') {
                    column -= !!column;
                    next = column;
                    at -= !!at;
                } else {
                    column++;
                }
                if (waiting.n) {
                    if (waiting.n > 1 && one_before_stop) waiting.s[0] = '\t';
                    fwrite(waiting.s, 1, waiting.n, stdout);
                    waiting.n = 0;
                    one_before_stop = false;
                }
                after_blank = blank;
                convert = convert && (everywhere || blank);
            }
            if (c != EOF) putchar(c);
        } while (c != EOF && c != '\n');
    }
    free(waiting.s);
}

static const GnuLongOpt expandLongs[] = {
    {"initial", GNU_NO_ARG, 'i'}, {"tabs", GNU_REQ_ARG, 't'}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};
static const GnuLongOpt unexpandLongs[] = {
    {"tabs", GNU_REQ_ARG, 't'}, {"all", GNU_NO_ARG, 'a'}, {"first-only", GNU_NO_ARG, 3},
    {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

static int tabsRun(const char *prog, bool back, int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, prog, back ? "at:0123456789," : "it:0123456789,", back ? unexpandLongs : expandLongs,
                  back ? sizeof(unexpandLongs) / sizeof(unexpandLongs[0]) : sizeof(expandLongs) / sizeof(expandLongs[0]));
    TabStops stops = {.prog = prog};
    GnuBuf old = {0};
    bool initial = false, all = false, first_only = false;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'i': initial = true; break;
        case 'a': all = true; break;
        case 3: first_only = true; break;
        case 't': status = !tabsAdd(&stops, g.arg); all = true; break;
        case 1:
            if (back) {
                fputs("Usage: unexpand [OPTION]... [FILE]...\n"
                      "Convert blanks in each FILE to tabs, writing to standard output.\n\n"
                      "With no FILE, or when FILE is -, read standard input.\n\n"
                      "  -a, --all        convert all blanks, instead of just initial blanks\n"
                      "      --first-only  convert only leading sequences of blanks (overrides -a)\n"
                      "  -t, --tabs=N     have tabs N characters apart instead of 8 (enables -a)\n", stdout);
            } else {
                fputs("Usage: expand [OPTION]... [FILE]...\n"
                      "Convert tabs in each FILE to spaces, writing to standard output.\n\n"
                      "With no FILE, or when FILE is -, read standard input.\n\n"
                      "  -i, --initial    do not convert tabs after non blanks\n"
                      "  -t, --tabs=N     have tabs N characters apart, not 8\n", stdout);
            }
            fputs("  -t, --tabs=LIST  use comma separated list of tab positions.\n"
                  "                     The last specified position can be prefixed with '/'\n"
                  "                     to specify a tab size to use after the last\n"
                  "                     explicitly specified tab stop.  Also a prefix of '+'\n"
                  "                     can be used to align remaining tab stops relative to\n"
                  "                     the last specified tab stop instead of the first column\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
            goto done;
        case 2: printf("%s (SmallCLUE) 9.4\n", prog); goto done;
        case '?':
            fprintf(stderr, "Try '%s --help' for more information.\n", prog);
            status = 1;
            break;
        default: gnuBufPutc(&old, (char)c); all = true;
        }
    }
    if (!status && old.n) status = !tabsAdd(&stops, old.s);
    if (!status) status = !tabsFinish(&stops);
    if (!status) {
        char dash[] = "-";
        char *alone[] = {dash};
        TabInput in = {.prog = prog, .names = g.nops ? g.ops : alone, .count = g.nops ? g.nops : 1};
        if (back) unexpandAll(&in, &stops, all && !first_only);
        else expandAll(&in, &stops, initial);
        status = in.status;
        if (in.in && in.in != stdin) fclose(in.in);
    }
done:
    free(old.s);
    free(stops.stops);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError(prog, errno);
        status = 1;
    }
    return status;
}

int smallclueExpandCommand(int argc, char **argv) {
    return tabsRun("expand", false, argc, argv);
}

int smallclueUnexpandCommand(int argc, char **argv) {
    return tabsRun("unexpand", true, argc, argv);
}
