/*
 * paste: GNU coreutils 9 compatible. The lines of files side by side, or with -s each file's lines in one, with the
 * delimiters of -d in turn (\0 for none, \n, \t and the others), and -z.
 */

#include "paste_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>

#define PASTE_NONE (-1)

/* The next delimiter of the list. */
static void pastePut(const int *delims, size_t count, size_t at) {
    if (delims[at % count] != PASTE_NONE) putchar(delims[at % count]);
}

static bool pasteOneFile(FILE *in, const int *delims, size_t count, int end) {
    int c, last = end;
    size_t at = 0;
    bool any = false;
    while ((c = getc(in)) != EOF) {
        if (any && last == end) pastePut(delims, count, at++);
        if (c != end) putchar(c);
        last = c;
        any = true;
        if (c == end) continue;
    }
    putchar(end);
    return !ferror(in);
}

static const GnuLongOpt pasteLongs[] = {
    {"serial", GNU_NO_ARG, 's'}, {"delimiters", GNU_REQ_ARG, 'd'}, {"zero-terminated", GNU_NO_ARG, 'z'},
    {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

int smallcluePasteCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "paste", "d:sz", pasteLongs, sizeof(pasteLongs) / sizeof(pasteLongs[0]));
    bool serial = false;
    const char *list = "\t";
    int end = '\n', c, status = 0;
    int *delims = NULL;
    FILE **files = NULL;
    char q[1024];
    while ((c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 's': serial = true; break;
        case 'd': list = *g.arg ? g.arg : "\\0"; break;
        case 'z': end = '\0'; break;
        case 1:
            fputs("Usage: paste [OPTION]... [FILE]...\n"
                  "Write lines consisting of the sequentially corresponding lines from\n"
                  "each FILE, separated by TABs, to standard output.\n\n"
                  "With no FILE, or when FILE is -, read standard input.\n\n"
                  "  -d, --delimiters=LIST   reuse characters from LIST instead of TABs\n"
                  "  -s, --serial            paste one file at a time instead of in parallel\n"
                  "  -z, --zero-terminated   line delimiter is NUL, not newline\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
            goto done;
        case 2: puts("paste (SmallCLUE) 9.4"); goto done;
        default:
            fputs("Try 'paste --help' for more information.\n", stderr);
            status = 1;
            goto done;
        }
    }
    delims = gnuAlloc((strlen(list) + 1) * sizeof(*delims));
    size_t count = 0;
    for (const char *p = list; *p; p++) {
        int d = (unsigned char)*p;
        if (*p == '\\') {
            p++;
            if (!*p) {
                fprintf(stderr, "paste: delimiter list ends with an unescaped backslash: %s\n", list);
                status = 1;
                goto done;
            }
            switch (*p) {
            case '0': d = PASTE_NONE; break;
            case 'b': d = '\b'; break;
            case 'f': d = '\f'; break;
            case 'n': d = '\n'; break;
            case 'r': d = '\r'; break;
            case 't': d = '\t'; break;
            case 'v': d = '\v'; break;
            default: d = (unsigned char)*p;
            }
        }
        delims[count++] = d;
    }
    char dash[] = "-";
    char *alone[] = {dash};
    char **names = g.nops ? g.ops : alone;
    const int nfiles = g.nops ? g.nops : 1;

    if (serial) {
        for (int i = 0; i < nfiles; i++) {
            const bool is_stdin = !strcmp(names[i], "-");
            FILE *in = is_stdin ? stdin : smallclueAppOpenRead(names[i]);
            if (!in || !pasteOneFile(in, delims, count, end)) {
                fflush(stdout);
                fprintf(stderr, "paste: %s: %s\n", gnuQuoteMaybe(names[i], q, sizeof(q)), strerror(errno));
                status = 1;
            }
            if (is_stdin) clearerr(stdin);
            else if (in) fclose(in);
        }
        goto done;
    }

    files = gnuCalloc((size_t)nfiles, sizeof(*files));
    int open = 0;
    for (int i = 0; i < nfiles; i++) {
        files[i] = !strcmp(names[i], "-") ? stdin : smallclueAppOpenRead(names[i]);
        if (!files[i]) {
            fprintf(stderr, "paste: %s: %s\n", gnuQuoteMaybe(names[i], q, sizeof(q)), strerror(errno));
            status = 1;
            goto done;
        }
        open++;
    }
    while (open && !ferror(stdout)) {
        size_t owed = 0; /* delimiters of files that have ended, printed once another has a line */
        bool any = false;
        for (int i = 0; i < nfiles; i++) {
            c = files[i] ? getc(files[i]) : EOF;
            if (c != EOF) {
                for (; owed; owed--) pastePut(delims, count, (size_t)i - owed);
                any = true;
                for (; c != EOF && c != end; c = getc(files[i])) putchar(c);
            } else if (files[i]) {
                if (ferror(files[i])) {
                    fflush(stdout);
                fprintf(stderr, "paste: %s: %s\n", gnuQuoteMaybe(names[i], q, sizeof(q)), strerror(errno));
                    status = 1;
                }
                if (files[i] == stdin) clearerr(stdin);
                else fclose(files[i]);
                files[i] = NULL;
                open--;
            }
            if (i + 1 == nfiles) {
                if (any) {
                    for (; owed; owed--) pastePut(delims, count, (size_t)i - owed);
                    putchar(end);
                }
            } else if (any) {
                pastePut(delims, count, (size_t)i);
            } else {
                owed++;
            }
        }
    }
done:
    for (int i = 0; files && i < g.nops; i++) {
        if (files[i] && files[i] != stdin) fclose(files[i]);
    }
    free(files);
    free(delims);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("paste", errno);
        status = 1;
    }
    return status;
}
