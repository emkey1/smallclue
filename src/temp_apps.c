/*
 * mktemp, truncate and sync: GNU coreutils 9 compatible.
 */

#include "temp_apps.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_size.h"
#include "gnu_util.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static const GnuLongOpt mktempLongs[] = {
    {"directory", GNU_NO_ARG, 'd'}, {"quiet", GNU_NO_ARG, 'q'}, {"dry-run", GNU_NO_ARG, 'u'}, {"suffix", GNU_REQ_ARG, 3},
    {"tmpdir", GNU_OPT_ARG, 'p'}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

int smallclueMktempCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "mktemp", "dqtuVp:", mktempLongs, sizeof(mktempLongs) / sizeof(mktempLongs[0]));
    bool folder = false, quiet = false, dry = false, in_folder = false, old_t = false;
    const char *suffix = NULL, *where = NULL;
    char q[512];
    char *path = NULL;
    int c, status = 0;
    while ((c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'd': folder = true; break;
        case 'q': quiet = true; break;
        case 'u': dry = true; break;
        case 't': in_folder = old_t = true; break;
        case 'p': in_folder = true; where = g.arg; break;
        case 3: suffix = g.arg; break;
        case 1:
            fputs("Usage: mktemp [OPTION]... [TEMPLATE]\n"
                  "Create a temporary file or directory, safely, and print its name.\n"
                  "TEMPLATE must contain at least 3 consecutive 'X's in last component.\n"
                  "If TEMPLATE is not specified, use tmp.XXXXXXXXXX, and --tmpdir is implied.\n"
                  "Files are created u+rw, and directories u+rwx, minus umask restrictions.\n\n"
                  "  -d, --directory     create a directory, not a file\n"
                  "  -u, --dry-run       do not create anything; merely print a name (unsafe)\n"
                  "  -q, --quiet         suppress diagnostics about file/dir-creation failure\n"
                  "      --suffix=SUFF   append SUFF to TEMPLATE; SUFF must not contain a slash.\n"
                  "                        This option is implied if TEMPLATE does not end in X\n"
                  "  -p DIR, --tmpdir[=DIR]  interpret TEMPLATE relative to DIR; if DIR is not\n"
                  "                        specified, use $TMPDIR if set, else /tmp.  With\n"
                  "                        this option, TEMPLATE must not be an absolute name;\n"
                  "                        unlike with -t, TEMPLATE may contain slashes, but\n"
                  "                        mktemp creates only the final component\n"
                  "  -t                  interpret TEMPLATE as a single file name component,\n"
                  "                        relative to a directory: $TMPDIR, if set; else the\n"
                  "                        directory specified via -p; else /tmp [deprecated]\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
            goto done;
        case 2: case 'V': puts("mktemp (SmallCLUE) 9.4"); goto done;
        default: status = 1;
        }
        if (status) break;
    }
    if (!status && g.nops > 1) {
        fputs("mktemp: too many templates\n", stderr);
        status = 1;
    }
    if (status) {
        fputs("Try 'mktemp --help' for more information.\n", stderr);
        goto done;
    }
    const char *template = g.nops ? g.ops[0] : "tmp.XXXXXXXXXX";
    if (!g.nops) in_folder = true;
    const size_t length = strlen(template);
    if (suffix && (!length || template[length - 1] != 'X')) {
        fprintf(stderr, "mktemp: with --suffix, template %s must end in X\n", gnuQuoteLocale(template, q, sizeof(q)));
        status = 1;
        goto done;
    }
    size_t tail = 0;
    if (!suffix) {
        const char *last = strrchr(template, 'X');
        suffix = last ? last + 1 : template + length;
        tail = strlen(suffix);
    }
    if (strchr(suffix, '/')) {
        fprintf(stderr, "mktemp: invalid suffix %s, contains directory separator\n", gnuQuoteLocale(suffix, q, sizeof(q)));
        status = 1;
        goto done;
    }
    size_t marks = 0;
    while (marks < length - tail && template[length - tail - marks - 1] == 'X') marks++;
    if (marks < 3) {
        fprintf(stderr, "mktemp: too few X's in template %s\n", gnuQuoteLocale(template, q, sizeof(q)));
        status = 1;
        goto done;
    }
    GnuBuf name = {0};
    if (in_folder) {
        const char *set = getenv("TMPDIR");
        const char *in = where && *where ? where : set && *set ? set : "/tmp";
        if (old_t) {
            if (set && *set) in = set;
            if (strchr(template, '/')) {
                fprintf(stderr, "mktemp: invalid template, %s, contains directory separator\n", gnuQuoteLocale(template, q, sizeof(q)));
                status = 1;
                goto done;
            }
        } else if (*template == '/') {
            fprintf(stderr, "mktemp: invalid template, %s; with --tmpdir, it may not be absolute\n", gnuQuoteLocale(template, q, sizeof(q)));
            status = 1;
            goto done;
        }
        path = gnuPathJoin(in, template);
        gnuBufPut(&name, path, strlen(path));
        free(path);
    } else {
        gnuBufPut(&name, template, length);
    }
    if (!tail) gnuBufPut(&name, suffix, strlen(suffix));
    path = name.s;
    char *shown = gnuStrdup(path);
    int fd = gnuTemp(path, strlen(suffix), marks, dry ? GNU_TEMP_NAME : folder ? GNU_TEMP_FOLDER : GNU_TEMP_FILE);
    if (fd < 0) {
        if (!quiet) {
            fprintf(stderr, "mktemp: failed to create %s via template %s: %s\n", folder ? "directory" : "file",
                    gnuQuoteLocale(shown, q, sizeof(q)), strerror(errno));
        }
        status = 1;
    } else {
        if (!dry && !folder) close(fd);
        puts(path);
        if (fflush(stdout) != 0 && !dry) { /* Nobody knows its name. */
            if (folder) rmdir(path);
            else unlink(path);
        }
    }
    free(shown);
done:
    free(path);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("mktemp", errno);
        status = 1;
    }
    return status;
}

static const GnuLongOpt truncateLongs[] = {
    {"no-create", GNU_NO_ARG, 'c'}, {"io-blocks", GNU_NO_ARG, 'o'}, {"reference", GNU_REQ_ARG, 'r'}, {"size", GNU_REQ_ARG, 's'},
    {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

int smallclueTruncateCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "truncate", "cor:s:", truncateLongs, sizeof(truncateLongs) / sizeof(truncateLongs[0]));
    bool no_create = false, blocks = false, has_size = false;
    const char *reference = NULL;
    char how = '=', q[512];
    uintmax_t size = 0;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'c': no_create = true; break;
        case 'o': blocks = true; break;
        case 'r': reference = g.arg; break;
        case 's': {
            const char *p = g.arg + strspn(g.arg, " \t\n\v\f\r");
            how = '=';
            if (*p && strchr("<>/%", *p)) how = *p++;
            p += strspn(p, " \t\n\v\f\r");
            if (*p == '+' || *p == '-') {
                if (how != '=') {
                    fputs("truncate: multiple relative modifiers specified\nTry 'truncate --help' for more information.\n", stderr);
                    status = 1;
                    break;
                }
                how = *p++;
            }
            int rc = isdigit((unsigned char)*p) || (*p && strchr("bkKmMGTPEZYRQ", *p)) ? gnuParseSize(p, &size) : 1;
            if (!rc && size > INT64_MAX) rc = 2;
            if (rc) {
                fprintf(stderr, "truncate: Invalid number: %s%s\n", gnuQuoteLocale(p, q, sizeof(q)),
                        rc == 2 ? ": Value too large for defined data type" : "");
                status = 1;
            } else if ((how == '/' || how == '%') && !size) {
                fputs("truncate: division by zero\n", stderr);
                status = 1;
            }
            has_size = true;
            break;
        }
        case 1:
            fputs("Usage: truncate OPTION... FILE...\n"
                  "Shrink or extend the size of each FILE to the specified size\n\n"
                  "A FILE argument that does not exist is created.\n\n"
                  "If a FILE is larger than the specified size, the extra data is lost.\n"
                  "If a FILE is shorter, it is extended and the sparse extended part (hole)\n"
                  "reads as zero bytes.\n\n"
                  "  -c, --no-create        do not create any files\n"
                  "  -o, --io-blocks        treat SIZE as number of IO blocks instead of bytes\n"
                  "  -r, --reference=RFILE  base size on RFILE\n"
                  "  -s, --size=SIZE        set or adjust the file size by SIZE bytes\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n\n"
                  "The SIZE argument is an integer and optional unit (example: 10K is 10*1024).\n"
                  "Units are K,M,G,T,P,E,Z,Y,R,Q (powers of 1024) or KB,MB,... (powers of 1000).\n\n"
                  "SIZE may also be prefixed by one of the following modifying characters:\n"
                  "'+' extend by, '-' reduce by, '<' at most, '>' at least,\n"
                  "'/' round down to multiple of, '%' round up to multiple of.\n", stdout);
            goto done;
        case 2: puts("truncate (SmallCLUE) 9.4"); goto done;
        default:
            fputs("Try 'truncate --help' for more information.\n", stderr);
            status = 1;
        }
    }
    if (status) goto done;
    const char *wrong = NULL;
    if (!reference && !has_size) wrong = gnuUtf8Locale() ? "you must specify either ‘--size’ or ‘--reference’" : "you must specify either '--size' or '--reference'";
    else if (reference && has_size && how == '=') wrong = gnuUtf8Locale() ? "you must specify a relative ‘--size’ with ‘--reference’" : "you must specify a relative '--size' with '--reference'";
    else if (blocks && !has_size) wrong = gnuUtf8Locale() ? "‘--io-blocks’ was specified but ‘--size’ was not" : "'--io-blocks' was specified but '--size' was not";
    else if (!g.nops) wrong = "missing file operand";
    if (wrong) {
        fprintf(stderr, "truncate: %s\nTry 'truncate --help' for more information.\n", wrong);
        status = 1;
        goto done;
    }
    struct stat st;
    intmax_t base = -1;
    if (reference) {
        if (stat(reference, &st) != 0) {
            fprintf(stderr, "truncate: cannot stat %s: %s\n", gnuQuote(reference, q, sizeof(q)), strerror(errno));
            status = 1;
            goto done;
        }
        base = (intmax_t)st.st_size;
    }
    for (int i = 0; i < g.nops; i++) {
        const char *name = g.ops[i];
        int fd = open(name, O_WRONLY | O_NONBLOCK | (no_create ? 0 : O_CREAT), 0666);
        if (fd < 0) {
            if (no_create && errno == ENOENT) continue;
            fprintf(stderr, "truncate: cannot open %s for writing: %s\n", gnuQuote(name, q, sizeof(q)), strerror(errno));
            status = 1;
            continue;
        }
        if (fstat(fd, &st) != 0) {
            fprintf(stderr, "truncate: cannot fstat %s: %s\n", gnuQuote(name, q, sizeof(q)), strerror(errno));
            status = 1;
            close(fd);
            continue;
        }
        const intmax_t by = (intmax_t)size * (blocks && st.st_blksize > 0 ? (intmax_t)st.st_blksize : 1);
        const intmax_t now = base >= 0 ? base : (intmax_t)st.st_size;
        intmax_t to = by;
        if (!has_size) to = base;
        else if (how == '+') to = now > INT64_MAX - by ? -1 : now + by;
        else if (how == '-') to = now > by ? now - by : 0;
        else if (how == '<') to = now < by ? now : by;
        else if (how == '>') to = now > by ? now : by;
        else if (how == '/') to = now / by * by;
        else if (how == '%') to = (now + by - 1) / by * by;
        if (to < 0) {
            fprintf(stderr, "truncate: overflow extending size of file %s\n", gnuQuote(name, q, sizeof(q)));
            status = 1;
        } else if (ftruncate(fd, (off_t)to) != 0) {
            fprintf(stderr, "truncate: failed to truncate %s at %jd bytes: %s\n", gnuQuote(name, q, sizeof(q)), to, strerror(errno));
            status = 1;
        }
        close(fd);
    }
done:
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("truncate", errno);
        status = 1;
    }
    return status;
}

static const GnuLongOpt syncLongs[] = {
    {"data", GNU_NO_ARG, 'd'}, {"file-system", GNU_NO_ARG, 'f'}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

int smallclueSyncCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "sync", "df", syncLongs, sizeof(syncLongs) / sizeof(syncLongs[0]));
    bool data = false, system = false;
    char q[512];
    int c, status = 0;
    while ((c = gnuGetopt(&g)) != -1) {
        if (c == 'd') data = true;
        else if (c == 'f') system = true;
        else {
            if (c == 1) {
                fputs("Usage: sync [OPTION] [FILE]...\n"
                      "Synchronize cached writes to persistent storage\n\n"
                      "If one or more files are specified, sync only them,\n"
                      "or their containing file systems.\n\n"
                      "  -d, --data             sync only file data, no unneeded metadata\n"
                      "  -f, --file-system      sync the file systems that contain the files\n"
                      "      --help        display this help and exit\n"
                      "      --version     output version information and exit\n", stdout);
            } else if (c == 2) {
                puts("sync (SmallCLUE) 9.4");
            } else {
                fputs("Try 'sync --help' for more information.\n", stderr);
                status = 1;
            }
            goto done;
        }
    }
    if (data && (system || !g.nops)) {
        fputs(system ? "sync: cannot specify both --data and --file-system\n" : "sync: --data needs at least one argument\n", stderr);
        status = 1;
        goto done;
    }
    if (!g.nops) sync();
    for (int i = 0; i < g.nops; i++) {
        int fd = open(g.ops[i], O_RDONLY | O_NONBLOCK);
        if (fd < 0) fd = open(g.ops[i], O_WRONLY | O_NONBLOCK);
        if (fd < 0) {
            fprintf(stderr, "sync: error opening %s: %s\n", gnuQuote(g.ops[i], q, sizeof(q)), strerror(errno));
            status = 1;
            continue;
        }
        if (fsync(fd) != 0 && errno != EINVAL) {
            fprintf(stderr, "sync: error syncing %s: %s\n", gnuQuote(g.ops[i], q, sizeof(q)), strerror(errno));
            status = 1;
        }
        if (system) sync();
        close(fd);
    }
done:
    gnuGetoptFree(&g);
    return fflush(stdout) != 0 ? 1 : status;
}
