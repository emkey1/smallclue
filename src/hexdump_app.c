/*
 * hexdump: the ready-made formats, -C (which `hd` is), -b, -c, -d, -o, -x and the plain one, as many as are asked for,
 * with -n, -s and -v. A format of one's own (-e, -f) isn't there: od -t does most of what they are used for.
 */

#include "hexdump_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_size.h"
#include "gnu_util.h"

#include <errno.h>
#include <sys/stat.h>

typedef struct {
    char **names;
    int count, at, status;
    FILE *in;
    uintmax_t skip, left;
    bool limited;
} HexInput;

static size_t hexRead(HexInput *h, unsigned char *line) {
    size_t have = 0;
    while (have < 16 && (!h->limited || h->left)) {
        if (!h->in) {
            if (h->at == h->count) break;
            const char *name = h->names[h->at++];
            h->in = !strcmp(name, "-") ? stdin : smallclueAppOpenRead(name);
            if (!h->in) {
                fprintf(stderr, "hexdump: %s: %s\n", name, strerror(errno));
                h->status = 1;
                continue;
            }
        }
        for (; h->skip; h->skip--) {
            if (getc(h->in) == EOF) break;
        }
        size_t wanted = 16 - have;
        if (h->limited && h->left < wanted) wanted = (size_t)h->left;
        size_t got = h->skip ? 0 : fread(line + have, 1, wanted, h->in);
        have += got;
        if (h->limited) h->left -= got;
        if (got < wanted) {
            if (ferror(h->in)) {
                fprintf(stderr, "hexdump: %s: %s\n", h->names[h->at - 1], strerror(errno));
                h->status = 1;
            }
            if (strcmp(h->names[h->at - 1], "-")) fclose(h->in);
            else clearerr(h->in);
            h->in = NULL;
        }
    }
    return have;
}

static void hexLine(char format, uintmax_t at, const unsigned char *line, size_t n) {
    static const char *const kNames[] = {"\\0", "\\a", "\\b", "\\t", "\\n", "\\v", "\\f", "\\r"};
    static const signed char kIndex[14] = {0, -1, -1, -1, -1, -1, -1, 1, 2, 3, 4, 5, 6, 7};
    printf(format == 'C' ? "%08jx" : "%07jx", at);
    if (format == 'C') {
        for (size_t i = 0; i < 16; i++) {
            if (i % 8 == 0) putchar(' ');
            if (i < n) printf(" %02x", line[i]);
            else fputs("   ", stdout);
        }
        fputs("  |", stdout);
        for (size_t i = 0; i < n; i++) putchar(line[i] >= 32 && line[i] < 127 ? line[i] : '.');
        puts("|");
        return;
    }
    if (format == 'b' || format == 'c') {
        for (size_t i = 0; i < 16; i++) {
            if (i >= n) fputs("    ", stdout);
            else if (format == 'b') printf(" %03o", line[i]);
            else if (line[i] < 14 && kIndex[line[i]] >= 0) printf("  %s", kNames[(int)kIndex[line[i]]]);
            else if (line[i] >= 32 && line[i] < 127) printf("   %c", line[i]);
            else printf(" %03o", line[i]);
        }
        putchar('\n');
        return;
    }
    const int width = format == 'p' ? 5 : 8;
    for (size_t i = 0; i < 16; i += 2) {
        unsigned value = i + 1 < n ? line[i] | (unsigned)line[i + 1] << 8 : i < n ? line[i] : 0;
        if (i >= n) printf("%*s", width, "");
        else if (format == 'd') printf("   %05u", value);
        else if (format == 'o') printf("  %06o", value);
        else printf("%*s%04x", width - 4, "", value);
    }
    putchar('\n');
}

static const GnuLongOpt hexLongs[] = {
    {"one-byte-octal", GNU_NO_ARG, 'b'}, {"one-byte-char", GNU_NO_ARG, 'c'}, {"canonical", GNU_NO_ARG, 'C'},
    {"two-bytes-decimal", GNU_NO_ARG, 'd'}, {"two-bytes-octal", GNU_NO_ARG, 'o'}, {"two-bytes-hex", GNU_NO_ARG, 'x'},
    {"length", GNU_REQ_ARG, 'n'}, {"skip", GNU_REQ_ARG, 's'}, {"no-squeezing", GNU_NO_ARG, 'v'},
    {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

static bool hexNumber(const char *text, uintmax_t *out) {
    if (text[0] == '0' && text[1]) { /* 0x10 and 010 */
        char *end;
        errno = 0;
        *out = strtoumax(text, &end, 0);
        return !*end && !errno;
    }
    return isdigit((unsigned char)*text) && gnuParseSize(text, out) == 0;
}

int smallclueHexdumpCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "hexdump", "bcCdoxe:f:n:s:vhV", hexLongs, sizeof(hexLongs) / sizeof(hexLongs[0]));
    char formats[32];
    size_t format_count = 0;
    HexInput h = {0};
    bool everything = false;
    int c, status = 0;
    const char *slash = argc ? strrchr(argv[0], '/') : NULL;
    if (argc && !strcmp(slash ? slash + 1 : argv[0], "hd")) formats[format_count++] = 'C';
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'b': case 'c': case 'C': case 'd': case 'o': case 'x':
            if (format_count < sizeof(formats)) formats[format_count++] = (char)c;
            break;
        case 'n': case 's': {
            uintmax_t n;
            if (!hexNumber(g.arg, &n)) {
                fprintf(stderr, "hexdump: failed to parse %s: '%s': %s\n", c == 'n' ? "length" : "offset", g.arg, strerror(EINVAL));
                status = 1;
            } else if (c == 'n') {
                h.left = n;
                h.limited = true;
            } else {
                h.skip = n;
            }
            break;
        }
        case 'v': everything = true; break;
        case 'e': case 'f':
            fprintf(stderr, "hexdump: a format of one's own (-%c) isn't supported here; see od -t\n", c);
            status = 1;
            break;
        case 1: case 'h':
            fputs("Usage:\n hexdump [options] <file>...\n hd [options] <file>...\n\n"
                  "Display file contents in hexadecimal, decimal, octal, or ascii.\n\nOptions:\n"
                  " -b, --one-byte-octal      one-byte octal display\n"
                  " -c, --one-byte-char       one-byte character display\n"
                  " -C, --canonical           canonical hex+ASCII display\n"
                  " -d, --two-bytes-decimal   two-byte decimal display\n"
                  " -o, --two-bytes-octal     two-byte octal display\n"
                  " -x, --two-bytes-hex       two-byte hexadecimal display\n"
                  " -n, --length <length>     interpret only length bytes of input\n"
                  " -s, --skip <offset>       skip offset bytes from the beginning\n"
                  " -v, --no-squeezing        output identical lines\n\n"
                  " -h, --help                display this help\n"
                  " -V, --version             display version\n", stdout);
            goto done;
        case 2: case 'V': puts("hexdump (SmallCLUE) 2.39"); goto done;
        default:
            fputs("Try 'hexdump --help' for more information.\n", stderr);
            status = 1;
        }
    }
    if (status) goto done;
    if (!format_count) formats[format_count++] = 'p';
    char dash[] = "-";
    char *alone[] = {dash};
    h.names = g.nops ? g.ops : alone;
    h.count = g.nops ? g.nops : 1;
    uintmax_t at = h.skip;
    unsigned char line[16], before[16];
    bool has_before = false, starred = false;
    size_t n;
    while ((n = hexRead(&h, line)) && !ferror(stdout)) {
        if (n < 16) memset(line + n, 0, 16 - n);
        if (!everything && n == 16 && has_before && !memcmp(line, before, 16)) {
            if (!starred) puts("*");
            starred = true;
        } else {
            for (size_t i = 0; i < format_count; i++) hexLine(formats[i], at, line, n);
            starred = false;
            memcpy(before, line, 16);
            has_before = true;
        }
        at += n;
    }
    if (has_before) printf(formats[format_count - 1] == 'C' ? "%08jx\n" : "%07jx\n", at);
    if (h.in && h.in != stdin) fclose(h.in);
    status = h.status;
done:
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("hexdump", errno);
        status = 1;
    }
    return status;
}
