/*
 * xxd: the hex dump that comes with vim, and back again. -a -b -C -c -d -E -e -g -i -l -n -o -p -r -s -u, with the long
 * names, which can be shortened and stand behind one dash as well.
 */

#include "xxd_app.h"

#include "app_hooks.h"
#include "gnu_util.h"

#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    bool skip_zeros, bits, plain, c_text, back, little, upper, capital_name, decimal, ebcdic;
    long columns, group;
    long long length, seek, shift;
    bool seek_relative, seek_from_end;
    const char *name;
} XxdHow;

static const char kXxdHelp[] =
    "Usage:\n"
    "       xxd [options] [infile [outfile]]\n"
    "    or\n"
    "       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]\n"
    "Options:\n"
    "    -a          toggle autoskip: A single '*' replaces nul-lines. Default off.\n"
    "    -b          binary digit dump (incompatible with -ps). Default hex.\n"
    "    -C          capitalize variable names in C include file style (-i).\n"
    "    -c cols     format <cols> octets per line. Default 16 (-i: 12, -ps: 30).\n"
    "    -E          show characters in EBCDIC. Default ASCII.\n"
    "    -e          little-endian dump (incompatible with -ps,-i,-r).\n"
    "    -g bytes    number of octets per group in normal output. Default 2 (-e: 4).\n"
    "    -h          print this summary.\n"
    "    -i          output in C include file style.\n"
    "    -l len      stop after <len> octets.\n"
    "    -n name     set the variable name used in C include output (-i).\n"
    "    -o off      add <off> to the displayed file position.\n"
    "    -ps         output in postscript plain hexdump style.\n"
    "    -r          reverse operation: convert (or patch) hexdump into binary.\n"
    "    -r -s off   revert with <off> added to file positions found in hexdump.\n"
    "    -d          show offset in decimal instead of hex.\n"
    "    -s [+][-]seek  start at <seek> bytes abs. (or +: rel.) infile offset.\n"
    "    -u          use upper case hex letters.\n"
    "    -v          show version.\n";

static int xxdDigit(int c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* What -s of a reversed dump means, and an address further on than the output: fill up or seek. */
static bool xxdGoTo(FILE *out, long long *at, long long to) {
    if (to == *at) return true;
    if (fseeko(out, (off_t)to, SEEK_SET) == 0) {
        *at = to;
        return true;
    }
    if (to < *at) {
        fputs("xxd: Sorry, cannot seek backwards.\n", stderr);
        return false;
    }
    for (; *at < to; ++*at) putc(0, out);
    return true;
}

static int xxdBack(FILE *in, FILE *out, const XxdHow *how) {
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    long long at = 0;
    int status = 0, high = -1;
    while (!status && (n = getline(&line, &room, in)) >= 0) {
        const char *p = line;
        if (how->plain) {
            for (; *p; p++) {
                int d = xxdDigit((unsigned char)*p);
                if (d < 0) {
                    if (!isspace((unsigned char)*p)) break;
                    continue;
                }
                if (high < 0) high = d;
                else {
                    putc(high << 4 | d, out);
                    high = -1;
                }
            }
            continue;
        }
        while (*p == ' ' || *p == '\t') p++;
        long long address = 0;
        const char *start = p;
        for (int d; (d = xxdDigit((unsigned char)*p)) >= 0; p++) address = how->decimal ? address * 10 + d : address << 4 | d;
        if (p == start || *p != ':') {
            if (p == start) continue;
            if (*p != ' ') continue;
        }
        if (*p == ':') p++;
        if (!xxdGoTo(out, &at, address + how->seek)) {
            status = 5;
            break;
        }
        for (long i = 0; i < how->columns; i++) {
            int value = 0, digits = 0;
            const int wanted = how->bits ? 8 : 2;
            /* Two blanks end the bytes, and the text stands behind them. */
            int blanks = 0;
            while (*p == ' ' || *p == '\t') {
                p++;
                blanks++;
            }
            if (blanks > 1 && i) break;
            for (int d; digits < wanted && (d = xxdDigit((unsigned char)*p)) >= 0 && (!how->bits || d < 2); p++, digits++) {
                value = value << (how->bits ? 1 : 4) | d;
            }
            if (digits < wanted) break;
            putc(value, out);
            at++;
        }
    }
    free(line);
    if (ferror(in)) status = 2;
    return status;
}

static int xxdText(FILE *in, FILE *out, const XxdHow *how, const char *name) {
    const char *digits = how->upper ? "0123456789ABCDEF" : "0123456789abcdef";
    long long count = 0;
    int c = EOF;
    char *variable = NULL;
    if (name) {
        variable = gnuAlloc(strlen(name) + 3);
        snprintf(variable, strlen(name) + 3, "%s%s", isdigit((unsigned char)name[0]) ? "__" : "", name);
        for (char *p = variable; *p; p++) {
            if (!isalnum((unsigned char)*p)) *p = '_';
            else if (how->capital_name) *p = (char)toupper((unsigned char)*p);
        }
        fprintf(out, "unsigned char %s[] = {\n", variable);
    }
    while ((how->length < 0 || count < how->length) && (c = getc(in)) != EOF) {
        fprintf(out, "%s0%c%c%c", !count ? "  " : count % how->columns ? ", " : ",\n  ", how->upper ? 'X' : 'x', digits[c >> 4], digits[c & 15]);
        count++;
    }
    if (count) putc('\n', out);
    if (variable) fprintf(out, "};\nunsigned int %s_%s = %lld;\n", variable, how->capital_name ? "LEN" : "len", count);
    free(variable);
    return ferror(in) ? 2 : 0;
}

static int xxdDump(FILE *in, FILE *out, const XxdHow *how, long long from) {
    const char *digits = how->upper ? "0123456789ABCDEF" : "0123456789abcdef";
    const long columns = how->columns, group = how->group ? how->group : columns;
    const int each = how->bits ? 8 : 2;
    unsigned char *bytes = gnuAlloc((size_t)columns);
    char *line = gnuAlloc((size_t)columns * 12 + 80);
    char *second = gnuAlloc((size_t)columns * 12 + 80), *last = gnuAlloc((size_t)columns * 12 + 80);
    const size_t area = (size_t)(((each * group + 1) * columns - 1) / group + 1 + how->little);
    long long done = 0;
    int zeros = 0;
    bool more = true;
    while (more && !ferror(out)) {
        long n = 0;
        int c = 0;
        while (n < columns && (how->length < 0 || done + n < how->length) && (c = getc(in)) != EOF) bytes[n++] = (unsigned char)c;
        more = n == columns;
        if (!n) break;
        int start = snprintf(line, 80, how->decimal ? "%08lld:" : how->upper ? "%08llX:" : "%08llx:", from + done + how->shift);
        memset(line + start, ' ', area + 3 + (size_t)(each * (columns + group)));
        bool all_zero = true;
        for (long i = 0; i < n; i++) {
            const long in_group = how->little ? group - 1 - i % group : i % group;
            char *to = line + start + 1 + (i / group) * (each * group + 1) + in_group * each;
            for (int b = 0; how->bits && b < 8; b++) to[b] = bytes[i] & (0x80 >> b) ? '1' : '0';
            if (!how->bits) {
                to[0] = digits[bytes[i] >> 4];
                to[1] = digits[bytes[i] & 15];
            }
            line[(size_t)start + 1 + area + 1 + (size_t)i] = bytes[i] >= 32 && bytes[i] < 127 ? (char)bytes[i] : '.';
            all_zero = all_zero && !bytes[i];
        }
        line[(size_t)start + 1 + area + 1 + (size_t)n] = '\0';
        done += n;
        if (how->skip_zeros && all_zero && n == columns) {
            zeros++;
            if (zeros == 1) fprintf(out, "%s\n", line);
            else snprintf(zeros == 2 ? second : last, (size_t)columns * 12 + 80, "%s", line);
            continue;
        }
        if (zeros == 2) fprintf(out, "%s\n", second);
        else if (zeros > 2) fputs("*\n", out);
        zeros = 0;
        fprintf(out, "%s\n", line);
    }
    /* The last line is always there, and with three there is nothing to save. */
    if (zeros == 2 || zeros == 3) fprintf(out, "%s\n", second);
    else if (zeros > 3) fputs("*\n", out);
    if (zeros > 2) fprintf(out, "%s\n", last);
    free(bytes);
    free(line);
    free(second);
    free(last);
    return ferror(in) ? 2 : 0;
}

static int xxdPlain(FILE *in, FILE *out, const XxdHow *how) {
    const char *digits = how->upper ? "0123456789ABCDEF" : "0123456789abcdef";
    long long count = 0;
    int c;
    while ((how->length < 0 || count < how->length) && (c = getc(in)) != EOF) {
        putc(digits[c >> 4], out);
        putc(digits[c & 15], out);
        count++;
        if (how->columns && count % how->columns == 0) putc('\n', out);
    }
    if (!how->columns || count % how->columns) putc('\n', out);
    return ferror(in) ? 2 : 0;
}

int smallclueXxdCommand(int argc, char **argv) {
    static const struct {
        const char *name;
        char letter;
    } kLong[] = {{"autoskip", 'a'}, {"bits", 'b'}, {"capitalize", 'C'}, {"cols", 'c'}, {"decimal", 'd'}, {"ebcdic", 'E'},
                 {"groupsize", 'g'}, {"help", 'h'}, {"include", 'i'}, {"len", 'l'}, {"name", 'n'}, {"offset", 'o'},
                 {"postscript", 'p'}, {"plain", 'p'}, {"ps", 'p'}, {"revert", 'r'}, {"seek", 's'}, {"skip", 's'},
                 {"uppercase", 'u'}, {"version", 'v'}};
    XxdHow how = {.columns = -1, .group = -1, .length = -1};
    int at = 1, status = 0;
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        const char *word = argv[at] + 1;
        if (!strcmp(word, "-")) {
            at++;
            break;
        }
        const char *body = *word == '-' ? word + 1 : word;
        char letter = body == word || strlen(body) == 1 ? *body : '?';
        const char *value = NULL;
        for (size_t i = 0; strlen(body) > 1 && i < sizeof(kLong) / sizeof(kLong[0]); i++) {
            if (!strncmp(kLong[i].name, body, strlen(body))) {
                letter = kLong[i].letter;
                body = "";
                break;
            }
        }
        if (strchr("cglnos", letter)) {
            value = *body && body[1] ? body + 1 : at + 1 < argc ? argv[++at] : NULL;
            if (!value) letter = '?';
        } else if (*body && body[1]) {
            letter = '?';
        }
        char *end = NULL;
        long long n = value && letter != 'n' ? strtoll(letter == 's' && *value == '+' ? value + 1 : value, &end, 0) : 0;
        switch (letter) {
        case 'a': how.skip_zeros = !how.skip_zeros; break;
        case 'b': how.bits = true; break;
        case 'C': how.capital_name = true; break;
        case 'c': how.columns = (long)n; break;
        case 'd': how.decimal = true; break;
        case 'e': how.little = true; break;
        case 'g': how.group = (long)n; break;
        case 'i': how.c_text = true; break;
        case 'l': how.length = n; break;
        case 'n': how.name = value; break;
        case 'o': how.shift = n; break;
        case 'p': how.plain = true; break;
        case 'r': how.back = true; break;
        case 's':
            how.seek_relative = *value == '+';
            how.seek = n;
            break;
        case 'u': how.upper = true; break;
        case 'v': fputs("xxd (SmallCLUE) 2023-10-25\n", stderr); return 0;
        case 'E': fputs("xxd: EBCDIC (-E) isn't supported here\n", stderr); return 1;
        default: fputs(kXxdHelp, stderr); return 1;
        }
    }
    if (argc - at > 2) {
        fputs(kXxdHelp, stderr);
        return 1;
    }
    if (how.little && (how.plain || how.c_text || how.back)) {
        fputs("xxd: Sorry, cannot revert this type of hexdump\n", stderr);
        return 1;
    }
    if (how.columns < 0 || (!how.columns && !how.plain)) how.columns = how.plain ? 30 : how.c_text ? 12 : how.bits ? 6 : 16;
    if (how.group < 0) how.group = how.bits ? 1 : how.little ? 4 : 2;
    if (how.group > how.columns) how.group = how.columns;
    if (!how.plain && !how.c_text && !how.back && how.columns > 256) {
        fputs("xxd: invalid number of columns (max. 256).\n", stderr);
        return 1;
    }
    if (how.little && (how.group & (how.group - 1))) {
        fputs("xxd: number of octets per group must be a power of 2 with -e.\n", stderr);
        return 1;
    }
    const char *in_name = at < argc && strcmp(argv[at], "-") ? argv[at] : NULL;
    const char *out_name = at + 1 < argc && strcmp(argv[at + 1], "-") ? argv[at + 1] : NULL;
    FILE *in = in_name ? smallclueAppOpenRead(in_name) : stdin;
    if (!in) {
        fprintf(stderr, "xxd: %s: %s\n", in_name, strerror(errno));
        return 2;
    }
    FILE *out = stdout;
    if (out_name) {
        out = how.back ? fopen(out_name, "r+") : NULL;
        if (!out) out = fopen(out_name, "w");
        if (!out) {
            fprintf(stderr, "xxd: %s: %s\n", out_name, strerror(errno));
            if (in_name) fclose(in);
            return 3;
        }
    }
    if (how.back) {
        status = xxdBack(in, out, &how);
    } else {
        long long from = 0;
        if (how.seek) {
            const int whence = how.seek < 0 ? SEEK_END : SEEK_SET;
            if (fseeko(in, (off_t)how.seek, whence) == 0) {
                from = (long long)ftello(in);
            } else if (how.seek > 0) {
                clearerr(in);
                while (from < how.seek && getc(in) != EOF) from++;
            } else {
                fputs("xxd: Sorry, cannot seek.\n", stderr);
                status = 4;
            }
        }
        if (!status) {
            status = how.c_text ? xxdText(in, out, &how, how.name ? how.name : in_name) : how.plain ? xxdPlain(in, out, &how)
                                                                                                   : xxdDump(in, out, &how, from);
        }
    }
    if (status == 2) fprintf(stderr, "xxd: %s\n", strerror(errno));
    if (in_name) fclose(in);
    else clearerr(stdin);
    if ((out == stdout ? fflush(out) : fclose(out)) != 0 && !status) {
        gnuWriteError("xxd", errno);
        status = 3;
    }
    return status;
}
