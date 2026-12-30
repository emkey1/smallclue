/*
 * strings: the runs of printable characters in a file, as binutils' prints them. -n (or -4), -t o|d|x, -o, -f, -w, -s,
 * and -e s|S|b|l|B|L for characters of one, two and four bytes. A file is read as a whole, whatever it is (-a).
 */

#include "strings_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <sys/stat.h>

typedef struct {
    unsigned long minimum;
    char radix, encoding;
    bool with_name, all_space;
    const char *separator;
} StringsHow;

static bool stringsPrintable(const StringsHow *how, unsigned long c) {
    if (c > 255) return false;
    if (c >= 128) return how->encoding == 'S';
    return c == '\t' || (c >= 32 && c < 127) || (how->all_space && c && strchr("\n\v\f\r", (int)c));
}

static void stringsStart(const StringsHow *how, const char *name, unsigned long long at) {
    if (how->with_name) printf("%s: ", name);
    if (how->radix == 'o') printf("%7llo ", at);
    else if (how->radix == 'd') printf("%7llu ", at);
    else if (how->radix == 'x') printf("%7llx ", at);
}

static void stringsOf(FILE *in, const StringsHow *how, const char *name) {
    const int width = strchr("bl", how->encoding) ? 2 : strchr("BL", how->encoding) ? 4 : 1;
    const bool big = how->encoding == 'b' || how->encoding == 'B';
    unsigned char *held = gnuAlloc(how->minimum);
    unsigned char window[4] = {0};
    unsigned long long at = 0, begin = 0;
    unsigned long run = 0;
    int have = 0, c;
    while ((c = getc(in)) != EOF) {
        window[have++] = (unsigned char)c;
        at++;
        if (have < width) continue;
        unsigned long value = 0;
        for (int i = 0; i < width; i++) value |= (unsigned long)window[i] << 8 * (big ? width - 1 - i : i);
        if (!stringsPrintable(how, value)) {
            if (run >= how->minimum) fputs(how->separator, stdout);
            /* A character of several bytes may begin at any of them. */
            if (width > 1 && !run) memmove(window, window + 1, (size_t)--have);
            else if (width > 1) memmove(window, window + 1, (size_t)--have);
            else have = 0;
            run = 0;
            continue;
        }
        have = 0;
        if (!run) begin = at - (unsigned)width;
        if (run < how->minimum) held[run] = (unsigned char)value;
        if (++run == how->minimum) {
            stringsStart(how, name, begin);
            fwrite(held, 1, how->minimum, stdout);
        } else if (run > how->minimum) {
            putchar((int)value);
        }
    }
    if (run >= how->minimum) fputs(how->separator, stdout);
    free(held);
}

static const GnuLongOpt stringsLongs[] = {
    {"all", GNU_NO_ARG, 'a'}, {"print-file-name", GNU_NO_ARG, 'f'}, {"bytes", GNU_REQ_ARG, 'n'}, {"radix", GNU_REQ_ARG, 't'},
    {"encoding", GNU_REQ_ARG, 'e'}, {"include-all-whitespace", GNU_NO_ARG, 'w'}, {"output-separator", GNU_REQ_ARG, 's'},
    {"data", GNU_NO_ARG, 'd'}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

int smallclueStringsCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "strings", "adfhHn:ot:e:s:wvV0123456789", stringsLongs, sizeof(stringsLongs) / sizeof(stringsLongs[0]));
    StringsHow how = {.minimum = 4, .encoding = 's', .separator = "\n"};
    unsigned long old = 0;
    bool usage = false, has_minimum = false;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'a': case 'd': break;
        case 'f': how.with_name = true; break;
        case 'n': {
            char *end;
            errno = 0;
            how.minimum = strtoul(g.arg, &end, 0);
            has_minimum = true;
            if (!isdigit((unsigned char)*g.arg) || *end) {
                fprintf(stderr, "strings: invalid integer argument %s\n", g.arg);
                status = 1;
            }
            break;
        }
        case 'o': how.radix = 'o'; break;
        case 't':
            how.radix = g.arg[0];
            if (!g.arg[0] || g.arg[1] || !strchr("odx", g.arg[0])) usage = true;
            break;
        case 'e':
            how.encoding = g.arg[0];
            if (!g.arg[0] || g.arg[1] || !strchr("sSblBL", g.arg[0])) usage = true;
            break;
        case 's': how.separator = g.arg; break;
        case 'w': how.all_space = true; break;
        case 1: case 'h': case 'H': case '?':
            usage = true;
            break;
        case 2: case 'v': case 'V': puts("strings (SmallCLUE) 2.42"); goto done;
        default: old = old * 10 + (unsigned long)(c - '0');
        }
        if (usage) {
            fputs("Usage: strings [option(s)] [file(s)]\n"
                  " Display printable strings in [file(s)] (stdin by default)\n"
                  " The options are:\n"
                  "  -a - --all                Scan the entire file (always so here)\n"
                  "  -f --print-file-name      Print the name of the file before each string\n"
                  "  -n <number>               Locate & print any sequence of at least <number>\n"
                  "    --bytes=<number>         displayable characters.  (The default is 4).\n"
                  "  -t --radix={o,d,x}        Print the location of the string in base 8, 10 or 16\n"
                  "  -w --include-all-whitespace Include all whitespace as valid string characters\n"
                  "  -o                        An alias for --radix=o\n"
                  "  -e --encoding={s,S,b,l,B,L} Select character size and endianness:\n"
                  "                            s = 7-bit, S = 8-bit, {b,l} = 16-bit, {B,L} = 32-bit\n"
                  "  -s --output-separator=<string> String used to separate strings in output.\n"
                  "  -h --help                 Display this information\n"
                  "  -v -V --version           Print the program's version number\n",
                  c == 1 || c == 'h' || c == 'H' ? stdout : stderr);
            status = c == 1 || c == 'h' || c == 'H' ? 0 : 1;
            goto done;
        }
    }
    if (status) goto done;
    if (old && !has_minimum) how.minimum = old;
    if (!how.minimum || how.minimum > 1UL << 30) {
        fprintf(stderr, "strings: minimum string length is too %s: %lu\n", how.minimum ? "big" : "small", how.minimum);
        status = 1;
        goto done;
    }
    if (!g.nops) {
        stringsOf(stdin, &how, "{standard input}");
        clearerr(stdin);
    }
    for (int i = 0; i < g.nops; i++) {
        struct stat st;
        const char *name = g.ops[i];
        if (!strcmp(name, "-")) {
            stringsOf(stdin, &how, "{standard input}");
            clearerr(stdin);
            continue;
        }
        if (stat(name, &st) != 0) {
            if (errno == ENOENT) fprintf(stderr, "strings: '%s': No such file\n", name);
            else fprintf(stderr, "strings: Warning: could not locate '%s'.  reason: %s\n", name, strerror(errno));
            status = 1;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            fprintf(stderr, "strings: Warning: '%s' is a directory\n", name);
            status = 1;
            continue;
        }
        FILE *in = smallclueAppOpenRead(name);
        if (!in) {
            fprintf(stderr, "strings: %s: %s\n", name, strerror(errno));
            status = 1;
            continue;
        }
        stringsOf(in, &how, name);
        fclose(in);
    }
done:
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("strings", errno);
        status = 1;
    }
    return status;
}
