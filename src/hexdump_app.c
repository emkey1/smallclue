/*
 * hexdump: a format is strings such as 8/2 "%04x " "\n", from -e and -f. The ready-made ones, -C (which `hd` is), -b, -c,
 * -d, -o, -x and the plain one, are strings of the same kind. As many as are asked for, with -n, -s and -v.
 */

#include "hexdump_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_size.h"
#include "gnu_util.h"

#include <errno.h>
#include <sys/stat.h>

/* The name it was called by, for its messages: hexdump or hd. */
static _Thread_local const char *hexName = "hexdump";

#define HEX_BLOCK_MAX ((size_t)1 << 24)

/* A piece of a format: text, or one conversion with the text before it. */
typedef struct {
    char kind;       /* T text, a address, d signed, u unsigned, f floating, c %c, s string, C %_c, P %_p, U %_u */
    size_t bytes;    /* of the input */
    char *text;      /* the text, or what printf gets */
    char *as_string; /* the same with %s and no flags but -, for a value past the end of the input, and for %_c's \n */
} HexPiece;

typedef struct {
    size_t reps, bytes;
    bool reps_given, bytes_given, at_end; /* at_end: it has %_A, and is for the end of the input */
    HexPiece *pieces;
    size_t count;
} HexUnit;

typedef struct {
    HexUnit *units;
    size_t count;
} HexFormat;

typedef struct {
    HexFormat *formats;
    size_t count, block;
    const HexUnit *at_end;
} HexFormats;

typedef struct {
    char **names;
    int count, at, opened, status;
    FILE *in;
    uintmax_t skip, skipped, left;
    bool limited;
} HexInput;

static size_t hexRead(HexInput *h, unsigned char *block, size_t size) {
    size_t have = 0;
    while (have < size && (!h->limited || h->left)) {
        if (!h->in) {
            if (h->at == h->count) break;
            const char *name = h->names[h->at++];
            h->in = !strcmp(name, "-") ? stdin : smallclueAppOpenRead(name);
            if (!h->in) {
                fprintf(stderr, "%s: %s: %s\n", hexName, name, strerror(errno));
                h->status = 1;
                continue;
            }
            h->opened++;
        }
        for (; h->skip; h->skip--, h->skipped++) {
            if (getc(h->in) == EOF) break;
        }
        size_t wanted = size - have;
        if (h->limited && h->left < wanted) wanted = (size_t)h->left;
        size_t got = h->skip ? 0 : fread(block + have, 1, wanted, h->in);
        have += got;
        if (h->limited) h->left -= got;
        if (got < wanted) {
            if (ferror(h->in)) {
                fprintf(stderr, "%s: %s: %s\n", hexName, h->names[h->at - 1], strerror(errno));
                h->status = 1;
            }
            if (strcmp(h->names[h->at - 1], "-")) fclose(h->in);
            else clearerr(h->in);
            h->in = NULL;
        }
    }
    return have;
}

static bool hexNoMemory(void) {
    fprintf(stderr, "%s: %s\n", hexName, strerror(ENOMEM));
    return false;
}

/* The bytes of `text` up to `end`, with room for a conversion behind them. */
static char *hexCopy(const char *text, const char *end) {
    size_t n = (size_t)(end - text);
    char *copy = malloc(n + 4);
    if (copy) {
        memcpy(copy, text, n);
        memset(copy + n, 0, 4);
    }
    return copy;
}

static bool hexAddPiece(HexUnit *unit, char kind, size_t bytes, char *text, char *as_string) {
    HexPiece *more = realloc(unit->pieces, (unit->count + 1) * sizeof(*more));
    if (more) unit->pieces = more;
    if (!more || !text || (kind != 'T' && !as_string)) {
        free(text);
        free(as_string);
        return hexNoMemory();
    }
    unit->pieces[unit->count++] = (HexPiece){kind, bytes, text, as_string};
    return true;
}

/* A colour, _L[...] behind a conversion, is for a terminal, and only when it is asked for: it is passed over. */
static const char *hexPastColour(const char *p) {
    if (strncmp(p, "_L[", 3) != 0) return p;
    const char *end = strchr(p, ']');
    return end ? end + 1 : p;
}

/* Splits a unit's string into its pieces. */
static bool hexSplit(HexUnit *unit, const char *text) {
    const size_t given = unit->bytes_given ? unit->bytes : 0;
    size_t total = 0, values = 0;
    while (*text) {
        const char *percent = strchr(text, '%');
        if (!percent) {
            if (!hexAddPiece(unit, 'T', 0, hexCopy(text, text + strlen(text)), NULL)) return false;
            break;
        }
        const char *p = percent + 1 + strspn(percent + 1, "#-+ 0123456789");
        size_t precision = 0;
        bool precise = false;
        if (*p == '.') {
            p++;
            precise = isdigit((unsigned char)*p) != 0;
            for (; isdigit((unsigned char)*p); p++) {
                if (precision < HEX_BLOCK_MAX) precision = precision * 10 + (size_t)(*p - '0');
            }
        }
        const char *spec_end = p, *name = p;
        const char *conversion = NULL; /* what printf's own is called */
        size_t name_len = *p ? 1 : 0, bytes = 0;
        char kind = 0;
        bool good = false; /* the byte count is one the conversion has */
        char one[4] = {0};
        if (*p == 'd' || *p == 'i' || *p == 'o' || *p == 'u' || *p == 'x' || *p == 'X') {
            kind = *p == 'd' || *p == 'i' ? 'd' : 'u';
            bytes = given ? given : 4;
            good = bytes == 1 || bytes == 2 || bytes == 4 || bytes == 8;
            one[0] = 'j';
            one[1] = *p;
            conversion = one;
        } else if (*p && strchr("efgEG", *p)) {
            kind = 'f';
            bytes = given ? given : 8;
            good = bytes == 4 || bytes == 8;
            one[0] = *p;
            conversion = one;
        } else if (*p == 'c') {
            kind = 'c';
            bytes = given ? given : 1;
            good = bytes == 1;
            conversion = "c";
        } else if (*p == 's') {
            kind = 's';
            if (!given && !precise) {
                fprintf(stderr, "%s: %%s requires a precision or a byte count\n", hexName);
                return false;
            }
            bytes = given ? given : precision;
            good = true;
            conversion = "s";
        } else if (*p == '_') {
            name_len = p[1] ? 2 : 1;
            if (p[1] == 'a' || p[1] == 'A') {
                if (p[2]) name_len = 3;
                if (p[2] && strchr("dox", p[2])) {
                    kind = 'a';
                    good = true;
                    if (p[1] == 'A') unit->at_end = true;
                    one[0] = 'j';
                    one[1] = p[2];
                    conversion = one;
                }
            } else if (p[1] == 'c' || p[1] == 'p' || p[1] == 'u') {
                kind = p[1] == 'c' ? 'C' : p[1] == 'p' ? 'P' : 'U';
                bytes = given ? given : 1;
                good = bytes == 1;
                conversion = "c";
            }
        }
        if (!kind) {
            fprintf(stderr, "%s: bad conversion character %%%.*s\n", hexName, (int)name_len, name);
            return false;
        }
        if (!good) {
            fprintf(stderr, "%s: bad byte count for conversion character %.*s\n", hexName, (int)name_len, name);
            return false;
        }
        if (kind != 'a' && given && values++) {
            fprintf(stderr, "%s: byte count with multiple conversion characters\n", hexName);
            return false;
        }
        char *shown = hexCopy(text, spec_end), *as_string = hexCopy(text, spec_end);
        if (shown) strcat(shown, conversion);
        if (as_string) {
            char *flags = as_string + (percent - text) + 1;
            const bool left = memchr(flags, '-', strspn(flags, " -0+#")) != NULL;
            /* A value past the end has no flags at all, and a dash makes no difference to blanks. */
            size_t n = strspn(flags, " -0+#");
            memmove(flags + left, flags + n, strlen(flags + n) + 1);
            if (left) *flags = '-';
            strcat(as_string, "s");
        }
        if (!hexAddPiece(unit, kind, bytes, shown, as_string)) return false;
        total += bytes;
        text = hexPastColour(p + name_len);
    }
    if (!unit->bytes_given) unit->bytes = total;
    return true;
}

static const char *hexBlanks(const char *p) {
    while (isspace((unsigned char)*p)) p++;
    return p;
}

static size_t hexCount(const char **p) {
    size_t n = 0;
    for (; isdigit((unsigned char)**p); (*p)++) {
        if (n <= HEX_BLOCK_MAX) n = n * 10 + (size_t)(**p - '0');
    }
    return n;
}

/* A format is units, [count][/bytes] "string", with blanks between them. */
static bool hexAddFormat(HexFormats *all, const char *text) {
    HexFormat *more = realloc(all->formats, (all->count + 1) * sizeof(*more));
    if (!more) return hexNoMemory();
    all->formats = more;
    HexFormat *format = &all->formats[all->count++];
    *format = (HexFormat){0};
    for (const char *p = hexBlanks(text); *p; p = hexBlanks(p)) {
        HexUnit unit = {.reps = 1};
        if (isdigit((unsigned char)*p)) {
            unit.reps = hexCount(&p);
            unit.reps_given = true;
            if (!isspace((unsigned char)*p) && *p != '/') goto bad;
            p = hexBlanks(p);
        }
        if (*p == '/') {
            p = hexBlanks(p + 1);
            if (isdigit((unsigned char)*p)) {
                unit.bytes = hexCount(&p);
                unit.bytes_given = unit.bytes != 0;
                if (!isspace((unsigned char)*p)) goto bad;
                p = hexBlanks(p);
            }
        }
        const char *end = *p == '"' ? strchr(p + 1, '"') : NULL; /* a \" ends it as well */
        if (!end) goto bad;
        char *string = hexCopy(p + 1, end);
        HexUnit *units = string ? realloc(format->units, (format->count + 1) * sizeof(*units)) : NULL;
        if (!units) {
            free(string);
            return hexNoMemory();
        }
        char *to = string;
        for (const char *from = string; *from; from++) {
            if (*from == '\\' && from[1]) {
                static const char kLetters[] = "abfnrtv", kMeans[] = "\a\b\f\n\r\t\v";
                const char *letter = strchr(kLetters, *++from);
                *to++ = letter ? kMeans[letter - kLetters] : *from;
            } else {
                *to++ = *from;
            }
        }
        *to = '\0';
        format->units = units;
        units[format->count++] = unit;
        const bool split = hexSplit(&units[format->count - 1], string);
        free(string);
        if (!split) return false;
        p = end + 1;
    }
    return true;
bad:
    fprintf(stderr, "%s: bad format {%s}\n", hexName, text);
    return false;
}

static bool hexAddFile(HexFormats *all, const char *name) {
    FILE *in = smallclueAppOpenRead(name);
    if (!in) {
        fprintf(stderr, "%s: can't read %s: %s\n", hexName, name, strerror(errno));
        return false;
    }
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    bool good = true;
    while (good && (n = getline(&line, &room, in)) != -1) {
        if (n && line[n - 1] == '\n') line[n - 1] = '\0';
        const char *text = hexBlanks(line);
        if (*text && *text != '#') good = hexAddFormat(all, text);
    }
    free(line);
    fclose(in);
    return good;
}

/* The block is as long as the longest format, and the last unit of a shorter one is repeated to fill it, unless it says
 * how often. */
static bool hexMeasure(HexFormats *all) {
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < all->count; i++) {
            HexFormat *format = &all->formats[i];
            size_t size = 0;
            for (size_t j = 0; j < format->count; j++) {
                HexUnit *unit = &format->units[j];
                if (unit->reps > HEX_BLOCK_MAX || unit->bytes > HEX_BLOCK_MAX ||
                    size + (uintmax_t)unit->reps * unit->bytes > HEX_BLOCK_MAX) {
                    fprintf(stderr, "%s: the format is too long\n", hexName);
                    return false;
                }
                size += unit->reps * unit->bytes;
                if (unit->at_end) all->at_end = unit;
            }
            if (!pass) {
                if (size > all->block) all->block = size;
            } else if (format->count) {
                HexUnit *last = &format->units[format->count - 1];
                if (size < all->block && !last->reps_given && last->bytes) last->reps += (all->block - size) / last->bytes;
            }
        }
    }
    return true;
}

static void hexFree(HexFormats *all) {
    for (size_t i = 0; i < all->count; i++) {
        for (size_t j = 0; j < all->formats[i].count; j++) {
            HexUnit *unit = &all->formats[i].units[j];
            for (size_t k = 0; k < unit->count; k++) {
                free(unit->pieces[k].text);
                free(unit->pieces[k].as_string);
            }
            free(unit->pieces);
        }
        free(all->formats[i].units);
    }
    free(all->formats);
}

static void hexValue(const HexPiece *piece, uintmax_t at, const unsigned char *data) {
    static const char *const kEscapes[] = {"\\0", NULL, NULL, NULL, NULL, NULL, NULL, "\\a", "\\b", "\\t", "\\n", "\\v", "\\f", "\\r"};
    static const char *const kNames[] = {"nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs",  "ht",  "lf",
                                         "vt",  "ff",  "cr",  "so",  "si",  "dle", "dc1", "dc2", "dc3", "dc4", "nak",
                                         "syn", "etb", "can", "em",  "sub", "esc", "fs",  "gs",  "rs",  "us"};
    const bool printable = *data >= 32 && *data < 127;
    char code[4];
    union { uint8_t u1; int8_t s1; uint16_t u2; int16_t s2; uint32_t u4; int32_t s4; uint64_t u8; int64_t s8; float f; double d; } v;
    if (piece->bytes <= sizeof(v)) memcpy(&v, data, piece->bytes);
    switch (piece->kind) {
    case 'a': printf(piece->text, at); break;
    case 'd':
        printf(piece->text, (intmax_t)(piece->bytes == 1 ? v.s1 : piece->bytes == 2 ? v.s2 : piece->bytes == 4 ? v.s4 : v.s8));
        break;
    case 'u':
        printf(piece->text, (uintmax_t)(piece->bytes == 1 ? v.u1 : piece->bytes == 2 ? v.u2 : piece->bytes == 4 ? v.u4 : v.u8));
        break;
    case 'f': printf(piece->text, piece->bytes == 4 ? (double)v.f : v.d); break;
    case 'c': printf(piece->text, *data); break;
    case 's': printf(piece->text, (const char *)data); break; /* the block has a \0 behind it */
    case 'P': printf(piece->text, printable ? *data : '.'); break;
    default:
        if (printable) {
            printf(piece->text, *data);
        } else if (piece->kind == 'C') {
            snprintf(code, sizeof(code), "%03o", *data);
            printf(piece->as_string, *data < 14 && kEscapes[*data] ? kEscapes[*data] : code);
        } else {
            snprintf(code, sizeof(code), "%02x", *data);
            printf(piece->as_string, *data < 32 ? kNames[*data] : *data == 127 ? "del" : code);
        }
    }
}

/* One block in one format. Of it, `have` bytes are there: a value that begins behind them is left blank. */
static void hexShow(const HexFormat *format, uintmax_t at, const unsigned char *block, size_t have, size_t size) {
    size_t used = 0;
    for (size_t i = 0; i < format->count && !format->units[i].at_end; i++) {
        const HexUnit *unit = &format->units[i];
        for (size_t rep = 0; rep < unit->reps; rep++) {
            for (size_t j = 0; j < unit->count; j++) {
                const HexPiece *piece = &unit->pieces[j];
                if (piece->kind == 'T') {
                    size_t n = strlen(piece->text);
                    /* The last of several has no blank behind it. */
                    if (unit->reps > 1 && rep + 1 == unit->reps && j + 1 == unit->count && isspace((unsigned char)piece->text[n - 1])) n--;
                    fwrite(piece->text, 1, n, stdout);
                } else if (have < size && used >= have) {
                    printf(piece->as_string, "");
                } else {
                    hexValue(piece, at + used, block + used);
                }
                used += piece->bytes;
            }
        }
    }
}

static bool hexDump(HexFormats *all, HexInput *h, bool everything) {
    if (!hexMeasure(all)) return false;
    const size_t size = all->block;
    if (!size) return true;
    unsigned char *block = calloc(1, size + 1), *before = calloc(1, size + 1);
    bool has_before = false, starred = false;
    uintmax_t at = 0;
    size_t n = 0;
    if (!block || !before) hexNoMemory();
    while (block && before && (n = hexRead(h, block, size)) && !ferror(stdout)) {
        if (h->skipped) {
            at += h->skipped;
            h->skipped = 0;
        }
        memset(block + n, 0, size - n);
        if (!everything && n == size && has_before && !memcmp(block, before, size)) {
            if (!starred) puts("*");
            starred = true;
        } else {
            for (size_t i = 0; i < all->count; i++) hexShow(&all->formats[i], at, block, n, size);
            starred = false;
            unsigned char *other = before;
            before = block;
            block = other;
            has_before = true;
        }
        at += n;
    }
    at += h->skipped;
    if (at && all->at_end) {
        for (size_t i = 0; i < all->at_end->count; i++) {
            const HexPiece *piece = &all->at_end->pieces[i];
            if (piece->kind == 'T') fputs(piece->text, stdout);
            else if (piece->kind == 'a') printf(piece->text, at);
        }
    }
    const bool good = block && before;
    free(block);
    free(before);
    return good;
}

/* The ready-made ones. */
static bool hexAddOwn(HexFormats *all, int option) {
    const char *address = option == 'C' ? "\"%08.8_Ax\\n\"" : "\"%07.7_Ax\\n\"", *line;
    switch (option) {
    case 'C': line = "\"%08.8_ax  \" 8/1 \"%02x \" \"  \" 8/1 \"%02x \" \"  |\" "; break;
    case 'b': line = "\"%07.7_ax \" 16/1 \"%03o \" \"\\n\""; break;
    case 'c': line = "\"%07.7_ax \" 16/1 \"%3_c \" \"\\n\""; break;
    case 'd': line = "\"%07.7_ax \" 8/2 \"  %05u \" \"\\n\""; break;
    case 'o': line = "\"%07.7_ax \" 8/2 \" %06o \" \"\\n\""; break;
    case 'x': line = "\"%07.7_ax \" 8/2 \"   %04x \" \"\\n\""; break;
    default: line = "\"%07.7_ax \" 8/2 \"%04x \" \"\\n\""; break;
    }
    return hexAddFormat(all, address) && hexAddFormat(all, line) && (option != 'C' || hexAddFormat(all, "16/1 \"%_p\" \"|\\n\""));
}

static const GnuLongOpt hexLongs[] = {
    {"one-byte-octal", GNU_NO_ARG, 'b'}, {"one-byte-char", GNU_NO_ARG, 'c'}, {"canonical", GNU_NO_ARG, 'C'},
    {"two-bytes-decimal", GNU_NO_ARG, 'd'}, {"two-bytes-octal", GNU_NO_ARG, 'o'}, {"two-bytes-hex", GNU_NO_ARG, 'x'},
    {"format", GNU_REQ_ARG, 'e'}, {"format-file", GNU_REQ_ARG, 'f'},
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
    const char *slash = argc ? strrchr(argv[0], '/') : NULL;
    const bool canonical = argc && !strcmp(slash ? slash + 1 : argv[0], "hd");
    hexName = canonical ? "hd" : "hexdump";
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, hexName, "bcCdoxe:f:n:s:vhV", hexLongs, sizeof(hexLongs) / sizeof(hexLongs[0]));
    HexFormats all = {0};
    HexInput h = {0};
    bool everything = false;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'b': case 'c': case 'C': case 'd': case 'o': case 'x':
            status = !hexAddOwn(&all, c);
            break;
        case 'n': case 's': {
            uintmax_t n;
            if (!hexNumber(g.arg, &n)) {
                fprintf(stderr, "%s: failed to parse %s: '%s': %s\n", hexName, c == 'n' ? "length" : "offset", g.arg, strerror(EINVAL));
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
        case 'e': status = !hexAddFormat(&all, g.arg); break;
        case 'f': status = !hexAddFile(&all, g.arg); break;
        case 1: case 'h':
            fputs("Usage:\n hexdump [options] <file>...\n hd [options] <file>...\n\n"
                  "Display file contents in hexadecimal, decimal, octal, or ascii.\n\nOptions:\n"
                  " -b, --one-byte-octal      one-byte octal display\n"
                  " -c, --one-byte-char       one-byte character display\n"
                  " -C, --canonical           canonical hex+ASCII display\n"
                  " -d, --two-bytes-decimal   two-byte decimal display\n"
                  " -o, --two-bytes-octal     two-byte octal display\n"
                  " -x, --two-bytes-hex       two-byte hexadecimal display\n"
                  " -e, --format <format>     format string to be used for displaying data\n"
                  " -f, --format-file <file>  file that contains format strings\n"
                  " -n, --length <length>     interpret only length bytes of input\n"
                  " -s, --skip <offset>       skip offset bytes from the beginning\n"
                  " -v, --no-squeezing        output identical lines\n\n"
                  " -h, --help                display this help\n"
                  " -V, --version             display version\n", stdout);
            goto done;
        case 2: case 'V': puts("hexdump (SmallCLUE) 2.39"); goto done;
        default:
            fprintf(stderr, "Try '%s --help' for more information.\n", hexName);
            status = 1;
        }
    }
    if (status) goto done;
    if (!all.count && !hexAddOwn(&all, canonical ? 'C' : 0)) {
        status = 1;
        goto done;
    }
    char dash[] = "-";
    char *alone[] = {dash};
    h.names = g.nops ? g.ops : alone;
    h.count = g.nops ? g.nops : 1;
    if (!hexDump(&all, &h, everything)) h.status = 1;
    if (h.in && h.in != stdin) fclose(h.in);
    if (h.at && !h.opened) fprintf(stderr, "%s: all input file arguments failed\n", hexName);
    status = h.status;
done:
    hexFree(&all);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError(hexName, errno);
        status = 1;
    }
    return status;
}
