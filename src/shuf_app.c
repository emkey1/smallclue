/*
 * shuf: GNU coreutils 9 compatible, but for which order comes out of a given --random-source. Lines, the arguments (-e)
 * or the numbers of a range (-i), all of them or -n of them, each once or again and again (-r).
 */

#include "shuf_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_size.h"
#include "gnu_util.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

typedef struct {
    FILE *source;
    const char *name;
    unsigned char bytes[256];
    size_t left;
    bool failed;
} ShufRandom;

/* A number below LIMIT, each as likely. */
static uintmax_t shufPick(ShufRandom *r, uintmax_t limit) {
    if (limit < 2) return 0;
    const uintmax_t top = UINTMAX_MAX - UINTMAX_MAX % limit;
    uintmax_t n = 0;
    do {
        if (r->left < sizeof(n)) {
            size_t got = r->source ? fread(r->bytes, 1, sizeof(r->bytes), r->source)
                                   : gnuRandom(r->bytes, sizeof(r->bytes)) ? sizeof(r->bytes) : 0;
            r->left = got;
            if (got < sizeof(n)) {
                if (!r->failed) {
                    fprintf(stderr, "shuf: %s: %s\n", r->name ? r->name : "random numbers",
                            r->source && !ferror(r->source) ? "end of file" : strerror(errno));
                }
                r->failed = true;
                return 0;
            }
        }
        r->left -= sizeof(n);
        memcpy(&n, r->bytes + r->left, sizeof(n));
    } while (n >= top);
    return n % limit;
}

static const GnuLongOpt shufLongs[] = {
    {"echo", GNU_NO_ARG, 'e'}, {"input-range", GNU_REQ_ARG, 'i'}, {"head-count", GNU_REQ_ARG, 'n'},
    {"output", GNU_REQ_ARG, 'o'}, {"random-source", GNU_REQ_ARG, 3}, {"repeat", GNU_NO_ARG, 'r'},
    {"zero-terminated", GNU_NO_ARG, 'z'}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

static bool shufNumber(const char *s, size_t n, uintmax_t *out) {
    char text[64];
    if (!n || n >= sizeof(text)) return false;
    memcpy(text, s, n);
    text[n] = '\0';
    char *end;
    errno = 0;
    *out = strtoumax(text, &end, 10);
    return isdigit((unsigned char)*text) && !*end && !errno;
}

int smallclueShufCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "shuf", "ei:n:o:rz", shufLongs, sizeof(shufLongs) / sizeof(shufLongs[0]));
    bool echo = false, range = false, repeat = false, usage = false;
    uintmax_t low = 0, high = 0, wanted = UINTMAX_MAX;
    const char *out_name = NULL;
    ShufRandom random = {0};
    char end = '\n';
    char q[256];
    char **items = NULL;
    size_t *lengths = NULL;
    size_t count = 0;
    char *text = NULL;
    FILE *out = stdout;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'e': echo = true; break;
        case 'i': {
            const char *dash = strchr(g.arg, '-');
            if (range) {
                fputs("shuf: multiple -i options specified\n", stderr);
                status = 1;
            } else if (!dash || !shufNumber(g.arg, (size_t)(dash - g.arg), &low) || !shufNumber(dash + 1, strlen(dash + 1), &high) ||
                       (low > high && low != high + 1)) {
                fprintf(stderr, "shuf: invalid input range: %s\n", gnuQuoteLocale(g.arg, q, sizeof(q)));
                status = 1;
            }
            range = true;
            break;
        }
        case 'n': {
            uintmax_t n = 0;
            int rc = shufNumber(g.arg, strlen(g.arg), &n) ? 0 : isdigit((unsigned char)*g.arg) && errno == ERANGE ? 2 : 1;
            if (rc == 1) {
                fprintf(stderr, "shuf: invalid line count: %s\n", gnuQuoteLocale(g.arg, q, sizeof(q)));
                status = 1;
            } else if (!rc && n < wanted) {
                wanted = n;
            }
            break;
        }
        case 'o':
            if (out_name && strcmp(out_name, g.arg)) {
                fputs("shuf: multiple output files specified\n", stderr);
                status = 1;
            }
            out_name = g.arg;
            break;
        case 3: random.name = g.arg; break;
        case 'r': repeat = true; break;
        case 'z': end = '\0'; break;
        case 1:
            fputs("Usage: shuf [OPTION]... [FILE]\n"
                  "  or:  shuf -e [OPTION]... [ARG]...\n"
                  "  or:  shuf -i LO-HI [OPTION]...\n"
                  "Write a random permutation of the input lines to standard output.\n\n"
                  "With no FILE, or when FILE is -, read standard input.\n\n"
                  "  -e, --echo                treat each ARG as an input line\n"
                  "  -i, --input-range=LO-HI   treat each number LO through HI as an input line\n"
                  "  -n, --head-count=COUNT    output at most COUNT lines\n"
                  "  -o, --output=FILE         write result to FILE instead of standard output\n"
                  "      --random-source=FILE  get random bytes from FILE\n"
                  "  -r, --repeat              output lines can be repeated\n"
                  "  -z, --zero-terminated     line delimiter is NUL, not newline\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
            goto done;
        case 2: puts("shuf (SmallCLUE) 9.4"); goto done;
        default: usage = true; status = 1;
        }
    }
    if (!status && echo && range) {
        fputs("shuf: cannot combine -e and -i options\n", stderr);
        usage = true;
        status = 1;
    }
    if (!status && !echo && g.nops > (range ? 0 : 1)) {
        fprintf(stderr, "shuf: extra operand %s\n", gnuQuoteLocale(g.ops[range ? 0 : 1], q, sizeof(q)));
        usage = true;
        status = 1;
    }
    if (usage) fputs("Try 'shuf --help' for more information.\n", stderr);
    if (status) goto done;

    uintmax_t total;
    if (echo) {
        items = g.ops;
        total = (uintmax_t)g.nops;
    } else if (range) {
        total = high - low + 1;
        if (!total && low <= high) total = UINTMAX_MAX;
    } else {
        FILE *in = !g.nops || !strcmp(g.ops[0], "-") ? stdin : smallclueAppOpenRead(g.ops[0]);
        if (!in) {
            fprintf(stderr, "shuf: %s: %s\n", gnuQuoteMaybe(g.ops[0], q, sizeof(q)), strerror(errno));
            status = 1;
            goto done;
        }
        size_t length = 0, room = 0, got;
        do {
            if (room - length < 65536) text = gnuGrow(text, room = room * 2 + 131072);
            length += got = fread(text + length, 1, room - length - 1, in);
        } while (got);
        if (ferror(in)) {
            fprintf(stderr, "shuf: read error: %s\n", strerror(errno));
            status = 1;
        }
        if (in != stdin) fclose(in);
        else clearerr(stdin);
        if (status) goto done;
        size_t item_room = 0;
        for (size_t at = 0; at < length;) {
            char *stop = memchr(text + at, end, length - at);
            if (count == item_room) {
                item_room = item_room ? item_room * 2 : 256;
                items = gnuGrow(items, item_room * sizeof(*items));
                lengths = gnuGrow(lengths, item_room * sizeof(*lengths));
            }
            items[count] = text + at;
            lengths[count] = stop ? (size_t)(stop - text) - at : length - at;
            at += lengths[count++] + 1;
        }
        total = count;
    }
    if (random.name && !(random.source = smallclueAppOpenRead(random.name))) {
        fprintf(stderr, "shuf: %s: %s\n", gnuQuoteMaybe(random.name, q, sizeof(q)), strerror(errno));
        status = 1;
        goto done;
    }
    if (out_name && !(out = fopen(out_name, "w"))) {
        fprintf(stderr, "shuf: %s: %s\n", gnuQuoteMaybe(out_name, q, sizeof(q)), strerror(errno));
        out = stdout;
        status = 1;
        goto done;
    }
    if (repeat && wanted && !total) {
        fputs("shuf: no lines to repeat\n", stderr);
        status = 1;
        goto done;
    }
    if (!repeat && wanted > total) wanted = total;
    /* The order: where[i] is what stands at place i once that has been changed. With few taken from many a table of
     * what has changed is enough. */
    uintmax_t *keys = NULL, *where = NULL;
    size_t slots = 0;
    const bool sparse = !repeat && total > 65536 && wanted < total / 8;
    if (!repeat && wanted) {
        if (sparse) {
            for (slots = 64; slots < wanted * 4; slots *= 2) { }
            keys = gnuCalloc(slots, sizeof(*keys)); /* place + 1 */
            where = gnuAlloc(slots * sizeof(*where));
        } else {
            if (total > SIZE_MAX / sizeof(*where)) (void)gnuAlloc(SIZE_MAX / 2);
            where = gnuAlloc((size_t)total * sizeof(*where));
            for (uintmax_t i = 0; i < total; i++) where[i] = i;
        }
    }
    for (uintmax_t i = 0; i < wanted && !random.failed && !ferror(out); i++) {
        uintmax_t chosen;
        if (repeat) {
            chosen = shufPick(&random, total);
            if (!(i & 1023)) gnuKillPoint();
        } else {
            uintmax_t place = i + shufPick(&random, total - i);
            if (random.failed) break;
            if (!sparse) {
                chosen = where[place];
                where[place] = where[i];
            } else {
                size_t at = (size_t)((place * 0x9E3779B97F4A7C15ULL) >> 20) & (slots - 1);
                while (keys[at] && keys[at] != place + 1) at = (at + 1) & (slots - 1);
                chosen = keys[at] ? where[at] : place;
                size_t first = (size_t)((i * 0x9E3779B97F4A7C15ULL) >> 20) & (slots - 1);
                while (keys[first] && keys[first] != i + 1) first = (first + 1) & (slots - 1);
                uintmax_t moved = keys[first] ? where[first] : i;
                keys[at] = place + 1;
                where[at] = moved;
            }
        }
        if (random.failed) break;
        if (range) fprintf(out, "%ju", low + chosen);
        else if (lengths) fwrite(items[chosen], 1, lengths[chosen], out);
        else fputs(items[chosen], out);
        putc(end, out);
    }
    free(keys);
    free(where);
    if (random.failed) status = 1;
done:
    if (random.source) fclose(random.source);
    if (!echo) free(items);
    free(lengths);
    free(text);
    gnuGetoptFree(&g);
    if ((out == stdout ? fflush(out) : fclose(out)) != 0 && status == 0) {
        gnuWriteError("shuf", errno);
        status = 1;
    }
    return status;
}
