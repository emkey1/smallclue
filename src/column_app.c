/*
 * column: util-linux's, for what scripts use of it. Fills the width with a list, down or with -x across; and -t makes a
 * table, with -s, -o, -N, -R, -H, -d, -L and -l.
 */

#include "column_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <wchar.h>

typedef struct {
    char **cells;
    size_t count;
} ColumnRow;

static size_t columnWidth(const char *s) {
    const size_t length = strlen(s);
    size_t width = 0;
    for (size_t i = 0; i < length;) {
        size_t n = gnuUtf8SeqLen((const unsigned char *)s + i, length - i);
        if (n > 1) {
            unsigned long c = (unsigned char)s[i] & (0x7f >> n);
            for (size_t k = 1; k < n; k++) c = c << 6 | ((unsigned char)s[i + k] & 0x3f);
            /* The combining marks take no room of their own, and what is written in squares takes two. */
            if (!((c >= 0x300 && c < 0x370) || (c >= 0x200b && c < 0x2010) || (c >= 0xfe00 && c < 0xfe10))) {
                width += 1 + ((c >= 0x1100 && c < 0x1160) || (c >= 0x2e80 && c < 0xa4d0) || (c >= 0xac00 && c < 0xd7a4) ||
                              (c >= 0xf900 && c < 0xfb00) || (c >= 0xff00 && c < 0xff61) || (c >= 0x1f300 && c < 0x1f650) ||
                              (c >= 0x1f900 && c < 0x1fa00) || (c >= 0x20000 && c < 0x40000));
            }
        } else {
            width += (unsigned char)s[i] >= 32 && s[i] != 127;
        }
        i += n ? n : 1;
    }
    return width;
}

static void columnAddCell(ColumnRow *row, char *cell) {
    if (!(row->count & 7)) row->cells = gnuGrow(row->cells, (row->count + 8) * sizeof(*row->cells));
    row->cells[row->count++] = cell;
}

static size_t columnTerminal(void) {
    const char *text = getenv("COLUMNS");
    if (text && isdigit((unsigned char)*text) && atol(text) > 0) return (size_t)atol(text);
    struct winsize size;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col) return size.ws_col;
    return 80;
}

/* The columns that a list names, by number or by the name that -N gave. "-" is all without a name, "0" is all. */
static bool columnMark(const char *option, const char *list, bool *marks, size_t count, char **names, size_t name_count) {
    char *copy = gnuStrdup(list), *save = NULL;
    bool ok = true;
    for (char *item = strtok_r(copy, ",", &save); ok && item; item = strtok_r(NULL, ",", &save)) {
        char *end;
        unsigned long n = strtoul(item, &end, 10);
        size_t found = count;
        if (!strcmp(item, "0") || !strcmp(item, "-")) {
            for (size_t i = 0; i < count; i++) marks[i] = marks[i] || *item == '0' || i >= name_count;
            continue;
        }
        for (size_t i = 0; i < name_count && i < count; i++) {
            if (!strcmp(names[i], item)) found = i;
        }
        if (found == count && isdigit((unsigned char)*item) && !*end) found = n - 1;
        else if (found == count) ok = false;
        if (found < count) marks[found] = true;
        if (!ok) fprintf(stderr, "column: undefined column name '%s' in --table-%s\n", item, option);
    }
    free(copy);
    return ok;
}

static const GnuLongOpt columnLongs[] = {
    {"columns", GNU_REQ_ARG, 'c'}, {"fillrows", GNU_NO_ARG, 'x'}, {"help", GNU_NO_ARG, 1}, {"keep-empty-lines", GNU_NO_ARG, 'L'},
    {"output-separator", GNU_REQ_ARG, 'o'}, {"output-width", GNU_REQ_ARG, 'c'}, {"separator", GNU_REQ_ARG, 's'},
    {"table", GNU_NO_ARG, 't'}, {"table-columns", GNU_REQ_ARG, 'N'}, {"table-columns-limit", GNU_REQ_ARG, 'l'},
    {"table-hide", GNU_REQ_ARG, 'H'}, {"table-noheadings", GNU_NO_ARG, 'd'}, {"table-right", GNU_REQ_ARG, 'R'},
    {"version", GNU_NO_ARG, 2},
};

int smallclueColumnCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "column", "c:dhH:l:LN:o:R:s:txV", columnLongs, sizeof(columnLongs) / sizeof(columnLongs[0]));
    bool table = false, across = false, keep_empty = false, no_heading = false;
    const char *separator = NULL, *between = "  ", *right = NULL, *hidden = NULL, *headings = NULL, *needs_table = NULL;
    size_t width = 0, limit = 0, row_count = 0, row_room = 0, columns = 0;
    ColumnRow *rows = NULL;
    size_t *widths = NULL;
    bool *is_right = NULL, *is_hidden = NULL;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'c': case 'l': {
            char *end;
            unsigned long n = strtoul(g.arg, &end, 10);
            if (!isdigit((unsigned char)*g.arg) || *end || (!n && c == 'l')) {
                fprintf(stderr, "column: invalid columns argument: '%s'\n", g.arg);
                status = 1;
            }
            if (c == 'c') width = n;
            else limit = n;
            if (c == 'l') needs_table = "table-columns-limit";
            break;
        }
        case 'd': no_heading = true; needs_table = "table-noheadings"; break;
        case 'H': hidden = g.arg; needs_table = "table-hide"; break;
        case 'L': keep_empty = true; break;
        case 'N': headings = g.arg; needs_table = "table-columns"; break;
        case 'o': between = g.arg; break;
        case 'R': right = g.arg; needs_table = "table-right"; break;
        case 's': separator = g.arg; break;
        case 't': table = true; break;
        case 'x': across = true; break;
        case 1: case 'h':
            fputs("Usage:\n column [options] [<file>...]\n\nColumnate lists.\n\nOptions:\n"
                  " -t, --table                      create a table\n"
                  " -N, --table-columns <names>      comma separated columns names\n"
                  " -l, --table-columns-limit <num>  maximal number of input columns\n"
                  " -d, --table-noheadings           don't print header\n"
                  " -R, --table-right <columns>      right align text in these columns\n"
                  " -H, --table-hide <columns>       don't print the columns\n"
                  " -L, --keep-empty-lines           don't ignore empty lines\n\n"
                  " -c, --output-width <width>       width of output in number of characters\n"
                  " -o, --output-separator <string>  columns separator for table output (default is two spaces)\n"
                  " -s, --separator <string>         possible table delimiters\n"
                  " -x, --fillrows                   fill rows before columns\n\n"
                  " -h, --help                       display this help\n"
                  " -V, --version                    display version\n", stdout);
            goto done;
        case 2: case 'V': puts("column (SmallCLUE) 2.39"); goto done;
        default:
            fputs("Try 'column --help' for more information.\n", stderr);
            status = 1;
        }
    }
    if (!status && needs_table && !table) {
        fprintf(stderr, "column: option --table required for all --table-*\n");
        status = 1;
    }
    if (status) goto done;

    char *line = NULL;
    size_t line_room = 0;
    for (int f = 0; f < (g.nops ? g.nops : 1); f++) {
        const bool is_stdin = !g.nops || !strcmp(g.ops[f], "-");
        FILE *in = is_stdin ? stdin : smallclueAppOpenRead(g.ops[f]);
        if (!in) {
            fprintf(stderr, "column: %s: %s\n", g.ops[f], strerror(errno));
            status = 1;
            continue;
        }
        ssize_t n;
        while ((n = getline(&line, &line_room, in)) >= 0) {
            if (n && line[n - 1] == '\n') line[--n] = '\0';
            const char *start = line + strspn(line, " \t\r\v\f");
            if (!*start && !keep_empty) continue;
            if (row_count == row_room) rows = gnuGrow(rows, (row_room = row_room * 2 + 64) * sizeof(*rows));
            ColumnRow *row = &rows[row_count++];
            *row = (ColumnRow){NULL, 0};
            if (!table) {
                columnAddCell(row, gnuStrdup(line));
                continue;
            }
            const char *p = separator ? line : start;
            while (*start) {
                if (!separator && !*p) break;
                size_t length = limit && row->count + 1 == limit ? strlen(p) : strcspn(p, separator ? separator : " \t\r\v\f");
                columnAddCell(row, gnuStrndup(p, length));
                p += length;
                if (!*p) break;
                p++;
                if (!separator) p += strspn(p, " \t\r\v\f");
            }
            if (row->count > columns) columns = row->count;
        }
        if (ferror(in)) {
            fprintf(stderr, "column: read failed: %s\n", strerror(errno));
            status = 1;
        }
        if (is_stdin) clearerr(stdin);
        else fclose(in);
    }
    free(line);
    if (!row_count) goto done;

    if (table) {
        ColumnRow heading = {NULL, 0};
        if (headings) {
            char *copy = gnuStrdup(headings), *save = NULL;
            for (char *name = strtok_r(copy, ",", &save); name; name = strtok_r(NULL, ",", &save)) columnAddCell(&heading, gnuStrdup(name));
            free(copy);
            if (heading.count > columns) columns = heading.count;
        }
        is_right = gnuCalloc(columns + 1, sizeof(*is_right));
        is_hidden = gnuCalloc(columns + 1, sizeof(*is_hidden));
        widths = gnuCalloc(columns + 1, sizeof(*widths));
        if ((right && !columnMark("right", right, is_right, columns, heading.cells, heading.count)) ||
            (hidden && !columnMark("hide", hidden, is_hidden, columns, heading.cells, heading.count))) {
            status = 1;
        }
        const bool shows_heading = heading.count && !no_heading;
        size_t last = columns;
        for (size_t i = 0; i < columns; i++) {
            if (!is_hidden[i]) last = i;
        }
        for (size_t r = 0; r < row_count + shows_heading; r++) {
            const ColumnRow *row = r < row_count ? &rows[r] : &heading;
            for (size_t i = 0; i < row->count; i++) {
                size_t w = columnWidth(row->cells[i]);
                if (w > widths[i]) widths[i] = w;
            }
        }
        for (size_t r = 0; !status && r < row_count + shows_heading; r++) {
            const ColumnRow *row = !shows_heading ? &rows[r] : r ? &rows[r - 1] : &heading;
            for (size_t i = 0; i < columns; i++) {
                if (is_hidden[i]) continue;
                const char *cell = i < row->count ? row->cells[i] : "";
                size_t blanks = widths[i] - columnWidth(cell);
                if (is_right[i]) printf("%*s", (int)blanks, "");
                fputs(cell, stdout);
                if (i == last) break;
                if (!is_right[i]) printf("%*s", (int)blanks, "");
                fputs(between, stdout);
            }
            putchar('\n');
        }
        for (size_t i = 0; i < heading.count; i++) free(heading.cells[i]);
        free(heading.cells);
        goto done;
    }

    /* A list. The columns are as wide as the longest and lie on tab stops. */
    size_t longest = 0;
    for (size_t r = 0; r < row_count; r++) {
        size_t w = columnWidth(rows[r].cells[0]);
        if (w > longest) longest = w;
    }
    if (!width) width = columnTerminal();
    longest = (longest + 8) & ~(size_t)7;
    const size_t across_count = longest >= width ? 1 : width / longest;
    const size_t down = (row_count + across_count - 1) / across_count;
    for (size_t r = 0; r < down; r++) {
        size_t column = 0, end = longest;
        for (size_t k = 0; k < across_count; k++) {
            size_t i = across ? r * across_count + k : r + k * down;
            size_t next = across ? i + 1 : i + down;
            if (i >= row_count) break;
            fputs(rows[i].cells[0], stdout);
            column += columnWidth(rows[i].cells[0]);
            if (next >= row_count || k + 1 == across_count) {
                if (across_count == 1 || next >= row_count || !across) break;
            }
            if (k + 1 == across_count) break;
            for (size_t stop; (stop = (column + 8) & ~(size_t)7) <= end; column = stop) putchar('\t');
            end += longest;
        }
        putchar('\n');
    }
done:
    for (size_t r = 0; r < row_count; r++) {
        for (size_t i = 0; i < rows[r].count; i++) free(rows[r].cells[i]);
        free(rows[r].cells);
    }
    free(rows);
    free(widths);
    free(is_right);
    free(is_hidden);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("column", errno);
        status = 1;
    }
    return status;
}
