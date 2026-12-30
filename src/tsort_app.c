/*
 * tsort: GNU coreutils 9 compatible, in the order as well: what has nothing before it comes in the order of the names,
 * and then what each one sets free, the last pair first. A loop is reported and one of its pairs left out.
 */

#include "tsort_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>

typedef struct TsortPair {
    struct TsortItem *item;
    struct TsortPair *next;
} TsortPair;

typedef struct TsortItem {
    const char *name;
    bool done;
    size_t before;
    struct TsortItem *link;
    TsortPair *after;
} TsortItem;

static int tsortByName(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static TsortItem *tsortFind(TsortItem *items, size_t count, const char *name) {
    size_t low = 0, high = count;
    while (low < high) {
        size_t middle = (low + high) / 2;
        int difference = strcmp(name, items[middle].name);
        if (!difference) return &items[middle];
        if (difference < 0) high = middle;
        else low = middle + 1;
    }
    return NULL;
}

/* One step on the way back from an item that waits: true once a loop has been found, told and opened. */
static bool tsortFollow(TsortItem *item, TsortItem **loop) {
    if (item->done || !item->before) return false;
    if (!*loop) {
        *loop = item;
        return false;
    }
    for (TsortPair **p = &item->after; *p; p = &(*p)->next) {
        if ((*p)->item != *loop) continue;
        if (!item->link) {
            item->link = *loop;
            *loop = item;
            return false;
        }
        while (*loop) {
            TsortItem *next = (*loop)->link;
            fprintf(stderr, "tsort: %s\n", (*loop)->name);
            if (*loop == item) {
                (*p)->item->before--;
                *p = (*p)->next;
                break;
            }
            (*loop)->link = NULL;
            *loop = next;
        }
        while (*loop) {
            TsortItem *next = (*loop)->link;
            (*loop)->link = NULL;
            *loop = next;
        }
        return true;
    }
    return false;
}

static const GnuLongOpt tsortLongs[] = {{"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2}};

int smallclueTsortCommand(int argc, char **argv) {
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "tsort", "w", tsortLongs, 2);
    int c, status = 0;
    char q[256];
    char *text = NULL, **words = NULL, **sorted = NULL;
    TsortItem *items = NULL;
    TsortPair *pairs = NULL;
    while ((c = gnuGetopt(&g)) != -1) {
        if (c == 'w') continue;
        if (c == 1) {
            fputs("Usage: tsort [OPTION] [FILE]\n"
                  "Write totally ordered list consistent with the partial ordering in FILE.\n\n"
                  "With no FILE, or when FILE is -, read standard input.\n\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
        } else if (c == 2) {
            puts("tsort (SmallCLUE) 9.4");
        } else {
            fputs("Try 'tsort --help' for more information.\n", stderr);
            status = 1;
        }
        goto done;
    }
    if (g.nops > 1) {
        fprintf(stderr, "tsort: extra operand %s\nTry 'tsort --help' for more information.\n", gnuQuoteLocale(g.ops[1], q, sizeof(q)));
        status = 1;
        goto done;
    }
    const char *name = g.nops ? g.ops[0] : "-";
    FILE *in = !strcmp(name, "-") ? stdin : smallclueAppOpenRead(name);
    if (!in) {
        fprintf(stderr, "tsort: %s: %s\n", gnuQuoteMaybe(name, q, sizeof(q)), strerror(errno));
        status = 1;
        goto done;
    }
    size_t length = 0, room = 0, got;
    do {
        if (room - length < 65536) text = gnuGrow(text, room = room * 2 + 131072);
        length += got = fread(text + length, 1, room - length - 1, in);
    } while (got);
    text[length] = '\0';
    if (ferror(in)) {
        fprintf(stderr, "tsort: %s: %s\n", gnuQuoteMaybe(name, q, sizeof(q)), strerror(errno));
        status = 1;
    }
    if (in != stdin) fclose(in);
    else clearerr(stdin);
    if (status) goto done;

    size_t word_count = 0, word_room = 0, item_count = 0;
    for (size_t i = 0; i < length;) {
        while (i < length && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n')) i++;
        if (i == length) break;
        if (word_count == word_room) words = gnuGrow(words, (word_room = word_room * 2 + 256) * sizeof(*words));
        words[word_count++] = text + i;
        while (i < length && text[i] != ' ' && text[i] != '\t' && text[i] != '\n') i++;
        text[i++] = '\0';
    }
    if (word_count % 2) {
        fprintf(stderr, "tsort: %s: input contains an odd number of tokens\n", gnuQuoteMaybe(name, q, sizeof(q)));
        status = 1;
        goto done;
    }
    sorted = gnuAlloc((word_count + 1) * sizeof(*sorted));
    if (word_count) memcpy(sorted, words, word_count * sizeof(*sorted));
    qsort(sorted, word_count, sizeof(*sorted), tsortByName);
    items = gnuCalloc(word_count + 1, sizeof(*items));
    for (size_t i = 0; i < word_count; i++) {
        if (!i || strcmp(sorted[i], sorted[i - 1])) items[item_count++].name = sorted[i];
    }
    pairs = gnuCalloc(word_count / 2 + 1, sizeof(*pairs));
    for (size_t i = 0; i < word_count; i += 2) {
        TsortItem *first = tsortFind(items, item_count, words[i]), *second = tsortFind(items, item_count, words[i + 1]);
        if (first == second) continue;
        second->before++;
        pairs[i / 2] = (TsortPair){second, first->after};
        first->after = &pairs[i / 2];
    }
    for (size_t left = item_count; left;) {
        TsortItem *head = NULL, *tail = NULL;
        for (size_t i = 0; i < item_count; i++) {
            if (items[i].done || items[i].before) continue;
            if (tail) tail->link = &items[i];
            else head = &items[i];
            tail = &items[i];
        }
        for (; head; head = head->link) {
            puts(head->name);
            head->done = true;
            left--;
            for (TsortPair *p = head->after; p; p = p->next) {
                if (--p->item->before) continue;
                tail->link = p->item;
                tail = p->item;
            }
        }
        if (!left) break;
        fflush(stdout);
        fprintf(stderr, "tsort: %s: input contains a loop:\n", gnuQuoteMaybe(name, q, sizeof(q)));
        status = 1;
        TsortItem *loop = NULL;
        do {
            for (size_t i = 0; i < item_count && !tsortFollow(&items[i], &loop); i++) { }
            gnuKillPoint();
        } while (loop);
    }
done:
    free(text);
    free(words);
    free(sorted);
    free(items);
    free(pairs);
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("tsort", errno);
        status = 1;
    }
    return status;
}
