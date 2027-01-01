/*
 * Small helpers shared by the applets that follow GNU coreutils' behaviour:
 * its quoting of file names in messages, and its yes/no prompt answer.
 * Compiled once, in gnu_util.c; none of them keeps state.
 */
#ifndef SMALLCLUE_GNU_UTIL_H
#define SMALLCLUE_GNU_UTIL_H

#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* quoteaf (shell-escape-always): 'name', or "name" when it holds a single
 * quote and nothing a double-quoted shell word would expand, else 'a'\''b'. */
const char *gnuQuote(const char *s, char *buf, size_t size);

/* quotef: bare when the name needs no quoting for a shell. */
const char *gnuQuoteMaybe(const char *s, char *buf, size_t size);

/* quote(): GNU's locale quoting -- 'name' in the C locale, and the
 * typographic ‘name’ when the locale's charset is UTF-8. Used for
 * option arguments and some messages (mkdir, chmod, find, rm --interactive). */
#include <stdlib.h>
bool gnuUtf8Locale(void);
/* gnulib's locale_quoting_style, as quote() gives it: inside the quotes a
 * backslash is doubled, \a \b \f \n \r \t \v are spelled so, other
 * unprintable bytes (and, outside UTF-8, every byte above 0x7f) become
 * \ooo, and the closing quote is backslashed. */
const char *gnuQuoteLocaleAs(bool utf8, const char *s, char *buf, size_t size);
/* The style for the locale as the environment has it now; a program that
 * changes its own environment (env -i) passes the style it started with. */
static inline const char *gnuQuoteLocale(const char *s, char *buf, size_t size) {
    return gnuQuoteLocaleAs(gnuUtf8Locale(), s, buf, size);
}

/* GNU's "PROG: write error: ..." -- except for EPIPE while SIGPIPE has its
 * default action, where GNU is already dead from the signal. (A native
 * program gets that signal only once its stdio call returns, so without
 * this the message got out first.) */
#include <errno.h>
#include <signal.h>
void gnuWriteError(const char *prog, int err);

/* Memory a command cannot go on without. Never returns NULL: when the allocation fails the
 * command says "<name>: out of memory" and ends with status 1, from wherever it was. */
void *gnuGrow(void *ptr, size_t size);
void *gnuAlloc(size_t size);
void *gnuCalloc(size_t count, size_t size);
char *gnuStrdup(const char *s);
char *gnuStrndup(const char *s, size_t n);
/* Runs entry(argc, argv) as the command called name, which gnuGrow ends. */
int gnuRunGuarded(const char *name, int (*entry)(int, char **), int argc, char **argv);
/* The guarded run this thread is in, NULL for none. What jumps out of one says where it went back to. */
void *gnuGuardHere(void);
void gnuGuardReturnTo(void *guard);

/* For a loop that can go on for long without reading or writing. In the PSCAL app a kill or Ctrl-C ends
 * the command here, and this does not return. Elsewhere the signal does that by itself. */
void gnuKillPoint(void);

/* GNU's yesno(): one line from stdin, yes when it starts with y or Y. */
bool gnuYes(void);

/* A growing byte string, kept NUL-terminated; zero-initialise it. False
 * when memory ran out (the string is then unchanged). */
typedef struct {
    char *s;
    size_t n, cap;
} GnuBuf;
bool gnuBufPut(GnuBuf *b, const char *s, size_t n);
static inline bool gnuBufPutc(GnuBuf *b, char c) { return gnuBufPut(b, &c, 1); }

/* The length of the UTF-8 sequence beginning at S, or 0 when the bytes there
 * are not one; N is how much of the string is left. */
size_t gnuUtf8SeqLen(const unsigned char *s, size_t n);
/* The code point of such a sequence, and whether it prints. */
unsigned long gnuUtf8Decode(const unsigned char *s, size_t k);
bool gnuUtf8Printable(unsigned long cp);

/* gnulib's escape_quoting_style and c_quoting_style: what ls writes for -b
 * and -Q, and what tar writes for every member name it lists, that being
 * tar's default --quoting-style. A backslash is doubled; \a \b \f \n \r \t
 * and \v are spelled that way; any other byte that is not printable becomes
 * \ooo -- in a UTF-8 locale a valid multibyte sequence passes through
 * untouched, and outside one every byte above 0x7f is escaped. C style wraps
 * the result in double quotes and escapes a double quote inside it.
 *
 * ESCAPESPACE is the one place the two callers part: ls lays names out in
 * space-separated columns and so escapes a space, while tar gives each name
 * a line of its own and leaves it alone. Returns whether outer quotes were
 * written, which is what ls needs to line its columns up. */
bool gnuQuoteCStyleTo(GnuBuf *out, const char *name, bool cStyle, bool escapeSpace);

/* DIR/NAME, with no second slash when DIR ends in one; malloc'd. */
char *gnuPathJoin(const char *dir, const char *name);

/* The MARKS X's of PATH before its last SUFFIX bytes become a name that nothing has, and that is made: a file, open for
 * reading and writing (its descriptor), or a folder (0). GNU_TEMP_NAME only finds a name. -1 with errno. mkstemp would go
 * past the PSCAL apps' own paths. */
enum { GNU_TEMP_FILE, GNU_TEMP_FOLDER, GNU_TEMP_NAME };
int gnuTemp(char *path, size_t suffix, size_t marks, int kind);

/* At most 256 random bytes; false, with errno set, when the system has none. */
bool gnuRandom(void *bytes, size_t size);

/* gnulib's filevercmp, as `sort -V` and `ls -v` use it. */
int gnuFilevercmp(const char *a, size_t al, const char *b, size_t bl);

/* write() until all N bytes are out, through EINTR; false on an error. */
bool gnuWriteAll(int fd, const void *buf, size_t n);

/* A signal as a number people read or type. Compiled into AOK-Workstation the
 * constants are Darwin's and the numbers are Linux's; anywhere else they are
 * the same thing. */
#ifdef NLIBC_SIGNAL_NUMBERS
static inline int gnuSignalNumber(int sig) { return nlibc_signal_number(sig); }
static inline int gnuSignalFromNumber(int number) { return nlibc_signal_from_number(number); }
#else
static inline int gnuSignalNumber(int sig) { return sig; }
static inline int gnuSignalFromNumber(int number) { return number; }
#endif

#endif /* SMALLCLUE_GNU_UTIL_H */
