/*
 * factor, nproc and nice, as GNU coreutils 9 has them (factor for numbers up to 2^64), and uuidgen for a random number.
 */

#include "number_apps.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <stdint.h>
#include <sys/resource.h>
#include <unistd.h>

/* a * b % n, whose product needs up to 128 bits. */
static uint64_t factorTimes(uint64_t a, uint64_t b, uint64_t n) {
#ifdef __SIZEOF_INT128__
    return (uint64_t)((unsigned __int128)a * b % n);
#else
    /* A 32-bit target has no such type: add up a's doublings, each kept below n. */
    a %= n;
    b %= n;
    if (!((a | b) >> 32)) return a * b % n;
    uint64_t sum = 0;
    for (; b; b >>= 1) {
        if (b & 1) sum = sum >= n - a ? sum - (n - a) : sum + a;
        a = a >= n - a ? a - (n - a) : a + a;
    }
    return sum;
#endif
}

/* (y * y + add) % n */
static uint64_t factorStep(uint64_t y, uint64_t add, uint64_t n) {
    uint64_t square = factorTimes(y, y, n);
    add %= n;
    return square >= n - add ? square - (n - add) : square + add;
}

static uint64_t factorPower(uint64_t a, uint64_t e, uint64_t n) {
    uint64_t result = 1;
    for (a %= n; e; e >>= 1, a = factorTimes(a, a, n)) {
        if (e & 1) result = factorTimes(result, a, n);
    }
    return result;
}

/* Miller and Rabin's test. These bases leave no number below 2^64 undecided. */
static bool factorIsPrime(uint64_t n) {
    static const uint64_t kBases[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};
    if (n < 2) return false;
    for (size_t i = 0; i < 12; i++) {
        if (n % kBases[i] == 0) return n == kBases[i];
    }
    uint64_t odd = n - 1;
    int twos = 0;
    for (; !(odd & 1); odd >>= 1) twos++;
    for (size_t i = 0; i < 12; i++) {
        uint64_t x = factorPower(kBases[i], odd, n);
        bool ok = x == 1 || x == n - 1;
        for (int k = 1; k < twos && !ok; k++) {
            x = factorTimes(x, x, n);
            ok = x == n - 1;
        }
        if (!ok) return false;
    }
    return true;
}

static uint64_t factorCommon(uint64_t a, uint64_t b) {
    while (b) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/* Pollard's rho, as Brent runs it. n is odd and no prime. */
static uint64_t factorDivisor(uint64_t n) {
    for (uint64_t add = 1;; add++) {
        uint64_t y = 2, x = 2, held = 2, product = 1, found = 1;
        for (uint64_t r = 1; found == 1; r *= 2) {
            x = y;
            for (uint64_t i = 0; i < r; i++) y = factorStep(y, add, n);
            for (uint64_t k = 0; k < r && found == 1; k += 128) {
                held = y;
                for (uint64_t i = 0; i < 128 && i < r - k; i++) {
                    y = factorStep(y, add, n);
                    product = factorTimes(product, x > y ? x - y : y - x, n);
                }
                found = factorCommon(product, n);
            }
            gnuKillPoint();
        }
        if (found == n) {
            do {
                held = factorStep(held, add, n);
                found = factorCommon(x > held ? x - held : held - x, n);
            } while (found == 1);
        }
        if (found != n) return found;
    }
}

static int factorCollect(uint64_t n, uint64_t *out, int count) {
    if (n == 1) return count;
    if (factorIsPrime(n)) {
        out[count++] = n;
        return count;
    }
    uint64_t d = factorDivisor(n);
    count = factorCollect(d, out, count);
    return factorCollect(n / d, out, count);
}

static int factorInOrder(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static bool factorPrint(const char *text, bool exponents) {
    char q[256], *end;
    const char *p = text + strspn(text, " ");
    if (*p == '+') p++;
    errno = 0;
    uint64_t n = strtoull(p, &end, 10);
    if (!isdigit((unsigned char)*p) || *end) {
        fprintf(stderr, "factor: %s is not a valid positive integer\n", gnuQuoteLocale(text, q, sizeof(q)));
        return false;
    }
    if (errno == ERANGE) {
        fprintf(stderr, "factor: %s is too large\n", gnuQuoteLocale(text, q, sizeof(q)));
        return false;
    }
    printf("%llu:", (unsigned long long)n);
    uint64_t primes[64];
    int count = 0;
    for (uint64_t d = 2; n && d < 1000 && d * d <= n; d += d > 2 ? 2 : 1) {
        for (; n % d == 0; n /= d) primes[count++] = d;
    }
    if (n > 1) count = factorCollect(n, primes, count);
    qsort(primes, (size_t)count, sizeof(primes[0]), factorInOrder);
    for (int i = 0; i < count;) {
        int same = 1;
        while (exponents && i + same < count && primes[i + same] == primes[i]) same++;
        printf(" %llu", (unsigned long long)primes[i]);
        if (same > 1) printf("^%d", same);
        i += same;
    }
    putchar('\n');
    return true;
}

int smallclueFactorCommand(int argc, char **argv) {
    static const GnuLongOpt longs[] = {{"exponents", GNU_NO_ARG, 'h'}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2}};
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "factor", "h", longs, 3);
    bool exponents = false;
    int c, status = 0;
    while ((c = gnuGetopt(&g)) != -1) {
        if (c == 'h') {
            exponents = true;
            continue;
        }
        if (c == 1) {
            fputs("Usage: factor [OPTION] [NUMBER]...\n"
                  "Print the prime factors of each specified integer NUMBER.  If none\n"
                  "are specified on the command line, read them from standard input.\n\n"
                  "  -h, --exponents   print repeated factors in form p^e unless e is 1\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
        } else if (c == 2) {
            puts("factor (SmallCLUE) 9.4");
        } else {
            fputs("Try 'factor --help' for more information.\n", stderr);
            status = 1;
        }
        goto done;
    }
    for (int i = 0; i < g.nops; i++) {
        if (!factorPrint(g.ops[i], exponents)) status = 1;
    }
    if (!g.nops) {
        char *line = NULL;
        size_t room = 0;
        while (getline(&line, &room, stdin) >= 0) {
            char *save = NULL;
            for (char *word = strtok_r(line, " \t\n", &save); word; word = strtok_r(NULL, " \t\n", &save)) {
                if (!factorPrint(word, exponents)) status = 1;
            }
        }
        free(line);
        clearerr(stdin);
    }
done:
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError("factor", errno);
        status = 1;
    }
    return status;
}

int smallclueNprocCommand(int argc, char **argv) {
    static const GnuLongOpt longs[] = {
        {"all", GNU_NO_ARG, 3}, {"ignore", GNU_REQ_ARG, 4}, {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
    };
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "nproc", "", longs, 4);
    char q[256];
    bool all = false;
    long ignore = 0;
    int c, status = 0;
    while ((c = gnuGetopt(&g)) != -1) {
        if (c == 3) {
            all = true;
        } else if (c == 4) {
            char *end;
            ignore = strtol(g.arg, &end, 10);
            if (!isdigit((unsigned char)*g.arg) || *end) {
                fprintf(stderr, "nproc: invalid number: %s\n", gnuQuoteLocale(g.arg, q, sizeof(q)));
                status = 1;
                goto done;
            }
        } else {
            if (c == 1) {
                fputs("Usage: nproc [OPTION]...\n"
                      "Print the number of processing units available to the current process,\n"
                      "which may be less than the number of online processors\n\n"
                      "      --all         print the number of installed processors\n"
                      "      --ignore=N    if possible, exclude N processing units\n"
                      "      --help        display this help and exit\n"
                      "      --version     output version information and exit\n", stdout);
            } else if (c == 2) {
                puts("nproc (SmallCLUE) 9.4");
            } else {
                fputs("Try 'nproc --help' for more information.\n", stderr);
                status = 1;
            }
            goto done;
        }
    }
    if (g.nops) {
        fprintf(stderr, "nproc: extra operand %s\nTry 'nproc --help' for more information.\n", gnuQuoteLocale(g.ops[0], q, sizeof(q)));
        status = 1;
        goto done;
    }
    long n = sysconf(all ? _SC_NPROCESSORS_CONF : _SC_NPROCESSORS_ONLN);
    printf("%ld\n", n > ignore + 1 ? n - ignore : 1);
done:
    gnuGetoptFree(&g);
    return fflush(stdout) != 0 ? 1 : status;
}

int smallclueUuidgenCommand(int argc, char **argv) {
    static const GnuLongOpt longs[] = {{"random", GNU_NO_ARG, 'r'}, {"help", GNU_NO_ARG, 'h'}, {"version", GNU_NO_ARG, 'V'}};
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, "uuidgen", "rhV", longs, 3);
    unsigned char b[16];
    int c, status = 0;
    while ((c = gnuGetopt(&g)) != -1) {
        if (c == 'r') continue;
        if (c == 'h') {
            fputs("Usage:\n uuidgen [options]\n\nCreate a new UUID value.\n\nOptions:\n"
                  " -r, --random        generate random-based uuid (always so here)\n\n"
                  " -h, --help          display this help\n"
                  " -V, --version       display version\n", stdout);
        } else if (c == 'V') {
            puts("uuidgen (SmallCLUE) 2.39");
        } else {
            fputs("Try 'uuidgen --help' for more information.\n", stderr);
            status = 1;
        }
        goto done;
    }
    if (!gnuRandom(b, sizeof(b))) {
        fprintf(stderr, "uuidgen: random numbers: %s\n", strerror(errno));
        status = 1;
        goto done;
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    for (int i = 0; i < 16; i++) printf("%s%02x", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", b[i]);
    putchar('\n');
done:
    gnuGetoptFree(&g);
    return fflush(stdout) != 0 ? 1 : status;
}

int smallclueNiceCommand(int argc, char **argv) {
    char q[256];
    const char *by = NULL;
    int at = 1;
    for (; at < argc; at++) {
        const char *word = argv[at];
        if (word[0] == '-' && isdigit((unsigned char)word[1 + (word[1] == '-' || word[1] == '+')])) {
            by = word + 1;
        } else if (!strcmp(word, "-n") || !strcmp(word, "--adjustment")) {
            if (++at == argc) {
                fprintf(stderr, word[1] == 'n' ? "nice: option requires an argument -- 'n'\n" : "nice: option '--adjustment' requires an argument\n");
                fputs("Try 'nice --help' for more information.\n", stderr);
                return 125;
            }
            by = argv[at];
        } else if (!strncmp(word, "-n", 2)) {
            by = word + 2;
        } else if (!strncmp(word, "--adjustment=", 13)) {
            by = word + 13;
        } else if (!strcmp(word, "--help")) {
            fputs("Usage: nice [OPTION] [COMMAND [ARG]...]\n"
                  "Run COMMAND with an adjusted niceness, which affects process scheduling.\n"
                  "With no COMMAND, print the current niceness.  Niceness values range from\n"
                  "-20 (most favorable to the process) to 19 (least favorable to the process).\n\n"
                  "  -n, --adjustment=N   add integer N to the niceness (default 10)\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n\n"
                  "In the PSCAL apps every command runs with the app's own priority.\n", stdout);
            return fflush(stdout) != 0;
        } else if (!strcmp(word, "--version")) {
            puts("nice (SmallCLUE) 9.4");
            return fflush(stdout) != 0;
        } else if (!strcmp(word, "--")) {
            at++;
            break;
        } else if (word[0] == '-' && word[1]) {
            if (word[1] == '-') fprintf(stderr, "nice: unrecognized option '%s'\n", word);
            else fprintf(stderr, "nice: invalid option -- '%c'\n", word[1]);
            fputs("Try 'nice --help' for more information.\n", stderr);
            return 125;
        } else {
            break;
        }
    }
    long change = 10;
    if (by) {
        char *end;
        change = strtol(by, &end, 10);
        if (end == by || *end) {
            fprintf(stderr, "nice: invalid adjustment %s\n", gnuQuoteLocale(by, q, sizeof(q)));
            return 125;
        }
        if (change > 39) change = 39;
        if (change < -39) change = -39;
    }
#if defined(PSCAL_TARGET_IOS)
    const int now = 0; /* The app is one process: a change would be for all of it. */
#else
    errno = 0;
    const int now = getpriority(PRIO_PROCESS, 0);
    if (now == -1 && errno) {
        fprintf(stderr, "nice: cannot get niceness: %s\n", strerror(errno));
        return 125;
    }
#endif
    if (at == argc) {
        if (by) {
            fputs("nice: a command must be given with an adjustment\nTry 'nice --help' for more information.\n", stderr);
            return 125;
        }
        printf("%d\n", now);
        return fflush(stdout) != 0 ? 125 : 0;
    }
#if !defined(PSCAL_TARGET_IOS)
    if (setpriority(PRIO_PROCESS, 0, now + (int)change) != 0) {
        fprintf(stderr, "nice: cannot set niceness: %s\n", strerror(errno));
        if (errno != EPERM && errno != EACCES) return 125;
    }
#endif
    int status = smallclueAppExecvp(&argv[at]);
    if (status >= 0) return status;
    const int error = errno;
    fprintf(stderr, "nice: %s: %s\n", gnuQuoteLocale(argv[at], q, sizeof(q)), strerror(error));
    return error == ENOENT ? 127 : 126;
}
