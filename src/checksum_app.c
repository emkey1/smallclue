/*
 * md5sum, sha1sum, sha224sum, sha256sum, sha384sum, sha512sum and cksum, GNU coreutils 9 compatible. Wraps the OpenSSL EVP digest API
 * already linked into smallclue (CMakeLists.txt's find_package(OpenSSL
 * REQUIRED), used internally by libgit2/openssh) -- exposing an existing
 * dependency as an applet, same pattern as gzip/tar and zlib.
 *
 * "sum" (BSD/SysV checksum) already exists but isn't a substitute:
 * nothing in the tree previously produced an MD5/SHA digest, and
 * checksum verification of downloaded artifacts is standard practice.
 */

#include "checksum_app.h"

#include "app_hooks.h"
#include "gnu_getopt.h"
#include "gnu_util.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#if defined(PSCAL_TARGET_IOS)
#include "ios/vproc.h"
#endif

/* The first use of libcrypto in a process reads its settings and, where it is a shared library, loads it once more to keep it
 * from being unloaded. In the apps a kill that acts in the loader ends the whole of them (see vprocDlopenShim), so it waits.
 * What is asked for is what OpenSSH asks for: with nothing to do the call returns at once and starts nothing. */
void smallclueStartCrypto(void) {
#if defined(PSCAL_TARGET_IOS)
    int kills = vprocKillsWait();
    OPENSSL_init_crypto(OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS | OPENSSL_INIT_LOAD_CONFIG, NULL);
    vprocKillsAct(kills);
#endif
}

typedef struct {
    const char *command, *tag; /* the tag is also what cksum -a calls it, in small letters */
    const EVP_MD *(*digest)(void);
} ChecksumKind;

static const ChecksumKind kChecksums[] = {
    {"md5sum", "MD5", EVP_md5},          {"sha1sum", "SHA1", EVP_sha1},       {"sha224sum", "SHA224", EVP_sha224},
    {"sha256sum", "SHA256", EVP_sha256}, {"sha384sum", "SHA384", EVP_sha384}, {"sha512sum", "SHA512", EVP_sha512},
};

typedef struct {
    const char *prog;
    const ChecksumKind *kind; /* NULL: POSIX's CRC */
    bool binary, tag, zero, quiet, only_status, strict, warn, ignore_missing;
} Checksum;

static bool checksumDigest(FILE *in, const ChecksumKind *kind, char *hex) {
    smallclueStartCrypto();
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    unsigned char digest[EVP_MAX_MD_SIZE], buffer[65536];
    unsigned int length = 0;
    bool ok = EVP_DigestInit_ex(ctx, kind->digest(), NULL) == 1;
    size_t n;
    errno = 0;
    while (ok && (n = fread(buffer, 1, sizeof(buffer), in)) > 0) ok = EVP_DigestUpdate(ctx, buffer, n) == 1;
    ok = ok && !ferror(in) && EVP_DigestFinal_ex(ctx, digest, &length) == 1;
    EVP_MD_CTX_free(ctx);
    for (unsigned int i = 0; ok && i < length; i++) snprintf(hex + i * 2, 3, "%02x", digest[i]);
    return ok;
}

/* POSIX's: the bytes and then their number go through the polynomial, the highest bit first. */
static bool checksumCrc(FILE *in, uint32_t *crc, unsigned long long *length) {
    uint32_t table[256], value = 0;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i << 24;
        for (int bit = 0; bit < 8; bit++) c = c << 1 ^ (c & 0x80000000u ? 0x04c11db7u : 0);
        table[i] = c;
    }
    unsigned char buffer[65536];
    unsigned long long total = 0;
    size_t n;
    while ((n = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        for (size_t i = 0; i < n; i++) value = value << 8 ^ table[(value >> 24 ^ buffer[i]) & 255];
        total += n;
    }
    if (ferror(in)) return false;
    for (unsigned long long left = total; left; left >>= 8) value = value << 8 ^ table[(value >> 24 ^ left) & 255];
    *crc = ~value;
    *length = total;
    return true;
}

/* A name with a newline, a carriage return or a backslash is spelled out, with a backslash at the start of its line. */
static bool checksumNeedsEscape(const Checksum *how, const char *name) {
    return !how->zero && strpbrk(name, "\n\r\\");
}

static void checksumPutName(const char *name, bool escape) {
    for (; *name; name++) {
        if (escape && *name == '\n') fputs("\\n", stdout);
        else if (escape && *name == '\r') fputs("\\r", stdout);
        else if (escape && *name == '\\') fputs("\\\\", stdout);
        else putchar(*name);
    }
}

static FILE *checksumOpen(const Checksum *how, const char *name, bool *is_stdin) {
    *is_stdin = !strcmp(name, "-");
    FILE *in = *is_stdin ? stdin : smallclueAppOpenRead(name);
    char q[1024];
    if (!in) fflush(stdout);
    if (!in) fprintf(stderr, "%s: %s: %s\n", how->prog, gnuQuoteMaybe(name, q, sizeof(q)), strerror(errno));
    return in;
}

static void checksumClose(FILE *in, bool is_stdin) {
    if (is_stdin) clearerr(in);
    else fclose(in);
}

static bool checksumOne(const Checksum *how, const char *name, bool named) {
    bool is_stdin;
    char q[1024], hex[EVP_MAX_MD_SIZE * 2 + 1];
    uint32_t crc = 0;
    unsigned long long length = 0;
    FILE *in = checksumOpen(how, name, &is_stdin);
    if (!in) return false;
    const bool ok = how->kind ? checksumDigest(in, how->kind, hex) : checksumCrc(in, &crc, &length);
    if (!ok) fflush(stdout);
    if (!ok) fprintf(stderr, "%s: %s: %s\n", how->prog, gnuQuoteMaybe(name, q, sizeof(q)), errno ? strerror(errno) : "digest computation failed");
    checksumClose(in, is_stdin);
    if (!ok) return false;
    if (!how->kind) {
        printf("%u %llu", crc, length);
        if (named) printf(" %s", name);
    } else {
        const bool escape = checksumNeedsEscape(how, name);
        if (escape) putchar('\\');
        if (how->tag) printf("%s (", how->kind->tag);
        else printf("%s %c", hex, how->binary ? '*' : ' ');
        checksumPutName(name, escape);
        if (how->tag) printf(") = %s", hex);
    }
    putchar(how->zero ? '\0' : '\n');
    return true;
}

/* "HEX  name", "HEX *name" or "SHA256 (name) = HEX", with a backslash in front if the name is spelled out. */
static bool checksumRead(const Checksum *how, char *line, const ChecksumKind **kind, char **hex, char **name) {
    line += strspn(line, " \t");
    const bool escaped = *line == '\\';
    line += escaped;
    *kind = how->kind;
    for (size_t i = 0; i < sizeof(kChecksums) / sizeof(kChecksums[0]); i++) {
        const size_t n = strlen(kChecksums[i].tag);
        if (strncmp(line, kChecksums[i].tag, n) || (line[n] != ' ' && line[n] != '(')) continue;
        if (how->kind && how->kind != &kChecksums[i]) return false;
        char *open = line + n + (line[n] == ' ');
        char *close = strrchr(open, ')');
        if (*open != '(' || !close) return false;
        *close = '\0';
        *name = open + 1;
        *hex = close + 1 + strspn(close + 1, " \t");
        if (**hex != '=') return false;
        *hex += 1 + strspn(*hex + 1, " \t");
        *kind = &kChecksums[i];
        goto found;
    }
    if (!how->kind) return false;
    *hex = line;
    line += strspn(line, "0123456789abcdefABCDEF");
    if (*line != ' ' && *line != '\t') return false;
    *line++ = '\0';
    if (*line == ' ' || *line == '*') line++;
    *name = line;
found:
    if (strlen(*hex) != (size_t)EVP_MD_size((*kind)->digest()) * 2 || (*hex)[strspn(*hex, "0123456789abcdefABCDEF")] || !**name) return false;
    if (escaped) {
        char *out = *name;
        for (const char *p = *name; *p; p++) {
            if (*p != '\\') {
                *out++ = *p;
                continue;
            }
            p++;
            if (*p != 'n' && *p != 'r' && *p != '\\') return false;
            *out++ = *p == 'n' ? '\n' : *p == 'r' ? '\r' : '\\';
        }
        *out = '\0';
    }
    return true;
}

static bool checksumCheck(const Checksum *how, const char *list) {
    bool is_stdin;
    FILE *in = checksumOpen(how, list, &is_stdin);
    if (!in) return false;
    char q[1024], *line = NULL;
    size_t room = 0;
    unsigned long long number = 0, wrong = 0, bad = 0, unread = 0, good_lines = 0, matched = 0;
    ssize_t n;
    while ((n = getline(&line, &room, in)) >= 0) {
        number++;
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (!n || *line == '#') continue;
        const ChecksumKind *kind;
        char *hex, *name, actual[EVP_MAX_MD_SIZE * 2 + 1];
        if (!checksumRead(how, line, &kind, &hex, &name) || (is_stdin && !strcmp(name, "-"))) {
            wrong++;
            if (how->warn) {
                fflush(stdout);
                fprintf(stderr, "%s: %s: %llu: improperly formatted %s checksum line\n", how->prog,
                        gnuQuoteMaybe(is_stdin ? "standard input" : list, q, sizeof(q)), number, how->kind ? how->kind->tag : "");
            }
            continue;
        }
        good_lines++;
        bool name_is_stdin = !strcmp(name, "-");
        FILE *file = name_is_stdin ? stdin : smallclueAppOpenRead(name);
        if (!file && how->ignore_missing && errno == ENOENT) continue;
        const bool ok = file && checksumDigest(file, kind, actual);
        const int error = errno;
        const bool escape = checksumNeedsEscape(how, name);
        if (file) checksumClose(file, name_is_stdin);
        if (!ok) {
            fflush(stdout);
            fprintf(stderr, "%s: %s: %s\n", how->prog, gnuQuoteMaybe(name, q, sizeof(q)), strerror(error));
            unread++;
        } else if (!strcasecmp(actual, hex)) {
            matched++;
        } else {
            bad++;
        }
        const bool same = ok && !strcasecmp(actual, hex);
        if (how->only_status || (same && how->quiet)) continue;
        if (escape) putchar('\\');
        checksumPutName(name, escape);
        puts(!ok ? ": FAILED open or read" : same ? ": OK" : ": FAILED");
    }
    free(line);
    checksumClose(in, is_stdin);
    fflush(stdout);
    gnuQuoteMaybe(list, q, sizeof(q));
    if (is_stdin) snprintf(q, sizeof(q), "'standard input'");
    if (!good_lines) {
        fprintf(stderr, "%s: %s: no properly formatted checksum lines found\n", how->prog, is_stdin ? "'standard input'" : gnuQuoteMaybe(list, q, sizeof(q)));
        return false;
    }
    if (!how->only_status) {
        if (wrong) fprintf(stderr, "%s: WARNING: %llu line%s improperly formatted\n", how->prog, wrong, wrong == 1 ? " is" : "s are");
        if (unread) fprintf(stderr, "%s: WARNING: %llu listed file%s could not be read\n", how->prog, unread, unread == 1 ? "" : "s");
        if (bad) fprintf(stderr, "%s: WARNING: %llu computed checksum%s did NOT match\n", how->prog, bad, bad == 1 ? "" : "s");
        if (how->ignore_missing && !matched) {
            fprintf(stderr, "%s: %s: no file was verified\n", how->prog, is_stdin ? "'standard input'" : gnuQuoteMaybe(list, q, sizeof(q)));
        }
    }
    return (matched || !how->ignore_missing) && !bad && !unread && (!how->strict || !wrong);
}

static const GnuLongOpt checksumLongs[] = {
    {"check", GNU_NO_ARG, 'c'}, {"ignore-missing", GNU_NO_ARG, 3}, {"quiet", GNU_NO_ARG, 4}, {"status", GNU_NO_ARG, 5},
    {"warn", GNU_NO_ARG, 'w'}, {"strict", GNU_NO_ARG, 6}, {"tag", GNU_NO_ARG, 7}, {"zero", GNU_NO_ARG, 'z'},
    {"binary", GNU_NO_ARG, 'b'}, {"text", GNU_NO_ARG, 't'}, {"untagged", GNU_NO_ARG, 8}, {"algorithm", GNU_REQ_ARG, 'a'},
    {"help", GNU_NO_ARG, 1}, {"version", GNU_NO_ARG, 2},
};

static int checksumRun(int argc, char **argv, const char *prog, const ChecksumKind *kind) {
    const bool is_cksum = !kind;
    GnuGetopt g;
    gnuGetoptInit(&g, argc, argv, prog, is_cksum ? "a:cwz" : "bctwz", checksumLongs, sizeof(checksumLongs) / sizeof(checksumLongs[0]));
    Checksum how = {.prog = prog, .kind = kind, .tag = is_cksum};
    char q[256];
    bool check = false, tag_asked = false, binary_asked = false;
    const char *only_checking = NULL;
    int c, status = 0;
    while (!status && (c = gnuGetopt(&g)) != -1) {
        switch (c) {
        case 'a': {
            how.kind = NULL;
            for (size_t i = 0; i < sizeof(kChecksums) / sizeof(kChecksums[0]); i++) {
                if (!strcasecmp(g.arg, kChecksums[i].tag)) how.kind = &kChecksums[i];
            }
            if (!is_cksum || (!how.kind && strcmp(g.arg, "crc"))) {
                fprintf(stderr, "%s: invalid argument %s for %s\nValid arguments are:\n  - 'crc'\n", prog,
                        gnuQuoteLocale(g.arg, q, sizeof(q)), gnuUtf8Locale() ? "‘--algorithm’" : "'--algorithm'");
                for (size_t i = 0; i < sizeof(kChecksums) / sizeof(kChecksums[0]); i++) {
                    fputs("  - '", stderr);
                    for (const char *p = kChecksums[i].tag; *p; p++) fputc(tolower((unsigned char)*p), stderr);
                    fputs("'\n", stderr);
                }
                status = 1;
            }
            break;
        }
        case 'b': how.binary = binary_asked = true; break;
        case 't': how.binary = false; binary_asked = true; break;
        case 'c': check = true; break;
        case 'w': how.warn = true; how.only_status = how.quiet = false; only_checking = "--warn"; break;
        case 'z': how.zero = true; break;
        case 3: how.ignore_missing = true; only_checking = "--ignore-missing"; break;
        case 4: how.quiet = true; how.only_status = how.warn = false; only_checking = "--quiet"; break;
        case 5: how.only_status = true; how.quiet = how.warn = false; only_checking = "--status"; break;
        case 6: how.strict = true; only_checking = "--strict"; break;
        case 7: how.tag = tag_asked = true; how.binary = true; break;
        case 8: how.tag = false; break;
        case 1:
            printf("Usage: %s [OPTION]... [FILE]...\n", prog);
            if (is_cksum) {
                fputs("Print or verify checksums.\nBy default use the 32 bit CRC algorithm.\n\n"
                      "With no FILE, or when FILE is -, read standard input.\n\n"
                      "  -a, --algorithm=TYPE  select the digest type to use: crc, md5, sha1, sha224,\n"
                      "                          sha256, sha384 or sha512\n"
                      "      --untagged        create a reversed style checksum, without digest type\n", stdout);
            } else {
                printf("Print or check %s (%d-bit) checksums.\n\nWith no FILE, or when FILE is -, read standard input.\n\n"
                       "  -b, --binary         read in binary mode\n", kind->tag, EVP_MD_size(kind->digest()) * 8);
            }
            fputs("  -c, --check          read checksums from the FILEs and check them\n"
                  "      --tag            create a BSD-style checksum\n", stdout);
            if (!is_cksum) fputs("  -t, --text           read in text mode (default)\n", stdout);
            fputs("  -z, --zero           end each output line with NUL, not newline,\n"
                  "                         and disable file name escaping\n\n"
                  "The following five options are useful only when verifying checksums:\n"
                  "      --ignore-missing  don't fail or report status for missing files\n"
                  "      --quiet          don't print OK for each successfully verified file\n"
                  "      --status         don't output anything, status code shows success\n"
                  "      --strict         exit non-zero for improperly formatted checksum lines\n"
                  "  -w, --warn           warn about improperly formatted checksum lines\n\n"
                  "      --help        display this help and exit\n"
                  "      --version     output version information and exit\n", stdout);
            goto done;
        case 2: printf("%s (SmallCLUE) 9.4\n", prog); goto done;
        default: status = 1;
        }
    }
    const char *wrong = NULL;
    if (!status && check && tag_asked) wrong = "the --tag option is meaningless when verifying checksums";
    else if (!status && check && binary_asked) wrong = "the --binary and --text options are meaningless when verifying checksums";
    else if (!status && check && how.zero) wrong = "the --zero option is not supported when verifying checksums";
    if (wrong) fprintf(stderr, "%s: %s\n", prog, wrong);
    if (!status && !wrong && !check && only_checking) {
        fprintf(stderr, "%s: the %s option is meaningful only when verifying checksums\n", prog, only_checking);
        wrong = only_checking;
    }
    if (wrong || status) {
        fprintf(stderr, "Try '%s --help' for more information.\n", prog);
        status = 1;
        goto done;
    }
    for (int i = 0; i < (g.nops ? g.nops : 1); i++) {
        const char *name = g.nops ? g.ops[i] : "-";
        if (!(check ? checksumCheck(&how, name) : checksumOne(&how, name, g.nops > 0))) status = 1;
    }
done:
    gnuGetoptFree(&g);
    if (fflush(stdout) != 0 && status == 0) {
        gnuWriteError(prog, errno);
        status = 1;
    }
    return status;
}

int smallclueMd5sumCommand(int argc, char **argv) { return checksumRun(argc, argv, "md5sum", &kChecksums[0]); }
int smallclueSha1sumCommand(int argc, char **argv) { return checksumRun(argc, argv, "sha1sum", &kChecksums[1]); }
int smallclueSha224sumCommand(int argc, char **argv) { return checksumRun(argc, argv, "sha224sum", &kChecksums[2]); }
int smallclueSha256sumCommand(int argc, char **argv) { return checksumRun(argc, argv, "sha256sum", &kChecksums[3]); }
int smallclueSha384sumCommand(int argc, char **argv) { return checksumRun(argc, argv, "sha384sum", &kChecksums[4]); }
int smallclueSha512sumCommand(int argc, char **argv) { return checksumRun(argc, argv, "sha512sum", &kChecksums[5]); }
int smallclueCksumCommand(int argc, char **argv) { return checksumRun(argc, argv, "cksum", NULL); }
