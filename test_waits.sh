#!/bin/bash
# A tool that waits for a time looks at the clock. Here every short sleep lasts three times as long as it should, as on a
# slow or throttled machine, and nothing may take three times as long for it.
#   test_waits.sh SMALLCLUE
set -u
CLUE=${1:?usage: test_waits.sh SMALLCLUE}
CLUE=$(cd "$(dirname "$CLUE")" && pwd)/$(basename "$CLUE")
[ -x "$CLUE" ] || { echo "no program: $CLUE"; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/smallclue-waits.XXXXXX") || exit 1
case "$WORK" in
    */smallclue-waits.*) ;;
    *) echo "bad scratch directory: $WORK"; exit 1 ;;
esac
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1

if [ "$(uname)" = Darwin ]; then
    # A library in front of the system's own.
    cat > naps.c <<'E'
#include <time.h>
#include <unistd.h>

static int longNap(long long ns, struct timespec *left) {
    const struct timespec nap = {(time_t)(ns * 3 / 1000000000), (long)(ns * 3 % 1000000000)};
    return nanosleep(&nap, left);
}
static int longNanosleep(const struct timespec *nap, struct timespec *left) {
    return longNap((long long)nap->tv_sec * 1000000000 + nap->tv_nsec, left);
}
static int longUsleep(useconds_t us) {
    return longNap((long long)us * 1000, NULL);
}
__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *now, *before; } instead[] = {
    {(const void *)longNanosleep, (const void *)nanosleep}, {(const void *)longUsleep, (const void *)usleep}};
E
    cc -dynamiclib -o naps.dylib naps.c || exit 1
    slowly() { env DYLD_INSERT_LIBRARIES="$WORK/naps.dylib" "$@"; }
else
    # The tool is linked statically, but the kernel can wake it late: up to 300 ms after each sleep, a started program
    # included.
    cat > slowly.c <<'E'
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2 || prctl(PR_SET_TIMERSLACK, 300000000ul, 0, 0, 0) != 0) {
        perror("prctl");
        return 126;
    }
    execv(argv[1], argv + 1);
    perror(argv[1]);
    return 127;
}
E
    cc -o slowly slowly.c || exit 1
    slowly() { ./slowly "$@"; }
fi

fails=0
check() { # NAME ARGUMENT...: two seconds, and less than five
    local name=$1 began=$SECONDS took status
    shift
    slowly "$CLUE" "$@" > said 2>&1 < /dev/null
    status=$?
    took=$((SECONDS - began))
    if [ "$status" -ne 0 ] || [ "$took" -lt 2 ] || [ "$took" -ge 5 ]; then
        echo "FAIL $name: $took seconds, not 2, and status $status"
        head -n 3 said
        fails=$((fails + 1))
    else
        echo "ok $name"
    fi
}
check sleep sleep 2
check top top -b -d 1 -n 3

echo "waits: $fails failed"
[ "$fails" -eq 0 ]
