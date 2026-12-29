#!/bin/bash
# timeout behaves as GNU's does: what it returns, that a signal it gets goes on to the command, and that nothing is left
# running.
#   test_timeout.sh SMALLCLUE
set -u
CLUE=${1:?usage: test_timeout.sh SMALLCLUE}
CLUE=$(cd "$(dirname "$CLUE")" && pwd)/$(basename "$CLUE")
[ -x "$CLUE" ] || { echo "no program: $CLUE"; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/smallclue-timeout.XXXXXX") || exit 1
case "$WORK" in
    */smallclue-timeout.*) ;;
    *) echo "bad scratch directory: $WORK"; exit 1 ;;
esac
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1

fails=0
check() { # NAME WANT GOT
    if [ "$2" = "$3" ]; then
        echo "ok $1"
    else
        printf 'FAIL %s\nwant: %s\ngot:  %s\n' "$1" "$2" "$3"
        fails=$((fails + 1))
    fi
}
# A shell of its own for each, which has nothing to say about how the command died.
status() {
    ("$CLUE" timeout "$@" > said 2>&1 < /dev/null; echo $?) 2> /dev/null
}
# Until something is in FILE, for ten seconds at most.
await() {
    local tries=0
    until [ -s "$1" ] || [ "$tries" -ge 200 ]; do sleep 0.05; tries=$((tries + 1)); done
}
# Whether FILE still grows.
grows() {
    local before after
    before=$(wc -l < "$1"); sleep 0.5; after=$(wc -l < "$1")
    [ "$before" -eq "$after" ] && echo no || echo yes
}

check "in time" 7 "$(status 5 sh -c 'exit 7')"
check "its time is up" 124 "$(status 0.3 sleep 5)"
check "--preserve-status" 143 "$(status --preserve-status 0.3 sleep 5)"
check "-ps INT" 130 "$(status -ps INT 0.3 sleep 5)"
check "-s KILL" 137 "$(status -s KILL 0.3 sleep 5)"
check "a long option's beginning" 130 "$(status --sig=sigint --pres 0.3 sleep 5)"
check "-k after a signal that is ignored" 137 "$(status -k 0.3 0.3 sh -c 'trap "" TERM; sleep 5; sleep 5')"
check "-v" "timeout: sending signal TERM to command 'sleep'" "$(status -v 0.3 sleep 5 > /dev/null; cat said)"
check "died by itself" 137 "$(status 5 sh -c 'kill -9 $$')"
check "stopped" 124 "$(status 0.5 sh -c 'kill -STOP $$; echo went on')"
# What a script starts with & ignores INT. The time limit counts all the same, and what else is ignored stays so.
check "its time is up, by a signal that is ignored" 124 "$(trap '' TERM; status 0.3 sleep 5)"
check "-ps INT where that is ignored" 130 "$(trap '' INT; status -ps INT 0.3 sleep 5)"
check "-ps USR1 where that is ignored" "$((128 + $(kill -l USR1)))" "$(trap '' USR1; status -ps USR1 0.3 sleep 5)"
check "ignored for the command too" 7 "$(trap '' HUP; status 5 sh -c 'kill -HUP $$; exit 7')"
check "no such command" 127 "$(status 1 ./no-such-command)"
echo text > plain; chmod 644 plain
check "not a program" 126 "$(status 1 ./plain)"
check "no such option" 125 "$(status -x 1 true)"
check "no command" 125 "$(status 1)"
check "what --foreground starts goes on" yes "$(status -f 0.3 sh -c '(for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do sleep 0.1; echo >> beats; done) & wait' > /dev/null; grows beats)"
check "and without it goes too" no "$(status 0.3 sh -c '(while :; do sleep 0.1; echo >> beats2; done) & wait' > /dev/null; grows beats2)"

# What timeout is sent is the command's too, which may clean up, and its status is timeout's.
cat > cleans.sh <<'END'
trap 'sleep 0.2; echo cleaned >> cleans; exit 3' TERM HUP
echo up > up
i=0; while [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
echo went on >> cleans
END
# Under nohup HUP is ignored here and in all that this starts, and a shell can't change that.
signals="TERM HUP"
[ -z "$(sh -c 'kill -HUP $$; echo ignored' 2> /dev/null)" ] || signals=TERM
for signal in $signals; do
    : > up; : > cleans
    "$CLUE" timeout 60 sh cleans.sh &
    await up
    kill "-$signal" $!; wait $!
    check "$signal goes on to the command" "3 cleaned" "$? $(cat cleans)"
done
# It may come when the command runs, and timeout has only just started it. Here a library holds timeout up at that point.
if [ "$(uname)" = Darwin ]; then
    cat > late.c <<'END'
#include <fcntl.h>
#include <unistd.h>

static pid_t lateFork(void) {
    const pid_t pid = fork();
    if (pid > 0) {
        close(open("held", O_WRONLY | O_CREAT, 0600));
        usleep(900000); /* or until a handler has run */
    }
    return pid;
}
__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *now, *before; } instead = {
    (const void *)lateFork, (const void *)fork};
END
    cc -dynamiclib -o late.dylib late.c || exit 1
    : > up; : > cleans
    DYLD_INSERT_LIBRARIES="$WORK/late.dylib" "$CLUE" timeout 60 sh cleans.sh &
    await up
    kill $!; wait $!
    check "a signal as the command begins" "3 cleaned held" "$? $(cat cleans) $(ls held)"
fi
"$CLUE" timeout 60 sh -c 'while :; do sleep 0.1; echo >> beats3; done' &
await beats3
{ kill $!; wait $!; } 2> /dev/null
check "a signal ends a command that has no trap" "143 no" "$? $(grows beats3)"

echo "timeout: $fails failed"
[ "$fails" -eq 0 ]
