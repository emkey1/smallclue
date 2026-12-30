#!/bin/bash
# rsync with SmallCLUE's own at both ends: a folder copied here, and one sent to and fetched from another computer, which
# is this one behind a stand-in for ssh. Each copy must be complete and print nothing.
#   test_rsync.sh SMALLCLUE
set -u
CLUE=${1:?usage: test_rsync.sh SMALLCLUE}
CLUE=$(cd "$(dirname "$CLUE")" && pwd)/$(basename "$CLUE")
[ -x "$CLUE" ] || { echo "no program: $CLUE"; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/smallclue-rsync.XXXXXX") || exit 1
case "$WORK" in
    */smallclue-rsync.*) ;;
    *) echo "bad scratch directory: $WORK"; exit 1 ;;
esac
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1

# The other end is started by the name rsync, so that name has to be ours.
mkdir bin
ln -s "$CLUE" bin/rsync
PATH="$WORK/bin:$PATH"
cat > ssh.stand-in <<'END'
#!/bin/sh
while [ "${1#-}" != "$1" ]; do shift; done
shift # the computer's name
exec sh -c "$*"
END
chmod +x ssh.stand-in

# from/ and to/: a file that has grown, one whose text is another but not its size or time, a large one like that, one
# that is the same, and a new one behind them.
folders() {
    rm -rf from to
    mkdir -p from/new to
    echo "it was shorter before" > from/a; echo "short" > to/a
    echo "text one" > from/b; echo "text two" > to/b
    head -c 300000 /dev/zero | tr '\0' x > from/c
    { head -c 150000 from/c; printf y; head -c 149999 from/c; } > to/c
    echo same > from/d; echo same > to/d
    echo "a new one" > from/new/e
    touch -t 202601010000 from/[a-d] to/[b-d]
    touch -t 202501010000 to/a
}
fails=0
check() { # NAME WANT GOT
    if [ "$2" = "$3" ]; then
        echo "ok $1"
    else
        printf 'FAIL %s\nwant: %s\ngot:  %s\n' "$1" "$2" "$3"
        fails=$((fails + 1))
    fi
}
copy() { # OPTIONS ROUTE [FILE]: what it says, its status, and which files differ then
    local what=${3:-} status
    folders
    case $2 in
        here) rsync "$1" "from/$what" "to/$what" ;;
        send) rsync "$1" -e "$WORK/ssh.stand-in" "from/$what" "host:$WORK/to/$what" ;;
        fetch) rsync "$1" -e "$WORK/ssh.stand-in" "host:$WORK/from/$what" "to/$what" ;;
    esac > said 2>&1 < /dev/null
    status=$?
    echo "$(cat said)[$status]$(diff -q "from/$what" "to/$what" | awk '/ differ$/ { printf " %s", $2 }')"
}
for route in here send fetch; do
    check "$route: by size and time" "[0] from/b from/c" "$(copy -rt $route)"
    check "$route: -c compares the texts" "[0]" "$(copy -rtc $route)"
    check "$route: -c with -z" "[0]" "$(copy -rtcz $route)"
    check "$route: -c with one file" "[0]" "$(copy -tc $route b)"
done

echo "rsync: $fails failed"
[ "$fails" -eq 0 ]
