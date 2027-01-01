# SmallCLUE (Small Command Line Unix Environment)

**SmallCLUE** is a lightweight, multicall binary that provides a suite of standard Unix-like utilities. It is designed for constrained or sandboxed environments where standard GNU/BSD core utilities are unavailable. It runs inside the PSCAL apps and AOK-Workstation on iOS, iPadOS and macOS, and as a standalone program on Linux and macOS, where it can be a small root filesystem's whole userland.

Functionally similar to BusyBox, `SmallCLUE` combines many common tools (like `ls`, `cp`, `grep`, `ssh`) into a single executable to reduce overhead and simplify integration.

## Overview

* **Multicall Architecture:** Invoking the binary as `smallclue ls` or symlinking `ls` to `smallclue` runs the `ls` applet.
* **Zero-Dependency Implementations:** Most utilities are implemented directly in C, the larger ones in a file each (`src/*_app.c`) and the rest in `src/core.c`, to minimize external dependencies.
* **Third-Party Integration:** Builds in **OpenSSH**, **Nextvi**, **openrsync**, **libgit2** and **dvtm** from `third-party/`.
* **iOS Specifics:** Features applets designed for iOS quirks, such as `pbcopy`/`pbpaste` for system clipboard access and specialized path virtualization hooks.

## Available Applets

`SmallCLUE` currently implements the following commands:

### File Management
* **ls**: List directory contents; GNU coreutils compatible (`-a -A -l -1 -C -x -m -R -d -F -p -i -s -h --si -t -S -X -v -U -r -c -u -g -o -G -n -L -H -I --hide -B -Q -b -N --quoting-style --time-style --color`).
* **cp**: Copy files and directories; GNU coreutils compatible (`-r -a -d -p --preserve -L -P -H -f -i -n -u -v -b -l -s -t -T -x --parents`).
* **rsync**: By default, dispatches to the vendored upstream **openrsync** (`third-party/openrsync/`), a real rsync-protocol client -- not the hand-rolled local-sync-plus-scp engine described below. Supports `-u`/`--update` (skip files whose destination copy is newer than the source), `--compare-dest`/`--copy-dest`/`--link-dest` (skip/copy/hardlink unchanged files from a reference directory instead of re-transferring them), pushing to a remote rsync daemon (`rsync://host/module/path` or `host::module/path` as the destination, not just as a source), `--progress` (live per-file transfer percentage), and real `-z`/`--compress` rsync-protocol payload compression (not just SSH transport compression), and real `-c`/`--checksum` (never trust size/mtime alone; force a real content comparison via block-transfer checksums). Notes: `-z`'s wire format is openrsync/smallclue's own (not byte-compatible with GNU rsync's compression scheme) -- it works for any transfer where smallclue is on both ends (local sync, ssh between two smallclue instances, daemon between two smallclue instances), but fails loudly and immediately (not silently) if used against an unmodified real rsync peer. `-c`/`--checksum` works where smallclue is on both ends, too (`test_rsync.sh` tests it); against an unmodified real rsync it fails, because the two compare whole-file checksums differently. Such a transfer ends after 60 seconds at the latest: `-c` without a `--timeout` gets that one. Pass `--timeout=N` yourself to change it, or `--timeout=0` for none at all. Set `PSCALI_RSYNC_LEGACY=1` to use the legacy hand-rolled engine instead, which synchronizes files/directories locally or over SSH (`-a`, `-r`, `-p`, `-t`, `-u`, `-c`, `-v`, `-z`, `-n`, `--delete`, `--include`, `--exclude`) and routes remote `host:path` transfers through the OpenSSH `scp` backend (supports `-a/-r/-p/-t/-v/-z`, plus `-n` preview; remote `-u/-c/--include/--exclude/--delete` are not yet implemented in that legacy path).
* **mv**: Move or rename files; GNU coreutils compatible (`-f -i -n -u -v -b -S -t -T`).
* **rm**: Remove files and directories; GNU coreutils compatible (`-f -i -I -r -d -v --interactive --one-file-system --preserve-root`).
* **mkdir** / **rmdir**: Create or remove directories.
* **mkfifo** / **mknod**: Make named pipes and device files (`-m`).
* **touch**: Change file timestamps; GNU coreutils compatible (`-a -m --time -c -h -d DATE -r FILE -t STAMP`).
* **ln**: Make links, compatible with GNU coreutils 9 (`src/ln_app.c`): all four forms (`TARGET LINK`, `TARGET`, `TARGET... DIR`, `-t DIR TARGET...`) and `-s -f -n -T -t -v -i -r -L -P -d/-F -b --backup[=CONTROL] -S`; `-f` replaces atomically. Matches GNU ln 9.4 on 95 cases (resulting tree, output, status).
* **mount** / **umount**: Add or remove filesystem mounts (real `mount(2)`/`umount(2)` syscall wrappers on Linux; `umount` supports `-l`/`-f` lazy/force unmount).
* **pwd**: Print working directory.
* **chmod**: Change file mode bits; GNU coreutils compatible (octal and symbolic modes, `-c -f -v -R --reference`).
* **du**: Summarize disk usage; GNU coreutils compatible (`-a -s -d -c -S -l -x -L -b -h --si -k -m -B -t --exclude --inodes --time`).
* **df**: Report file system disk space usage (enumerates all mounts from `/proc/mounts` when no path is given).
* **chown** / **chgrp**: Change file ownership/group.
* **chroot**: Run a command (or shell) with a new root directory, optionally dropping to another user/group.
* **file**: Determine file type.
* **stat**: Display file or file-system status; GNU coreutils compatible (every `-c`/`--printf` directive with widths and precision, `-L -f -t`).
* **basename** / **dirname**: Parse path components (multi-operand support; `basename` supports a `SUFFIX` operand).
* **find**: Search for files; GNU findutils compatible: any number of starting points, GNU's expression grammar and error messages, its tests (`-name -path -regex -type -size -perm -user -newerXY -mtime -mmin -empty` and the rest) and its actions (`-print -print0 -printf -ls -exec -execdir` with `;` and `+`, `-ok -delete -prune -quit`).
* **readlink** / **realpath**: Print symlink values or canonical names; GNU coreutils compatible (`-f -e -m`, realpath `-L -P -s -q -z --relative-to --relative-base`).
* **install**: Copy files and set attributes (or create directories), like `make install`'s underlying tool.
* **diff**: Compare files line by line; GNU diffutils compatible (normal, `-c`, `-u`, `-e`, `-n`, `-y`, `-r`, `-N`, `-x`, whitespace and case options).
* **patch**: Apply unified, git and normal diffs to files as GNU patch does: offsets and fuzz (`-F`), `-R`, `--dry-run`, `-p`, `-N`, `-b`/`-z`, `-o`, `-r`, `-d`, `-E`, `-l`, `-s`, `-t`, `-f`, `.rej` and `.orig` files, files made, removed and renamed. Not context diffs or ed scripts.
* **mktemp**: Make a temporary file or directory; GNU coreutils compatible (`-d -u -q -p -t --suffix`).
* **truncate**: Shrink or extend files to a size; GNU coreutils compatible (`-s` with `+ - < > / %`, `-r`, `-c`, `-o`).
* **sync**: Write out what is still in memory, or only the files named (`-d`, `-f`).
* **cmp**: Compare two files byte by byte; GNU diffutils compatible (`-b` `-l` `-s` `-i SKIP1[:SKIP2]` `-n` and SKIP operands with GNU number suffixes).
* **dd**: Convert and copy a file; GNU coreutils compatible (every operand, conv, iflag/oflag and status value; GNU's report).
* **od**: Dump files; GNU coreutils compatible (`-t a c d o u x f` with sizes and `z`, old options, `-A -j -N -w -v -S --endian`, traditional offsets).

### Archives & Compression
* **tar**: GNU tar 1.35 compatible (reads ustar/GNU/pax, writes GNU format byte-for-byte as GNU does; `c x t r u`, old bundled syntax, `-C -v -z -j -J -a -I -O -k -p -m -h -P --strip-components --exclude -X -T --owner --group --mode --mtime --remove-files`).
* **gzip / gunzip / zcat**: GNU gzip 1.13 compatible (GNU's header, in-place with attributes kept, `-c -d -t -l -v -f -k -r -q -n -N -S -1..-9`, its warnings and exit statuses, concatenated members, trailing data).

### Text Processing & Filtering
* **cat**: Concatenate files; GNU coreutils compatible (`-A -b -e -E -n -s -t -T -u -v`, state carried across files).
* **echo**: Print arguments to standard output.
* **grep**: Print lines that match; GNU grep compatible (`-E -F -G -P`, `-e -f`, `-i -v -w -x`, `-c -l -L -m -o -q -s`, `-b -H -h -n -T -Z -z`, context with `-A -B -C`, `-r`/`-R` with `--include`/`--exclude`/`--exclude-dir`, `--color`).
* **head** / **tail**: Output the first/last part of files; GNU coreutils compatible (`-c -n -q -v -z` with size suffixes; tail also `-f -F -s --pid`).
* **more** / **less**: File paging filters (`-F -R -S`, also read from `$LESS`).
* **wc**: Word, line, character, and byte count (`-l`, `-w`, `-c`, `-m` locale-aware character count, `-L` max line length).
* **sort**: Sort lines; GNU coreutils compatible, in byte order (`-b -d -f -g -h -i -M -n -R -r -V`, `-k` keys with their own options, `-t -o -u -s -m -c -C -z`).
* **uniq**: Report or omit repeated lines; GNU coreutils compatible (`-c` `-d` `-D` `--all-repeated` `--group` `-u` `-i` `-f` `-s` `-w` `-z`, obsolete `-N`/`+N`, INPUT and OUTPUT).
* **cut**: Remove sections from each line of files.
* **sed**: POSIX stream editor with the GNU extensions Linux scripts use (`src/sed_app.c`): every command (`{}` `=` `a` `b` `c` `d` `D` `F` `g` `G` `h` `H` `i` `l` `n` `N` `p` `P` `q` `Q` `r` `R` `s` `t` `T` `w` `W` `x` `y` `z` `:`), addresses including `first~step`, `addr,+N`, `0,/re/` and `!`, `e` (run a shell command), `s` flags `g` `p` N `w` `e` `i` `m` with `\U`/`\L` case conversion, `-n` `-E` `-i[SUFFIX]` (mode and owner kept) `-s` `-z` `-u`. Output matches GNU sed 4.9 on 159 cases.
* **tr**: Translate, squeeze or delete characters; GNU coreutils compatible (escapes, ranges, `[:class:]`, `[=c=]`, `[c*n]`, `-c -d -s -t`, GNU's validation messages).
* **tee**: Read from standard input and write to standard output and files.
* **sum**: BSD and System V checksums; GNU coreutils compatible.
* **seq**: Print number sequences; GNU coreutils compatible (`-f -s -w`, decimal/exponent/hex operands, exact decimal stepping).
* **nl**: Number lines; GNU coreutils compatible (`-b/-h/-f a|t|n|pBRE`, `-v -i -l -n -w -s -p -d`, logical page sections).
* **tac**: Print files last record first; GNU coreutils compatible (`-b -r -s`, GNU's backward search and regex syntax).
* **rev**: Reverse the characters of each line.
* **fold**: Wrap lines; GNU coreutils compatible (`-b -s -w`, the obsolete `-NUM`).
* **paste**: Merge corresponding lines of files side by side; GNU coreutils compatible (`-d` with a list and escapes, `-s`, `-z`).
* **join**: Join the lines of two sorted files on a field; GNU coreutils compatible (`-1 -2 -j -a -v -e -o -t -i -z`, `--header`, `--check-order`).
* **shuf**: Shuffle lines, arguments (`-e`) or numbers (`-i LO-HI`); `-n`, `-r`, `-o`, `-z`.
* **tsort**: Put what comes before in front of what comes after; GNU coreutils compatible, loops included.
* **expand** / **unexpand**: Tabs to spaces and back; GNU coreutils compatible (`-t` with lists, `/N` and `+N`, `-i`, `-a`).
* **column**: A list in columns, or with `-t` a table (`-s -o -N -R -H -d -l -L -c -x`), as util-linux has it.
* **strings**: The printable characters in files (`-n -t -o -f -e -s -w`), as binutils has it.
* **hexdump** / **hd**: util-linux's formats `-b -c -C -d -o -x`, and one's own with `-e` and `-f`, with `-n -s -v`. `hd` is `hexdump -C`.
* **xxd**: vim's hex dump and back (`-a -b -c -d -e -g -i -l -o -p -r -s -u`, `-n -C`).
* **factor**: The prime factors of numbers up to 2^64.
* **split**: Split a file into pieces; GNU coreutils compatible (`-l -b -C -n` in all forms, suffix widening, `-d -x -a -e -t --filter --verbose`).
* **fmt**: Reflow text into filled paragraphs (`-w` width, default 75).
* **awk**: Pattern scanning and processing language targeting the BusyBox awk feature set -- patterns/actions, `BEGIN`/`END`, range patterns, user-defined functions (arrays passed by reference, scalars by value), associative arrays (`for...in`, `delete`, multi-dimensional via `SUBSEP`), full expression grammar, `getline` (plain/`var`/`< file`/`cmd |`), `print`/`printf` with `>`/`>>`/`|` redirection, string functions (`length`, `substr`, `index`, `split`, `sub`, `gsub`, `match`, `sprintf`, `tolower`/`toupper`), time functions as mawk has them (`systime`, `strftime`, `mktime`), math functions, `-F`/`-v`/`-f`/`-e` CLI options. Not implemented: gawk extensions (`asort`, `gensub`, bitwise functions, `switch`, coprocesses).
* **comm**: Compare two sorted files line by line (`-1`/`-2`/`-3` to suppress columns).
* **md5sum** / **sha1sum** / **sha224sum** / **sha256sum** / **sha384sum** / **sha512sum**: Compute or check cryptographic digests; GNU coreutils compatible (`-c`, `--tag`, `-z`, `--strict`, `--status`, `--quiet`, `--ignore-missing`, `-w`).
* **cksum**: POSIX's CRC, or with `-a` one of the digests above.
* **base64**: Base64 encode or decode (`-d`, `-i`, `-w`).
* **expr**: Evaluate expressions (shell arithmetic/string idiom).
* **printf**: Format and print data (standalone applet, not just a shell builtin).

### Editors & Viewers
* **vi** / **nextvi**: A small, efficient vi-like text editor.
* **micro**: The micro editor. Built in to the PSCAL apps; elsewhere it runs a micro installed as `/usr/bin/micro-real` or `/usr/local/bin/micro-real`, or named by `PSCAL_MICRO_EXTERNAL`.
* **md**: A terminal-based Markdown viewer (renders tables, headers, and lists interactively).

### Networking
* **ssh**: OpenSSH client.
* **scp**: Secure copy (OpenSSH).
* **sftp**: Secure file transfer (OpenSSH).
* **ssh-keygen**: Generate authentication keys.
* **ssh-copy-id**: Install SSH public keys on a remote host.
* **ping**: ICMP echo request/reply utility, IPv4 and IPv6 (`-4`/`-6` to force a family).
* **curl** / **wget**: HTTP(S) clients over libcurl. curl takes `-o`/`-O` for each URL, `-K FILE`, `-Z`, `-L -I -i -f -s -S -w -D`, `-X -H -d -G` and the other `--data` options, `-A -e -u -k --cacert -m --retry`, and ends with curl's exit status; wget takes `-O -P -T -t -U -S -q -nv -o -a`, `--spider`, `--method`, `--header`, `--post-data`, `--user`/`--password` and `--no-check-certificate`, and ends with wget's.
* **telnet**: Telnet client with real IAC option negotiation (declines every DO/WILL request, handles subnegotiation blocks and escaped IAC bytes) -- no actual options are supported, but it interoperates cleanly with real telnetd servers instead of showing negotiation bytes as garbage.
* **nslookup** / **host**: DNS lookup utilities; IP-shaped queries auto-detect as PTR/reverse lookups. An optional trailing `server` argument queries that DNS server directly over UDP/53 (falling back to TCP for truncated replies, per RFC 1035) via a from-scratch DNS client (raw wire-format encode/decode, name compression, A/AAAA/PTR/CNAME/NS/MX/TXT/SRV), instead of going through the system resolver. `host -t TYPE` and `nslookup -type=TYPE`/`-q=TYPE` select NS/MX/TXT/SRV lookups (in addition to A/AAAA); since `getaddrinfo()` has no equivalent for these, they always use the raw client, defaulting to `/etc/resolv.conf`'s nameserver when no explicit server is given.
* **traceroute**: Trace the route packets take to a network host (IPv4; `-m -q -w -p`).
* **ip**: iproute2's `ip address`, `ip link` and `ip route` (`show`, `route get`; `-4 -6 -0 -br -o -j -p`). It only shows: changes are refused with `RTNETLINK answers: Operation not permitted`.
* **ifconfig**: Show interfaces as net-tools' ifconfig does (`-a`, `-s`); changes are refused here too.
* **ipaddr**: Display network interface addresses; on Linux (real netlink, IPv4 only, needs `CAP_NET_ADMIN`): `ipaddr add|del ADDR/PREFIXLEN dev IFACE`, `ipaddr flush dev IFACE`, `ipaddr link set IFACE up|down`, `ipaddr route add|del DEST/PREFIXLEN|default [via GW] [dev IFACE]`.
* **hostname**: Show the system's name, or set it.

### Shell & System
* **sh** / **ash**: In standalone builds, smallclue's own POSIX shell (BusyBox-ash-class): pipelines, functions, full word expansion (`${var...}`, `$(...)`, `$((...))`, globbing, IFS splitting), heredocs, traps, job control (`jobs`/`fg`/`bg`/`wait`), `set -e/-u/-x/-o pipefail`, and interactive line editing with history and tab completion. Implemented in `src/shell/`: the lexer/parser are vendored from exsh, executed by a native AST-walking interpreter with no PSCAL VM dependency. In embedded PSCAL builds (`WITH_EXSH`), `sh` launches the PSCAL shell frontend (`exsh`) instead.
* **dvtm**: Launch the dvtm terminal multiplexer applet (in the builds made by the scripts, not by CMake; see Building).
* **env**: Run a command in a modified environment; GNU coreutils compatible (`-i -u -0 -C -S -v`, the signal options, exit statuses 125/126/127).
* **printenv**: Print the environment, or the variables named (`-0`).
* **ps**: Report the processes there are, from `/proc` on Linux, with procps-ng's options, columns and layouts (`ps aux`, `ps -ef`, `-C`, `-p`, `--ppid`, `-u`, `-t`, `-o`, `--sort`, `--forest`, threads with `-L` and `-T`).
* **top**: Show running processes sorted by %CPU (real `/proc`-based on Linux; shows PSCAL virtual processes in the PSCAL apps). `-d -n -b --tree --flat --no-kernel`.
* **free**: Memory and swap from `/proc/meminfo`, as procps-ng 4 reports them (`-b -k -m -g -h --si -w -l -t -s -c`).
* **kill**: Send signals to processes and process groups (`-s`, `-SIGNAL`, `-l`, `-L`, real-time signals included).
* **uptime**: Show app uptime since launch (use `-s` for system uptime, `-p` for procps' short form).
* **uname** / **arch**: Print system information.
* **nproc**: Print the number of processors (`--all`, `--ignore=N`).
* **uuidgen**: Print a new random UUID.
* **id** / **groups** / **whoami**: Print user identity information.
* **who** / **users** / **w**: Who is logged in, from `/var/run/utmp`, as coreutils and procps-ng print it.
* **last**: Logins, logouts and reboots from `/var/log/wtmp`, as util-linux's (`-a -x -w -F -R -n -f`).
* **finger**: Who a user is and whether they are on (`-l -m -p -s`).
* **su**: Run a shell or a command as another user, with util-linux's options (`-l -m -p -c -s -g`).
* **sudo**: Run a command as another user (`-u -n -S -p -l -k`, and `NAME=value` before the command).
* **login**: Begin a login session (`-p -h -f`).
* **passwd**: Change a password (Linux, and apps that supply the password functions).
* **init**: A small pid 1: runs `/etc/rc`, reaps orphans, and shuts down through `/etc/rc.shutdown`.
* **halt** / **poweroff** / **reboot**: Tell `init` to shut the system down.
* **runit** / **sv**: Supervise the services in `/etc/service/<name>/run`, and control them (`status`, `up`, `down`, `restart`, `start`, `stop`).
* **mdev**: A placeholder; it makes no device nodes.
* **dmesg**: Print or control the kernel ring buffer (`-c -T -r -s -n`); in the PSCAL apps, the runtime's session log.
* **date**: Print or set the system date and time.
* **cal**: Display a calendar.
* **clear** / **cls**: Clear the terminal screen.
* **sleep**: Delay for a specified amount of time.
* **tset**: Modify terminal settings.
* **tput**: Print terminal capabilities from terminfo, or from a built-in description where there is none (`-T`, `-S`).
* **reset**: Put the terminal back to a sane state.
* **stty**: Print or change terminal settings, compatible with GNU coreutils 9 (`src/stty_app.c`): every mode and its `-` form, `raw`/`cooked`/`sane`/`cbreak` and the other combinations, control characters (`^X`, `^?`, `^-`, `undef`, numbers), `min`/`time`, speeds, `rows`/`cols`/`size`, `-F DEVICE`, and `-a`/`-g` with `-g` strings interchangeable with GNU's on Linux. Kept in Linux's termios terms on every host; where the host fronts a Linux tty (AOK-Workstation) it uses the kernel's TCGETS/TCSETSW, so Linux-only settings (xcase, iuclc, olcuc, cmspar) work too.
* **tty**: Report tty.
* **resize**: Synchronize terminal row/column settings with the host.
* **script**: Record terminal output to a file (PSCAL apps only).
* **watch**: Execute a program periodically, showing output fullscreen.
* **time**: Measure command runtime (times external binaries, not just built-in applets, on Linux).
* **timeout**: Run a command with a time limit (`-s SIGNAL`, `-k DURATION`, `-p`, `-f`, `-v`, and their long names).
* **nohup**: Run a command immune to hangups.
* **nice**: Run a command with another scheduling priority; in the PSCAL apps, whose commands are threads, with the app's own.
* **git**: Built-in libgit2-backed git applet (currently supports: `init`, `clone` (including `--depth` shallow clones and `--recurse-submodules`), `submodule` (`init`/`update`/`status`), `remote`, `fetch`, `ls-remote`, `pull`, `push`, `add`, `rm`, `mv`, `clean`, `commit`, `reset`, `restore`, `checkout`, `switch`, `config` (`--global`, `--local`, `--get`, `--get-all`, `--list`, set, `--add`, `--replace-all`, `--unset`, `--unset-all`), `symbolic-ref`, `rev-parse`, `rev-list`, `reflog`, `show-ref`, `ls-files`, `ls-tree`, `cat-file`, `status`, `branch` (list/create/delete/rename/copy/set-upstream/unset-upstream), `tag` (list/create/delete), `diff`, `log` (including `--graph` and `-p`/`--patch`), `show`, `merge`, `merge-base`, `rebase`, `stash`, `cherry-pick`, `cherry`, `revert`, `blame`, and `describe`). `-c key=value` sets a value for one command. Credentialed transports are supported: over HTTP(S) from `GIT_USERNAME` and `GIT_PASSWORD`, or `GIT_TOKEN`, and otherwise by asking on the terminal, unless `GIT_TERMINAL_PROMPT=0`; over SSH with an agent or an unencrypted default key, where libgit2 is built with SSH. A commit without a `user.name` and `user.email` is refused, as git refuses it when it cannot tell who you are.
* **type**: Describe command names.
* **which**: Locate a command (`-a`).
* **history**: Show the command history in `~/.sh_history`.
* **xargs**: Build and run command lines from standard input; GNU findutils compatible (`-0 -a -d -E -I -L -n -o -P -p -r -s -t -x`, and its exit statuses).
* **pbcopy** / **pbpaste**: Clipboard helpers (in the apps these use the system clipboard).
* **test** / **[**: Evaluate conditional expressions.
* **true** / **false**: Return success or failure status.
* **yes** / **no**: Repeatedly print strings (with success/failure exit semantics).
* **version**: Print smallclue/PSCAL version info.
* **vproc-test**: Run vproc/terminal diagnostics (PSCAL apps only).
* **smallclue-help**: List the applets, or show one's usage.
* **licenses**: View the open source licenses included in the distribution.

### PSCAL App Only Applets
These drive the PSCAL apps' own tabs and windows, so they are only registered on `PSCAL_TARGET_IOS` builds.

* **addt**: Open an additional shell tab.
* **tabadd** / **tadd**: Aliases for `addt`.
* **ws**: Open a Workspace applet (`ws open TOOL [PATH]`), list those open (`ws applets`), or say whether this session is under Workspace (`ws status`).
* **explore**: Open a Pascal, CLike or Rea source file in the Code Explorer (Mac app only).

Where the PSCAL shell is built in (`WITH_EXSH`), **exsh** starts it too, and so does **bash** in the apps.

## Building

The third-party sources are submodules; `./fetch_dependencies.sh` fetches what is missing. There are three ways to build:

* **CMake**, on Linux and macOS: `cmake -S . -B build && cmake --build build`, which makes `build/smallclue`. This is the one with curl and wget; it has no `dvtm`.
* **`./build_smallclue.sh`** makes `./smallclue` without root. `sudo ./setup_posix_env.sh` runs it and then puts a root filesystem around the result in `rootfs/`. `./build_docker.sh` does the same in a Docker image.
* **`sudo ./setup_ish_env.sh`** makes a 32-bit x86 program and a root filesystem around it. It has no `rsync`.

The scripts build `dvtm`, which needs the curses headers and libraries (`libncurses-dev`), and libgit2. `SMALLCLUE_WITH_DVTM=0` and `SMALLCLUE_WITH_LIBGIT2=0` leave them out, and `SMALLCLUE_WITH_OPENRSYNC=0` leaves `rsync` out of `build_smallclue.sh`. `.github/workflows/build.yml` lists the packages each build needs.

smallclue's own source files are listed in `sources.txt`, which all three builds read. AOK-Workstation and the PSCAL apps compile the same sources with their own build systems.

## Testing

`python3 tests/run_tools.py build/smallclue` compares the tools' output with what GNU/Linux's programs print (`tests/tools.txt`). `test_timeout.sh`, `test_waits.sh` and `test_rsync.sh` each take the program's path as well.

## Users and groups on Linux

The Linux program is fully static, and looks users and groups up in `/etc/passwd`, `/etc/group` and their shadow
files only. Accounts that come from LDAP, SSSD or systemd show as numbers.

## Usage

Can be run directly via the main entry point if built as a standalone executable:

```bash
./smallclue <command> [arguments...]
```

`./smallclue --help` lists the applets in the build, and `./smallclue smallclue-help <command>` shows one's usage. A link to the program with an applet's name runs that applet.

## License

Apache License 2.0; see `LICENSE`. Versions from before 2026-11-04 were released under the MIT License. `NOTICE` lists the third-party code, which is under its own licenses.
