# SmallCLUE as a standalone Linux guest userland: gap analysis

## Framing

[COMPARISON.md](COMPARISON.md) sets SmallCLUE beside BusyBox in general. Beside a full
Alpine or Devuan root filesystem, whatever it lacks is one `$PATH` lookup away. This document
looks at it as the **entire non-language-runtime userland** of a small Linux guest,
with no BusyBox, no GNU coreutils and no package manager. There, if SmallCLUE can't
do something, nothing in the guest can.

SmallCLUE is under the Apache License 2.0 (MIT until 2026-11-04). Its choices for the
PSCAL apps (vproc, `pbcopy`/`pbpaste`, the applets registered only there, `sh`
starting `exsh`) are intended and are not counted as gaps.

The first version of this document, an audit of 2026-07-09, listed what was missing
or incomplete and ranked ten fixes. All ten are done, so this version, checked
against the source on 2027-01-01, keeps only what is still open. The audit itself is
in git's history of this file. What each command supports is in
[README.md](README.md).

## What is covered

- **Files and text:** most of coreutils, findutils, diffutils, `grep`, `sed`, `tar`,
  `gzip`, `patch`, `hexdump`/`hd`, `xxd`, `column` and `strings`, most of them
  compared with the GNU or util-linux program's own output; an `awk` of BusyBox's
  class.
- **System:** `init` with `runit`/`sv` services, `halt`/`poweroff`/`reboot`,
  `login`, `su`, `sudo`, `passwd`, login records (`who`, `w`, `last`), `mount`,
  `chroot`, `ps`, `top`, `free`, `dmesg`, `nice`, `nohup`, `timeout`.
- **Network:** OpenSSH's client tools, `curl`, `wget`, `rsync`, `git`, `ping`,
  `traceroute`, `telnet`, `host`, `nslookup`, `ip`, `ifconfig`, and `ipaddr` to
  configure interfaces.

## What is missing

Commands a small Linux system often has and SmallCLUE doesn't:

| Area | Missing |
|---|---|
| Processes | `setsid`, `pgrep`, `pkill`, `killall`, `pidof`, `pstree`, `renice`, `taskset`, `flock`, `lsof`, `fuser` |
| Archives | `bzip2`, `xz`, `zstd`, `zip`, `unzip`, `cpio`, `ar`. `tar -j` and `-J` need an external compressor |
| Network | `nc`, `ss`, `netstat`, `route`, `arp`, a DHCP client, an NTP client, an HTTP server |
| SSH | `ssh-agent` and `ssh-add`. `sshd` is not an applet; `setup_posix_env.sh` puts OpenSSH's own in the root filesystem |
| Accounts | `adduser`, `addgroup`, `chpasswd`, `getent`, `getty` |
| Devices and disks | `mdev` is a placeholder; no `fdisk`, `mkfs`, `fsck`, `losetup`, `swapon`, `blkid`, `mountpoint`, `switch_root`, `pivot_root` |
| Kernel | `sysctl`, `lsmod`, `insmod`, `modprobe` |
| Logs and timers | `syslogd`, `logger`, `crond`, `crontab` |
| Text and maths | `bc`, `dc`, `ed`, `csplit`, `pr`, `numfmt`, `base32`, `b2sum`, `dos2unix`, `egrep`, `fgrep` (`grep -E` and `-F` work) |
| Other | `man`, `tree`, `stdbuf`, `logname`, `unlink`, `link`, `pathchk` |

## What is incomplete

- **`patch`** reads unified, git and normal diffs, not context diffs or ed scripts.
- **`awk`** has no gawk extensions such as `asort`, `gensub` and coprocesses.
- **`git`**
  - `submodule` has `status`, `init` and `update`; `sync`, `foreach` and `deinit`
    say that they are not implemented.
  - `clone` has `--depth` but not `--shallow-since` or `--shallow-exclude`.
  - There is no credential helper: a login typed on the terminal is not remembered.
- **`rsync`** is openrsync with changes of its own. `-z` and `-c` work only with
  SmallCLUE at both ends; against another rsync `-z` fails at once and `-c` after 60
  seconds, or after `--timeout`.
- **`ip`** and **`ifconfig`** only show. `ipaddr` makes changes, for IPv4 only.
- **`traceroute`** is IPv4 only.
- **`telnet`** declines every option the server offers.

## Testing rsync

For a local copy openrsync starts a second program, by the name `rsync`, as the other
side. Where the system has an rsync of its own in `$PATH`, that one is started and a
change to SmallCLUE's goes untested. Put a link named `rsync` to `smallclue` first in
`$PATH`, as `setup_posix_env.sh` does in its root filesystem.
