# Comparison: BusyBox vs. SmallCLUE

Both **BusyBox** and **SmallCLUE** are multicall binaries: many UNIX utilities in a single executable, to save space and reduce overhead. They come from different environments and have distinct feature sets. [README.md](README.md) says what each of SmallCLUE's commands supports, and [COMPARISON_LINUX_GUEST.md](COMPARISON_LINUX_GUEST.md) lists what a Linux system made of SmallCLUE alone would lack.

## 1. Target Environment & Purpose

| Feature | BusyBox | SmallCLUE |
| :--- | :--- | :--- |
| **Primary Target** | Embedded Linux, Rescue Systems, Containers | The PSCAL apps and AOK-Workstation, and small Linux root filesystems |
| **OS Compatibility** | Linux, Android, FreeBSD, etc. | iOS, iPadOS, macOS, Linux |
| **Goal** | Provide a complete, minimal UNIX environment. | Provide familiar tools inside an app's sandbox, and a userland where there is no other. |
| **License** | GPLv2 | Apache License 2.0 (third-party parts under their own) |

## 2. Architecture & Implementation

| Feature | BusyBox | SmallCLUE |
| :--- | :--- | :--- |
| **Structure** | Monolithic binary with internal implementations of all tools. | Monolithic binary: its own implementations of most tools, and larger programs built in. |
| **Dependencies** | Mostly self-contained (libc only). | **OpenSSH**, **Nextvi**, **openrsync**, **libgit2** and **dvtm** from `third-party/`; OpenSSL, zlib and libcurl, or what the host app puts in their place. The Linux program is fully static. |
| **Process Mgmt** | Implements `init`, `runit`, `mdev` for system boot. | Implements `init` and `runit`/`sv`; `mdev` is a placeholder. In the PSCAL apps, commands are virtual processes (`vproc`) inside the app. |
| **Option Compatibility** | A reduced set of GNU's options, chosen for size. | Most of the common tools follow GNU's or util-linux's options, output and messages. |

## 3. Functionality & Scope

### Shell
*   **BusyBox**: Includes full shell implementations like `ash` (Almquist Shell) or `hush`.
*   **SmallCLUE**: Standalone builds use its own POSIX shell (BusyBox-ash-class, in `src/shell/`), as `sh` and `ash`. Embedded PSCAL builds (`WITH_EXSH`) instead launch `exsh`, the PSCAL shell frontend.

### Editors
*   **BusyBox**: Includes a lightweight `vi` clone.
*   **SmallCLUE**: Builds in **Nextvi** (`nextvi`, aliased as `vi`) and, in the PSCAL apps, **micro**. It also has a Markdown viewer (`md`) with interactive link navigation.

### Networking
*   **BusyBox**: Native implementations of `wget`, `telnet`, `nc`, `ftpd`, `httpd`, etc.
*   **SmallCLUE**: Builds in **OpenSSH**'s client tools (`ssh`, `scp`, `sftp`, `ssh-keygen`), `git` and `rsync`, and has `curl` and `wget` over libcurl, `telnet`, `ping`, `traceroute`, `host`, `nslookup`, `ip` and `ifconfig`. It has no `nc` and no servers.

### File Management & Utilities
*   **BusyBox**: Comprehensive suite (hundreds of applets) covering everything from `ls` to `fdisk`, `insmod`, and `switch_root`.
*   **SmallCLUE**: About 180 applets: most of coreutils, findutils and diffutils, `grep`, `sed`, `awk`, `tar`, `gzip`, `patch`, `ps`, `top`, `free`, and the login tools (`login`, `su`, `sudo`, `passwd`, `who`, `last`). It has no tools for disks and partitions or for kernel modules.

## 4. Platform-Specific Integrations (SmallCLUE Unique)

SmallCLUE includes features for running inside an app:
*   **Clipboard**: `pbcopy` and `pbpaste` use the system clipboard in the apps.
*   **Path Virtualization**: In the PSCAL apps, sandboxed paths are shown as simpler ones.
*   **Virtual Process Tracking**: In the PSCAL apps, `vproc` and `top` track the "virtual" processes that run inside the app's single process.
*   **Tabs and Windows**: `addt` and `ws` open the PSCAL apps' own tabs and Workspace windows.
*   **Embedding**: AOK-Workstation compiles the same sources in as host code, so its Linux guests run these tools at native speed.

## Summary

*   **Use BusyBox** if you are building an embedded Linux system or a rescue image, or need disk, kernel module or network server tools.
*   **Use SmallCLUE** if you are working in the PSCAL apps or AOK-Workstation, or want one Linux or macOS program that has `ssh`, `git`, `rsync` and an editor beside the usual tools, with GNU's options.
