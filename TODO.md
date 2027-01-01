# smallclue TODO

## Build & dependency infrastructure

- [x] **Fork + submodule the remaining third-party deps.** libgit2, openrsync,
      nextvi, and dvtm are done (pinned submodules of emkey1 forks, matching
      PSCAL's tree; nextvi's 4 sed patches were baked into commits on a
      dedicated `smallclue` branch of the fork rather than `master`, which
      carries an unrelated PSCAL snapshot).
  - [x] `openssh` — a submodule of the fork emkey1/openssh as well, with the
        edits (main renames, musl include guards, showprogress/interrupted
        aliasing) as commits on its branch `ish-aok-10.7`. Moving it to a new
        upstream release, security updates included, is ours to do.
- [x] **Make the standalone (non-PSCAL-nested) build less fragile.** CMake now
      self-generates the 4 static stub files that `setup_posix_env.sh` used to
      (only if absent, so root-built/PSCAL trees are untouched) and runs
      openssh's `./configure` itself on Linux. Elsewhere it uses the fork's
      committed `config.h`, and says how to restore it if it is missing. The
      openrsync `config_pscal.h` gap is separately fixed by the submodule
      conversion above.
- [x] **Split `setup_posix_env.sh` into non-root and root halves.** Steps 0-3
      (fetch deps, generate stubs, configure/build OpenSSH+dvtm+libgit2,
      compile+link `smallclue`) moved to a new standalone `build_smallclue.sh`
      (no sudo needed); `setup_posix_env.sh` now just root-checks, calls it,
      then does the actual root-only work (rootfs assembly, `/dev`, install,
      symlinks, `/etc` files). Also fixed two real bugs the root gate had been
      hiding on macOS, uncovered by finally being able to run steps 0-3
      standalone here: (1) two `[ -d ".../.git" ]` dependency checks that
      always failed now that nextvi/dvtm are submodules (`.git` is a file,
      not a dir, for a submodule) — changed to `-e`; (2) the final `gcc`
      invocation forced `_POSIX_C_SOURCE`/`_XOPEN_SOURCE`/`_GNU_SOURCE`
      unconditionally, which on Darwin (even combined with
      `_DARWIN_C_SOURCE`) hides `chroot(2)`'s prototype and has no OpenSSL
      `-I` path for `checksum_app.c`'s `<openssl/evp.h>` — both fixed to
      match CMakeLists.txt's own Apple-vs-not branching.
  - [x] `build_smallclue.sh` compiles `src/git_app.c` and openrsync into the
        program, so `git` and `rsync` work in what it builds. They used to
        say "not built in this configuration" there. `setup_ish_env.sh`
        has `git` as well.
  - [ ] `setup_ish_env.sh` still builds no `rsync`, and neither script
        builds with libcurl, so `curl` and `wget` need the CMake build.
- [x] **Add CI.** `.github/workflows/build.yml` builds with CMake on
      macOS and Linux, and with `build_smallclue.sh` and `setup_ish_env.sh` on
      Debian, on every push/PR to main, and runs `tests/run_tools.py` on each
      result, and the timeout, waits and rsync tests where they apply.

## Known bugs / behavior gaps

- [x] **rsync `-c`/`--checksum` between two smallclues** hung with a single
      file and failed with a folder. It works; `test_rsync.sh` tests both.
- [ ] **rsync `-c` with a GNU rsync at the other end** fails: GNU's also wants a
      checksum of each whole file, which openrsync doesn't send. `-c` without
      a `--timeout` gets one of 60 seconds
      (`PSCAL_CHECKSUM_DEFAULT_TIMEOUT` in `third-party/openrsync/main.c`), so
      that it ends with "poll: timeout" and doesn't wait for ever.
- [ ] Legacy rsync engine (`PSCALI_RSYNC_LEGACY=1`): remote
      `-u/-c/--include/--exclude/--delete` are not implemented in the scp
      bridge path.

## Documentation

- [x] **COMPARISON.md was stale on the shell:** fixed to say standalone builds
      use smallclue's own native POSIX shell (`src/shell/`), with `exsh` only
      for embedded-PSCAL (`WITH_EXSH`) builds, matching README.
- [x] `fetch_dependencies.sh` pinned nothing for nextvi/dvtm (HEAD of
      upstream) — fixed by the submodule conversion above.
