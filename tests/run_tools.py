#!/usr/bin/env python3
"""Runs the small scripts of tools.txt with SmallCLUE's tools and compares what they print with what the programs of a
GNU/Linux system print (coreutils 9.4, patch 2.7.6, util-linux 2.39, vim's xxd, binutils' strings).

    $ the script
    > its further lines
    | what it prints, errors included
    \\ no newline at the end
    [its exit status, if it is not 0]

A script runs under sh in an empty folder of its own, which the table calls DIR; $HOME is the folder it is in. "# not in the apps" right above one
leaves it out with --app.

usage: run_tools.py SMALLCLUE [TABLE...] [--only TEXT] [--jobs N]
       run_tools.py --app SHELL ...    with the PSCAL apps' shell, which has the tools in it
       run_tools.py --system --write   store what this system's own programs print
"""
import argparse
import concurrent.futures
import os
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TIMEOUT = float(os.environ.get("TOOLS_TEST_TIMEOUT") or 20)
TOOLS = """arch base64 cksum cmp column comm diff expand factor find groups hd hexdump id join kill ls md5sum mktemp nice nproc od paste patch
sha1sum sha224sum sha256sum sha384sum sha512sum shuf sort strings sync touch truncate tsort unexpand uuidgen xxd""".split()


class Script:
    def __init__(self, line, text, above):
        self.line, self.text, self.above, self.want = line, text, above, ""

    def as_text(self):
        return "".join(self.above) + "$ " + self.text[:-1].replace("\n", "\n> ") + "\n" + self.want


def read_table(path):
    scripts, above = [], []
    with open(path, encoding="utf-8", newline="\n") as f:
        for number, line in enumerate(f, 1):
            if line.startswith("$ "):
                scripts.append(Script(number, line[2:], above))
                above = []
            elif line[0] in "#\n":
                above.append(line)
            elif line.startswith("> ") or line == ">\n":
                scripts[-1].text += line[2:] or "\n"
            elif line[0] in "|\\[":
                scripts[-1].want += line
            else:
                raise SystemExit("%s:%d: what is this line?" % (path, number))
    return scripts, above


def written(output, status):
    lines = output.split("\n")
    last = lines.pop()
    out = "".join("| %s\n" % line if line else "|\n" for line in lines)
    if last:
        out += "| %s\n\\ no newline at the end\n" % last
    return out + ("[%s]\n" % status if status else "")


def run(shell, path, script):
    home = os.path.realpath(tempfile.mkdtemp(prefix="tool-script-"))
    folder = os.path.join(home, "d")  # The apps' root is $HOME and has their dev, proc and tmp in it.
    os.mkdir(folder)
    try:
        env = {k: v for k, v in os.environ.items() if k.startswith(("PSCAL", "DYLD_", "ASAN_", "RUN_VPROC", "IOS_"))}
        env.update(HOME=home, TMPDIR=folder, PATH=path, TERM="dumb",
                   LANG="en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8")
        with open(os.path.join(folder, ".s"), "w", encoding="utf-8", newline="\n") as f:
            f.write(script.text)
        process = subprocess.Popen([shell, ".s"], cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        try:
            output = process.communicate(timeout=TIMEOUT)[0]
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            return "[nothing within %g s]\n" % TIMEOUT
        output = output.decode("utf-8", "backslashreplace").replace("\0", "\\0").replace(folder, "DIR")
        return written(output, process.returncode)
    finally:
        shutil.rmtree(home, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(usage=__doc__)
    parser.add_argument("program", nargs="?")
    parser.add_argument("tables", nargs="*")
    parser.add_argument("--only")
    parser.add_argument("--jobs", type=int, default=min(6, os.cpu_count() or 2))
    parser.add_argument("--app", action="store_true")
    parser.add_argument("--system", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.system and args.program:
        args.tables.insert(0, args.program)
    if not args.system and not (args.program and os.access(args.program, os.X_OK)):
        raise SystemExit("run_tools.py: there is no program %s" % args.program)
    path, tools, shell = "/usr/bin:/bin", None, "/bin/sh"
    if args.app:
        os.environ["RUN_VPROC_TESTS"] = "1"
        shell = os.path.abspath(args.program)
    elif not args.system:
        tools = tempfile.mkdtemp(prefix="tools-")
        for name in TOOLS:
            os.symlink(os.path.abspath(args.program), os.path.join(tools, name))
        path = tools + ":" + path
    count = failed = 0
    try:
        with concurrent.futures.ThreadPoolExecutor(max(1, args.jobs)) as pool:
            for table in args.tables or [os.path.join(HERE, "tools.txt")]:
                scripts, rest = read_table(table)
                chosen = [s for s in scripts if (not args.only or args.only in s.text) and
                          not (args.app and s.above and s.above[-1].startswith("# not in the apps"))]
                for script, got in zip(chosen, pool.map(lambda s: run(shell, path, s), chosen)):
                    count += 1
                    if args.write:
                        script.want = got
                    elif got != script.want:
                        failed += 1
                        print("[FAIL] %s:%d\n$ %s    GNU/Linux:\n%s    here:\n%s" % (
                            os.path.basename(table), script.line, script.text, script.want, got))
                if args.write:
                    with open(table, "w", encoding="utf-8", newline="\n") as f:
                        f.write("".join(s.as_text() for s in scripts) + "".join(rest))
    finally:
        if tools:
            shutil.rmtree(tools, ignore_errors=True)
    print("%d scripts for the tools, %d failed" % (count, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
