"""Command line interface. Exit codes: 0 clean, 1 findings, 2 error."""
import argparse
import os
import stat
import subprocess
import sys

from leakfinder import __version__
from leakfinder.report import FORMATS
from leakfinder.scanner import scan_path, scan_staged

HOOK = "#!/bin/sh\n# installed by leakfinder\nexec leakfinder scan --staged\n"


def install_hook(repo: str) -> int:
    try:
        git_dir = subprocess.run(["git", "-C", repo, "rev-parse", "--git-dir"],
                                 capture_output=True, check=True, text=True).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("error: not a git repository", file=sys.stderr)
        return 2
    hooks = os.path.join(repo, git_dir, "hooks")
    os.makedirs(hooks, exist_ok=True)
    path = os.path.join(hooks, "pre-commit")
    if os.path.exists(path) and "installed by leakfinder" not in open(path).read():
        print(f"error: {path} exists and is not managed by leakfinder", file=sys.stderr)
        return 2
    with open(path, "w", newline="\n") as fh:
        fh.write(HOOK)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed pre-commit hook at {path}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="leakfinder", description="Find hardcoded secrets.")
    p.add_argument("--version", action="version", version=f"leakfinder {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a path (default: current directory)")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--staged", action="store_true", help="scan staged git changes only")
    s.add_argument("--format", choices=sorted(FORMATS), default="text")
    s.add_argument("--ignore-file", help="ignore file (default: <path>/.leakignore)")
    s.add_argument("--output", "-o", help="write report to file instead of stdout")
    h = sub.add_parser("install-hook", help="install a git pre-commit hook")
    h.add_argument("repo", nargs="?", default=".")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "install-hook":
        return install_hook(args.repo)
    try:
        if args.staged:
            findings = scan_staged(args.path, args.ignore_file)
        else:
            if not os.path.exists(args.path):
                print(f"error: {args.path} does not exist", file=sys.stderr)
                return 2
            findings = scan_path(args.path, args.ignore_file)
    except (subprocess.CalledProcessError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = FORMATS[args.format](findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())