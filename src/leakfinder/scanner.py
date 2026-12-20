"""Core detection logic."""
from __future__ import annotations

import fnmatch
import math
import os
import re
import subprocess
from dataclasses import dataclass, asdict
from typing import Iterator, List, Optional

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 1_000_000
INLINE_IGNORE = "leakfinder:ignore"

RULES = [
    ("aws-access-key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("private-key", "Private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY")),
    ("jwt", "JSON Web Token",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]
GENERIC = re.compile(
    r"""(?i)(?:secret|token|passw(?:or)?d|api[_-]?key|auth)\w*\s*[:=]\s*["']([^"'\s]{16,})["']"""
)
GENERIC_MIN_ENTROPY = 3.5


@dataclass
class Finding:
    rule: str
    description: str
    path: str
    line: int
    snippet: str  # always redacted

    def to_dict(self):
        return asdict(self)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def scan_text(text: str, path: str = "<text>") -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if INLINE_IGNORE in line:
            continue
        matched_spans = []
        for rule, desc, rx in RULES:
            for m in rx.finditer(line):
                matched_spans.append(m.span())
                findings.append(Finding(rule, desc, path, lineno, _snip(line, m.group(0))))
        for m in GENERIC.finditer(line):
            if any(s <= m.start(1) < e for s, e in matched_spans):
                continue
            if entropy(m.group(1)) >= GENERIC_MIN_ENTROPY:
                findings.append(Finding("generic-secret", "High-entropy secret assignment",
                                        path, lineno, _snip(line, m.group(1))))
    return findings


def _snip(line: str, secret: str) -> str:
    return line.strip().replace(secret, redact(secret))[:160]


def load_ignore(root: str, ignore_file: Optional[str] = None) -> List[str]:
    path = ignore_file or os.path.join(root, ".leakignore")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]


def is_ignored(rel: str, patterns: List[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    base = rel.rsplit("/", 1)[-1]
    for p in patterns:
        p = p.rstrip("/") if p.endswith("/") else p
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(base, p) or rel.startswith(p + "/"):
            return True
    return False


def _is_binary(data: bytes) -> bool:
    return b"\0" in data[:2048]


def iter_files(root: str, patterns: List[str]) -> Iterator[str]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if not is_ignored(os.path.relpath(full, root), patterns):
                yield full


def scan_file(full: str, display: str) -> List[Finding]:
    try:
        if os.path.getsize(full) > MAX_FILE_BYTES:
            return []
        with open(full, "rb") as fh:
            data = fh.read()
    except OSError:
        return []
    if _is_binary(data):
        return []
    return scan_text(data.decode("utf-8", errors="replace"), display)


def scan_path(root: str, ignore_file: Optional[str] = None) -> List[Finding]:
    patterns = load_ignore(root if os.path.isdir(root) else os.path.dirname(root) or ".", ignore_file)
    if os.path.isfile(root):
        return scan_file(root, root)
    out: List[Finding] = []
    for full in iter_files(root, patterns):
        out.extend(scan_file(full, os.path.relpath(full, root).replace(os.sep, "/")))
    return out


def scan_staged(repo: str, ignore_file: Optional[str] = None) -> List[Finding]:
    """Scan the git index (what is about to be committed)."""
    patterns = load_ignore(repo, ignore_file)
    names = subprocess.run(
        ["git", "-C", repo, "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"],
        capture_output=True, check=True).stdout.decode("utf-8", "replace").split("\0")
    out: List[Finding] = []
    for name in filter(None, names):
        if is_ignored(name, patterns):
            continue
        blob = subprocess.run(["git", "-C", repo, "show", ":" + name],
                              capture_output=True).stdout
        if len(blob) > MAX_FILE_BYTES or _is_binary(blob):
            continue
        out.extend(scan_text(blob.decode("utf-8", "replace"), name))
    return out