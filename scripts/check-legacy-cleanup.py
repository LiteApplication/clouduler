#!/usr/bin/env python3
"""Fail when the commits since a release add or modify code inside a
`legacy_cleanup!` block or a `legacy_active!` expression that the next release
would not run (see crates/cl-config/src/legacy.rs).

A cluster moves to a new minor or major from the last patch of the previous one.
A new or changed guard is fine there when it runs through that release or later.
One that stops earlier is dead in it, so it must have shipped in a patch first.

usage: check-legacy-cleanup.py <last-tag> [version]   (compares <last-tag> with
HEAD; without a version, the minor after <last-tag> is assumed)
"""
import re
import subprocess
import sys

MACROS = ("legacy_cleanup!", "legacy_active!")
SKIP_FILES = {"crates/cl-config/src/legacy.rs"}


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def major_minor(version):
    m = re.match(r"v?(\d+)\.(\d+)", version)
    if not m:
        sys.exit(f"not a version: {version}")
    return int(m.group(1)), int(m.group(2))


def guard_ranges(text):
    """Inclusive 1-based (start, end) line ranges of every guard invocation,
    with the `(major, minor)` it runs through (None if not a literal)."""
    ranges = []
    for m in re.finditer(r"legacy_(?:cleanup|active)!", text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        prefix = text[line_start:m.start()].strip()
        if prefix.startswith("//") or prefix.endswith("macro_rules!"):
            continue
        i = m.end()
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text) or text[i] not in "({":
            continue
        depth, j = 0, i
        while j < len(text):
            c = text[j]
            if c == '"':
                j += 1
                while j < len(text) and text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
            elif text.startswith("//", j):
                j = text.find("\n", j)
                if j < 0:
                    break
            elif c in "({[":
                depth += 1
            elif c in ")}]":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        lit = re.match(r'[({]\s*(?:through\s*=\s*)?"(\d+\.\d+)', text[i:])
        through = major_minor(lit.group(1)) if lit else None
        ranges.append((text.count("\n", 0, m.start()) + 1, text.count("\n", 0, j) + 1, through))
    return ranges


def changed_new_lines(tag, path):
    """(first, last) new-side line spans of the hunks; a pure deletion is the
    pair of lines it falls between."""
    spans = []
    for line in git("diff", "-U0", tag, "HEAD", "--", path).splitlines():
        m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
        if m:
            start, count = int(m.group(1)), int(m.group(2) or 1)
            spans.append((start, start + count - 1) if count else (start, start + 1))
    return spans


def main():
    tag = sys.argv[1]
    if len(sys.argv) > 2:
        target = major_minor(sys.argv[2])
    else:
        major, minor = major_minor(tag)
        target = (major, minor + 1)
    files = git("diff", "--name-only", "--diff-filter=AMR", tag, "HEAD", "--", "crates/*.rs").split()
    hits = []
    for path in files:
        if path in SKIP_FILES:
            continue
        ranges = guard_ranges(git("show", f"HEAD:{path}"))
        if not ranges:
            continue
        for a, b in changed_new_lines(tag, path):
            for s, e, through in ranges:
                stale = through is None or through < target
                if stale and a <= e and b >= s:
                    hits.append(f"{path}:{max(a, s)}")
                    break
    if hits:
        print(f"legacy cleanup code ending before {target[0]}.{target[1]} was added or changed since {tag}:", file=sys.stderr)
        for h in sorted(set(hits)):
            print("  " + h, file=sys.stderr)
        sys.exit(1)


main()
