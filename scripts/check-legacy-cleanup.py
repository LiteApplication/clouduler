#!/usr/bin/env python3
"""Fail when the commits since a release add or modify code inside a
`legacy_cleanup!` block or a `legacy_active!` expression (see
crates/cl-config/src/legacy.rs).

A cleanup only protects a cluster that ran it in the last patch of the previous
minor. A new minor or major release must therefore not carry cleanup code that
was not already in the release it follows.

usage: check-legacy-cleanup.py <last-tag>   (compares <last-tag> with HEAD)
"""
import re
import subprocess
import sys

MACROS = ("legacy_cleanup!", "legacy_active!")
SKIP_FILES = {"crates/cl-config/src/legacy.rs"}


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def guard_ranges(text):
    """Inclusive 1-based (start, end) line ranges of every guard invocation."""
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
        ranges.append((text.count("\n", 0, m.start()) + 1, text.count("\n", 0, j) + 1))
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
    files = git("diff", "--name-only", "--diff-filter=AMR", tag, "HEAD", "--", "crates/*.rs").split()
    hits = []
    for path in files:
        if path in SKIP_FILES:
            continue
        ranges = guard_ranges(git("show", f"HEAD:{path}"))
        if not ranges:
            continue
        for a, b in changed_new_lines(tag, path):
            for s, e in ranges:
                if a <= e and b >= s:
                    hits.append(f"{path}:{max(a, s)}")
                    break
    if hits:
        print("legacy cleanup code was added or changed since " + tag + ":", file=sys.stderr)
        for h in sorted(set(hits)):
            print("  " + h, file=sys.stderr)
        sys.exit(1)


main()
