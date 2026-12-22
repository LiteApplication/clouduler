#!/usr/bin/env bash
# Prints the newest release tag (v<x>.<y>.<z>) reachable from REF (default HEAD). Pre-release tags
# (v<version>-next-<sha>, pushed for every master build) are skipped: they sit on recent commits and
# would make the "last release" nearly HEAD.
set -euo pipefail
git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v*-next-*' "${1:-HEAD}" 2>/dev/null || true
