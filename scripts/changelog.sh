#!/usr/bin/env bash
# Prints the changelog of the commits in FROM..TO (default TO: HEAD) as markdown, one line per
# commit subject, without the release commits ("release: vX"). Subjects starting with Add or Fix
# are grouped under "Added" and "Fixed", every other subject under "Changed"; empty groups are
# left out. Used by release.sh for the release message, which the update pages show.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "Usage: $0 FROM [TO]" >&2
    exit 1
fi
FROM="$1"
TO="${2:-HEAD}"

SUBJECTS="$(git log --no-merges --format=%s "$FROM..$TO" | grep -vE '^release: v' || true)"

group() { # title, extended regex matching the subjects that belong to it
    local lines
    lines="$(grep -E "$2" <<< "$SUBJECTS" || true)"
    if [ "$1" = Changed ]; then lines="$(grep -vE "$ADD|$FIX" <<< "$SUBJECTS" || true)"; fi
    [ -n "$lines" ] || return 0
    printf '### %s\n\n' "$1"
    sed 's/^/- /' <<< "$lines"
    printf '\n'
}

ADD='^Add(s|ed)?( |$)'
FIX='^Fix(es|ed)?( |$)'
group Added "$ADD"
group Fixed "$FIX"
group Changed '^'
