#!/usr/bin/env bash
# Checks scripts/changelog.sh on a throwaway repository.
set -euo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/changelog.sh"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
cd "$DIR"
git init -q
git config user.email t@example.com
git config user.name t
commit() { git commit -q --allow-empty -m "$1"; }

commit "first"
git tag -a -m t v0.1.0
commit "Add a thing"
commit "Fix a bug"
commit "Update the docs"
commit "Added already"
commit "Fixture cleanup"
commit "release: v0.2.0"

OUT="$("$SCRIPT" v0.1.0)"
EXPECTED='### Added

- Added already
- Add a thing

### Fixed

- Fix a bug

### Changed

- Fixture cleanup
- Update the docs
'
if [ "$OUT" != "${EXPECTED%$'\n'}" ]; then
    echo "unexpected changelog:" >&2
    echo "$OUT" >&2
    exit 1
fi

# No commits since the tag: nothing at all.
git tag -a -m t v0.2.0
[ -z "$("$SCRIPT" v0.2.0)" ] || { echo "expected an empty changelog" >&2; exit 1; }
echo "changelog ok"
