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

# The last release tag skips pre-release (-next-) tags, even when one sits on HEAD, so the
# changelog of a release covers everything since the previous real release.
LAST="$(cd "$DIR" && "$(dirname "$SCRIPT")/last-release-tag.sh")"
[ "$LAST" = v0.2.0 ] || { echo "expected v0.2.0, got $LAST" >&2; exit 1; }
commit "Add after release"
git tag -a -m t v0.3.0-next-abc1234
LAST="$("$(dirname "$SCRIPT")/last-release-tag.sh")"
[ "$LAST" = v0.2.0 ] || { echo "pre-release tag picked as last release: $LAST" >&2; exit 1; }
[ "$("$SCRIPT" "$LAST" HEAD)" = "$(printf '### Added\n\n- Add after release')" ] || { echo "changelog missed commits since $LAST" >&2; exit 1; }

# The release message is the second -m paragraph; the workflow reads it as %(contents:body),
# which must not include a signature block.
git tag -a v0.4.0 -m "v0.4.0" -m "$("$SCRIPT" "$LAST" HEAD)"
BODY="$(git tag -l --format='%(contents:body)' v0.4.0)"
grep -q 'Add after release' <<< "$BODY" || { echo "tag body lacks the changelog: $BODY" >&2; exit 1; }
! grep -q 'BEGIN PGP' <<< "$BODY" || { echo "tag body includes a signature" >&2; exit 1; }
echo "changelog ok"
