#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
CHECK_LEGACY=0
ARGS=()
for a in "$@"; do
    case "$a" in
        --dry-run) DRY_RUN=1 ;;
        --check-legacy) CHECK_LEGACY=1 ;;
        *) ARGS+=("$a") ;;
    esac
done

if [ "$CHECK_LEGACY" = 1 ] && [ ${#ARGS[@]} -eq 0 ]; then
    VERSION=""
elif [ ${#ARGS[@]} -gt 1 ]; then
    echo "Usage: $0 [--dry-run] [version]  (e.g. $0 0.2.0; without a version, minor or patch is detected)" >&2
    echo "       $0 --check-legacy [version]  only check that no legacy cleanup code changed since the last release" >&2
    exit 1
else
    VERSION="${ARGS[0]:-}"
fi

# The clouduler binary's version is the reported backend version (see
# crates/cl-config/src/version.rs). It is bumped in every release, and its
# version line is part of the backend source hash, so the release workflow
# always rebuilds the binaries. Likewise ui/package.json is bumped only when
# the ui source hash changed and the ui zip is reused otherwise. See
# scripts/release-manifest.sh.
VERSIONED_BY_HASH_CRATES=(clouduler)

AUTO_VERSION=0
if [ "$CHECK_LEGACY" = 0 ] && [ -z "$VERSION" ]; then AUTO_VERSION=1; fi

if [ -n "$VERSION" ] && [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "error: version must look like x.y.z (e.g. 0.2.0)" >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

# --check-legacy: only the legacy cleanup guard check, no release. Without a
# version it is checked as for a new minor/major; with one, a patch version has
# nothing to check.
if [ "$CHECK_LEGACY" = 1 ]; then
    LAST_TAG="$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)"
    [ -n "$LAST_TAG" ] || { echo "error: no previous v[0-9]* tag found" >&2; exit 1; }
    if [ -n "$VERSION" ]; then
        IFS=. read -r LM Ln _ <<< "${LAST_TAG#v}"
        IFS=. read -r NM Nn _ <<< "${VERSION%%-*}"
        if [ "$LM" = "$NM" ] && [ "$Ln" = "$Nn" ]; then
            echo "v${VERSION} is a patch release over $LAST_TAG: nothing to check."
            exit 0
        fi
    fi
    if ! python3 -I scripts/check-legacy-cleanup.py "$LAST_TAG"; then
        echo "Legacy cleanup code changed since $LAST_TAG; a new minor/major release would be refused." >&2
        exit 1
    fi
    echo "No legacy cleanup code changed since $LAST_TAG."
    exit 0
fi

# The api schema (api-shapes fixture and generated ts bindings) may only change
# between minor or major releases.
SCHEMA_FILES=(ui/src/api/__fixtures__/api-shapes.json ui/src/api/generated)

LAST_TAG="$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)"
if [ -z "$LAST_TAG" ]; then
    echo "error: no previous v[0-9]* tag found" >&2
    exit 1
fi

# Without a version: minor when the committed api schema differs from the last
# tag (the embedded version lines ignored), patch otherwise.
if [ "$AUTO_VERSION" = 1 ]; then
    IFS=. read -r AM An Ap <<< "${LAST_TAG#v}"
    Ap="${Ap%%-*}"
    if [ -n "$(git diff --stat -I'"version":' "$LAST_TAG" HEAD -- "${SCHEMA_FILES[@]}")" ]; then
        VERSION="${AM}.$((An + 1)).0"
        echo "api schema changed since $LAST_TAG: minor release v${VERSION}"
    else
        VERSION="${AM}.${An}.$((Ap + 1))"
        echo "api schema unchanged since $LAST_TAG: patch release v${VERSION}"
    fi
fi

# True when the working tree only holds tracked version-line edits in the files
# this script bumps (a previous aborted run, or a manual bump).
version_only_dirty() {
    local line st path other
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        st="${line:0:2}"; path="${line:3}"
        case "$st" in " M"|"M "|"MM") ;; *) return 1 ;; esac
        case "$path" in
            Cargo.toml|Cargo.lock|crates/*/Cargo.toml|ui/package.json|ui/package-lock.json) ;;
            *) return 1 ;;
        esac
    done <<< "$(git status --porcelain)"
    other="$(git diff -U0 HEAD | grep -E '^[+-]' | grep -vE '^(\+\+\+|---)' | grep -vE '^[+-][[:space:]]*("version": "|version *= ")' || true)"
    [ -z "$other" ]
}

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [ "$BRANCH" != "master" ]; then
    if [ "$DRY_RUN" = 1 ]; then
        echo "warning: not on master (on '$BRANCH'); a real release would refuse to run" >&2
    else
        echo "error: releases must be cut from master (on '$BRANCH')" >&2
        exit 1
    fi
fi

if [ -n "$(git status --porcelain)" ] && ! version_only_dirty; then
    if [ "$DRY_RUN" = 1 ]; then
        echo "warning: working tree is not clean (a real release would refuse to run)" >&2
    else
        echo "error: working tree is not clean, commit or stash your changes first" >&2
        exit 1
    fi
fi

if git rev-parse "v${VERSION}" >/dev/null 2>&1; then
    echo "error: tag v${VERSION} already exists" >&2
    exit 1
fi

CHANGED_FILES="$(git diff --name-only "$LAST_TAG" HEAD)"

in_array() { local x="$1"; shift; for y in "$@"; do [ "$x" = "$y" ] && return 0; done; return 1; }
crate_version() { awk '/^\[/{p=($0=="[package]")} p && /^version *= *"/{gsub(/^version *= *"|".*$/,""); print; exit}' "crates/$1/Cargo.toml"; }
# True when every added/removed line of crates/$1/Cargo.toml is a version line
# (a workspace-inheritance switch or a plain version bump), so the file is noise.
version_only_cargo() {
    local other
    other="$(git diff -U0 "$LAST_TAG" HEAD -- "crates/$1/Cargo.toml" | grep -E '^[+-]' | grep -vE '^(\+\+\+|---)' | grep -vE '^[+-]version(\.workspace)? *= .' || true)"
    [ -z "$other" ]
}
# A crate changed when any file under crates/$1/ changed, except a version-only Cargo.toml.
crate_changed() {
    local c="$1" files
    files="$(grep "^crates/$c/" <<< "$CHANGED_FILES" || true)"
    if grep -qx "crates/$c/Cargo.toml" <<< "$files" && version_only_cargo "$c"; then
        files="$(grep -vx "crates/$c/Cargo.toml" <<< "$files" || true)"
    fi
    [ -n "$files" ]
}

LAST_VER="${LAST_TAG#v}"
IFS=. read -r LAST_MAJOR LAST_MINOR _ <<< "${LAST_VER%%-*}"
IFS=. read -r NEW_MAJOR NEW_MINOR _ <<< "${VERSION%%-*}"
PATCH_RELEASE=0
if [ "$LAST_MAJOR" = "$NEW_MAJOR" ] && [ "$LAST_MINOR" = "$NEW_MINOR" ]; then PATCH_RELEASE=1; fi

# A cleanup of old state only protects clusters that ran it in the last patch of
# the previous minor (see crates/cl-config/src/legacy.rs). A new minor or major
# must not add or change code inside the guards since that release.
if [ "$PATCH_RELEASE" = 0 ]; then
    if ! LEGACY_OUT="$(python3 -I scripts/check-legacy-cleanup.py "$LAST_TAG" 2>&1)"; then
        echo "error: v${VERSION} is a new minor/major over $LAST_TAG but legacy cleanup code changed since it." >&2
        echo "$LEGACY_OUT" >&2
        echo "Release those changes in a patch of $LAST_TAG's minor first, then cut the new minor." >&2
        if [ "$DRY_RUN" = 1 ]; then
            echo "warning: a real release would refuse to run" >&2
        else
            exit 1
        fi
    fi
fi

# Source hashes of the last release and of HEAD (version lines ignored).
BACKEND_CHANGED=0
UI_CHANGED=0
if [ "$(scripts/release-manifest.sh source-hash backend "$LAST_TAG")" != "$(scripts/release-manifest.sh source-hash backend HEAD)" ]; then
    BACKEND_CHANGED=1
fi
if [ "$(scripts/release-manifest.sh source-hash ui "$LAST_TAG")" != "$(scripts/release-manifest.sh source-hash ui HEAD)" ]; then
    UI_CHANGED=1
fi

BUMP=()
KEEP=()
for dir in crates/*/; do
    c="$(basename "$dir")"
    if in_array "$c" "${VERSIONED_BY_HASH_CRATES[@]}"; then
        BUMP+=("$c")
    elif crate_changed "$c"; then
        BUMP+=("$c")
    else
        KEEP+=("$c")
    fi
done

UI_OLD="$(sed -n -E 's/^[[:space:]]*"version": "([^"]*)".*/\1/p' ui/package.json | head -n1)"

echo "Last release tag: $LAST_TAG"
echo "Release version:  ${VERSION} (workspace)"
echo "Bumped:"
for c in "${BUMP[@]}"; do echo "  $c: $(crate_version "$c") -> ${VERSION}"; done
if [ "$UI_CHANGED" = 1 ]; then echo "  ui: ${UI_OLD} -> ${VERSION}"; fi
echo "Kept:"
for c in "${KEEP[@]}"; do echo "  $c: $(crate_version "$c")"; done
if [ "$UI_CHANGED" = 0 ]; then echo "  ui: ${UI_OLD}"; fi
echo "Backend changed: $([ "$BACKEND_CHANGED" = 1 ] && echo "yes" || echo "no (version bump only)"), new binaries are always built"
echo "Ui changed:      $([ "$UI_CHANGED" = 1 ] && echo "yes, new ui zip" || echo "no, the release reuses the previous ui zip")"

# The release message: the commits since the last release. It is the tag annotation, which the
# release workflow publishes as the release body (and the update pages show).
CHANGELOG="$(scripts/changelog.sh "$LAST_TAG" HEAD)"
echo "Changelog:"
if [ -n "$CHANGELOG" ]; then sed 's/^/  /' <<< "$CHANGELOG"; else echo "  (no commits)"; fi

if [ "$DRY_RUN" = 1 ]; then
    echo "Dry run: nothing modified."
    exit 0
fi

read -r -p "Release v${VERSION} and push to origin? [Y/n] " CONFIRM
case "$CONFIRM" in
    y|Y|yes|YES) ;;
    n|N|no|NO|No) echo "Aborted." >&2; exit 1 ;;
    *) ;;
esac

# Regenerate the schema files, and in a patch release abort if they differ from
# what is committed.

# Bump first: the api-shapes fixture embeds the reported version, so it must be
# regenerated against the new version or CI sees it as stale.
echo "Bumping version to ${VERSION}..."

sed -i -E "/^\[workspace.package\]/,/^\[/ s/^version = \".*\"/version = \"${VERSION}\"/" Cargo.toml
for c in "${BUMP[@]}"; do
    sed -i -E "/^\[package\]/,/^\[/ s/^version = \".*\"/version = \"${VERSION}\"/" "crates/$c/Cargo.toml"
done
# ui/package.json follows the release version only when the ui changed.
if [ "$UI_CHANGED" = 1 ]; then
    sed -i -E "0,/\"version\": \"[^\"]*\"/s//\"version\": \"${VERSION}\"/" ui/package.json
fi

echo "Regenerating api-shapes fixture..."
UPDATE_API_FIXTURES=1 cargo test -p cl-api api_shapes
# The regenerating run returns before comparing, so run it again without the
# flag: the written fixture must pass before it is committed, tagged and pushed.
echo "Checking the api-shapes fixture..."
cargo test -p cl-api api_shapes

echo "Regenerating typescript bindings..."
scripts/gen-ts-bindings.sh

# The fixture embeds the version, so those lines always change and are ignored.
schema_diff() {
    git diff --stat -I'"version":' -- "${SCHEMA_FILES[@]}"
    git ls-files --others --exclude-standard -- "${SCHEMA_FILES[@]}"
}
if [ "$PATCH_RELEASE" = 1 ] && [ -n "$(schema_diff)" ]; then
    echo "error: the api schema changed, which is only allowed in a minor or major release (v${VERSION} is a patch release over $LAST_TAG):" >&2
    schema_diff >&2
    echo "Restoring the modified files; pick a new minor/major version or revert the schema change." >&2
    git checkout -- "${SCHEMA_FILES[@]}" Cargo.toml crates/*/Cargo.toml ui/package.json Cargo.lock
    exit 1
fi

if [ -f Cargo.lock ]; then
    cargo update --workspace --offline >/dev/null 2>&1 || cargo update --workspace
fi

if command -v npm >/dev/null 2>&1 && [ -f ui/package-lock.json ]; then
    (cd ui && npm install --package-lock-only --silent)
fi

git add Cargo.toml crates/*/Cargo.toml ui/package.json Cargo.lock ui/package-lock.json ui/src/api/__fixtures__/api-shapes.json ui/src/api/generated

git commit -m "release: v${VERSION}"
git tag -a "v${VERSION}" -m "v${VERSION}" -m "$CHANGELOG"

git push origin HEAD
git push origin "v${VERSION}"

echo "Released v${VERSION}"
