#!/bin/bash
# Used by the "Release" workflow. Tags the checked-out branch with the next version when it has
# commits the latest version tag does not, and writes tag=vX.Y.Z to $GITHUB_OUTPUT.
# The version lives only in the tags: a Swift package has no version file to keep in step.
# BUMP is patch (default), minor or major. DRY_RUN=1 prints the decision and changes nothing.
set -euo pipefail

say() { echo "$*" >&2; }

last="$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)"
if [ -n "$last" ] && [ "$(git rev-list --count "$last..HEAD")" = 0 ]; then
  say "No commits since $last. Nothing to release."
  exit 0
fi

if [ -z "${DRY_RUN:-}" ]; then
  sha="$(git rev-parse HEAD)"
  passed="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/build.yml/runs?head_sha=$sha&status=success" --jq '.total_count')"
  if [ "$passed" = 0 ]; then
    say "The Build workflow has not passed for $sha. Not releasing."
    exit 0
  fi
fi

if [ -z "$last" ]; then
  new="0.1.0"
else
  IFS=. read -r major minor patch <<<"${last#v}"
  case "${BUMP:-patch}" in
    major) new="$((major + 1)).0.0" ;;
    minor) new="$major.$((minor + 1)).0" ;;
    patch) new="$major.$minor.$((patch + 1))" ;;
    *) say "Unknown BUMP: $BUMP"; exit 1 ;;
  esac
fi

if git rev-parse -q --verify "refs/tags/v$new" >/dev/null; then
  say "Tag v$new already exists but is not the latest tag on this branch."
  exit 1
fi

say "Releasing v$new (${last:-no earlier tag} has $(git rev-list --count ${last:+$last..}HEAD) newer commits)."
[ -z "${DRY_RUN:-}" ] || exit 0

git tag "v$new"
git push origin "v$new"
echo "tag=v$new" >> "$GITHUB_OUTPUT"
