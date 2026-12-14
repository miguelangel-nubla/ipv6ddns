#!/bin/sh
# The release pull request's change: the next version, by the conventional commits since the
# last release, set in Cargo.toml and Cargo.lock, and its section at the top of CHANGELOG.md.
# It prints the version, or nothing when no commit since the last release is one to release
# (docs, tests, CI and chores alone). It needs git-cliff and jq; release-pr.yaml runs it.
#
#	tools/release-pr.sh
#	GIT_CLIFF="docker run --rm -v $PWD:/app -w /app orhunp/git-cliff" tools/release-pr.sh
set -eu
cd "$(dirname "$0")/.."
cliff=${GIT_CLIFF:-git-cliff}

# shellcheck disable=SC2086 # The command may be words, as the Docker one.
count=$($cliff --unreleased --context 2>/dev/null | jq '[.[].commits[]] | length')
[ "$count" -gt 0 ] || exit 0

# shellcheck disable=SC2086
version=$($cliff --bumped-version 2>/dev/null)
version=${version#v}
tools/set-version.sh "$version" >/dev/null

# The new section goes before the last release's, under the header.
# shellcheck disable=SC2086
SECTION=$($cliff --unreleased --tag "v$version" --strip all 2>/dev/null) awk '
	!done && /^## / { print ENVIRON["SECTION"]; print ""; done = 1 }
	{ print }
	END { if (!done) { print ""; print ENVIRON["SECTION"] } }
' CHANGELOG.md >CHANGELOG.md.new
mv CHANGELOG.md.new CHANGELOG.md

echo "$version"
