#!/bin/sh
# A release's notes: its section of CHANGELOG.md, without the heading, as the release pull
# request wrote it and any edit made to it there.
#
#	tools/release-notes.sh 0.36.0
set -eu
cd "$(dirname "$0")/.."
version=${1:?usage: tools/release-notes.sh <version>}

notes=$(awk -v heading="## [$version]" '
	index($0, heading) == 1 { found = 1; next }
	found && /^## / { exit }
	found { print }
' CHANGELOG.md)
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	echo "release-notes: CHANGELOG.md has no section for $version" >&2
	exit 1
fi
printf '%s\n' "$notes" | sed '/./,$!d'
