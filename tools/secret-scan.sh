#!/bin/sh
# Looks for secrets and real addresses with gitleaks, by .gitleaks.toml.
#
#	tools/secret-scan.sh                    the files of the last commit
#	tools/secret-scan.sh --staged           what is about to be committed
#	tools/secret-scan.sh <commit before>    each commit since, as one can hold what a later removes
#
# .githooks/pre-commit calls it with --staged, and CI with the commit before a push or under a
# pull request. Without that commit, as after a forced push, the files are looked through.
set -eu
cd "$(dirname "$0")/.."
before=${1:-}

if [ "$before" = --staged ]; then
	exec gitleaks git --staged --no-banner --redact --verbose .
fi
if [ -n "$before" ] && git rev-parse -q --verify "$before^{commit}" >/dev/null; then
	exec gitleaks git --log-opts="$before..HEAD" --no-banner --redact --verbose .
fi
# Only what is committed: the directory also has what is built, and a config.yaml of one's own.
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
git archive -o "$tree/files.tar" HEAD
mkdir "$tree/files"
tar -xf "$tree/files.tar" -C "$tree/files"
cd "$tree/files"
gitleaks dir --no-banner --redact --verbose .
