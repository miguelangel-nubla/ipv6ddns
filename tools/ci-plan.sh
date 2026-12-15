#!/bin/sh
# What CI runs besides its quick jobs, decided by the files that changed, as job output lines:
#
#	tools/ci-plan.sh <full: true or false> [commit before]
#
#	full       whether all of it runs
#	targets    the targets to build whole, as a JSON list: all, the packages', or none
#	package    whether the Nix package is built
#	nix        whether the flake is built and its machines run
#	addon      whether Home Assistant's app is linted
#	macos      whether discovery's live test runs on macOS
#
# Without a known previous commit, as for a new branch, everything counts as changed.
set -eu
cd "$(dirname "$0")/.."
full=$1 before=${2:-}

if [ "$full" = true ] || ! changed=$(git diff --name-only "$before...HEAD" 2>/dev/null); then
	changed=
	every=true
else
	every=false
fi
# touched <pattern>: whether a changed file matches it.
touched() {
	if [ "$every" = true ] || printf '%s\n' "$changed" | grep -Eq "$1"; then echo true; else echo false; fi
}
ci='^\.github/workflows/ci\.yaml$|^tools/ci-'

list=
if [ "$full" = true ]; then
	list=$(tools/build.sh --list)
elif [ "$(touched "$ci|^packaging/|^tools/(build|release|package-test|qemu-check)\.sh$")" = true ]; then
	list=$(tools/build.sh --list packages)
fi
targets=
for target in $list; do
	targets="$targets${targets:+,}\"$target\""
done

echo "full=$full"
echo "targets=[$targets]"
echo "package=$(touched "$ci|^Cargo\.lock$|^flake\.|^nix/|^packaging/|^rust-toolchain\.toml$|^tools/nix-test\.sh$")"
echo "nix=$(touched "$ci|^flake\.|^nix/|^packaging/|^rust-toolchain\.toml$|^tools/nix-test\.sh$")"
echo "addon=$(touched "$ci|^homeassistant/")"
echo "macos=$(touched "$ci|^crates/discovery/|^Cargo\.lock$|^rust-toolchain\.toml$|^tools/live-test-macos\.sh$")"
