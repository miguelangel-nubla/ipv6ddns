#!/bin/sh
# What CI runs beside its quick jobs, as lines of a job's outputs, by the files that changed:
#
#	tools/ci-plan.sh <full: true or false> [commit before]
#
#	full       whether all of it runs
#	targets    the targets to build whole, as a JSON list: all, the packages', or none
#	hash       whether the crates' hash for Nix is checked
#	nix        whether the flake is built and its machines run
#	addon      whether Home Assistant's app is linted
#
# Without a commit before that is known, as for a new branch, everything counts as changed.
set -eu
cd "$(dirname "$0")/.."
full=$1 before=${2:-}

if [ "$full" = true ] || ! changed=$(git diff --name-only "$before...HEAD" 2>/dev/null); then
	changed=
	every=true
else
	every=false
	# The crates' hash alone, which follows each change of Cargo.lock, is no change of the package.
	if [ -z "$(git diff -I '^  cargoHash = ' "$before...HEAD" -- nix/package.nix)" ]; then
		changed=$(printf '%s\n' "$changed" | sed '/^nix\/package\.nix$/d')
	fi
fi
# touched <pattern>: whether a file that changed is of it.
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
echo "hash=$(touched "$ci|^Cargo\.lock$|^flake\.|^nix/|^packaging/|^rust-toolchain\.toml$|^tools/nix-test\.sh$")"
echo "nix=$(touched "$ci|^flake\.|^nix/|^packaging/|^rust-toolchain\.toml$|^tools/nix-test\.sh$")"
echo "addon=$(touched "$ci|^homeassistant/")"
