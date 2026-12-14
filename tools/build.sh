#!/bin/sh
# Builds the binaries of a release, each target whole, with cargo-zigbuild, from this one
# machine: binaries/<target>/ipv6ddns, which tools/release.sh packages.
#
#   tools/build.sh [target ...]       every target of the release, without one
#   tools/build.sh --list [packages]  only says the targets: all, or those that have packages
#
# It runs in the cargo-zigbuild image, ghcr.io/rust-cross/cargo-zigbuild, as CI and releases do:
# zig, cargo-zigbuild, and the macOS SDK, whose frameworks the macOS binaries link. rustup adds
# the standard library of each target.
set -eu
cd "$(dirname "$0")/.."

# The release targets, as ARCHITECTURE.md lists them.
targets="
x86_64-unknown-linux-musl
i686-unknown-linux-musl
aarch64-unknown-linux-musl
armv5te-unknown-linux-musleabi
arm-unknown-linux-musleabihf
armv7-unknown-linux-musleabihf
riscv64gc-unknown-linux-musl
powerpc64-unknown-linux-musl
powerpc64le-unknown-linux-musl
loongarch64-unknown-linux-musl
aarch64-apple-darwin
x86_64-apple-darwin
x86_64-pc-windows-gnu
i686-pc-windows-gnu
aarch64-pc-windows-gnullvm
x86_64-unknown-freebsd
i686-unknown-freebsd
x86_64-unknown-netbsd
"
# The targets tools/release.sh makes packages for.
packages="
x86_64-unknown-linux-musl
aarch64-unknown-linux-musl
arm-unknown-linux-musleabihf
armv7-unknown-linux-musleabihf
riscv64gc-unknown-linux-musl
"
if [ "${1:-}" = --list ]; then
	[ "${2:-}" != packages ] || targets=$packages
	printf '%s\n' "$targets" | sed '/^$/d'
	exit
fi
wanted=" $* "
target_dir=${CARGO_TARGET_DIR:-target}
printf '%s\n' "$targets" | while read -r rust; do
	[ -n "$rust" ] || continue
	if [ "$wanted" != "  " ] && ! printf '%s' "$wanted" | grep -q " $rust "; then
		continue
	fi
	echo "build: $rust" >&2
	rustup target add "$rust" >/dev/null
	# A failing build ends the subshell of the loop through set -e; the loop is the last command of
	# the pipeline, so the script ends with its status.
	cargo zigbuild --locked --release -p ipv6ddns --target "$rust"
	extension=
	case $rust in *windows*) extension=.exe ;; esac
	mkdir -p "binaries/$rust"
	cp "$target_dir/$rust/release/ipv6ddns$extension" "binaries/$rust/ipv6ddns$extension"
done
