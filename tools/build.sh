#!/bin/sh
# The binaries of a release, each target's built whole by cargo-zigbuild from this one machine:
# binaries/<target>/ipv6ddns, which tools/release.sh packages.
#
#   tools/build.sh [target ...]       every target of the release, without one
#   tools/build.sh --list [packages]  only says the targets: all, or those that have packages
#
# It runs in cargo-zigbuild's image, ghcr.io/rust-cross/cargo-zigbuild, as CI and the release
# run it: zig, cargo-zigbuild, and macOS's SDK, whose frameworks macOS's binaries link. Each
# target's standard library is added by rustup.
set -eu
cd "$(dirname "$0")/.."

# REWRITE.md's release targets.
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
# Those tools/release.sh makes packages of.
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
	# A build that fails ends the loop's subshell by set -e; the loop is the pipeline's last
	# command, so the script ends with its status.
	cargo zigbuild --locked --release -p ipv6ddns --target "$rust"
	extension=
	case $rust in *windows*) extension=.exe ;; esac
	mkdir -p "binaries/$rust"
	cp "$target_dir/$rust/release/ipv6ddns$extension" "binaries/$rust/ipv6ddns$extension"
done
