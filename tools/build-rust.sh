#!/bin/sh
# The binaries of a release, each target's built whole by cargo-zigbuild from this one machine,
# and laid out as goreleaser takes them prebuilt: dist-rust/<goreleaser's target>/ipv6ddns.
#
#   tools/build-rust.sh [target ...]       every target of the release, without one
#
# It needs cargo-zigbuild and zig, as CI's job targets has them: or run it in their image,
# ghcr.io/rust-cross/cargo-zigbuild. Each target's standard library is added by rustup.
set -eu
cd "$(dirname "$0")/.."

# Each target of Rust, and goreleaser's name of it.
targets="
x86_64-unknown-linux-musl linux_amd64_v1
i686-unknown-linux-musl linux_386_sse2
aarch64-unknown-linux-musl linux_arm64_v8.0
armv5te-unknown-linux-musleabi linux_arm_5
arm-unknown-linux-musleabihf linux_arm_6
armv7-unknown-linux-musleabihf linux_arm_7
riscv64gc-unknown-linux-musl linux_riscv64_rva20u64
powerpc64-unknown-linux-musl linux_ppc64_power8
powerpc64le-unknown-linux-musl linux_ppc64le_power8
loongarch64-unknown-linux-musl linux_loong64
aarch64-apple-darwin darwin_arm64_v8.0
x86_64-apple-darwin darwin_amd64_v1
x86_64-pc-windows-gnu windows_amd64_v1
i686-pc-windows-gnu windows_386_sse2
aarch64-pc-windows-gnullvm windows_arm64_v8.0
x86_64-unknown-freebsd freebsd_amd64_v1
i686-unknown-freebsd freebsd_386_sse2
x86_64-unknown-netbsd netbsd_amd64_v1
"
wanted=" $* "
target_dir=${CARGO_TARGET_DIR:-target}
printf '%s\n' "$targets" | while read -r rust release; do
	[ -n "$rust" ] || continue
	if [ "$wanted" != "  " ] && ! printf '%s' "$wanted" | grep -q " $rust "; then
		continue
	fi
	echo "build-rust: $rust" >&2
	rustup target add "$rust" >/dev/null
	cargo zigbuild --locked --release -p ipv6ddns --target "$rust"
	extension=
	case $rust in *windows*) extension=.exe ;; esac
	mkdir -p "dist-rust/$release"
	cp "$target_dir/$rust/release/ipv6ddns$extension" "dist-rust/$release/ipv6ddns$extension"
done
