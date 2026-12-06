#!/bin/sh
# Runs each Linux binary of the release under QEMU's emulation of its processor: one that was
# built and stops at its start, on an instruction its processor lacks, fails here. Each is run
# on the oldest processor of its target: ARMv5 as an ARM926, ARMv6 as a Raspberry Pi Zero's.
# --version runs little: what it catches is a binary that can't start.
#
#   tools/qemu-check.sh      of the binaries tools/build.sh built; it needs QEMU's
#                                 emulation of programs, Debian's and Ubuntu's qemu-user
#
# A target binaries/ has none of is left out: CI builds only some for a change of the packages.
set -u
cd "$(dirname "$0")/.." || exit 1
failed=0
check() {
	target=$1
	shift
	binary=binaries/$target/ipv6ddns
	[ -f "$binary" ] || {
		echo "RESULT $target: not built"
		return
	}
	if output=$("$@" "$binary" --version 2>&1); then
		echo "RESULT $target: runs: $output"
	else
		echo "RESULT $target: does not run: $(echo "$output" | head -n 2 | tr '\n' ' ')"
		failed=1
	fi
}
check x86_64-unknown-linux-musl qemu-x86_64
check i686-unknown-linux-musl qemu-i386 -cpu pentium3
check aarch64-unknown-linux-musl qemu-aarch64 -cpu cortex-a53
check armv5te-unknown-linux-musleabi qemu-arm -cpu arm926
check arm-unknown-linux-musleabihf qemu-arm -cpu arm1176
check armv7-unknown-linux-musleabihf qemu-arm -cpu cortex-a7
check riscv64gc-unknown-linux-musl qemu-riscv64
check powerpc64-unknown-linux-musl qemu-ppc64 -cpu power8
check powerpc64le-unknown-linux-musl qemu-ppc64le -cpu power8
check loongarch64-unknown-linux-musl qemu-loongarch64
exit $failed
