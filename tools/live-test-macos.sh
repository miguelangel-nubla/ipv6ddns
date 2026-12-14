#!/bin/sh
# The live tests on macOS, against the real kernel: on a pair of fake Ethernet interfaces that
# the tests create and remove, with a host the tests play themselves.
#
#   tools/live-test-macos.sh [arguments for the test binary, such as a test name]
#
# The tests need root, for the interfaces and the packet filter: they are built as the user
# running this, and run with sudo, which asks for the password.
set -eu
cd "$(dirname "$0")/.."

if [ "$(uname)" != Darwin ]; then
	echo "live-test-macos: this is not macOS: tools/live-test.sh runs the tests of Linux" >&2
	exit 1
fi

cargo clippy --locked -p discovery --all-targets --features live -- -D warnings
# Where the test binary is built: the last line cargo prints about it.
binary=$(cargo test --locked -p discovery --features live --test live_macos --no-run 2>&1 |
	sed -n 's/.*Executable .*(\(.*\))$/\1/p' | tail -n 1)
if [ -z "$binary" ] || [ ! -x "$binary" ]; then
	echo "live-test-macos: the test was not built: cargo test --features live --test live_macos --no-run says why" >&2
	exit 1
fi
exec sudo "$binary" --test-threads=1 "$@"
