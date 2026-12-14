#!/bin/sh
# Puts the binaries from CI artifacts, one binary-<target> each, in binaries/<target>/, where
# tools/release.sh looks for them, and makes them executable, as artifacts keep no file mode.
#
#	tools/ci-binaries.sh <folder of the artifacts>
set -eu
from=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
for folder in "$from"/binary-*; do
	target=${folder##*/binary-}
	mkdir -p "binaries/$target"
	cp "$folder"/ipv6ddns* "binaries/$target/"
	chmod 755 "binaries/$target"/ipv6ddns*
done
