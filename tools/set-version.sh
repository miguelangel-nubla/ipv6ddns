#!/bin/sh
# Sets the version of the workspace: in Cargo.toml's [workspace.package], which every crate
# inherits, and in Cargo.lock for the workspace's own crates, so that --locked builds accept it.
# It needs no network, unlike cargo update.
#
#	tools/set-version.sh 0.36.0
#	tools/set-version.sh 0.36.0-rc.1
set -eu
cd "$(dirname "$0")/.."

version=${1:?usage: tools/set-version.sh <version>}
case $version in
v*) echo "set-version: give the version without the v: ${version#v}" >&2 && exit 2 ;;
esac

sed -i.bak "/^\[workspace.package\]/,/^\[/s/^version = \".*\"/version = \"$version\"/" Cargo.toml
rm Cargo.toml.bak

# The workspace's crates are the packages of Cargo.lock with no source line.
members=$(sed -n 's/^name = "\(.*\)"$/\1/p' crates/*/Cargo.toml | tr '\n' ' ')
awk -v version="$version" -v members=" $members" '
	function flush(   i) {
		if (n == 0) return
		if (!local || index(members, " " name " ") == 0) versionline = 0
		for (i = 1; i <= n; i++) print (i == versionline ? "version = \"" version "\"" : block[i])
		n = 0
	}
	/^\[\[package\]\]$/ { flush(); local = 1; name = ""; versionline = 0 }
	{ block[++n] = $0 }
	/^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
	/^version = "/ { versionline = n }
	/^source = / { local = 0 }
	END { flush() }
' Cargo.lock >Cargo.lock.new
mv Cargo.lock.new Cargo.lock

echo "set-version: $version"
