#!/bin/sh
# The tap's update.sh, as it is from 0.32.0, for ipv6ddns: its formula installs the release's
# archives, and so each version has four URLs, each with its checksum, read from the release's
# checksums.txt.
#
#	./update.sh ipv6ddns v1.2.3
set -eu
cd "$(dirname "$0")"
name=$1 tag=$2
formula=Formula/$name.rb
version=${tag#v}
base="https://github.com/miguelangel-nubla/$name/releases/download/$tag"

sums=$(curl -fsSL "$base/checksums.txt")
tmp=$(mktemp)
cp "$formula" "$tmp"
sed -i.bak -E "s|^  version \".*\"\$|  version \"$version\"|" "$tmp"
for archive in Darwin_arm64 Darwin_x86_64 Linux_arm64 Linux_x86_64; do
	file=${name}_$archive.tar.gz
	sha=$(printf '%s\n' "$sums" | awk -v f="$file" '$2 == f {print $1}')
	[ -n "$sha" ] || {
		echo "update: $tag has no $file in its checksums.txt" >&2
		rm -f "$tmp" "$tmp.bak"
		exit 1
	}
	# The URL of the archive, and the checksum on the line after it.
	awk -v f="$file" -v url="$base/$file" -v sha="$sha" '
		index($0, "/" f "\"") { sub(/url ".*"/, "url \"" url "\""); print; next_sha = 1; next }
		next_sha && /sha256 "/ { sub(/sha256 ".*"/, "sha256 \"" sha "\""); next_sha = 0 }
		{ print }
	' "$tmp" >"$tmp.new"
	mv "$tmp.new" "$tmp"
done
cat "$tmp" >"$formula"
rm -f "$tmp" "$tmp.bak"
echo "update: $formula is of $tag"
