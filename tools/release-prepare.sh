#!/bin/sh
# Makes a pushed tag what a release is, so that tagging is all a release takes:
#
#	tools/release-prepare.sh <tag>
#
# The tag is the version, v and the version, such as v0.36.0, or v0.36.0-rc.1 for a prerelease,
# on a commit of dev. Then:
#
# - Cargo.toml's version, and Cargo.lock with it, are set to the tag's, in a commit of their own on
#   top of the tagged one, which goes to dev too;
# - a release, not a prerelease, is merged into main, where the releases are;
# - when either made a new commit, the tag is moved onto it, and the release is started again on
#   it. GitHub starts no workflow for what its own token pushes, so this starts them: the release
#   and, for main, the site.
#
# A tag already on a commit of main with its version, as one made by hand, is left as it is.
# Prints ready=true when the tag is released as it is, and ready=false when it was moved.
set -eu
cd "$(dirname "$0")/.."
# The output is the line ready=..., for the job: everything else goes to the log.
exec 3>&1 1>&2
tag=$1
version=${tag#v}

case $tag in
v[0-9]*.[0-9]*.[0-9]*) ;;
*)
	echo "::error::The tag $tag is no version: tag v and the version, such as v1.2.3, or v1.2.3-rc.1 for a prerelease." >&2
	exit 1
	;;
esac

tagged=$(git rev-parse "$tag^{commit}")
git fetch --quiet origin main dev
on_dev=false on_main=false
! git merge-base --is-ancestor "$tagged" origin/dev || on_dev=true
! git merge-base --is-ancestor "$tagged" origin/main || on_main=true
of_cargo() {
	sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml
}

git -c advice.detachedHead=false checkout --quiet "$tagged"
if [ "$(of_cargo)" = "$version" ] && [ "$on_main" = true ]; then
	echo "ready=true" >&3
	exit 0
fi
if [ "$on_dev" = false ]; then
	echo "::error::The tag $tag is on a commit that is not on dev: tag a commit of dev." >&2
	exit 1
fi

git config user.name 'github-actions[bot]'
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
commit=$tagged

if [ "$(of_cargo)" != "$version" ]; then
	sed -i.bak "/^\[workspace.package\]/,/^\[/s/^version = \".*\"\$/version = \"$version\"/" Cargo.toml
	rm Cargo.toml.bak
	cargo update --workspace --quiet
	git commit --quiet -am "$version"
	commit=$(git rev-parse HEAD)
	# On dev too, after whatever came since the tagged commit.
	git checkout --quiet -B dev origin/dev
	git merge --quiet --no-edit -m "Merge $version" "$commit"
	git push --quiet origin dev
fi

case $version in
*-*) ;;
*)
	git checkout --quiet -B main origin/main
	git merge --quiet --no-edit -m "Merge branch 'dev'" "$commit"
	git push --quiet origin main
	commit=$(git rev-parse HEAD)
	gh workflow run site.yaml --ref main
	;;
esac

# A prerelease already of its version is released as it is.
if [ "$commit" = "$tagged" ]; then
	echo "ready=true" >&3
	exit 0
fi
git tag --force --annotate --message "$tag" "$tag" "$commit"
git push --quiet --force origin "refs/tags/$tag"
gh workflow run release.yaml --ref "$tag"
echo "::notice::The tag $tag is moved to $commit, and the release starts again on it."
echo "ready=false" >&3
