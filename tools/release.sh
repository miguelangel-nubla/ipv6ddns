#!/bin/sh
# Makes a release from the binaries tools/build.sh built in binaries/: what is published, in dist/.
#
#   tools/release.sh files          the archives, the packages and checksums.txt
#   tools/release.sh images [push]  the images, of the program and of Home Assistant's app:
#                                        built for each platform, and pushed with push
#
# The version is the one in Cargo.toml. With SNAPSHOT=1 it gets -snapshot appended, for a build
# that is not a release, which makes what it can from the binaries in binaries/: for the package
# test, only the Linux ones. It needs Docker: nfpm runs in its image, and the images are built by
# buildx, whose builder must support every platform, as QEMU emulation provides.
# The archives need GNU tar, as the tar of macOS refuses their options.
set -eu
cd "$(dirname "$0")/.."

NFPM_IMAGE=${NFPM_IMAGE:-goreleaser/nfpm:v2.49.0@sha256:9ea46a59c4d055ef7071b22f3520b53e8dad98e18043b2f881b53bd7ffec634e}
IMAGE=${IMAGE:-ghcr.io/miguelangel-nubla/ipv6ddns}

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
[ -n "$version" ] || {
	echo "release: Cargo.toml has no version of the workspace" >&2
	exit 1
}
[ -z "${SNAPSHOT:-}" ] || version=$version-snapshot

# Each target: the name of its archive, the architecture of its packages, and the platform of its
# image, or - where it has none. The package formats per target are those of earlier releases: no
# ARMv7 deb, as the ARMv6 deb serves it (Debian names both armhf); Arch packages for the
# processors that Arch Linux and Arch Linux ARM support.
targets="
x86_64-unknown-linux-musl Linux_x86_64 amd64:deb,rpm,apk,archlinux linux/amd64
i686-unknown-linux-musl Linux_i386 - linux/386
aarch64-unknown-linux-musl Linux_arm64 arm64:deb,rpm,apk,archlinux linux/arm64
armv5te-unknown-linux-musleabi Linux_armv5 - -
arm-unknown-linux-musleabihf Linux_armv6 arm6:deb,rpm,apk linux/arm/v6
armv7-unknown-linux-musleabihf Linux_armv7 arm7:rpm,apk,archlinux linux/arm/v7
riscv64gc-unknown-linux-musl Linux_riscv64 riscv64:deb,rpm,apk -
powerpc64-unknown-linux-musl Linux_ppc64 - -
powerpc64le-unknown-linux-musl Linux_ppc64le - -
loongarch64-unknown-linux-musl Linux_loong64 - -
aarch64-apple-darwin Darwin_arm64 - -
x86_64-apple-darwin Darwin_x86_64 - -
x86_64-pc-windows-gnu Windows_x86_64 - -
i686-pc-windows-gnu Windows_i386 - -
aarch64-pc-windows-gnullvm Windows_arm64 - -
x86_64-unknown-freebsd Freebsd_x86_64 - -
i686-unknown-freebsd Freebsd_i386 - -
x86_64-unknown-netbsd Netbsd_x86_64 - -
"

# binary <target>: the built binary of a target. For one not built: nothing in a snapshot, and
# the end of a release.
binary() {
	for file in "binaries/$1/ipv6ddns" "binaries/$1/ipv6ddns.exe"; do
		[ -f "$file" ] && {
			echo "$file"
			return
		}
	done
	[ -n "${SNAPSHOT:-}" ] && return
	echo "release: binaries has no binary of $1: build it with tools/build.sh" >&2
	exit 1
}

files() {
	# The archive options (--sort, --owner, --mtime) are GNU tar ones, which macOS tar refuses.
	if ! tar --version 2>/dev/null | grep -q 'GNU tar'; then
		echo "release: it needs GNU tar (on macOS: brew install gnu-tar, and gnubin first in PATH)" >&2
		exit 1
	fi
	rm -rf dist
	mkdir -p dist
	gzip -9nc packaging/ipv6ddns.1 >packaging/ipv6ddns.1.gz
	# What each archive holds besides the binary, at the same paths as here.
	extra="LICENSE.txt README.md CONTRIBUTING.md packaging/example.config.yaml packaging/ipv6ddns.1 docs"
	printf '%s\n' "$targets" | while read -r target archive packages _; do
		[ -n "$target" ] || continue
		# If binary exits 1, that is the status of this assignment, so set -e ends the subshell
		# of the loop; the loop is the last command of the pipeline, so its status is the status
		# of the pipeline, and files stops.
		file=$(binary "$target")
		[ -n "$file" ] || continue
		stage=$(mktemp -d)
		cp "$file" "$stage/"
		# shellcheck disable=SC2086 # The files are several arguments.
		# Through a file, not a pipe, whose status would be that of the last tar only.
		tar -cf "$stage.extra.tar" $extra
		tar -xf "$stage.extra.tar" -C "$stage"
		rm "$stage.extra.tar"
		case $archive in
		Windows_*) (cd "$stage" && zip -qr -X "$OLDPWD/dist/ipv6ddns_$archive.zip" .) ;;
		# The same bytes from the same files, whoever builds them: fixed owner, times and order.
		# Through a file, so that a failing tar is an error and not an empty archive.
		*)
			tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$stage" -cf "$stage.tar" .
			gzip -9n <"$stage.tar" >"dist/ipv6ddns_$archive.tar.gz"
			rm "$stage.tar"
			;;
		esac
		rm -rf "$stage"
		[ "$packages" = - ] && continue
		arch=${packages%%:*}
		for format in $(echo "${packages#*:}" | tr ',' ' '); do
			case $format in
			archlinux) extension=pkg.tar.zst ;;
			*) extension=$format ;;
			esac
			name=$arch
			case $arch in arm6) name=armv6 ;; arm7) name=armv7 ;; esac
			# nfpm takes no variables in file paths, so the configuration is written with them
			# filled in.
			sed -e "s|\${ARCH}|$arch|" -e "s|\${VERSION}|$version|" -e "s|\${BINARY}|$file|" packaging/nfpm.yaml >dist/nfpm.yaml
			docker run --rm -v "$PWD":/src -w /src "$NFPM_IMAGE" \
				package --config dist/nfpm.yaml --packager "$format" --target "dist/ipv6ddns_${version}_linux_$name.$extension" >/dev/null
		done
	done
	rm -f dist/nfpm.yaml
	(cd dist && sha256sum ipv6ddns_* >checksums.txt)
	echo "release: dist/ has the archives and the packages of $version, with checksums.txt"
}

images() {
	push=${1:-}
	context=$(mktemp -d)
	platforms=
	for line in $(printf '%s\n' "$targets" | awk 'NF && $4 != "-" {print $1 "=" $4}'); do
		target=${line%%=*}
		platform=${line#*=}
		file=$(binary "$target")
		[ -n "$file" ] || continue
		mkdir -p "$context/$platform"
		cp "$file" "$context/$platform/ipv6ddns"
		platforms=${platforms:+$platforms,}$platform
	done
	mkdir -p "$context/homeassistant"
	cp homeassistant/starter.config.yaml "$context/homeassistant/"
	# The tags releases have always had: a prerelease, such as 1.0.0-rc.1, gets only its own.
	tags="--tag $IMAGE:v$version --tag $IMAGE:$version"
	app_tags="--tag $IMAGE-addon:$version"
	case $version in
	*-*) ;;
	*)
		major=${version%%.*}
		minor=${version#*.}
		minor=${minor%%.*}
		tags="$tags --tag $IMAGE:v$major --tag $IMAGE:v$major.$minor --tag $IMAGE:latest"
		app_tags="$app_tags --tag $IMAGE-addon:latest"
		;;
	esac
	output=--load
	[ "$push" = push ] && output=--push
	labels="--label org.opencontainers.image.version=$version --label org.opencontainers.image.revision=$(git rev-parse HEAD) --label org.opencontainers.image.source=https://github.com/miguelangel-nubla/ipv6ddns --label org.opencontainers.image.licenses=Apache-2.0"
	# Loaded into the local Docker, an image has one platform: that of this machine.
	if [ "$output" = --load ]; then
		platforms=linux/$(docker version --format '{{.Server.Arch}}')
		app_platforms=$platforms
	else
		app_platforms=linux/amd64,linux/arm64
	fi
	# shellcheck disable=SC2086 # The tags and the labels are several arguments.
	docker buildx build --file packaging/Dockerfile --target ipv6ddns --platform "$platforms" $tags $labels \
		--label "org.opencontainers.image.description=DNS names for every device on your network, wherever its addresses move" $output "$context"
	# shellcheck disable=SC2086
	docker buildx build --file packaging/Dockerfile --target addon --platform "$app_platforms" $app_tags $labels \
		--label "org.opencontainers.image.description=DNS names for every device on your network, wherever its addresses move: the Home Assistant app" $output "$context"
	rm -rf "$context"
}

case ${1:-} in
files) files ;;
images) images "${2:-}" ;;
*)
	echo "release: say what to make: files, or images [push]" >&2
	exit 2
	;;
esac
