#!/bin/sh
# A release of the binaries tools/build.sh built in binaries/: what is published, in dist/.
#
#   tools/release.sh files          the archives, the packages and checksums.txt
#   tools/release.sh images [push]  the images, of the program and of Home Assistant's app:
#                                        built for each platform, and pushed with push
#
# The version is Cargo.toml's. With SNAPSHOT=1 it is that one with -snapshot after it, for a
# build that is no release, which makes what it can of the binaries binaries has: as the
# package test, of Linux's alone. It needs Docker: nfpm runs in its image, and the images are built by
# buildx, whose builder must take every platform, as QEMU's emulation gives it.
# The archives need GNU tar, as macOS's refuses their options.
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

# Each target, the name of its archive, of its packages' architecture, and of its image's
# platform: - where it has none. The packages' formats of each are those of the releases before:
# no deb of ARMv7, whose deb is ARMv6's, as Debian's armhf names both; Arch's packages of the
# processors Arch Linux and Arch Linux ARM have.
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

# binary <target>: the built binary of a target: of one not built, nothing for a snapshot, and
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
	# The archives' options (--sort, --owner, --mtime) are GNU tar's: macOS's tar refuses them.
	if ! tar --version 2>/dev/null | grep -q 'GNU tar'; then
		echo "release: it needs GNU tar (on macOS: brew install gnu-tar, and gnubin first in PATH)" >&2
		exit 1
	fi
	rm -rf dist
	mkdir -p dist
	gzip -9nc packaging/ipv6ddns.1 >packaging/ipv6ddns.1.gz
	# What each archive has beside the binary, at the paths it has here.
	extra="LICENSE.txt README.md CONTRIBUTING.md packaging/example.config.yaml packaging/ipv6ddns.1 docs"
	printf '%s\n' "$targets" | while read -r target archive packages _; do
		[ -n "$target" ] || continue
		# binary's exit 1 is this assignment's status, so set -e ends the loop's subshell; the
		# loop is the pipeline's last command, so its status is the pipeline's, and files stops.
		file=$(binary "$target")
		[ -n "$file" ] || continue
		stage=$(mktemp -d)
		cp "$file" "$stage/"
		# shellcheck disable=SC2086 # The files are several arguments.
		# Through a file and not a pipe, whose status would be the last tar's alone.
		tar -cf "$stage.extra.tar" $extra
		tar -xf "$stage.extra.tar" -C "$stage"
		rm "$stage.extra.tar"
		case $archive in
		Windows_*) (cd "$stage" && zip -qr -X "$OLDPWD/dist/ipv6ddns_$archive.zip" .) ;;
		# The same bytes of the same files, whoever makes them: the owner, the times and the order.
		# Through a file, so that a tar that fails is an error and not an empty archive.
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
			# nfpm takes no variable in a file's path: the configuration is written with them.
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
	cp homeassistant/run.sh homeassistant/starter.config.yaml "$context/homeassistant/"
	# The tags the releases have always had: a prerelease, as 1.0.0-rc.1, has its own alone.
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
	# Loaded into this machine's Docker, an image is of one platform: that of this machine.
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
