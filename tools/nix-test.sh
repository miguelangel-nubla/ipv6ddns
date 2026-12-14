#!/bin/sh
# Checks the flake as nix flake check does, from any system with Docker: in a throwaway Nix
# container, with its store kept in a volume. The package builds, and on Linux the service of the
# module runs in a NixOS machine and discovers another machine on its network, and one behind a
# NixOS router, through the router module.
#
# The package pins the hash of the crates in Cargo.lock, which goes stale with any change to it:
# the check then fails, and this writes the correct one:
#
#	tools/nix-test.sh --update
#
# Other arguments go to nix flake check.
set -eu
cd "$(dirname "$0")/.."

# The test machines are virtual: hardware-accelerated where possible, as on CI, and slow
# without it.
kvm=""
[ ! -e /dev/kvm ] || kvm="--device /dev/kvm"

# The latest Nix, by tag: the flake pins nixpkgs itself, in flake.lock, and so what it builds.
# shellcheck disable=SC2086 # kvm is words, or none.
nix() {
	docker run --rm --privileged $kvm -v "$PWD":/src -w /src -v ipv6ddns-nix:/nix nixos/nix:latest sh -euc '
		# The checkout belongs to a different user than the container, which git objects to.
		git config --global --add safe.directory /src
		# The builds run as the Nix build users, who can open /dev/kvm only where everyone can,
		# as on CI: on a host it may be open to its group only. This /dev belongs to the container.
		[ ! -e /dev/kvm ] || chmod 666 /dev/kvm
		exec nix --extra-experimental-features "nix-command flakes" --option system-features "kvm nixos-test benchmark big-parallel" "$@"
	' sh "$@"
}

if [ "${1:-}" = --update ]; then
	# With an impossible hash, the build of the crates reports the real one.
	# The original file is kept until the hash is known, and restored if none is found.
	sed -i.bak -E 's|^  cargoHash = .*;$|  cargoHash = lib.fakeHash;|' nix/package.nix
	hash=$(nix build --no-link .#default 2>&1 | sed -n 's/^ *got: *\(sha256-[A-Za-z0-9+/=]*\)$/\1/p' | tail -1)
	[ -n "$hash" ] || {
		mv nix/package.nix.bak nix/package.nix
		echo "nix-test: the build told no hash of the crates" >&2
		exit 1
	}
	sed -i.bak -E "s|^  cargoHash = .*;\$|  cargoHash = \"$hash\";|" nix/package.nix
	rm -f nix/package.nix.bak
	echo "nix-test: the crates are $hash"
	exit 0
fi

# Every system the flake supports is evaluated, and the checks for this one are built and run.
nix flake check --no-build --all-systems
nix flake check -L "$@"
echo "nix-test: ok"
