#!/bin/sh
# Checks the flake as nix flake check does, from any system with Docker: in a throwaway Nix
# container, with its store kept in a volume. The package builds, and on Linux the service of the
# module runs in a NixOS machine and discovers another machine on its network, and one behind a
# NixOS router, through the router module.
#
# The package alone, as CI builds it after a change of Cargo.lock:
#
#	tools/nix-test.sh --build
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

if [ "${1:-}" = --build ]; then
	nix build --no-link -L .#default
	echo "nix-test: the package builds"
	exit 0
fi

# Every system the flake supports is evaluated, and the checks for this one are built and run.
nix flake check --no-build --all-systems
nix flake check -L "$@"
echo "nix-test: ok"
