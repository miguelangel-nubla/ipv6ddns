#!/bin/sh
# The flake, checked as nix flake check does, from any system with Docker: in a container of
# Nix's, thrown away, with its store kept in a volume. The package builds, and on Linux the
# module's service runs in a machine of NixOS, and discovers another on its network, and one
# behind a NixOS router, by the router module.
#
# The package has the hash of the crates of Cargo.lock, which is behind after any change of it:
# the check fails then, and this writes the one that is:
#
#	tools/nix-test.sh --update
#
# Other arguments go to nix flake check.
set -eu
cd "$(dirname "$0")/.."

# The machines of the test are virtual: with the processor's help where there is, as on CI, and
# without it, slowly.
kvm=""
[ ! -e /dev/kvm ] || kvm="--device /dev/kvm"

# Nix's latest, by tag: the flake pins nixpkgs itself, in flake.lock, and so what it builds.
# shellcheck disable=SC2086 # kvm is words, or none.
nix() {
	docker run --rm --privileged $kvm -v "$PWD":/src -w /src -v ipv6ddns-nix:/nix nixos/nix:latest sh -euc '
		# The checkout is another user'"'"'s than the container'"'"'s, which git minds.
		git config --global --add safe.directory /src
		# The builds run as Nix'"'"'s build users, who can open /dev/kvm only where everyone can, as
		# on CI: a host'"'"'s may be its group'"'"'s alone. This /dev is the container'"'"'s own.
		[ ! -e /dev/kvm ] || chmod 666 /dev/kvm
		exec nix --extra-experimental-features "nix-command flakes" --option system-features "kvm nixos-test benchmark big-parallel" "$@"
	' sh "$@"
}

if [ "${1:-}" = --update ]; then
	# With no hash it can have, the build of the crates tells the one they have.
	# The file as it was is kept until the hash is known, and put back without one.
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

# Every system the flake is for is read, and this one's checks are built and run.
nix flake check --no-build --all-systems
nix flake check -L "$@"
echo "nix-test: ok"
