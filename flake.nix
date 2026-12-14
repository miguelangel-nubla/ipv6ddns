{
  description = "ipv6ddns: DNS names for every device on your network, on the LAN and on the internet, wherever its addresses move";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      # Where the command runs, of the systems nixpkgs has.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forEachSystem = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      # A flake knows its commit, not its tag: the version is the commit's.
      version = self.shortRev or self.dirtyShortRev or "dev";
      package = pkgs: pkgs.callPackage ./nix/package.nix { inherit version; };
    in
    {
      packages = forEachSystem (pkgs: rec {
        ipv6ddns = package pkgs;
        default = ipv6ddns;
      });

      overlays.default = final: _prev: { ipv6ddns = package final; };

      # services.ipv6ddns, for NixOS.
      nixosModules.default = import ./nix/module.nix self;
      # services.ipv6ddns-router, for a NixOS router that the linux plugin reads.
      nixosModules.router = import ./nix/router.nix;

      # nix flake check: the package builds, which tells a hash of the crates that is behind
      # Cargo.lock, and on Linux the service of the module runs in a machine of NixOS, and discovers
      # another on its network, and one behind a NixOS router, by the router module; and a client
      # of systemd-networkd takes its encrypted DNS from its router advertisements.
      checks = forEachSystem (
        pkgs:
        {
          package = package pkgs;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          module = import ./nix/test.nix { inherit pkgs self; };
          router = import ./nix/test-router.nix { inherit pkgs self; };
          dnr = import ./nix/test-dnr.nix { inherit pkgs self; };
        }
      );

      formatter = forEachSystem (pkgs: pkgs.nixfmt-rfc-style);
    };
}
