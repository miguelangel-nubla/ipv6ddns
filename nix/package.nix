{
  lib,
  rustPlatform,
  installShellFiles,
  version,
}:

rustPlatform.buildRustPackage {
  pname = "ipv6ddns";
  inherit version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../packaging/ipv6ddns.1
      ../packaging/ipv6ddns.service
      ../packaging/example.config.yaml
    ];
  };

  # The dependencies' hash, of Cargo.lock: tools/nix-test.sh --update writes the one it is, after
  # a change of the lock file.
  cargoHash = "sha256-qxFmeVDzwlfM81xrxf8Em1/lgPY70gchSLPi+MwKDvg=";

  cargoBuildFlags = [
    "--package"
    "ipv6ddns"
  ];

  # The tests are CI's, with what they need: some ask the network, and some listen on it.
  doCheck = false;

  nativeBuildInputs = [ installShellFiles ];

  postInstall = ''
    installManPage packaging/ipv6ddns.1
    install -Dm644 packaging/ipv6ddns.service $out/lib/systemd/system/ipv6ddns.service
    substituteInPlace $out/lib/systemd/system/ipv6ddns.service \
      --replace-fail /usr/bin/ipv6ddns $out/bin/ipv6ddns
    install -Dm644 packaging/example.config.yaml $out/share/ipv6ddns/example.config.yaml
  '';

  meta = {
    description = "DNS names for every device on your network, on the LAN and on the internet, wherever its addresses move";
    homepage = "https://github.com/miguelangel-nubla/ipv6ddns";
    license = lib.licenses.asl20;
    mainProgram = "ipv6ddns";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
