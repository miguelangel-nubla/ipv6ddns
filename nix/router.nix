# services.ipv6ddns-router: a NixOS router read by the `linux` plugin of an ipv6ddns that runs
# elsewhere. It makes a login over SSH that can run nothing but what the plugin runs, the same
# commands, from the same file: the neighbors, and the leases of dnsmasq and Kea.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.ipv6ddns-router;
  # sshd runs it in place of what the plugin sends, which is the same.
  read = pkgs.writeShellScript "ipv6ddns-router-read" ''
    export PATH=${
      lib.makeBinPath [
        pkgs.iproute2
        pkgs.coreutils
      ]
    }
    ${builtins.readFile ../crates/plugins/src/parse/linux.sh}
  '';
  keys = map (key: ''command="${read}",restrict ${key}'') cfg.authorizedKeys;
in
{
  options.services.ipv6ddns-router = {
    enable = lib.mkEnableOption "a login over SSH for the linux plugin of ipv6ddns, which can only read the neighbors and the DHCP leases";

    authorizedKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      example = [ "ssh-ed25519 AAAA... ipv6ddns" ];
      description = ''
        The public keys of the ipv6ddns instances that read this router: the public half of
        each plugin's `identity_file`. Each can run only the plugin's read, with no shell,
        terminal or forwarding.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "ipv6ddns-router";
      description = ''
        The user the plugin logs in as, its `username`. The module makes it, unless it is
        `root`. A user of its own reads the neighbors and dnsmasq's leases. Kea's leases
        only root can read, as NixOS runs Kea: for those, give `root`, whose key can then
        still run only the read.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    services.openssh.enable = lib.mkDefault true;

    users.users.${cfg.user} = lib.mkMerge [
      { openssh.authorizedKeys.keys = keys; }
      (lib.mkIf (cfg.user != "root") {
        isSystemUser = true;
        group = cfg.user;
        # sshd runs the forced command through the login shell.
        shell = pkgs.bash;
      })
    ];
    users.groups = lib.mkIf (cfg.user != "root") { ${cfg.user} = { }; };
  };
}
