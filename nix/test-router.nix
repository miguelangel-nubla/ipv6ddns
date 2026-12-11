# The router module, in a NixOS router: an ipv6ddns on one of its networks finds, by the linux
# plugin, a host on another that it can't reach itself, with the name of the host's dnsmasq
# lease; and the router's login runs nothing but the plugin's read.
{ pkgs, self }:
let
  keys = import (pkgs.path + "/nixos/tests/ssh-keys.nix") pkgs;
in
pkgs.testers.runNixOSTest {
  name = "ipv6ddns-router";

  nodes.router =
    { nodes, ... }:
    {
      imports = [ self.nixosModules.router ];
      virtualisation.vlans = [
        1
        2
      ];
      services.ipv6ddns-router = {
        enable = true;
        authorizedKeys = [ keys.snakeOilEd25519PublicKey ];
        # ipv6ddns's machine alone, by both its addresses ("router" resolves to IPv6 first): the
        # client has the same key, from another network.
        from = [
          nodes.machine.networking.primaryIPAddress
          nodes.machine.networking.primaryIPv6Address
        ];
      };
    };

  # Behind the router: on the network that ipv6ddns isn't on.
  nodes.client = {
    virtualisation.vlans = [ 2 ];
    environment.etc."ipv6ddns/router_key" = {
      source = keys.snakeOilEd25519PrivateKey;
      mode = "0400";
    };
  };

  nodes.machine = {
    imports = [ self.nixosModules.default ];
    virtualisation.vlans = [ 1 ];
    services.ipv6ddns = {
      enable = true;
      settings = {
        listeners.web.listen = [ "http://127.0.0.1:8053" ];
        web.listeners = [ "web" ];
        discovery.ipv4 = true;
        plugins.router = {
          type = "linux";
          every = "5s";
          address = "router";
          username = "ipv6ddns-router";
          identity_file = "/etc/ipv6ddns/router_key";
        };
      };
    };
    environment.etc."ipv6ddns/router_key" = {
      source = keys.snakeOilEd25519PrivateKey;
      mode = "0400";
    };
    environment.systemPackages = [ pkgs.curl ];
  };

  testScript = ''
    start_all()
    router.wait_for_unit("sshd.service")
    client.wait_for_unit("network.target")

    # The client's lease, as dnsmasq writes it, and the router keeps it a neighbor that answers.
    mac = client.succeed("cat /sys/class/net/eth1/address").strip()
    ip = client.succeed("ip -4 -br addr show eth1").split()[2].split("/")[0]
    gateway = router.succeed("ip -4 -br addr show eth2").split()[2].split("/")[0]
    router.succeed(
        f"mkdir -p /var/lib/dnsmasq && echo '1900000000 {mac} {ip} printer *' > /var/lib/dnsmasq/dnsmasq.leases"
    )
    client.succeed(f"ping -c 1 {gateway}")
    client.execute(f"ping -i 1 {gateway} >/dev/null 2>&1 &")

    # ipv6ddns can't reach the client, and finds it by the router: its MAC, its address and the
    # name of its lease.
    machine.wait_for_unit("ipv6ddns.service")
    machine.fail(f"ping -c 1 -W 1 {ip}")
    machine.wait_until_succeeds(
        f"curl -fsS http://127.0.0.1:8053/status.json | grep -i '{mac}' && "
        f"curl -fsS http://127.0.0.1:8053/status.json | grep -F '\"{ip}\"' && "
        "curl -fsS http://127.0.0.1:8053/status.json | grep -F '\"printer\"'",
        timeout=120,
    )
    machine.succeed("""curl -fsS http://127.0.0.1:8053/status.json | grep -E '"error": ?null'""")

    # The login runs the read whatever it is asked, and gives no terminal or forwarding.
    ssh = "ssh -i /etc/ipv6ddns/router_key -o StrictHostKeyChecking=no -o BatchMode=yes ipv6ddns-router@router"
    out = machine.succeed(f"{ssh} id")
    assert "--- ipv6ddns leases ---" in out and "uid=" not in out, out
    assert "printer" in out, out
    # A forward is refused when its channel is asked for, as -W asks at once.
    machine.fail(f"{ssh} -W 127.0.0.1:22 </dev/null")

    # The same key from elsewhere than the machine's address is refused before it runs anything.
    out = client.fail(
        f"ssh -i /etc/ipv6ddns/router_key -o StrictHostKeyChecking=no -o BatchMode=yes ipv6ddns-router@{gateway} id 2>&1"
    )
    assert "Permission denied" in out and "--- ipv6ddns leases ---" not in out, out
  '';
}
