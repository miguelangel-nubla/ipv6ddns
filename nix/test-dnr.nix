# Its encrypted DNS, told by router advertisements (DNR, RFC 9463), as a client of its own
# reads them: systemd-networkd takes the resolver from them, and systemd-resolved asks it over
# TLS alone, checking the certificate for the name told. The client comes after the first
# advertisements, so it has the resolver by asking for them; and when ipv6ddns stops, it drops it.
{ pkgs, self }:
let
  # A certificate authority of the test's own, which the client trusts, and the resolver's
  # certificate of it, for the name the advertisements tell.
  certificates = pkgs.runCommand "ipv6ddns-dnr-certificates" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj /CN=test-ca -keyout ca.key -out $out/ca.crt
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj /CN=dns.test -keyout $out/dns.key -out dns.csr
    printf 'subjectAltName=DNS:dns.test\nextendedKeyUsage=serverAuth\n' > extensions
    openssl x509 -req -in dns.csr -CA $out/ca.crt -CAkey ca.key -CAcreateserial -days 3650 \
      -extfile extensions -out $out/dns.crt
  '';
in
pkgs.testers.runNixOSTest {
  name = "ipv6ddns-dnr";

  nodes.machine = {
    imports = [ self.nixosModules.default ];
    environment.etc = {
      "ipv6ddns/dns.crt".source = "${certificates}/dns.crt";
      "ipv6ddns/dns.key" = {
        source = "${certificates}/dns.key";
        group = "ipv6ddns";
        mode = "0440";
      };
    };
    services.ipv6ddns = {
      enable = true;
      settings = {
        listeners.web.listen = [ "http://127.0.0.1:8053" ];
        web.listeners = [ "web" ];
        # DNS over TLS alone: an answer the client has came by it.
        listeners.dns = {
          listen = [ "tls://853" ];
          tls = "dns";
          announce = true;
        };
        resolvers.dns = {
          listeners = [ "dns" ];
          upstream = [ "127.0.0.1" ];
          records = [ "probe.test. AAAA 2001:db8::7" ];
        };
        certificates.dns = {
          certificate = "/etc/ipv6ddns/dns.crt";
          key = "/etc/ipv6ddns/dns.key";
        };
      };
    };
    networking.firewall.allowedTCPPorts = [ 853 ];
    environment.systemPackages = [
      pkgs.curl
      pkgs.jq
    ];
  };

  # A client of networkd and resolved, as they are: it takes DNR from router advertisements, and
  # asks over TLS alone.
  nodes.client = {
    networking.useNetworkd = true;
    networking.useDHCP = false;
    systemd.network.networks."40-eth1" = {
      networkConfig.IPv6AcceptRA = true;
      ipv6AcceptRAConfig.UseDNR = true;
    };
    services.resolved = {
      enable = true;
      settings.Resolve.DNSOverTLS = "yes";
    };
    security.pki.certificateFiles = [ "${certificates}/ca.crt" ];
  };

  testScript = ''
    import json

    def announced():
        status = json.loads(machine.succeed("curl -fsS http://127.0.0.1:8053/status.json"))
        return [of for of in status["announced"] if of["interface"] == "eth1"]

    machine.start()
    machine.wait_for_unit("ipv6ddns.service")
    machine.wait_until_succeeds("curl -fsS http://127.0.0.1:8053/healthz | grep -x ok")

    # It tells its resolver on its network, at its own address there, by the name of its
    # certificate, over TLS at the usual port: and sends its first advertisements.
    address = machine.succeed("ip -6 -o addr show dev eth1 scope global | awk '{print $4}' | cut -d/ -f1").strip()
    machine.wait_until_succeeds(
        "curl -fsS http://127.0.0.1:8053/status.json"
        " | jq -e '.announced[] | select(.interface == \"eth1\" and .sent >= 3)'",
        timeout=120,
    )
    [eth1] = announced()
    assert eth1["problem"] is None, eth1
    assert eth1["told"] == [
        {"priority": 1, "name": "dns.test", "addresses": [address], "alpn": ["dot"], "port": None, "dohpath": None}
    ], eth1
    assert eth1["solicited"] == 0, eth1

    # The client comes after them, and asks for them: it is answered, and has the resolver.
    client.start()
    client.wait_for_unit("systemd-networkd.service")
    client.wait_until_succeeds("resolvectl dns eth1 | grep -F dns.test", timeout=120)
    print(client.succeed("resolvectl dns eth1; networkctl status eth1"))
    # Its answer may wait up to 3 seconds after the advertisement before, and the status
    # counts it once it is sent.
    machine.wait_until_succeeds(
        "curl -fsS http://127.0.0.1:8053/status.json"
        " | jq -e '.announced[] | select(.interface == \"eth1\" and .solicited >= 1)'",
        timeout=30,
    )

    # It asks it over TLS, checking the certificate for the name told: there is nothing else.
    client.wait_until_succeeds("resolvectl query probe.test | grep -F 2001:db8::7", timeout=60)

    # When ipv6ddns stops, its last advertisement withdraws the resolver.
    machine.systemctl("stop ipv6ddns.service")
    client.wait_until_fails("resolvectl dns eth1 | grep -F dns.test", timeout=30)
    client.fail("resolvectl query --cache=no probe.test")
  '';
}
