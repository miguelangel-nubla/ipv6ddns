# Quick start

This `config.yaml` keeps one server's global addresses at Cloudflare, for the internet, and answers the LAN for its name there, with every address it has:

```yaml
listeners:
  lan:
    listen:
      - dns://53               # DNS, on every address of this machine, IPv4 and IPv6
      - http://8053            # the report
    allow:                     # for these clients alone: the private networks
      - 127.0.0.0/8
      - ::1
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
      - fd00::/8
      - fe80::/10
web:
  listeners:
    - lan

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 9.9.9.9                # asked for every other name

tasks:
  webserver:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      cloudflare:
        - www                  # www.example.com
  webserver-lan:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      lan:
        - localonly            # localonly.example.com

zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 1h
  lan:
    provider: resolver         # answered by ipv6ddns itself as dns server
    zone: example.com
```

Run it with Docker, on the host's network and with `CLOUDFLARE_TOKEN` in its environment: see [installation](installation.md#with-docker-compose). The report is then at port 8053 of the machine, as `http://192.168.1.2:8053`.

The devices of the LAN get `localonly.example.com` once they ask this machine: give them its address as their DNS server, in the router's DHCP settings. The [resolver](resolver.md) has the rest, and [network-wide names](guides/network-wide-names.md) names every device this way. A machine that already runs a DNS server, as systemd-resolved does on most Linux systems, has port 53 taken on some address: write the listener the machine's network in its place, as `dns://192.168.1.0/24`. For the public name alone, leave out `resolvers`, the `dns://53` line, the `webserver-lan` task and the `lan` zone.

For a complete setup, pick a [guide](guides/README.md) instead. To choose which of the server's addresses its name gets, see [filtering](filtering.md). Updating from an earlier version: see [upgrading](migration.md).

