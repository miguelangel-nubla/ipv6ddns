# Quick start

This `config.yaml` publishes one server's global addresses at Cloudflare, for the internet, and answers the same server's name on the LAN with every address it has:

```yaml
listeners:
  lan:
    listen:
      - dns://53               # DNS, on every address of this machine, IPv4 and IPv6
      - http://8053            # the report
    allow:                     # only these clients: the private networks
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
      - 9.9.9.9                # for every other name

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
    provider: resolver         # answered by ipv6ddns itself, as the DNS server
    zone: example.com
```

Run it with Docker, on the host's network, with `CLOUDFLARE_TOKEN` in its environment: see [installation](installation.md#with-docker-compose). The report is then on port 8053 of the machine, for example `http://192.168.1.2:8053`.

LAN devices can resolve `localonly.example.com` once they use this machine as their DNS server: set its address as the DNS server in the router's DHCP settings. See [the resolver](resolver.md) for more, and [network-wide names](guides/network-wide-names.md) to name every device this way.

- **Port 53 already taken?** A machine that already runs a DNS server, as systemd-resolved does on most Linux systems, has port 53 taken on some address. Listen on the machine's network instead: `dns://192.168.1.0/24`.
- **Only the public name?** Leave out `resolvers`, the `dns://53` line, the `webserver-lan` task and the `lan` zone.

For a complete setup, pick a [guide](guides/README.md) instead. To choose which of the server's addresses its name gets, see [filtering](filtering.md). Updating from an earlier version? See [upgrading](migration.md).

