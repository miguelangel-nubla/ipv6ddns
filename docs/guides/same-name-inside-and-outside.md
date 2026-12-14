# The same name inside and outside

Reach a device by one name, such as `nas.example.com`, from the internet and from your own network. From the internet, the name has the device's public addresses, at your DNS provider. From the LAN, ipv6ddns answers the same name itself, with the device's addresses on the LAN, its private IPv4 included. This is called a split horizon, or split DNS.

Without it, a device on the LAN that asks for `nas.example.com` gets the public answer. Over IPv6 that works, as the public address is the device's own. Over IPv4 the public address is the router's, and a connection to it from inside only reaches the device if the router sends it back in, which is called NAT loopback or hairpin NAT, and which many routers don't do. A client without IPv6, or one that tries IPv4 first, then can't connect from home. With the split horizon, the LAN gets the device's own addresses, and its traffic stays on the LAN. The same name means the same bookmarks, apps and certificates wherever the client is.

## What you need

- **[A public name for any device, over IPv6](public-ipv6-names.md)**, working: here, `nas.example.com` at Cloudflare.
- **ipv6ddns as the DNS server of the LAN**, as in [every machine on the network by name](network-wide-names.md): a resolver, and the devices given its address by DHCP. Only the clients that ask ipv6ddns get the inside answer.

The examples use `192.168.1.2` for the machine that runs ipv6ddns, `192.168.1.1` for the router, and `00:11:22:33:44:55` for the device's MAC. Use your own.

## The configuration

```yaml
discovery:
  ipv4: true               # the IPv4 addresses too, for the inside answer

listeners:
  lan:
    listen:
      - dns://192.168.1.0/24 # this machine's address on the LAN, port 53
  web:
    listen:
      - http://8053          # the web report: http://192.168.1.2:8053

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1        # every other name, the domain's other public ones too

zones:
  public:                  # outside: the domain at its DNS provider
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
    ttl: 5m
    proxied: false
  inside:                  # inside: the same domain, answered by the resolver
    provider: resolver
    zone: example.com

tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      public:
        - nas              # nas.example.com, for the internet: the public addresses
  nas-inside:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          family:
            - 4
            - 6
    names:
      inside:
        - nas              # nas.example.com, for the LAN: every address of the device

web:
  listeners:
    - web
```

What each part does:

- **Two zones of the same domain.** `public` is `example.com` at Cloudflare, which the internet asks. `inside` is `example.com` too, answered by the resolver to the clients that ask it. Each has its own name, so a task says which one it writes to.
- **Two tasks of the same device.** A task has one set of filters for all its names, and the two answers need different addresses. `nas` takes the device's `global` addresses, for the internet. `nas-inside` takes every address of both families, its private IPv4 and its IPv6 addresses, as [every machine on the network by name](network-wide-names.md#the-configuration) does. A link-local address is left out, as always.
- **The domain's other names still answer.** The `inside` zone answers the names a task gives it, and nothing else: a name it doesn't have, as `www.example.com`, isn't answered "no such name", but asked of `upstream`, as any name. So the LAN still reaches everything else in the domain, as the internet sees it. See [names in a zone](../resolver.md#names-in-a-zone).
- **`ttl`** of the `inside` zone is a minute by default: a laptop that leaves home stops using the inside answer within a minute, and asks the DNS of its new network.

With the zone `lan.example.com` of the network-wide guide, both work side by side: a name belongs to the deepest zone that holds it, so `printer.lan.example.com` is still that zone's.

For another device, add the two tasks again, with its MAC. To name every device inside, as `printer.example.com`, give the `inside` zone a task of `{hostname}`, as the [network-wide guide](network-wide-names.md#the-configuration) does: a name written in the configuration wins over a host's own.

## IPv4 from outside too

With the [public IPv4](public-ipv6-names.md#ipv4-too) added to the `nas` task, the internet gets the router's address and the router forwards the port. The LAN keeps getting the device's own, from `nas-inside`, so the router needs no NAT loopback.

## Check that it works

Ask the resolver, and a public DNS server:

```
dig nas.example.com @192.168.1.2
dig nas.example.com AAAA @192.168.1.2
dig nas.example.com AAAA @1.1.1.1
```

The first gives the device's LAN IPv4, as `192.168.1.20`. The second gives its IPv6 addresses. The third, from outside, gives its global addresses alone. Then ask the resolver for another name of the domain, as `dig www.example.com @192.168.1.2`: it gives the public record.

The web report lists `nas.example.com` under `DNS` in each of the two zones: `inside` with the LAN's addresses, and `public` with the public ones and its last update.

## Common problems

- **From the LAN, the name gives the public address.** The client asks another DNS server: the router, an IPv6 DNS server the router advertises, or the browser's own secure DNS, which Firefox and Chrome can have on. Check with `dig nas.example.com @192.168.1.2`, then the device's DNS servers, as in [common problems](network-wide-names.md#common-problems). A browser's secure DNS is in its settings.
- **Another name of the domain fails from the LAN.** The resolver asks `upstream` for it: check that the upstream server answers it, as `dig www.example.com @192.168.1.1`.
- **A client away from home still gets the LAN's address.** It cached the inside answer: it keeps it for the `inside` zone's `ttl`, a minute by default. A VPN home that uses ipv6ddns as its DNS server gives the inside answer on purpose, which works when the VPN reaches the LAN.

## More

- [A zone](../resolver.md#a-zone): the resolver's zones, and a split horizon between two resolvers, as one for the LAN and one for a VPN.
- [Filtering](../filtering.md): which addresses of the device each name gets.
- [A public name for any device, over IPv6](public-ipv6-names.md): the outside half.
