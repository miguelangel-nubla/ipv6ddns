# The same name inside and outside

Reach a device by one name, such as `nas.example.com`, from the internet and from your own network. From the internet, the name has the device's public addresses, at your DNS provider. From the LAN, ipv6ddns answers the same name itself, with the device's addresses on the LAN, its private IPv4 included. This is called a split horizon, or split DNS.

Without it, a device on the LAN that asks for `nas.example.com` gets the public answer. Over IPv6 that works, because the public address is the device's own. Over IPv4, the public address is the router's. A connection to it from inside reaches the device only if the router sends it back in, which is called NAT loopback or hairpin NAT, and many routers don't do that. A client without IPv6, or one that tries IPv4 first, then can't connect from home. With a split horizon, the LAN gets the device's own addresses, and its traffic stays on the LAN. One name means the same bookmarks, apps and certificates wherever the client is.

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
      - 192.168.1.1        # every other name, including the domain's other public names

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

- **Two zones for the same domain.** `public` is `example.com` at Cloudflare, which the internet asks. `inside` is also `example.com`, answered by the resolver to the clients that ask it. Each zone has its own key under `zones`, so a task says which one it writes to.
- **Two tasks for the same device.** A task applies one set of filters to all its names, and the two answers need different addresses. `nas` takes the device's `global` addresses, for the internet. `nas-inside` takes every address of both families, the private IPv4 and the IPv6 addresses, as [every machine on the network by name](network-wide-names.md#the-configuration) does. Link-local addresses are left out, as always.
- **The domain's other names still answer.** The `inside` zone answers only the names its tasks give it. For a name it doesn't have, such as `www.example.com`, the resolver doesn't answer "no such name": it asks `upstream`, as for any other name. So the LAN still reaches everything else in the domain, as the internet sees it. See [names in a zone](../resolver.md#names-in-a-zone).
- **`ttl`** of the `inside` zone is a minute by default, so a laptop that leaves home stops using the inside answer within a minute and asks its new network's DNS.

The `lan.example.com` zone of the network-wide guide works alongside these: a name belongs to the deepest zone that contains it, so `printer.lan.example.com` stays in that zone.

For another device, add both tasks again with its MAC. To name every device inside, such as `printer.example.com`, add a `{hostname}` task for the `inside` zone, as the [network-wide guide](network-wide-names.md#the-configuration) does. A name written in the configuration wins over the name a host announces.

## IPv4 from outside too

With the [public IPv4](public-ipv6-names.md#ipv4-too) added to the `nas` task, the internet gets the router's address, and the router forwards the port. The LAN still gets the device's own address from `nas-inside`, so the router needs no NAT loopback.

## Check that it works

Ask the resolver, and a public DNS server:

```
dig nas.example.com @192.168.1.2
dig nas.example.com AAAA @192.168.1.2
dig nas.example.com AAAA @1.1.1.1
```

The first gives the device's LAN IPv4, such as `192.168.1.20`. The second gives its IPv6 addresses. The third, the outside answer, gives only its global addresses. Then ask the resolver for another name in the domain, such as `dig www.example.com @192.168.1.2`: it gives the public record.

The web report lists `nas.example.com` under `DNS` in both zones: `inside` with the LAN addresses, and `public` with the public ones and the last update.

## Common problems

- **From the LAN, the name gives the public address.** The client asks another DNS server: the router, an IPv6 DNS server the router advertises, or the browser's own secure DNS, which Firefox and Chrome can have on. Check with `dig nas.example.com @192.168.1.2`, then the device's DNS servers, as in [common problems](network-wide-names.md#common-problems). A browser's secure DNS is in its settings.
- **Another name in the domain fails from the LAN.** The resolver asks `upstream` for it: check that the upstream server answers it, with `dig www.example.com @192.168.1.1`.
- **A client away from home still gets the LAN address.** It cached the inside answer, and keeps it for the `inside` zone's `ttl`, a minute by default. A VPN home that uses ipv6ddns as its DNS server gives the inside answer on purpose; that works when the VPN reaches the LAN.

## More

- [A zone](../local-zones.md#a-zone): the resolver's zones, and a split horizon between two resolvers, such as one for the LAN and one for a VPN.
- [Filtering](../filtering.md): which addresses of the device each name gets.
- [A public name for any device, over IPv6](public-ipv6-names.md): the outside half.
