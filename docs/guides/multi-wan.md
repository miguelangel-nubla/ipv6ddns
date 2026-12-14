# Multi-WAN: a public name on a network with several ISPs

Reach a device from the internet by one name, such as `nas.example.com`, on a network that has more than one internet connection: fiber and a backup LTE link, two ISPs, or Starlink alongside either. Over IPv6, each connection gives the network its own prefix, so each device has a public address from every ISP. The name gets the addresses of the connections in use, and when a connection goes down, its addresses leave the name.

This guide adds to [a public name for any device, over IPv6](public-ipv6-names.md). Set that up first: the zone, the task and the firewall are the same here.

## How it works

Your router gets a prefix from each ISP and announces all of them on the LAN. A device makes an address in each, so with two ISPs the NAS has two global addresses, say `2001:db8:a123::5` from ISP A and `2001:db8:b456::5` from ISP B. ipv6ddns finds both, and the name gets both AAAA records.

- **A client connects to one of them.** Each address is reached over its own ISP. A browser tries the addresses together and takes whichever answers first, so within a second or so it uses whichever connection is up. Other clients try them in order, and may wait for a timeout on an address that doesn't answer before trying the next.
- **When an ISP goes down, its addresses leave the name** as soon as your router says so. If the router advertises the dead ISP's network as no longer preferred, or withdraws it, the addresses leave at once. If it says nothing, they stay until the devices drop them: see [below](#what-the-router-says-when-an-isp-goes-down).
- **A backup connection's addresses are left out too**, if the router advertises the backup's network as no longer preferred while the main one works. The name then has the addresses of the connection in use, and follows it when they switch.
- **When the ISP is back,** the devices make addresses in its prefix again, or in a new one if the ISP gave a new prefix, and the name gets them.

## What you need

- **Everything in [a public name for any device](public-ipv6-names.md#what-you-need)**, working with one ISP.
- **A router that announces a prefix from each ISP on the LAN.** Check on a device: `ip -6 addr`, or its network settings, shows a global address in each prefix. If the router gives the LAN one prefix, or private addresses translated per ISP (NPTv6), the devices have one public address, or none, and this guide doesn't apply.
- **Access to your router's settings for prefix lifetimes and routing**, as [below](#make-replies-leave-through-the-isp-they-came-from).

## The configuration

The configuration of [the public name guide](public-ipv6-names.md#the-configuration), with shorter times:

```yaml
zones:
  cloudflare:
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
    ttl: 2m                # clients ask again soon after a connection goes down
    proxied: false

tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      cloudflare:
        - nas              # nas.example.com: the global addresses of every ISP in use

discovery:
  lifetime: 10m            # an address the devices dropped leaves the name within 10 minutes

listeners:
  web:
    listen:
      - http://8053

web:
  listeners:
    - web
```

- **`discovery.lifetime`** is how long an address stays after it was last seen. Once the devices drop a dead ISP's addresses, they leave the name within this time. The default is an hour. With a shorter one, ipv6ddns also asks the devices more often: every third of the lifetime, unless `discovery.rediscover` says otherwise.
- **`ttl`** is how long others keep an answer. A client that asked before the change may use the dead address until then.
- The times add up: in the worst case, a client may try the dead address for `lifetime` plus `ttl` plus the zone's `debounce`, 10 seconds by default, after the devices dropped it.

## What the router says when an ISP goes down

A device keeps an address, and keeps answering on it, until the lifetime the router advertised for its network ends. So ipv6ddns goes by what the router says about the network, which it hears just as the devices do. The report's [`Networks:`](../discovery.md#networks) section shows each network, the router that advertises it, and what the router says about it.

What the router does when an ISP goes down varies:

- **It deprecates the prefix**, advertising it with a preferred lifetime of 0. The devices keep their addresses in it, for up to its valid lifetime, but stop using them for new connections. ipv6ddns shows those addresses as [`deprecated`](../filtering.md#address) and takes them out of the name at once. This is what you want.
- **It withdraws the prefix**, advertising it with a valid lifetime of 0. By the standard, a device keeps an address in a withdrawn network for up to two hours. ipv6ddns keeps the network as long, shown as `withdrawn`, and takes its addresses out of the name at once, as above.
- **It does nothing.** The devices keep the prefix until its valid lifetime ends, and the addresses stay in the name until then.

To find out, unplug one ISP and look at the report after a minute. A network marked `! no longer preferred`, with its addresses shown `deprecated` and `taken by no task`, is handled. Otherwise, in the router's settings for router advertisements or DHCPv6:

- Have it deprecate or withdraw the prefix of an interface that goes down, if it has the option.
- Otherwise, lower the valid lifetime it advertises, for example to 30 minutes. While the ISP is up, the router advertises again every few minutes, so the devices keep their addresses. When it stops, they drop them within that time.

To publish a backup connection's addresses even while it isn't in use, ask for them in a filter: see [`deprecated`](../filtering.md#address).

## Make replies leave through the ISP they came from

A connection that arrives at `2001:db8:b456::5`, ISP B's address, must be answered through ISP B. ISP A drops traffic from an address that isn't its own. So the router must route by source address: what comes from ISP B's prefix leaves through ISP B.

- **pfSense and OPNsense** do this for traffic that a firewall rule on a WAN interface lets in, with `reply-to`, unless it is turned off.
- **OpenWrt with mwan3** needs a rule that sends traffic from each ISP's prefix out its own interface.
- **A Linux router of your own** needs a routing rule per prefix, such as `ip -6 rule add from 2001:db8:b456::/48 table isp-b`, with a default route through ISP B in that table.

Without it, the name works through the ISP that the router's default route uses, and every connection to the other ISP's addresses fails: some clients then fall back to the address that works, after a timeout.

## A name for each ISP

To reach a device through one ISP on purpose, give it a name per ISP. Each name takes the addresses of the device that are in that ISP's range. The prefix an ISP delegates can change, but it stays within the range the ISP has, so match the range: look up one of your addresses with `whois` to find it.

<!-- part -->
```yaml
# Added to the configuration above: nas-a over ISP A, and nas-b over ISP B.
tasks:
  nas-a:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
          prefix: 2001:db8:a000::/36   # ISP A's range
    names:
      cloudflare:
        - nas-a            # nas-a.example.com
  nas-b:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
          prefix: 2001:db8:b000::/36   # ISP B's range
    names:
      cloudflare:
        - nas-b            # nas-b.example.com
```

`nas.example.com` has the addresses of every connection in use, and fails over. `nas-a` and `nas-b` don't fail over: use them to test each connection, or for a client that must use one ISP. Each has its address only while its connection is in use. To keep it while the connection is a backup too, write its filter a second time with `deprecated` in its `type`.

Where each ISP has its own router and a [plugin](../discovery.md#plugins) reads each one, a filter can match the network that router advertises instead of a written-out range: see [`prefix`](../filtering.md#prefix).

## IPv4

IPv4 is shared through NAT, one public address per ISP at the router. A [source](../sources.md) of type `dns` finds the public IPv4 that your outgoing traffic uses, which belongs to one ISP at a time. The name gets that address, and it changes when the router's outgoing traffic moves to the other ISP. Forward the ports on both ISPs' interfaces.

## Check that it works

1. With both ISPs up, open the [web report](../installation.md#the-web-report). Under `DNS`, `nas.example.com` has an address from each prefix. `dig AAAA nas.example.com @1.1.1.1` gives both.
2. From a machine on another network that has IPv6, connect to the port at each address: `nc -6 -zv 2001:db8:a123::5 443`, and the same for ISP B's. Both must connect. If one doesn't, the routing [above](#make-replies-leave-through-the-isp-they-came-from), or the firewall of that ISP's interface, is missing.
3. Unplug ISP B. Within a minute, the web report's `Networks:` section must show ISP B's network as `! no longer preferred`, and the name without ISP B's address. If it doesn't, see [what the router says](#what-the-router-says-when-an-isp-goes-down).
4. `dig` gives ISP A's address alone once the `ttl` has passed.
5. Plug ISP B back in. The address comes back, in the old prefix or a new one.

## Common problems

- **Connections to one ISP's address fail, from everywhere.** Replies leave through the other ISP: set up the [routing by source](#make-replies-leave-through-the-isp-they-came-from). Or that interface's firewall doesn't let the port in.
- **A dead ISP's address stays in the name for hours.** The devices still have it, and the router doesn't advertise its network as no longer preferred. See [what the router says](#what-the-router-says-when-an-isp-goes-down).
- **A client takes long to connect while an ISP is down.** It got the dead address before the change, still within the `ttl`, and tried it first. Lower the `ttl` and `lifetime`.
- **The name has one ISP's addresses only, with both up.** The router announces only one prefix on the LAN, or announces the other as no longer preferred, as a backup. The report's `Networks:` section shows which. Check on a device with `ip -6 addr`.

## More

- [A public name for any device, over IPv6](public-ipv6-names.md): the setup this guide adds to.
- [Filtering](../filtering.md): matching by prefix, by type, and more.
- [Discovery: lifetimes](../discovery.md#lifetimes): how long an address stays, and what keeps it.
