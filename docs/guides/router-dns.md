# Every device by name, in your router's DNS

Your router, or a DNS server you already run, answers DNS for the network. ipv6ddns can write the name of every device into it, such as `nas.lan.example.com` and `printer.lan.example.com`, and keep each name's addresses right as they change. Nothing changes on your devices: they keep asking the router, as they do by default.

ipv6ddns finds the hosts on the network and learns what each one is called, as in [every machine on the network by name](network-wide-names.md). Here, it doesn't answer DNS itself: it keeps the names in the router, through the router's own API. So there is no new DNS server to give the devices, and nothing new needs port 53.

## What you need

- **A router or DNS server that ipv6ddns can write to**, from the [table below](#which-router-or-dns-server): MikroTik, OpenWrt, OPNsense, pfSense, a UniFi gateway, Technitium, Windows DNS, Gravity, or any server that takes RFC 2136 updates, as BIND does.
- **A login to it** that may change its DNS records. Each router's page says which.
- **A machine on the LAN that is always on**, to run ipv6ddns. [Install it](../installation.md) as a binary, in Docker on the host's network, or as the Home Assistant app.

The examples use a MikroTik router at `192.168.1.1`, and `192.168.1.2` for the machine that runs ipv6ddns. Use your own.

## The configuration

Put the router's password in a file `mikrotik_password`, beside the configuration.

```yaml
discovery:
  ipv4: true               # look for IPv4 hosts too, by ARP; the default is IPv6 only

zones:
  home:
    provider: mikrotik
    address: 192.168.1.1
    username: ipv6ddns
    password: ${file:mikrotik_password}
    zone: lan.example.com
    ttl: 5m
    remove_orphans: true   # remove the names of hosts that left while ipv6ddns was stopped

tasks:
  lan:
    hosts:
      - address:
          family:
            - 4
            - 6
    names:
      home:
        - "{hostname}"     # printer.lan.example.com
        - "{n}.{hostname}" # 1.printer.lan.example.com, 2.printer.lan.example.com when two say printer

listeners:
  web:
    listen:
      - http://8053        # the web report: http://192.168.1.2:8053

web:
  listeners:
    - web
```

What each part does:

- **`discovery`** finds the hosts. IPv6 is on by default. `ipv4: true` looks for the IPv4 addresses too, by ARP, so that a name also works for devices and clients without IPv6.
- **`zones.home`** is the router, and `zone` is the domain the names go under. RouterOS has no zones, so any domain works: a subdomain of a domain you own, or `home.arpa`, which is [set aside for home networks](https://www.rfc-editor.org/rfc/rfc8375). Don't use `.local`. [MikroTik as a DNS provider](../mikrotik.md#dns-provider) says which user ipv6ddns needs on the router.
- **`remove_orphans`** keeps a list of the names ipv6ddns wrote, in its [state folder](../configuration.md#state). The router keeps the records ipv6ddns made, so without this setting, a host that left while ipv6ddns was stopped keeps its name on the router until you remove it. With it, such names are removed an hour after the start, once the hosts still present have been found again: see [when a host leaves](../hostnames.md#when-a-host-leaves).
- **`tasks.lan`** gives every host a name, as in [every machine on the network by name](network-wide-names.md#the-configuration), which says how a host gets its name and what to do for one that says none.
- **`web`** serves the [web report](../installation.md#the-web-report): the hosts found, their names, and the state of each update. The report has no password. If the machine also faces the internet, give a LAN address, such as `http://192.168.1.2:8053`.

To give a device a name of your choice, by its MAC, see [a name that matters](network-wide-names.md#a-name-that-matters): the task there works here, with `home` as its zone.

## Which router or DNS server

The task stays the same. Only the zone changes:

| Router or server | `provider` | What the names become | Its setup |
|---|---|---|---|
| MikroTik | `mikrotik` | The router's static DNS records, `/ip/dns/static` | [MikroTik](../mikrotik.md#dns-provider) |
| OpenWrt | `openwrt` | dnsmasq's host names, under *Network → DHCP and DNS → Hostnames* | [OpenWrt](../openwrt.md#dns-provider) |
| OPNsense | `opnsense` | Unbound's host overrides | [OPNsense](../opnsense.md#dns-provider) |
| pfSense | `pfsense` | The DNS Resolver's host overrides | [pfSense](../pfsense.md#dns-provider) |
| UniFi | `unifi` | The gateway's DNS Records | [UniFi](../unifi.md#dns-provider) |
| Technitium DNS Server | `technitium` | Records of a zone it has | [`technitium`](../reference/providers.md#technitium) |
| Windows DNS | `windows` | Records of a zone, by its PowerShell cmdlets | [`windows`](../reference/providers.md#windows) |
| Gravity | `gravity` | Records of a zone it hosts | [`gravity`](../reference/providers.md#gravity) |
| BIND, Knot, PowerDNS, and any server of dynamic updates | `rfc2136` | Records of a zone, by RFC 2136 updates | [`rfc2136`](../reference/providers.md#rfc2136) |
| AdGuard Home, Pi-hole | `adguardhome`, `pihole` | DNS rewrites, local DNS records | [AdGuard Home](adguard-home.md), [Pi-hole](pi-hole.md) |

Every setting of each provider is in the [providers reference](../reference/providers.md).

For a UniFi gateway, create an API key in the console, under Settings, Control Plane, Integrations, and put it in a file `unifi_api_key`. The console uses its own certificate, not one from a public authority, so give its fingerprint, which `openssl s_client -connect 192.168.1.1:443 </dev/null | openssl x509 -outform der | openssl dgst -sha256` shows:

<!-- part -->
```yaml
# In place of the zone home above.
zones:
  home:
    provider: unifi
    url: https://192.168.1.1
    api_key: ${file:unifi_api_key}
    tls_fingerprint: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    zone: lan.example.com
    remove_orphans: true
```

A self-hosted UniFi Network Application has no API keys: give the `username` and `password` of a local user instead.

## Names of your own

A router's zone has no `records` setting, unlike the resolver's. For a name of your own, such as a service at a fixed address, use a task with a [static source](../sources.md#a-name-with-fixed-addresses):

<!-- part -->
```yaml
# Added to the configuration above: files.lan.example.com, at a fixed address.
sources:
  files:
    type: static
    addresses:
      - 192.168.1.30
tasks:
  files:
    sources:
      - files
    names:
      home:
        - files
```

## Check that it works

Open the web report, at `http://192.168.1.2:8053`. Under `DNS`, it lists each name with its addresses and its last update. A name whose update fails is in red, with what the router answered.

On the router, the names are where the [table above](#which-router-or-dns-server) says, one entry for each address.

Then ask from any device on the network:

```
dig printer.lan.example.com
dig printer.lan.example.com AAAA
```

To make a bare `printer` work too, set the router's local domain, or DHCP's domain search option, to `lan.example.com`.

## Common problems

- **The update fails, and the router refuses the login.** Check the user and its password or key, and that the user may change DNS records: each router's page says what it needs.
- **The names are on the router, and a device doesn't resolve them.** The device asks another DNS server. Devices can get one over IPv6 too, from the router's advertisements or DHCPv6: check the device's DNS servers with `resolvectl status`, `ipconfig /all`, or its network settings.
- **A device has no name.** See [common problems](network-wide-names.md#common-problems), which are the same with any DNS server.
- **A name stays after its host left.** A name keeps its host's addresses for the discovery [lifetime](../discovery.md#lifetimes), an hour by default, after the host was last seen. Without `remove_orphans`, the name of a host that left while ipv6ddns was stopped stays until you remove it on the router.

## More

- [Every machine on the network by name](network-wide-names.md): with ipv6ddns answering DNS itself, without a router's DNS.
- [Names by the hosts' names](../hostnames.md): the placeholders, and what happens when hosts share a name.
- [Names for the devices of other VLANs](other-vlans.md): the hosts the router sees on every network, read by a plugin.
