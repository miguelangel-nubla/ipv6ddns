# OpenWrt

ipv6ddns works with an OpenWrt router in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps the hosts it discovers as names of the router's dnsmasq, such as `nas.lan`. Every device that uses the router as its DNS server, as they do by default, can then reach them by name.
2. **[Discovery plugin](#discovery-plugin):** it reads the router's neighbor table and DHCP leases, including the names the hosts gave.
3. **[The router's updates](#the-routers-updates):** the router sends its public addresses to ipv6ddns, as it would to a DynDNS service.

Both the provider and the plugin log in to the router's Dropbear over SSH.

## SSH

- **A key**, rather than a password: generate one for ipv6ddns, and add its public key in *System → Administration → SSH-Keys*. Point the provider's and the plugin's `identity_file` at the private key.
- **The router's host key.** Set `host_key` to its fingerprint, so nobody in between can impersonate the router. Without it, any key is accepted, and the log shows the fingerprint to set. From a trusted network:

  ```
  ssh-keyscan 192.168.1.1 | ssh-keygen -lf -
  ```

  The router has one host key of each type; the fingerprint of any of them works.
- **The user** is `root`, since OpenWrt has no other by default. The provider needs it to change the router's settings with `uci` and reload dnsmasq.

## DNS provider

```yaml
zones:
  router:
    provider: openwrt
    address: 192.168.1.1
    username: root
    identity_file: /secrets/openwrt_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    zone: lan
```

The keys are in the [providers reference](reference/providers.md#openwrt). [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

How the names are kept:

- **One `domain` section of `/etc/config/dhcp` for each address.** These are the entries listed under *Network → DHCP and DNS → Hostnames*. ipv6ddns commits them and reloads dnsmasq in the same command.
- **Everything else stays**: the sections of other names, and the host sections of static leases. Only the `domain` sections of the names ipv6ddns keeps change.
- **No TTL.** dnsmasq's names have none of their own, and the provider takes no `ttl`.
- **Case doesn't matter.** dnsmasq answers whatever the case, and ipv6ddns finds a name's sections however they are capitalized.

## Discovery plugin

```yaml
plugins:
  router:
    type: linux
    every: 1m
    address: 192.168.1.1
    username: root
    identity_file: /secrets/openwrt_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

The keys are in the [configuration reference](reference/configuration.md#type-linux).

What it reads:

- **The neighbor table**, `ip neigh`, for the address families discovery keeps: the hosts on the router's networks, including its other VLANs.
- **The DHCP leases**: dnsmasq's, `/tmp/dhcp.leases`, and the hosts file odhcpd writes for its DHCPv6 leases, `/tmp/hosts/odhcpd`. Their names become the hosts' [names](discovery.md#names). A lease alone doesn't register an address; only the neighbor table does.

## The router's updates

The router can send its public addresses to an ipv6ddns [push source](sources.md#a-routers-updates), using ddns-scripts with a custom update URL. The URL is in the [routers' table](sources.md#a-routers-updates).

On a router with several ISPs, see [multi-WAN](guides/multi-wan.md): with mwan3, each ISP's prefix must leave through its own interface.
