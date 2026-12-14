# Every machine on the network by name

Reach every device on your network by its own name, such as `nas.lan.example.com`, `printer.lan.example.com` or `laptop.lan.example.com`, from every other device. You don't give anything a static address, and you don't add or maintain a record for each host.

ipv6ddns finds the hosts on the network, learns what each one is called, and answers DNS for them itself. A new device has its name as soon as it shows up. A name follows its device when the device's addresses change: a new IPv6 prefix from the ISP, a new DHCP lease, a laptop moving from Wi-Fi to cable.

The setup is the same on a homelab server, a Raspberry Pi, or a Home Assistant machine. Running ipv6ddns as the Home Assistant app? Start with [the app's side of this guide](home-assistant/network-wide-names.md), which sends you back here.

## What you need

- **A machine on the LAN that is always on**, to run ipv6ddns. [Install it](../installation.md) as a binary, in Docker on the host's network, or as the Home Assistant app. ipv6ddns answers DNS on port 53, so nothing else on that machine may use port 53 on its LAN address. If Pi-hole or AdGuard Home runs there, have ipv6ddns write the names into it instead, as the guides for [AdGuard Home](adguard-home.md) and [Pi-hole](pi-hole.md) show.
- **Access to your router's DHCP settings**, to give the devices that machine as their DNS server.

The examples use `192.168.1.0/24` for the LAN, `192.168.1.1` for the router, and `192.168.1.2` for the machine that runs ipv6ddns. Use your own.

## The configuration

```yaml
discovery:
  ipv4: true               # look for IPv4 hosts too, by ARP; the default is IPv6 only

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
      - 192.168.1.1        # answers every other name: your router, or 1.1.1.1

zones:
  home:
    provider: resolver     # a zone ipv6ddns answers itself
    zone: lan.example.com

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

web:
  listeners:
    - web
```

What each part does:

- **`discovery`** finds the hosts. IPv6 is on by default; `ipv4: true` adds IPv4, by ARP, so names also work for devices and clients without IPv6. (IPv4 addresses from a router plugin are kept even without it.)
- **`resolvers.lan`** makes ipv6ddns a DNS server, on the machine's LAN address (the `dns://` entry of the [listener](../listeners.md) `lan`). Any name it doesn't have, such as `github.com`, it asks `upstream` and caches.
- **`zones.home`** is the zone it answers: `lan.example.com`. Use a subdomain of a domain you own, or `home.arpa`, which is [set aside for home networks](https://www.rfc-editor.org/rfc/rfc8375). Don't use `.local`. See [choosing a domain](../local-zones.md#choosing-a-domain).
- **`tasks.lan`** names every host. Its [filter](../filtering.md) takes every address of both families; link-local addresses are left out unless a filter asks for them. A filter can narrow that, for example to the hosts announcing a [service](../filtering.md#service), or to their ULA addresses only. `{hostname}` is the name the host announces. `{n}.{hostname}` numbers hosts in MAC order, `1.printer`, `2.printer`, so each has a unique name even when two announce the same one. A host alone with its name gets both `printer` and `1.printer`.
- **`web`** serves the [web report](../web-report.md): the hosts found, their names, and what the resolver answers. The report has no password: if the machine faces the internet, listen on a LAN address only, such as `http://192.168.1.2:8053`.

Where host names come from:

- Most hosts announce their name over mDNS: computers, phones, printers, Home Assistant and most smart devices.
- ipv6ddns also hears names in DHCP requests and LLDP (on Linux), and NetBIOS, LLMNR, SSDP and WS-Discovery names.
- Some devices, often IoT ones, announce no name at all. Name them from your router's DHCP leases with a [plugin](../discovery.md#plugins), or by MAC, as [below](#a-name-that-matters).
- A name that means nothing, such as `esp-1a2b3c`, is best fixed on the device: rename it, and every name follows. See [when a host's name isn't the one you want](../hostnames.md#when-a-hosts-name-isnt-the-one-you-want).

## Point the network at it

In your router's settings:

1. **Set the DHCP DNS server** (DHCP option 6) to `192.168.1.2`, and to nothing else. A client given the router as well may ask either one, and the router doesn't know these names.
2. **Optional: set the local domain**, or DHCP's domain search option, to `lan.example.com`, so that a bare `nas` works too.
3. **Handle IPv6 DNS.** Devices also get a DNS server from the router's advertisements (RDNSS) or from DHCPv6, and then ask the router, which doesn't know these names. Either:
   - turn the router's IPv6 DNS advertisement off, so the devices use the IPv4 server above; or
   - answer over IPv6 too: add the machine's IPv6 network to the listener, as `dns://fd00::/64`, and advertise the machine's address there instead of the router's. Use a stable ULA network such as `fd00::/64`, because a global prefix changes with the ISP.

Devices pick up the new settings when they renew their lease. To check one now, reconnect it.

## Check that it works

Open the web report, at `http://192.168.1.2:8053`. Under `Resolvers`, it lists the zone and how many names the zone has. Under `DNS`, it lists each name with its addresses.

Then ask from any device on the network:

```
dig printer.lan.example.com
dig printer.lan.example.com AAAA
dig -x 192.168.1.20
```

The first two commands give the printer's addresses. The third gives the printer's name back.

Before the devices use the new DNS server, ask it directly: `dig @192.168.1.2 printer.lan.example.com`. On Windows, use `nslookup printer.lan.example.com 192.168.1.2`.

## A name that matters

A host is called whatever it says it is called, and any device on the network can claim to be `nas`. When other things depend on a name, write it in the configuration, tied to the host's MAC.

<!-- part -->
```yaml
# Added to the configuration above: a task beside lan.
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          family:
            - 4
            - 6
    names:
      home:
        - nas
```

A written name also works for a device that announces no name at all. To give the name only some of the device's addresses, see [filtering](../filtering.md). The web report shows the MAC address of each host found.

## Across a restart

The resolver keeps its names in memory only, and leaves nothing behind when it stops. After a start, a name answers again once discovery finds its host again: most hosts answer the first probes, and quiet ones are found later. With `remember`, discovery saves what it found in its [state folder](../configuration.md#state), so the names answer right after a restart:

<!-- part -->
```yaml
# Added to the configuration above.
discovery:
  ipv4: true
  remember: true
```

Each saved host is kept for the rest of its lifetime, and dropped then if it hasn't been seen again: see [after a start](../discovery.md#after-a-start). In Docker, the state folder must be on a volume, or the container forgets it: the [Compose file](../installation.md#with-docker-compose) has it in `./config/state`.

## Common problems

- **`address already in use` at the start.** Another DNS server has port 53 on this machine: Pi-hole, AdGuard Home, or dnsmasq. For the first two, see the guides for [AdGuard Home](adguard-home.md) and [Pi-hole](pi-hole.md). systemd-resolved doesn't get in the way, because it only listens on `127.0.0.53`. See [port 53](../resolver.md#port-53).
- **A device has no name.** The device announces no name, or none that discovery hears. The web report lists every host found, with the names it has. A host with no name there needs a [plugin](../discovery.md#plugins) that reads the router's leases, or a [written name](#a-name-that-matters).
- **The names answer when you ask the DNS server directly, as with `dig @192.168.1.2`, but not without.** The device asks another DNS server, such as the router. Check the device's DNS servers with `resolvectl status`, `ipconfig /all`, or its network settings, and renew its lease.
- **Some names answer nothing for a while after a restart.** The resolver keeps its names in memory, so after a restart a name answers once its host is found again. To have them at once, turn on [`remember`](#across-a-restart).
- **A device's name means nothing to you**, such as `esp-1a2b3c`. Rename the device, or name it in your router, or write a name: see [when a host's name isn't the one you want](../hostnames.md#when-a-hosts-name-isnt-the-one-you-want).
- **Two devices with the same name.** Both answer as `printer`. Each also has a name of its own, `1.printer` and `2.printer`, in the order of their MACs. [Rename](../hostnames.md#when-a-hosts-name-isnt-the-one-you-want) one of the devices, or [write a name](#a-name-that-matters) for the one that matters.
- **A device's old name still answers for a while.** A name stays until discovery lets the host go, after the host's [lifetime](../discovery.md#lifetimes), an hour by default. If another device takes its address meanwhile, the old name loses that address at once. Discovery can't tell a host that left from one that is just quiet.

## Your router's DNS instead

Instead of answering the names itself, ipv6ddns can put them in your router's own DNS, or in a DNS server you already run: MikroTik, OpenWrt, OPNsense, pfSense, a UniFi gateway, Technitium, Windows DNS, Gravity, or any server that takes dynamic updates, such as BIND. Then there's no new DNS server to give the devices, and you skip [pointing the network at it](#point-the-network-at-it). The task stays the same; only the zone changes: see [every device by name, in your router's DNS](router-dns.md).

## More

- [Names from host names](../hostnames.md): the placeholders, and what happens when hosts share a name.
- [A name with fixed addresses](../sources.md#a-name-with-fixed-addresses): your own name for a service, in the router's DNS or the resolver's.
- [The resolver](../resolver.md): more zones, records of your own (`files CNAME nas`), encrypted upstream servers, and the cache.
- [Discovery](../discovery.md): how hosts and their names are found.
- [The same name inside and outside](same-name-inside-and-outside.md): a public name that the LAN gets its own addresses for.
- [Encrypted DNS for every device](encrypted-dns.md): this resolver over TLS and HTTPS, with a certificate from Let's Encrypt.
- [Names for the devices of other VLANs](other-vlans.md): hosts on networks this machine isn't on.
