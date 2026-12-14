# Names for the devices of other VLANs

Name the devices on every network in the house, such as `camera.lan.example.com` on an IoT VLAN and `tv.lan.example.com` on a guest network, not only those on the network where ipv6ddns runs.

Discovery only hears hosts on its own machine's links, because neighbor discovery, ARP and mDNS don't cross a router. A device on another VLAN is never heard, so it gets no name. There are two ways to reach it:

- **A plugin that reads the router.** The router knows every host on each of its networks from its neighbor tables, and their names from its DHCP leases. ipv6ddns reads them every minute, over SSH or the router's API. Nothing changes on the network. This is the way for most networks.
- **An interface of the machine on each VLAN.** Discovery then runs there as on the LAN, hearing names in every way it can, mDNS included. This needs a switch port with the VLANs tagged, and the machine's network set up for them.

This guide adds to [every machine on the network by name](network-wide-names.md) or to [your router's DNS](router-dns.md). Set one of them up first.

## What you need

- **A router that a plugin reads**: OpenWrt or another Linux router, pfSense, OPNsense, MikroTik, NixOS, or a UniFi gateway. Its page says what the plugin needs on it: [OpenWrt](../openwrt.md#discovery-plugin), [pfSense](../pfsense.md#discovery-plugin), [OPNsense](../opnsense.md#discovery-plugin), [MikroTik](../mikrotik.md#discovery-plugin), [NixOS](../nixos.md), [UniFi](../unifi.md#discovery-plugin).
- **A login to it**: an SSH key, or a user of its API.

The examples use an OpenWrt router at `192.168.1.1`, with the LAN `192.168.1.0/24` and an IoT VLAN `192.168.20.0/24`, and `192.168.1.2` for the machine that runs ipv6ddns. Use your own.

## The configuration

Make an SSH key for ipv6ddns, `ssh-keygen -t ed25519 -f openwrt_key -N ''`, beside the configuration, and add `openwrt_key.pub` to the router, in *System → Administration → SSH-Keys*. Find the router's host key with `ssh-keyscan 192.168.1.1 | ssh-keygen -lf -`.

<!-- part -->
```yaml
# Added to the configuration of the network-wide guide.
plugins:
  router:
    type: linux
    every: 1m
    address: 192.168.1.1
    username: root
    identity_file: openwrt_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

- **`type: linux`** reads the router's neighbor table (`ip neigh`) for every network the router is on, and its DHCP leases from dnsmasq, odhcpd and Kea. The other routers have types of their own: see [plugins](../discovery.md#plugins).
- **`host_key`** is the router's fingerprint, so nothing in between can pose as the router. Without it, the log shows the fingerprint to write there.

Nothing else changes. The task `lan` of the network-wide guide takes every host, so the hosts the plugin finds get their names like the others: `{hostname}` is the name in the host's DHCP lease. A plugin's IPv4 addresses are taken even without `discovery.ipv4`.

A device on another VLAN announces its mDNS name only on its own link, which ipv6ddns doesn't hear from here, so the name in its lease is the only one it has. A device with a fixed address and no lease has no name: write one for it by its MAC, as in [a name that matters](network-wide-names.md#a-name-that-matters).

## The devices of the VLAN ask too

With ipv6ddns as the DNS server, give the devices on the other VLANs its address in their DHCP settings too, and let them reach it. On most routers, a VLAN such as an IoT or guest network can't reach the LAN, so add a firewall rule that lets it reach `192.168.1.2` on port 53, over UDP and TCP. The resolver answers every client that reaches it, unless an [`allow`](../resolver.md#allow) narrows it; if you have one, add the VLAN's network to it.

With the names in your router's DNS, the VLAN's devices ask the router as they already do, and nothing changes.

## A domain for each VLAN

To keep the IoT devices apart, as `camera.iot.example.com`, give each VLAN its own task that matches its network with a `prefix`:

<!-- part -->
```yaml
# In place of the task lan: one task, and one zone, for each network.
zones:
  home:
    provider: resolver
    zone: lan.example.com
  iot:
    provider: resolver
    zone: iot.example.com

tasks:
  lan:
    hosts:
      - address:
          prefix: 192.168.1.0/24
      - address:
          prefix: fd00:1::/64
    names:
      home:
        - "{hostname}"
  iot:
    hosts:
      - address:
          prefix: 192.168.20.0/24
      - address:
          prefix: fd00:20::/64
    names:
      iot:
        - "{hostname}"
```

The filters under `hosts` are alternatives, so each task takes a host's IPv4 address in its network and its IPv6 address in the VLAN's ULA network. A global IPv6 prefix changes with the ISP: match it with a [mask](../filtering.md#5-advanced-prefix--mask) on the VLAN's part of the address, or leave it out and give the names only IPv4 and ULA addresses.

## An interface on each VLAN instead

If the machine's port carries the VLANs tagged, add an interface for each, such as `eth0.20` for VLAN 20, with an address on it, from DHCP or fixed. Discovery runs on every interface that is up, so it hears the VLAN as it hears the LAN, mDNS names included: see [interfaces](../discovery.md#interfaces). In Docker, on the host's network, the container sees the new interface too.

The machine is then on the VLAN, and the VLAN's devices can reach it there. Keep routing off on it, as it is by default, so it doesn't join the networks the router keeps apart. Give the resolver a listener on the VLAN only if the VLAN's devices should ask it there.

## Check that it works

Open the web report. Its `Plugins` section shows the plugin, as `router (linux): 42 neighbors, 17 leases; read 12 times`, or why its reading failed. Under discovery, a host on the VLAN shows its addresses `reported by router from neighbors`, with the router's interface, and its name `reported by router from leases`.

Then ask the resolver for a device on the VLAN:

```
dig camera.lan.example.com @192.168.1.2
```

## Common problems

- **The plugin's reading fails.** The report and the log say why. Over SSH, check the key, the user, and the `host_key`: a router whose host key changed, as after a reset, is refused until you write the new one.
- **A device on the VLAN has no name.** Its name comes from its lease, and a device with a fixed address has none. Write a name by its MAC, or set a static lease with a name on the router.
- **A device on the VLAN gets its address only after a while.** The plugin reads the router once per `every`, a minute by default, and the router's neighbor table lists a host only once it has sent traffic recently.
- **The VLAN's devices don't resolve the names.** They don't reach the resolver: check the router's firewall between the VLAN and the LAN, with `dig camera.lan.example.com @192.168.1.2` from a device on the VLAN.

## More

- [Plugins](../discovery.md#plugins): every type, and the router's own addresses.
- [What the router leased](../filtering.md#what-the-router-leased): a filter of the leased addresses alone.
- [Every machine on the network by name](network-wide-names.md): the setup this guide adds to.
