# Discovery

Discovery finds the hosts on the network: their addresses, the MAC behind each address, and the names the hosts go by. The tasks' [filters](filtering.md) then choose from what it finds. Discovery needs no configuration; every key is in the [configuration reference](reference/configuration.md#discovery).

## Families

Discovery always looks for IPv6 hosts. To have it look for IPv4 hosts as well, turn it on:

```yaml
discovery:
  ipv4: true
```

What it does for each family:

- **IPv6:** every `rediscover`, one ping to all hosts on each link, and neighbor discovery, which gives each address's MAC. Before an address expires, its host is asked for it again.
- **IPv4, when on:** it listens to the ARP messages hosts send when they look each other up, and every `rediscover` it sweeps each link's network with one ARP request per address. The sweep covers the whole network up to a /22, and in a larger network the /24 around this machine's address. It is spread over a tenth of `rediscover`, at most a hundred requests a second.
- **Both:** this machine's own addresses, the kernel's neighbor table, and the [plugins](#plugins), which read the routers' tables.

`discovery.ipv4` only controls the IPv4 traffic this machine sends and listens to itself: ARP, and name queries over IPv4. IPv4 addresses learned elsewhere are kept either way: from the kernel's neighbor table, from a plugin's neighbors and leases, and from a DHCP server's [dynamic updates](guides/dhcp-server-names.md).

There are no per-protocol switches: each protocol runs where the system allows it. That needs:

- **On Linux**, the capability `CAP_NET_RAW`, to open raw sockets. ipv6ddns keeps it when it gives up root at start: see [what it runs as](installation.md#what-it-runs-as). Without it, ipv6ddns doesn't start, and says why.
- **On macOS**, root. The packet filter used for ARP, DHCP and LLDP needs it, and macOS gives the neighbors' MACs only to root and to programs signed by a known Apple developer, which the releases are not. Without root, ipv6ddns sees only this machine's own addresses and what a [plugin](#plugins) reports, and the log says why.

## Names

Discovery collects the names hosts go by, from these sources:

| Source | Named in `sources` | What it gives |
|---|---|---|
| mDNS | `mdns_reverse` | The name a host answers with when asked for the name of its address: its own name, which only its system's responder gives |
| mDNS | `mdns_address` | The owner of an address record a host announces on the link. Any program on the host can announce one, such as a dashboard or a browser hiding local addresses, so a host may have several. See [services and names](#services-and-names) |
| LLMNR | `llmnr_reverse` | A host's answer when asked for the name of its address |
| NetBIOS | `netbios` | A host's answer when asked for its names over IPv4, as `nmblookup -A` asks |
| SSDP and WS-Discovery | `ssdp`, `wsd` | The name in a device's description document, fetched from that device alone over HTTP. Televisions, printers and routers answer SSDP; Windows machines answer WS-Discovery |
| DHCP and LLDP | `dhcp`, `lldp` | What a host tells a DHCP server, and what a device announces over LLDP. Heard on Linux, and on macOS as root |
| Reverse DNS | `dns_reverse` | The name of an address, asked of the servers in `discovery.name_servers`. Not asked without them |
| [Plugins](#plugins) | `lease` | The DHCP leases of the routers they read |
| A DHCP server's dynamic DNS | `ddns` | What it sends to a resolver's [dynamic updates](guides/dhcp-server-names.md) |

A name's [`sources`](hostnames.md#choosing-a-hosts-names) and a [`hostname` filter](filtering.md#hostname) can take names from some of these only. The report shows each name with its sources, as `sources` names them.

```yaml
discovery:
  name_servers:                 # asked for the names of addresses (reverse DNS)
    - 192.168.1.1
```

Names are useful in two ways:

- When you write a filter, they tell you which host a MAC belongs to.
- A task can name its hosts by them, with a [template](hostnames.md) such as `{hostname}`.

A name is whatever the device claims, written as a single DNS label: see [how a claimed name is written](hostnames.md#how-a-claimed-name-is-written). Nothing proves it, and two hosts can claim the same name. To change a name you don't want, see [when a host's name isn't the one you want](hostnames.md#when-a-hosts-name-isnt-the-one-you-want).

Details:

- **Names are stored apart from hosts**, by the MAC they were given for, or, for reverse DNS and a DHCP server's dynamic DNS, by the address. So a name doesn't need its host to be found first: if a router's lease names a MAC nothing has found yet, the name waits, and the host gets it as soon as discovery or a plugin finds it. A host has the names of its MAC, plus the names of each address that only it has.
- **Up to 65536 names are kept.** Past that, the one heard longest ago is dropped, so names made up by the thousand can't fill the memory.
- **LLDP from a switch** comes from the port's MAC. Its name is also given to the chassis MAC in the frame, but only when that MAC has the same maker prefix (first three bytes) as the port's, so a device can't name any other host on the link.

## Services

Discovery keeps the [DNS-SD](https://www.rfc-editor.org/rfc/rfc6763) services each host announces over mDNS, such as a Chromecast's `_googlecast._tcp`, an ESPHome device's `_esphomelib._tcp` or a printer's `_ipp._tcp`. A [filter](filtering.md#service) can take hosts by them. For each service it keeps:

| What | From |
|---|---|
| Its type, as `_googlecast._tcp` | The service's name |
| Its instance, as `Living Room` | The service's name, in its own case |
| Its port, and its host, as `7cd95c112233.local` | The SRV record |
| Its text, as `id=7cd9…` | The TXT record: up to 16 keys, each key up to 32 bytes and each value up to 96 characters. The rest is cut |
| The interfaces it was heard on | |

Services come from what hosts announce unasked, and from discovery's own browse. Once every `rediscover`, a browse asks which service types are on each link, then browses each type found once on that link, however many hosts have it.

- **How long a service stays:** its records' longest lifetime, and at least 25 minutes, so the next browse renews it. A service learned from an answer to discovery's own question (mDNS cuts those lifetimes to ten seconds) stays for `discovery.lifetime`.
- **When it goes:** at once when the host says goodbye (a lifetime of zero), and with its host.
- **Limit:** up to 64 services per host. Past that, the one that ends first goes.

### Services and names

A host's mDNS name is its own host name: the name in the address record it sends for its address. A service's instance is service data, not a name. The host gets the name of its address record whether or not that name looks like the instance:

| The host | Its instance | Its name |
|---|---|---|
| avahi's default services, named `%h` | `raspberrypi` | `raspberrypi` |
| An Apple TV | `Living Room` | `Living-Room` |
| A Chromecast | `Chromecast-…` | `7cd95c112233`, as its SRV and address records say |
| An ESPHome device | `kitchen` | `kitchen` |

A made-up name, such as a Chromecast's string of hex digits or one that Home Assistant or a container generates for a service, is still the name the host answers to, so it is kept. Such hosts often send the name only alongside their services, at start, and answer with another name when asked for the name of their address. The browse of each service type hears the name again every round, so it doesn't expire and come back.

## The hosts in the report

The web report and `--live` list every host found. Hosts with a name come first, A to Z, with numbers sorted by value (`nas2` before `nas10`); hosts without a name follow, by their first address, IPv4 before IPv6. So a host keeps its place from one refresh to the next.

Each host starts with its MAC and the maker of its network card, then its names, services and addresses:

```
2c:a5:9c:11:22:33 Hangzhou Hikvision Digital Technology Co.,Ltd.
    names:
        i91bf20210111aawrf01234567                             1m0s       1h0m
            mdns_address on eth0
            llmnr_reverse                                        0s       1h0m
    services:
        HIKVISION I91BF - F01234567
            _cgi._tcp  :80                                     1m0s       1h0m
            _http._tcp :80
            _psia._tcp other.local:8080                        1m0s         0s
        Printer
            _ipp._tcp  :631                                    1m0s       1h0m
    addresses:
        192.168.1.64                                           1m0s       1h0m  private  via ndp
            ndp:answered on eth0
```

- **The two times** on a line are how long ago it was first seen and how long it has left. A line under another shows its times only where they differ from the line above.
- **The maker** comes from the IEEE's registry of MAC blocks, built into the program. A MAC set by software rather than the maker, such as a phone's private MAC, a container's or a virtual machine's, shows `locally administered`. A MAC from a block the registry doesn't list, or whose holder asked not to be named, shows alone.
- **Names** each list what said them, by the [source](#names) a name's `sources` names: `mdns_reverse on eth0`, `lease reported by router`.
- **Services** are grouped by instance, one line per service: its type, then `:port` when its target is one of the host's names, or `target:port` when it isn't.
- **Addresses** show their [kinds](filtering.md#address) after the times, as a filter's `type` names them, then how they were found, as `via ndp, router`. The words are the protocol that saw the address (`ndp`, `arp`, `ping`, `mdns`, `dhcp`…), `dhcp` for a lease a plugin reported, `router` for a plugin's neighbor table, `kernel` for this machine's neighbor table, and `own` for this machine's own address. The lines under the address give each record in full.
- **The network** of an IPv6 address is on a line under it, as `in 2001:db8:1::/64 of router`: see [networks](#networks).
- **What the tasks took** is under each address: each task that took it, as `task nas:`, with the names it went to. An address no task took says `taken by no task`: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left).
- **An address about to expire** that nothing has seen for most of its lifetime is asked for, up to three times. Meanwhile its line ends with `! checking now, 2 of 3 asked`. One within a minute of expiring that isn't being asked for ends with `! expires in 40s`. Both are amber in the page and yellow in `--live`.

The page has a `hide link-local` box that hides link-local addresses; the browser remembers it. `/status.json` has the same under `hosts`, each address with its `types`, `found_by`, `checking`, `network` and `taken`.

## Networks

Discovery also learns each link's IPv6 networks and the router each belongs to, with no configuration. It learns a network in three ways:

- **A router advertises it.** IPv6 routers announce their link's networks every few minutes, and at once when asked. Discovery listens on each interface it runs on, and asks the link's routers when the interface comes up and at every `rediscover`. The router appears in the host list at its link-local address, with the names it goes by.
- **A plugin reads it from its router.** With [`own_addresses`](#the-routers-own-addresses), a plugin reports the networks of the router's interfaces, including those of links this machine isn't on. RouterOS also says whether it advertises each.
- **This machine has an address in it.** When ipv6ddns runs on the router itself, nothing advertises the network to it, so its own interface tells of it.

The report's `Networks:` section lists each network with its owner, and under it each source that told of it:

```text
Networks: 3
    2001:db8:1::/64 of router
        advertised by router from fe80::1 on eth0                           5m10s    1h54m  slaac  default router  valid 29d23h
        reported by router on its lan                                       5m12s   59m48s
        own on eth0                                                         5m12s this machine's
    2001:db8:2::/64 of router
        reported by router on its guest                                     5m12s   59m48s
    fd00:9::/64 of this machine
        own on eth1                                                         5m12s this machine's
```

A router is named by its host's first name; without one, by the plugin that reads it, then by its MAC, or by the address it advertised from.

An advertisement's line shows what the router said:

- `slaac`: hosts make their own addresses in it.
- `dhcpv6`: hosts get their addresses from a DHCPv6 server.
- `not on-link`: its addresses are reached through the router.
- `default router`: the router routes anywhere, not only to its own networks.
- `valid` and how long the router says the network's addresses hold, which can be days. The time before it is how long ipv6ddns keeps the network without hearing of it again: two hours at most.

A plugin's line says `advertised` or `not advertised` where the router tells.

Networks are only shown; no filter uses them directly. To take the addresses of a network, filter by [`prefix`](filtering.md#prefix).

Details:

- **How long a network stays:** an advertised one, as long as its advertisement says, but no longer than two hours after the router last advertised it. A plugin's, for the [lifetime](#lifetimes) of an IPv6 address after the last reading that had it, and at once when a reading no longer lists it. This machine's own, while an interface has an address in it.
- **A network on its way out:** a router that renumbers, as when the provider gives a new prefix, advertises the old network as no longer preferred. Its line ends with `! no longer preferred`, in amber, and its addresses are of the kind `deprecated` (unless another router still advertises it as preferred), which go to no name unless a filter [asks for them](filtering.md#address). A backup line's router that always advertises its network this way shows it so for as long as it does. A network withdrawn with a lifetime of zero says `withdrawn`, and is kept, with its addresses `deprecated`, for two hours, as long as hosts may keep their addresses in it.
- **Several routers:** a network that two routers advertise, or that one advertises and a plugin reads from another, has a line for each, and is `of` both.
- **VRRP:** a router that advertises from the group's virtual address is the host at the virtual MAC, with the names said for that MAC.
- **Ignored:** an advertisement that passed through a router or doesn't come from a link-local address, as the protocol requires; a router's own link-local network; and networks past the 16th in one advertisement. At most 1024 networks are kept, with up to 16 routers each.
- **Without root on macOS,** routers aren't asked: a network is known once its router advertises it unprompted, every few minutes.
- **In `/status.json`** they are `networks`, each with the sources that `told` of it and what each said.

## Local IPv4 addresses

A device's local IPv4 address, such as `192.168.1.10`, comes with its MAC, so with `discovery.ipv4` on, discovery finds it just as it finds IPv6 addresses. Without it, a plugin or the kernel's neighbor table can still report it.

A filter takes both families unless its `address.family` names one. A task for a local DNS can take the private IPv4 alone:

```yaml
discovery:
  ipv4: true
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          family:
            - 4
          type:
            - private
    names:
      home:
        - nas
zones:
  home:
    provider: technitium
    url: http://127.0.0.1:5380
    token: ${TECHNITIUM_TOKEN}
    zone: lan.example.com
    ttl: 5m
```

For a public zone, use `address.type` `global` instead: it keeps only the addresses the internet reaches. The network's public IPv4 has no MAC, so discovery can't find it: it comes from a [source](sources.md).

## Interfaces

Discovery runs on every interface that is up, is not a loopback, has a MAC, and isn't a bridge or virtual cable for containers or virtual machines. Two keys change that:

- `interfaces` limits discovery to the interfaces you name.
- `exclude_interfaces` leaves some out.

```yaml
discovery:
  exclude_interfaces:
    - tap*
```

Each entry is a name, or a shell-style pattern:

| In a pattern | Stands for | Example |
|---|---|---|
| `*` | any characters, or none | `docker*`, `*.100` |
| `?` | any one character | `eth?` |
| `[abc]` | one of those characters | `eth[01]` |
| `[a-z]` | one character of the range | `wlan[0-9]` |
| `[!a-z]` or `[^a-z]` | one character outside the range | `en[!0-9]*` |
| `\` | the next character, literally | `eth\*` |

A pattern that can't be read, such as `eth[0`, is an error that `--check` shows.

Container and virtual machine bridges are left out automatically. Otherwise containers would count as hosts, and probes would go onto their networks. These are left out:

| Patterns | Of |
|---|---|
| `docker*`, `br-` and twelve hex digits, as `br-3f2a1b4c5d6e` | Docker |
| `veth*` | the cable of a container to its bridge |
| `cni*`, `flannel*`, `cali*`, `cilium*`, `weave*`, `kube-*` | Kubernetes |
| `podman*` | Podman |
| `virbr*`, `vnet*` | libvirt |
| `lxcbr*`, `lxdbr*`, `incusbr*` | LXC, LXD and Incus |
| `hassio` | Home Assistant's Supervisor |
| `vboxnet*`, `vmnet*` | VirtualBox and VMware |

Other bridges, such as OpenWrt's `br-lan`, a `br0` or macOS's `bridge0`, are often the LAN itself, and stay in. To run discovery on one of the interfaces above, name it in `interfaces`, such as `docker0`, or use a pattern that matches it, such as `*`. With `interfaces` set, only what it names is used.

Interfaces without a MAC, such as PPP links, WireGuard and other tunnels, are left out with their addresses: a host is identified by its MAC, and there isn't one. To publish this machine's address on such an interface, use a [source](sources.md).

None of this affects plugins, which read other machines' tables.

## Solicitation

Some addresses are never seen unless you ask for them. A host that sends from temporary privacy addresses may also have a stable one, made from its MAC, that it never uses and no router lists. Solicitation asks for it, for the hosts your filters want:

<!-- part -->
```yaml
discovery:
  solicit:
    ipv6: true
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - eui64
    names:
      home:
        - nas
```

- **Which addresses:** for each filter that names a MAC (without a mask) and the kind `eui64`, ipv6ddns works out that MAC's address in each /64 of each interface, and asks for it with a neighbor solicitation.
- **When:** every minute, and as soon as an interface has a new network, as at start; then only the new network's addresses are asked for. Solicitations share a rate of 100 a second with the address checks.
- **Off by default.** If it is on and no filter asks for such an address, the configuration is refused, since it would ask for nothing.

An address that answers is discovered like any other, as answered by NDP. One that doesn't answer is never published.

IPv4 needs no such switch: discovery already sends an ARP request to every address of a local network of a /22 or smaller, and in a larger one to the 256 around this machine's own address. A quiet host outside those is found by a [plugin](#plugins) that reads the router's table.

## What it sends

Discovery mostly listens. What it does send is kept small and spread out, so it is no burden even on Wi-Fi, which sends each broadcast at its slowest rate and wakes every device for it. On a network of 150 hosts, after the first few seconds, it sends two or three packets a second.

| What | When | How much |
|---|---|---|
| An ARP request for each address of a network | At start, then every `rediscover` | Spread over a tenth of `rediscover`, between one and 100 a second: a /24 takes two minutes with the default 20 |
| A ping to all hosts | At start, then every `rediscover` | One on each interface, from one of its global addresses, or else a unique local one, or else its link-local one |
| A check of an address nothing has shown again | Three times, near the end of its lifetime | 100 a second, shared with the questions for addresses heard without their MAC |
| A question for a host's name | While it has none, by each protocol in turn (a name only announced in an mDNS address record doesn't count: the host is still asked the name of its address), then every `rediscover`; and twice before a name expires, unless it is heard again. A protocol a host doesn't answer is asked four times less often each round, down to every six hours, until it answers or its addresses change. A protocol nobody on a link has answered after three rounds asks each host there every six hours | 10 a second, shared with re-requests of device documents |
| A request for a device's document, for SSDP and WS-Discovery | When a device answers a search and has no name, and twice before the name it gave expires | 4 at once |
| An mDNS browse for the types of services | At start, then every `rediscover` | One on each interface, over each family; then one for each type of [service](#services) found, once a round, with up to 256 types remembered |
| A [solicitation](#solicitation) | Every minute when on, and for a new network | One for each MAC in each network: 100 a second, shared with the checks |
| A router solicitation, for the link's [networks](#networks) | When an interface comes up, then every `rediscover` | One on each interface, to its routers alone |
| A question to the DHCP servers, for the [guard](alerts.md#routers-and-dhcp-servers) | 5 seconds, 2 minutes and 8 minutes after start and after an interface comes up, then every hour | One on each interface: an INFORMATION-REQUEST over IPv6, and with `ipv4` on, a DISCOVER over IPv4 |

Details:

- **Per interface,** on top of each pace above, at most 80 ARP requests, pings, checks and solicitations are sent a second, after a first burst of 16. The rest wait their turn.
- **An interface or address that comes up** gets its own sweep, ping and browse at once. One that goes and comes back within a minute of its last sweep, such as a cable replugged or a Wi-Fi link that drops, isn't swept again until that minute is over.
- **When many checks fall due together,** as when all hosts appeared at start, up to 4096 wait their turn and the rest are dropped: an address that isn't checked expires at its time.
- **When the system's interfaces can't be read,** discovery keeps the ones it had and tries again after 5 seconds, doubling the wait after each failure, up to 5 minutes. The failure alone doesn't make it probe again.

The report's `Traffic:` section shows what discovery sent and received, by interface and protocol, in total and in the last minute, and the most it sent in one second. `/metrics` has the same as `ipv6ddns_discovery_packets_sent_total`, `ipv6ddns_discovery_packets_received_total` and `ipv6ddns_discovery_busiest_second_packets`.

## Lifetimes

An address stays for `discovery.lifetime` after it was last seen, one hour by default. Then it goes, and its names' records are updated without it. Names use the same lifetime: a name stays for its lifetime after anything last said it, whether its host is there or not.

```yaml
discovery:
  lifetime: 1h
  rediscover: 20m       # how often every host is asked again; default: a third of the lifetime
```

Two exceptions end an address sooner:

- **Another device takes it.** On a link, an address belongs to one MAC at a time. When another device shows it, by answering for it, announcing it or using it, the device that had it loses it at once. So a device recreated with a new MAC, such as a container, has its address and name at the new MAC within seconds. Two devices given the same address make it move back and forth, and the log warns of it.
- **This machine loses it.** For this machine's own addresses, the ones a [`self`](filtering.md#self) filter takes, an address goes as soon as its interface loses it, as when a prefix goes away or a temporary address is replaced. Linux reports the change as it happens; macOS is asked every few seconds.

A name's records are left alone until the name's first address is found. After a start, they stay as they are until then. Once the name has had addresses and the last one goes, its records are removed.

Details:

- **Limits:** up to 65536 addresses are kept, and up to 1024 for one host. Past that, a new address waits until another goes, so addresses made up by the thousand can't fill the memory or push the real hosts out. This machine's own addresses are always kept.
- **A name nobody repeats** is asked for before it expires: once half its lifetime is left, or three `rediscover`s before it expires if that is sooner, and again at most a third of its lifetime later. So one lost answer doesn't lose the name. A name from an SSDP or WS-Discovery document is kept the same way, by asking that device for its document again.
- **TTLs are not followed.** Names heard over mDNS or in a reverse DNS answer stay for `discovery.lifetime`, whatever their record's TTL says. A host's mDNS name record lives two minutes, and dnsmasq answers reverse lookups with a TTL of zero, so following them would mean asking every host again and again.
- **mDNS goodbyes** are per address: mDNS gives a host's name in one record per address, and a goodbye removes the name from that address only. A phone that drops a temporary or ULA address keeps its name. A host that leaves, or changes its name, says goodbye for every address, and the name leaves that host at once. It stays for any other host that says it, and for this host if something else says it. A new name the host announces is its own at once.

### After a start

After a start, ipv6ddns knows nothing of what it found before, unless `remember` is on. It publishes only what it has found since.

This matters for a host with several addresses. A host answers the ping from one address, its preferred one, and sends nothing from the others. So an address it keeps beside the one it uses, such as a stable address beside temporary ones, is found only when the host sends from it. Until then, that address's record is removed, and the name has only the addresses found so far. Probing more often doesn't help, because every ping is answered from the same address. A router [plugin](#plugins) does: the router's neighbor table has every address in use on the link, quiet ones included, and the plugin finds them at its next read.

With `remember`, a restart starts from what was found before it:

```yaml
discovery:
  remember: true
```

- **The hosts are saved** in `discovery.json` in the [state folder](configuration.md#state): each address with how it was found and when it was last seen, and each name with what said it. The file is written every five minutes, and when ipv6ddns stops.
- **At start**, each comes back for what is left of its lifetime, as if ipv6ddns had kept running. One whose lifetime ended meanwhile is dropped. One not seen again is asked for, like any address before it expires, and goes at the end of its lifetime if it doesn't answer.
- **An address in an IPv6 network waits until the network is known** again, from a router's advertisement, a [plugin](#plugins), or this machine's own addresses. If the ISP changed the prefix while ipv6ddns was stopped, the old network never comes back, and its addresses are never published.
- **What is seen after the start wins:** an address another device took meanwhile stays with that device.
- **A file that can't be read** is skipped, and the log says why: discovery finds the hosts again, as without `remember`.
- **Two instances** that keep the same names each keep their own file, and agree again sooner after a restart. See [one name kept by two instances](installation.md#one-name-kept-by-two-instances).

It is off by default, because it writes to disk every five minutes: on a router's internal flash, that wear is worth weighing.

## Plugins

A plugin reads a router's tables every `every`, one minute by default. Use one to find hosts on networks that local discovery doesn't reach, such as other VLANs. A plugin also reads the router's DHCP leases, which name the hosts.

| Type | Reads | Over |
|---|---|---|
| `linux` | `ip neigh`, the leases of dnsmasq, odhcpd and Kea, and its [own addresses](#the-routers-own-addresses): [OpenWrt](openwrt.md#discovery-plugin), [NixOS](nixos.md) | SSH |
| `freebsd` | `ndp -an`, `arp -an`, the leases of ISC dhcpd, Kea and dnsmasq, and its [own addresses](#the-routers-own-addresses): [pfSense](pfsense.md#discovery-plugin), [OPNsense](opnsense.md#discovery-plugin) | SSH |
| `mikrotik` | Its IPv6 neighbors, its ARP table, its DHCP server's leases, and its [own addresses](#the-routers-own-addresses) | The API: see [MikroTik](mikrotik.md#discovery-plugin) |
| `unifi` | The clients a UniFi gateway has connected now, with their names: see [UniFi](unifi.md#discovery-plugin) | The UniFi Network API |

<!-- part -->
```yaml
plugins:
  router:
    type: linux
    every: 1m
    address: 192.168.1.1
    username: root
    identity_file: /secrets/router_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

Each type's keys are in the [reference](reference/configuration.md#plugins). Give an SSH plugin its `host_key`: without it, any host is trusted, and the log shows the fingerprint to put there.

A plugin logs in once and keeps its connection for its next readings, when they are less than five minutes apart, so the router's log has one login and not one a minute. If the connection closes, as when the router restarts, the plugin logs in again at its next reading. UniFi's keeps its session the same way.

A plugin takes only the neighbors the router has confirmed lately, so the addresses of hosts that left do expire. A lease alone finds nobody, since a router keeps the lease of a host that left: it only names the host of an address something else found.

### The router's own addresses

With `own_addresses`, a `linux`, `freebsd` or `mikrotik` plugin also reads the router's own addresses at each reading. Each becomes a host address at the MAC of its interface, so a task takes it by `mac` like any other. Use it for an address discovery never sees, such as the public IPv6 address of a WAN port for a WireGuard endpoint.

<!-- part -->
```yaml
plugins:
  router:
    type: mikrotik
    address: 192.168.88.1:8729
    username: ipv6ddns
    password: ${file:router_password}
    tls: true
    own_addresses:
      enabled: true
      virtual_macs:
        wireguard1: 02:00:00:00:00:01
tasks:
  vpn:
    hosts:
    - mac: 48:a9:8a:11:22:33
      address:
        type:
        - global
        family:
        - 6
    names:
      example:
      - vpn
```

- **Interfaces without a MAC**, such as WireGuard and PPPoE, take one from `virtual_macs`, by interface name. Use a locally administered MAC (first byte with the bit `0x02` set), such as `02:00:00:00:00:01`, and give each interface and each plugin its own. The addresses of an interface with neither a MAC nor a `virtual_macs` entry are left out, and the plugin's status says which.
- **An address the router no longer lists goes at once,** at the next reading: the router knows it is gone. If another router lists it at the same MAC, as the next master of a VRRP group does, it stays. A reading that fails removes nothing.
- **A filter's `reported.from: addresses`** takes only what routers listed as their own: see [`seen`](filtering.md#seen-and-not_seen).
- **The networks:** each IPv6 address gives its interface's network, by its prefix length, and the report's [`Networks:`](#networks) section shows it as the router's. An interface without a MAC still gives its network. An address with a full-length prefix gives none.
- **What is read:** `/ip/address` and `/ipv6/address` on RouterOS, `ip -o addr` on Linux, `ifconfig -a` on FreeBSD, with each interface's MAC. For a `linux` router, a NixOS router needs the [module](nixos.md) of the same release; the plugin's status says when the router's is older.
- **Left out:** addresses the router doesn't use (on RouterOS, those marked invalid or disabled; on Linux, `tentative` or `dadfailed`; on FreeBSD, `tentative`, `duplicated` or `detached`), link-local addresses and the loopback's.
- **VRRP and CARP:** a RouterOS backup marks the group's address invalid, so only the master's counts, at the group's virtual MAC. On FreeBSD, a CARP address counts while the router is master of its `vhid`, at CARP's MAC, `00:00:5e:00:01:` followed by the vhid. With keepalived on Linux, the address is on its own interface, at the virtual MAC keepalived gives it.

### A UniFi gateway

A `unifi` plugin reads the clients that the gateway's UniFi Network has connected now, with their addresses and names. It works with a UniFi OS console, UniFi OS Server, or a self-hosted Network Application. The setup and the login are on the [UniFi page](unifi.md#discovery-plugin), along with the gateway's DNS records.
