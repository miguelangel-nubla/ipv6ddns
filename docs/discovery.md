# Discovery

Discovery finds the hosts on the network: their addresses, each with its MAC, and the names they go by. The tasks' [filters](filtering.md) then choose from what it finds. Every key is in the [configuration reference](reference/configuration.md#discovery).

## Families

Discovery always looks for IPv6 hosts. It looks for IPv4 hosts itself only when you turn it on:

```yaml
discovery:
  ipv4: true
```

IPv4 addresses learned from elsewhere are kept either way: from the kernel's neighbor table, a [plugin](#plugins)'s neighbors and leases, and a DHCP server's [dynamic updates](guides/dhcp-server-names.md). `discovery.ipv4` only turns on the IPv4 traffic this machine sends and listens to itself: ARP, and name queries over IPv4.

- **IPv6:** every `rediscover`, one ping to all hosts on each link at once, and neighbor discovery, which gives each address's MAC. Before an address expires, its host is asked for it again.
- **IPv4, when on:** the ARP messages hosts send when they look each other up, and every `rediscover` a sweep of each link's networks with one ARP request per address. The sweep covers the whole network up to a /22, and in a larger network the /24 around this machine's address. It is spread over a tenth of `rediscover`, at most a hundred a second.
- **Both:** this machine's own addresses, the kernel's neighbor table, and the [plugins](#plugins), which read the routers' tables.

The protocols have no switches: each runs where the system allows it. They need:

- **On Linux**, the right to open raw sockets, the capability `CAP_NET_RAW`. ipv6ddns keeps it when it gives up root at its start: see [what it runs as](installation.md#what-it-runs-as). Without it, ipv6ddns doesn't start, and says why.
- **On macOS**, root. The packet filter used for ARP and for listening to DHCP and LLDP needs it, and so do the neighbors' MACs: macOS gives those only to root and to programs signed by a developer Apple knows, which the releases are not. Without root, ipv6ddns has only this machine's own addresses and what a [plugin](#plugins) reports, and the log says why.

## Names

Discovery keeps the names the hosts go by. They come from:

| Where | How |
|---|---|
| mDNS | What a host announces on the link, and its answer when asked for the name of its address: the owner of an address record for the address the answer came from. See [services](#services) for how service names count |
| LLMNR | A host's answer when asked for the name of its address |
| NetBIOS | A host's answer when asked for its names over IPv4, as `nmblookup -A` asks |
| SSDP and WS-Discovery | The name in the description document of a device that answers a search, fetched from that device alone over HTTP. Televisions, printers and routers answer SSDP; Windows machines answer WS-Discovery |
| DHCP and LLDP | What a host tells a DHCP server, and what a device announces over LLDP. Heard on Linux, and on macOS as root |
| Reverse DNS | The name of an address, asked of the servers in `discovery.name_servers`; not asked without them |
| [Plugins](#plugins) | The DHCP leases of the routers they read |
| A DHCP server's dynamic DNS | What it sends to a resolver's [dynamic updates](guides/dhcp-server-names.md) |

```yaml
discovery:
  name_servers:                 # asked for the names of addresses (reverse DNS)
    - 192.168.1.1
```

A name is whatever the device claims, cleaned up into a single DNS label. Nothing proves it, and two hosts can claim the same name.

Names are useful in two ways:

- When you write a filter, they tell you which host a MAC belongs to.
- A task can name its hosts by them, with a [template](hostnames.md) such as `{hostname}` among its `names`.

Names are stored apart from hosts: by the MAC they are said for, or, for reverse DNS and a DHCP server's dynamic DNS, by the address. So a name doesn't wait for its host. If a router's lease names a MAC that nothing has found yet, the name is kept, and the host gets it as soon as it is found, by discovery or by a plugin's neighbors, even with no interface to run discovery on. A host has the names of its MAC, plus the names of each address that it alone has.

Up to 65536 names are kept. Past that, the one said longest ago is dropped, so that names made up by the thousand can't fill the memory.

A switch whose ports each have their own MAC sends LLDP from the port's MAC. Its name is then also given to the chassis MAC in the frame, but only when that MAC has the same first three bytes (the maker's) as the port's. The chassis MAC is only what the frame claims, and this rule stops a host from naming any other host on the link.

The web report and `--live` list the hosts with a name first, A to Z, with the numbers in a name sorted by value (`nas2` before `nas10`). Hosts without a name come after, by their first address, IPv4 before IPv6. So a host keeps its place from one refresh to the next. A host's line is its MAC and the maker of its network card, as `2c:a5:9c:11:22:33 Hangzhou Hikvision Digital Technology Co.,Ltd.`. Under it are its names, services and addresses:

```
2c:a5:9c:11:22:33 Hangzhou Hikvision Digital Technology Co.,Ltd.
    names:
        i91bf20210111aawrf01234567                             1m0s       1h0m
            mdns on eth0
            llmnr                                                0s       1h0m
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

- **The maker** is the one the IEEE's registry of MAC blocks names, as `b8:27:eb:12:34:56 Raspberry Pi Foundation`. A MAC that software gave rather than the maker, such as a phone's private address, a container's or a virtual machine's, shows `locally administered`. A MAC from a block the registry doesn't list, or whose holder asked not to be named, shows alone. The registry is built into the program and changes with its releases; `cargo xtask oui` writes it from the IEEE's public lists.
- **Times:** a line under another shows its times only where they differ from the line above: a name's sources from the name's, an address's records from the address's.
- **Names:** each name lists what said it.
- **Services** are grouped by instance: a line with the instance's name, and under it one line per service. The columns line up across the host so the times line up: the service's type, then `:port` when its target is one of the host's names, or `target:port` when it isn't. In each instance the first service always shows its times, and each one after it only where they differ from the first's.
- **Addresses** each show how long ago they were first seen, how long they stay, and their [kinds](filtering.md#address) as a filter's `type` names them, as `2001:db8::5  3m10s  56m50s  global random`.
- **How an address was found** follows its kinds, as `via ndp, router`: each word once, in the order each was first seen. The words are the protocol that saw it (`ndp`, `arp`, `ping`, `mdns`, `dhcp`...), `dhcp` for a DHCP lease a plugin reported, `router` for a plugin's neighbor table, `kernel` for this machine's neighbor table, and `own` for this machine's own address. The records under the address give each in full.
- **What the tasks made of an address** is under it: each task that took it, as `task nas:`, with the names it went to under that. An address no task took says `taken by no task`; see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left).
- **An address about to expire:** an address that nothing has seen for most of its lifetime is asked for, up to three times before it expires. While that happens, its line ends with `! checking now, 2 of 3 asked`. An address within a minute of expiring that is not being asked for ends with `! expires in 40s`. These lines are amber in the page and yellow in `--live`.

The web report has a `hide link-local` box that hides the link-local addresses and what is under them; the browser remembers it.

`/status.json` has, for each host:

- `maker`, `null` when there is none, and `locally_administered`, `true` or `false`.
- `names`, with what said each under `said_by`.
- `addresses`, each with `types` (a list, in the same order as the report), `found_by` (a list of the same words as `via`), and `checking`: `null`, or how many probes were asked of how many, as `{"asked": 2, "of": 3}`.

## Services

Discovery keeps the [DNS-SD](https://www.rfc-editor.org/rfc/rfc6763) services each host announces over mDNS, by the host's MAC: a Chromecast's `_googlecast._tcp`, an ESPHome device's `_esphomelib._tcp`, a printer's `_ipp._tcp`. For each it keeps:

| What | From |
|---|---|
| Its type, as `_googlecast._tcp` | The service's name |
| Its instance, as `Living Room` | The service's name, in its own case |
| Its port, and its host, as `7cd95c57e190.local` | The SRV record |
| Its text, as `id=7cd9…` | The TXT record: up to 16 keys, each key up to 32 bytes and each value up to 96 characters. The rest is left out or cut |
| The interfaces it was heard on | |

They come from what discovery already hears: the services hosts announce unasked, and the answers to its own browse. Each round of the browse, once every `rediscover`, the answers tell which types of services are on the link. Each type is then browsed once on that link, however many hosts report it. Those answers give the instances.

- **How long a service stays:** its records' longest lifetime, and at least 25 minutes, which is longer than a browse round, so the next round renews it. A service learned from an answer to discovery's own question, whose lifetimes mDNS cuts to ten seconds, stays for `discovery.lifetime`.
- **When it goes:** at once when it says goodbye (a lifetime of zero), and with its host.
- **Limit:** a host keeps up to 64 services. Past that, the one that ends first goes.

The web report and `--live` show a host's services under its MAC, one per line. `/status.json` has them as the host's `services`, each with its `type`, `instance`, `port`, `host`, `txt`, the interfaces it was heard `on`, and `expires_in_seconds`. A [filter](filtering.md#service) can take hosts by them.

### Services and names

A host's mDNS name is its own host name: the name in an address record it sends for the address it sends from. A service's instance is service data, not a name. The host gets the name of its address record whether or not that name is made from the instance:

| The host | Its instance | Its name |
|---|---|---|
| avahi's default services, named `%h` | `raspberrypi` | `raspberrypi` |
| An Apple TV | `Living Room` | `Living-Room` |
| A Chromecast | `Chromecast-…` | `7cd95c57e190`, as its SRV record and address record say |
| An ESPHome device | `kitchen` | `kitchen` |

A name such as a Chromecast's string of hex digits, or one that Home Assistant or a container makes up for a service, is the name its host answers for, so it is kept. Such a host often says it only alongside its services, at its start, and answers with another name when asked for the name of its address. The browse of each service type, every round, hears the name again, so it doesn't expire and come back.

## Networks

Discovery also learns the IPv6 networks of the links and which router each belongs to. So an address such as `2001:db8:1::9` shows that it is in `2001:db8:1::/64`, the network of `router`. It needs no configuration. A network is learned in three ways:

- **A router advertises it.** Every IPv6 router announces its link's networks in router advertisements, every few minutes, and at once when asked. Discovery listens on each interface it runs on, and asks the link's routers when the interface comes up and at every `rediscover`. The router is the host the advertisement came from: it appears in the table at its link-local address, like any host, with the names it goes by.
- **A plugin reads it from its router.** With [`own_addresses`](#the-routers-own-addresses), the networks of the router's own IPv6 addresses are those of its interfaces. This is how networks of links this machine is not on are known. RouterOS also tells whether it advertises each.
- **This machine has an address in it.** When ipv6ddns runs on the router itself, nothing advertises the network to it, so its own interface tells of it.

The report's `Networks:` section lists them, each with its owner, and under it each source that told of it:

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

A router is named by its host's first name. Without one, it is named by the plugin that reads it (the plugin that read a network on an interface with the router's MAC), then by its MAC, or by the address it advertised from.

After the times, an advertisement's line shows what the router said about the network:

- `slaac`: hosts make their own addresses in it.
- `dhcpv6`: hosts get their addresses from a DHCPv6 server.
- `not on-link`: its addresses are reached through the router.
- `default router`: the router routes anywhere, not only to its own networks.
- `valid` and how long the router says the network's addresses hold, which can be days. The time before it is how long ipv6ddns keeps the network without hearing of it again: two hours at most.

A plugin's line says `advertised` or `not advertised` where the router tells.

In the `Discovery:` section, each address of a host has a line under it with its network and the network's owner, as `in 2001:db8:1::/64 of router`. That is the longest network that contains the address. IPv4 addresses, link-local addresses, and addresses in no known network have no such line.

- **How long a network stays:** an advertised one stays as long as its advertisement says, but no longer than two hours after its router last advertised it, whatever lifetime the advertisement gives (often a month). A plugin's stays for the [lifetime](#lifetimes) of an IPv6 address after the last reading that had it, and goes at once when a reading no longer lists it. This machine's own stays while an interface has an address in it.
- **A network on its way out:** a router that renumbers, as when the provider gives a new prefix, advertises the old network as no longer preferred. Its line ends with `! no longer preferred`, in amber. Its addresses are of the kind `deprecated`, unless another router still advertises it as preferred, and they go to no name unless a filter [asks for them](filtering.md#address). A backup line's router that always advertises its network this way has it shown so for as long as it does. A network a router withdraws, with a lifetime of zero, is on its way out too, and its line says `withdrawn`. A host keeps its address in such a network for up to two hours, so the network is kept for two hours after it was last withdrawn, and its addresses are `deprecated` meanwhile.
- **Several routers:** a network that two routers advertise, or that one advertises and a plugin reads from another, has a line for each, and is `of` both.
- **VRRP:** a router that advertises from the group's virtual address is the host at the virtual MAC, which has the names said for that MAC.
- **What is ignored:** an advertisement that passed through a router, or that came from an address that is not link-local, as the protocol requires; a router's own link-local network; and networks past the 16th in one advertisement. At most 1024 networks are kept, with up to 16 routers each.
- **Without root on macOS,** routers are not asked: a network is known once its router advertises it unprompted, every few minutes.

`/status.json` has them as `networks`. Each has its `network` and the sources that `told` of it. Each source has:

- `how`: `advertised`, `reported` or `own`.
- the router's `mac` and `names`, when it is a host in the table.
- `first_seen_seconds_ago` and `expires_in_seconds`.
- for an advertisement: the interface it came `on`, the address it came `from`, `on_link`, `autonomous`, `managed`, `default_router`, and `preferred_in_seconds` and `valid_in_seconds` (`null` for forever).
- for a plugin's: `by`, the router's `interface`, and `advertised`.

Each address of a host has its `network`, or `null`.

The networks are only shown; no filter uses them yet. To take the addresses of a network, filter by [`prefix`](filtering.md#address).

## Local IPv4 addresses

A device's local IPv4 address, such as `192.168.1.10`, comes with its MAC. So with `discovery.ipv4` on, discovery finds it just as it finds IPv6 addresses. Without it, a plugin or the kernel's neighbor table can still report it.

A filter takes both families unless its `address.family` names one. So a task for a public zone takes `address.type` `global`, which keeps only the addresses the internet reaches: it drops private IPv4, ULA and link-local addresses. A task for a local DNS can take the private IPv4 alone:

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

The network's public IPv4 has no MAC, so discovery can't find it. It comes from a [source](sources.md).

## Interfaces

Local discovery runs on every interface that is up, is not a loopback, has a MAC, and is not obviously a bridge or virtual cable for containers or virtual machines. Two keys change that:

- `interfaces` limits discovery to the interfaces you name.
- `exclude_interfaces` leaves some out.

Each entry is a name, or a shell-style pattern of names:

| In a pattern | Stands for | Example |
|---|---|---|
| `*` | any characters, or none | `docker*`, `*.100` |
| `?` | any one character | `eth?` |
| `[abc]` | one of those characters | `eth[01]` |
| `[a-z]` | one character of the range | `wlan[0-9]` |
| `[!a-z]` or `[^a-z]` | one character outside the range | `en[!0-9]*` |
| `\` | the character after it, as it is | `eth\*` |

A pattern that can't be read, such as `eth[0` with its `[` not closed, is an error at its key, which `--check` shows.

On a machine that runs containers or virtual machines, their bridges are left out automatically. Otherwise the containers would count as hosts, and the probes would go onto their networks, where nothing worth a name answers. These names are left out:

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

Other bridges, such as OpenWrt's `br-lan`, a `br0` or macOS's `bridge0`, are often the LAN itself, and stay in. To run discovery on one of the interfaces above, name it in `interfaces`, by its name or by a pattern that matches it, such as `docker0` or `*`. With `interfaces` set, only what it names is used.

Leave out others the same way:

```yaml
discovery:
  exclude_interfaces:
    - tap*
```

Interfaces without a MAC are left out, along with their own addresses. PPP links, WireGuard and other tunnels are such interfaces. A host is identified by its MAC, and there isn't one there. To publish this machine's address on such an interface, use a [source](sources.md).

None of this affects plugins, which read other hosts' tables.

## Solicitation

Some addresses are never seen unless you ask for them. A host that sends from temporary privacy addresses may also have a stable one, made from its MAC, that it never uses and that no router lists. Solicitation asks for it, for the hosts your filters want:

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
- **When:** every minute, and as soon as an interface has a new network, as at the start; then only the new network's addresses are asked for. The solicitations share a rate of 100 a second with the address checks.
- **Off by default.** If it is on and no filter asks for such an address, the configuration is refused, as it would ask for nothing.

An address that answers is discovered like any other, as answered by NDP. One that doesn't answer is never published.

IPv4 has no such switch: discovery already sends an ARP request to every address of a local network of a /22 or smaller (1024 addresses), and in a larger one to the 256 around this machine's own address. A quiet host outside those, in a larger network, is found by a [plugin](#plugins) that reads the router's table.

## What it sends

Discovery has to send to ask the network. It keeps that small and spread out, so that it is no burden on the network, even on Wi-Fi, which sends each broadcast at its slowest rate and wakes every device for it:

| What | When | How much |
|---|---|---|
| An ARP request for each address of a network | At the start, then every `rediscover` | Spread over a tenth of `rediscover`, between one and 100 a second: a /24 takes two minutes with the default 20 |
| A ping to all hosts | At the start, then every `rediscover` | One on each interface, from one of its global addresses, or else a unique local one, or else its link-local one |
| A check of an address that nothing has shown again | Three times, near the end of its lifetime | 100 a second, shared with the questions for addresses heard without their MAC |
| A question for a host's name | While it has none, by each protocol in turn, then again every `rediscover`; and twice before a name expires, unless it is said again. A protocol a host doesn't answer is asked four times less often each round, up to every six hours, until it answers or its addresses change. A protocol nobody on a link has answered after three rounds asks each host there every six hours | 10 a second, shared with re-requests of device documents |
| A request for a device's document, for SSDP and WS-Discovery | When a device answers a search and has no name, and twice before the name it gave expires | 4 at once |
| An mDNS browse for the types of services | At the start, then every `rediscover` | One on each interface, over each family; then one for each type of [service](#services) the answers tell, once a round, with up to 256 types remembered at once |
| A [solicitation](#solicitation) | Every minute when on, and for a new network | One for each MAC in each network: 100 a second, shared with the checks |
| A router solicitation, for the link's [networks](#networks) | When an interface comes up, then every `rediscover` | One on each interface, to its routers alone |
| A question to the DHCP servers, for the [guard](alerts.md#routers-and-dhcp-servers) | 5 seconds, 2 minutes and 8 minutes after the start and after an interface comes up, then every hour | One on each interface: an INFORMATION-REQUEST over IPv6, and with `ipv4` on, a DISCOVER over IPv4 |

On top of each of these paces, an interface is sent at most 80 ARP requests, pings, checks and solicitations (to hosts and routers together) a second, after a first burst of 16. Past that, they wait their turn.

An interface or address that comes up, as at the start, gets its own sweep, ping and browse at once. One that goes and comes back within a minute of its last sweep, such as a cable unplugged and plugged back in, or a Wi-Fi link that drops, isn't swept again until that minute is over.

When the system's interfaces can't be read, discovery keeps the ones it had and tries again after 5 seconds, then twice as long after each failure in a row, up to 5 minutes. When it reads them again, only what differs changes, so the failure alone doesn't make it ask the network anything again.

Everything else, discovery only listens to. On a network of 150 hosts, after the first few seconds, it sends two or three packets a second. When many checks fall due together, as when all the hosts appeared at the start, up to 4096 wait their turn and the rest are dropped: an address that isn't checked expires at its time.

The report's `Traffic:` section shows what discovery sent and received, by interface and protocol, in total and in the last minute, and the most it sent in one second. `/metrics` has the same counts, as `ipv6ddns_discovery_packets_sent_total` and `ipv6ddns_discovery_packets_received_total`, and `ipv6ddns_discovery_busiest_second_packets`.

## Lifetimes

An address stays for its lifetime after it was last seen. Then it goes, and its records are updated without it. The lifetime is `discovery.lifetime`, one hour by default. Names use the same lifetime: a name stays for its lifetime after anything last said it, whether its host is there or not.

Up to 65536 addresses are kept, and up to 1024 for one host. Past that, a new address is not taken until another goes, so that addresses made up by the thousand can't fill the memory or push the real hosts out. This machine's own addresses are always taken.

```yaml
discovery:
  lifetime: 1h
  rediscover: 20m       # how often every host is asked again; default: a third of the lifetime
```

A name that nothing says again is asked for before it expires: once half its lifetime is left, or three `rediscover`s before it expires if that is sooner, and again at most a third of its lifetime later. So one lost answer doesn't lose the name. A name from a device's SSDP or WS-Discovery document is kept the same way: the document is asked for again, from that device alone.

Names heard over mDNS or in a reverse DNS answer also stay for `discovery.lifetime`, whatever their record's TTL says. A host's mDNS name record lives two minutes, and dnsmasq answers reverse lookups with a TTL of zero, so following them would ask every host again and again.

mDNS gives a host's name in one record per address, and a goodbye (a lifetime of zero) applies to one record: it says that address no longer has the name. So a host keeps its name while mDNS still gives it for another of its addresses. A phone that drops a temporary or ULA address says goodbye for that address alone, and keeps its name. A host that leaves, or changes its name, says goodbye for every address: the name leaves that host at once. It stays for any other host that says it, and for this host if something else says it. A new name the host announces is its own at once.

There are two exceptions to the lifetime:

- **An address another device takes.** On a link, an address belongs to one MAC at a time. So when another device shows it, by answering for it, announcing it or using it, the device that had it loses it at once, and its names no longer give that address. A device recreated with a new MAC, such as a container, has its address and name at the new MAC within seconds. Two devices given the same address make it move back and forth, and the log warns of it.
- **This machine's own addresses,** the ones a [`self`](filtering.md) filter takes. When an interface loses an address, as when a prefix goes away or a temporary address is replaced, the address goes at once: Linux reports the change as it happens, and macOS is asked every few seconds.

A name's records are not touched before its first address is found. After a start, they stay as they are until then. Once the name has had addresses and the last one goes, its records are removed.

### After a start

After a start, ipv6ddns knows nothing of what it found before, unless `remember` is on (below). It publishes only what it has found since.

This matters for a host with several addresses. A host answers the ping from one address, its preferred one, and sends nothing from the others. So an address the host keeps beside the one it uses, such as a stable address beside temporary ones, is found only when the host sends from it. Until then, that address's record is removed, and the name has only the addresses found so far.

Probing more often, or sooner, doesn't help, because every ping is answered from the same address. A router [plugin](#plugins) does help: the router's neighbor table has every address in use on the link, quiet ones included, and the plugin finds them at its next read.

With `remember`, a restart starts from what was found before it:

```yaml
discovery:
  remember: true
```

- **The hosts are saved** in `discovery.json` in the [state folder](configuration.md#state): each address with how it was found and when it was last seen, and each name with what said it. The file is written every five minutes, and when ipv6ddns stops.
- **At the start**, each comes back for what is left of its lifetime, as if ipv6ddns had kept running. One whose lifetime ended while it was stopped is dropped. One not seen again is asked for, like any address before it expires, and goes at the end of its lifetime if it doesn't answer.
- **An address in an IPv6 network waits until the network is known** again, from a router's advertisement, a [plugin](#plugins), or this machine's own addresses. If the ISP changed the prefix while ipv6ddns was stopped, the old network is never known again, and its addresses are never published.
- **An address another device took since** stays with that device: what is seen after the start wins over what the file says.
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

A plugin takes only the neighbors the router has confirmed lately, so the addresses of hosts that left do expire. A lease alone finds nobody, since a router keeps the lease of a host that left: it only names the host of an address something else found.

### The router's own addresses

With `own_addresses`, a `linux`, `freebsd` or `mikrotik` plugin also reads the router's own addresses at each reading. Each becomes a host's address at the MAC of its interface, so a task takes it by `mac` like any other. Use it for the address of a WAN port that discovery never sees, such as a public IPv6 address for a WireGuard endpoint.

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

- **What is read:** `/ip/address` and `/ipv6/address` on RouterOS, `ip -o addr` on Linux, `ifconfig -a` on FreeBSD, with each interface's MAC.
- **Interfaces without a MAC**, such as WireGuard and PPPoE, take one from `virtual_macs`, by interface name. Use a locally administered MAC, one whose first byte has the bit `0x02` set, such as `02:00:00:00:00:01`, and give each interface and each plugin its own. An interface with a MAC of its own needs none. The addresses of an interface with neither are left out, and the plugin's status says which.
- **Left out:** addresses the router doesn't use: on RouterOS, those marked invalid or disabled; on Linux, `tentative` or `dadfailed`; on FreeBSD, `tentative`, `duplicated` or `detached`. Link-local addresses and the loopback's are left out too.
- **VRRP and CARP:** a RouterOS backup marks the group's address invalid, so only the master's counts, at the group's virtual MAC. On FreeBSD, a CARP address counts while the router is the master of its `vhid`, at CARP's MAC, `00:00:5e:00:01:` followed by the vhid. With keepalived on Linux, the address is on its own interface, at the virtual MAC keepalived gives it.
- **An address the router no longer lists goes at once,** at the next reading, not a lifetime later: the router knows it is gone. If another router lists it at the same MAC, as the next master of a VRRP group does, it stays. A reading that fails removes nothing.
- **`reported.from: addresses`** in a filter takes only what routers listed as their own.
- **The networks:** each IPv6 address gives the network of its interface, by its prefix length, and the report's [`Networks:`](#networks) section shows it as the router's. An interface without a MAC still gives its network, even though its addresses are left out. An address with a full-length prefix gives no network.

For a `linux` router, `own_addresses` needs the router's read to print them: a NixOS router reads them with the [module](nixos.md) of the same release, and the plugin's status says when a router's read is older.

### A UniFi gateway

A `unifi` plugin reads the clients that the gateway's UniFi Network has connected now, with their addresses and names. It works with a UniFi OS console, UniFi OS Server, or a self-hosted Network Application. The setup, the login and what it registers are on the [UniFi page](unifi.md#discovery-plugin), along with the gateway's DNS records.
