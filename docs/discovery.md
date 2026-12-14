# Discovery

Discovery finds the hosts on the network and their addresses, each with its MAC, and the names they go by. The tasks' [filters](filtering.md) then choose from what it finds. Every key is in the [configuration reference](reference/configuration.md#discovery).

## Families

IPv6 is looked for always. This machine looks for IPv4 hosts itself only when you turn it on:

```yaml
discovery:
  ipv4: true
```

The IPv4 addresses told otherwise are kept either way: those of the kernel's neighbor table, of a [plugin](#plugins)'s neighbors and leases, and of a DHCP server's [dynamic updates](guides/dhcp-server-names.md). `discovery.ipv4` only turns on what this machine sends and hears of IPv4 itself: ARP, and the questions for the names over IPv4.

- **IPv6:** a ping to every host of each link at once, every `rediscover`, and neighbor discovery, which tells each address's MAC. Before an address expires, its host is asked for it again.
- **IPv4, when on:** the ARP messages the hosts send, heard as they ask for each other, and a sweep of each link's networks every `rediscover`: an ARP request for each address, spread over a tenth of `rediscover` and no faster than a hundred a second, of the whole network up to a /22, and in a larger one of the /24 around this machine's address.
- **On both:** this machine's own addresses, and the kernel's neighbor table, and the [plugins](#plugins), which read the routers' tables.

The protocols have no switches: each runs where the system has it. What they need:

- **On Linux**, the right to raw sockets, the capability `CAP_NET_RAW`, which ipv6ddns keeps when it gives root up at its start: see [what it runs as](installation.md#what-it-runs-as). Without it, ipv6ddns doesn't start, and says why.
- **On macOS**, root, for the packet filter that ARP and what is heard of DHCP and LLDP use, and for the neighbors' MACs: macOS gives those to root alone, and to a program signed by a developer Apple knows, which the releases are not. Without root, ipv6ddns has this machine's own addresses and what a [plugin](#plugins) reports, and the log says why.

## Names

Discovery keeps the names the hosts go by. They come from:

| Where | How |
|---|---|
| mDNS | What a host announces to the link, and its answer when asked for the name of its address: the owner of an address record of the address it came from. See [services](#services) for how its services' names count |
| LLMNR | A host's answer when asked for the name of its address |
| NetBIOS | A host's answer when asked for its names, over IPv4, as `nmblookup -A` asks |
| SSDP and WS-Discovery | The document a device that answers a search names itself in, asked of that device alone over HTTP: a television, a printer or a router answers the first, a Windows machine the second |
| DHCP and LLDP | What a host tells a DHCP server, and what a device announces over LLDP: heard, on Linux, and on macOS as root |
| Reverse DNS | The name of an address, asked of the servers in `discovery.name_servers`, and of none without them |
| [Plugins](#plugins) | The DHCP leases of the routers they read |
| A DHCP server's dynamic DNS | What it sends to a resolver's [dynamic updates](guides/dhcp-server-names.md) |

```yaml
discovery:
  name_servers:                 # asked for the names of the addresses
    - 192.168.1.1
```

A name is whatever the device claims, cleaned into one DNS label. Nothing proves it, and two hosts can claim the same name.

A name is kept by itself, for the MAC it is said of, or for the address, of reverse DNS and a DHCP server's dynamic DNS. It doesn't wait for a host: a router's lease that names a MAC nothing has found yet is kept, and the host has the name as soon as it is found, by the discovery or by a plugin's neighbors, even with no interface to run discovery on. A host has the names of its MAC, and those of each address it alone has. Up to 65536 names are kept: past that, the one said longest ago goes, so that names made up by the thousand can't fill the memory.

A switch whose ports each have their own MAC sends LLDP from a port's MAC. Its name is then also given to the chassis MAC the frame tells, but only when that MAC has the same first three bytes, the maker's, as the port's. The chassis MAC is only the frame's claim, and this rule stops a host from naming any other host on the link with it.

The web report and `--live` list the hosts with a name first, A to Z with the numbers in a name by their value (`nas2` before `nas10`), then those without one by their first address, IPv4 before IPv6, so a host stays in its place from one refresh to the next. A host's line is its MAC and who made its card, as `2c:a5:9c:11:22:33 Hangzhou Hikvision Digital Technology Co.,Ltd.`. Under it are its names, services and addresses:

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

A line under another shows its times only where they differ from those of the line it is under: what said a name, of the name's; a record of an address, of the address's. The services are by instance: each is a line of its name with a line of each of its services under it, the types and places in columns across the host so the times line up: its type, then `:port` when the service's target is one of the host's names or `target:port` when it isn't. There the first service always shows its times, and each after it only where they differ from the first's. The web report has a box, `hide link-local`, that hides the link-local addresses with what is under them; the browser remembers it.

The web report and `--live` show a host's addresses under its MAC, each with how long ago it was first seen, how long it stays, and its [kinds](filtering.md#address), as a filter's `type` names them, as `2001:db8::5  3m10s  56m50s  global random`. `/status.json` has them as the host's `addresses`, each with its `types`, a list in the same order. Under the address is what the tasks made of it: each task that took it, as `task nas:`, with the names it went to under it; one no task took says `taken by no task`; see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left).

The web report and `--live` show after a host's MAC who made its network card, as the IEEE's registry of MAC blocks names the maker, as `b8:27:eb:12:34:56 Raspberry Pi Foundation`, or `locally administered` for a MAC that software gave rather than the maker: a phone's private address, a container's or a virtual machine's. A MAC of a block the registry doesn't list, or whose holder asked not to be named, shows alone. `/status.json` has them as the host's `maker`, `null` when there is none, and `locally_administered`, `true` or `false`. The registry is built into the program and changes with its releases; `cargo xtask oui` writes it from the IEEE's public lists.

After its kinds, a line says how the address was found, in a few words, each once in the order each first was: the protocol that saw it (`ndp`, `arp`, `ping`, `mdns`, `dhcp`...), `dhcp` of a DHCP lease a plugin reported, `router` of a plugin's neighbor table, `kernel` of this machine's, and `own` of this machine's own address, as `via ndp, router`. The records under the address say each in full.

An address nothing has seen for most of its lifetime is asked for, up to three times before it expires. While it is, its line ends with `! checking now, 2 of 3 asked`; an address within a minute of expiring that is not being asked for ends with `! expires in 40s`. Those lines are amber in the page and yellow in `--live`. `/status.json` has these as the address's `found_by`, a list of the same words, and `checking`, `null` or the probes asked and of how many, as `{"asked": 2, "of": 3}`.

The web report and `--live` show a host's names under its MAC. Each name lists what said it. `/status.json` has them as the host's `names`, with what said each under `said_by`.

Names are useful in two ways:

- When you write a filter, they tell you which host a MAC belongs to.
- A task can name its hosts by them, with a [template](hostnames.md) such as `{hostname}` among its `names`.

## Services

Discovery keeps the [DNS-SD](https://www.rfc-editor.org/rfc/rfc6763) services each host announces over mDNS, by its MAC: a Chromecast's `_googlecast._tcp`, an ESPHome device's `_esphomelib._tcp`, a printer's `_ipp._tcp`. For each it keeps:

| What | From |
|---|---|
| Its type, as `_googlecast._tcp` | The service's name |
| Its instance, as `Living Room` | The service's name, in its own case |
| Its port, and its host, as `7cd95c57e190.local` | The SRV record |
| Its text, as `id=7cd9…` | The TXT record: up to 16 keys, a key up to 32 bytes and a value up to 96 characters, the rest left out or cut |
| The interfaces it was heard on | |

They come from what discovery already hears: the services hosts announce unasked, and the answers to its browse. Each round of the browse, once every `rediscover`, the answers tell the types of services on the link, and each type is browsed once on that link, whatever number of hosts tell it. Those answers are what tells the instances.

A service stays for its records' longest lifetime, at least 25 minutes, more than a round of the browse, which says it again. One told in an answer to discovery's own question, whose lifetimes mDNS cuts to ten seconds, stays for `discovery.lifetime`. A service that says goodbye, with a lifetime of zero, goes at once, and a host's services go with the host. A host keeps up to 64: past that, the one that ends first goes.

The web report and `--live` show a host's services under its MAC, one a line. `/status.json` has them as the host's `services`, each with its `type`, `instance`, `port`, `host`, `txt`, the interfaces it was heard `on`, and `expires_in_seconds`. A [filter](filtering.md#service) can take hosts by them.

### Services and names

A host's name over mDNS is its own host name: the name of an address record it sends of the address it sends from. A service's instance is service data, not a name, and the host has the name of its address record whether it is made of the instance's or not:

| The host | Its instance | Its name |
|---|---|---|
| avahi's default services, named `%h` | `raspberrypi` | `raspberrypi` |
| An Apple TV | `Living Room` | `Living-Room` |
| A Chromecast | `Chromecast-…` | `7cd95c57e190`, as its SRV record and address record say |
| An ESPHome device | `kitchen` | `kitchen` |

A name such as a Chromecast's string of hex digits, or the one Home Assistant or a container makes up for a service, is the one its host answers for, so it is kept. Such a host often says it only beside its services, at the start, and answers for another name when asked for the name of its address. The browse of each type of service, each round, hears it again, so it doesn't expire and come back.

## Networks

Discovery also learns the IPv6 networks of the links, and which router each belongs to, so that an address such as `2001:db8:1::9` shows that it is in `2001:db8:1::/64`, the network of `router`. It needs no configuration. A network is told in three ways:

- **A router advertises it.** Every IPv6 router says the networks of its link in its router advertisements, every few minutes and at once to who asks. Discovery hears them on each interface it runs on, and asks the routers of a link when the interface comes and at every `rediscover`. The router is the host the advertisement came from: it is in the table at its link-local address, like any host, with the names it goes by.
- **A plugin reads it of its router.** With [`own_addresses`](#the-routers-own-addresses), the networks of the router's own IPv6 addresses are those of its interfaces: this is how the networks of links this machine is not on are known. RouterOS also tells whether it advertises each.
- **This machine has an address in it.** Where ipv6ddns runs on the router itself, nothing advertises the network to it, and its own interface tells of it.

The report's `Networks:` section lists them, each with whose it is, and under it each that told of it:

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

A router is called by its host's first name; without one, by the plugin that reads it, which is the one that read a network of an interface with the router's MAC, then by its MAC, or the address it advertised from. After the times, an advertisement says what the router said of the network: `slaac`, the hosts make their own addresses in it; `dhcpv6`, they get them from a DHCPv6 server; `not on-link`, its addresses are reached through the router; `default router`, the router routes to anywhere, and not only to its own networks. Then `valid` and how long the router says the network's addresses hold, which can be days: the time before it is how long ipv6ddns keeps the network without hearing of it again, two hours at most. A plugin's line says `advertised` or `not advertised` where the router tells.

Under each address of a host, in the `Discovery:` section, a line says the network it is in and whose it is, as `in 2001:db8:1::/64 of router`: the network of the most bits that has the address. An IPv4 address, a link-local one, and one in no network that was told have no such line.

- **How long it stays:** as long as its advertisement says, and no longer than two hours after its router last advertised it, whatever lifetime the advertisement gives, which is often a month. A plugin's stays for the [lifetime](#lifetimes) of an IPv6 address after the last reading that had it, and goes at once when a reading no longer lists it. This machine's own stays while an interface has an address in it.
- **A network on its way out:** a router that renumbers, as when the provider gives another prefix, advertises the old network as no longer preferred. Its line ends with `! no longer preferred`, in amber. The addresses in it are of the kind `deprecated`, unless another router advertises it as preferred still, and they go to no name unless a filter [asks for them](filtering.md#address). A router of a backup line that advertises its network so all the time has it shown this way for as long as it does. One a router takes back, with a lifetime of zero, is on its way out too, and its line says `withdrawn`: a host keeps its address of such a network for up to two hours, so the network is kept for two hours after it was last taken back, and its addresses are `deprecated` meanwhile.
- **Several routers:** a network that two routers advertise, or that one advertises and a plugin reads of another, has a line for each, and is `of` both.
- **VRRP:** a router that advertises from the group's virtual address is the host at the virtual MAC, which has the names said of that MAC.
- **What is not read:** an advertisement that passed a router, or that came from an address that is not link-local, as the protocol requires; a router's own link-local network; and more than 16 networks of one advertisement. No more than 1024 networks are kept, and 16 routers of each.
- **Without root on macOS** the routers are not asked: a network is known once its router advertises it by itself, every few minutes.

`/status.json` has them as `networks`: each with its `network` and those that `told` of it, each with `how` (`advertised`, `reported` or `own`), the router's `mac` and `names` when it is a host in the table, `first_seen_seconds_ago` and `expires_in_seconds`, and of an advertisement the interface it came `on`, the address it came `from`, `on_link`, `autonomous`, `managed`, `default_router`, `preferred_in_seconds` and `valid_in_seconds`, `null` for ever; of a plugin's, `by`, the router's `interface` and `advertised`. Each address of a host has its `network`, or `null`.

The networks are shown, and no filter uses them yet: a filter takes the addresses of a network by [`prefix`](filtering.md#address).

## Local IPv4 addresses

A device's local IPv4 address, such as `192.168.1.10`, comes with its MAC. So once `discovery.ipv4` is on, discovery finds it just as it finds IPv6 addresses, and a plugin or the kernel's neighbor table tells it without that.

A filter takes both families, unless its `address.family` says one. So a task for a public zone takes `address.type` `global`, which keeps only the addresses the internet reaches: it drops a private IPv4, a ULA and a link-local address. A task for a local DNS can take the private IPv4 alone:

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

Local discovery runs on every interface that is up, isn't a loopback, has a MAC, and isn't plainly a bridge or virtual cable of containers or virtual machines. Two keys change that:

- `interfaces` limits discovery to the interfaces you name.
- `exclude_interfaces` leaves some out.

Each entry is a name, or a pattern of names, as a shell has them:

| In a pattern | Stands for | Example |
|---|---|---|
| `*` | any characters, or none | `docker*`, `*.100` |
| `?` | any one character | `eth?` |
| `[abc]` | one of those characters | `eth[01]` |
| `[a-z]` | one character of the range | `wlan[0-9]` |
| `[!a-z]` or `[^a-z]` | one character outside the range | `en[!0-9]*` |
| `\` | the character after it, as it is | `eth\*` |

A pattern that can't be read, as `eth[0` with its `[` not closed, is an error at its key, which `--check` shows.

On a machine that runs containers or virtual machines, their bridges are left out by themselves: the containers would count as hosts, and the probes would go onto their networks, where nothing answers that is worth a name. These names are left out:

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

Other bridges, as OpenWrt's `br-lan`, a `br0` or macOS's `bridge0`, are often the LAN itself, and stay in. To run discovery on one of the interfaces above, name it in `interfaces`, by its name or a pattern that takes it, as `docker0` or `*`: with `interfaces`, only what it names is taken.

Leave out others in the same way:

```yaml
discovery:
  exclude_interfaces:
    - tap*
```

Interfaces without a MAC are left out, along with their own addresses. PPP links, WireGuard and other tunnels are such interfaces. A host is identified by its MAC, and there isn't one there. To publish this machine's address on such an interface, use a [source](sources.md).

None of this affects plugins, which read other hosts' tables.

## Solicitation

Some addresses are never seen unless you ask for them. A host that sends from its temporary privacy addresses may keep a stable one, made from its MAC, that it never uses, and that no router lists. Solicitation asks for it, for the hosts your filters want:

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

- **Which addresses:** for each filter that names a MAC, without a mask, and the kind `eui64`, ipv6ddns works out that MAC's address in each /64 of each interface, and asks for it with a neighbor solicitation.
- **When:** every minute, and as soon as an interface has a new network, as at the start: then only the new network's addresses are asked for. The solicitations wait their turn with the checks of the table, 100 a second together.
- **Off by default.** With it on and no filter that asks for such an address, the configuration is refused, as it would ask for nothing.

An address that answers is discovered like any other, as answered by NDP. One that doesn't answer is never published. IPv4 has no switch: the discovery asks by ARP every address of a local network of a /22 or smaller, 1024 addresses, and in a larger one the 256 around this machine's own address. A quiet host past those, in a larger network, is found by a [plugin](#plugins) that reads the router's table.

## What it sends

Discovery asks the network, so it sends. It keeps that small, and spread out, so that it is no burden to the network, even to Wi-Fi, which sends each broadcast at its slowest rate and wakes every device for it:

| What | When | How much |
|---|---|---|
| An ARP request for each address of a network | At the start, then every `rediscover` | Spread over a tenth of `rediscover`, between one a second and 100 a second: a /24 in two minutes of the default 20 |
| A ping to all hosts | At the start, then every `rediscover` | One on each interface, from a global address of it, or else a unique local one, or else its link-local one |
| A check of an address that nothing showed again | Three times, near the end of its lifetime | With the questions for an address heard without its MAC: 100 a second together |
| A question for a host's name | While it has none, by each protocol in turn, then again every `rediscover`; and twice before a name expires, unless it is said again. A protocol a host doesn't answer asks it four times less often each round, up to every six hours, until it answers or its addresses change; one nobody on a link ever answered, after three rounds, asks each host there every six hours | 10 a second, with the documents asked for again |
| A request of a device's document, of SSDP and WS-Discovery | When it answers a search and has no name, and twice before the name it told expires | 4 at once |
| An mDNS browse, of the types of services | At the start, then every `rediscover` | One on each interface, over each family; then one for each type of [service](#services) the answers tell, once a round, up to 256 types remembered at once |
| A [solicitation](#solicitation) | Every minute, when on, and for a new network | One for each MAC in each network, with the checks: 100 a second together |
| A router solicitation, for the link's [networks](#networks) | When an interface comes, then every `rediscover` | One on each interface, to its routers alone |
| A question to the DHCP servers, for the [guard](alerts.md#routers-and-dhcp-servers) | 5 seconds, 2 minutes and 8 minutes after the start, and after an interface comes, then every hour | One on each interface: an INFORMATION-REQUEST over IPv6, and with `ipv4` on, a DISCOVER over IPv4 |

Whatever each of these paces itself to, an interface is sent at most 80 of the ARP requests, pings, checks and solicitations, of hosts and of routers, a second together, after a first 16 at once: past that they wait their turn.

An interface or an address that comes, as at the start, has its own sweep, ping and browse at once. One that goes and comes back within a minute of its last sweep, as a cable unplugged and plugged back, or a Wi-Fi link that drops, isn't swept again before the minute is over. When the system's interfaces can't be read, discovery keeps those it had and reads them again after 5 seconds, then twice as long after each failure in a row, up to 5 minutes. Read again, they change only what differs, so nothing is asked of the network again for the failure alone.

The rest it only hears. On a network of 150 hosts, after the first few seconds, it sends two or three packets a second. When many checks fall due together, as when the hosts all came at the start, they wait their turn, up to 4096, and the rest are dropped: an address that is not checked expires at its time.

The report's `Traffic:` section shows what it sent and received, by interface and protocol, in all and in the last minute, and the most it sent in one second. `/metrics` has the same counts, as `ipv6ddns_discovery_packets_sent_total` and `ipv6ddns_discovery_packets_received_total`, and `ipv6ddns_discovery_busiest_second_packets`.

## Lifetimes

An address stays for its lifetime after it was last seen. Then it goes, and its records are updated without it. The lifetime is `discovery.lifetime`, one hour by default, and it is that of the names too: a name stays for its lifetime after it was last said, by whatever said it, whether its host is there or not.

Up to 65536 addresses are kept, and up to 1024 of one host: past that, a new address is not taken until one goes, so that addresses made up by the thousand can't fill the memory nor push the real hosts out. This machine's own addresses are always taken.

```yaml
discovery:
  lifetime: 1h
  rediscover: 20m       # every host asked for again: a third of the lifetime, without it
```

A name that nothing says again is asked for before it expires: once half its own lifetime is left, or three `rediscover`s when that is less, and again a third of its lifetime later at the latest. So one answer lost doesn't lose it. A name told by a device's document, of SSDP or WS-Discovery, is kept so too: the document is asked for again, of that device alone.

A name heard over mDNS or from a reverse DNS answer stays for `discovery.lifetime` too, whatever its record's TTL says: a host's mDNS name record lives two minutes, and dnsmasq answers reverse lookups with a TTL of zero, so keeping to them would ask every host again and again. mDNS says a host's name in a record of each of its addresses, and a goodbye, with a lifetime of zero, is of one record: so a goodbye says that address no longer has the name. A host keeps its name while mDNS said it of another of its addresses, as a phone that drops a temporary or a ULA address says goodbye to that address alone and keeps its name. A host that leaves, or takes another name, says goodbye to every address: its name goes from that host at once, as mDNS said it, and stays for any other host that says it, and for what else says it of this one. A new name it says is its own at once.

An address that another device takes is the exception: on one link an address belongs to one MAC at a time, so when another device shows it, by answering for it, announcing it or using it, the device that had it loses it at once. Its names no longer give the address of the device that took it. A device made again with a new MAC, as a container, has its address and name at the new MAC within seconds. Two devices given the same address make it move back and forth, and the log warns of it.

This machine's own addresses, the ones a [`self`](filtering.md) filter takes, are the other exception. When an interface loses an address, as when a prefix goes away or a temporary address is replaced, the address goes at once: Linux tells of the change as it happens, and macOS is asked every few seconds.

A name's records are not touched before its first address is found. After a start, they stay as they are until then. Once the name has had addresses and the last one goes, its records are removed.

### After a start

After a start, ipv6ddns knows nothing of what it found before, unless `remember` is on (below). It publishes only what it has found since.

This matters for a host with several addresses. A host answers the ping from one address, its preferred one, and sends nothing from the others. So an address the host keeps beside the one it uses, such as a stable address beside temporary ones, is found only when the host sends from it. Until then, that address's record is removed, and the name has only the addresses found so far.

Probing more often, or sooner, doesn't help, because every ping is answered from the same address. A router [plugin](#plugins) does: the router's neighbor table has every address in use on the link, quiet ones included, and the plugin finds them at its next read.

With `remember`, a restart starts from what was found before it instead:

```yaml
discovery:
  remember: true
```

- **The hosts are kept** in `discovery.json` of the [state folder](configuration.md#state): each address with how it was found and when it was last seen, and each name with what said it. The file is written every five minutes, and when ipv6ddns stops.
- **At the start**, each comes back for what is left of its lifetime, as if ipv6ddns had kept running: one whose lifetime ended while it was stopped is not taken. One not seen again is asked for, as any address is before it expires, and goes at the end of its lifetime if it doesn't answer.
- **An address of an IPv6 network waits until the network is known** again, from a router's advertisement, a [plugin](#plugins), or this machine's own addresses. If the ISP changed the prefix while ipv6ddns was stopped, the old network is never known again, and its addresses are never published.
- **An address another device took since** stays with that device: what was seen after the start counts over what the file says.
- **A file that can't be read** is passed over, and the log says why: the discovery finds the hosts again, as without `remember`.
- **Two instances** that keep the same names each keep their own file, and agree again sooner after a restart. See [one name kept by two instances](installation.md#one-name-kept-by-two-instances).

It is off by default, as it writes to disk every five minutes: on a router's internal flash, that is wear to weigh.

## Plugins

A plugin reads the tables of a router every `every`, one minute by default. Use one to find the hosts of networks that local discovery doesn't reach, such as other VLANs. A plugin also reads the router's DHCP leases, which name the hosts.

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

Each type's keys are in the [reference](reference/configuration.md#plugins). Give an SSH plugin its `host_key`: without it any host is believed, and the log tells the fingerprint to write there.

A plugin takes only the neighbors the router confirmed lately, so the addresses of hosts that left do expire. A lease finds nobody by itself, as a router keeps the lease of a host that left: it names the host of an address something else found.

### The router's own addresses

With `own_addresses`, a `linux`, `freebsd` or `mikrotik` plugin reads the router's own addresses too, at each reading. Each is a host's address at the MAC of its interface, so a task takes it by `mac` like any other: the address of a WAN port that discovery never sees, such as a public IPv6 address for a WireGuard endpoint.

<!-- part -->
```yaml
plugins:
  router:
    type: mikrotik
    address: 192.168.88.1:8729
    username: ipv6ddns
    password: "{{secret:router_password}}"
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
- **Interfaces without a MAC**, such as WireGuard and PPPoE, take one from `virtual_macs`, by the interface's name. Write a locally administered MAC, one whose first byte has the bit `0x02`, as `02:00:00:00:00:01`, and give each interface and each plugin its own. An interface with a MAC of its own needs none. The addresses of an interface with neither are left out, and the plugin's status says which.
- **Left out:** what the router doesn't use. That is an address RouterOS marks invalid or disabled, one Linux marks `tentative` or `dadfailed`, and one FreeBSD marks `tentative`, `duplicated` or `detached`. The link-local addresses and the loopback's are left out too.
- **VRRP and CARP:** a RouterOS backup marks the group's address invalid, so only the master's counts, at the group's virtual MAC. On FreeBSD a CARP address counts while the router is the master of its `vhid`, at CARP's MAC, `00:00:5e:00:01:` and the vhid. With keepalived on Linux the address is on its own interface, at the virtual MAC keepalived gives it.
- **An address the router no longer lists goes at once,** at the next reading, and not a lifetime later: the router knows it gone. If another router lists it at the same MAC, as the next master of a VRRP group does, it stays. A reading that fails removes nothing.
- **`reported.from: addresses`** in a filter takes only what routers listed as their own.
- **The networks:** each IPv6 address tells the network of its interface, by its length, which the report's [`Networks:`](#networks) section shows as the router's. An interface without a MAC tells its network too, where its addresses are left out. An address alone, of all its bits, tells of none.

`own_addresses` needs a `linux` router's read to print them: a NixOS router reads them with the [module](nixos.md) of the same release, and the plugin's status says when a router's read is older.

### A UniFi gateway

A `unifi` plugin reads the clients that the gateway's UniFi Network has connected now, with their addresses and names: of a UniFi OS console, of UniFi OS Server, or of a self-hosted Network Application. The setup, the login and what it registers are on the [UniFi page](unifi.md#discovery-plugin), with the gateway's DNS records too.
