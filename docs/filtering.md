# Filtering

A task's filters choose which of the addresses [discovery](discovery.md) finds go to the task's names. Every key is in the [reference](reference/configuration.md#hosts).

## How filters combine

A task's `hosts` is a list of filters, and each filter holds rules.

1. **Filters are alternatives (OR).** An address that any filter of the list matches goes to the task.
2. **Rules add up (AND).** An address matches a filter only if it matches every rule in it, for example this MAC and this kind of address.

```text
Address -> [ Filter 1 ] --(Match?)--> TAKEN
              OR
Address -> [ Filter 2 ] --(Match?)--> TAKEN
```

Inside a filter:

```text
Filter 1:
  MAC          == "..."  AND
  address type == global
```

<!-- part -->
```yaml
tasks:
  nas:
    hosts:
      # Filter 1: this device
      - mac: 00:11:22:33:44:55
      # Filter 2: any stable public address, of any host
      - address:
          type:
            - global
            - eui64
    names:
      home:
        - nas
```

A filter can have rules about the machine itself (`self`), the host's MAC (`mac`, `mac_type`), the services the host offers (`service`), and the address (`address`).

## `self`

`self: true` takes the addresses of the machine ipv6ddns runs on, instead of a MAC's. Use it for a server or a Home Assistant host. There's no MAC to look up, and nothing changes when the machine's network card does. `self: false` takes every address but those.

- The addresses are those of the interfaces discovery runs on.
- An interface without a MAC, such as a PPP link or a tunnel, isn't included (see [interfaces](discovery.md#interfaces)). Take its addresses from a [source](sources.md) instead, for example a `push` source that a script, which reads the interface, [puts them at](sources.md#a-scripts-updates).
- An address the interface no longer has goes at once, not a lifetime later.
- Container bridges have this machine's addresses too. Leave them out with `discovery.exclude_interfaces`.

See the example [this machine](#6-this-machine-ipv6ddns-runs-on).

## `mac` and `mac_type`

- **`mac`** is a MAC, or a list of them: the host's MAC is one of these. `00-11-22-33-44-55` and `00:11:22:33:44:55` are the same MAC. A MAC can have a mask after a `/`, for a maker's MACs, or a range: `00:11:22:00:00:00/ff:ff:ff:00:00:00` takes every MAC that starts with 00:11:22. Anything that isn't a MAC is an error at start.
- **`mac_type`** is a list of kinds the MAC is of, every one: `global`, given by the maker of the hardware; `local`, given by software, such as a random MAC or a virtual machine's; `unicast`, of one interface; or `multicast`, of a group. A kind with a `!` before it is one the MAC must not be: `"!local"` takes only MACs from the maker. Quote it, since YAML reads a bare `!` as a tag.

## `service`

`service` takes a host by the [services](discovery.md#services) it announces over mDNS, as DNS-SD names them: every address of a host that offers one.

- **One type, or a list of them.** The host offers a service of one of these types. A type is an underscore, a name of up to 15 letters, digits or hyphens, then `._tcp` or `._udp`, as `_esphomelib._tcp`, whatever its case. `.local` after it is allowed.
- **`type` and `instance`.** `type` is the same, one or a list, and `instance` a pattern the service's instance's name matches, whatever its case: `*` for any characters, `?` for one. The instance is of a service of one of the types.

<!-- part -->
```yaml
tasks:
  esphome:
    hosts:
      # Every ESPHome device
      - service: _esphomelib._tcp
        address:
          type:
            - ula
    names:
      home:
        - "{hostname}"
  living-room:
    hosts:
      # The Apple TV whose AirPlay is called Living Room
      - service:
          type: _airplay._tcp
          instance: Living*
    names:
      home:
        - tv
```

A service is the host's, not an address's: `service` takes or leaves all the host's addresses, and the other rules of the filter choose among them. A host that hasn't announced the service yet, or whose service went, is not taken. The report's discovery section, and `/status.json`, show each host's services, with their types and instances as written here.

A name template has no placeholder of a host's services: `{hostname}`, `{mac}` and `{n}` are of the host alone.

## `address`

| Key | Takes | Matches |
|---|---|---|
| `family` | A list of `4` and `6` | An address of one of these families. Default: both |
| `type` | A list of kinds | An address of every kind in the list, and of none written with a `!` |
| `prefix` | One network, or `address`, `source` and `plugin` | An address inside it: see [`prefix`](#prefix) |
| `mask` | A list of `VALUE/MASK` | An address that matches every one of them |
| `seen`, `not_seen` | Lists of ways | An address by how it was seen: see [`seen`](#seen-and-not_seen) |

**`family`** is both by default: a filter that names a device's MAC takes its IPv4 addresses and its IPv6 ones. For a public zone, take `type` `global`, which keeps only the addresses the internet reaches, and drops a private IPv4, a CGNAT one, a ULA and a link-local address. Give `4` or `6` for one family alone. For example, `family` `4` with `type` `private` takes a device's `192.168.x.x` address, for a local DNS.

**`prefix`** is a network the address must be inside: one written as it is, such as `2001:db8::/32`, or the one a router has now. See [`prefix`](#prefix).

**`type`** takes these kinds. Write `!kind` for "not of this kind", for example `!temporary`. The most common use is `global`, for public addresses only.

| Kind | Means |
|---|---|
| `global` | One the whole internet routes: an IPv6 address of `2000::/3`, or an IPv4 address of no network set apart |
| `private` | An IPv4 address of a private network (RFC 1918): `10/8`, `172.16/12` or `192.168/16`. IPv6's are `ula` |
| `ula` | A unique local IPv6 address: `fc00::/7` |
| `cgnat` | An IPv4 address a provider shares among its customers: `100.64.0.0/10` |
| `link_local` | One that works on its own link alone: `fe80::/10`, or `169.254.0.0/16` |
| `eui64` | An IPv6 address whose last half is made from the host's MAC, which is stable |
| `random` | An IPv6 address whose last half is not made from the MAC. It's a privacy address, or a stable address made another way, as most systems make them now |
| `temporary` | A privacy address of this machine, which its system marks as temporary and replaces every day or so. Known only for the [`self`](#self) addresses |
| `deprecated` | An IPv6 address of a [network](discovery.md#networks) on its way out: a router advertises the network as no longer preferred, and none as preferred still. Left out unless asked for: see below |

The report's discovery section and `--live` show each address with the kinds it is of, after its times, and `/status.json` has them as the address's `types`. They are told by the same test a filter's `type` uses, so an address shown `global eui64` is one that `type` `global`, and `type` `eui64`, take. An address can be of several, shown in the order of this table: `global`, `private`, `ula`, `cgnat`, `link_local`, `eui64`, `random`, `temporary`, `deprecated`.

A link-local address goes to no name unless a filter asks for it, with `link_local` in its `type`: a name with it would be of no use to anyone on another link.

**A `deprecated` address goes to no name either**, unless a filter asks for it with `deprecated` in its `type`. Nothing needs to be written for that. It is for a provider that changes the prefix, as with each new PPPoE session: the router then advertises the old network as no longer preferred, for two hours or so, and the hosts keep their addresses in it for that long, though nothing reaches them from outside any more. Such an address leaves its names as soon as the router says so.

- **It is known only of a network whose router ipv6ddns hears**, on the links discovery runs on. An address in a network nobody advertised, or of a link only a plugin reaches, is never `deprecated`, and is taken as before.
- **A network that another router advertises as preferred still is not on its way out**, and its addresses are taken.
- **Deprecated is not always dead.** A router of a backup line may advertise its network as no longer preferred all the time, so that the hosts have an address of that line and don't use it while the main line works. Such an address is reached from outside through the backup line, and it is left out by default too: a name then has the addresses of the line in use alone, and follows it when the lines switch.
- **To publish the addresses of a backup line**, ask for them. `deprecated` in `type` takes only those, as every kind does, so a name of both the lines takes two filters:

<!-- part -->
```yaml
tasks:
  nas-every-line:
    hosts:
      # The address of the line in use
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
      # And those of the lines that are not
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
            - deprecated
    names:
      home:
        - nas
```

**`mask`** is a bitwise match. In the bits that `MASK` sets, the address must equal `VALUE`.

- Each entry is `VALUE/MASK`, and both parts are full addresses of the same family. A part's family is the one it is written in: IPv4 with dots only, as `0.0.0.5`, and IPv6 with colons, as `::5`.
- `MASK` is an address, not a prefix length. `::1/64` is an error. For a network, use `prefix`.
- A mask compares bits, not text, so an address may be written short or in full. `::5/::ffff:ffff:ffff:ffff` takes `2001:db8:1:1::5`. It leaves out `2001:db8:1:1:2:0:0:5`, whose interface ID is `2:0:0:5`.
- A mask only matches addresses of its own family.

| Wanted | Mask |
|---|---|
| The interface ID `::5`, whatever the prefix | `::5/::ffff:ffff:ffff:ffff` |
| The last 32 bits `dead:beef` | `::dead:beef/::ffff:ffff` |
| The last group `5` | `::5/::ffff` |
| Subnet `42` and interface ID `::5`, under any prefix the ISP delegates | `0:0:0:42::5/0:0:0:ffff:ffff:ffff:ffff:ffff` |
| The IPv4 addresses ending in `.5` | `0.0.0.5/0.0.0.255` |

## `prefix`

`prefix` takes an address by the network it is in. Written as one network, the address must be inside it:

<!-- part -->
```yaml
tasks:
  web:
    hosts:
      - address:
          prefix: 2001:db8::/32
    names:
      home:
        - web
```

A provider changes the prefix it gives, so a network written out stops matching. Written as a block, `prefix` takes the network a router has now, whatever it is:

| Key | Takes | Matches |
|---|---|---|
| `address` | One network | An address inside it: the same as the network written alone |
| `source` | A push source | An address inside the IPv6 prefix that source's router sent last |
| `plugin` | A plugin, or a list of them | An address inside an IPv6 network that the router of one of them advertises |

An address must be inside every one that is written. `source` and `plugin` are of IPv6 networks, so no IPv4 address is inside them: give the IPv4 addresses a filter of their own, if the name is to have them.

**`source`** names a [push source](sources.md#a-routers-updates) whose router sends the prefix of its LAN with its updates. No address is inside it until the router has sent one. It is for a router ipv6ddns can't hear, as when it runs somewhere else: on the router's own link, a prefix that changed is told by the router's advertisements, and the old addresses are [`deprecated`](#address) with nothing written.

**`plugin`** names a [plugin](discovery.md#plugins) under `plugins:`, and takes the addresses in the [networks](discovery.md#networks) that plugin's router advertises to its hosts. With several lines to the internet, each through its own router, a device has an address of each line, and this tells them apart:

<!-- part -->
```yaml
plugins:
  fibre:
    type: mikrotik
    address: 192.168.1.1
    username: ipv6ddns
    password: ${FIBRE_PASSWORD}
    own_addresses:
      enabled: true
  satellite:
    type: mikrotik
    address: 192.168.1.2
    username: ipv6ddns
    password: ${SATELLITE_PASSWORD}
    own_addresses:
      enabled: true
tasks:
  nas-satellite:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
          prefix:
            plugin: satellite
    names:
      home:
        - nas.satellite
```

- **A network is the plugin's router's** when its advertisement is heard from a MAC of that router, or when the plugin reads it of one of the router's interfaces and doesn't say the router leaves it unadvertised. The plugin needs [`own_addresses`](discovery.md#the-routers-own-addresses): that is how the router's MACs and networks are known.
- **The report's `Networks:` section** shows each network with the routers it is of, by these names.
- **A line that is not in use is left out, as everywhere.** A backup line's router usually advertises its network as no longer preferred, so the device's address of it is [`deprecated`](#address), and no filter takes one unless its `type` asks. The name above then has the address only while the satellite line is the one in use. For a name that has it always, write the filter twice, once with `deprecated` in its `type`.
- **A router that stops advertising** has its network forgotten two hours later at most, and the name is then empty, unless the plugin still reads the network of it.

## `seen` and `not_seen`

`seen` and `not_seen` match an address by how it was seen.

Discovery keeps a record of each way it saw an address. Each record has its own lifetime, and the address stays as long as any of its records does. A way matches only a record that is still there.

- **`seen`** is a list of ways. The address must have a record that matches each of them: one record for each way, or one for several.
- **`not_seen`** is a list of ways. The address must have no record that any of them matches.

There are two kinds of way.

**A protocol's** matches what a protocol saw:

- `protocol`: one of the discovery's protocols: `ndp`, `ping`, `arp`, `mdns`, `llmnr`, `netbios`, `dhcp`, `lldp`, `ssdp`, `wsd`, `dns`.
- `way`: how the protocol saw the address. Leave it out for any way.
  - `announced`: the address was said to be the host's, unprompted.
  - `answered`: the host replied to the discovery, from the address or for it.
  - `heard`: the host used the address without the discovery asking.
- `on`: an interface, or a list of them. The record must have been made on one of them.

**A `reported` one** matches an address that something other than the host reported, from one of its tables:

- `by`: who reported it, one or a list: a plugin, by name or by type, or `kernel` for this machine's own kernel. A name, such as `router`, is the plugin of that name under `plugins:` alone. A type, such as `mikrotik`, is every plugin of that type. Leave it out for anyone. A word that is none of these is refused.
- `from`: the table it came from, one or a list: `neighbors`, a neighbor or ARP table, `leases`, the DHCP leases, or `addresses`, the router's own addresses, which a plugin reads with [`own_addresses`](discovery.md#the-routers-own-addresses). Leave it out for any table.

A lease never finds an address on its own. A lease is attached to an address that something else found at the lease's MAC, for as long as the plugin reads the lease. The lease keeps the address no longer than whatever found it does. The reason is that a server keeps the lease of a host that left until the lease ends.

When each protocol records each way:

| `protocol` | `way` | Recorded when |
|---|---|---|
| `ndp` | `announced` | The host advertises an address unasked, for example when it takes the address |
| | `answered` | It answers a solicitation |
| | `heard` | It solicits from the address |
| `ping` | `answered` | It answers the ping |
| `ssdp`, `wsd` | `answered` | It answers the search |
| `mdns` | `announced` | An mDNS answer has the address in an address record |
| | `answered` | It sends an mDNS answer from the address |
| | `heard` | It sends an mDNS question from the address |
| `arp` | `announced` | It sends a gratuitous ARP of the address |
| | `answered` | It answers an ARP request |
| | `heard` | It asks for another address from it |
| `dhcp` | `announced` | It asks its DHCP server, with the address as its own |
| | `heard` | It sends DHCPv6 from the address |
| `lldp` | `announced` | Its LLDP gives the address as its management address |
| `netbios`, `llmnr` | `answered` | It answers the question of its name |

Keep two things in mind:

- **A rule belongs to its filter.** A task's filters are alternatives. So an address that one filter leaves out with its `not_seen` still goes to the task if another filter takes it. To keep something out of a task, give the `not_seen` to each of the task's filters.
- **`not_seen` judges the records that exist now.** Say a host announces its address over mDNS a moment after another protocol found it. Until the announcement arrives, the address passes a `not_seen` of `mdns`, so it goes to the task for that moment. `seen` works the other way round: an address goes to the task only once it has the record wanted.

None of these tells a stable address from a temporary one. Only the host knows which is which, and it tells nobody. See [after a start](discovery.md#after-a-start) for what a restart can't find straight away.

### What the host itself showed

A router keeps the neighbor entry of a host that left, and reports it until the entry ages out. An address the host itself answered for, or announced, is really there now. This filter takes only such addresses:

<!-- part -->
```yaml
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          seen:
            - protocol: ndp
    names:
      home:
        - nas
```

`ndp` sees every IPv6 address on the links local discovery runs on, in one way or another. A host on another network, which only a plugin reaches, has nothing but the plugin's report, so this filter leaves it out.

### What the host announced over mDNS

A host's mDNS responder announces the addresses the host means to be reached at, in the address records of its name. This filter takes only those:

<!-- part -->
```yaml
tasks:
  mac-mini:
    hosts:
      - mac: 00:11:22:33:44:66
        address:
          seen:
            - protocol: mdns
              way: announced
    names:
      home:
        - mac-mini
```

What gets announced is up to the host's responder. Apple's announces only its stable addresses, not its temporary ones. Avahi, on Linux, announces its temporary ones too.

An address in an announcement is the host's whose MAC the address is at: discovery asks the link for it, and an address of no host on the link is no one's.

### What the router leased

This filter takes the addresses a router's DHCP server handed out, which a device keeps for its lease. It leaves out the addresses the device chose itself, such as a temporary IPv6 address:

<!-- part -->
```yaml
tasks:
  printer:
    hosts:
      - mac: 00:11:22:33:44:77
        address:
          seen:
            - reported:
                by: mikrotik
                from: leases
    names:
      home:
        - printer
```

It needs a [plugin](discovery.md#plugins) that reads the leases of the router that hands them out. Here `mikrotik` is every MikroTik plugin: for one of them alone, write its name under `plugins:`, such as `router`. A `mikrotik`, `linux` or `freebsd` plugin reads the leases each time it reads the router.

### Not what a server leased

This filter takes the addresses a host chose itself, for example with SLAAC, and leaves out an address a DHCPv6 server gave it:

<!-- part -->
```yaml
tasks:
  laptop:
    hosts:
      - mac: 00:11:22:33:44:88
        address:
          type:
            - global
          not_seen:
            - reported:
                from: leases
    names:
      home:
        - laptop
```

A lease is known only once the plugin has read it, at its next read after the address was found. Until then, the leased address goes to the task too.

Addresses without a MAC, such as the network's public IPv4, don't go through filters. A task gets them from the [sources](sources.md) it names in its `sources`.

## Why an address is taken or left

The report, `--live` and `/status.json` say what the tasks made of each address, and `--explain` says why. All of them ask the code that makes the records, so what they say is what is written.

Under each address of the hosts found are the tasks that took it, as `task nas:`, each with the names the address went to under it, one on each line. Under one that no task took is `taken by no task`. A name is in full where the configuration says its zone's name. `/status.json` has them as each address's `taken`, a list of `task`, `zone`, as the configuration calls it, and `name`.

The report's `Tasks:` section has, for each task, how many hosts each filter took, by the first filter that took one of their addresses, and the hosts it took nothing of, by reason. A host's reason is that of the filter that came nearest to taking one of its addresses: the one that got furthest through its rules, in the order a filter tests them: `mac`, `mac_type`, `self`, `service`, then the address's `family`, link-local, `type`, deprecated, `prefix`, `mask`, `seen`, `not_seen`, and last `prefix`'s `source` and `plugin`. A host is called by its first name, or by its MAC when it has none, and each list has its hosts in the order of the [discovery section](discovery.md#names): those with a name first, A to Z, then the others, by their address. After six hosts, a list says how many more there are.

```text
Tasks:
    nas: took 1 of 5 hosts
        filter 1: took 1 host:
            macmini
        left 4 hosts:
            filter 1: its MAC is none of mac (3 hosts):
                printer
                tv
                02:42:ac:11:00:02
            filter 1: it is not global: type global (1 host):
                laptop
```

`/status.json` has it as `tasks`: of each, its `filters`, each with the MACs of its `hosts`, in the order the task writes them, and the hosts `left`, each with its `mac`, the `filter` that came nearest, from 1, and the `reason`.

`--explain` takes a host by its MAC, one of its addresses, one of its names, or a name a task gives it, and says, for each filter of each task, which of its addresses the filter takes, with the names they go to, and why it leaves each other one:

```text
$ ipv6ddns --explain macmini
00:11:22:33:44:55 macmini: 3 addresses
    task nas:
        filter 1:
            192.168.1.55  leaves: it is not global: type global
            2001:db8::55  takes  → nas.lan
            fe80::55      leaves: it is link_local, which type doesn't ask for
```

The tasks are those of the configuration as it is on the disk now, so a change can be tried before it is run. The hosts are those the running ipv6ddns knows: `--explain` reads its `/status.json` from the configuration's [web server](installation.md#what-it-serves), at the first entry of the `web` block's listeners that answers. An entry on every address, as `http://8080`, is asked on the loopback; one of a network at this machine's addresses in it. An `https://` entry's certificate is not checked, as it is asked by address: nothing is sent, and only the report is read. Without a web server, or when none answers within 5 seconds, `--explain` says so and ends with an error.

## Examples

### 1. One device, by its MAC

The most common case. The name gets every address found for this device.

<!-- part -->
```yaml
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      home:
        - nas
```

### 2. Only the public addresses of a device

The name gets the device's global addresses only. ULA addresses are left out.

<!-- part -->
```yaml
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      home:
        - nas
```

### 3. A server's stable public address

A server usually needs a stable address. Requiring both `global` and `eui64`, made from the MAC, leaves out the temporary privacy addresses.

<!-- part -->
```yaml
tasks:
  server:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
            - eui64
    names:
      home:
        - server
```

### 4. Two devices for one name

The same name gets the addresses of device A and of device B, whichever of them is found.

<!-- part -->
```yaml
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55   # device A
      - mac: aa:bb:cc:dd:ee:ff   # device B
    names:
      home:
        - nas
```

### 5. Advanced: prefix + mask

The address whose interface ID is `::5`, within your static public prefix.

<!-- part -->
```yaml
tasks:
  web:
    hosts:
      - address:
          prefix: 2001:db8::/64
          mask:
            - ::5/::ffff:ffff:ffff:ffff
    names:
      home:
        - web
```

If your ISP changes the prefix, put the subnet in the mask instead. `0:0:0:42::5/0:0:0:ffff:ffff:ffff:ffff:ffff` is interface ID `::5` of subnet `42`, under any prefix.

### 6. This machine ipv6ddns runs on

This task takes two things:

- This machine's public IPv6 addresses. The temporary ones, which change every day or so, are left out.
- The network's public IPv4, from a [source](sources.md), for a server behind NAT.

Home Assistant apps, and containers on the host's network, have this machine's addresses. So their names can be names of the same task.

```yaml
sources:
  wan:
    type: dns
tasks:
  this-machine:
    hosts:
      - self: true
        address:
          type:
            - global
            - "!temporary"
    sources:
      - wan
    names:
      cloudflare:
        - server
        - "*.server"
zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 1h
discovery:
  exclude_interfaces:
    - docker*
    - br-*
    - veth*
    - hassio
```

For a local DNS, use the machine's LAN address instead: `self: true` with `address` `family` `4` and `type` `private`.
