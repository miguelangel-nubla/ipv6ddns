# Filtering

A task's filters choose which of the addresses [discovery](discovery.md) finds go to the task's names. Every key is in the [reference](reference/configuration.md#hosts).

## How filters combine

A task's `hosts` is a list of filters, and each filter holds rules:

- **Any filter can take an address (OR).** An address goes to the task if any filter in the list matches it.
- **Every rule in a filter must match (AND).** For example, this MAC and this kind of address.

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

A filter can have rules about the machine itself (`self`), the host's MAC (`mac`, `mac_type`), the names the host claims (`hostname`), the services the host offers (`service`), and the address (`address`).

Addresses without a MAC, such as the network's public IPv4, don't go through filters. A task gets them from the [sources](sources.md) listed in its `sources`.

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

The name gets only the device's global addresses. ULA addresses are left out.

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

A server usually needs a stable address. Requiring both `global` and `eui64` (made from the MAC) leaves out the temporary privacy addresses.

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

The name gets the addresses of device A and of device B, whichever of them is found.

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

If your ISP changes the prefix, put the subnet in the mask instead. `0:0:0:42::5/0:0:0:ffff:ffff:ffff:ffff:ffff` is interface ID `::5` in subnet `42`, under any prefix.

### 6. This machine ipv6ddns runs on

This task takes two things:

- This machine's public IPv6 addresses, leaving out the temporary ones that change every day or so.
- The network's public IPv4, from a [source](sources.md), for a server behind NAT.

Home Assistant apps, and containers on the host's network, share this machine's addresses, so their names can go in the same task.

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

## `self`

`self: true` takes the addresses of the machine ipv6ddns runs on, instead of matching a MAC. Use it for a server or a Home Assistant host: there's no MAC to look up, and nothing changes when the machine's network card does. `self: false` takes every address except those.

- The addresses are those of the interfaces discovery runs on.
- An interface without a MAC, such as a PPP link or a tunnel, isn't included (see [interfaces](discovery.md#interfaces)). Get its addresses from a [source](sources.md) instead, for example a `push` source that a script reading the interface [sends them to](sources.md#a-scripts-updates).
- When the interface loses an address, the address goes at once, not a lifetime later.
- Container bridges carry this machine's addresses too. Leave them out with `discovery.exclude_interfaces`.

See the example [this machine](#6-this-machine-ipv6ddns-runs-on).

## `mac` and `mac_type`

- **`mac`** is a MAC, or a list of them. The host's MAC must be one of them. `00-11-22-33-44-55` and `00:11:22:33:44:55` are the same MAC. For a range, such as one maker's MACs, add a mask after a `/`: `00:11:22:00:00:00/ff:ff:ff:00:00:00` takes every MAC starting with 00:11:22. Anything that isn't a MAC is an error at start.
- **`mac_type`** is a list of kinds, and the MAC must be of all of them:
  - `global`: assigned by the hardware's maker;
  - `local`: assigned by software, such as a random MAC or a virtual machine's;
  - `unicast`: of one interface;
  - `multicast`: of a group.

  Put `!` before a kind to exclude it: `"!local"` takes only MACs from the maker. Quote it, because YAML reads a bare `!` as a tag.

## `hostname`

`hostname` takes every address of a host one of whose names matches a pattern, or one of a list of them. A pattern matches in any case: `*` matches any characters, `?` matches one.

<!-- part -->
```yaml
tasks:
  tasmota:
    hosts:
      # Every Tasmota device still on its own name, such as tasmota-1a2b3c-1234
      - hostname: tasmota-*
    names:
      home:
        - "{hostname}"
```

- **The names are those DNS gets**, the names the host claims [as they are written](hostnames.md#how-a-claimed-name-is-written): `esp-1a2b3c` for a device that says `ESP_1A2B3C`, `anas-iphone` for `Ana's iPhone`. The report shows them.
- **Any of a host's names will do.** A host has a name from each source that says one: mDNS, its DHCP request, the router's leases.
- **A name proves nothing.** Any device can claim any name, so for a name that matters, use [`mac`](#mac-and-mac_type).
- **Only names from some sources** count when `hostname` is written as `pattern` and [`sources`](discovery.md#names), each a source as the report names it:

<!-- part -->
```yaml
tasks:
  esphome:
    hosts:
      # An ESP device by the name it sends over DHCP, not one any program announces over mDNS
      - hostname:
          pattern: esp-*
          sources: [dhcp, lease]
    names:
      home:
        - "{hostname}"
```

## `service`

`service` takes every address of a host that announces one of the given [services](discovery.md#services) over mDNS, named as DNS-SD names them.

- **One type, or a list of them.** The host must offer a service of one of these types. A type is an underscore, a name of up to 15 letters, digits or hyphens, then `._tcp` or `._udp`, such as `_esphomelib._tcp`. Case doesn't matter, and a trailing `.local` is allowed.
- **`type`, `instance` and `port`.** `type` is the same as above, one or a list. `instance` is a pattern that the instance name of a service of one of those types must match, in any case: `*` matches any characters, `?` matches one. `port` is a port, or a list of them, that the service must be on: it tells apart services of a type many devices share, such as `_http._tcp`. The report shows each service's port after its type.
- **`txt`** gives keys of the service's TXT record, each with a pattern its value must match, in any case, such as `note: Office*` for a printer whose location, set in the printer, starts with Office. A service without the key is not taken; a key written alone in the record has an empty value, which `"*"` matches. The report shows each service's TXT record under it.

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
  printer:
    hosts:
      # The printer whose IPP service is called Brother HL-L2350DW series
      - service:
          type: _ipp._tcp
          instance: Brother HL*
    names:
      home:
        - printer
  office:
    hosts:
      # Every printer whose location, set in the printer, starts with Office
      - service:
          type: _ipp._tcp
          txt:
            note: Office*
    names:
      home:
        - "{hostname}.office"
  synology:
    hosts:
      # A Synology NAS, by the web interface it announces on port 5000
      - service:
          type: _http._tcp
          port: 5000
    names:
      home:
        - dsm
```

A service belongs to the host, not to an address. So `service` takes or leaves all of a host's addresses, and the filter's other rules choose among them. A host is not taken before it has announced the service, or after the service has gone. The report's discovery section and `/status.json` show each host's services, with their types and instances written as here.

A name can also be made of the services themselves, with `{service}`, `{instance}` and `{txt:KEY}`: see [names from services](hostnames.md#names-from-services). They use the services the task's `service` filters select, all its filters together: for hosts whose names come from different services, write a task for each.

A name still has only the host's addresses, never the service's port: a client that connects by the name must know the port.

## `address`

| Key | Takes | Matches |
|---|---|---|
| `family` | A list of `4` and `6` | An address of one of these families. Default: both |
| `type` | A list of kinds | An address of every kind in the list, and of none written with a `!` |
| `prefix` | One network, or `address`, `source` and `plugin` | An address inside it: see [`prefix`](#prefix) |
| `mask` | A list of `VALUE/MASK` | An address that matches every one of them |
| `seen`, `not_seen` | Lists of ways | An address by how it was seen: see [`seen`](#seen-and-not_seen) |

**`family`** defaults to both, so a filter that names a device's MAC takes its IPv4 and its IPv6 addresses. For a public zone, use `type` `global` rather than a family: it keeps only addresses the internet can reach. For a local DNS, `family` `4` with `type` `private` takes a device's `192.168.x.x` address.

**`type`** takes the kinds below. Write `!kind` for "not of this kind", for example `!temporary`. The most common use is `global`, for public addresses only.

| Kind | Means |
|---|---|
| `global` | One the whole internet routes: an IPv6 address in `2000::/3`, or an IPv4 address in no reserved network |
| `private` | An IPv4 address in a private network (RFC 1918): `10/8`, `172.16/12` or `192.168/16`. For IPv6, use `ula` |
| `ula` | A unique local IPv6 address: `fc00::/7` |
| `cgnat` | An IPv4 address a provider shares among its customers: `100.64.0.0/10` |
| `link_local` | One that works only on its own link: `fe80::/10`, or `169.254.0.0/16` |
| `eui64` | An IPv6 address whose last half is made from the host's MAC, so it is stable |
| `random` | An IPv6 address whose last half is not made from the MAC: either a privacy address, or a stable address made another way, as most systems do now |
| `temporary` | A privacy address of this machine, which its system marks as temporary and replaces every day or so. Known only for [`self`](#self) addresses |
| `deprecated` | An IPv6 address in a [network](discovery.md#networks) on its way out: a router advertises the network as no longer preferred, and no router still advertises it as preferred. Left out unless asked for: see below |

An address can be of several kinds. The report and `--live` show them after the address's times, in the order of this table, and they come from the same test a filter uses: an address shown as `global eui64` is taken by `type` `global` and by `type` `eui64`.

**Link-local addresses** go to no name unless a filter asks for them with `link_local` in its `type`. Such a name would be useless to anyone on another link.

**`deprecated` addresses** go to no name either, unless a filter asks for them with `deprecated`. This needs no configuration, and handles a provider that changes the prefix, as with each new PPPoE session: the router then advertises the old network as no longer preferred for two hours or so. The hosts keep their addresses in it for that long, but nothing outside reaches them any more, so they leave their names as soon as the router says so.

- **It works only for networks whose router ipv6ddns hears**, on the links discovery runs on. An address in a network nobody advertised, or on a link only a plugin reaches, is never `deprecated`, and is taken as usual.
- **A network that another router still advertises as preferred is not on its way out**, and its addresses are taken.
- **Deprecated is not always dead.** A backup line's router may always advertise its network as no longer preferred, so hosts have an address on that line but don't use it while the main line works. That address is reachable from outside through the backup line, but is still left out by default: a name has only the addresses of the line in use, and follows it when the lines switch.
- **To publish a backup line's addresses**, ask for them. `deprecated` in `type` takes only deprecated addresses, so a name covering both lines needs two filters:

<!-- part -->
```yaml
tasks:
  nas-every-line:
    hosts:
      # The address on the line in use
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
      # And those on the lines not in use
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
            - deprecated
    names:
      home:
        - nas
```

**`mask`** is a bitwise match: in the bits that `MASK` sets, the address must equal `VALUE`.

- Each entry is `VALUE/MASK`, both full addresses of the same family. IPv4 is written with dots only, such as `0.0.0.5`, and IPv6 with colons, such as `::5`. A mask only matches addresses of its own family.
- `MASK` is an address, not a prefix length: `::1/64` is an error. For a network, use `prefix`.
- A mask compares bits, not text, so an address may be written short or in full. `::5/::ffff:ffff:ffff:ffff` takes `2001:db8:1:1::5`, but not `2001:db8:1:1:2:0:0:5`, whose interface ID is `2:0:0:5`.

| Wanted | Mask |
|---|---|
| The interface ID `::5`, whatever the prefix | `::5/::ffff:ffff:ffff:ffff` |
| The last 32 bits `dead:beef` | `::dead:beef/::ffff:ffff` |
| The last group `5` | `::5/::ffff` |
| Subnet `42` and interface ID `::5`, under any prefix the ISP delegates | `0:0:0:42::5/0:0:0:ffff:ffff:ffff:ffff:ffff` |
| The IPv4 addresses ending in `.5` | `0.0.0.5/0.0.0.255` |

## `prefix`

`prefix` takes an address by the network it is in. Written as a single network, the address must be inside it:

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

Providers change the prefix they give, and a network written out then stops matching. Written as a block, `prefix` follows whatever network a router has now:

| Key | Takes | Matches |
|---|---|---|
| `address` | One network | An address inside it, the same as writing the network alone |
| `source` | A push source | An address inside the IPv6 prefix that source's router sent last |
| `plugin` | A plugin, or a list of them | An address inside an IPv6 network advertised by the router of one of them |

If you write more than one key, the address must be inside all of them. `source` and `plugin` are IPv6 networks, so they never match an IPv4 address: if the name should have IPv4 addresses, give them a separate filter.

**`source`** names a [push source](sources.md#a-routers-updates) whose router sends its LAN prefix with its updates. Nothing matches until the router has sent one. Use it when ipv6ddns can't hear the router, for example because it runs elsewhere. On the router's own link you don't need it: the router's advertisements announce a changed prefix, and the old addresses become [`deprecated`](#address) with nothing written.

**`plugin`** names a [plugin](discovery.md#plugins) under `plugins:`, and takes the addresses in the [networks](discovery.md#networks) that plugin's router advertises to its hosts. With several internet lines, each through its own router, a device has an address on each line, and this tells them apart:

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

- **A network belongs to the plugin's router** when its advertisement is heard from one of that router's MACs, or when the plugin reads it from one of the router's interfaces and doesn't report that the router leaves it unadvertised. The plugin needs [`own_addresses`](discovery.md#the-routers-own-addresses), which is how the router's MACs and networks are known.
- **The report's `Networks:` section** shows each network with its routers, by these names.
- **A line not in use is left out, as everywhere.** A backup line's router usually advertises its network as no longer preferred, so the device's address on it is [`deprecated`](#address), and no filter takes it unless its `type` asks. The name above therefore has the address only while the satellite line is in use. To have it always, write the filter twice, once with `deprecated` in its `type`.
- **When a router stops advertising**, its network is forgotten within two hours, and the name is then empty, unless the plugin still reads the network from the router.

## `seen` and `not_seen`

`seen` and `not_seen` match an address by how it was seen.

Discovery keeps a record for each way it saw an address. Each record has its own lifetime, and the address stays as long as any of its records does. A way only matches a record that still exists.

- **`seen`** is a list of ways. The address must have a record matching each of them: one record per way, or one record matching several.
- **`not_seen`** is a list of ways. The address must have no record matching any of them.

There are two kinds of way.

**A protocol way** matches what a protocol saw:

- `protocol`: one of discovery's protocols: `ndp`, `ping`, `arp`, `mdns`, `llmnr`, `netbios`, `dhcp`, `lldp`, `ssdp`, `wsd`, `dns`.
- `way`: how the protocol saw the address. Leave it out for any way.
  - `announced`: the host said, unprompted, that the address is its own.
  - `answered`: the host replied to discovery, from the address or about it.
  - `heard`: the host used the address without discovery asking.
- `on`: an interface, or a list of them. The record must have been made on one of them.

**A `reported` way** matches an address that something other than the host reported from one of its tables:

- `by`: who reported it, one or a list. Either a plugin, by name or by type, or `kernel` for this machine's own kernel. A name, such as `router`, means only the plugin of that name under `plugins:`. A type, such as `mikrotik`, means every plugin of that type. Leave it out for anyone. Any other word is refused.
- `from`: the table it came from, one or a list: `neighbors` (a neighbor or ARP table), `leases` (the DHCP leases), or `addresses` (the router's own addresses, which a plugin reads with [`own_addresses`](discovery.md#the-routers-own-addresses)). Leave it out for any table.

A lease never finds an address on its own, because a DHCP server keeps the lease of a host that left until the lease ends. Instead, a lease is attached to an address that something else found at the lease's MAC, for as long as the plugin reads the lease. The lease never keeps the address longer than whatever found it.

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

- **A rule only applies to its own filter.** A task's filters are alternatives, so an address that one filter's `not_seen` leaves out still goes to the task if another filter takes it. To keep something out of a task, add the `not_seen` to each of the task's filters.
- **`not_seen` judges the records that exist now.** Say a host announces its address over mDNS a moment after another protocol found it. Until the announcement arrives, the address passes a `not_seen` of `mdns`, so it goes to the task for that moment. `seen` works the other way round: an address goes to the task only once it has the record wanted.

None of these tells a stable address from a temporary one: only the host knows, and it tells nobody. See [after a start](discovery.md#after-a-start) for what a restart can't find straight away.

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

`ndp` sees every IPv6 address on the links where discovery runs locally, one way or another. A host on another network, reached only through a plugin, has nothing but the plugin's report, so this filter leaves it out.

### What the host announced over mDNS

A host's mDNS responder announces the addresses the host wants to be reached at, in its name's address records. This filter takes only those:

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

An announced address is assigned to the host whose MAC it is at: discovery asks the link. An address that no host on the link has belongs to no one.

### What the router leased

This filter takes the addresses a router's DHCP server handed out, which a device keeps for its lease. It leaves out addresses the device chose itself, such as a temporary IPv6 address:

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

It needs a [plugin](discovery.md#plugins) that reads the leases from the router that hands them out. Here `mikrotik` means every MikroTik plugin; for just one, write its name under `plugins:`, such as `router`. A `mikrotik`, `linux` or `freebsd` plugin reads the leases each time it reads the router.

### Not what a server leased

This filter takes the addresses a host chose itself, for example with SLAAC, and leaves out any address a DHCPv6 server gave it:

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

## Why an address is taken or left

Three tools show what the filters did. They use the same code that writes the records, so what they say is what gets written.

**Per address**, the report and `--live` list under each discovered address the tasks that took it, as `task nas:`, with the names it went to. An address no task took shows `taken by no task`. In `/status.json` this is each address's `taken`.

**Per task**, the report's `Tasks:` section shows how many hosts each filter took, then the hosts the task took nothing from, grouped by reason:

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

- A host counts under the first filter that took one of its addresses.
- A host left out gets the reason from the filter that came nearest to taking it, the one that got furthest through its rules. Rules are tested in this order: `mac`, `mac_type`, `self`, `service`, then the address's `family`, link-local, `type`, deprecated, `prefix`, `mask`, `seen`, `not_seen`, and last `prefix`'s `source` and `plugin`.
- Hosts are shown by their first name, or by MAC, in the order of the [host list](discovery.md#the-hosts-in-the-report). After six, a list says how many more there are.
- In `/status.json` this is `tasks`, each with its `filters` and the hosts `left`, with the `filter` that came nearest and the `reason`.

**`--explain`** takes a host by its MAC, one of its addresses, one of its names, or a name a task gives it. For each filter of each task, it shows which of the host's addresses the filter takes, with the names they go to, and why it leaves each of the others:

```text
$ ipv6ddns --explain macmini
00:11:22:33:44:55 macmini: 3 addresses
    task nas:
        filter 1:
            192.168.1.55  leaves: it is not global: type global
            2001:db8::55  takes  → nas.lan
            fe80::55      leaves: it is link_local, which type doesn't ask for
```

The tasks come from the configuration as it is on disk now, so you can try a change before running it. The hosts are those the running ipv6ddns knows: `--explain` reads its `/status.json` from the configuration's [web server](web-report.md#what-it-serves), at the first of the `web` block's listener entries that answers.

- An entry on every address, such as `http://8080`, is asked on the loopback. An entry written as a network is asked at this machine's address in that network.
- An `https://` entry's certificate is not checked, because it is asked by address. Nothing is sent; only the report is read.
- Without a web server, or when none answers within 5 seconds, `--explain` says so and exits with an error.
