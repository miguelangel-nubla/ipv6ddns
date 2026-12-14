# Configuration reference

<!-- Made of the code by `cargo xtask reference`: edit the configuration's types and their comments, not this page. -->

The configuration file is YAML. Every text takes `${NAME}`, an environment variable, and `${file:PATH}`, a file's content: see [secrets](../configuration.md#secrets). A duration is `90s`, `5m`, `1h30m` or `2d`, or a number of seconds written as a number. A key that is not here is an error. The schema is [`config.schema.json`](config.schema.json), for an editor: put `# yaml-language-server: $schema=https://raw.githubusercontent.com/miguelangel-nubla/ipv6ddns/main/docs/reference/config.schema.json` at the top of the file.

## Top level

| Key | Takes | |
|---|---|---|
| [`log`](#log) | object | What the log says, and how it is written. |
| [`discovery`](#discovery) | object | How the hosts of the network are found: on which interfaces, by which protocols, and for how long an address is kept. |
| [`plugins`](#plugins) | by name | Routers that tell the hosts they know of, from their tables of neighbors and of DHCP leases: by a name of your choice. |
| [`sources`](#sources) | by name | Addresses that come from elsewhere than a host, as the network's public IPv4: by a name of your choice, which tasks name. |
| [`zones`](#zones) | by name | The DNS zones names are kept in: each at a provider, or answered by ipv6ddns's own resolvers. By a name of your choice, which tasks name. |
| [`listeners`](#listeners) | by name | Where the resolvers, the web server and Home Assistant's device listen: each a list of addresses, by a name of your choice. |
| [`resolvers`](#resolvers) | by name | DNS servers for the clients of the network: each answers the zones of the provider resolver, and asks its upstream servers for every other name. |
| [`blocklists`](#blocklists) | by name | Lists of names that resolvers answer as blocked, of ads, trackers or malware: by a name of your choice, which a resolver's block names. |
| [`certificates`](#certificates) | by name | The certificates the encrypted listeners show: of files, or got from Let's Encrypt by ACME. By a name of your choice. |
| [`tasks`](#tasks) | by name | Which hosts' addresses go to which names: by a name of your choice. A task without hosts takes those of its sources alone. |
| [`web`](#web) | object | The web server: the report, /status.json, /metrics, and and /nic/update and /push/<source> for the push sources. |
| [`homeassistant`](#homeassistant) | object | Makes ipv6ddns a device of Home Assistant's ESPHome integration, which shows each name, its addresses and its problems. |
| [`alerts`](#alerts) | object | The guard of the network, which the discovery runs: alarms of a rogue router advertisement, a rogue DHCP server, an address answered for from a MAC that isn't its own, as ARP and NDP spoofing do, and two hosts that claim one address. What it allows, and where its alarms are sent besides the log, the report and Home Assistant. |
| `state_dir` | string | The folder where ipv6ddns keeps what it writes: certificates, keys, blocklists' copies, and the push sources' addresses. Relative to the configuration's folder, unless absolute. Default: state, in the configuration's folder. On Linux it is made the user's ipv6ddns runs as: it must be private, of mode 700, or empty, and hold no file root reads at the start, as the configuration. |

## log

`log`

What the log says, and how it is written.

| Key | Takes | |
|---|---|---|
| `level` | `debug`, `info`, `warn`, `error` | What is logged: `debug`, `info`, `warn` or `error`, each with those after it. |
| `format` | `text`, `json`, `auto` | `text`, `json`, or `auto`: text on a terminal, and JSON otherwise. |

## discovery

`discovery`

How the hosts of the network are found: on which interfaces, by which protocols, and for how long an address is kept.

| Key | Takes | |
|---|---|---|
| `interfaces` | list of string | The interfaces the discovery runs on, each a name or a pattern of names, as `eth*` or `wlan[0-9]`. Without it, all of them but the bridges and virtual cables of containers and virtual machines, as `docker*`, `br-` and twelve hex digits, `veth*`, `cni*`, `podman*` and `virbr*`: name one here to have it. |
| `exclude_interfaces` | list of string | The interfaces it doesn't run on, each a name or a pattern of names, as `docker*`. |
| `lifetime` | duration | How long an address stays after it was last seen. |
| `rediscover` | duration | How often every host is asked for again: a third of the lifetime, without it. |
| `ipv4` | boolean | Whether this machine looks for the IPv4 hosts itself: asks every address of its networks over ARP, hears ARP, and asks their names over IPv4. Off by default. The IPv4 addresses told otherwise are kept either way: by the system's own neighbor table, a plugin's neighbors and leases, and a DHCP server's updates. |
| `name_servers` | list of string | The DNS servers asked for the name of an address: each an address, with a port or without, as `192.168.1.1` or `[fd00::1]:5353`. |
| `solicit` | object | Asking for addresses that no traffic shows. |
| `remember` | boolean | Whether the hosts found are kept in `discovery.json` of `state_dir`, so that a restart finds them again at once, each for what is left of its lifetime. Off by default: it writes the file every five minutes, and at the stop. |

### solicit

`discovery.solicit`

Asking for addresses that no traffic shows.

| Key | Takes | |
|---|---|---|
| `ipv6` | boolean | Whether each host's stable IPv6 address, the one made of its MAC, is asked for every minute, in each network: of the hosts of each filter that names a MAC and asks for the kind `eui64`. A host that sends from its privacy addresses alone never shows it, and no router lists it. Off by default. (IPv4 has no switch: the discovery asks every address of a local network of a /22 or smaller, and in a larger one the 256 around this machine's own.) |

## plugins

`plugins.<name>`

Routers that tell the hosts they know of, from their tables of neighbors and of DHCP leases: by a name of your choice.


### type: linux

How a router is reached over SSH.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `linux`. |
| `every` | duration | How often the router is read. |
| `address` | string | **Required.** The router: a name or an address, with a port or without, as `192.168.1.1` or `[fd00::1]:2222`. |
| `username` | string | **Required.** A user of the router that can read its tables of neighbors and of leases. |
| `password` | secret | The password of the user: not needed with `identity_file`. |
| `identity_file` | string | The file of a private key of the user, tried before the password: read once, at the start, relative to the configuration's folder unless absolute. |
| `host_key` | string | The fingerprint of a key of the router, as `SHA256:...`: nothing is sent to a host that shows none with it. Without it any host is believed, and the log tells the fingerprint to write here. |
| `own_addresses` | object | The router's own addresses: read too with `enabled: true`, by `ip -o addr` on Linux and `ifconfig -a` on FreeBSD, each at the MAC of its interface. |

#### own_addresses

`plugins.<name>.own_addresses`

The router's own addresses, read beside its neighbors: each a host's at the MAC of its interface, which a task takes as any host's, by `mac`.

| Key | Takes | |
|---|---|---|
| `enabled` | boolean | **Required.** Whether the router's own addresses are read too, each at the MAC of its interface. An address the router no longer lists leaves at once. |
| `virtual_macs` | by name: string | A MAC for each interface that has none, as WireGuard and PPPoE, by the interface's name: its addresses are at that MAC. Each locally administered, as `02:00:00:00:00:01`, so it is no device's. An interface that has a MAC of its own needs none. |

### type: freebsd

How a router is reached over SSH.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `freebsd`. |
| `every` | duration | How often the router is read. |
| `address` | string | **Required.** The router: a name or an address, with a port or without, as `192.168.1.1` or `[fd00::1]:2222`. |
| `username` | string | **Required.** A user of the router that can read its tables of neighbors and of leases. |
| `password` | secret | The password of the user: not needed with `identity_file`. |
| `identity_file` | string | The file of a private key of the user, tried before the password: read once, at the start, relative to the configuration's folder unless absolute. |
| `host_key` | string | The fingerprint of a key of the router, as `SHA256:...`: nothing is sent to a host that shows none with it. Without it any host is believed, and the log tells the fingerprint to write here. |
| `own_addresses` | object | The router's own addresses: read too with `enabled: true`, by `ip -o addr` on Linux and `ifconfig -a` on FreeBSD, each at the MAC of its interface. |

#### own_addresses

`plugins.<name>.own_addresses`

The same keys as [`own_addresses`](#own_addresses).

### type: mikrotik

How a MikroTik router is reached.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `mikrotik`. |
| `every` | duration | How often the router is read. |
| `address` | string | **Required.** The router: a name or an address, with a port or without. The API's port is 8728, or 8729 with TLS. |
| `username` | string | **Required.** A user that may read and use the API: one of a group with the policies `read` and `api` alone is enough. |
| `password` | secret | **Required.** The user's password. |
| `tls` | boolean | Whether the API is spoken over TLS: the service `api-ssl` of the router. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the router's certificate: no other is spoken with. Without it the certificate must be one the system trusts. |
| `own_addresses` | object | The router's own addresses: read too with `enabled: true`, from `/ip/address` and `/ipv6/address`, each at the MAC of its interface. |

#### own_addresses

`plugins.<name>.own_addresses`

The same keys as [`own_addresses`](#own_addresses).

### type: unifi

How a UniFi controller is reached.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `unifi`. |
| `every` | duration | How often the router is read. |
| `url` | string | **Required.** The controller's URL, as `https://192.168.1.1` or `https://unifi.lan:8443`. |
| `api_key` | secret | An API key of a UniFi OS console: in place of `username` and `password`. |
| `username` | string | A local user, without two-factor login. |
| `password` | secret | The user's password. |
| `site` | string | The site, as the API names it: `default`, without it. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the controller's certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## sources

`sources.<name>`

Addresses that come from elsewhere than a host, as the network's public IPv4: by a name of your choice, which tasks name.


### type: static

Addresses written here: with a task that takes them, a name of fixed addresses, at a provider or in a zone of the resolver.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `static`. |
| `addresses` | list of string | **Required.** The addresses, which never change. |

### type: http

The network's public address, as a service of the web tells it: asked over each family. What it told of a family stays while it can't tell it, however long.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `http`. |
| `family` | list of number | The families asked about, each `4` or `6`: IPv4 alone, without it. |
| `urls` | list of string | The URLs that answer with the address of whoever asks, as text, tried in turn: three public services, without it. |
| `every` | duration | How often it is asked. Default: 5m. |
| `remember` | boolean | Whether what it told is kept in `source-<name>.json` of `state_dir`, so that a restart has it at once, before it tells it again. Off by default: the file is written when the addresses change. |

### type: dns

The network's public address, as a public resolver tells it: asked directly, over each family. What it told of a family stays while it can't tell it, however long.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `dns`. |
| `family` | list of number | The families asked about, each `4` or `6`: IPv4 alone, without it. |
| `every` | duration | How often it is asked. Default: 5m. |
| `remember` | boolean | Whether what it told is kept in `source-<name>.json` of `state_dir`, so that a restart has it at once, before it tells it again. Off by default: the file is written when the addresses change. |

### type: push

The addresses a router sends, as it would to a DynDNS service, to the web server's `/nic/update`, a script puts at `/push/<source>`, or a dynamic update of a resolver sends: the name it sends is the source's.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `push`. |
| `password` | secret | What the router sends as its password, or a script as its token: the name it sends is the source's. Without it, the source takes the updates of a key alone, and none at the web server. |
| `lifetime` | duration | How long an address stays without being sent again: until the next update, without it, as some routers send only when the address changes. |

### type: homeassistant

The addresses in the state of an entity of Home Assistant's, or of its attribute. They stay until a new state takes their place, however long Home Assistant is away.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `homeassistant`. |
| `entity` | string | **Required.** The entity, as `sensor.router_wan_ip`. |
| `attribute` | string | Its attribute that has the addresses: its state, without it. |
| `remember` | boolean | Whether what it told is kept in `source-<name>.json` of `state_dir`, so that a restart has it at once, before it tells it again. Off by default: the file is written when the addresses change. |

## zones

`zones.<name>`

The DNS zones names are kept in: each at a provider, or answered by ipv6ddns's own resolvers. By a name of your choice, which tasks name.

Each zone's `provider` is one of [the providers](providers.md), with that provider's keys; or `resolver`, a zone that ipv6ddns's resolvers answer. Every zone at a provider also takes these:

| Key | Takes | |
|---|---|---|
| `debounce` | duration | How long a change waits for others, to send them to the provider together. Default: 10s. |
| `retry` | duration | How long after an update that failed it is tried again. Default: 1m. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |

## listeners

`listeners.<name>`

Where the resolvers, the web server and Home Assistant's device listen: each a list of addresses, by a name of your choice.

| Key | Takes | |
|---|---|---|
| `listen` | one or a list | **Required.** The addresses, each a URL of its scheme: `dns://`, `tls://`, `https://` and `quic://` for a resolver, `http://` and `https://` for the web server, `esphome://` for Home Assistant's device. Each at an address, a network, as `dns://192.168.1.0/24` for the machine's address in it, a host name, or a port alone, as `dns://53` for every address; with the scheme's port without one: 53, 853, 443, 8053 and 6053. |
| `allow` | clients, or by server | The clients its servers answer: the web server's, Home Assistant's device's and the resolver's. Each a network, as `192.168.1.0/24`, an address, or `task:` and a task's name, for the addresses it takes now. Or the clients of each server apart, by `dns`, `web` and `homeassistant`, one for each server that uses the listener. A resolver's own `allow` replaces it for DNS. Without any, every client that reaches it: `listen` says where that is. |
| `tls` | string | The certificate its encrypted addresses show, one of `certificates`. |
| `server_name` | DNS name | The name its clients ask for in the TLS handshake, which tells it from the other listeners on the same address and port. |
| `announce` | `true`, or where | Tell the devices of the network the resolver's encrypted DNS of this listener, in router advertisements, by Discovery of Network-designated Resolvers (DNR, RFC 9463): `true`, with the interfaces of the listener's IPv6 addresses and its own addresses there, or `interfaces` and `addresses` written. Its name, protocols, ports and the path of DNS over HTTPS are those of its entries and its certificate. A device takes it as a router's, and checks the certificate for that name: on Linux and macOS, as ipv6ddns's discovery sends it, with the capability CAP_NET_RAW. |

## resolvers

`resolvers.<name>`

DNS servers for the clients of the network: each answers the zones of the provider resolver, and asks its upstream servers for every other name.

| Key | Takes | |
|---|---|---|
| `listeners` | list of string | The listeners it answers on, each one of `listeners`. |
| `allow` | one or a list of clients | The clients it answers with DNS, on all its listeners: each a network, as `192.168.1.0/24`, an address, or `task:` and a task's name, for the addresses it takes now. Without it, each listener's. It replaces theirs, wider or narrower; the web server keeps the listener's. |
| `upstream` | one or a list | The servers it asks for every name outside its zones, in order: each an address, as `1.1.1.1`, or a URL, as `tls://one.one.one.one` or `https://dns.google/dns-query`. |
| `bootstrap` | one or a list | The servers that look up an upstream given by host name, and nothing else: each an address. |
| `cache` | object | How it keeps the answers of its upstream servers. |
| `records` | list of string | Its own records, of names outside its zones, each written in full, as `www.example.com. CNAME nas.lan.example.com.`. |
| `private_reverse` | `answer`, `forward` | The reverse names of private addresses it has no name for: `answer`, that there is no such name, as RFC 6303 asks, or `forward`, to its upstream. Default: answer. |
| `forward` | list of object | Domains whose names, and those below them, are asked of servers of their own, as a company's of its VPN. |
| `block` | object | The names it answers as blocked, of the lists of `blocklists`. |
| `updates` | object | Dynamic updates (RFC 2136), signed with TSIG keys: of a DHCP server's names, of a router's address, or of an ACME client's challenge. |

### cache

`resolvers.<name>.cache`

The cache of a resolver's upstream answers.

| Key | Takes | |
|---|---|---|
| `size` | number | How many answers it keeps, the stale with the rest: 0 for none. Default: 10000. |
| `prefetch` | boolean | Whether an answer asked in the last tenth of its TTL, of 10 seconds or more, is asked again behind it, so that it doesn't end while it is used. Default: true. |
| `stale` | object | Answers kept after their TTL ends, to tell when upstream fails (RFC 8767). |

#### stale

`resolvers.<name>.cache.stale`

Answers kept stale: of records only, never that there is no such name or no data.

| Key | Takes | |
|---|---|---|
| `keep` | duration | How long an answer is kept after it ends, up to 7d: 0 for not at all. Default: 1d. |
| `ttl` | duration | The TTL a stale answer is told with, from 1s to 5m: how long a client may keep it, so how long one that went out of date can be used. Default: 30s, as RFC 8767 advises. |
| `answer` | `on_failure`, `at_once` | When one is told, with the TTL above: `on_failure`, when upstream fails or is slower than 1.8 seconds, or `at_once`, while upstream is asked behind it. Default: on_failure. |

### forward

`resolvers.<name>.forward[]`

A domain asked of servers of its own.

| Key | Takes | |
|---|---|---|
| `domain` | string | **Required.** The domain, as `corp.example.com`: it, and every name below it. |
| `upstream` | one or a list | The servers asked for it, as a resolver's `upstream` is written. |

### block

`resolvers.<name>.block`

The names a resolver answers as blocked.

| Key | Takes | |
|---|---|---|
| `lists` | list of string | The lists, each one of `blocklists`. |
| `allow` | list of string | The names never blocked, each with every name below it, as `school.example.com`. |
| `answer` | `nxdomain`, `null` | How a blocked name is answered: `nxdomain`, that there is no such name, or `null`, the addresses `0.0.0.0` and `::`. Default: nxdomain. |
| `ttl` | duration | How long a client keeps a blocked answer, from a second to a day. Default: 1m. |

### updates

`resolvers.<name>.updates`

The dynamic updates a resolver takes.

| Key | Takes | |
|---|---|---|
| `allow` | one or a list of clients | Where the keys may be used from, each a network, an address, or `task:` and a task's name: a key's own replaces it. Without either, the clients the resolver answers. It may be wider than those: a client outside them can use a key, and is refused every other query. |
| `keys` | by name | The TSIG keys, by their name, which the client signs with. |

#### keys

`resolvers.<name>.updates.keys.<name>`

A TSIG key, of HMAC-SHA256, and what it may change.

| Key | Takes | |
|---|---|---|
| `secret` | secret | **Required.** The key, in base64, as `tsig-keygen` or `openssl rand -base64 32` makes it. |
| `allow` | one or a list of clients | Where it may be used from, each a network, an address, or `task:` and a task's name, wider or narrower than that of `updates`: without it, that of `updates`. |
| `permissions` | list of `challenges`, `addresses`, `names` | What it may change: each one of `challenges`, `addresses` and `names`. |

#### permissions: challenges

`resolvers.<name>.updates.keys.<name>.permissions[].challenges`

The TXT records of the DNS challenge, `_acme-challenge` of each name, written at the provider of a zone.

| Key | Takes | |
|---|---|---|
| `zone` | string | **Required.** The zone, one of `zones`, of a provider that writes TXT records. |
| `names` | list of string | **Required.** The names a certificate may be asked for, relative to the zone. |

#### permissions: addresses

`resolvers.<name>.updates.keys.<name>.permissions[].addresses`

The A and AAAA records of one name, which become the addresses of a push source.

| Key | Takes | |
|---|---|---|
| `source` | string | **Required.** The source the addresses go to, one of `sources`, of type push. |
| `zone` | DNS name | **Required.** The DNS zone the client updates, as `example.com`. |
| `name` | string | The name the client updates, in that zone: the source's, without it. |

#### permissions: names

`resolvers.<name>.updates.keys.<name>.permissions[].names`

The names of the hosts of a zone, with their addresses, which go to the hosts the discovery found: as a DHCP server sends them.

| Key | Takes | |
|---|---|---|
| `zone` | DNS name | **Required.** The DNS zone the server updates, as `lan.example.com`. |

## blocklists

`blocklists.<name>`

Lists of names that resolvers answer as blocked, of ads, trackers or malware: by a name of your choice, which a resolver's block names.

| Key | Takes | |
|---|---|---|
| `url` | string | **Required.** Where it is downloaded from, a URL of `http://` or `https://`. |
| `every` | duration | How often it is downloaded again, an hour at the least. Default: 24h. |

## certificates

`certificates.<name>`

The certificates the encrypted listeners show: of files, or got from Let's Encrypt by ACME. By a name of your choice.

| Key | Takes | |
|---|---|---|
| `certificate` | string | The file of the certificate with its chain, in PEM, as Let's Encrypt's `fullchain.pem`: relative to the configuration's folder, unless absolute. With `acme`, where it is written, relative to `state_dir`: without it, `tls/<name>/fullchain.pem` there. |
| `key` | string | The file of its private key, in PEM, as Let's Encrypt's `privkey.pem`: as `certificate` is. |
| `acme` | object | Get it, and renew it, from an authority that speaks ACME, by the DNS challenge. |

### acme

`certificates.<name>.acme`

A certificate got from an authority that speaks ACME, as Let's Encrypt, by the DNS challenge.

| Key | Takes | |
|---|---|---|
| `names` | list of string | **Required.** The names it is for, relative to the zone: a wildcard is one too. |
| `zone` | string | **Required.** The zone that writes the challenge's record, one of `zones`, of a provider that writes TXT records. |
| `email` | string | An address the authority may write to about the account. |
| `directory` | string | The authority: Let's Encrypt, without it. A certificate got from another directory, as the staging one, is asked for again at the start. |
| `root` | string | The certificate that signs the directory's own, of an authority of your own: as the system trusts certificates, without it. |

## tasks

`tasks.<name>`

Which hosts' addresses go to which names: by a name of your choice. A task without hosts takes those of its sources alone.

| Key | Takes | |
|---|---|---|
| `hosts` | list of object | The addresses the task takes: those any of these filters matches. |
| `sources` | list of string | The sources whose addresses it takes too. |
| `names` | by name: list of name | The names that get them, by zone. A task that an `allow` names may have none: it then only says whose addresses those are. |

### hosts

`tasks.<name>.hosts[]`

One filter of a task.

| Key | Takes | |
|---|---|---|
| `mac` | one or a list of MAC | The host's MAC is one of these: each a MAC, or a MAC and a mask, as `00:11:22:00:00:00/ff:ff:ff:00:00:00` for every MAC of a maker. |
| `mac_type` | list of `global`, `!global`, `local`, `!local`, `unicast`, `!unicast`, `multicast`, `!multicast` | The host's MAC is of every one of these kinds, and of none of those written with a `!` before. |
| `self` | boolean | Whether the address is of the machine ipv6ddns runs on: true for those alone, false for all but those. |
| `address` | object | What the address is. |
| `service` | value | The host offers a DNS-SD service of one of these types, as it announces over mDNS: a type, as `_esphomelib._tcp`, a list of them, or `type` and an `instance` whose name the service's matches. |

#### address

`tasks.<name>.hosts[].address`

What a filter says of the address.

| Key | Takes | |
|---|---|---|
| `family` | list of `4` or `6` | Its family is one of these: 4, 6, or both. Both, without it. |
| `type` | list of kind of address | It is of every one of these kinds, and of none of those written with a `!` before. |
| `prefix` | value | It is in this network: one written as it is, as `2001:db8::/32`, or `address`, `source` and `plugin`, for the network a router has now. |
| `mask` | list of address/mask | Its bits are those of every one of these, where the mask has a one: as `::1/::ffff:ffff:ffff:ffff`, for the addresses that end in `::1` in any network. For one mask or another, write a filter for each. |
| `seen` | list of object | It was seen in each of these ways. For one way or another, write a filter for each. |
| `not_seen` | list of object | It was seen in none of these ways. |

#### seen

`tasks.<name>.hosts[].address.seen[]`

A way an address was seen: by a protocol of the discovery, or reported from a table.

| Key | Takes | |
|---|---|---|
| `protocol` | `ndp`, `ping`, `arp`, `mdns`, `llmnr`, `netbios`, `dhcp`, `lldp`, `ssdp`, `wsd`, `dns` | By this protocol, as `ndp`. |
| `way` | `announced`, `answered`, `heard` | In this way: `announced`, `answered` or `heard`. |
| `on` | one or a list of string | On one of these interfaces. |
| `reported` | object | Reported by something else than a protocol. |

#### reported

`tasks.<name>.hosts[].address.seen[].reported`

A table an address was reported from, by a plugin's router or by this machine's kernel.

| Key | Takes | |
|---|---|---|
| `by` | one or a list of string | By one of these: a plugin's name, a type of plugin, as `mikrotik`, for every plugin of it, or `kernel`. |
| `from` | one or a list of `neighbors`, `leases`, `addresses` | From one of these tables: `neighbors`, `leases`, or `addresses`, the router's own. |

#### not_seen

`tasks.<name>.hosts[].address.not_seen[]`

The same keys as [`seen`](#seen).

## web

`web`

The web server: the report, /status.json, /metrics, and and /nic/update and /push/<source> for the push sources.

| Key | Takes | |
|---|---|---|
| `listeners` | list of string | The listeners the web server answers on: their entries of `http://`. |

## homeassistant

`homeassistant`

Makes ipv6ddns a device of Home Assistant's ESPHome integration, which shows each name, its addresses and its problems.

| Key | Takes | |
|---|---|---|
| `listeners` | list of string | The listeners Home Assistant connects to the device on, each one of `listeners`, whose addresses are of the scheme `esphome://`, as `esphome://192.168.1.0/24`. |
| `name` | string | The device's name, of lower-case letters, digits and hyphens: the one Home Assistant finds. Default: ipv6ddns. |
| `friendly_name` | string | The name Home Assistant shows. Default: the name. |
| `key` | secret | The key the connection is encrypted with: 32 bytes in base64, as `openssl rand -base64 32` makes them. Home Assistant asks for it when it adds the device. |
| `key_provisioning` | boolean | In place of `key`: Home Assistant gives the device its key when it adds it, and it is kept in `state_dir`. |
| `announce` | boolean | Whether the device is announced by mDNS, for Home Assistant to find it by itself. Default: true. |

## alerts

`alerts`

The guard of the network, which the discovery runs: alarms of a rogue router advertisement, a rogue DHCP server, an address answered for from a MAC that isn't its own, as ARP and NDP spoofing do, and two hosts that claim one address. What it allows, and where its alarms are sent besides the log, the report and Home Assistant.

| Key | Takes | |
|---|---|---|
| `enabled` | boolean | Whether the guard runs. On by default, wherever the discovery runs. |
| `notify` | list of secret | Where each alarm is sent, as it begins and as it ends, besides the log, the report, `/status.json`, the metrics and Home Assistant's device. Each a URL: `apprise://` or `apprises://`, of an Apprise API server, which sends it on to any of its services, as `apprises://apprise.example.com/KEY?tags=security`; or `https://` and `http://`, where it is posted as JSON. |
| `routers` | list of string | The routers that may advertise themselves, each a MAC or the address they advertise from, as `fe80::1`. Without them, those heard in the guard's first 10 minutes, which it asks for at once. |
| `dhcp_servers` | list of string | The DHCP servers that may answer, each a MAC or the server's address, as `192.168.1.1`. Without them, those heard in the guard's first 10 minutes. |
| `protected` | list of string | The addresses no other MAC may answer for, besides each router's: each an address, and the MACs that may have it after it, as `192.168.1.1 00:00:5e:00:01:01`. Without MACs, the first it is seen at. A VRRP group's virtual MACs may have any of them. |
| `quiet` | duration | How long an alarm lasts without another of it. Default: 1h. |
