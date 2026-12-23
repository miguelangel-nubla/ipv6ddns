# Configuration reference

<!-- Made of the code by `cargo xtask reference`: edit the configuration's types and their comments, not this page. -->

The configuration file is YAML. Every text takes `${NAME}`, an environment variable, and `${file:PATH}`, a file's content: see [secrets](../configuration.md#secrets). A duration is `90s`, `5m`, `1h30m` or `2d`, or a number of seconds written as a number. A key that is not here is an error. The schema is [`config.schema.json`](config.schema.json), for an editor: put `# yaml-language-server: $schema=https://ipv6ddns.com/reference/config.schema.json` at the top of the file.

## Top level

| Key | Takes | |
|---|---|---|
| [`log`](#log) | object | What the log says, and how it is written. |
| [`discovery`](#discovery) | object | How hosts are found on the network: on which interfaces, and how long an address is kept. |
| [`plugins`](#plugins) | by name | Routers to read hosts from, out of their neighbor tables and DHCP leases. Each has a name of your choice. |
| [`sources`](#sources) | by name | Addresses that don't belong to a discovered host, such as the network's public IPv4. Each has a name of your choice, which tasks refer to. |
| [`zones`](#zones) | by name | The DNS zones the names are written to: each at a DNS provider, or answered by ipv6ddns's own resolvers. Each has a name of your choice, which tasks refer to. |
| [`listeners`](#listeners) | by name | Where the resolvers, the web server and Home Assistant's device listen. Each is a list of addresses, with a name of your choice. |
| [`resolvers`](#resolvers) | by name | DNS servers for the network's clients. Each answers the zones whose provider is `resolver`, and asks its upstream servers for every other name. |
| [`blocklists`](#blocklists) | by name | Lists of names to block, such as ads, trackers or malware. Each has a name of your choice, which a resolver's `block` refers to. |
| [`certificates`](#certificates) | by name | The certificates shown by encrypted listeners: from files, or obtained from Let's Encrypt over ACME. Each has a name of your choice. |
| [`tasks`](#tasks) | by name | Which hosts' addresses go to which names. Each has a name of your choice. A task without hosts takes only its sources' addresses. |
| [`web`](#web) | object | The web server: the report, `/status.json`, `/metrics`, and `/nic/update` and `/push/<source>` for push sources. |
| [`homeassistant`](#homeassistant) | object | Makes ipv6ddns a device in Home Assistant's ESPHome integration, showing each name, its addresses and its problems. |
| [`alerts`](#alerts) | object | The network guard, run by discovery. It raises alarms for rogue router advertisements, rogue DHCP servers, ARP and NDP spoofing (an address answered from a MAC that isn't its own) and address conflicts. Here you set what it allows, and where alarms are sent besides the log, the report and Home Assistant. |
| `state_dir` | string | The folder where ipv6ddns keeps the files it writes, such as certificates, keys, blocklist copies and push sources' addresses. Relative to the configuration's folder unless absolute. On Linux it is handed to the user ipv6ddns runs as, so it must be private (mode 700) or empty, and must not hold a file root reads at start, such as the configuration. Default: `state`, in the configuration's folder. |

## log

`log`

What the log says, and how it is written.

| Key | Takes | |
|---|---|---|
| `level` | `debug`, `info`, `warn`, `error` | The least severe messages logged: `debug`, `info`, `warn` or `error`. |
| `format` | `text`, `json`, `auto` | `text`, `json`, or `auto`: text on a terminal, JSON otherwise. |

## discovery

`discovery`

How hosts are found on the network: on which interfaces, and how long an address is kept.

| Key | Takes | |
|---|---|---|
| `interfaces` | list of string | The interfaces discovery runs on, each a name or a pattern such as `eth*` or `wlan[0-9]`. Default: all of them except container and virtual-machine bridges and links (`docker*`, `br-` followed by twelve hex digits, `veth*`, `cni*`, `podman*` and `virbr*`); name one of those here to include it. |
| `exclude_interfaces` | list of string | The interfaces discovery skips, each a name or a pattern such as `docker*`. |
| `lifetime` | duration | How long an address stays after it was last seen. |
| `rediscover` | duration | How often every host is probed again. Default: a third of `lifetime`. |
| `ipv4` | boolean | Whether discovery looks for IPv4 hosts itself: an ARP sweep of its networks, listening to ARP, and name queries over IPv4. IPv4 addresses learned elsewhere are kept either way: from the system's neighbor table, plugins' neighbors and leases, and DHCP servers' updates. Off by default. |
| `name_servers` | list of string | DNS servers asked for the name of an address (reverse DNS), each an address with an optional port, such as `192.168.1.1` or `[fd00::1]:5353`. |
| `solicit` | object | Probing for addresses that no traffic reveals. |
| `remember` | boolean | Whether discovered hosts are saved in `discovery.json` in `state_dir`, so that after a restart each is back at once for the rest of its lifetime. The file is written every five minutes and at stop. Off by default. |

### solicit

`discovery.solicit`

Probing for addresses that no traffic reveals.

| Key | Takes | |
|---|---|---|
| `ipv6` | boolean | Whether to probe, every minute and in each network, for the stable IPv6 address made from a host's MAC (`eui64`), for hosts of filters that name a MAC and ask for `eui64`. A host that only sends from privacy addresses never reveals that address, and routers don't list it. Off by default. (IPv4 has no such switch: discovery probes every address of a local network up to a /22, and in a larger one the 256 around this machine's own address.) |

## plugins

`plugins.<name>`

Routers to read hosts from, out of their neighbor tables and DHCP leases. Each has a name of your choice.


### type: linux

How to reach a router over SSH.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `linux`. |
| `every` | duration | How often the router is read. |
| `address` | string | **Required.** The router's host name or address, with an optional port, such as `192.168.1.1` or `[fd00::1]:2222`. |
| `username` | string | **Required.** A user on the router that can read its neighbor and lease tables. |
| `password` | secret | The user's password. Not needed with `identity_file`. |
| `identity_file` | string | The user's private key file, tried before the password. Read once, at start, relative to the configuration's folder unless absolute. |
| `host_key` | string | The router's host key fingerprint, such as `SHA256:...`; nothing is sent to a host that doesn't show it. Without it, any host key is accepted, and the log prints the fingerprint to write here. |
| `own_addresses` | object | Also read the router's own addresses, with `enabled: true`: by `ip -o addr` on Linux and `ifconfig -a` on FreeBSD. Each is placed at its interface's MAC. |

#### own_addresses

`plugins.<name>.own_addresses`

The router's own addresses, read along with its neighbors. Each appears as a host at its interface's MAC, which a task selects by `mac` like any other host.

| Key | Takes | |
|---|---|---|
| `enabled` | boolean | **Required.** Whether to read the router's own addresses. An address the router no longer lists is removed at once. |
| `virtual_macs` | by name: string | A MAC for each interface that has none, such as WireGuard or PPPoE, by interface name; the interface's addresses are placed at that MAC. Use a locally administered MAC, such as `02:00:00:00:00:01`, so it matches no real device. |

### type: freebsd

How to reach a router over SSH.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `freebsd`. |
| `every` | duration | How often the router is read. |
| `address` | string | **Required.** The router's host name or address, with an optional port, such as `192.168.1.1` or `[fd00::1]:2222`. |
| `username` | string | **Required.** A user on the router that can read its neighbor and lease tables. |
| `password` | secret | The user's password. Not needed with `identity_file`. |
| `identity_file` | string | The user's private key file, tried before the password. Read once, at start, relative to the configuration's folder unless absolute. |
| `host_key` | string | The router's host key fingerprint, such as `SHA256:...`; nothing is sent to a host that doesn't show it. Without it, any host key is accepted, and the log prints the fingerprint to write here. |
| `own_addresses` | object | Also read the router's own addresses, with `enabled: true`: by `ip -o addr` on Linux and `ifconfig -a` on FreeBSD. Each is placed at its interface's MAC. |

#### own_addresses

`plugins.<name>.own_addresses`

The same keys as [`own_addresses`](#own_addresses).

### type: mikrotik

How to reach a MikroTik router.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `mikrotik`. |
| `every` | duration | How often the router is read. |
| `address` | string | **Required.** The router's host name or address, with an optional port. The API port is 8728, or 8729 with TLS. |
| `username` | string | **Required.** A user that may use the API; a group with only the `read` and `api` policies is enough. |
| `password` | secret | **Required.** The user's password. |
| `tls` | boolean | Whether to use the API over TLS (the router's `api-ssl` service). |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the router's certificate; any other certificate is refused. Without it, the certificate must be one the system trusts. |
| `own_addresses` | object | Also read the router's own addresses, from `/ip/address` and `/ipv6/address`, with `enabled: true`. Each is placed at its interface's MAC. |

#### own_addresses

`plugins.<name>.own_addresses`

The same keys as [`own_addresses`](#own_addresses).

### type: unifi

How to reach a UniFi controller.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `unifi`. |
| `every` | duration | How often the router is read. |
| `url` | string | **Required.** The controller's URL, such as `https://192.168.1.1` or `https://unifi.lan:8443`. |
| `api_key` | secret | An API key of a UniFi OS console, instead of `username` and `password`. |
| `username` | string | A local user without two-factor login. |
| `password` | secret | The user's password. |
| `site` | string | The site, as the API names it. Default: `default`. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the controller's certificate; any other certificate is refused. Without it, the certificate must be one the system trusts. |

## sources

`sources.<name>`

Addresses that don't belong to a discovered host, such as the network's public IPv4. Each has a name of your choice, which tasks refer to.


### type: static

Fixed addresses written here. With a task that takes them, they give a name fixed addresses, at a provider or in a resolver zone.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `static`. |
| `addresses` | list of string | **Required.** The addresses. |

### type: http

The network's public address, as reported by a web service, asked over each family. The last address of a family is kept for as long as the service can't be reached.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `http`. |
| `family` | list of number | The families to ask for, each `4` or `6`. Default: IPv4 only. |
| `urls` | list of string | URLs that answer with the caller's address as text, tried in turn. Default: three public services. |
| `every` | duration | How often to ask. Default: 5m. |
| `remember` | boolean | Whether the last addresses are saved in `source-<name>.json` in `state_dir`, so a restart has them at once. The file is written when the addresses change. Off by default. |

### type: dns

The network's public address, as reported by a public DNS resolver, asked directly over each family. The last address of a family is kept for as long as the resolver can't be reached.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `dns`. |
| `family` | list of number | The families to ask for, each `4` or `6`. Default: IPv4 only. |
| `every` | duration | How often to ask. Default: 5m. |
| `remember` | boolean | Whether the last addresses are saved in `source-<name>.json` in `state_dir`, so a restart has them at once. The file is written when the addresses change. Off by default. |

### type: push

Addresses sent in: by a router as to a DynDNS service, at the web server's `/nic/update`; by a script, at `/push/<source>`; or by a resolver's dynamic update. The name sent is the source's name.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `push`. |
| `password` | secret | The password a router sends, or the token a script sends; the user name is the source's name. Without it, the source accepts only dynamic updates with a key, and nothing at the web server. |
| `lifetime` | duration | How long an address stays without being sent again. Default: until the next update, since some routers send only when the address changes. |

### type: homeassistant

Addresses from the state of a Home Assistant entity, or from one of its attributes. They stay until a new state replaces them, however long Home Assistant is away.

| Key | Takes | |
|---|---|---|
| `type` | string | **Required:** `homeassistant`. |
| `entity` | string | **Required.** The entity, such as `sensor.router_wan_ip`. |
| `attribute` | string | The attribute that holds the addresses. Default: the entity's state. |
| `remember` | boolean | Whether the last addresses are saved in `source-<name>.json` in `state_dir`, so a restart has them at once. The file is written when the addresses change. Off by default. |

## zones

`zones.<name>`

The DNS zones the names are written to: each at a DNS provider, or answered by ipv6ddns's own resolvers. Each has a name of your choice, which tasks refer to.

Each zone's `provider` is one of [the providers](providers.md), with that provider's keys; or `resolver`, a zone that ipv6ddns's resolvers answer. Every zone at a provider also takes these:

| Key | Takes | |
|---|---|---|
| `debounce` | duration | How long to wait for more changes after one, to send them together. Default: 10s. |
| `retry` | duration | How long to wait before retrying a failed update. Default: 1m. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |

## listeners

`listeners.<name>`

Where the resolvers, the web server and Home Assistant's device listen. Each is a list of addresses, with a name of your choice.

| Key | Takes | |
|---|---|---|
| `listen` | one or a list | **Required.** Where to listen, each entry a URL: `dns://`, `tls://`, `quic://` and `https://` for a resolver, `http://` and `https://` for the web server, `esphome://` for Home Assistant's device. After the scheme: an address, a network such as `dns://192.168.1.0/24` (the machine's address in it), a host name, or a port alone such as `dns://53` (every address). Default ports: 53, 853, 853, 443, 8053 and 6053. |
| `allow` | clients, or by server | The clients the listener's servers answer: networks such as `192.168.1.0/24`, addresses, or `task:` and a task's name for that task's current addresses. Or a separate list per server, under `dns`, `web` and `homeassistant`, one for each server using the listener. A resolver's own `allow` replaces it for DNS. Default: every client that can reach `listen`. |
| `tls` | string | The certificate shown on the encrypted entries, one of `certificates`. |
| `server_name` | DNS name | The name clients ask for in the TLS handshake (SNI), which picks this listener among others on the same address and port. |
| `announce` | `true`, or where | Announce this listener's encrypted DNS in router advertisements, by DNR (RFC 9463). `true` uses the interfaces of the listener's IPv6 addresses and its addresses there; or write `interfaces` and `addresses`. The name, protocols, ports and DNS-over-HTTPS path come from the entries and the certificate. Devices treat it like a router's announcement and check the certificate for that name. Works on Linux and macOS, with CAP_NET_RAW, as discovery does. |

## resolvers

`resolvers.<name>`

DNS servers for the network's clients. Each answers the zones whose provider is `resolver`, and asks its upstream servers for every other name.

| Key | Takes | |
|---|---|---|
| `listeners` | list of string | The listeners the resolver answers on, each one of `listeners`. |
| `allow` | one or a list of clients | The DNS clients the resolver answers, on all its listeners: networks such as `192.168.1.0/24`, addresses, or `task:` and a task's name. It replaces each listener's `allow` for DNS, wider or narrower; the web server keeps the listener's. Default: each listener's `allow`. |
| `upstream` | one or a list | The servers asked for every name outside the resolver's zones, in order: an address such as `1.1.1.1`, or a URL such as `tls://one.one.one.one` or `https://dns.google/dns-query`. |
| `bootstrap` | one or a list | Servers used only to look up upstream servers given by host name, each an address. |
| `cache` | object | How upstream answers are cached. |
| `records` | list of string | Records for names outside the resolver's zones, each written in full, such as `www.example.com. CNAME nas.lan.example.com.`. |
| `private_reverse` | `answer`, `forward` | Reverse lookups of private addresses the resolver has no name for: `answer` with "no such name", as RFC 6303 requires, or `forward` them upstream. Default: `answer`. |
| `forward` | list of object | Domains, with every name below them, sent to their own servers, such as a company's DNS over its VPN. |
| `block` | object | Block names from `blocklists`. |
| `updates` | object | Dynamic updates (RFC 2136) signed with TSIG keys: a DHCP server's names, a router's address, or an ACME client's challenge. |

### cache

`resolvers.<name>.cache`

The resolver's cache of upstream answers.

| Key | Takes | |
|---|---|---|
| `size` | number | How many answers to keep, stale ones included; 0 for none. Default: 10000. |
| `prefetch` | boolean | Whether an answer asked for in the last tenth of its TTL (when the TTL is 10s or more) is refreshed in the background, so it doesn't expire while in use. Default: true. |
| `stale` | object | Keeping answers after their TTL ends, to use when upstream fails (RFC 8767). |

#### stale

`resolvers.<name>.cache.stale`

Stale answers: only answers with records, never "no such name" or "no data".

| Key | Takes | |
|---|---|---|
| `keep` | duration | How long an answer is kept after its TTL ends, up to 7d; 0 for not at all. Default: 1d. |
| `ttl` | duration | The TTL a stale answer is given with, from 1s to 5m: the longest a client may use an out-of-date answer. Default: 30s, as RFC 8767 recommends. |
| `answer` | `on_failure`, `at_once` | When a stale answer is given: `on_failure`, when upstream fails or takes longer than 1.8 seconds, or `at_once`, while upstream is asked in the background. Default: `on_failure`. |

### forward

`resolvers.<name>.forward[]`

A domain sent to its own servers.

| Key | Takes | |
|---|---|---|
| `domain` | string | **Required.** The domain, such as `corp.example.com`, with every name below it. |
| `upstream` | one or a list | The servers asked for it, written like the resolver's `upstream`. |

### block

`resolvers.<name>.block`

Names the resolver answers as blocked.

| Key | Takes | |
|---|---|---|
| `lists` | list of string | The lists to use, each one of `blocklists`. |
| `allow` | list of string | Names never blocked, each with every name below it, such as `school.example.com`. |
| `answer` | `nxdomain`, `null` | How a blocked name is answered: `nxdomain` (no such name), or `null` (the addresses `0.0.0.0` and `::`). Default: `nxdomain`. |
| `ttl` | duration | How long a client may cache a blocked answer, from 1s to 1d. Default: 1m. |

### updates

`resolvers.<name>.updates`

The dynamic updates the resolver accepts.

| Key | Takes | |
|---|---|---|
| `allow` | one or a list of clients | Where the keys may be used from: networks, addresses, or `task:` and a task's name. A key's own `allow` replaces it. Default: the clients the resolver answers. It may be wider than those: a client outside them can use a key, but gets every other query refused. |
| `keys` | by name | The TSIG keys, by the key name the client signs with. |

#### keys

`resolvers.<name>.updates.keys.<name>`

A TSIG key (HMAC-SHA256) and what it may change.

| Key | Takes | |
|---|---|---|
| `secret` | secret | **Required.** The key in base64, as made by `tsig-keygen` or `openssl rand -base64 32`. |
| `allow` | one or a list of clients | Where this key may be used from: networks, addresses, or `task:` and a task's name. Replaces `updates.allow`, wider or narrower. Default: `updates.allow`. |
| `permissions` | list of `challenges`, `addresses`, `names` | What the key may change: each entry one of `challenges`, `addresses` or `names`. |

#### permissions: challenges

`resolvers.<name>.updates.keys.<name>.permissions[].challenges`

ACME DNS-challenge TXT records (`_acme-challenge` of each name), written at a zone's provider.

| Key | Takes | |
|---|---|---|
| `zone` | string | **Required.** The zone, one of `zones`. Its provider must support TXT records. |
| `names` | list of string | **Required.** The names a certificate may be requested for, relative to the zone. |

#### permissions: addresses

`resolvers.<name>.updates.keys.<name>.permissions[].addresses`

The A and AAAA records of one name, which become a push source's addresses.

| Key | Takes | |
|---|---|---|
| `source` | string | **Required.** The push source that gets the addresses, one of `sources`. |
| `zone` | DNS name | **Required.** The DNS zone the client updates, such as `example.com`. |
| `name` | string | The name the client updates, in that zone. Default: the source's name. |

#### permissions: names

`resolvers.<name>.updates.keys.<name>.permissions[].names`

Host names with their addresses, as a DHCP server sends them. They are given to the hosts discovery found.

| Key | Takes | |
|---|---|---|
| `zone` | DNS name | **Required.** The DNS zone the server updates, such as `lan.example.com`. |

## blocklists

`blocklists.<name>`

Lists of names to block, such as ads, trackers or malware. Each has a name of your choice, which a resolver's `block` refers to.

| Key | Takes | |
|---|---|---|
| `url` | string | **Required.** Where the list is downloaded from: an `http://` or `https://` URL. |
| `every` | duration | How often the list is downloaded again, at least 1h. Default: 24h. |

## certificates

`certificates.<name>`

The certificates shown by encrypted listeners: from files, or obtained from Let's Encrypt over ACME. Each has a name of your choice.

| Key | Takes | |
|---|---|---|
| `certificate` | string | The certificate file with its chain, in PEM, such as Let's Encrypt's `fullchain.pem`, relative to the configuration's folder unless absolute. With `acme`, where the certificate is written, relative to `state_dir`. Default with `acme`: `tls/<name>/fullchain.pem`. |
| `key` | string | The private key file, in PEM, such as Let's Encrypt's `privkey.pem`. Paths work as for `certificate`. |
| `acme` | object | Obtain and renew the certificate over ACME, with the DNS challenge. |

### acme

`certificates.<name>.acme`

A certificate obtained over ACME from an authority such as Let's Encrypt, using the DNS challenge.

| Key | Takes | |
|---|---|---|
| `names` | list of string | **Required.** The names the certificate is for, relative to the zone. Wildcards are allowed. A name of another domain is written in full with a dot at its end, such as `dns.lan.example.com.`: it needs `alias`. |
| `alias` | string | For names of another domain: the name in the zone, relative to it, where their challenges are written. At the other domain's DNS, each name's `_acme-challenge` name must be a CNAME to it, so that domain's DNS needs no key here. |
| `zone` | string | **Required.** The zone, one of `zones`, where the challenge's TXT record is written. Its provider must support TXT records. |
| `email` | string | An email address the authority may contact about the account. |
| `directory` | string | The ACME directory URL of the authority. Default: Let's Encrypt. When it changes, for example from the staging directory, the certificate is requested again at start. |
| `root` | string | For a private authority: the CA certificate that signs the directory's certificate. Default: the system's trusted certificates. |

## tasks

`tasks.<name>`

Which hosts' addresses go to which names. Each has a name of your choice. A task without hosts takes only its sources' addresses.

| Key | Takes | |
|---|---|---|
| `hosts` | list of object | The filters: the task takes every address that any of them matches. |
| `sources` | list of string | Sources whose addresses the task also takes. |
| `names` | by name: list of name | The names that get the addresses, by zone. A task used only in an `allow` may have none. |

### hosts

`tasks.<name>.hosts[]`

One filter of a task.

| Key | Takes | |
|---|---|---|
| `mac` | one or a list of MAC | The host's MAC is one of these: a MAC, or a MAC and a mask such as `00:11:22:00:00:00/ff:ff:ff:00:00:00` for every MAC of one maker. |
| `mac_type` | list of `global`, `!global`, `local`, `!local`, `unicast`, `!unicast`, `multicast`, `!multicast` | The host's MAC is of every kind listed, and of none written with `!`. |
| `self` | boolean | Whether the address belongs to the machine ipv6ddns runs on: `true` takes only those, `false` everything else. |
| `hostname` | value | One of the host's names matches this pattern, or one of these, in any case: `*` matches any characters and `?` one, such as `esp-*`. A name as DNS has it, such as `esp-1a2b3c`. Written as `pattern` with `sources`, only names from those sources count. |
| `address` | object | Rules about the address itself. |
| `service` | value | The host announces a DNS-SD service of one of these types over mDNS: a type such as `_esphomelib._tcp`, a list of types, or `type` with an `instance` pattern the service's instance name must match and the `port` it must be on. |

#### address

`tasks.<name>.hosts[].address`

Rules about the address.

| Key | Takes | |
|---|---|---|
| `family` | list of `4` or `6` | The address family: 4, 6, or both. Default: both. |
| `type` | list of kind of address | The address is of every kind listed, and of none written with `!`. |
| `prefix` | value | The address is in this network: written out, such as `2001:db8::/32`, or `address`, `source` and `plugin` for the network a router has now. |
| `mask` | list of address/mask | The address matches every one of these where the mask has a 1 bit: `::1/::ffff:ffff:ffff:ffff` matches addresses ending in `::1` in any network. To match any of several masks, write a filter for each. |
| `seen` | list of object | The address was seen in every one of these ways. To match any of several, write a filter for each. |
| `not_seen` | list of object | The address was seen in none of these ways. |

#### seen

`tasks.<name>.hosts[].address.seen[]`

A way the address was seen: by a discovery protocol, or reported from a table.

| Key | Takes | |
|---|---|---|
| `protocol` | `ndp`, `ping`, `arp`, `mdns`, `llmnr`, `netbios`, `dhcp`, `lldp`, `ssdp`, `wsd`, `dns` | Seen by this protocol, such as `ndp`. |
| `way` | `announced`, `answered`, `heard` | Seen this way: `announced`, `answered` or `heard`. |
| `on` | one or a list of string | Seen on one of these interfaces. |
| `reported` | object | Reported from a table rather than seen by a protocol. |

#### reported

`tasks.<name>.hosts[].address.seen[].reported`

The table the address was reported from: a plugin's router, or this machine's kernel.

| Key | Takes | |
|---|---|---|
| `by` | one or a list of string | Reported by one of these: a plugin's name, a plugin type such as `mikrotik` (every plugin of that type), or `kernel`. |
| `from` | one or a list of `neighbors`, `leases`, `addresses` | From one of these tables: `neighbors`, `leases`, or `addresses` (the router's own). |

#### not_seen

`tasks.<name>.hosts[].address.not_seen[]`

The same keys as [`seen`](#seen).

## web

`web`

The web server: the report, `/status.json`, `/metrics`, and `/nic/update` and `/push/<source>` for push sources.

| Key | Takes | |
|---|---|---|
| `listeners` | list of string | The listeners the web server answers on: their `http://` and `https://` entries. |

## homeassistant

`homeassistant`

Makes ipv6ddns a device in Home Assistant's ESPHome integration, showing each name, its addresses and its problems.

| Key | Takes | |
|---|---|---|
| `listeners` | list of string | The listeners Home Assistant connects to the device on, each one of `listeners`, with `esphome://` entries such as `esphome://192.168.1.0/24`. |
| `name` | string | The device's name, the one Home Assistant discovers: lower-case letters, digits and hyphens. Default: `ipv6ddns`. |
| `friendly_name` | string | The name Home Assistant displays. Default: `name`. |
| `key` | secret | The key that encrypts the connection: 32 bytes in base64, as made by `openssl rand -base64 32`. Home Assistant asks for it when adding the device. |
| `key_provisioning` | boolean | Instead of `key`: Home Assistant gives the device a key when adding it, and the key is kept in `state_dir`. |
| `announce` | boolean | Whether the device announces itself over mDNS, so Home Assistant finds it automatically. Default: true. |

## alerts

`alerts`

The network guard, run by discovery. It raises alarms for rogue router advertisements, rogue DHCP servers, ARP and NDP spoofing (an address answered from a MAC that isn't its own) and address conflicts. Here you set what it allows, and where alarms are sent besides the log, the report and Home Assistant.

| Key | Takes | |
|---|---|---|
| `enabled` | boolean | Whether the guard runs. Default: true, wherever discovery runs. |
| `notify` | list of secret | Where each alarm is sent when it starts and ends, besides the log, the report, `/status.json`, the metrics and Home Assistant's device. Each is a URL: `apprise://` or `apprises://` for an Apprise API server, which forwards to any of its services, such as `apprises://apprise.example.com/KEY?tags=security`; or `https://` or `http://`, where the alarm is posted as JSON. |
| `routers` | list of string | Routers allowed to send router advertisements, each a MAC or the address they advertise from, such as `fe80::1`. Default: those heard in the guard's first 10 minutes, which it solicits at start. |
| `dhcp_servers` | list of string | DHCP servers allowed to answer, each a MAC or the server's address, such as `192.168.1.1`. Default: those heard in the guard's first 10 minutes. |
| `protected` | list of string | Addresses no other MAC may answer for, in addition to each router's. Each is an address, optionally followed by the MACs allowed to have it, such as `192.168.1.1 00:00:5e:00:01:01`. Without MACs, the first MAC seen with it. VRRP virtual MACs may have any of them. |
| `quiet` | duration | How long an alarm lasts after it was last triggered. Default: 1h. |
