# Upgrading

What to change when you update ipv6ddns, newest version first. Updating across several versions, read each one's on the way: those not here need nothing.

## Upgrading to 0.35

ipv6ddns 0.35 runs nothing it doesn't need to: no program of its own, and none of its work as root. `ipv6ddns --check` says what to change in a configuration of before, and the start moves what it kept by itself.

### It gives root up at its start

On Linux, ipv6ddns starts as root, reads what it needs, and then runs as a user of its own, uid and gid 65532 unless `--user` names another, with `CAP_NET_RAW` and, for a port under 1024, `CAP_NET_BIND_SERVICE`, and nothing else: see [what it runs as](installation.md#what-it-runs-as). What changes:

- **Started without root, it doesn't start**: a binary given `CAP_NET_RAW` with `setcap` and started by another user, as before, starts as root now, and names that user in `--user`.
- **A certificate you give**, which it reads again when it is renewed, must be readable by its user, or by its group. Its log says which file it can't read.
- **Each `identity_file`** is read once, at the start, as root: it may stay readable by root alone. A relative path is of the configuration's folder now, as `${file:}`'s, and no longer of the folder ipv6ddns was started in.

### The state folder is state, beside the configuration

Without `state_dir`, what ipv6ddns writes goes in the folder `state`, beside the configuration, and no longer beside the configuration itself: its user owns what is in the state folder, and must not be able to replace the configuration. At the first start, ipv6ddns moves into `state` the files it kept beside the configuration, and the log says each. A `state_dir` that holds the configuration is refused.

A `state_dir` you give stays where it is, and becomes the user's at the first start, with what is in it, when it is private, of mode `0700`, or empty. One that has files of before and another mode is refused, so that a folder others use doesn't become the user's: `chmod 700` it, once. A `${file:}` or an `identity_file` in it is refused too: move the file out of it.

### Command sources are gone

A `command` source ran a program of yours, with the rights and the secrets of ipv6ddns. ipv6ddns runs no program now: the script runs where its tools are, from cron or a timer, and puts what it prints at a push source's [`/push/<source>`](sources.md#a-scripts-updates). A configuration with a `command` source is refused, and says so.

<!-- part -->
```yaml
# 0.34
# sources:
#   wan:
#     type: command
#     command: ./wan_address.sh
#     every: 5m
sources:
  wan:
    type: push
    password: ${file:wan_push_password}
    lifetime: 15m
```

And, where the script runs, every 5 minutes:

```sh
#!/bin/sh
set -eu
./wan_address.sh | curl --fail --silent --show-error -X PUT \
  -H "Authorization: Bearer $(cat /etc/ipv6ddns-wan-token)" \
  --data-binary @- http://192.168.1.2:8053/push/wan
```

- **The web server must listen where the script reaches it**, as a router's [dyndns2 updates](sources.md#a-routers-updates) need.
- **A `lifetime` a little longer than the interval** takes away what the script stops sending, and makes the source fail in the report, as a failing command did.
- **What the script must print** is as before: the addresses, one per line. A line that is not an address refuses the update, as a command's made its run fail; an empty output takes the addresses away.

## Upgrading to 0.32

ipv6ddns 0.32 is a rewrite, in Rust. It does what 0.31 does, and its configuration says it in other words: 0.32 doesn't read a configuration of 0.31, nor the files 0.31 kept in its state folder. Write the configuration again before you upgrade, with this page beside you.

`ipv6ddns --check --config new.yaml` reads a configuration and tells what is wrong with it, without starting. Run it with 0.32 while 0.31 still runs: each problem says where it is and what to write instead.

What else changes, once:

- **Home Assistant sees a new device.** Add it, and remove the old one and its entities by hand. The entities are named after the zone and the name now, as `home_nas_addresses`.
- **Every certificate of ACME is asked for again**, at the first start: 0.32 keeps, beside each, the directory it was got from, and 0.31's has none. The account is the same, of the key 0.31 kept, `acme-account.key`.
- **The rest fills again by itself**: a push source's addresses at the router's next update, the blocklists' copies, the names a DHCP server sent and the challenges.

### The configuration, part by part

#### Credentials are zones

A credential was a zone at a provider. It is called that now, and the provider's settings are the zone's own keys, with no `settings:` under it:

<!-- part -->
```yaml
# 0.31
# credentials:
#   home:
#     provider: cloudflare
#     settings:
#       api_token: ${CLOUDFLARE_TOKEN}
#       zone: example.com
zones:
  home:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
```

Some providers' keys have new names, and two providers too: `opnsense_unbound` is `opnsense`, and `pfsense_restapi_unbound` is `pfsense`. The [providers' reference](reference/providers.md) has each provider's keys. A key that a provider doesn't take is an error at its place, which `--check` tells.

`debounce` and `retry` are beside the provider's keys, as they were beside `settings`. A zone of the provider `resolver` has neither.

#### Tasks: hosts and names

A task's `filter` is `hosts`, and its `endpoints` are `names`: which hosts' addresses go to which names, by zone.

<!-- part -->
```yaml
# 0.31
# tasks:
#   nas:
#     filter:
#       - mac:
#           address: "00:11:22:33:44:55"
#         ip:
#           type:
#             - global
#     endpoints:
#       home:
#         - nas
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

In a filter:

| 0.31 | 0.32 |
|---|---|
| `mac.address`, `mac.mask` | `mac`: a MAC, or a MAC and its mask, as `00:11:22:00:00:00/ff:ff:ff:00:00:00`; one, or a list |
| `mac.type` | `mac_type` |
| `ip` | `address`, with the same keys under it |
| `ip.seen[].interfaces` | `address.seen[].on` |

Two of a filter's keys mean other than they did, which a configuration doesn't show:

- **`family` is both by default**, `4` and `6`, where 0.31 took `6` alone. A filter without it takes a host's IPv4 addresses too. So a task for a public zone with no `type` `global` now publishes a host's private IPv4: give it `type` `global`, which keeps only the addresses the internet reaches, or `family` `6`, as it was.
- **`private` is IPv4's alone**: `10/8`, `172.16/12` and `192.168/16`. 0.31's took IPv6's unique local addresses too, which are `ula`. The kinds of one filter must all hold, so for both, write a filter for each:

<!-- part -->
```yaml
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          family:
            - 4
          type:
            - private
      - mac: 00:11:22:33:44:55
        address:
          type:
            - ula
    names:
      home:
        - nas
```

In the names:

- **`@` is the zone itself**, where 0.31 took an empty name.
- **A name with a dot at its end is in full**, and must be of the zone.
- **A link-local address is in no record** unless a filter asks for it, with `link_local` in its `type`.

#### Discovery

| 0.31 | 0.32 |
|---|---|
| `discovery.ipv4.enabled` | `discovery.ipv4`: true or false |
| `discovery.ipv6.lifetime`, `discovery.ipv4.lifetime`, `discovery.hostnames.lifetime` | `discovery.lifetime`, one for all |
| `discovery.protocols.dns.servers` | `discovery.name_servers` |
| `discovery.plugins` | `plugins`, at the top |
| a plugin's `interval` | `every` |
| a plugin's `use_tls` | `tls` |

The protocols have no switches now: each runs where the system has it. So `discovery.protocols`, and each family's `active` and `listen`, are gone. `discovery.interfaces` and `discovery.exclude_interfaces` choose where it runs.

`discovery.ipv4` turns on only what this machine sends and hears of IPv4: ARP, and the questions for the names over IPv4. The IPv4 addresses told otherwise are kept without it: those of the kernel's neighbor table, of a plugin's neighbors and leases, and of a DHCP server's dynamic updates.

`discovery.solicit.ipv6` is as it was. `discovery.solicit.ipv4` is gone: the discovery asks by ARP every address of a local network of a /22 or smaller, and in a larger one the 256 around this machine's own. 0.31 asked, for the MACs the filters named, within their `prefix` up to 4096 addresses.

#### Sources

A source's `interval` is `every`. A push source's `state_file` is gone: its addresses are kept in `push-<name>.json`, in `state_dir`.

An `http`, `dns`, `command` or `homeassistant` source has no `lifetime` now, and one that has it is refused: remove it. Its addresses don't expire: a run that fails keeps them, however long, and shows its error in the report, and a run that works takes their place. A run that fails in part, as one `family` of two, changes the family it told and keeps the other: see [sources: runs](sources.md#runs). A push source's `lifetime` is as it was.

#### The web server and the listeners

There is one web server, `web`, and it serves on listeners, as the resolvers do. A listener's entry is a URL of its scheme: a port alone is written as `http://8053`, and a list is a list, not words with commas between them.

<!-- part -->
```yaml
# 0.31
# webservers:
#   main:
#     listeners:
#       - web
web:
  listeners:
    - web
```

A web server's `allow` is its listener's `allow`.

#### The resolvers

| 0.31 | 0.32 |
|---|---|
| `forward_unknown_private_reverse_queries: true` | `private_reverse: forward` |
| a zone's `resolver`, or `resolvers` | `resolvers`, a list: every resolver, without it |
| a key's `algorithm` | gone: a key is of HMAC-SHA256 |
| a permission of `challenges`: `credential` | `zone` |
| a blocklist's `interval` | `every` |

A DHCP server's names are kept in `state_dir`, as before, in a file of another name and shape, `names-<key>,<zone>.json`: 0.31's isn't read, so after the upgrade they come back when the server sends them again. A name lasts one lease after the server last sent it, three times its TTL, unless the server removes it first: 0.31 kept it until the server removed it. Kea sends a name again at a renewal only with `"ddns-update-on-renew": true`, and ISC dhcpd only with `update-optimization false;`: set it, or names go mid-lease. See [names from your DHCP server](guides/dhcp-server-names.md#how-names-are-kept). The challenge values a key added are kept in a file, `challenges-<resolver>,<key>,<zone>,<hash>.json`, of another name and shape than 0.31's. 0.31's isn't read, and is removed at the first start: a challenge a client left behind under 0.31 stays at the provider until you remove it. A challenge is no longer written as the whole of the name's TXT records, as 0.31 did: each value is added to what the provider has, or removed from it, so the values of another writer of the name stay.

The copies of the blocklists are named after a hash of their `url` now: the first start after the upgrade downloads each list again, and removes the copies of before.

#### Certificates

An `acme` certificate's `credential` is `zone`. `acme.root` is new: the certificate of an authority of your own, as a test's.

#### Home Assistant

The device listens on listeners too, with the scheme `esphome://`:

<!-- part -->
```yaml
# 0.31
# homeassistant:
#   listen:
#     - 192.168.1.0/24
#   port: 6053
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
```

`key_provisioning_state_file` is gone: what Home Assistant gives the device is kept in `homeassistant.state`, in `state_dir`. Two instances in one folder each need a `state_dir` of their own.

#### The log

`log_level` is `log.level`. `log.format` is new: `text`, `json`, or `auto`, which is text on a terminal and JSON otherwise.

### From ipv6disc

The ipv6disc command is retired, and its repository archived: its discovery is a part of ipv6ddns now. ipv6ddns with no tasks does what ipv6disc did: it discovers, and `--live` and the report show the hosts.

- **The configuration.** ipv6disc's file is 0.31's `discovery` block, at the top: write it under `discovery:`, as [discovery](#discovery) above says, with `plugins` at the top. A configuration of nothing else is a whole one.
- **The flags.** `--config`, `--live` and `--version` are as they were. ipv6ddns's own `config.yaml`, or `/etc/ipv6ddns/config.yaml`, is read without `--config`, and one of them must be there: an empty file discovers with the defaults.
- **The log.** The events have their names, `host identified`, `host expired`, `host removed` and `host named`, and each its `ip` or `name` and its `mac`; what found it is `origin`, not `source`, and the text is `message`, not `msg`. ipv6disc's `host name expired` has no counterpart: a name that goes is in the report. In JSON, as `jq 'select(.message == "host identified") | .ip'`.
- **The hosts as JSON** are at the web server's `/status.json`, with a `web` block: see [what it serves](installation.md#what-it-serves).
- **The image** is `ghcr.io/miguelangel-nubla/ipv6ddns`, and the formula `miguelangel-nubla/tap/ipv6ddns`. The image and the formula of ipv6disc stay at its last version, 0.24.3.
- **The Go library** has no successor: the discovery is a part of the program, and no crate of its own.

### In the Home Assistant app

The app of 0.32 doesn't start with a configuration of 0.31: its log says what is wrong. Write `config.yaml` again before you update the app, with this page beside you, or remove it, and the app writes the starting one at its next start. Home Assistant then finds a new device: add it, and remove the old one.

### What 0.32 doesn't have

- **Solaris.** Its build of 0.31 has no successor: Rust's library for Solaris links what Solaris 11 has, and the builds are made on Linux, which has Solaris 10's.
- **The discovery on FreeBSD, NetBSD and Windows.** ipv6ddns runs there, with its plugins, sources, providers and resolvers, and finds no host by itself yet.
- **MIPS, s390x, OpenBSD, and the BSDs on ARM**, which Rust builds for only with a toolchain of their own.
