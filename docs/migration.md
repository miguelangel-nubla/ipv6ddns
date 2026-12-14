# Upgrading

What to change when you update ipv6ddns, newest version first. If you skip versions, read each entry in between; versions not listed need no changes.

## Upgrading to 0.35

ipv6ddns 0.35 runs nothing it doesn't need: no program of yours, and none of its work as root. `ipv6ddns --check` tells you what to change in an older configuration, and the first start moves the files ipv6ddns kept by itself.

### It gives root up at its start

On Linux, ipv6ddns now starts as root, reads what it needs, and then runs as its own user: uid and gid 65532 unless `--user` names another, with `CAP_NET_RAW`, plus `CAP_NET_BIND_SERVICE` for a port under 1024, and nothing else. See [what it runs as](installation.md#what-it-runs-as). What changes:

- **It no longer starts without root.** If you gave the binary `CAP_NET_RAW` with `setcap` and started it as another user, start it as root now, and name that user in `--user`.
- **A certificate you provide** must be readable by its user, or its group, because ipv6ddns reads it again when it is renewed. The log says which file it can't read.
- **Each `identity_file`** is read once, at start, as root, so it can stay readable by root only. A relative path is now relative to the configuration's folder, as for `${file:}`, and no longer to the folder ipv6ddns was started in.

### The state folder is state, beside the configuration

Without `state_dir`, ipv6ddns now writes to a folder named `state` beside the configuration, instead of directly beside the configuration. Its user owns what is in the state folder, and must not be able to replace the configuration. On the first start, ipv6ddns moves the files it kept beside the configuration into `state`, and logs each one. A `state_dir` that contains the configuration is refused.

A `state_dir` you set stays where it is. On the first start, ipv6ddns hands it and its contents to its user, if the folder is private (mode `0700`) or empty. A folder that holds older files and has another mode is refused, so that a folder others use doesn't become the user's: `chmod 700` it once. A `${file:}` or an `identity_file` inside it is refused too: move the file out.

### Command sources are gone

A `command` source ran a program of yours, with ipv6ddns's rights and secrets. ipv6ddns no longer runs programs: run the script where its tools are, from cron or a timer, and send what it prints to a push source's [`/push/<source>`](sources.md#a-scripts-updates). A configuration with a `command` source is refused, with a message that says so.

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

Then, wherever the script runs, every 5 minutes:

```sh
#!/bin/sh
set -eu
./wan_address.sh | curl --fail --silent --show-error -X PUT \
  -H "Authorization: Bearer $(cat /etc/ipv6ddns-wan-token)" \
  --data-binary @- http://192.168.1.2:8053/push/wan
```

- **The web server must listen where the script can reach it**, as for a router's [dyndns2 updates](sources.md#a-routers-updates).
- **Set `lifetime` a little longer than the interval.** Addresses the script stops sending then go away, and the source shows as failing in the report, as a failing command did.
- **The script prints the same as before**: the addresses, one per line. A line that isn't an address rejects the update, as it made a command's run fail; empty output removes the addresses.

## Upgrading to 0.32

ipv6ddns 0.32 is a rewrite in Rust. It does what 0.31 does, but its configuration uses different words: 0.32 can't read a 0.31 configuration, nor the files 0.31 kept in its state folder. Rewrite the configuration before you upgrade, following this page.

`ipv6ddns --check --config new.yaml` reads a configuration and reports what is wrong with it, without starting. Run it with 0.32 while 0.31 is still running: each problem says where it is and what to write instead.

One-time changes:

- **Home Assistant sees a new device.** Add it, and remove the old one and its entities by hand. Entities are now named after the zone and the name, such as `home_nas_addresses`.
- **Every ACME certificate is requested again** on the first start: 0.32 stores, beside each certificate, the directory it came from, and 0.31's certificates have none. The account stays the same, with the key 0.31 kept, `acme-account.key`.
- **Everything else refills by itself**: a push source's addresses at the router's next update, the blocklist copies, the names a DHCP server sent, and the challenges.

### The configuration, part by part

#### Credentials are zones

A credential was a zone at a provider, and is now called a zone. The provider's settings are the zone's own keys, with no `settings:` level:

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

Some providers' keys have new names, and so do two providers: `opnsense_unbound` is now `opnsense`, and `pfsense_restapi_unbound` is now `pfsense`. The [providers' reference](reference/providers.md) lists each provider's keys. A key that a provider doesn't accept is an error at that line, which `--check` reports.

`debounce` and `retry` sit beside the provider's keys, as they sat beside `settings`. A zone with the provider `resolver` has neither.

#### Tasks: hosts and names

A task's `filter` is now `hosts`, and its `endpoints` are now `names`: which hosts' addresses go to which names, by zone.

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

Two filter keys changed meaning, and nothing in the configuration shows it:

- **`family` defaults to both**, `4` and `6`; 0.31 took only `6`. A filter without it now takes a host's IPv4 addresses too, so a task for a public zone without `type` `global` now publishes the host's private IPv4. Give it `type` `global`, which keeps only the addresses the internet reaches, or `family` `6`, as before.
- **`private` is IPv4 only**: `10/8`, `172.16/12` and `192.168/16`. In 0.31 it also took IPv6 unique local addresses, which are now `ula`. All the kinds in one filter must hold at once, so to take both, write one filter for each:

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

- **`@` is the zone itself**; 0.31 used an empty name.
- **A name ending in a dot is a full name**, and must be inside the zone.
- **Link-local addresses go in no record** unless a filter asks for them with `link_local` in its `type`.

#### Discovery

| 0.31 | 0.32 |
|---|---|
| `discovery.ipv4.enabled` | `discovery.ipv4`: true or false |
| `discovery.ipv6.lifetime`, `discovery.ipv4.lifetime`, `discovery.hostnames.lifetime` | `discovery.lifetime`, one for all |
| `discovery.protocols.dns.servers` | `discovery.name_servers` |
| `discovery.plugins` | `plugins`, at the top |
| a plugin's `interval` | `every` |
| a plugin's `use_tls` | `tls` |

The protocols no longer have switches: each runs wherever the system supports it. So `discovery.protocols`, and each family's `active` and `listen`, are gone. `discovery.interfaces` and `discovery.exclude_interfaces` choose where discovery runs.

`discovery.ipv4` only turns on what this machine itself sends and hears over IPv4: ARP, and name queries over IPv4. IPv4 addresses learned in other ways are kept without it: from the kernel's neighbor table, a plugin's neighbors and leases, and a DHCP server's dynamic updates.

`discovery.solicit.ipv6` is unchanged. `discovery.solicit.ipv4` is gone: discovery now sends ARP to every address of a local network of /22 or smaller, and in a larger network to the 256 addresses around this machine's own. 0.31 asked only for the MACs the filters named, within their `prefix`, up to 4096 addresses.

#### Sources

A source's `interval` is now `every`. A push source's `state_file` is gone: its addresses are kept in `push-<name>.json`, in `state_dir`.

An `http`, `dns`, `command` or `homeassistant` source no longer has a `lifetime`; a source that sets it is refused, so remove it. Its addresses don't expire: a failed run keeps them, however long, and shows its error in the report, and a successful run replaces them. A run that partly fails, such as one `family` of two, updates the family it got and keeps the other: see [sources: runs](sources.md#runs). A push source's `lifetime` is unchanged.

#### The web server and the listeners

There is one web server, `web`, and it serves on listeners, like the resolvers. A listener entry is a URL with its scheme: a port alone is written `http://8053`, and a list is a YAML list, not words separated by commas.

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

A web server's `allow` is now its listener's `allow`.

#### The resolvers

| 0.31 | 0.32 |
|---|---|
| `forward_unknown_private_reverse_queries: true` | `private_reverse: forward` |
| a zone's `resolver`, or `resolvers` | `resolvers`, a list: every resolver, without it |
| a key's `algorithm` | gone: a key is of HMAC-SHA256 |
| a permission of `challenges`: `credential` | `zone` |
| a blocklist's `interval` | `every` |

- **A DHCP server's names** are still kept in `state_dir`, but in a file with a different name and format, `names-<key>,<zone>.json`. 0.31's file isn't read, so after the upgrade the names come back when the server sends them again. A name now lasts one lease after the server last sent it, three times its TTL, unless the server removes it first; 0.31 kept it until the server removed it. Kea only sends a name again at renewal with `"ddns-update-on-renew": true`, and ISC dhcpd only with `update-optimization false;`: set it, or names disappear mid-lease. See [names from your DHCP server](guides/dhcp-server-names.md#how-names-are-kept).
- **The challenge values a key added** are kept in a file with a different name and format, `challenges-<resolver>,<key>,<zone>,<hash>.json`. 0.31's file isn't read, and is removed on the first start: a challenge a client left behind under 0.31 stays at the provider until you remove it. A challenge no longer replaces all of the name's TXT records, as in 0.31: each value is added to, or removed from, what the provider has, so values from other writers of the name stay.
- **The blocklist copies** are now named after a hash of their `url`: the first start after the upgrade downloads each list again, and removes the old copies.

#### Certificates

An `acme` certificate's `credential` is now `zone`. `acme.root` is new: the certificate of your own authority, such as a test one.

#### Home Assistant

The device also listens on listeners, with the scheme `esphome://`:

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

`key_provisioning_state_file` is gone: what Home Assistant gives the device is kept in `homeassistant.state`, in `state_dir`. Two instances in one folder each need their own `state_dir`.

#### The log

`log_level` is now `log.level`. `log.format` is new: `text`, `json`, or `auto`, which is text on a terminal and JSON otherwise.

### From ipv6disc

The ipv6disc command is retired and its repository archived: its discovery is now part of ipv6ddns. ipv6ddns with no tasks does what ipv6disc did: it discovers hosts, and `--live` and the report show them.

- **The configuration.** ipv6disc's file is 0.31's `discovery` block, at the top level: write it under `discovery:` as described in [discovery](#discovery) above, with `plugins` at the top level. A configuration with nothing else is complete.
- **The flags.** `--config`, `--live` and `--version` are unchanged. Without `--config`, ipv6ddns reads its own `config.yaml` or `/etc/ipv6ddns/config.yaml`, and one of them must exist: an empty file discovers with the defaults.
- **The log.** The events have names: `host identified`, `host expired`, `host removed` and `host named`, each with its `ip` or `name` and its `mac`. What found the host is `origin`, not `source`, and the text is `message`, not `msg`. ipv6disc's `host name expired` has no counterpart: a name that goes away shows in the report. In JSON, for example: `jq 'select(.message == "host identified") | .ip'`.
- **The hosts as JSON** are at the web server's `/status.json`, with a `web` block: see [what it serves](installation.md#what-it-serves).
- **The image** is `ghcr.io/miguelangel-nubla/ipv6ddns`, and the formula `miguelangel-nubla/tap/ipv6ddns`. ipv6disc's image and formula stay at its last version, 0.24.3.
- **The Go library** has no successor: discovery is part of the program, not a crate of its own.

### In the Home Assistant app

The 0.32 app doesn't start with a 0.31 configuration: its log says what is wrong. Rewrite `config.yaml` before you update the app, following this page, or remove it, and the app writes a starting one at its next start. Home Assistant then finds a new device: add it, and remove the old one.

### What 0.32 doesn't have

- **Solaris.** The 0.31 Solaris build has no successor: Rust's library for Solaris links against what Solaris 11 has, and the builds are made on Linux, which has Solaris 10's.
- **Discovery on FreeBSD, NetBSD and Windows.** ipv6ddns runs there with its plugins, sources, providers and resolvers, but doesn't find hosts by itself yet.
- **MIPS, s390x, OpenBSD, and the BSDs on ARM**, which Rust only builds for with a toolchain of their own.
