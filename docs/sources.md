# Sources

A source gives addresses that have no MAC, which discovery therefore can't find. Examples are the network's public IPv4, or an address that a script knows. A task gets the addresses of the sources it names in its `sources`, in addition to the addresses its [filters](filtering.md) choose. The keys are in the [reference](reference/configuration.md#sources).

A source's addresses go to the names a task writes as they are, never to a [template](hostnames.md): a source has no host to fill one in.

## The public IPv4

Behind IPv4 NAT, a server has a private address. The internet reaches the server at the router's public address, through a port forward. So the server's A record must be the network's public IPv4. A `dns` source finds that address:

```yaml
sources:
  wan:
    type: dns
tasks:
  web:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:             # the server's own IPv6, for the AAAA record
            - global
    sources:                # and the public IPv4, for the A record
      - wan
    names:
      cloudflare:
        - www
zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 1h
```

## Types

| Type | Gives |
|---|---|
| `dns` | The network's public address for each `family`, as public resolvers see it. It asks OpenDNS for `myip.opendns.com`, or Google for `o-o.myaddr.l.google.com` if OpenDNS fails. Each query goes out over its own family, so it gets that family's public address |
| `http` | The same public address, from web services. It asks ipify, icanhazip and ident.me in turn, or the `urls` you give, which must answer with the address alone |
| `static` | The `addresses` you list. Use it for an address that doesn't change, or that discovery can't reach |
| `homeassistant` | The addresses in the state of a Home Assistant `entity`, or in one of its `attribute`s: see the [Home Assistant integration](home-assistant-integration.md#an-entitys-addresses) |
| `push` | The addresses sent to it: by your router, as it would send them to a DynDNS service (see [a router's updates](#a-routers-updates)); by a script (see [a script's updates](#a-scripts-updates)); or by a host as dynamic updates signed with a key (see [a key's updates](#a-keys-updates)) |

A `dns` or `http` source asks its services in order until one answers. Each service gets its share of the time a run has, so a service that hangs doesn't stop the next one from being asked.

For `dns` and `http`, `family` is `4` alone by default. With both, `4` and `6`, they also find the public IPv6, for a network whose hosts all go out through one address.

A `dns` source asks the public resolvers directly, over UDP port 53. Some networks redirect all outgoing DNS to a resolver of their own, for example with a router rule that forces DNS through Pi-hole or AdGuard, and some ISPs do the same. That resolver then asks on the source's behalf, and the answer can be the resolver's address instead of the network's. On such a network, use `type: http`. ipv6ddns refuses answers it can tell were relayed, but it can't always tell.

An `http` source goes through the `HTTPS_PROXY` proxy when that variable is set. The address it finds is then the one the proxy goes out from.

Each type accepts only its own keys. A key of another type, such as `addresses` in an `http` source, is an error, so a source never gives something other than what its keys say.

## A name with fixed addresses

A `static` source, with a task that takes it, gives a name addresses you write yourself, such as a service's, at a provider or in a resolver zone. The name is kept like any task's name: at a provider it has exactly these addresses after each update, its other record types are left alone, and ipv6ddns writes it again at each start. This is how you add names of your own to a zone at a provider, such as a router's or a DNS server's: only a resolver zone has `records`.

<!-- part -->
```yaml
sources:
  printer-4:
    type: static
    addresses:
      - 192.168.1.20
  printer-6:
    type: static
    addresses:
      - fd00::20

tasks:
  printer:
    sources:
      - printer-4
      - printer-6
    names:
      home:
        - printer
      lan:
        - printer
  printer-ipv4:
    sources:
      - printer-4
    names:
      home:
        - 4.printer
```

- **A task takes every address of its sources.** So a name with one family alone, such as `4.printer`, needs a source with that family alone. At a provider, its records of the other family are removed.
- **One task can give a name in several zones,** as `home` and `lan` above: the same records at a provider and in a resolver zone, written once.
- **`*` and `@` are names like any other,** for a wildcard and for the zone itself.
- **A name you take out stays at the provider**, unless the zone has [`remove_orphans`](hostnames.md#when-a-host-leaves), which keeps a list of what ipv6ddns wrote and removes it after a start. Otherwise, remove it there yourself.

A resolver zone also takes records written as zone-file lines, of any type, such as a CNAME: see [its records](resolver.md#records).

## Runs

A source runs at the start, then every `every`, five minutes by default. A run may take most of the time until the next one, and a minute at most. A static source takes no `every`. Two types don't run at all: a `homeassistant` source gets the entity's state from Home Assistant when it connects and each time the state changes, and a `push` source is sent its addresses.

A source's addresses don't expire with time, except a `push` source's when it has a `lifetime`. A source keeps its addresses until a run that works, or a new state, replaces them, however long it fails meanwhile. Each run ends in one of these ways:

| A run | The source's addresses |
|---|---|
| **Works** | The source has the addresses the run gives. An address it no longer gives goes at once, such as the public address from before the ISP changed it. If the run gives none, the source has none, and a name with no other address loses its record |
| **Fails** | The source keeps the addresses it had, however long it fails. So a service that is down for days doesn't take the record away. The report shows the error |
| **Fails in part**, such as one `family` of two | For each family (IPv4 or IPv6) the run gives an address of, the run's addresses replace the old ones. Each family it gives none of keeps the addresses it had. The report shows the error |

So with `family` `4` and `6`, a run whose IPv6 service is down still updates the IPv4 address, and keeps the IPv6 one.

A run that gives no address means different things for different sources:

| Source | Gives no address when | Which counts as |
|---|---|---|
| `homeassistant` | The state is empty, such as a cleared `input_text` | No addresses: the old ones go at once |
| | The entity has no value yet, or Home Assistant isn't connected | A wait: the addresses are kept, however long it lasts |
| `http`, `dns` | The service doesn't answer with an address | A failure. A network always has a public address, so a missing answer is the service's fault |

A static source always gives its `addresses`. A static source without any is refused when the configuration is read.

An error is logged when it starts and when it is over, not at each run while it lasts. The report shows each source's addresses, its runs and its failures, its last error under it, and what it waits for. `/status.json` has them as `addresses`, `asked`, `failed`, `error`, `last_success_seconds_ago`, and `waiting_for` with `waiting_seconds`.

A restart starts a source with no address. So if a service is down at the start, there is nothing to keep, and the names it gives have no record until it answers. With `remember`, an `http`, `dns` or `homeassistant` source saves its addresses in `source-<name>.json` in the [state folder](configuration.md#state), and has them at once after a start, as if ipv6ddns had kept running. A first run that fails keeps them, and one that works replaces them. A `homeassistant` source gives them until Home Assistant sends the state again. The file is written each time the addresses change, and at no other time.

<!-- part -->
```yaml
sources:
  wan:
    type: http
    remember: true
```

A `push` source always keeps its addresses: see [a router's updates](#a-routers-updates).

A `lifetime` in an `http` or `dns` source, from an old configuration, is refused as a key the type doesn't take: remove it.

## A router's updates

A router's dynamic DNS can send its public addresses to ipv6ddns as soon as they change, as it would to a DynDNS service. A `push` source takes them through the [web server](installation.md#the-web-report), at `/nic/update`, in the dyndns2 protocol that most routers speak:

```yaml
listeners:
  web:
    listen:
      - http://192.168.1.2:8053 # the router must be able to reach it

web:
  listeners:
    - web

sources:
  wan:
    type: push
    password: ${file:wan_push_password}

tasks:
  web:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    sources:
      - wan
    names:
      cloudflare:
        - www

zones:
  cloudflare:
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
    ttl: 1h
```

On the router, the hostname is the source's name, `wan`, and the password is the source's:

| Router | Where | What |
|---|---|---|
| UniFi | *Settings → Internet → Dynamic DNS*, service *custom* | Server `192.168.1.2:8053/nic/update?hostname=%h&myip=%i`, Hostname `wan`, Username anything, Password the source's |
| Fritz!Box | *Internet → Permit Access → DynDNS*, provider *user-defined* | Update URL `http://192.168.1.2:8053/nic/update?hostname=<domain>&myip=<ipaddr>&myipv6=<ip6addr>&ip6lanprefix=<ip6lanprefix>&password=<pass>`, Domain name `wan`, Username anything, Password the source's |
| OPNsense | *Services → Dynamic DNS*, service *Custom*, protocol *DynDNS 2* | Server `192.168.1.2:8053`, Hostname `wan`, Username anything, Password the source's, without SSL |
| pfSense | *Services → Dynamic DNS*, type *Custom* | Update URL `http://192.168.1.2:8053/nic/update?hostname=wan&myip=%IP%`, Username anything, Password the source's |
| OpenWrt | ddns-scripts, a custom update URL | `http://[USERNAME]:[PASSWORD]@192.168.1.2:8053/nic/update?hostname=[DOMAIN]&myip=[IP]` |
| ddclient | `protocol=dyndns2` | `server=192.168.1.2:8053`, `ssl=no`, the hostname `wan` |

- **Each update replaces the addresses of the families it has.** An IPv4 address replaces the IPv4 one and leaves the IPv6 one, so routers that send each family separately, as OPNsense, pfSense and OpenWrt do, don't remove one with the other. `myip` takes one address or several separated by commas, as ddclient sends them; `myipv6` takes the IPv6 one separately. An empty value is no address.
- **Without `myip`,** the address is the one the update came from, if the internet can reach it, as for a router on the internet. An update without `myip` is refused when it comes from the LAN, or through a tunnel or a carrier's NAT (`100.64.0.0/10`), whose addresses nothing on the internet reaches.
- **The password** is HTTP basic's, or `password` in the URL, for routers that put it there. The username is not checked. A refused password waits a second before its answer.
- **The answer** is dyndns2's: `good` and the addresses, or `nochg` when they didn't change, with HTTP 200. On an error: `badauth` with 401, `nohost` with 404 for a hostname that is not a push source, or `911` with 400 for an update with no address it can take. Some routers read only the status, so an error never comes with 200.
- **The addresses stay until the next update**, however long that takes: routers send when the address changes, and otherwise some only every few weeks. With a `lifetime`, of a minute at least, each address goes if no update sends it again within that time.
- **A restart keeps them,** each for what is left of its `lifetime`. They are written to `push-<source>.json` in the [state folder](configuration.md#state).
- **The source's name** is the hostname the router sends, and part of its file's name. It can't contain a comma, which separates several hostnames, or a slash, and can't start or end with a space.

### The prefix of the LAN

A Fritz!Box also sends its LAN's IPv6 prefix, as `ip6lanprefix` in the URL above, with its length (a /64 without one). When the ISP changes the prefix, the devices keep their addresses in the old prefix for a while, and discovery keeps them for their lifetime, an hour by default. So a name would have the old address and the new one together. A filter whose [`prefix`](filtering.md#prefix) names the source takes only the IPv6 addresses in the prefix that source's router sent last, so the old ones leave the name as soon as the router sends the new prefix:

<!-- part -->
```yaml
# The task above, taking only the server's addresses in the LAN's prefix.
tasks:
  web:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
          prefix:
            source: wan
    sources:
      - wan
    names:
      cloudflare:
        - www
```

- Until the router has sent a prefix, the filter takes no address. It never takes an IPv4 address: give those a filter of their own, if the name should have them.
- Where ipv6ddns runs on the router's own link, none of this is needed: it hears the router advertise the old network as no longer preferred, and those addresses are [`deprecated`](filtering.md#address), which no filter takes unless it asks.
- A unique local address, `fd00::/8`, is never in a prefix the ISP gives, so a filter with this rule leaves it out. Give it a filter of its own, if a name should have it.
- The prefix is kept in the source's file, so it survives a restart, and `/status.json` shows it.

The web server has no other authentication, so give it a LAN address, not one the internet reaches. UniFi's dynamic DNS sends IPv4 alone; the devices' IPv6 addresses come from discovery anyway.

## A script's updates

A script, program or cron job sets a push source's addresses with an HTTP `PUT` to `/push/<source>` on the [web server](installation.md#the-web-report). The body has the addresses, one per line:

```yaml
listeners:
  web:
    listen:
      - http://192.168.1.2:8053

web:
  listeners:
    - web

sources:
  wan:
    type: push
    password: ${file:wan_push_password}
    lifetime: 15m
```

Run it as often as the address may change, such as from cron every 5 minutes, wherever the script's tools are:

```sh
./wan_address.sh | curl --fail --silent --show-error -X PUT \
  -H "Authorization: Bearer $(cat /etc/wan_push_password)" \
  --data-binary @- http://192.168.1.2:8053/push/wan
```

- **The body is all the addresses the source has.** Addresses it had that the body lacks are removed, unlike a router's update, which replaces only the families it sends. `?family=4` or `?family=6` replaces one family alone and leaves the other. An empty body, or a `DELETE`, removes them all.
- **A line that is not an address refuses the whole update**, and nothing changes. So a script that prints an error where its address would be removes nothing. Blank lines, and spaces around an address, are ignored.
- **The password** is the source's, as a Bearer token, or as HTTP basic's, as `curl -u script:password` sends it. It is never read from the URL, which logs keep. A refused one waits a second before its answer.
- **The answer** is JSON: `{"source": "wan", "changed": true, "addresses": [...]}` with 200, and `{"error": "..."}` with 400, 401, 404 or 405.
- **A `lifetime`** removes what isn't sent again within it. Make it a little longer than the script's interval, so that a script that stopped leaves no old address behind. The report then says the source has had no addresses within its lifetime, and `ipv6ddns_source_last_success_timestamp_seconds` tells when it was last sent anything.
- What a script sends survives a restart, as a router's does, in `push-<source>.json`.

## A key's updates

A host can send its own addresses as RFC 2136 dynamic updates, signed with a TSIG key, to an ipv6ddns [resolver](local-zones.md#dynamic-updates). Examples are a VPS whose address changes, running `nsupdate` from cron, or a router's RFC 2136 client, such as pfSense's. A key's `addresses` permission sends them to a push source:

```yaml
sources:
  vps:
    type: push

listeners:
  home:
    listen:
      - dns://192.168.1.2

resolvers:
  home:
    listeners:
      - home
    upstream:
      - 1.1.1.1
    updates:
      keys:
        vps:
          secret: ${file:tsig_vps}
          permissions:
            - addresses:
                source: vps
                zone: example.com

tasks:
  vps:
    sources:
      - vps
    names:
      cloudflare:
        - vps

zones:
  cloudflare:
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
    ttl: 1h
```

On the VPS, as often as its address may change:

```text
nsupdate -k /etc/tsig_vps.key <<EOF
server 192.168.1.2
update delete vps.example.com A
update add vps.example.com 300 A 198.51.100.42
update delete vps.example.com AAAA
update add vps.example.com 300 AAAA 2001:db8:2::42
send
EOF
```

- **The name the client updates** is the source's name in the zone, `vps.example.com`, unless the permission gives another `name`. It only says which source the update is for: the names published are the tasks', as above, where the task gives it the same name.
- **An update says exactly what changes**: an address added, one removed, or all of a family removed. Unlike dyndns2, sending IPv4 leaves the IPv6 addresses as they are; removing them takes `update delete vps.example.com AAAA`.
- **An update changes what the source has, whoever sent it.** An address sent to `/nic/update`, or kept from before a restart, stays until an update removes it. An update's prerequisites, and a client's signed queries, see those addresses too.
- **Without a `password`,** the source takes only the key's updates, and refuses every request at `/nic/update`; it needs no web server then. With one, it takes both.
- **The addresses stay until the next update**, and a restart keeps them, as with a router's. The TTL sent is ignored: the zone sets its own.
- **Only A and AAAA records of that name** can be updated: an update of anything else is refused, unless the key has a permission for it.

## A script of yours

ipv6ddns runs no programs itself. A script runs where its tools are, from cron or a timer, and sends what it finds to the source's `/push/<source>`, as [a script's updates](#a-scripts-updates) describes. That keeps the script's rights separate: it reaches ipv6ddns with the source's password alone, and can change that source's addresses and nothing else.

What the script must do, with `set -euo pipefail` and `curl --fail`:

- **With addresses to give:** print them, one per line. The `PUT` replaces the source's addresses with them.
- **With none to give:** print nothing. The `PUT` of an empty body removes the addresses.
- **When it can't tell**, for example because the service it asks doesn't answer: fail, and send nothing. The addresses stay, for their `lifetime` if the source has one. With `pipefail`, a failing `curl` before the end of a pipe does that for you.

A line that isn't an address refuses the update. One example is the `null` that `jq` prints for a missing field: use `jq -e`, which exits non-zero there instead.
