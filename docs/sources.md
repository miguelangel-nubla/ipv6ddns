# Sources

A source gives addresses that have no MAC, so discovery can't find them: the network's public IPv4, say, or an address a script knows. A task gets the addresses of the sources in its `sources`, on top of the addresses its [filters](filtering.md) choose. The keys are in the [reference](reference/configuration.md#sources).

A source's addresses go only to a task's fixed names, never to a [template](hostnames.md): there is no host to fill one in.

## The public IPv4

Behind IPv4 NAT, a server has a private address, and the internet reaches it through a port forward on the router's public address. So the server's A record must be the network's public IPv4. A `dns` source finds it:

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

About `dns` and `http`:

- **`family`** is `4` alone by default. With `4` and `6`, they also find the public IPv6, for a network whose hosts all go out through one address.
- **The services are asked in order** until one answers. Each gets its share of the run's time, so one that hangs doesn't stop the next.
- **DNS redirected by the network:** a `dns` source asks the public resolvers directly, over UDP port 53. Some routers force all DNS through Pi-hole or AdGuard, and some ISPs redirect it too. That resolver then asks on the source's behalf, and the answer can be its address instead of the network's. On such a network, use `type: http`. ipv6ddns refuses answers it can tell were relayed, but it can't always tell.
- **A proxy:** an `http` source goes through `HTTPS_PROXY` when it is set, and then finds the address the proxy goes out from.

Each type accepts only its own keys: `addresses` in an `http` source, for example, is an error.

## A name with fixed addresses

A `static` source gives a name addresses you write yourself, at a provider or in a resolver zone. This is how you add names of your own to a provider's zone, such as a router's or a DNS server's, since only a resolver zone has `records`. The name is kept like any task's name: after each update it has exactly these addresses, its other record types are left alone, and ipv6ddns writes it again at each start.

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

- **A task takes every address of its sources.** So a name with one family alone, such as `4.printer`, needs a source with that family alone.
- **One task can give a name in several zones,** as `home` and `lan` above: the same records at a provider and in a resolver zone, written once.
- **`*` and `@` are names like any other,** for a wildcard and for the zone itself.
- **A name you take out stays at the provider**, unless the zone has [`remove_orphans`](hostnames.md#when-a-host-leaves), which keeps a list of what ipv6ddns wrote and removes it after a start. Otherwise, remove it there yourself.

A resolver zone also takes records written as zone-file lines, of any type, such as a CNAME: see [its records](local-zones.md#records).

## Runs

A `dns` or `http` source runs at start, then every `every`, five minutes by default. A run may take most of the time until the next one, and a minute at most. The other types don't run: a `static` source always has its `addresses`, a `homeassistant` source gets the entity's state when Home Assistant connects and whenever it changes, and a `push` source is sent its addresses.

A source keeps its addresses until a run that works, or a new state, replaces them. They don't expire with time, except a `push` source's when it has a `lifetime`:

| A run | The source's addresses |
|---|---|
| **Works** | Become what the run gives. An address no longer given goes at once, such as the public address from before the ISP changed it. A run that gives none leaves the source with none |
| **Fails** | Stay as they were, however long it fails, so a service down for days doesn't take the record away |
| **Fails in part**, such as one `family` of two | Are replaced for each family the run gave an address of, and kept for the other. So with `family` `4` and `6`, a run whose IPv6 service is down still updates the IPv4 address |

When a source gives no address:

- **`homeassistant`:** an empty state, such as a cleared `input_text`, means no addresses, and the old ones go at once. An entity with no value yet, or Home Assistant not connected, is a wait, and the addresses are kept.
- **`http` and `dns`:** a service that answers with no address has failed, since a network always has a public address.
- **`static`:** one without `addresses` is refused when the configuration is read.

An error is logged when it starts and when it ends, not at every run in between. The report shows each source's addresses, its runs and failures, its last error, and what it waits for; `/status.json` has the same under `sources`.

### Across a restart

A restart starts a `dns`, `http` or `homeassistant` source with no address, so if its service is down at start, its names have no record until it answers. With `remember`, the source saves its addresses in `source-<name>.json` in the [state folder](configuration.md#state), whenever they change, and has them at once after a start:

<!-- part -->
```yaml
sources:
  wan:
    type: http
    remember: true
```

A first run that fails then keeps them, and one that works replaces them. A `homeassistant` source gives them until Home Assistant sends the state again. A `push` source always keeps its addresses across a restart: see [a router's updates](#a-routers-updates).

A `lifetime` in an `http` or `dns` source, left from an old configuration, is refused: remove it.

## A router's updates

A router's dynamic DNS can send its public addresses to ipv6ddns as soon as they change, as it would to a DynDNS service. A `push` source takes them through the [web server](web-report.md), at `/nic/update`, in the dyndns2 protocol that most routers speak:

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

A script, program or cron job sets a push source's addresses with an HTTP `PUT` to `/push/<source>` on the [web server](web-report.md). The body has the addresses, one per line. ipv6ddns runs no programs itself: the script runs wherever its tools are, and reaches ipv6ddns with the source's password alone, so it can change that source's addresses and nothing else.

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

Run it as often as the address may change, such as from cron every 5 minutes:

```sh
addresses=$(./wan_address.sh) && printf '%s\n' "$addresses" | curl --fail --silent --show-error -X PUT \
  -H "Authorization: Bearer $(cat /etc/wan_push_password)" \
  --data-binary @- http://192.168.1.2:8053/push/wan
```

The script runs to the end before anything is sent, so a script that fails sends nothing.

- **The body is all the addresses the source has.** Addresses it had that the body lacks are removed, unlike a router's update, which replaces only the families it sends. `?family=4` or `?family=6` replaces one family alone and leaves the other. An empty body, or a `DELETE`, removes them all.
- **A line that is not an address refuses the whole update**, and nothing changes. So a script that prints an error where its address would be removes nothing. Blank lines, and spaces around an address, are ignored.
- **The password** is the source's, as a Bearer token, or as HTTP basic's, as `curl -u script:password` sends it. It is never read from the URL, which logs keep. A refused one waits a second before its answer.
- **The answer** is JSON: `{"source": "wan", "changed": true, "addresses": [...]}` with 200, and `{"error": "..."}` with 400, 401, 404 or 405.
- **A `lifetime`** removes what isn't sent again within it. Make it a little longer than the script's interval, so that a script that stopped leaves no old address behind. The report then says the source has had no addresses within its lifetime, and `ipv6ddns_source_last_success_timestamp_seconds` tells when it was last sent anything.
- What a script sends survives a restart, as a router's does, in `push-<source>.json`.

Write the script so that each outcome does the right thing, with `set -euo pipefail` and `curl --fail`:

- **With addresses to give:** print them, one per line. The `PUT` replaces the source's addresses with them.
- **With none to give:** print nothing. The `PUT` of an empty body removes the addresses.
- **When it can't tell**, for example because the service it asks doesn't answer: fail, and send nothing. The addresses stay, for their `lifetime` if the source has one. Inside the script, `pipefail` makes a failing `curl` early in a pipe fail the whole script.
- **Never print anything but addresses.** A line that isn't an address refuses the update, such as the `null` that `jq` prints for a missing field: use `jq -e`, which fails there instead.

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
