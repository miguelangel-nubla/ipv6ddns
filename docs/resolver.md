# The resolver

ipv6ddns can be the DNS server of your network. A resolver answers three kinds of query:

- **The names your tasks publish** in its zones, with the addresses discovery finds for them, as soon as it finds them. A zone here is an entry of `zones` with the provider `resolver`.
- **Records you write** yourself.
- **Everything else**, which it forwards to its upstream servers, such as your router or a public resolver.

Give your devices the resolver's address as their DNS server, by DHCP or in the router's advertisements. A LAN name such as `nas.lan.example.com` then follows its host wherever its addresses move, and there is no other DNS server to update.

Nothing is sent to a provider. A zone is updated in memory, the change takes effect at once, and it never fails.

```yaml
listeners:
  lan:                                    # where it answers, by a name of your choice
    listen:
      - dns://192.168.1.0/24              # the machine's address in this network, port 53

resolvers:
  lan:                                    # the resolver's name; you can have several
    listeners:
      - lan
    allow:                                # the clients it answers; default: every client that reaches it
      - 192.168.1.0/24
      - fd00::/64
    upstream:                             # the servers it asks for every other name, in order
      - 192.168.1.1
      - 1.1.1.1
    cache:                                # how it keeps upstream answers (these are the defaults)
      size: 10000                         # how many answers it keeps, stale ones included
      prefetch: true                      # ask again near the end of a TTL, in the background
      stale:
        keep: 1d                          # keep an answer this long after its TTL ends
        answer: on_failure                # give it when upstream fails, or at_once
        ttl: 30s                          # the TTL a stale answer is given with
    records:                              # records for names outside its zones, written in full
      - www.example.com. CNAME nas.lan.example.com.

zones:
  home:
    provider: resolver                    # a zone the resolvers answer
    zone: lan.example.com
    records:                              # relative to the zone, or in full within it
      - printer A 192.168.1.20
      - files CNAME nas
      - _ipp._tcp SRV 0 0 631 printer

tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      home:                               # nas.lan.example.com
        - nas
```

Every key is in the reference: [`resolvers`](reference/configuration.md#resolvers), [`listeners`](reference/configuration.md#listeners), and [the zone's keys](reference/providers.md#resolver). For a complete setup, see the guide [every machine on the network by name](guides/network-wide-names.md).

The resolver's other pages:

- [Listeners](listeners.md): the addresses and ports it answers on, shared with the web server and Home Assistant's device.
- [Local zones](local-zones.md): its zones, choosing a domain, records you write, and dynamic updates from a DHCP server or certbot.
- [Encrypted DNS](dns-encryption.md): DNS over TLS, HTTPS and QUIC, to the upstream servers and for the clients, and how clients discover it.
- [Certificates](certificates.md): the certificate the encrypted entries show, from your files or from Let's Encrypt.
- [Blocking](blocking.md): answering ads, trackers and malware as blocked, from lists.

## A resolver

Each entry under `resolvers` is one resolver, with a name of your choice. Its keys:

### `listeners` (required)

The [listeners](listeners.md) the resolver answers on, by name. It answers on their `dns://` entries (UDP and TCP), their [encrypted](dns-encryption.md#encrypted-dns-for-the-clients) `tls://` and `quic://` entries, and at `/dns-query` on their `https://` entries.

### `allow`

The networks or addresses of the clients the resolver answers. Any other client gets `REFUSED`.

`allow` can be set at four levels. Each level inherits its parent's when left out, and replaces it, wider or narrower, when written:

1. **A listener's `allow`** sets the clients that all its servers answer: the web server, Home Assistant's device and the resolver.
2. **A resolver's `allow`** replaces it for DNS, on all the resolver's listeners. The web server and the device keep the listener's.
3. **`updates.allow`** sets where the resolver's keys may be used from. Without it, the clients the resolver answers.
4. **A key's `allow`** sets where that key may be used from. Without it, `updates.allow`.

With no `allow` at any level, every client that reaches the server is answered. What it can be reached on is set by the listeners' `listen`: `dns://192.168.1.0/24` is only the machine's address in that network, while a port alone is every address of the machine, including its public ones.

<!-- part -->
```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - http://192.168.1.2
    allow:                      # the LAN: the web report's clients
      - 192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    allow:                      # wider, for DNS: the LAN and the VPN
      - 192.168.1.0/24
      - 10.8.0.0/24
    upstream:
      - 192.168.1.1
    updates:
      keys:
        dhcp:
          secret: ${file:tsig_dhcp}
          allow:                # narrower: only the DHCP server
            - 192.168.1.1
          permissions:
            - names:
                zone: lan.example.com
```

Here:

| Clients | Set by | Their `allow` |
|---|---|---|
| The web report | `listeners.lan` | `192.168.1.0/24` |
| DNS | `resolvers.lan` | `192.168.1.0/24` and `10.8.0.0/24` |
| The key `dhcp` | `resolvers.lan.updates.keys.dhcp` | `192.168.1.1` |
| A key without its own | `resolvers.lan`, through `updates` | `192.168.1.0/24` and `10.8.0.0/24` |

A key's `allow`, or `updates.allow`, can be wider than the resolver's. A client outside the resolver's `allow` can then use the key, but gets `REFUSED` for every other query.

#### A device by its task

For a client whose address changes, such as a laptop with temporary IPv6 addresses, write `task:` and the name of a [task](configuration.md) that takes its addresses. At each query, the `allow` admits the addresses the task takes at that moment: the addresses its filters match on every host, plus those of its sources. These are the same addresses its names get. Any `allow` can name a task, alongside networks and addresses.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - http://192.168.1.2
    allow:
      - 192.168.1.0/24
      - task: laptop            # wherever the laptop is, its VPN address too

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

web:
  listeners:
    - lan

tasks:
  laptop:
    hosts:
      - mac: 00:11:22:33:44:55
```

Good to know:

- **The task needs no `names`.** It can just say whose addresses these are, as `laptop` does here. If it has names, they get its addresses as well.
- **The MAC is what admits.** A filter by MAC takes the addresses discovery finds for that MAC, so another device on the same network that copies the MAC is admitted too. A filter by host name is weaker: each device reports its own name, and any device can report any name.
- **After a start, the task admits no one** until discovery finds its hosts again: see [after a start](discovery.md#after-a-start). If a device must always reach the server, also list its network or address.
- **An address the task no longer takes** is refused from the next query or connection on. A connection that is already open keeps going.

#### Each server's clients apart

A listener's `allow` is normally one list for all its servers. To give each server its own clients, write it per server: `dns` for the resolver, `web` for the web server, `homeassistant` for Home Assistant's device. Each takes the same entries as the list, tasks included.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - https://192.168.1.2     # DNS over HTTPS, and the report
    tls: home
    allow:
      dns:                      # the guest network may look up names too
        - 192.168.1.0/24
        - 192.168.50.0/24
      web:                      # the report: only the LAN
        - 192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

web:
  listeners:
    - lan

certificates:
  home:
    certificate: /etc/ipv6ddns/home.crt
    key: /etc/ipv6ddns/home.key
```

A guest at `192.168.50.7` gets answers at `/dns-query` and `403` from the report, on the same address and port.

Write a key for every server that uses the listener, and for no other. `--check` reports a missing one: that server would otherwise answer every client, which is surely not what you meant by writing an `allow`. When the resolver has its own `allow`, that replaces `dns`, so the listener has no `dns` key: write only `web` and `homeassistant`.

### `upstream` (required)

One or more servers the resolver asks for every name that isn't its own. Each is an address or a host name, with or without a port:

- Plain DNS: `192.168.1.1`, `1.1.1.1:53`, `[2606:4700:4700::1111]` or `dns.example.net`.
- [Encrypted](dns-encryption.md#encrypted-upstream-servers): `tls://1.1.1.1` for DNS over TLS, or `https://dns.example.net/dns-query` for DNS over HTTPS.

### `bootstrap`

The servers that look up the addresses of upstream servers given by host name. You need `bootstrap` only when an upstream is a host name, and the bootstrap servers are asked nothing else. Write them as addresses, with or without a port. They are asked over plain DNS.

The system's resolver isn't used for this lookup, because it may be this very resolver, which would then be asking itself.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - dns.example.net
      - 1.1.1.1
    bootstrap:
      - 9.9.9.9
```

How the lookup behaves:

- The addresses found, IPv4 and IPv6, are tried in turn, as one upstream server.
- They are kept for as long as the answer says, but at least a minute and at most an hour.
- While the bootstrap servers don't answer, they are asked again every 10 seconds.
- An upstream whose addresses were never found is skipped, like one that is down.

### `records`

Records for names outside all of the resolver's zones, for example a public name that the LAN should reach at a local address. Write each name in full, with its trailing dot, and write the targets the same way.

### `cache`

How the resolver keeps upstream answers in [its cache](#the-cache):

| Key | Default | What it does |
|---|---|---|
| `size` | `10000` | How many answers it keeps, stale ones included; `0` for none. Their total size is bounded too, at 4 KiB per answer on average (40 MiB for `10000`, and at least 1 MiB). A cache of long answers keeps fewer, and an answer longer than the whole bound is not kept. |
| `prefetch` | `true` | Whether an answer asked in the last tenth of its TTL is [asked again in the background](#prefetch). |
| `stale.keep` | `1d` | How long an answer is kept after its TTL ends, to [answer with when upstream fails](#stale-answers). Up to `7d`; `0` for none. |
| `stale.answer` | `on_failure` | When a stale answer is given. `on_failure`: when upstream fails or takes longer than 1.8 seconds. `at_once`: right away, while upstream is asked in the background. |
| `stale.ttl` | `30s` | The TTL a [stale answer](#stale-answers) is given with: whole seconds from `1s` to `5m`. |

## How a query is answered

The resolver goes through these steps in order; the first that applies gives the answer:

1. **A message signed with a [dynamic update](local-zones.md#dynamic-updates) key** is an update, or a query answered with authority about the key's names. Any other name it asks for goes on to the steps below.
2. **A client outside `allow`** gets `REFUSED`. Nothing is asked upstream.
3. **`_dns.resolver.arpa`**, and any name under `resolver.arpa`, is answered by the resolver itself when it has encrypted entries: see [discovery by the clients](dns-encryption.md#discovery-by-the-clients).
4. **A name in the resolver's own `records`** is answered from them.
5. **A name in a zone** is answered when a task publishes it or a record has it. The answer is the task's current addresses, as A and AAAA, or the records of the type asked. Answers from a zone are authoritative (`AA`).
6. **The reverse of an address** (a `PTR` query for a name under `in-addr.arpa` or `ip6.arpa`) is answered with the names from steps 4 and 5 that have that address, if any. See [reverse names](#reverse-names).
7. **A name on a blocklist** in the resolver's `block`, unless it is in the block's `allow`, is answered as blocked: see [blocking](blocking.md).
8. **Anything else** is answered from [the cache](#the-cache) if it's there, and otherwise forwarded: to the servers of the deepest [`forward`](#forwarding-a-domain) domain that contains it, or else to the upstream servers. This covers both names outside every zone and names inside a zone that the zone doesn't have.

### Names in a zone

- **Which zone:** a name belongs to the deepest zone that contains it. `printer.lab.lan.example.com` belongs to `lab.lan.example.com` rather than `lan.example.com`, while `printer.lan.example.com` belongs to `lan.example.com`.
- **No data:** the answer is "no data" when the name has nothing of the type asked, or when it is a task's name that has no address yet, or no longer has one. "No data" is `NOERROR` with an empty answer and an SOA for the zone, which the resolver makes. The SOA tells the client to remember the answer for 10 seconds, so a host that shows up gets its name a moment later.
- **Wildcards:** a wildcard such as `*.dev` answers any name under `dev` that has no records of its own and no names under it, provided no name in between has records. It answers `a.dev` and `a.b.dev`, but not `a.b.dev` when `b.dev`, or a name under `b.dev`, has records. The answer carries the name the client asked.
- **A name the zone doesn't have** doesn't get `NXDOMAIN`. It gets whatever the upstream servers answer, because a zone can be part of a domain that exists elsewhere, such as `lan.example.com` inside a public `example.com`.

### Forwarded queries

- The upstream servers are asked in order, and each gets 2 seconds.
- Over plain DNS, the query is retried over TCP when the UDP answer doesn't fit.
- EDNS is set by the resolver on each side, never passed through. When the client's query has EDNS, the query sent upstream has the resolver's own: a size of 1232 bytes, the client's DO bit, and padding when the server is encrypted. Nothing else of the client's goes upstream: no cookie and no client subnet.
- The first answer, whatever its code, is relayed with the client's id. When the client's query has EDNS, the answer carries the resolver's EDNS, as a local answer does. Of the upstream server's own EDNS, only an Extended DNS Error ([RFC 8914](https://www.rfc-editor.org/rfc/rfc8914)) is carried over.
- An answer with an extended code, such as `BADVERS` or `BADCOOKIE`, is about the resolver's own query, not the client's. That server counts as failed, and the next one is asked.
- If no server answers, the client gets `SERVFAIL`.

### CNAMEs

The resolver follows CNAMEs among local names: the tasks' names, the zones' records, and the resolver's own records. It follows up to 8 of them, and every step is in the answer.

A target that isn't local is asked upstream, or taken from the cache, and its answer is appended. The resolver does this because clients' stub resolvers don't follow CNAMEs themselves.

A query of type CNAME gets only the CNAME.

### Answers too big for UDP

A client's UDP size is 512 bytes, or what its EDNS says, up to 1232 bytes. The resolver never sends more over UDP, as a longer answer may be fragmented on its way. A bigger answer has `TC` set, and the client asks again over TCP.

A query with an EDNS version other than 0 gets `BADVERS`, as [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891) requires.

## Reverse names

A reverse query asks for the name of the host at an address. `dig -x 192.168.1.20` sends one: a `PTR` query for `20.1.168.192.in-addr.arpa`. For an IPv6 address, the name is under `ip6.arpa`.

The resolver answers with every name it gives that address:

- **The tasks' names** in its zones that have the address now. When discovery gives a name a new address, the reverse of the old address stops answering and the reverse of the new one starts, at once.
- **The names of `A` and `AAAA` records** that give the address, in its zones and in its own `records`.

About the answer:

- The names are sorted, each listed once, and the answer is authoritative (`AA`).
- Its TTL is the zone's `ttl`, or the record's own when it has one. When the names' TTLs differ, the shortest is used.
- A wildcard isn't a host, so it has no reverse.
- If you wrote a `PTR` record in `records` for the reverse name itself, that record is answered like any other, instead of these names.

### Private networks

When the resolver has no name for an address in a private network, it answers the reverse query itself with "no such name", `NXDOMAIN`, as [RFC 6303](https://www.rfc-editor.org/rfc/rfc6303) requires. The query then doesn't leave the network for servers that know nothing about it, and the client gets its answer at once. This holds whatever the upstream servers are, even a router on the network.

A name above an address that has a name gets "no data" instead, such as `1.168.192.in-addr.arpa` when `192.168.1.20` has a name. `NXDOMAIN` there would tell the client that nothing exists below it.

These are the networks that belong to no one on the internet:

| | IPv4 | IPv6 |
|---|---|---|
| Private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | `fd00::/8`, the unique local addresses |
| Shared by carriers, [RFC 7793](https://www.rfc-editor.org/rfc/rfc7793) | `100.64.0.0/10` | |
| Link-local | `169.254.0.0/16` | `fe80::/10` |
| This host, the loopback | `0.0.0.0/8`, `127.0.0.0/8` | `::`, `::1` |
| The documentation's | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | `2001:db8::/32` |
| Broadcast | `255.255.255.255` | |

Each one is its own zone, such as `168.192.in-addr.arpa`, with the SOA and NS records at its apex that RFC 6303 gives it. A reverse name the resolver does have a host name for gets "no data" when asked for a type other than `PTR`.

#### Asking a local server anyway

A local server may know more of these names than the resolver: a router knows its DHCP clients, and another server may answer the reverse names of another VLAN. To ask such a server, against RFC 6303, set `private_reverse: forward`:

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1   # the router, which names its DHCP clients
    private_reverse: forward
```

Every private reverse query the resolver has no name for then goes upstream, like any other unknown name. The resolver still answers the names it has itself.

Only turn this on when the upstream servers are on your network. A public server knows none of these names, so the queries would leave the network for nothing.

To ask a local server only about one network's reverse names, and answer the rest here, [forward](#forwarding-a-domain) that network's reverse zone to it instead.

### Other addresses

A reverse query for any other address is forwarded, like any other name.

A resolver only gives the reverse of names it answers itself. With a split horizon, each of the two resolvers gives an address's name as its own zone has it.

## Forwarding a domain

A local DNS server may know names in a domain that the resolver doesn't: MAAS, which names its machines in `lan.example.com`, or a DHCP server, which names its clients. `forward` sends questions about that domain to such a server, and everything else to the upstream servers:

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 1.1.1.1
    forward:
      - domain: lan.example.com           # and every name below it
        upstream:
          - 10.2.3.204                    # MAAS's DNS
      - domain: 3.2.10.in-addr.arpa       # the reverse names of 10.2.3.0/24
        upstream:
          - 10.2.3.204
```

- **The resolver's own names come first.** The names of its zones, their records, its own `records`, and the reverse names it answers are answered as usual. A name in a zone that the zone doesn't have goes to the domain's servers. So with its own zone `lan.example.com`, the resolver answers the names its tasks publish, and MAAS answers the rest of the zone.
- **Routing is by the name asked,** and by the target of a local CNAME: a local CNAME pointing into a forwarded domain goes to that domain's servers. A CNAME in an upstream server's answer isn't followed again: when the upstream servers answer `www.example.com` with a CNAME to `nas.lan.example.com`, their answer is what the client gets, and the domain's servers aren't asked.
- **The deepest domain wins.** A name under two `forward` domains goes to the deeper one's servers: with `example.com` and `lan.example.com`, `nas.lan.example.com` goes to the second.
- **Only the domain's servers are asked,** in order, with 2 seconds each, as for the upstream servers. When none answers, the client gets `SERVFAIL`; the upstream servers aren't asked instead, since they don't know the domain's names.
- **`upstream` takes the same values as the resolver's `upstream`:** an address with or without a port, `tls://` and `https://`, and a host name, which the resolver's `bootstrap` looks up.
- **A reverse zone inside a [private network](#private-networks)** is asked of its servers instead of being answered "no such name". The rest of the private network's names still are. `private_reverse: forward` isn't needed for this.
- **Blocking still applies.** A name in a forwarded domain that is on one of the resolver's [`block`](blocking.md) lists is answered as blocked, and isn't asked of the domain's servers. To keep a domain's names from being blocked, put the domain in the block's `allow`.
- **The answers are kept in [the cache](#the-cache),** like the upstream servers' answers, and counted as `forwarded` and `cached`.

The [web report](web-report.md) has a `Forward:` line for each domain, with its servers and how many queries each didn't answer, in amber when there are any. `/status.json` has each resolver's `forward`, each with its `domain` and its `upstream`: each server with its `server`, its `failures`, and, for one given by host name, the `addresses` found. `/metrics` has `ipv6ddns_resolver_forward_failures_total`, by `domain` and `upstream`.

## The cache

The resolver keeps the upstream servers' answers, up to `cache.size` of them, `10000` by default. When a name is asked again while its answer is still valid, the resolver answers from the cache without asking upstream. With `size: 0`, it keeps nothing and asks every time.

Each resolver has its own cache. It is in memory, and empty at start. Only upstream answers are cached: local names (a task's name, a record or a reverse name) come from memory and follow discovery at once. For a local CNAME to an outside name, the CNAME is always current, and its target's answer comes from the cache like any forwarded answer.

How long an answer is kept:

- **An answer with records:** the shortest of their TTLs, and a day at most.
- **"No such name" (`NXDOMAIN`) or "no data":** as [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) says, the lower of the TTL of the SOA that comes with it and that SOA's minimum, and an hour at most.
- **Never kept:**
  - a failure, such as `SERVFAIL` or `REFUSED`;
  - a truncated answer;
  - a "no data" answer without an SOA, which gives no time to keep it for;
  - an answer whose time is 0.

What a client gets from the cache:

- The answer has the client's id, the name as the client spelled it, and the resolver's EDNS when the client's query has EDNS, like any answer.
- Its TTLs are reduced by the seconds the answer has been kept, so clients don't keep it longer than the upstream server said.
- An answer is dropped when its time is up, so a TTL served is always at least 1.
- An answer too big for the client's UDP size is truncated, like any answer.

The same name and type asked with the DO or CD bit, or without the RD bit, is a different answer, and is kept separately. When the cache is full, a [stale answer](#stale-answers) is dropped first, the one whose TTL ended longest ago. If there are none, the answer that was asked for longest ago is dropped to make room.

The cache adds no validation. Upstream answers are trusted as they arrive, as they were before the cache existed.

### Prefetch

Without prefetch, the first client to ask for a name after its TTL ends waits for upstream: 30 to 70 ms for a name with a short TTL, such as `archlinux.org` with 60 seconds. With `prefetch: true`, the default, a name asked in the last tenth of its TTL is answered from the cache at once, and asked upstream again in the background. The fresh answer replaces the old one. A name that is asked often never leaves the cache, and no client waits for it.

- Only answers with a TTL of 10 seconds or more are prefetched. For a shorter one, the request would take most of it.
- A name is refreshed only once at a time, however many clients ask for it meanwhile.
- At most 64 names are refreshed at once, per resolver, so a burst of queries can't flood upstream. Beyond that, a name is answered from the cache without a refresh, and the next client that asks for it in its last tenth tries again.
- If upstream fails, the cached answer stays until its TTL ends.

Prefetch respects TTLs: no client gets an answer older than its owner allows. It only asks upstream a little earlier, so names in use are asked slightly more often.

### Stale answers

When a name's TTL ends, an answer with records is kept for another `stale.keep`, a day by default, as [RFC 8767](https://www.rfc-editor.org/rfc/rfc8767) describes. It is then used in one of two ways:

- **`answer: on_failure`** (the default): the name is asked upstream as usual. The stale answer is given only when upstream fails (no server answers, or they answer `SERVFAIL` or `REFUSED`), or when upstream takes longer than 1.8 seconds, the client timer RFC 8767 recommends. Upstream's answer is still cached when it arrives. With a working upstream, clients never see a stale answer; when upstream is down, names asked within the last day keep working.
- **`answer: at_once`**, like Unbound's `serve-expired` or AdGuard's optimistic cache: the stale answer is given right away, and the name is asked upstream in the background, once at a time. No client waits after a TTL ends. The cost is that the first client after the TTL ends gets the old answer. For names whose owners set short TTLs so that changes spread quickly, such as a failover, that client gets one out-of-date answer, for up to 30 seconds.

A stale answer has a TTL of 30 seconds, as RFC 8767 recommends, so clients ask again soon; `stale.ttl` sets another value, from 1s to 5m. It is the longest a client may use an out-of-date answer: with `answer: at_once`, a lower value such as `ttl: 5s` shortens that, at the cost of clients asking again more often.

Details:

- Stale answers count toward `cache.size`, and are dropped first when the cache is full. An answer is dropped once `stale.keep` has passed since its TTL ended. With `keep: 0`, nothing is kept after its TTL.
- "No such name" and "no data" are never kept stale, nor is a CNAME that leads to either. RFC 8767 allows it, but a newly created name would then stay hidden while upstream is down. Without a stale answer, the client gets `SERVFAIL` and asks again.
- A stale answer ends as soon as upstream answers the name, even with an answer that can't be cached, such as "no such name" without an SOA, or records with TTL 0. Only a failure, or no answer at all, keeps it.
- Local names, a resolver's own records, and blocked names are never stale: they aren't cached, and are answered from memory as they are now.

## The rules

The configuration is checked at start. A mistake stops the start, and the error says where it is.

| The mistake | The error |
|---|---|
| A resolver without `listeners` | `resolvers.lan.listeners: it is missing: write the listeners where the resolver answers, each one of listeners:, whose entries are as dns://192.168.1.2` |
| A resolver that names a listener that doesn't exist | `resolvers.lan.listeners[0]: there is no listener lam: the listeners are lan` |
| Two resolvers on one listener | `resolvers.b.listeners: the listener lan is the resolver a's already: a listener has one resolver, so give this one a listener of its own` |
| A listener entry without its scheme | `listeners.lan.listen[0]: "192.168.1.2" has no scheme: write it as dns://, tls://, quic://, https:// or http://, as dns://192.168.1.2` |
| An encrypted entry without `tls` | `listeners.lan.tls: it is missing: an entry of listen is encrypted, tls://, quic:// or https://, and its clients must be shown a certificate: write the name of one of certificates:, as tls: home` |
| `tls` without an encrypted entry | `listeners.lan.tls: it is of the encrypted entries of listen, and there is none: write one, as - https://192.168.1.2, or leave tls out` |
| A DNS entry on a listener that no resolver uses | `listeners.lan.listen[0]: dns://192.168.1.2 is DNS, which only a resolver serves, and none uses lan: name it in a resolver's listeners, or leave the entry out` |
| A listener that no server uses | `listeners.web: no server uses it: name it in a resolver's listeners, in web.listeners or in homeassistant.listeners, or leave it out` |
| A resolver without `upstream` | `resolvers.lan.upstream: it is missing: write one or more servers to ask about the names that are not the resolver's own, as - 192.168.1.1 or - 1.1.1.1:53. Without them it answers no other name` |
| An upstream given by host name, plain or encrypted, without `bootstrap` | `resolvers.lan.upstream: "dns.google" is a host name, and there is no bootstrap to look it up: write bootstrap, the servers asked for that alone, as bootstrap: 9.9.9.9. The system's resolver is not asked, as it may be this one` |
| A scheme other than `tls` or `https` | `resolvers.lan.upstream[0]: "quic://1.1.1.1" has the scheme quic, which is none: write plain DNS, as 1.1.1.1 or dns.example.net; tls:// for DNS over TLS, as tls://1.1.1.1; or https:// for DNS over HTTPS, as https://dns.example.net/dns-query` |
| DNS over HTTPS without a path | `resolvers.lan.upstream[0]: "https://1.1.1.1": DNS over HTTPS needs a path, as https://dns.example.net/dns-query` |
| An encrypted upstream with a query, a fragment or a user | `resolvers.lan.upstream[0]: "https://1.1.1.1/dns-query?dns=x": an encrypted server is a host, with a port or without, and for https:// a path: no user, query or fragment` |
| DNS over TLS with a path | `resolvers.lan.upstream[0]: "tls://1.1.1.1/dns-query": DNS over TLS takes a host, with a port or without, and no path: a path is of https://` |
| An encrypted upstream at port 0 or above 65535, or whose host is neither an address nor a host name | `resolvers.lan.upstream[0]: "tls://1.1.1.1:0": the host must be an address or a host name, with a port from 1 to 65535 or without, as tls://1.1.1.1, tls://[2606:4700:4700::1111]:853 or tls://dns.example.net` |
| A `bootstrap` when no upstream is given by host name | `resolvers.lan.bootstrap: it only looks up the upstream servers given by host name, and every one here is an address: leave it out` |
| A `bootstrap` server given by host name | `resolvers.lan.bootstrap[0]: "dns.quad9.net" is not an address, with a port or without, as 192.168.1.1, 1.1.1.1:53 or [2001:db8::1]:53: the servers of bootstrap are not looked up` |
| A zone whose `resolvers` names a resolver that doesn't exist | `zones.home.resolvers[0]: there is no resolver wan: the resolvers are lan` |
| A zone whose `resolvers` names one twice | `zones.home.resolvers[1]: lan is written twice: write each resolver once` |
| A zone with an empty `resolvers` | `zones.home.resolvers: it is empty: write the resolvers that answer the zone, of lan, or leave it out for all of them` |
| A resolver zone when there is no resolver at all | `zones.home: the provider resolver is a zone that the resolvers answer, and there are none: write one under resolvers:, with its listeners and its upstream` |
| A resolver zone with `debounce` or `retry` | `zones.home.debounce: a zone of a resolver has none: a change is answered at once, and nothing can fail. Leave it out` |
| A resolver zone with `remove_orphans` | `zones.home.remove_orphans: a zone of a resolver has none: its names are in memory, and a restart leaves none behind. Leave it out` |
| Two zones with the same name on one resolver | `zones.office: it is the zone home.arpa of the resolver lan, as zones.home is: a zone of a resolver is written once` |
| A zone record for a name outside the zone | `zones.home.records: "printer.example.com. A 192.168.1.20": printer.example.com. is not of the zone home.arpa.: a zone's records are of its names, relative to it or in full within it` |
| A resolver record without a trailing dot | `resolvers.lan.records: "www.example.com CNAME nas.home.arpa.": the name www.example.com must be in full, with a dot at its end, as www.example.com.: these records are of no zone` |
| A resolver record for a name in one of its zones | `resolvers.lan.records: tv.home.arpa. is of the zone home.arpa, of zones.home: write it in that zone's records` |
| A record that can't be read | `zones.home.records: "printer A 192.168.1.300": it is not a record: network address parse error: invalid IPv4 address syntax. Write a name, a type and its data, as printer A 192.168.1.20` |
| A CNAME beside other records for the same name | `zones.home.records: files.home.arpa. has a CNAME and other records: a name with a CNAME has nothing else, as its data is the target's` |
| A record for a name a task publishes | `zones.home.records: nas.home.arpa is a name of the task nas, which gives its addresses: records are of other names` |
| CNAMEs in a loop | `resolvers.lan: the CNAMEs a.home.arpa. -> b.home.arpa. -> a.home.arpa. are a loop: a name of it has no answer` |
| A `forward` domain given twice | `resolvers.lan.forward[1].domain: lan.example.com is forwarded already, by resolvers.lan.forward[0]: write each domain once, with all of its servers in its upstream` |
| A `forward` domain that isn't a domain | `resolvers.lan.forward[0].domain: "dns://lan.example.com" is not a domain: write the name alone, as lan.example.com or 3.2.10.in-addr.arpa, with no scheme, port, path or wildcard` |
| A `forward` without `upstream` | `resolvers.lan.forward[0].upstream: it is missing: write one or more servers to ask about the names of lan.example.com, as - 10.2.3.204. Without them, leave the domain out: its names are asked of the resolver's upstream` |
| A `block` without `lists` | `resolvers.lan.block.lists: it is missing: write the blocklists whose names the resolver answers as blocked, each one of blocklists:` |
| A `block` that names a blocklist that doesn't exist | `resolvers.lan.block.lists[0]: there is no blocklist pr: the blocklists are pro` |
| A blocklist that no resolver uses | `blocklists.pro: no resolver uses it: name it in a resolver's block.lists, or leave it out` |
| An invalid name in `allow` | `resolvers.lan.block.allow[0]: "school example" is not a name, as school.example.com, which is answered with every name below it. A name of other letters is written in punycode, as xn--bcher-kva.example` |
| A blocklist `url` that isn't `http://` or `https://` | `blocklists.pro.url: "ftp://lists.example/pro.txt" is not a URL of http:// or https://: write it as https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt` |
| An empty `allow`, or one given as an empty variable | `listeners.lan.allow: it is empty: write the clients, as - 192.168.1.0/24, or leave allow out for the default` |
| A blocklist `every` under an hour | `blocklists.pro.every: less than an hour is more often than a list's server takes, and lists change daily: write an hour at the least, as every: 24h` |

### The same address and port, written two ways

Two resolvers can't share an address and port, however their listeners' entries are written. At start, before either resolver listens, the entries are resolved to the machine's actual addresses and then compared. That catches:

- a network and the machine's address in it;
- a host name and the address it resolves to;
- a port alone, which is every address, and any address on that port;
- `0.0.0.0` and any IPv4 address.

The error names both resolvers, the address, and each resolver's entry as written: `the resolver lab and the resolver lan both listen on 192.168.1.2:53: the first as dns://192.168.1.0/24, the second as dns://53. An address and port is one server's: write another port or another address for one of them`.

This check doesn't catch an address already taken by another program, or by another instance. That fails when the resolver tries to listen: `address already in use`.

## At start and stop

**Start.** The resolvers start before discovery, along with the rest of the program. If a resolver can't listen on one of its addresses, the start stops, as it does for the web server, and none of that resolver's addresses is left listening.

**Stop.** The resolvers stop with the rest of the program, on `SIGINT` or `SIGTERM`:

- No new queries are accepted.
- Queries in progress get the time the program allows for its whole stop, 30 seconds. They share it with running updates and have no time of their own. An upstream server gets 2 seconds, so the queries finish well before.
- A query still waiting for an upstream server when the time is up is abandoned.
- Connections kept open to encrypted upstream servers are closed.

**Status.** The [web report](web-report.md) shows each resolver: where it listens, whom it answers, how many queries of each kind it answered, and how many answers its cache holds; and, once there are any, how many of them are stale, how many names were prefetched, and how many stale answers were given, by reason.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/resolvers-dark.svg">
  <img src="images/resolvers-light.svg" alt="The resolvers in the report: two, one serving, in red. lan is serving, in green: it listens on 192.168.1.2 port 53, has the zone lan.example.com with 2 names, of a TTL of 60 seconds, asks 9.9.9.9 upstream, with none failed, and then its queries by kind and its cache, 2 of 10000. guests is not serving, in red: none of its addresses is listened on.">
</picture>

A resolver that isn't serving is in red, with the reason. Under each resolver, the report has:

- `Listening:`, the addresses it listens on, each with its scheme;
- `Zones:`, each zone with the names its tasks have addresses for, its records, and its TTL;
- `Upstream:`, each server with the queries it didn't answer, in amber when there are any, and a `Forward:` line for each [`forward`](#forwarding-a-domain) domain;
- `Block:`, for [blocking](blocking.md);
- `Queries:`, by kind, and `Cache:`, how many answers it holds out of how many it may;
- a line for each [dynamic update](local-zones.md#dynamic-updates) key, with its permissions and the updates it applied and refused.

The report's `Listeners:` section lists each listener's sockets: plain DNS first, then DNS over TLS, QUIC and HTTPS, IPv4 before IPv6. An encrypted socket ends with the names that reach the listener there, according to how the server chooses between listeners sharing an address and port: `as dns.local.example.com, or no name` for the first, which also takes clients that ask for no name. A name the certificate doesn't cover is in amber, `(not in its certificate)`: a client that checks the certificate refuses it.

- **`/status.json`** has the resolvers under `resolvers`. Each has:
  - `queries`, by kind;
  - `upstream`, each server with its `server`, its `failures`, and, for one given by host name, the `addresses` found;
  - `forward` and `block`;
  - `keys`, each with its `permissions`, `applied`, `refused` and `last_update_seconds_ago`;
  - `zones`, each with its `zone`, `ttl`, `names` and `records`;
  - `records`, its own;
  - `cache_entries` out of `cache_size`, with `cache_stale_entries` of them stale; `cache_prefetches`, how many names were refreshed in the background; and `cache_stale_answers`, how many stale answers were given, by reason: `failure`, `timeout` and `at_once`.

  Each socket listened on is under `listeners`, with its `listener`, its `resolver` and where it is, `at`. An encrypted one also has `names`, the names a client asks for to reach its listener there, each with `certificate_covers`, and `default`, whether its listener also takes clients that ask for no name or for a name no listener there has.
- **`/metrics`** has:
  - `ipv6ddns_resolver_queries_total` by `kind`: `local`, `nodata`, `forwarded`, `cached`, `blocked`, `refused` and `servfail`. A query answered from the cache is `cached`, and one an upstream server answered is `forwarded`. A local name whose CNAME leads outside is `local` in both cases, and `blocked` when the name it leads to is blocked.
  - `ipv6ddns_resolver_cache_entries`.
  - `ipv6ddns_resolver_cache_prefetches_total`.
  - `ipv6ddns_resolver_cache_stale_answers_total` by `reason`: `failure`, `timeout` and `at_once`.
  - `ipv6ddns_resolver_zone_names` and `ipv6ddns_resolver_zone_records` by `zone`: the names its tasks have addresses for, and the records written in it.
  - `ipv6ddns_resolver_upstream_failures_total` by `upstream`, where an encrypted upstream is named as written.
  - `ipv6ddns_resolver_forward_failures_total` by `domain` and `upstream`, for the servers of each [`forward`](#forwarding-a-domain) domain.
  - `ipv6ddns_resolver_updates_total` by `key` and `result`, `applied` or `refused`.
  - `ipv6ddns_resolver_serving`.
- **`/healthz`** fails, with 503, while a resolver isn't serving.

## Port 53

Ports under 1024 need the `CAP_NET_BIND_SERVICE` capability wherever the kernel reserves them, which it does by default. ipv6ddns keeps this capability when it drops root at start, but only if a listener uses such a port: see [what it runs as](installation.md#what-it-runs-as).

- **In Docker:** on one of Docker's own networks, any user may open any port, and the capability isn't kept. On the host's network, it is: Docker grants `NET_BIND_SERVICE` by default, and a container started with `cap_drop: ALL` must add it back. On the host's network, the resolver listens on the host's addresses.
- **As the Home Assistant app:** the app is on the host's network, with Docker's capabilities and `NET_RAW`, so it can open port 53 with no change to the app. Home Assistant's own DNS is on its internal network, not on the host's LAN address. Give the resolver the host's LAN address.

### Another DNS server on the same machine

Another DNS server on the same machine holds port 53 on its own addresses:

- **systemd-resolved**, on most Linux desktops and many servers, listens only on `127.0.0.53:53` and `127.0.0.54:53`. A resolver that listens on the LAN address, for example `dns://192.168.1.0/24`, starts alongside it. A resolver that listens on a port alone, which is every address, can't start.
- **dnsmasq, Pi-hole, AdGuard Home**, or a router's own DNS on the same machine, take every address. The resolver can't start: `address already in use`.

## Several resolvers

For a DNS service that survives one machine going down, run two or more instances of ipv6ddns on different machines of the network, with the same resolver configuration. Give the clients all of them as DNS servers: with DHCP option 6 for IPv4, and for IPv6 with RDNSS in the router's advertisements, or with DHCPv6.

Each instance discovers the same hosts and has the same zones and records, so they give the same answers, just as two instances that keep [one name](installation.md#several-instances) agree on its addresses. When one instance is down, the clients ask the other.

The instances can briefly differ in two cases, and a client may ask either one meanwhile:

- Right after a host shows up, changes its address or leaves, for a few seconds, until each instance has discovered the change.
- An address that is gone stays on each instance for that instance's own lifetime of it.

## Security

- **Listen and allow:** `listen` sets where a resolver can be reached, and `allow` which of the clients that reach it it answers; without `allow`, all of them. A resolver that answers anyone, on an address the internet can reach, is an open resolver. It relays any query upstream, and its answers are larger than the queries, so an attacker can fake a victim's address in queries and aim the answers at the victim: an amplification attack. So listen only on the LAN's addresses, as with `dns://192.168.1.0/24`, or write an `allow`. On a router, and on any machine with a global IPv6 address, a port alone does listen on a public address.
- **DNSSEC:** local answers aren't signed. If you give a different answer here for a name in a publicly signed zone, such as `www.example.com` in a signed `example.com`, the name fails on any client that validates DNSSEC itself. That includes every name in a zone such as `lan.example.com` when `example.com` is signed. Put such names in a zone that isn't signed, such as `home.arpa`, or in a domain of your own that you don't sign. Forwarded answers are relayed as they are: they include their signatures when the client's DO bit asks for them, and are cached separately from answers asked without it.
- **Upstream:** over plain DNS, the names asked and the answers cross the network unencrypted. Anyone on the path can read the questions and change the answers. An [encrypted upstream](dns-encryption.md#encrypted-upstream-servers) protects the path up to the server, which still sees every name. Clients' own queries to the resolver are plain DNS on the LAN, unless they use the [encrypted transports](dns-encryption.md#encrypted-dns-for-the-clients).
- **Updates:** a key's secret lets its holder change what its permissions allow, and nothing else. Keep it in a file, as with `${file:tsig_nas}`, give each machine its own key, and narrow its `allow` to where it is used. A key's permissions are checked for every record of an update, and a refused update changes nothing.
- **Cache:** an upstream answer is served to every client for its TTL, even a wrong one, as with any caching resolver. Nothing is answered for longer than `stale.keep` past its TTL, a day by default, and nothing is kept across a restart. A stale answer is given only when upstream fails, unless `stale.answer: at_once`. With `cache.size: 0`, the resolver asks every time.
