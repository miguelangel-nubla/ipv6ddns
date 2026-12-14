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

## A resolver

Each entry under `resolvers` is one resolver, with a name of your choice. Its keys:

### `listeners` (required)

The [listeners](#listeners) the resolver answers on, by name. It answers on their `dns://` entries (UDP and TCP), their [encrypted](#encrypted-dns-for-the-clients) `tls://` and `quic://` entries, and at `/dns-query` on their `https://` entries.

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
- [Encrypted](#encrypted-upstream-servers): `tls://1.1.1.1` for DNS over TLS, or `https://dns.example.net/dns-query` for DNS over HTTPS.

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

## Listeners

A listener is a named set of addresses where servers listen, under the top-level `listeners`. Servers use it by name: a resolver in its `listeners`, the [web server](installation.md#the-web-report) in `web.listeners`, and [Home Assistant's device](home-assistant-integration.md) in `homeassistant.listeners`.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24    # plain DNS, UDP and TCP, port 53
      - http://192.168.1.0/24   # the web report, port 8053
    allow:                      # the clients its servers answer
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
```

Each entry starts with a scheme, which sets what it serves and its default port:

| Scheme | What | Port |
|---|---|---|
| `dns://` | plain DNS, over UDP and TCP, for a resolver | 53 |
| `tls://` | [DNS over TLS](#encrypted-dns-for-the-clients), for a resolver | 853 |
| `quic://` | [DNS over QUIC](#encrypted-dns-for-the-clients), over UDP, for a resolver | 853 |
| `https://` | HTTPS: DNS over HTTPS at `/dns-query` for a resolver, and the report for the web server | 443 |
| `http://` | HTTP, for the web server's report | 8053 |
| `esphome://` | ESPHome's native API, for [Home Assistant's device](home-assistant-integration.md) | 6053 |

After the scheme comes one of:

- **a network**, such as `dns://192.168.1.0/24`: each of the machine's addresses in that network;
- **an address**, such as `dns://192.168.1.2` or `dns://[fd00::2]:5353`;
- **a host name**: each of the machine's addresses it resolves to. It is looked up again every 10 seconds, when the machine's addresses are read again; if it isn't found, it keeps the addresses it had;
- **a port alone**, such as `http://8053`: every address of the machine.

On a router, a port alone includes the router's public address. Give the clients' network there instead.

The listener's other keys:

- **`tls`** names the certificate shown on its encrypted entries (`tls://`, `quic://` and `https://`), whichever server answers them. It is one of [`certificates`](#the-certificate-it-shows). It is required when there is an encrypted entry, and only then.
- **`allow`** sets the clients its servers answer there. A resolver's own `allow` replaces it for DNS on all its listeners, as described under [`allow`](#allow). Without either, the resolver and the web server answer everyone that reaches them. An empty `allow`, such as `allow: ${ALLOWED}` with an empty variable, is an error rather than that default. Web clients outside the listener's `allow` get `403`.

The rules:

- **A listener has at most one resolver.** A server can use several listeners.
- **Every entry needs a server to serve it.** A `dns://`, `tls://` or `quic://` entry needs a resolver that uses the listener; an `http://` entry, the web server; an `esphome://` entry, Home Assistant's device; an `https://` entry, a resolver or the web server. A listener that no server uses is also refused at start.

### Sharing an HTTPS port

A resolver and the web server can share a listener. On its `https://` entries, `/dns-query` goes to the resolver (DNS over HTTPS) and every other path to the web server: `https://dns.lan.example.com/dns-query` for the clients, and `https://dns.lan.example.com/` for the report.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2      # plain DNS, UDP and TCP, port 53
      - tls://192.168.1.2      # DNS over TLS, port 853
      - https://192.168.1.2    # DNS over HTTPS, and the report, port 443
    tls: home
    allow:
      - 192.168.1.0/24
  web:
    listen:
      - http://8053            # the report over HTTP too
    allow:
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
    - web

certificates:
  home:
    certificate: /etc/ssl/dns/fullchain.pem
    key: /etc/ssl/dns/privkey.pem
```

### Several listeners on one port

Encrypted entries of several listeners can share one address and port, such as `tls://192.168.1.2` in two listeners, each with its own resolver. Each client goes to a listener chosen by the name it asks for in its TLS handshake (its SNI), in this order:

1. the listener whose [`server_name`](#discovery-by-the-clients) is that name, in any case, with or without a final dot;
2. otherwise, the first listener in the file whose certificate is for that name;
3. otherwise (a client that asks for no name, or for a name no listener there has), the first listener in the file. Android's Private DNS set to automatic is such a client: it connects by address.

So one address can serve one resolver for the adults and another for the children, each with its own `allow`, `upstream` and records:

```yaml
listeners:
  lan:                         # first: clients that ask for no name, or another name
    listen:
      - dns://192.168.1.2
      - tls://192.168.1.2
      - https://192.168.1.2
      - quic://192.168.1.2
    tls: lan
  kids:
    listen:
      - dns://192.168.1.2:5300 # plain DNS carries no name, so it needs its own port
      - tls://192.168.1.2
      - https://192.168.1.2
      - quic://192.168.1.2
    tls: kids
    server_name: kids.dns.local.example.com

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1
  kids:
    listeners:
      - kids
    upstream:
      - 9.9.9.11               # a filtering one

certificates:
  lan:                         # for dns.lan.example.com
    certificate: /etc/ssl/dns.lan.example.com/fullchain.pem
    key: /etc/ssl/dns.lan.example.com/privkey.pem
  kids:                        # for dns.local.example.com and *.dns.local.example.com
    certificate: /etc/ssl/dns.local.example.com/fullchain.pem
    key: /etc/ssl/dns.local.example.com/privkey.pem
```

A client set to `kids.dns.local.example.com` gets the `kids` resolver. One set to `dns.lan.example.com`, or to the address alone, gets `lan`.

These rules are checked at start. They apply to entries that share a socket, and also to entries that would share one once the machine has an address they both cover, such as a network where it has no address yet:

- **Only encrypted entries of the same scheme share a port**: `tls://` with `tls://`, `quic://` with `quic://`, `https://` with `https://`. A `dns://` entry never does, because plain DNS carries no name. Entries share when they listen on the same address and port, however written: `tls://192.168.1.2` and `tls://192.168.1.2:853` are the same. Entries that only overlap, such as `tls://853` (every address) and `tls://192.168.1.2`, share the socket on the addresses they have in common; an address only one of them has is that one's alone.
- **Each listener there has a resolver** and a certificate.
- **Listeners with the same certificate, or with certificates that both cover a name, need `server_name` to tell them apart.** A name both certificates cover (such as `dns.lan.example.com` in both, or `kids.lan.example.com` and the wildcard `*.lan.example.com`) goes to the first listener. The later one therefore needs a `server_name`, the name its clients ask for; without it, the configuration is refused at load, and the error says to add it. The first needs none. A wildcard covers one label: `*.lan.example.com` covers `kids.lan.example.com`, but not `a.kids.lan.example.com` or `lan.example.com`. For a Let's Encrypt certificate, the names are compared as written under `acme.names`.
- **No two listeners there have the same `server_name`.**

So one certificate for `dns.local.example.com` and `*.dns.local.example.com` can serve both listeners:

```yaml
listeners:
  lan:                         # first: clients that ask for no name, or another name
    listen:
      - tls://192.168.1.2
    tls: local
    server_name: dns.local.example.com
  kids:
    listen:
      - tls://192.168.1.2
    tls: local
    server_name: kids.dns.local.example.com

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1
  kids:
    listeners:
      - kids
    upstream:
      - 9.9.9.11

certificates:
  local:                       # for dns.local.example.com and *.dns.local.example.com
    certificate: /etc/ssl/dns.local.example.com/fullchain.pem
    key: /etc/ssl/dns.local.example.com/privkey.pem
```

A client set to `kids.dns.local.example.com` gets `kids`. A client set to `dns.local.example.com`, to another name the certificate covers (such as `other.dns.local.example.com`), or to the address alone, gets `lan`. Each listener keeps its own `allow`, resolver and web server, and each resolver's DDR announces its own listener's `server_name`.

Details:

- **HTTPS:** a request belongs to the listener named in the TLS handshake, whatever its `Host` header says, because that is the certificate the client checked. On a shared `https://` entry, every path except `/dns-query` goes to that listener's web server if it has one, and gets "not found" otherwise.
- **Updates over a shared `tls://` entry** use the [keys](#dynamic-updates) of the resolver of the listener named in the handshake, or, if the name is unknown or missing, of the first listener.
- **In the report**, the `Listeners:` section ends each encrypted socket with the names that reach each listener there: `kids` with `as kids.dns.local.example.com`, and `lan` with `as dns.local.example.com, or no name`, since it also takes clients that ask for no name or for a name no listener there has. In `/status.json`, these are `names` and `default` on each socket under `listeners`. See [In the report](#in-the-report).

## Encrypted upstream servers

The resolver can ask an upstream server over an encrypted connection. The network in between, such as your ISP's, then can't read the names asked or change the answers.

- **`tls://host[:port]`** is DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)). The port is 853 unless you give another. It takes no path; paths are only for `https://`.
- **`https://host[:port]/path`** is DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)). The port is 443 unless you give another. The path is required: it is where the server answers, `/dns-query` for most servers. A path other than `/dns-query` may identify your account, as in `https://dns.nextdns.io/<id>`, so the report, `/status.json` and `/metrics` show it as `<hidden>`. Each query is a `POST` of `application/dns-message`, over HTTP/2 when the server supports it. Redirects aren't followed.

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
      - https://dns.quad9.net/dns-query   # looked up through bootstrap
      - tls://1.1.1.1                     # an address: no bootstrap needed
      - 192.168.1.1                       # the router, when neither answers
    bootstrap:
      - 9.9.9.9
```

The host is an address or a host name. A host name is looked up through `bootstrap`, as for a plain upstream.

### The certificate

The server's certificate is always checked against the system's trusted authorities, for the host as you wrote it:

- For a host name, the certificate must be for that name. The connection also sends that name (SNI).
- For an address, the certificate must contain that address. The certificate of `1.1.1.1` does, but few others do.

Verification can't be turned off. A server whose certificate doesn't verify is skipped, like one that is down, and counts in `ipv6ddns_resolver_upstream_failures_total`.

On Linux, ipv6ddns reads the system's certificate authorities from each distribution's usual locations. To use other authorities instead, for example for a server with a certificate from your own authority, set the environment variable `SSL_CERT_FILE` (a file of PEM certificates) or `SSL_CERT_DIR` (directories of them). On macOS and Windows, the system checks the certificate.

The packages depend on `ca-certificates`, and the Docker image has Alpine's in a single file, `/etc/ssl/certs/ca-certificates.crt`. On a machine with no certificate authorities at all, ipv6ddns logs this once, and every HTTPS and DNS-over-TLS server fails its check.

### Connections

Connections are kept and reused:

- **DNS over TLS:** a connection carries one query at a time and stays open for 30 seconds waiting for the next. Simultaneous queries each get their own connection, and each connection closes after 30 seconds without a query. If the server has closed a connection in the meantime, the resolver opens a new one and sends the query again.
- **DNS over HTTPS:** there is a single client, and HTTP/2 shares its connections among concurrent queries. Each connection closes after 30 seconds without a query. The client connects only to the addresses `bootstrap` found, or to the address you gave. It ignores any proxy set in the environment.

Encrypted queries are padded to a multiple of 128 bytes, as [RFC 8467](https://www.rfc-editor.org/rfc/rfc8467) recommends, so their size reveals less about the name asked.

Everything else works as for any upstream: each server gets 2 seconds before the next one is asked, and the client gets `SERVFAIL` when none answers. The status and the metrics name an encrypted upstream as you wrote it.

## Encrypted DNS for the clients

The resolver can also answer clients over an encrypted connection, so that nobody on the LAN, such as another device on the Wi-Fi, can read the names asked or change the answers. Phones, computers and browsers can be set to use it, as shown [below](#setting-up-the-clients).

Each transport is a [listener](#listeners) entry with its own scheme and default port:

- **`tls://`** is DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)), TCP port 853.
- **`https://`** is DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), TCP port 443, at the path `/dns-query`, by `GET` and `POST`, over HTTP/1.1 and HTTP/2.
- **`quic://`** is DNS over QUIC ([RFC 9250](https://www.rfc-editor.org/rfc/rfc9250)), UDP port 853.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24    # plain DNS, port 53
      - tls://192.168.1.0/24    # DNS over TLS, port 853
      - https://192.168.1.0/24  # DNS over HTTPS, port 443
      - quic://192.168.1.0/24   # DNS over QUIC, port 853
    tls: home                   # the certificate, one of certificates

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

certificates:
  home:
    certificate: /etc/ssl/dns/fullchain.pem
    key: /etc/ssl/dns/privkey.pem

zones:
  home:
    provider: resolver
    zone: lan.example.com
    records:
      - dns A 192.168.1.2       # the name in the certificate, at this machine
```

Everything else is the same on every transport: the same answers, the same [`allow`](#allow), the same counts in the status and the metrics. The status lists each encrypted address with its scheme, such as `tls://192.168.1.2:853`.

### The certificate it shows

The encrypted transports show a certificate from the top-level `certificates`, named by their listener's `tls`. Each certificate has a name of your choice, and either:

- `certificate` and `key`: PEM files of the certificate with its chain, and of its private key, relative to the configuration's folder unless absolute. Let's Encrypt names them `fullchain.pem` and `privkey.pem`. ipv6ddns doesn't start if they don't match as a pair.
- [`acme`](#a-certificate-from-lets-encrypt), to have ipv6ddns get it.

Several servers can show the same certificate: resolvers, and the web server's [HTTPS](installation.md#over-https), with the same `tls` on each listener. It is read once, and with `acme` obtained and renewed once, for all of them, so give it every name the clients use. Two certificates can't share a file, and a certificate that no server shows stops the start, so a mistyped name doesn't go unnoticed.

Clients check the certificate, and most only accept one signed by a public authority for the name they were told to use. So:

1. Pick a name in a domain you own, such as `dns.lan.example.com`.
2. Point it at this machine, as the record `dns A 192.168.1.2` above does. Clients look this name up, and the certificate is for it.
3. Get the certificate: let ipv6ddns do it, as [below](#a-certificate-from-lets-encrypt), or do it yourself with certbot, acme.sh or the Home Assistant Let's Encrypt app, using the DNS challenge, which works for names the internet can't reach.

When a renewal writes new files, the resolver picks them up within seconds, without a restart.

A name in `home.arpa`, or a self-signed certificate, only works with clients you can give your own authority to, such as `dig` and `kdig` on Linux.

The report has a `Certificates:` section: each certificate, its names, and its expiry date, in amber from two weeks before it expires and in red once it has. If a renewed file can't be read, the servers keep showing the certificate they had, and the report and the log say why. `/status.json` has them under `certificates`, each with its `names`, `not_after`, `expires_in_seconds`, the `error`, whether it comes from `acme`, and, if so, `next_attempt_in_seconds`.

### A certificate from Let's Encrypt

With `acme`, ipv6ddns gets the certificate from Let's Encrypt itself, and renews it. It proves the name is yours with the DNS challenge: it writes a TXT record, `_acme-challenge.dns.lan.example.com`, at your public domain's DNS provider, Let's Encrypt reads it, and ipv6ddns removes it afterwards. The name needs no address on the internet.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24
      - tls://192.168.1.0/24
    tls: home

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

certificates:
  home:
    acme:
      names:
        - dns.lan                  # dns.lan.example.com, in the zone public
      zone: public

zones:
  public:                          # your public domain, at its DNS provider
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
  home:
    provider: resolver
    zone: lan.example.com
    records:
      - dns A 192.168.1.2          # the name in the certificate, at this machine
```

- **`names`** are the names the certificate is for, relative to the zone in `zone`, like a task's names. A wildcard such as `*.lan` works too.
- **`zone`** is your public domain's zone, one of `zones`, where the challenge record is written. Its provider must be able to write TXT records, as marked in the [providers reference](reference/providers.md). A DuckDNS name has only one TXT record, so its certificate can only be for that name.
- **`email`** (optional) is an address Let's Encrypt may write to about the account. It no longer sends mail about expiring certificates.
- **`directory`** is the authority, Let's Encrypt by default. Its staging directory, `https://acme-staging-v02.api.letsencrypt.org/directory`, has no rate limits but signs certificates no client trusts: use it to try out the setup. Once it works, switch to the real one; the staging certificate is replaced at the next start.
- **`root`** is the PEM certificate of your own authority that signs the directory's certificate. Without it, the directory's certificate is checked against the system's trusted authorities.

The certificate and its key are written to the certificate's `certificate` and `key`, by default `tls/<name>/fullchain.pem` and `privkey.pem` in the [state folder](configuration.md#state) (here `tls/home/`), with the account key, `acme-account.key`, beside them. The account belongs to that key, at whichever `directory` and with whichever `email` is written, so changing either keeps the key. Keep that folder across restarts and updates: a certificate is only requested again when it is due.

- **At the first start** there is no certificate yet. The resolver answers plain DNS at once, and refuses encrypted connections for the minute or so it takes. The report says `home: for dns.lan.example.com; none yet: it is being got`.
- **Renewal** happens once two thirds of the certificate's lifetime have passed (30 days before the end, for a 90-day certificate), without a restart.
- **A failed attempt** is retried an hour later. The report and the log say why, and the resolver keeps showing the certificate it has meanwhile.
- **A name added to `names`** is requested at the next start: a certificate that doesn't cover every name is replaced then, not at its renewal. A certificate with an extra name not in `names` is kept until it is due.
- **A changed `directory`** also takes effect at the next start. The directory each certificate came from is written beside it, in `fullchain.pem.directory`; a certificate from another directory, or without that file, is requested again.
- **Challenge records are always removed**, however an attempt ends: success, an error (even after only some were written), or a stop. While they may still be at the zone, they are recorded in a file beside the certificate, so a start after ipv6ddns was killed mid-attempt removes them too.
- **Each challenge value is added to the name's existing TXT records**, and removed on its own, so whatever else writes that name at the provider keeps its values, and the certificate keeps its own. Duck DNS can't read its records, so there the name gets only the certificate's values.

### Setting up the clients

| Client | Transport | Where |
|---|---|---|
| Android 9 and later | TLS | *Settings → Network → Private DNS*: the name, `dns.lan.example.com` |
| iPhone, iPad and Mac | TLS or HTTPS | A configuration profile of DNS settings, with the name or the URL |
| Windows 11 | HTTPS | *Settings → Network → DNS server assignment*: the address, with DNS over HTTPS on and the template `https://dns.lan.example.com/dns-query` |
| Firefox and Chrome | HTTPS | Their secure DNS setting, with a custom provider: `https://dns.lan.example.com/dns-query` |
| Linux with systemd-resolved | TLS | `DNS=192.168.1.2#dns.lan.example.com` and `DNSOverTLS=yes` |
| AdGuard's apps, dnsproxy | QUIC | `quic://dns.lan.example.com` |

A client that uses the name looks it up through the DNS it already has, before it switches to the resolver. So the name needs a record wherever that DNS looks: in the resolver's zone, if the clients already use the resolver, or at your DNS provider, which every DNS server can find. ipv6ddns can keep that record itself, with a task that has a [static source](sources.md#types):

<!-- part -->
```yaml
# Added to the configuration above: publishes the resolver's name, with its address, at the provider.
sources:
  resolver-address:
    type: static
    addresses:
      - 192.168.1.2

tasks:
  resolver:
    sources:
      - resolver-address
    names:
      public:
        - dns.lan
```

At a provider, the name is public but has a private address. Nothing on the internet can reach that address, but some routers' DNS servers refuse public names with private addresses, to protect against DNS rebinding: OpenWrt's dnsmasq with `rebind_protection`, and the pfSense and OPNsense resolver with its private address filter. On such a network, allow the name there (OpenWrt's `rebind_domain`, or pfSense's domain overrides), or keep the record in the router's own DNS instead.

### Discovery by the clients

A client set to the resolver's plain address can find its encrypted transports by itself, through Discovery of Designated Resolvers, DDR ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462)). It asks for the `SVCB` records of `_dns.resolver.arpa`, and the resolver answers them itself, with authority, never asking upstream.

There is one record for each encrypted entry that the client's [`allow`](#allow) admits. Each record holds:

- the name the client checks the certificate for: the listener's `server_name`, or else the certificate's first name that isn't a wildcard. An entry whose certificate has only wildcard names, and no `server_name`, isn't announced. The name is read from the certificate at each answer, so a renewal for another name shows up at once;
- the protocol: `dot`, `h2` with the path `/dns-query{?dns}`, or `doq`;
- the port, when it isn't the default;
- the addresses it listens on. For an entry on all addresses, such as `tls://853`, that is the address the client asked, and never a link-local one, which would need its interface.

A listener's **`server_name`** is the name its clients use, such as `kids.dns.local.example.com` with a certificate for `*.dns.local.example.com`. It must be a name the certificate covers, which is checked at start. If a renewed certificate no longer covers it, this is logged once, and the certificate's own name is announced instead. On a port that [several listeners share](#several-listeners-on-one-port), each resolver announces its own listener's name, so each client finds its own.

Other record types at `_dns.resolver.arpa` have no data, and other names under `resolver.arpa` don't exist. A resolver without encrypted entries forwards these names like any other.

Windows 11 and Apple's systems use DDR. The limit is the certificate. Verified discovery (RFC 9462, section 4.2), the only kind most clients accept, needs the certificate to contain the IP address of the plain resolver the client asked, and public authorities don't sign private addresses such as `192.168.1.2`. On a LAN, that leaves opportunistic discovery (section 4.3): a client may use it when the encrypted resolver has the same private address as the plain one, without checking the certificate's name, but few clients do. For the rest, have the network announce the name, as [below](#discovery-by-the-network), or set it in the client, as above.

### Discovery by the network

The network can tell its clients about the encrypted resolver, with its name, through Discovery of Network-designated Resolvers, DNR ([RFC 9463](https://www.rfc-editor.org/rfc/rfc9463)): in DHCPv4 option 162, DHCPv6 option 144, and option 144 of IPv6 router advertisements. ipv6ddns can send the router advertisements itself, alongside your router's: see [Announced by ipv6ddns](#announced-by-ipv6ddns). The DHCP options come from your DHCP server, and the resolver answers the clients they send like any other.

The client is given the name and checks the certificate for that name only. So, unlike [DDR](#discovery-by-the-clients), a Let's Encrypt certificate for `dns.lan.example.com` is enough, even at a private address. macOS requests the DHCPv4 option, then uses DNS over TLS. A DHCP server sends the option only to clients that request it, so other clients see no change.

Each option holds one or more instances, each made of:

| Field | Meaning | In the example |
|---|---|---|
| The priority | Lower first: a client that can't use one tries the next | `1` |
| The name | What the client checks the certificate for: the listener's [`server_name`](#discovery-by-the-clients), or a name of its certificate | `dns.lan.example.com` |
| The addresses | The resolver's, of the option's address family | `192.168.1.2` |
| `alpn` | The transports: `dot` for TLS, `h2` for HTTPS, `doq` for QUIC. One instance can list several, and the client picks one it supports | `dot,h2` |
| `port` | Only for a port other than the transport's default | |
| `dohpath` | With `h2`, always `/dns-query{?dns}` | `/dns-query{?dns}` |

A DHCP server that takes an option as a code and raw bytes, as RouterOS does, needs the instance encoded like this (numbers in hexadecimal):

```text
003c                                     the instance's length, 60 bytes
0001                                     the priority, 1
15 03 dns 03 lan 07 example 03 com 00    the name, 21 bytes, as in a DNS message
04 c0a80102                              4 bytes of addresses: 192.168.1.2
0001 0007 03 dot 02 h2                   alpn, 7 bytes
0007 0010 /dns-query{?dns}               dohpath, 16 bytes
```

On RouterOS, `dhcp-option` is the network's whole list, so if the network has other options, write them before `dnr`:

```text
/ip dhcp-server option add name=dnr code=162 value=0x003c00011503646e73036c616e076578616d706c6503636f6d0004c0a801020001000703646f74026832000700102f646e732d71756572797b3f646e737d
/ip dhcp-server network set [find address="192.168.1.0/24"] dhcp-option=dnr
```

For IPv6, the router advertises it. radvd supports this after version 2.21, in the LAN's `interface` block:

```text
DNR dns.lan.example.com {
    AdvDNRPriority 1;
    AdvDNRAddr fd00::2;
    AdvDNRSvcAlpn "dot,h2";
    AdvDNRSvcDohpath "/dns-query{?dns}";
};
```

RouterOS 7.24 has no setting for it in its advertisements.

#### Announced by ipv6ddns

With `announce`, ipv6ddns announces the listener's encrypted entries in its own router advertisements, so the router needs no setting for it:

```yaml
listeners:
  lan:
    listen:
      - dns://53
      - tls://853
      - https://443
    tls: home
    announce: true

resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1

certificates:
  home:
    certificate: /etc/ssl/dns/fullchain.pem
    key: /etc/ssl/dns/privkey.pem
```

Each instance is built from what the listener currently serves:

| Field | What is announced |
|---|---|
| The interfaces | Each interface discovery runs on where an encrypted entry has an IPv6 address. For an entry on every address, such as `tls://853`, each interface that has an address in a network |
| The addresses | The listener's own addresses on that interface: its ULA if it has one, since a provider's prefix can change and a ULA can't, otherwise its global address. Never a temporary or link-local one. When they change, the new ones are announced and the old ones withdrawn |
| The name | The listener's `server_name` if its certificate covers it, otherwise the certificate's first name that isn't a wildcard: the same as [DDR](#discovery-by-the-clients) announces. Nothing is announced until there is a certificate |
| `alpn` | The transports on their usual ports, in one instance at priority 1, such as `h2,dot,doq`; each transport on another port in its own instance after it, with its `port` |
| `dohpath` | `/dns-query{?dns}`, with `h2` |

Write the interfaces or the addresses yourself when they aren't the listener's own, such as an address several machines share:

<!-- part -->
```yaml
listeners:
  lan:
    listen:
      - tls://853
    tls: home
    announce:
      interfaces:
        - eth0
      addresses:
        - fd00::53
```

How the advertisements behave:

- **They don't act as a router.** Their router lifetime is 0, they carry no prefix, and they leave the clients' existing routers alone.
- **They copy your router's DHCPv6 flags** (M and O) as last advertised on the interface. Clients such as Linux and NetworkManager take these flags from the last advertisement they heard, so an advertisement without them would turn off DHCPv6 on a network that uses it. The first advertisement on an interface waits up to 4 seconds for your router's, which discovery requests when it starts; on a network whose routers send nothing, there are no flags to copy.
- **Timing:** each is sent from the interface's link-local address, three at first, 16 seconds apart, then one every one to three minutes. A client that joins the network asks the routers for theirs and gets an answer within seconds. A client uses the resolver for 10 minutes after the last advertisement. When ipv6ddns stops, or the listener no longer serves an entry, a final advertisement withdraws it.
- **They need a raw socket**, which ipv6ddns has with the capability `CAP_NET_RAW`, on Linux and macOS.

The [report](installation.md#the-web-report) lists what is announced on each interface, how many advertisements were sent, and how many clients asked; `/status.json` has the same under `announced`.

Two things decide whether clients use it:

- **The switch.** A switch with RA guard drops advertisements from anything but the routers it knows, such as from a port that isn't a router's. Allow them from this machine's port, or have the router advertise the resolver instead.
- **The client.** Among clients in use, systemd-networkd reads DNR from router advertisements since version 257, with `UseDNR=` under `[IPv6AcceptRA]` (which defaults to the value of `UseDNS=`). It passes the resolver to systemd-resolved, which uses it over TLS and checks the certificate for the announced name. Windows 11 takes DNR from DHCPv4 only. Apple and Android haven't said anything about it.

### Ports

Port 443 is often already taken, by a reverse proxy or a web interface. Give DNS over HTTPS another port, such as `https://192.168.1.2:8443`, or another address, and use that port in the clients' URL. DNS over TLS and DNS over QUIC can share port 853, since one uses TCP and the other UDP.

ipv6ddns's own web server can share port 443 with DNS over HTTPS, on one [listener](#sharing-an-https-port).

## A zone

An entry of `zones` with the provider `resolver` is a zone that the resolvers answer. Its keys:

- **`zone`** is the zone's name.
- **`resolvers`** lists the resolvers that answer it, by name. Without it, every resolver does.
- **`records`** are records for the zone's other names, the ones no task publishes. Write each name relative to the zone, or in full within it, such as `printer.lan.example.com.`.
- **`ttl`** is the TTL of a name's addresses, and of the zone's records that don't set their own. `1m` by default. An answer never outlasts its addresses: when one of them expires sooner than `ttl`, the answer gets the time it has left, so clients drop it when the resolver does.

The names in the zone come from the tasks' `names`, as for any provider: `nas` is `nas.lan.example.com`, `@` is `lan.example.com` itself, and `"*.nas"` is a wildcard.

Changes are answered at once and nothing can fail, so a resolver zone has no `debounce` or `retry`; writing either is an error.

A zone with no task still serves its records.

One zone can be answered by several resolvers that differ in their upstream servers or `allow`: for example, one resolver for the whole network and one for the children's devices with a filtering upstream. Without `resolvers`, every resolver answers the zone; to choose, list them:

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
  kids:
    listen:
      - dns://192.168.1.3

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 1.1.1.1
  kids:
    listeners:
      - kids
    allow:
      - 192.168.1.128/25
    upstream:
      - 1.1.1.3                           # a filtering upstream

zones:
  home:
    provider: resolver
    zone: lan.example.com
    resolvers:
      - lan
      - kids
```

Both resolvers then answer the same zone: its records, the tasks' names with their current addresses, its wildcards, and the reverse names of those addresses. The zone is held once, so a changed address, including one changed by a dynamic update, is answered by both at once. Neither asks its upstream servers for a name the zone has. A [dynamic update](#dynamic-updates) key still belongs to one resolver, which receives its updates, and what it changes is seen by every resolver of the zone.

Two resolvers can also each have their own zone with the same name, as two separate entries of `zones`, each with its own `resolvers`. The same name then has a different answer on each network, which is called a split horizon. For example, `nas.lan.example.com` can have the LAN addresses on one resolver and the VPN addresses on the other.

## Choosing a domain

A zone needs a name. Pick one of these:

| Zone | Use it when | Why |
|---|---|---|
| A subdomain of a domain you own, such as `lan.example.com` | You own a domain | The name is yours alone, so it never clashes with anything on the internet. You can get real TLS certificates for your local services, with a DNS challenge. The same name can also be published outside, since ipv6ddns keeps records at DNS providers too |
| `home.arpa` | You don't own a domain | It is reserved for home networks by [RFC 8375](https://www.rfc-editor.org/rfc/rfc8375), and will never exist on the internet. No certificate authority issues certificates for it |
| `internal` | You don't own a domain, and want something shorter | ICANN reserved it for private use in 2024. The same limits as `home.arpa` |

The examples in this documentation use `lan.example.com`. Replace `example.com` with your own domain, or use `home.arpa` instead.

Don't use these:

- **`.local`** is reserved for mDNS by [RFC 6762](https://www.rfc-editor.org/rfc/rfc6762). macOS, Linux and Windows send `.local` lookups to the multicast group, not to a DNS server. A `.local` zone gives slow or failing lookups, and clashes with the names devices announce by mDNS.
- **Endings nobody reserved**, such as `.lan`, `.home` or `.corp`. Lookups for them can leak to the internet's root servers, clients that validate DNSSEC reject them, and nothing guarantees they stay unused.
- **A domain that belongs to someone else.** Your names would hide theirs on your network.

Two things to know with a domain of your own:

- **DNSSEC.** If your public domain is signed, a client that validates DNSSEC itself rejects the local answers under it: see [security](#security). Most devices don't validate; they trust their DNS server. If yours do, use `home.arpa`.
- **Certificates and privacy.** Every certificate is listed in public logs, with its names. A wildcard certificate, `*.lan.example.com`, keeps your machines' names out of them.

## Records

Write each record as a zone-file line: a name, an optional TTL, an optional class `IN`, a type, and its data.

Only resolver zones have records. A zone at a provider has none: a name with fixed addresses there belongs to a task with a [static source](sources.md#a-name-with-fixed-addresses), which can also give the same name to a resolver zone.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1

zones:
  home:
    provider: resolver
    zone: lan.example.com
    records:
      - printer A 192.168.1.20
      - printer AAAA fd00::20
      - printer 300 TXT "color"
      - files CNAME nas              # nas.lan.example.com
      - "*.dev CNAME nas"            # anything under dev.lan.example.com without records of its own
      - _ipp._tcp SRV 0 0 631 printer
      - "@ MX 10 mail.example.com."  # the zone itself
```

Several records with the same name and type are answered together, like the two addresses of `printer` above.

Any type works, with two exceptions: SOA, which the resolver makes itself, and types that belong to a message rather than a name, such as OPT.

## Dynamic updates

Other machines can change some records through the resolver, with RFC 2136 dynamic updates signed with a TSIG key. ipv6ddns writes each change where it belongs: at a zone's provider, to a source, or to discovery. Each key may only change what its permissions allow.

```yaml
zones:
  public:
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com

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
        nas:
          secret: ${file:tsig_nas}
          permissions:
            - challenges:
                zone: public
                names:
                  - nas.lan
```

Here, certbot on the NAS can get a certificate for `nas.lan.example.com` through the resolver, without holding the Cloudflare token.

To make a key, run `tsig-keygen -a hmac-sha256 nas`. The secret is the base64 after `secret`. The keys are described in the [reference](reference/configuration.md#updates).

### Permissions

Each permission is one of these kinds:

| Kind | What the key may change | Who sends it |
|---|---|---|
| `challenges` | The DNS challenge's TXT records, `_acme-challenge` of each name, written at the public zone's provider | certbot, lego or acme.sh on another machine, to get a certificate: see [certificates for other machines](guides/certificates-for-other-machines.md) |
| `addresses` | The A and AAAA records of one name, which become the addresses of a push [source](sources.md#a-keys-updates) | A host that updates its own address with `nsupdate`, or a router's RFC 2136 client |
| `names` | The host names in a zone, one label below it and no wildcard, with their addresses, which go to the hosts discovery found | A DHCP server's dynamic DNS, such as Kea's or ISC dhcpd's: see [names from your DHCP server](guides/dhcp-server-names.md) |

- **A key can hold several permissions.** An update goes to the first permission that covers all of it, so one message can't change records under two.
- **Only one key can change a given name.** Two keys that could change the same name, or a key that could change the challenge of a name of one of ipv6ddns's own [certificates](#a-certificate-from-lets-encrypt), are an error at start.
- **Names are relative to the zone**, as everywhere else: `nas.lan` in the zone `example.com` is `nas.lan.example.com`.

### Where updates may come from

A key is only accepted from its `allow`. Without one, it falls back to `updates.allow`, then to the clients the resolver answers: its own `allow`, else its listener's, else everyone that reaches it. Each level replaces the one above, wider or narrower, as described under [`allow`](#allow). So a key for a machine on the internet can be limited to that machine's network:

<!-- part -->
```yaml
# Added to the configuration above: a key for a VPS, usable only from its provider's network.
sources:
  vps:
    type: push

listeners:
  home:
    listen:
      - dns://192.168.1.2
      - dns://203.0.113.7

resolvers:
  home:
    updates:
      keys:
        vps:
          secret: ${file:tsig_vps}
          allow:
            - 198.51.100.0/24
          permissions:
            - addresses:
                source: vps
                zone: example.com
            - challenges:
                zone: public
                names:
                  - vps
```

The VPS sends its own addresses to the source `vps`, as in [a key's updates](sources.md#a-keys-updates), and gets its certificate too.

The resolver's own `allow` still decides whom it answers queries for. A resolver listening on a public address, as here, needs one, or it is an open resolver.

### How the clients find the zone

Before an update, certbot and nsupdate look for the name's zone with SOA queries signed with the key. The resolver answers these with authority for the names in the key's permissions and the names between them and the zone: the zone's SOA at the zone itself, and "no data" with the SOA below it.

- A signed query of another type is answered with authority only for a name the key may change. For the names in between, it is answered like any other query, since those names belong to the outside world.
- The same query unsigned, or signed with another key, is answered like any other, so nothing changes for the rest of the network.

### The answers

| Answer | When |
|---|---|
| `NOERROR` | The update is applied, or it changed nothing |
| `NOTAUTH`, with a TSIG error | The key is unknown or uses another algorithm (`BADKEY`); the signature is wrong (`BADSIG`); or the clocks are more than 5 minutes apart (`BADTIME`) |
| `REFUSED` | Unsigned; from outside the key's `allow`; for a zone none of its permissions covers; for a record outside them; or, for `challenges`, past 60 updates and signed TXT queries per minute for the key |
| `NOTZONE` | A record for a name outside the update's zone |
| `FORMERR` | A message RFC 2136 doesn't allow |
| `YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET` | A prerequisite that doesn't hold, such as the conflict checks of RFC 4703 |
| `SERVFAIL` | The change failed where it goes, such as at the provider: nothing was changed |

- **Updates are accepted over plain DNS (UDP or TCP) and DNS over TLS.** DNS over HTTPS and DNS over QUIC don't check signatures, so updates and signed queries are refused there.
- **The TTLs of the records sent aren't published.** What ipv6ddns writes has its own TTL, such as the zone's. For a `names` permission, the TTL sets how long the name lasts: three times the TTL, and at least a minute (see [how names are kept](guides/dhcp-server-names.md#how-names-are-kept)).
- **Every update is logged**, with what it changed or why it was refused, and `/status.json` has each key's counts and its last update.

## How a query is answered

The resolver goes through these steps in order; the first that applies gives the answer:

1. **A message signed with a [dynamic update](#dynamic-updates) key** is an update, or a query answered with authority about the key's names. Any other name it asks for goes on to the steps below.
2. **A client outside `allow`** gets `REFUSED`. Nothing is asked upstream.
3. **`_dns.resolver.arpa`**, and any name under `resolver.arpa`, is answered by the resolver itself when it has encrypted entries: see [discovery by the clients](#discovery-by-the-clients).
4. **A name in the resolver's own `records`** is answered from them.
5. **A name in a zone** is answered when a task publishes it or a record has it. The answer is the task's current addresses, as A and AAAA, or the records of the type asked. Answers from a zone are authoritative (`AA`).
6. **The reverse of an address** (a `PTR` query for a name under `in-addr.arpa` or `ip6.arpa`) is answered with the names from steps 4 and 5 that have that address, if any. See [reverse names](#reverse-names).
7. **A name on a blocklist** in the resolver's `block`, unless it is in the block's `allow`, is answered as blocked: see [blocking](#blocking).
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
- **Blocking still applies.** A name in a forwarded domain that is on one of the resolver's [`block`](#blocking) lists is answered as blocked, and isn't asked of the domain's servers. To keep a domain's names from being blocked, put the domain in the block's `allow`.
- **The answers are kept in [the cache](#the-cache),** like the upstream servers' answers, and counted as `forwarded` and `cached`.

The [web report](installation.md#the-web-report) has a `Forward:` line for each domain, with its servers and how many queries each didn't answer, in amber when there are any. `/status.json` has each resolver's `forward`, each with its `domain` and its `upstream`: each server with its `server`, its `failures`, and, for one given by host name, the `addresses` found. `/metrics` has `ipv6ddns_resolver_forward_failures_total`, by `domain` and `upstream`.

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

## Blocking

A resolver can answer the names of ads, trackers or malware as blocked, using lists that others maintain, such as [hagezi's](https://github.com/hagezi/dns-blocklists). The lists go under `blocklists`, each with a name of your choice. A resolver's `block` names the lists it uses, so two resolvers can block differently: the children's network more than the rest.

```yaml
blocklists:
  pro:                                    # a name of your choice
    url: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt
    every: 24h                            # how often it is downloaded again (the default)
  tif:
    url: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt

listeners:
  lan:
    listen:
      - dns://192.168.1.2
  kids:
    listen:
      - dns://192.168.2.2

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1
    block:
      lists:
        - tif
  kids:
    listeners:
      - kids
    upstream:
      - 192.168.1.1
    block:
      lists:                              # the lists whose names it blocks
        - pro
        - tif
      allow:                              # never blocked, with every name below them
        - school.example.com
      answer: nxdomain                    # or null: 0.0.0.0 and ::
      ttl: 1m                             # the TTL of blocked answers (the default)
```

### What is blocked

- **A listed name, and every name below it.** A list with `ads.example.com` blocks `ads.example.com` and `x.ads.example.com`, but not `example.com`. That is how hagezi's wildcard (`onlydomains`) lists are meant to work.
- **Only names it would forward.** The names of its zones, its own records, the reverse names it answers, the [private networks' reverse names](#private-networks) it answers itself, and `resolver.arpa` are never blocked, whatever the lists say. A name in a [forwarded domain](#forwarding-a-domain) is forwarded, so it can be blocked.
- **A local CNAME whose target is blocked** is answered as blocked: the CNAMEs, then the blocked answer for the target. The target isn't asked upstream.
- **`allow` wins over the lists.** A name in `allow`, or below it, is answered like any other name.
- Names are matched in any case, with or without a final dot. A name with non-ASCII letters is matched as the lists write it, in punycode: `xn--bcher-kva.example`, not `bücher.example`.

### The answer

- **`nxdomain`** (the default): "no such name", `NXDOMAIN`, for any type. The client gives up at once.
- **`null`**: `0.0.0.0` for an `A` query and `::` for an `AAAA` query, and "no data" for any other type. Some apps keep retrying a name that doesn't exist, but quietly accept an address that leads nowhere.

Either comes with an SOA for the name, whose TTL, `ttl`, tells the client how long to keep the answer: a minute by default, from `1s` to `24h`. A name you add to `allow` is answered normally within that time.

A blocked answer is counted as `blocked`, in the status and in [the metrics](#at-start-and-stop).

### The lists

A list is a text file, read line by line. Each line may be:

- **A name**, as in hagezi's `onlydomains` lists: `ads.example.com`. A single label, such as `com`, is a name too: it blocks every name below it, as a list may intend.
- **A hosts-file line**: `0.0.0.0 ads.example.com` or `127.0.0.1 ads.example.com`, with any address and one or more names: `0.0.0.0 a.example.com b.example.com` blocks both. The machine's own names, such as `localhost`, are skipped. One invalid name makes the whole line unreadable.
- **An adblock domain rule**: `||ads.example.com^` or `*.ads.example.com`. Each is the same as the name alone.
- **A comment**, which is skipped: a line that starts with `#` or `!`, and anything after a `#` that follows a name and a space, as in `0.0.0.0 ads.example.com # ads`.
- **An adblock header** (a line that starts with `[`, such as `[Adblock Plus 2.0]`) or **a blank line**, which are also skipped.

Any other line is unreadable, such as an adblock rule for a page, `||example.com/ads^`, or one with options, `||example.com^$third-party`. So is a name with a comment right after it, `ads.example.com#ads` or `ads.example.com ! ads`. Unreadable lines are skipped and counted, and the report shows the count. Lists made for DNS, such as hagezi's `wildcard` or `hosts` formats, have none.

A file saved on Windows is fine: its line endings, and a byte order mark at its start, aren't read as part of the names.

A list takes little memory: the length of its names plus 4 bytes each, about 25 MiB for a million names. Each list is held once, however many resolvers use it. Reading a list briefly takes about twice that, and lists are read one at a time, at start and after each download, so only the largest list's reading counts.

### Downloads

- **At start,** each list is read from its copy in `state_dir`, under `blocklists/`, so blocking works at once and needs no network. A list without a copy, as at the first start, is downloaded then; until that succeeds, the resolvers answer without it, and the report and the log say so. The start never waits for a list.
- **Every `every`** (24 hours by default, an hour at least), the list is downloaded again. The server is asked whether it changed since the copy, with `If-None-Match` and `If-Modified-Since`, so an unchanged list isn't sent again.
- **A failed download** keeps the list as it was, on disk and in memory, and is retried 10 minutes later. The log names only the list's server, never its whole `url`, which may contain a token. A download that isn't a list counts as failed too: one with no names it could read, or one that looks like an error page a server or proxy sent instead of the list, meaning more unreadable lines than names and fewer than half the names of the copy.
- **A list of browser rules,** such as EasyList, is accepted, at the first download and at every update: its domain rules are its names, and the rest are counted as unreadable.
- **Limits:** a download has 2 minutes, and a list may be 64 MiB at most. It follows at most 5 redirects, and never from an `https://` list to `http://`, which would send it in plain text.
- `https://` URLs are checked against the system's certificate authorities. A proxy set in `HTTPS_PROXY` is used.
- **The list's host is looked up by the system's resolver.** That may be this resolver itself, when the machine's DNS points to it: downloads start once the resolvers serve, so the lookup is forwarded upstream like any other name. Don't let a list block its own host, or the list is never downloaded again: if one of the lists has it, put it in `allow`.

Copies on disk:

- A copy is named after a hash of its list's `url`. A list whose `url` changed has no copy, and is downloaded at once instead of serving the old list. Copies that no list's `url` matches any more are removed at start.
- A copy with no names, such as one emptied by hand, isn't used: the whole list is downloaded again at start.

### In the report

The [web report](installation.md#the-web-report) has the lists under `Blocklists:`, each with its names, the memory they take, the lines it couldn't read, its last success, whether its last download failed (in amber), and its next download. A list without names, which none of its downloads has filled yet, is in red. Each resolver has a `Block:` line, with its lists, its `allow`, its answer and its TTL.

- **`/status.json`** has them under `blocklists`, each with `names`, `bytes`, `unreadable`, `last_success_seconds_ago`, `last_refresh_seconds_ago`, `next_refresh_in_seconds` and `error`; and each resolver's `block`, with its `lists`, `allow`, `answer` and `ttl`.
- **`/metrics`** has `ipv6ddns_blocklist_names`, `ipv6ddns_blocklist_last_success_timestamp_seconds` and `ipv6ddns_blocklist_last_refresh_failed`, by `blocklist`.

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

**Status.** The [web report](installation.md#the-web-report) shows each resolver: where it listens, whom it answers, how many queries of each kind it answered, and how many answers its cache holds; and, once there are any, how many of them are stale, how many names were prefetched, and how many stale answers were given, by reason.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/resolvers-dark.svg">
  <img src="images/resolvers-light.svg" alt="The resolvers in the report: two, one serving, in red. lan is serving, in green: it listens on 192.168.1.2 port 53, has the zone lan.example.com with 2 names, of a TTL of 60 seconds, asks 9.9.9.9 upstream, with none failed, and then its queries by kind and its cache, 2 of 10000. guests is not serving, in red: none of its addresses is listened on.">
</picture>

A resolver that isn't serving is in red, with the reason. Under each resolver, the report has:

- `Listening:`, the addresses it listens on, each with its scheme;
- `Zones:`, each zone with the names its tasks have addresses for, its records, and its TTL;
- `Upstream:`, each server with the queries it didn't answer, in amber when there are any, and a `Forward:` line for each [`forward`](#forwarding-a-domain) domain;
- `Block:`, for [blocking](#blocking);
- `Queries:`, by kind, and `Cache:`, how many answers it holds out of how many it may;
- a line for each [dynamic update](#dynamic-updates) key, with its permissions and the updates it applied and refused.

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
- **Upstream:** over plain DNS, the names asked and the answers cross the network unencrypted. Anyone on the path can read the questions and change the answers. An [encrypted upstream](#encrypted-upstream-servers) protects the path up to the server, which still sees every name. Clients' own queries to the resolver are plain DNS on the LAN, unless they use the [encrypted transports](#encrypted-dns-for-the-clients).
- **Updates:** a key's secret lets its holder change what its permissions allow, and nothing else. Keep it in a file, as with `${file:tsig_nas}`, give each machine its own key, and narrow its `allow` to where it is used. A key's permissions are checked for every record of an update, and a refused update changes nothing.
- **Cache:** an upstream answer is served to every client for its TTL, even a wrong one, as with any caching resolver. Nothing is answered for longer than `stale.keep` past its TTL, a day by default, and nothing is kept across a restart. A stale answer is given only when upstream fails, unless `stale.answer: at_once`. With `cache.size: 0`, the resolver asks every time.
