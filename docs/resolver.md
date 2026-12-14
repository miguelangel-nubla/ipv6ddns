# The resolver

ipv6ddns can be the DNS server of your network. A resolver answers three kinds of query:

- **The names your tasks publish** in its zones, with the addresses discovery finds for them, as soon as it finds them. A zone is one of `zones`, with the provider `resolver`.
- **Records you write** yourself.
- **Everything else**, which it forwards to its upstream servers, such as your router or a public resolver.

Give the devices the resolver's address as their DNS server, by DHCP or in the router's advertisements. A name on the LAN, such as `nas.lan.example.com`, then follows its host wherever its addresses move, and there is no other DNS server to update.

Nothing is sent to a provider. An update of a zone happens in memory, takes effect at once, and never fails.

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
      size: 10000                         # how many it keeps, stale ones included
      prefetch: true                      # ask again near the end of a TTL, behind the client
      stale:
        keep: 1d                          # keep an answer this long after its TTL ends
        answer: on_failure                # tell it when upstream fails, or at_once
        ttl: 30s                          # the TTL it is told with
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

Every key is in the reference: [`resolvers`](reference/configuration.md#resolvers), [`listeners`](reference/configuration.md#listeners), and [the zone's keys](reference/providers.md#resolver). For a whole setup, see the guide [every machine on the network by name](guides/network-wide-names.md).

## A resolver

Each entry under `resolvers` is one resolver, with a name of your choice. Its keys:

### `listeners` (required)

The [listeners](#listeners) the resolver answers on, by name: their `dns://` entries, over UDP and TCP, their [encrypted](#encrypted-dns-for-the-clients) `tls://` and `quic://` entries, and `/dns-query` of their `https://` ones.

### `allow`

The networks or addresses of the clients the resolver answers. Any other client gets `REFUSED`.

Each level of `allow` takes its parent's when it is left out, and replaces it when it is written, wider or narrower:

1. **A listener's `allow`** is the clients its servers answer there: the web server's, Home Assistant's device's, and the resolver's.
2. **A resolver's `allow`** replaces it for DNS, on all the resolver's listeners. The web server and the device keep the listener's.
3. **The `allow` of `updates`** is where the resolver's keys may be used from. Without it, the clients the resolver answers.
4. **A key's `allow`** is where that key may be used from. Without it, that of `updates`.

At the top, without any `allow`, every client that reaches the server is answered. Where it can be reached is what the listeners' `listen` says: `dns://192.168.1.0/24` is the machine's address in that network alone, and a port alone is every address of the machine, its public ones too.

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
          allow:                # narrower: the DHCP server alone
            - 192.168.1.1
          permissions:
            - names:
                zone: lan.example.com
```

Here:

| Clients | Of | Their `allow` |
|---|---|---|
| The web report | `listeners.lan` | `192.168.1.0/24` |
| DNS | `resolvers.lan` | `192.168.1.0/24` and `10.8.0.0/24` |
| The key `dhcp` | `resolvers.lan.updates.keys.dhcp` | `192.168.1.1` |
| A key without its own | `resolvers.lan`, through `updates` | `192.168.1.0/24` and `10.8.0.0/24` |

A key's `allow`, or that of `updates`, can be wider than the resolver's: a client outside the resolver's `allow` can then use the key, and gets `REFUSED` for every other query.

#### A device by its task

A client whose address changes, as a laptop with temporary IPv6 addresses, is written as `task:` and the name of a [task](configuration.md) that takes its addresses. The `allow` admits the addresses the task takes at the moment of each query: those its filters match, of every host, and those of its sources. They are the same addresses its names get. Any `allow` can name a task, beside networks and addresses.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - http://192.168.1.2
    allow:
      - 192.168.1.0/24
      - task: laptop            # wherever the laptop is: its VPN address too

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

Some things to know:

- **A task named in an `allow` needs no `names`.** It can say whose addresses those are and nothing more, as `laptop` does here. One with names gives them its addresses as well.
- **It is the MAC that admits.** A filter by MAC takes the addresses the discovery finds for that MAC, so a device on the same network that copies the MAC is admitted too. A filter by host name is weaker: a device tells its own name, and any device can tell any name.
- **After a start, a task admits no one** until the discovery finds its hosts again: see [after a start](discovery.md#after-a-start). A device that must always reach the server is written by its network or its address as well.
- **An address the task no longer takes** is refused from the next query or connection. A connection open already keeps going.

#### Each server's clients apart

A listener's `allow` is one list for all its servers. To give each one its own clients, write it by server: `dns` for the resolver, `web` for the web server, `homeassistant` for Home Assistant's device. Each takes the same entries as a list, tasks included.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - https://192.168.1.2     # DNS over HTTPS, and the report
    tls: home
    allow:
      dns:                      # the guests' network asks names too
        - 192.168.1.0/24
        - 192.168.50.0/24
      web:                      # the report: the LAN alone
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

Each server that uses the listener has its key, and no other server does. A server left out would answer every client, which is what an `allow` left out does, and not what writing one says; so `--check` asks for it. When the resolver has an `allow` of its own, it replaces `dns`, so the listener has no `dns` key: write `web` and `homeassistant` alone.

### `upstream` (required)

One or more servers the resolver asks for every name that isn't its own. Each is an address or a host name, with or without a port:

- Over plain DNS: `192.168.1.1`, `1.1.1.1:53`, `[2606:4700:4700::1111]` or `dns.example.net`.
- [Encrypted](#encrypted-upstream-servers): `tls://1.1.1.1` for DNS over TLS, or `https://dns.example.net/dns-query` for DNS over HTTPS.

### `bootstrap`

Servers that look up the addresses of an upstream given by host name. You need `bootstrap` only when an upstream is a host name, and the bootstrap servers are asked nothing else. Write them as addresses, with or without a port. They are asked over plain DNS.

The system's resolver isn't used for this lookup, because it may be this very resolver, which would be asking itself.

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

Records for names outside all of the resolver's zones. For example, a public domain's name that the LAN should reach at a local address. Write each name in full, with its trailing dot, and write the targets the same way.

### `cache`

How the resolver keeps upstream answers in [its cache](#the-cache):

- `size`: how many answers it keeps, stale ones included. `10000` by default, `0` for none. Their bytes are bounded too, at 4 KiB each on average (40 MiB of `10000`, and 1 MiB at the least): a cache of long answers keeps fewer, and an answer longer than that whole bound is not kept.
- `prefetch`: whether an answer asked in the last tenth of its TTL is [asked again in the background](#prefetch). `true` by default.
- `stale.keep`: how long an answer is kept after its TTL ends, to [answer with when upstream fails](#stale-answers). `1d` by default, up to `7d`, `0` for none.
- `stale.answer`: when a stale answer is given. `on_failure` by default: when upstream fails, or is slower than 1.8 seconds. `at_once`: right away, while upstream is asked in the background.
- `stale.ttl`: the TTL a [stale answer](#stale-answers) is told with. `30s` by default, whole seconds from `1s` to `5m`.

## Listeners

A listener is where servers listen: a set of entries under the top-level `listeners`, by a name of your choice. A resolver names it in its `listeners`, and so do the [web server](installation.md#the-web-report), in `web.listeners`, and [Home Assistant's device](home-assistant-integration.md), in `homeassistant.listeners`.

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

Each entry starts with its scheme, which says what it serves and its port by default:

| Scheme | What | Port |
|---|---|---|
| `dns://` | plain DNS, over UDP and TCP, for a resolver | 53 |
| `tls://` | [DNS over TLS](#encrypted-dns-for-the-clients), for a resolver | 853 |
| `quic://` | [DNS over QUIC](#encrypted-dns-for-the-clients), over UDP, for a resolver | 853 |
| `https://` | HTTPS: DNS over HTTPS at `/dns-query`, for a resolver, and the report, for the web server | 443 |
| `http://` | HTTP, for the web server's report | 8053 |
| `esphome://` | ESPHome's native API, for [Home Assistant's device](home-assistant-integration.md) | 6053 |

After the scheme, an entry is one of:

- a network, such as `dns://192.168.1.0/24`, which means each of the machine's addresses in that network;
- an address, such as `dns://192.168.1.2` or `dns://[fd00::2]:5353`;
- a host name, which means each of the machine's addresses it resolves to: it is looked up again every 10 seconds, as the machine's addresses are read again, and one that isn't found keeps the addresses it had;
- a port alone, such as `http://8053`, which means every address of the machine.

On a router, a port alone includes the router's public address. Give the clients' network there instead.

The listener's keys besides `listen`:

- **`tls`** is the certificate of its encrypted entries, `tls://`, `quic://` and `https://`, whichever server answers them: the name of one of [`certificates`](#the-certificate-it-shows). It is required with an encrypted entry, and only then.
- **`allow`** is the clients its servers answer there. A resolver's own `allow` replaces it for DNS, on all its listeners, as [`allow`](#allow) says. Without either, the resolver and the web server answer everyone that reaches them. An `allow` given empty, as `allow: ${ALLOWED}` of a variable that is empty, is an error rather than that default. The web server's clients outside the listener's `allow` get `403`.

The rules:

- **A listener has one resolver at most.** A server can name several listeners.
- **Every entry needs a server that serves it.** A `dns://`, `tls://` or `quic://` entry needs a resolver that uses the listener, an `http://` entry the web server, an `esphome://` entry Home Assistant's device, and an `https://` entry a resolver or the web server. A listener that no server uses is refused at start too.

### Sharing an HTTPS port

A resolver and the web server can share a listener. On its `https://` entries, `/dns-query` is the resolver's DNS over HTTPS, and every other path is the web server's: `https://dns.lan.example.com/dns-query` for the clients, and `https://dns.lan.example.com/` for the report.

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

Encrypted entries of several listeners can share one address and port, as `tls://192.168.1.2` of two, each listener with its resolver. A client is given the listener of the name it asks in its TLS handshake (its SNI), in this order:

1. the listener whose [`server_name`](#discovery-by-the-clients) is that name, in any case, with or without its final dot;
2. else the first listener, as written in the file, whose certificate is for that name;
3. else, of a client that asks no name, as Android's Private DNS set to automatic, which asks by address, or a name of no listener there, the first of them, as written in the file.

So one address can serve a resolver for the adults and another for the children, each with its own `allow`, `upstream` and records:

```yaml
listeners:
  lan:                         # first: the clients that ask no name, or another
    listen:
      - dns://192.168.1.2
      - tls://192.168.1.2
      - https://192.168.1.2
      - quic://192.168.1.2
    tls: lan
  kids:
    listen:
      - dns://192.168.1.2:5300 # plain DNS has no name a client asks: a port of its own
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

A client set to `kids.dns.local.example.com` gets the `kids` resolver; one set to `dns.lan.example.com`, or to the address alone, the `lan` one.

The rules, checked at start, of the entries that share a socket and of those that would once the machine had an address both are of, as a network that has none yet:

- **Only encrypted entries of one scheme share a port**: `tls://` with `tls://`, `quic://` with `quic://`, `https://` with `https://`. A `dns://` entry never does: plain DNS has no name a client asks. Entries share when they listen on the same address and port, however written: `tls://192.168.1.2` and `tls://192.168.1.2:853` are one. Entries that only overlap, as `tls://853`, every address, and `tls://192.168.1.2`, share the socket at the addresses both have, and each address only one has is that one's alone.
- **Each listener there has a resolver**, and a certificate.
- **Two listeners of one certificate, or of certificates both for a name, are told apart by `server_name`.** A name both would be shown for, as `dns.lan.example.com` in both, or `kids.lan.example.com` and the wildcard `*.lan.example.com`, goes to the first of them, so the later one needs a `server_name`, the name its clients ask: without it, the configuration is refused at load, and the error says to add it. The first needs none. A wildcard is for one label: `*.lan.example.com` is for `kids.lan.example.com`, not `a.kids.lan.example.com`, nor `lan.example.com`. Of a certificate from Let's Encrypt, the names are compared as written under `acme.names`.
- **No two listeners there have one `server_name`.**

So one certificate, for `dns.local.example.com` and `*.dns.local.example.com`, can serve both listeners:

```yaml
listeners:
  lan:                         # first: the clients that ask no name, or another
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

A client set to `kids.dns.local.example.com` gets `kids`; one set to `dns.local.example.com`, to another name of the certificate, as `other.dns.local.example.com`, or to the address alone, gets `lan`. Each listener keeps its own `allow`, resolver and web server, and each resolver's DDR tells its own listener's `server_name`. The report tells, of each shared socket, the clients each listener answers: of `kids` here, those that ask its name alone.

Over HTTPS, a request is the listener's of the name of the TLS handshake, whatever its `Host` header says: the certificate the client checked was that one's. On a shared `https://` entry, every path but `/dns-query` is the web server's of that listener, if it has one, and not found otherwise. Over a shared `tls://` entry, the [keys](#dynamic-updates) are those of the resolver of the listener the TLS handshake named, or of the first listener without a name it knows.

The report's `Listeners:` section ends each encrypted socket with the names that reach its listener there: `kids` with `as kids.dns.local.example.com`, and `lan` with `as dns.local.example.com, or no name`, as it also takes the clients that ask no name or a name no listener there has. In `/status.json`, they are `names` and `default`, of each socket under `listeners`. See [In the report](#in-the-report).

## Encrypted upstream servers

The resolver can ask an upstream server over an encrypted connection. The network in between, such as your ISP's, then can't read the names asked or change the answers.

- **`tls://host[:port]`** is DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)). The port is 853 unless you give another. Nothing goes after the host: a path is only for `https://`.
- **`https://host[:port]/path`** is DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)). The port is 443 unless you give another. The path is where the server answers, and you have to give it. For most servers it is `/dns-query`. A path other than `/dns-query` may be your account's, as `https://dns.nextdns.io/<id>`, so the report, `/status.json` and `/metrics` show it as `<hidden>`. Each query is a `POST` of `application/dns-message`, over HTTP/2 when the server supports it. Redirects aren't followed.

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
      - https://dns.quad9.net/dns-query   # found by bootstrap
      - tls://1.1.1.1                     # an address: no bootstrap for it
      - 192.168.1.1                       # the router, when neither answers
    bootstrap:
      - 9.9.9.9
```

The host is either an address or a host name. A host name is looked up through `bootstrap`, just as for a plain upstream.

### The certificate

The server's certificate is always checked as the system trusts certificates, for the host as you wrote it:

- For a host name, the certificate must be for that name. The connection also asks for that name (its SNI).
- For an address, the certificate must contain that address. The certificate of `1.1.1.1` does, but few others do.

There's no option to turn verification off. A server whose certificate doesn't verify is skipped, like one that is down, and counts in `ipv6ddns_resolver_upstream_failures_total`.

On Linux, ipv6ddns reads the system's certificate authorities from the usual places of each distribution. To use others instead, for a server whose certificate comes from your own authority, set the environment variable `SSL_CERT_FILE` (a file of PEM certificates) or `SSL_CERT_DIR` (directories of them). On macOS and Windows, the system checks the certificate.

The packages depend on `ca-certificates`, and the Docker image has Alpine's, in its one file, `/etc/ssl/certs/ca-certificates.crt`. On a machine with no certificate authorities at all, ipv6ddns says so once in the log, and every server of HTTPS and of DNS over TLS fails its check.

### Connections

Connections are kept and reused:

- **DNS over TLS:** a connection carries one query at a time, and stays open for the next query for 30 seconds. Queries made at the same time each get their own connection, and each connection closes after 30 seconds without a query. If the server closed a connection in the meantime, the resolver opens a new one and asks the query again on it.
- **DNS over HTTPS:** there is one client, and HTTP/2 shares its connections among concurrent queries. Each connection closes after 30 seconds without a query. The client connects only to the addresses `bootstrap` found, or to the address you gave. It doesn't use a proxy from the environment.

Encrypted queries are padded to a multiple of 128 bytes, as [RFC 8467](https://www.rfc-editor.org/rfc/rfc8467) recommends, so their size says less about the name asked.

Everything else works as for any upstream: each server gets 2 seconds, then the next one is asked, and the client gets `SERVFAIL` when none answers. The status and the metrics name an encrypted upstream as you wrote it.

## Encrypted DNS for the clients

The resolver can also answer the clients over an encrypted connection, so that nobody on the LAN, such as another device on the Wi-Fi, can read the names asked or change the answers. Phones, computers and browsers can be set to use it, as [below](#setting-up-the-clients).

Each transport is an entry of a [listener](#listeners) with its scheme, and has its own default port:

- **`tls://`** is DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)), TCP port 853.
- **`https://`** is DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), TCP port 443, at the path `/dns-query`, by `GET` and by `POST`, over HTTP/1.1 and HTTP/2.
- **`quic://`** is DNS over QUIC ([RFC 9250](https://www.rfc-editor.org/rfc/rfc9250)), UDP port 853.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24    # plain DNS, port 53
      - tls://192.168.1.0/24    # DNS over TLS, port 853
      - https://192.168.1.0/24  # DNS over HTTPS, port 443
      - quic://192.168.1.0/24   # DNS over QUIC, port 853
    tls: home                   # the certificate, of certificates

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

Everything else is the same on every transport: the same answers, the same [`allow`](#allow), the same counts in the status and the metrics. The status lists each encrypted address with its scheme, as `tls://192.168.1.2:853`.

### The certificate it shows

The encrypted transports show a certificate of the top-level `certificates`, which their listener's `tls` names. Each certificate has a name of your choice, and either `certificate` and `key`, the files of the certificate with its chain, and of its private key, in PEM, relative to the configuration's folder unless absolute, or [`acme`](#a-certificate-from-lets-encrypt). Let's Encrypt names the files `fullchain.pem` and `privkey.pem`. ipv6ddns doesn't start if they don't read as a pair.

Several servers can show one certificate: resolvers, and the web server's [HTTPS](installation.md#over-https), their listeners each with the same `tls`. It is read once, and with `acme` got and renewed once, for all of them, so give it every name the clients use. Two certificates can't share a file, and a certificate that no server shows stops the start, so a mistyped name doesn't go unnoticed.

Clients check the certificate. Most of them only accept one that a public authority signed, for the name they were told to use. So pick a name in a domain you own, such as `dns.lan.example.com`, and give it this machine's address, as the record `dns A 192.168.1.2` above: the clients look this name up, and the certificate is for it. Then either let ipv6ddns get the certificate, as [below](#a-certificate-from-lets-encrypt), or get it yourself: with certbot, acme.sh, or the Home Assistant app of Let's Encrypt, by the DNS challenge, which works for a name that the internet can't reach. When a renewal writes new files, the resolver takes them within seconds, without a restart.

A name in `home.arpa`, or a certificate you signed yourself, only works with clients you can give your own authority to, such as `dig` and `kdig` on Linux.

The report has a `Certificates:` section: each certificate, its names, and until when, in amber two weeks before it expires, and in red once it has. If a renewed file doesn't read, the servers keep showing the certificate they had, and the report and the log say why. `/status.json` has them as `certificates`, each with its `names`, `not_after`, `expires_in_seconds`, the `error`, whether it is got by `acme`, and, of one that is, the `next_attempt_in_seconds`.

### A certificate from Let's Encrypt

With `acme`, ipv6ddns gets the certificate itself, from Let's Encrypt, and renews it. It proves the name is yours by the DNS challenge: it writes a TXT record, `_acme-challenge.dns.lan.example.com`, at the DNS provider of your public domain, which Let's Encrypt reads, and removes it after. The name needs no address on the internet.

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

- **`names`** are the names the certificate is for, relative to the zone of `zone`, as a task's names are. A wildcard, as `*.lan`, is one too.
- **`zone`** is the zone of your public domain, one of `zones`, which writes the challenge's record. Its provider must be one that writes TXT records, as the [providers reference](reference/providers.md) marks them. A DuckDNS name has one TXT record, so its certificate can only be for that name.
- **`email`** is an address Let's Encrypt may write to about the account. It no longer sends mail about certificates that end. Optional.
- **`directory`** is the authority, Let's Encrypt by default. Its staging directory, `https://acme-staging-v02.api.letsencrypt.org/directory`, has no limits but signs certificates that no client trusts: use it to try the setup. Once it works, write the real one: at the next start, the staging certificate is replaced.
- **`root`** is the certificate, in PEM, of an authority of your own that signs its directory's certificate. Without it, the directory's certificate is checked as the system trusts certificates.

The certificate and its key go to the certificate's `certificate` and `key`, by default `tls/<name>/fullchain.pem` and `privkey.pem` in the [state folder](configuration.md#state), as `tls/home/`, with the account's key, `acme-account.key`, beside them. The account is that key's at whichever `directory` is written, with the address of `email`, so changing either keeps the key. Keep that folder across restarts and updates: a certificate is got again only when it's due.

- **At the first start** there is no certificate yet. The resolver answers plain DNS at once, and refuses the encrypted connections for the minute or so it takes. The report says `home: for dns.lan.example.com; none yet: it is being got`.
- **Renewal** comes once two thirds of the certificate's lifetime have passed, 30 days before the end of one of 90 days, without a restart.
- **A failed attempt** is tried again an hour later. The report and the log say why, and the resolver keeps showing the certificate it has meanwhile.
- **A name added to `names`** is asked for at the next start: a certificate that isn't for every name is got again then, and not at its renewal. One with a name more than `names` is kept until it's due.
- **Another `directory`** is asked at the next start too: the directory each certificate was got from is written beside it, `fullchain.pem.directory`, and one of another directory, or without that file, is got again.
- **The challenges are removed** whatever ends an attempt: success, an error, even one after some of them were written, or a stop. They are kept in a file beside the certificate while they may be at the zone, so a start after ipv6ddns was killed in the middle removes them too.
- **Each challenge value is added to the TXT records the name has**, and removed alone: what else writes the name at the provider keeps its values, and the certificate its own. Duck DNS can't read its records, so there the name gets the certificate's values alone.

### Setting up the clients

| Client | Transport | Where |
|---|---|---|
| Android 9 and later | TLS | *Settings → Network → Private DNS*: the name, `dns.lan.example.com` |
| iPhone, iPad and Mac | TLS or HTTPS | A configuration profile of DNS settings, with the name or the URL |
| Windows 11 | HTTPS | *Settings → Network → DNS server assignment*: the address, with DNS over HTTPS on and the template `https://dns.lan.example.com/dns-query` |
| Firefox and Chrome | HTTPS | Their secure DNS setting, with a custom provider: `https://dns.lan.example.com/dns-query` |
| Linux with systemd-resolved | TLS | `DNS=192.168.1.2#dns.lan.example.com` and `DNSOverTLS=yes` |
| AdGuard's apps, dnsproxy | QUIC | `quic://dns.lan.example.com` |

A client that uses the name finds it through the DNS it has already, before it uses the resolver, so the name needs a record wherever that DNS looks: in the resolver's zone, when the clients already use it, or at your DNS provider, which every DNS finds. ipv6ddns can keep that record itself, with a task of a [static source](sources.md#types):

<!-- part -->
```yaml
# Added to the configuration above: the resolver's name, of its address, at the provider.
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

At a provider, the name is public, with a private address. Nothing on the internet reaches that address, but some routers' DNS refuse a public name of one, against DNS rebinding: OpenWrt's dnsmasq with `rebind_protection`, pfSense's and OPNsense's resolver with its private address filter. On such a network, allow the name there, as `rebind_domain` of OpenWrt or the domain overrides of pfSense, or keep the record in the router's own DNS instead.

### Discovery by the clients

A client set to use the resolver's plain address can find its encrypted transports by itself, by Discovery of Designated Resolvers ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462)): it asks the `SVCB` records of `_dns.resolver.arpa`, and the resolver answers them itself, with authority, and never asks upstream. Each record is one encrypted entry the client's [`allow`](#allow) admits: its listener's `server_name`, or else the first name of its certificate that is no wildcard, which the client checks, the protocol (`dot`, `h2` with the path `/dns-query{?dns}`, or `doq`), the port when it isn't the default, and the addresses it listens on: of an entry on all addresses, as `tls://853`, the one the client asked, and never a link-local one, which would need its interface. An entry whose certificate has only wildcard names, and no `server_name`, isn't told. The name is read from the certificate at each answer, so a renewal for another name is told at once.

A listener's **`server_name`** is the name its clients use, as `kids.dns.local.example.com` of a certificate for `*.dns.local.example.com`: it must be a name of its certificate, which is checked at start. A renewed certificate that is no longer for it is logged once, and the certificate's own name is told instead. On a port that [several listeners share](#several-listeners-on-one-port), each resolver tells its own listener's name: a client of each finds its own. Other types at `_dns.resolver.arpa` have no data, and other names under `resolver.arpa` don't exist. A resolver without encrypted entries forwards these names as any other.

Windows 11 and Apple's systems ask it. The limit is the certificate: verified discovery (RFC 9462, section 4.2), the only one most clients accept, needs the certificate to hold the IP address of the plain resolver the client asked, and a public authority doesn't sign a private address such as `192.168.1.2`. On a LAN, that leaves opportunistic discovery (section 4.3), which a client may use when the encrypted resolver has the same private address as the plain one, without checking the certificate's name, and which few clients do. For the rest, have the network tell the name, as [below](#discovery-by-the-network), or set it in the client, as above.

### Discovery by the network

The network can tell its clients the encrypted resolver, with its name, by Discovery of Network-designated Resolvers, DNR ([RFC 9463](https://www.rfc-editor.org/rfc/rfc9463)): in DHCPv4's option 162, DHCPv6's option 144, and the option 144 of IPv6's router advertisements. ipv6ddns can send the router advertisements itself, beside your router's: see [Announced by ipv6ddns](#announced-by-ipv6ddns). The DHCP options are your DHCP server's, and the resolver answers the clients they send, as any other.

The client is given the name to check, and checks the certificate for that name alone. So, unlike [DDR](#discovery-by-the-clients), a certificate from Let's Encrypt for `dns.lan.example.com` is enough, at a private address. macOS asks for the DHCPv4 option, and then uses DNS over TLS. A DHCP server sends the option to the clients that ask for it, so the others see no change.

Each option holds one or more instances, each of them:

| What | | In the example |
|---|---|---|
| The priority | Lower first: a client that can't use one tries the next | `1` |
| The name | What the client checks the certificate for: the listener's [`server_name`](#discovery-by-the-clients), or a name of its certificate | `dns.lan.example.com` |
| The addresses | The resolver's, of the option's family | `192.168.1.2` |
| `alpn` | The transports: `dot` for TLS, `h2` for HTTPS, `doq` for QUIC. One instance can tell several, and the client picks one it speaks | `dot,h2` |
| `port` | Only for a port other than the transport's default | |
| `dohpath` | With `h2`, always `/dns-query{?dns}` | `/dns-query{?dns}` |

A DHCP server that takes an option by its code and its bytes, as RouterOS does, is given the instance as they go, each number in hexadecimal:

```text
003c                                     the instance's length, 60 bytes
0001                                     the priority, 1
15 03 dns 03 lan 07 example 03 com 00    the name, 21 bytes, as in a DNS message
04 c0a80102                              4 bytes of addresses: 192.168.1.2
0001 0007 03 dot 02 h2                   alpn, 7 bytes
0007 0010 /dns-query{?dns}               dohpath, 16 bytes
```

On RouterOS, where `dhcp-option` is the network's whole list, so write its other options before `dnr`, if it has any:

```text
/ip dhcp-server option add name=dnr code=162 value=0x003c00011503646e73036c616e076578616d706c6503636f6d0004c0a801020001000703646f74026832000700102f646e732d71756572797b3f646e737d
/ip dhcp-server network set [find address="192.168.1.0/24"] dhcp-option=dnr
```

For IPv6, the router advertises it. radvd does, after its version 2.21, in the LAN's `interface` block:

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

A listener with `announce` has ipv6ddns tell its encrypted entries in router advertisements of its own, so the router needs no setting for it:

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

Each instance is made of what the listener serves now:

| What | Told |
|---|---|
| The interfaces | Each one discovery runs on where an encrypted entry has an IPv6 address: with an entry on every address, as `tls://853`, each one with an address of a network |
| The addresses | The listener's own on that interface: its ULA if it has one, as a provider's prefix can change and a ULA can't, else its global one. Never a temporary or link-local one. When they change, the new ones are told, and the old withdrawn |
| The name | The listener's `server_name`, if its certificate is for it, else the certificate's first name that is no wildcard: the same as [DDR](#discovery-by-the-clients) tells. Nothing is told before there is a certificate |
| `alpn` | The transports at their usual ports in one instance at priority 1, as `h2,dot,doq`; each one at another port in an instance of its own after it, with its `port` |
| `dohpath` | `/dns-query{?dns}`, with `h2` |

Write the interfaces or the addresses when they are not the listener's own, as an address several machines share:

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

Its advertisements are of no router: their router lifetime is 0, they hold no network, and they leave alone what the clients have of the network's routers. Their flags of DHCPv6, M and O, are those your router advertised last on the interface: a client takes them from the last advertisement it heard, as Linux and NetworkManager do, so an advertisement without them would turn off its DHCPv6 on a network that uses it. The first one on an interface waits up to 4 seconds for your router's, which the discovery asks for as it starts; on a network whose routers say nothing, it has none. Each is sent from the interface's link-local address, three at first 16 seconds apart, then every one to three minutes. A client that comes to the network asks the routers for theirs, and is answered within seconds. A client uses the resolver for 10 minutes after the last advertisement. When ipv6ddns stops, or the listener no longer serves an entry, a last advertisement withdraws it. They need a raw socket: ipv6ddns has one with the capability `CAP_NET_RAW`, on Linux and macOS.

The [report](installation.md#the-web-report) lists what each interface is told, how many advertisements were sent, and how many clients asked; `/status.json` has the same under `announced`.

Two things decide whether clients take it:

- **The switch.** A switch with RA guard, as on a port that is no router's, drops the advertisements of anything but the routers it knows. Allow them from this machine's port, or have the router advertise the resolver instead.
- **The client.** Of the clients in use, systemd-networkd, since version 257, reads DNR in router advertisements, by `UseDNR=` under `[IPv6AcceptRA]` (by default, as `UseDNS=`), and passes the resolver to systemd-resolved, which asks it over TLS and checks the certificate for the name told. Windows 11 takes DNR from DHCPv4 alone. Apple and Android have said nothing of it.

### Ports

Port 443 is often taken already, by a reverse proxy or a web interface. Give DNS over HTTPS another port, as `https://192.168.1.2:8443`, or another address, and write that port in the clients' URL. DNS over TLS and DNS over QUIC can share port 853, one over TCP and the other over UDP.

ipv6ddns's own web server can share port 443 with DNS over HTTPS, on one [listener](#sharing-an-https-port).

## A zone

A zone of `zones` with the provider `resolver` is a zone that the resolvers answer. Its keys:

- **`zone`** is the zone's name.
- **`resolvers`** are the resolvers that answer it, by name. Without it, every resolver does.
- **`records`** are records for the zone's other names, the ones no task publishes. Write each name relative to the zone, or in full within it, such as `printer.lan.example.com.`.
- **`ttl`** is the TTL of a name's addresses, and of the zone's records that don't give their own. It is `1m` by default. An answer never outlasts its addresses: when one of them expires sooner than `ttl`, the answer has the time it has left, so clients drop it when the resolver does.

The names in the zone come from the tasks' `names`, as for any provider: `nas` is `nas.lan.example.com`, `@` is `lan.example.com` itself, and `"*.nas"` is a wildcard.

A change is answered at once, and nothing can fail, so a zone of the resolvers has no `debounce` and no `retry`: either is an error there.

A zone with no task still serves its records.

One zone can be answered by several resolvers, as two that differ in their upstream servers or their allow: a resolver for the whole network, and one for the children's devices with a filtering upstream. Without `resolvers`, every resolver answers a zone; to say which, list them:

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

Both resolvers then answer the same zone: its records, the tasks' names with their current addresses, its wildcards and the reverse names of those addresses. The zone is held once, so a change of an address, or a dynamic update that changes it, is answered by both at once. Neither asks its upstream servers a name the zone has. A key of [dynamic updates](#dynamic-updates) still belongs to one resolver, which takes its updates, and what it changes is seen by every resolver of the zone.

Two resolvers can each have a zone with the same name, as two of `zones`, each with its own `resolvers`. The same name then has a different answer on each network, which is called a split horizon. For example, `nas.lan.example.com` can have the LAN's addresses on one resolver and the VPN's on the other.

## Choosing a domain

A zone needs a name. Pick one of these:

| Zone | Use it when | Why |
|---|---|---|
| A subdomain of a domain you own, such as `lan.example.com` | You own a domain | The name is yours alone, so it never clashes with anything on the internet. You can get real TLS certificates for your local services, with a DNS challenge. The same name can also be published outside, since ipv6ddns keeps records at DNS providers too |
| `home.arpa` | You don't own a domain | It is reserved for home networks by [RFC 8375](https://www.rfc-editor.org/rfc/rfc8375), and will never exist on the internet. No certificate authority issues certificates for it |
| `internal` | You don't own a domain, and want something shorter | ICANN reserved it for private use in 2024. The same limits as `home.arpa` |

The examples in this documentation use `lan.example.com`. Replace `example.com` with your own domain, or write `home.arpa` wherever you see it.

Don't use these:

- **`.local`** is reserved for mDNS by [RFC 6762](https://www.rfc-editor.org/rfc/rfc6762). macOS, Linux and Windows send `.local` lookups to the multicast group, not to a DNS server. A `.local` zone gives slow or failing lookups, and clashes with the names devices announce by mDNS.
- **Endings nobody reserved**, such as `.lan`, `.home` or `.corp`. Lookups for them can leak to the internet's root servers, clients that validate DNSSEC reject them, and nothing guarantees they stay unused.
- **A domain that belongs to someone else.** Your names would hide theirs on your network.

Two things to know with a domain of your own:

- **DNSSEC.** If your public domain is signed, a client that validates DNSSEC itself rejects the local answers under it: see [security](#security). Most devices don't validate; they trust their DNS server. If yours do, use `home.arpa`.
- **Certificates and privacy.** Every certificate is listed in public logs, with its names. A wildcard certificate, `*.lan.example.com`, keeps the names of your machines out of them.

## Records

Write each record as a line of a zone file: a name, an optional TTL, an optional class `IN`, a type, and its data.

These are a zone of the resolver's alone. A zone at a provider has none: a name with fixed addresses there is a task's, of a [static source](sources.md#a-name-with-fixed-addresses), which can give the same name to a zone of the resolver too.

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

Any type works, with two exceptions: an SOA, which the resolver makes itself, and the types that belong to a message rather than a name, such as OPT.

## Dynamic updates

Other machines can change some records through the resolver, with RFC 2136 dynamic updates signed with a TSIG key. ipv6ddns writes each change where it belongs: at a zone's provider, to a source, or to discovery. Each key may change only what its permissions say.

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

Here, certbot on the NAS can get a certificate for `nas.lan.example.com`, through the resolver, without holding the Cloudflare token.

`tsig-keygen -a hmac-sha256 nas` makes a key. The secret is the base64 after `secret`. The keys are in the [reference](reference/configuration.md#updates).

### Permissions

Each permission is of one kind:

| Kind | What the key may change | Who sends it |
|---|---|---|
| `challenges` | The TXT records of the DNS challenge, `_acme-challenge` of each name, written at the provider of the public zone | certbot, lego or acme.sh on another machine, to get a certificate: see [certificates for other machines](guides/certificates-for-other-machines.md) |
| `addresses` | The A and AAAA records of one name, which become the addresses of a push [source](sources.md#a-keys-updates) | A host that updates its own address with `nsupdate`, or a router's RFC 2136 client |
| `names` | The names of the hosts of a zone, one label below it and no wildcard, with their addresses, which go to the hosts discovery found | A DHCP server's dynamic DNS, as Kea's or ISC dhcpd's: see [names from your DHCP server](guides/dhcp-server-names.md) |

- **A key can hold several permissions.** An update goes to the first that holds all of it, so one message can't change records of two.
- **A name can be changed by one key alone.** Two keys that could change the same name, or a challenge of a name of one of ipv6ddns's own [certificates](#a-certificate-from-lets-encrypt), are an error at start.
- **Names are relative to the zone**, as everywhere else: `nas.lan` of the zone `example.com` is `nas.lan.example.com`.

### Where updates may come from

A key is used only from its `allow`. A key without one uses the `allow` of `updates`, and without that, the clients the resolver answers: its own `allow`, or else its listener's, or else everyone that reaches it. Each replaces the one above it, wider or narrower, as [`allow`](#allow) says. So a key for a machine on the internet can be let in from its network alone:

<!-- part -->
```yaml
# Added to the configuration above: a key for a VPS, used from its provider's network alone.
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

The resolver's own `allow` still decides who it answers queries for. A resolver listening on the VPS's public address needs one, or it is an open resolver.

### How the clients find the zone

Before an update, certbot and nsupdate look for the zone of the name, with SOA queries signed with the key. The resolver answers those with authority, for the names of the key's permissions and the names between them and the zone: the zone's SOA at the zone, and no data, with the SOA, below it. A signed query of another type is answered with authority only of a name the key may change; of the names between, it is answered as any other, since they are the world's. The same query unsigned, or signed with another key, is answered as any other, so nothing changes for the rest of the network.

### The answers

| Answer | When |
|---|---|
| `NOERROR` | The update is applied, or it changed nothing |
| `NOTAUTH`, with a TSIG error | The key is unknown, or of another algorithm (`BADKEY`); the signature is wrong (`BADSIG`); or the clocks are more than 5 minutes apart (`BADTIME`) |
| `REFUSED` | Unsigned; from outside the key's `allow`; of a zone of none of its permissions; of a record outside them; or, of `challenges`, past 60 updates and signed TXT queries a minute of the key |
| `NOTZONE` | A record of a name outside the update's zone |
| `FORMERR` | A message RFC 2136 doesn't allow |
| `YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET` | A prerequisite that doesn't hold, as RFC 4703's conflict checks ask them |
| `SERVFAIL` | Where the change goes failed, such as the provider: nothing was changed |

- **Updates come over plain DNS, UDP or TCP, and DNS over TLS.** Over DNS over HTTPS or over QUIC, signatures aren't checked, so an update, or a signed query, is refused there.
- **The TTLs of the records sent are not published.** What ipv6ddns writes has its own: the zone's, for instance. For a `names` permission, the TTL sets how long the name lasts: three times it, a minute at the least (see [how names are kept](guides/dhcp-server-names.md#how-names-are-kept)).
- **Every update is logged**, with what it changed or why it was refused, and `/status.json` has each key's counts and its last update.

## How a query is answered

The resolver goes through these steps in order, and the first one that applies gives the answer:

1. **A message signed with a key** of [dynamic updates](#dynamic-updates) is an update, or a query answered with authority about the key's names. Any other name it asks goes on to the steps below.
1. **A client outside `allow`** gets `REFUSED`. Nothing is asked upstream.
1. **`_dns.resolver.arpa`**, and any name under `resolver.arpa`, of a resolver with encrypted entries, is answered by the resolver itself: see [discovery by the clients](#discovery-by-the-clients).
2. **A name in the resolver's own `records`** is answered from them.
3. **A name in a zone** is answered when a task publishes it or a record has it. The answer is the task's current addresses, as A and AAAA, or the records of the type asked. Answers from a zone are authoritative (`AA`).
4. **The reverse of an address** is answered with the names from steps 2 and 3 that have that address, if any. This is a `PTR` query for a name under `in-addr.arpa` or `ip6.arpa`. See [reverse names](#reverse-names).
5. **A name of a blocklist** of the resolver's `block`, but of its `allow`, is answered as blocked: see [blocking](#blocking).
6. **Anything else** is answered from [the cache](#the-cache) if it's there, and otherwise forwarded: to the servers of the deepest domain of [`forward`](#forwarding-a-domain) that holds it, or to the upstream servers. That covers both a name outside every zone and a name inside a zone that the zone doesn't have.

### Names in a zone

- **Which zone:** a name belongs to the deepest zone that holds it. `printer.lab.lan.example.com` belongs to `lab.lan.example.com` rather than `lan.example.com`, while `printer.lan.example.com` belongs to `lan.example.com`.
- **No data:** the answer is "no data" when the name has nothing of the type asked, or when it is a task's name that has no address yet, or no longer has one. "No data" is `NOERROR` with an empty answer and an SOA of the zone, which the resolver makes. The SOA tells the client to remember that answer for 10 seconds, so a host that shows up has its name a moment later.
- **Wildcards:** a wildcard such as `*.dev` answers any name under `dev` that has nothing of its own and no name under it, provided no name in between has something. It answers `a.dev` and `a.b.dev`, but it doesn't answer `a.b.dev` when `b.dev`, or a name under `b.dev`, has records. The answer carries the name the client asked.
- **A name the zone doesn't have** isn't answered `NXDOMAIN`. It gets whatever the upstream servers answer, because a zone can be part of a domain that exists elsewhere, such as `lan.example.com` inside a public `example.com`.

### Forwarded queries

- The upstream servers are asked in order, and each is given 2 seconds.
- Over plain DNS, the query is asked again over TCP when the UDP answer doesn't fit.
- EDNS is the resolver's own on each side, and never passed through. When the client's query has EDNS, the query sent upstream has the resolver's: its size, 1232 bytes, the client's DO bit, and padding when the server is encrypted. Nothing else of the client's goes upstream: no cookie and no client subnet.
- The first answer, whatever its code, is relayed, with the client's id. When the client's query has EDNS, the answer has the resolver's, as a local answer has. Of what the upstream server sent with its own, only an Extended DNS Error ([RFC 8914](https://www.rfc-editor.org/rfc/rfc8914)) is carried over.
- An answer with an extended code, such as `BADVERS` or `BADCOOKIE`, is about the resolver's own query and not the client's. That server counts as failed, and the next one is asked.
- If no server answers, the client gets `SERVFAIL`.

### CNAMEs

The resolver follows CNAMEs among the local names: the tasks' names, the zones' records, and the resolver's own records. It follows up to 8 of them, and every step is in the answer.

A target that isn't local is asked upstream, or taken from the cache, and its answer is appended. The resolver does this because the clients' stub resolvers don't follow CNAMEs themselves.

A query of type CNAME gets the CNAME alone.

### Answers too big for UDP

A client's UDP size is 512 bytes, or what its EDNS says, up to 1232 bytes: the resolver sends no more over UDP, as a longer answer may be cut in pieces on its way. An answer bigger than that has `TC` set, and the client asks again over TCP.

A query with an EDNS version other than 0 gets `BADVERS`, as [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891) asks.

## Reverse names

A reverse query gives the name of the host at an address. `dig -x 192.168.1.20` sends one: a `PTR` query for `20.1.168.192.in-addr.arpa`. For an IPv6 address, the name is under `ip6.arpa`.

The resolver answers with every name it answers with that address:

- **The tasks' names** in its zones that have the address now. When discovery gives a name a new address, the reverse of the old address stops answering, and the reverse of the new one starts, at once.
- **The names of `A` and `AAAA` records** that give the address, in its zones and in its own `records`.

About the answer:

- The names come sorted, each one once, and the answer is authoritative (`AA`).
- Its TTL is the zone's `ttl`, or the record's own when the record has one. When the names' TTLs differ, the shortest is used.
- A wildcard isn't a host, so it has no reverse.
- If you wrote a `PTR` record in `records` for the reverse name itself, that record is answered like any other record, in place of these names.

### Private networks

When the resolver has no name for an address in a private network, it answers the reverse query itself with "no such name", `NXDOMAIN`, as [RFC 6303](https://www.rfc-editor.org/rfc/rfc6303) asks. The question then doesn't leave the network for servers that know nothing about it, and the client gets its answer at once.

A name above an address that has a name gets "no data" instead, as `1.168.192.in-addr.arpa` does when `192.168.1.20` has a name. `NXDOMAIN` there would tell the client that nothing exists below it.

These are the networks that belong to no one on the internet:

| | IPv4 | IPv6 |
|---|---|---|
| Private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | `fd00::/8`, the unique local addresses |
| Shared by carriers, [RFC 7793](https://www.rfc-editor.org/rfc/rfc7793) | `100.64.0.0/10` | |
| Link-local | `169.254.0.0/16` | `fe80::/10` |
| This host, the loopback | `0.0.0.0/8`, `127.0.0.0/8` | `::`, `::1` |
| The documentation's | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | `2001:db8::/32` |
| Broadcast | `255.255.255.255` | |

Each one is a zone of its own, such as `168.192.in-addr.arpa`. Its apex has the SOA and NS records that RFC 6303 gives it. A reverse name that the resolver does have a host name for gets "no data" when it is asked for a type other than `PTR`.

This holds whatever the upstream servers are, including a router on the network.

#### Asking a local server anyway

A local server may know more of these names than the resolver does. A router knows its DHCP clients, and another server may answer the reverse names of another VLAN. To ask such a server, against RFC 6303, set `private_reverse: forward`:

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

Every private reverse query the resolver has no name for then goes upstream, like any other name it doesn't know. The resolver still answers the names it has itself.

Only turn this on when the upstream servers are on your network. A public server knows none of these names, so the questions would leave the network for nothing.

To ask a local server the reverse names of one network alone, and answer the rest of them here, [forward](#forwarding-a-domain) that network's reverse zone to it instead.

### Other addresses

A reverse query for any other address is forwarded, like any other name.

A resolver only gives the reverse of names it answers itself. With a split horizon, each of the two resolvers gives the name of an address as its own zone has it.

## Forwarding a domain

A local DNS server may know the names of a domain that the resolver doesn't: MAAS, which names its machines in `lan.example.com`, or a DHCP server, which names its clients and their addresses. `forward` asks such a server about its domain, and the upstream servers about the rest:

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

- **The resolver's own names come first.** The names of its zones, their records, its own `records`, and the reverse names it answers are answered as always. A name of a zone that the zone doesn't have goes to the domain's servers. So with a zone `lan.example.com` of its own, the resolver answers the names its tasks publish, and MAAS the rest of the zone's.
- **The name asked is what's routed,** and the target of a local CNAME: a local CNAME to a name of a domain forwarded goes to the domain's servers. A CNAME in an upstream server's answer isn't asked again: when the upstream servers answer `www.example.com` with a CNAME to `nas.lan.example.com`, their answer of it is the client's, and the domain's servers aren't asked.
- **The deepest domain wins.** A name under two domains of `forward` goes to the deeper one's servers: with `example.com` and `lan.example.com`, `nas.lan.example.com` goes to the second.
- **Only the domain's servers are asked,** in order, with 2 seconds each, as the upstream servers are. When none answers, the client gets `SERVFAIL`; the upstream servers aren't asked in their place, since they don't know the domain's names.
- **`upstream` takes what the resolver's `upstream` takes:** an address with a port or not, `tls://` and `https://`, and a host name, which the resolver's `bootstrap` looks up.
- **A reverse zone under a [private network's](#private-networks)** is asked of its servers, not answered as no such name: the rest of the private network's names still are. `private_reverse: forward` isn't needed for it.
- **Blocking still applies.** A name of a domain forwarded that a list of the resolver's [`block`](#blocking) has is answered as blocked, and isn't asked of the domain's servers. To keep a domain's names from being blocked, put it in the block's `allow`.
- **The answers are kept in [the cache](#the-cache),** as the upstream servers' are, and counted as `forwarded` and `cached`.

The [web report](installation.md#the-web-report) has a `Forward:` line for each domain, with its servers and how many queries each didn't answer, in amber when any. `/status.json` has each resolver's `forward`, each with its `domain` and its `upstream`: each server with its `server`, its `failures`, and the `addresses` found of one given by host name. `/metrics` has `ipv6ddns_resolver_forward_failures_total`, by `domain` and `upstream`.

## The cache

The resolver keeps the upstream servers' answers, up to `cache.size` of them, `10000` by default. When a name is asked again while its answer is still valid, the resolver answers from the cache without asking upstream. With `size: 0`, it keeps nothing and asks every time.

How long an answer is kept:

- **An answer with records** is kept for the shortest of their TTLs, and a day at most.
- **"No such name" (`NXDOMAIN`) or "no data"** is kept as [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) says: for the TTL of the SOA that comes with it or that SOA's minimum, whichever is lower, and an hour at most.
- **Never kept:**
  - a failure, such as `SERVFAIL` or `REFUSED`;
  - a truncated answer;
  - a "no data" answer without an SOA, which gives no time to keep it for;
  - an answer whose time is 0.

What a client gets from the cache:

- The answer has the client's id, the name as the client spelled it, and the resolver's EDNS when the client's query has EDNS, as any answer has.
- Its TTLs are reduced by the seconds the answer was kept, so clients don't keep it longer than the upstream server said.
- An answer is dropped when its time is up, so a TTL served is always at least 1.
- An answer too big for the client's UDP size is truncated, like any answer.

The same name and type asked with the DO or CD bit, or without the RD bit, is a different answer, and is kept separately. When the cache is full, a [stale answer](#stale-answers) is dropped first, the one whose TTL ended longest ago. With none, the answer that was asked for longest ago is dropped to make room.

### Prefetch

Without prefetch, the first client to ask a name after its TTL ends waits for upstream: 30 to 70 ms for a name with a short TTL, such as `archlinux.org` with 60 seconds. With `prefetch: true`, the default, a name asked in the last tenth of its TTL is answered from the cache at once, and asked upstream again in the background. Its fresh answer replaces the old one. A name that is asked often never leaves the cache, and no client waits for it.

- Only an answer whose TTL is 10 seconds or more is prefetched. For a shorter one, the asking would take most of it.
- A name is asked again once at a time, however many clients ask for it meanwhile.
- At most 64 names are asked again at once, per resolver. Past that, a name is answered from the cache without being asked again, and the next client that asks for it in its last tenth tries again. A burst of queries can't flood upstream.
- If upstream fails, the answer kept stays until its TTL ends.

Prefetch respects TTLs: no client gets an answer older than its owner allows. It only asks upstream a little earlier, so names that are used are asked slightly more often.

### Stale answers

When a name's TTL ends, its answer with records is kept for another `stale.keep`, a day by default, as [RFC 8767](https://www.rfc-editor.org/rfc/rfc8767) describes. It is then used in either of two ways:

- **`answer: on_failure`**, the default: the name is asked upstream as usual. The stale answer is given only when upstream fails: when no server answers, or when they answer `SERVFAIL` or `REFUSED`. It is also given when upstream takes longer than 1.8 seconds, the client timer RFC 8767 recommends. Upstream's answer is still kept in the cache when it comes. With a working upstream, clients never see a stale answer. When upstream is down, names that were asked within the day keep working.
- **`answer: at_once`**, as Unbound's `serve-expired` or AdGuard's optimistic cache: the stale answer is given right away, and the name is asked upstream in the background, once at a time. No client waits after a TTL ends. The cost is that the first client after the TTL ends gets the old answer. For names whose owners set short TTLs, so that a change reaches clients quickly, such as a failover, that client gets one out-of-date answer, for up to 30 seconds.

A stale answer has a TTL of 30 seconds, as RFC 8767 recommends, so clients ask again soon; `stale.ttl` sets another, from 1s to 5m. It is the longest a client may use an answer that went out of date: with `answer: at_once`, a lower one, as `ttl: 5s`, shortens that at the cost of clients asking again more often. Stale answers count toward `cache.size`, and are dropped first when the cache is full. An answer is dropped once `stale.keep` has passed since its TTL ended. With `keep: 0`, nothing is kept after its TTL.

"No such name" and "no data" are never kept stale, nor is a CNAME that leads to either. RFC 8767 allows it, but a name that has just been created would then be hidden while upstream is down. Without a stale answer, the client gets `SERVFAIL` and asks again.

A stale answer ends as soon as upstream answers the name, even with an answer that can't be kept, such as "no such name" without an SOA or records of TTL 0. Only a failure, or no answer at all, leaves it kept.

Only upstream answers are cached, so local names, a resolver's own records, and blocked names are never stale: they're answered from memory as they are now.


Local names are never cached. A task's name, a record or a reverse name comes from memory, and follows discovery at once. For a local CNAME to an outside name, the CNAME is always current, and its target's answer comes from the cache like any forwarded answer.

Each resolver has its own cache. The cache is in memory, and is empty at the start.

The cache adds no validation. Upstream answers are trusted as they arrive, as they were before the cache existed.

## Blocking

A resolver can answer the names of ads, trackers or malware as blocked, from lists that others keep, such as [hagezi's](https://github.com/hagezi/dns-blocklists). The lists are under `blocklists`, by a name of your choice. A resolver's `block` names those it uses, so two resolvers can block differently: the children's network more than the rest.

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
      ttl: 1m                             # of the blocked answers (the default)
```

### What is blocked

- **A name of a list, and every name below it.** A list with `ads.example.com` blocks `ads.example.com` and `x.ads.example.com`, but not `example.com`. That is how hagezi's wildcard lists, the `onlydomains` ones, are meant.
- **Only names it would forward.** The names of its zones, its own records, the reverse names it answers, the [private networks' reverse names](#private-networks) that it answers itself, and `resolver.arpa` are never blocked, whatever the lists say. A name of a [domain forwarded](#forwarding-a-domain) is forwarded, so it can be blocked.
- **A local CNAME whose target is blocked** is answered as blocked: the CNAMEs, and then the blocked answer of the target. The target isn't asked upstream.
- **`allow` wins over the lists.** A name of `allow`, or below it, is answered as any other name.
- Names are matched in any case, with or without a final dot. A name of other letters than ASCII is matched as the lists write it, in punycode: `xn--bcher-kva.example`, not `bücher.example`.

### The answer

- **`nxdomain`**, the default: no such name, `NXDOMAIN`, for any type. The client gives up at once.
- **`null`**: `0.0.0.0` to an `A` query and `::` to an `AAAA` one, and no data to any other type. Some apps retry a name that doesn't exist, and take an address that leads nowhere quietly.

Either comes with an SOA of the name, whose TTL, `ttl`, tells the client how long to keep the answer: a minute by default, and from `1s` to `24h`. A name you add to `allow` is answered within that time.

A blocked answer is counted as `blocked`, in the status and in [the metrics](#at-start-and-stop).

### The lists

A list is a text file. Each line is read by itself, and may be:

- **A name**, as hagezi's `onlydomains` lists have them: `ads.example.com`.
- **A hosts file's line**: `0.0.0.0 ads.example.com`, or `127.0.0.1 ads.example.com`, of any address, with one name or more: `0.0.0.0 a.example.com b.example.com` blocks both. The names of the machine itself, such as `localhost`, are skipped. One name that is none makes the whole line unreadable.

A name of one label alone, as `com`, is a name too: it blocks every name below it, as a list may mean.
- **An adblock rule of a domain**: `||ads.example.com^`, or `*.ads.example.com`. Each is the same as the name alone.
- **A comment**, which is skipped: a line that starts with `#` or `!`, and what follows a `#` after a name and a space, as in `0.0.0.0 ads.example.com # ads`.
- **An adblock header**, a line that starts with `[`, as `[Adblock Plus 2.0]`, or **a blank line**, which is skipped too.

Any other line is unreadable, such as an adblock rule of a page, `||example.com/ads^`, or with options, `||example.com^$third-party`. So is a name with a comment right after it, `ads.example.com#ads` or `ads.example.com ! ads`. It is skipped and counted, and the report shows the count. Lists made for DNS, such as hagezi's `wildcard` or `hosts` formats, have none.

A file may be saved by Windows: its line ends, and a byte order mark at its start, are not part of the names.

A list takes little memory: the length of its names, and 4 bytes more each, about 25 MiB for a million names. Each list is held once, however many resolvers use it. Reading one takes about twice that for a moment, and the lists are read one at a time, at the start and after each download, so only the longest one's reading counts.

### Downloads

- **At start,** each list is read from its copy in `state_dir`, in `blocklists/`, so a start blocks at once and needs no network. A copy is named after a hash of its list's `url`: a list whose `url` changed has no copy, and is downloaded at once, rather than the old list served. The copies no list's `url` has any more are removed at start. A list without a copy, as at the first start, is downloaded then. Until that succeeds, the resolvers answer without it, and the report and the log say so. The start never waits for a list.
- **Every `every`,** 24 hours by default and an hour at least, the list is downloaded again. The server is asked whether it changed since the copy, with `If-None-Match` and `If-Modified-Since`, so a list that didn't change isn't sent again.
- **A download that fails** keeps the list as it was, on disk and in memory. It is tried again 10 minutes later. The log names the list's server alone, never its whole `url`, which may have a token. So does one that isn't a list: one with no name it could read, or one that looks like the error page a server or a proxy sends in the list's place. That is a download with more unreadable lines than names, and fewer than half the names of the copy.
- **A list of rules made for a browser,** such as EasyList, is taken, at the first download and at every update: its rules of a domain are its names, and the rest are counted as unreadable.
- **A copy with no names,** as one emptied by hand, is not used: the list is downloaded again at the start, whole.
- A download has 2 minutes, and a list may be 64 MiB at most. It follows 5 redirects at most, and none of an `https://` list to `http://`, which would have it in plain text.
- `https://` URLs are checked against the system's certificate authorities. A proxy given by `HTTPS_PROXY` is used.
- **The list's host is looked up by the system's resolver.** That may be this resolver itself, as when the machine's DNS is the resolver: the downloads start once the resolvers serve, so the lookup is forwarded to the upstream servers like any other name. A list's own host is not to be blocked by a list, or it is never downloaded again: put it in `allow` if one of the lists has it.

### In the report

The [web report](installation.md#the-web-report) has the lists under `Blocklists:`, each with its names, the memory they take, the lines it couldn't read, its last success, whether its last download failed, in amber, and its next. A list without names, which none of its downloads got yet, is in red. Each resolver has a `Block:` line, of its lists, its `allow`, its answer and its TTL.

- **`/status.json`** has them under `blocklists`, each with `names`, `bytes`, `unreadable`, `last_success_seconds_ago`, `last_refresh_seconds_ago`, `next_refresh_in_seconds` and `error`; and each resolver's `block`, with its `lists`, `allow`, `answer` and `ttl`.
- **`/metrics`** has `ipv6ddns_blocklist_names`, `ipv6ddns_blocklist_last_success_timestamp_seconds` and `ipv6ddns_blocklist_last_refresh_failed`, by `blocklist`.

## The rules

The configuration is checked at the start. A mistake stops the start, and the error says where the mistake is.

| The mistake | The error |
|---|---|
| A resolver without `listeners` | `resolvers.lan.listeners: it is missing: write the listeners where the resolver answers, each one of listeners:, whose entries are as dns://192.168.1.2` |
| A resolver that names no listener there is | `resolvers.lan.listeners[0]: there is no listener lam: the listeners are lan` |
| Two resolvers on one listener | `resolvers.b.listeners: the listener lan is the resolver a's already: a listener has one resolver, so give this one a listener of its own` |
| A listener's entry without its scheme | `listeners.lan.listen[0]: "192.168.1.2" has no scheme: write it as dns://, tls://, quic://, https:// or http://, as dns://192.168.1.2` |
| An encrypted entry without `tls` | `listeners.lan.tls: it is missing: an entry of listen is encrypted, tls://, quic:// or https://, and its clients must be shown a certificate: write the name of one of certificates:, as tls: home` |
| `tls` without an encrypted entry | `listeners.lan.tls: it is of the encrypted entries of listen, and there is none: write one, as - https://192.168.1.2, or leave tls out` |
| A DNS entry of a listener that no resolver uses | `listeners.lan.listen[0]: dns://192.168.1.2 is DNS, which only a resolver serves, and none uses lan: name it in a resolver's listeners, or leave the entry out` |
| A listener that no server uses | `listeners.web: no server uses it: name it in a resolver's listeners, in web.listeners or in homeassistant.listeners, or leave it out` |
| A resolver without `upstream` | `resolvers.lan.upstream: it is missing: write one or more servers to ask about the names that are not the resolver's own, as - 192.168.1.1 or - 1.1.1.1:53. Without them it answers no other name` |
| An upstream given by host name, plain or encrypted, without `bootstrap` | `resolvers.lan.upstream: "dns.google" is a host name, and there is no bootstrap to look it up: write bootstrap, the servers asked for that alone, as bootstrap: 9.9.9.9. The system's resolver is not asked, as it may be this one` |
| A scheme that isn't `tls` or `https` | `resolvers.lan.upstream[0]: "quic://1.1.1.1" has the scheme quic, which is none: write plain DNS, as 1.1.1.1 or dns.example.net; tls:// for DNS over TLS, as tls://1.1.1.1; or https:// for DNS over HTTPS, as https://dns.example.net/dns-query` |
| DNS over HTTPS without a path | `resolvers.lan.upstream[0]: "https://1.1.1.1": DNS over HTTPS needs a path, as https://dns.example.net/dns-query` |
| An encrypted upstream with a query, a fragment or a user | `resolvers.lan.upstream[0]: "https://1.1.1.1/dns-query?dns=x": an encrypted server is a host, with a port or without, and for https:// a path: no user, query or fragment` |
| DNS over TLS with a path | `resolvers.lan.upstream[0]: "tls://1.1.1.1/dns-query": DNS over TLS takes a host, with a port or without, and no path: a path is of https://` |
| An encrypted upstream at port 0, or past 65535, or of a host that is neither an address nor a host name | `resolvers.lan.upstream[0]: "tls://1.1.1.1:0": the host must be an address or a host name, with a port from 1 to 65535 or without, as tls://1.1.1.1, tls://[2606:4700:4700::1111]:853 or tls://dns.example.net` |
| A `bootstrap` when no upstream is given by host name | `resolvers.lan.bootstrap: it only looks up the upstream servers given by host name, and every one here is an address: leave it out` |
| A `bootstrap` server given by host name | `resolvers.lan.bootstrap[0]: "dns.quad9.net" is not an address, with a port or without, as 192.168.1.1, 1.1.1.1:53 or [2001:db8::1]:53: the servers of bootstrap are not looked up` |
| A zone whose `resolvers` names no resolver | `zones.home.resolvers[0]: there is no resolver wan: the resolvers are lan` |
| A zone whose `resolvers` names one twice | `zones.home.resolvers[1]: lan is written twice: write each resolver once` |
| A zone with an empty `resolvers` | `zones.home.resolvers: it is empty: write the resolvers that answer the zone, of lan, or leave it out for all of them` |
| A zone of the resolvers, when there is no resolver at all | `zones.home: the provider resolver is a zone that the resolvers answer, and there are none: write one under resolvers:, with its listeners and its upstream` |
| A zone of the resolvers with `debounce` or `retry` | `zones.home.debounce: a zone of a resolver has none: a change is answered at once, and nothing can fail. Leave it out` |
| A zone of the resolvers with `remove_orphans` | `zones.home.remove_orphans: a zone of a resolver has none: its names are in memory, and a restart leaves none behind. Leave it out` |
| Two zones of the same name on one resolver | `zones.office: it is the zone home.arpa of the resolver lan, as zones.home is: a zone of a resolver is written once` |
| A zone's record for a name outside the zone | `zones.home.records: "printer.example.com. A 192.168.1.20": printer.example.com. is not of the zone home.arpa.: a zone's records are of its names, relative to it or in full within it` |
| A resolver's record without its dot at the end | `resolvers.lan.records: "www.example.com CNAME nas.home.arpa.": the name www.example.com must be in full, with a dot at its end, as www.example.com.: these records are of no zone` |
| A resolver's record for a name in one of its zones | `resolvers.lan.records: tv.home.arpa. is of the zone home.arpa, of zones.home: write it in that zone's records` |
| A record that can't be read | `zones.home.records: "printer A 192.168.1.300": it is not a record: network address parse error: invalid IPv4 address syntax. Write a name, a type and its data, as printer A 192.168.1.20` |
| A CNAME beside other records of its name | `zones.home.records: files.home.arpa. has a CNAME and other records: a name with a CNAME has nothing else, as its data is the target's` |
| A record for a name a task publishes | `zones.home.records: nas.home.arpa is a name of the task nas, which gives its addresses: records are of other names` |
| CNAMEs in a loop | `resolvers.lan: the CNAMEs a.home.arpa. -> b.home.arpa. -> a.home.arpa. are a loop: a name of it has no answer` |
| A `forward` domain given twice | `resolvers.lan.forward[1].domain: lan.example.com is forwarded already, by resolvers.lan.forward[0]: write each domain once, with all of its servers in its upstream` |
| A `forward` domain that isn't one | `resolvers.lan.forward[0].domain: "dns://lan.example.com" is not a domain: write the name alone, as lan.example.com or 3.2.10.in-addr.arpa, with no scheme, port, path or wildcard` |
| A `forward` without `upstream` | `resolvers.lan.forward[0].upstream: it is missing: write one or more servers to ask about the names of lan.example.com, as - 10.2.3.204. Without them, leave the domain out: its names are asked of the resolver's upstream` |
| A `block` without `lists` | `resolvers.lan.block.lists: it is missing: write the blocklists whose names the resolver answers as blocked, each one of blocklists:` |
| A `block` that names no blocklist there is | `resolvers.lan.block.lists[0]: there is no blocklist pr: the blocklists are pro` |
| A blocklist that no resolver uses | `blocklists.pro: no resolver uses it: name it in a resolver's block.lists, or leave it out` |
| A name of `allow` that isn't one | `resolvers.lan.block.allow[0]: "school example" is not a name, as school.example.com, which is answered with every name below it. A name of other letters is written in punycode, as xn--bcher-kva.example` |
| A blocklist's `url` not of `http://` or `https://` | `blocklists.pro.url: "ftp://lists.example/pro.txt" is not a URL of http:// or https://: write it as https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt` |
| An `allow` given empty, or as a variable that is empty | `listeners.lan.allow: it is empty: write the clients, as - 192.168.1.0/24, or leave allow out for the default` |
| A blocklist's `every` under an hour | `blocklists.pro.every: less than an hour is more often than a list's server takes, and lists change daily: write an hour at the least, as every: 24h` |

### The same address and port, written two ways

Two resolvers can't share an address and port, however the entries of their listeners are written. The entries are resolved to the machine's actual addresses at the start, before either resolver listens, and then compared. That catches:

- a network and the machine's address in it;
- a host name and the address it resolves to;
- a port alone, which is every address, and any address at that port;
- `0.0.0.0` and any IPv4 address.

The error names both resolvers, the address, and each resolver's entry as written: `the resolver lab and the resolver lan both listen on 192.168.1.2:53: the first as dns://192.168.1.0/24, the second as dns://53. An address and port is one server's: write another port or another address for one of them`.

An address already taken by another program, or by another instance, isn't caught by this check. It fails when the resolver tries to listen: `address already in use`.

## At start and stop

**Start.** The resolvers start before discovery, along with the rest of the program. If a resolver can't listen on one of its addresses, the start stops, as it does for the web server, and none of that resolver's addresses is left listening.

**Stop.** The resolvers stop with the rest of the program, at `SIGINT` or `SIGTERM`:

- No new query is taken.
- The queries being answered get the time the program gives its whole stop, 30 seconds. They share it with the updates that are running, and have no time of their own. An upstream server gets 2 seconds, so the queries finish well before.
- A query still waiting for an upstream server when the time is up is abandoned.
- The connections kept open to encrypted upstream servers are closed.

**Status.** The [web report](installation.md#the-web-report) shows each resolver: where it listens, whom it answers, how many queries of each kind it answered, and how many answers its cache holds, and, once there are any, how many of them are stale, how many names were prefetched, and how many stale answers were given, by reason.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/resolvers-dark.svg">
  <img src="images/resolvers-light.svg" alt="The resolvers in the report: two, one serving, in red. lan is serving, in green: it listens on 192.168.1.2 port 53, has the zone lan.example.com with 2 names, of a TTL of 60 seconds, asks 9.9.9.9 upstream, with none failed, and then its queries by kind and its cache, 2 of 10000. guests is not serving, in red: none of its addresses is listened on.">
</picture>

A resolver that isn't serving is in red, with the reason. Under each resolver, the report has:

- `Listening:`, the addresses it listens on, each with its scheme;
- `Zones:`, each zone with the names its tasks have addresses for, its records, and its TTL;
- `Upstream:`, each server with the queries it didn't answer, in amber when any, and a `Forward:` line of each domain of [`forward`](#forwarding-a-domain);
- `Block:`, of [blocking](#blocking);
- `Queries:`, by kind, and `Cache:`, how many answers it holds of how many it may;
- a line of each key of [dynamic updates](#dynamic-updates), with its permissions and the updates it applied and refused.

- **`/status.json`** has the resolvers under `resolvers`. Each has `queries`, by kind; `upstream`, each server with its `server`, its `failures` and the `addresses` found of one given by host name; `forward` and `block`; `keys`, each with its `permissions`, `applied`, `refused` and `last_update_seconds_ago`; `zones`, each with its `zone`, `ttl`, `names` and `records`; `records`, its own; `cache_entries` of `cache_size`, `cache_stale_entries` of them stale; `cache_prefetches`, how many names were asked again in the background; and `cache_stale_answers`, how many stale answers were given, by reason: `failure`, `timeout` and `at_once`. Each socket listened on is under `listeners`, with its `listener`, its `resolver` and where it is, `at`; of an encrypted one, `names`, the names a client asks to reach its listener there, each with `certificate_covers`, and `default`, whether its listener also takes a client that asks no name or one that no listener there has.

The report's `Listeners:` section lists each listener's sockets, plain DNS first, then DNS over TLS, QUIC and HTTPS, IPv4 before IPv6. An encrypted one ends with the names that reach the listener there, as the server chooses between the listeners of one address and port: `as dns.local.example.com, or no name` for the first, which also takes the clients that ask no name. A name its certificate is not for is in amber, `(not in its certificate)`: a client checking the certificate refuses it.
- **`/metrics`** has:
  - `ipv6ddns_resolver_queries_total` by `kind`: `local`, `nodata`, `forwarded`, `cached`, `blocked`, `refused` and `servfail`. A query answered from the cache is `cached`, and one an upstream server answered is `forwarded`. A local name whose CNAME leads outside is `local` in both cases, and `blocked` when the name it leads to is blocked.
  - `ipv6ddns_resolver_cache_entries`.
  - `ipv6ddns_resolver_cache_prefetches_total`.
  - `ipv6ddns_resolver_cache_stale_answers_total` by `reason`: `failure`, `timeout` and `at_once`.
  - `ipv6ddns_resolver_zone_names` and `ipv6ddns_resolver_zone_records` by `zone`: the names its tasks have addresses for, and the records written in it.
  - `ipv6ddns_resolver_upstream_failures_total` by `upstream`, where an encrypted upstream is named as written.
  - `ipv6ddns_resolver_forward_failures_total` by `domain` and `upstream`: of the servers of each domain of [`forward`](#forwarding-a-domain).
  - `ipv6ddns_resolver_updates_total` by `key` and `result`, `applied` or `refused`.
  - `ipv6ddns_resolver_serving`.
- **`/healthz`** fails, with 503, while a resolver isn't serving.

## Port 53

A port under 1024 needs the `CAP_NET_BIND_SERVICE` capability, where the kernel keeps such ports from other users, as it does by default. ipv6ddns keeps it when it gives root up at its start, for a listener of such a port alone: see [what it runs as](installation.md#what-it-runs-as).

- **In Docker:** on a network of Docker's own, any user may open any port, and the capability isn't kept. On the host's network, it is: Docker grants `NET_BIND_SERVICE` by default, and a container started with `cap_drop: ALL` must add it back. On the host's network, the resolver listens on the host's addresses.
- **As the Home Assistant app:** the app is on the host's network, with Docker's capabilities and `NET_RAW`, so it can open port 53 with no change to the app. Home Assistant's own DNS is on its internal network, not on the host's LAN address. The host's LAN address is the one to give the resolver.

### Another DNS server on the same machine

Another DNS server on the same machine holds port 53 on its own addresses:

- **systemd-resolved**, on most Linux desktops and many servers, listens only on `127.0.0.53:53` and `127.0.0.54:53`. A resolver that listens on the LAN address, written for example as `dns://192.168.1.0/24`, starts beside it. A resolver that listens on a port alone, which is every address, can't start.
- **dnsmasq, Pi-hole, AdGuard Home**, or a router's own DNS on the same machine, take every address. The resolver can't start: `address already in use`.

## Several resolvers

For a DNS service that survives one machine going down, run two or more instances of ipv6ddns on different machines of the network, with the same resolver configuration. Give the clients all of them as DNS servers: with DHCP's option 6 for IPv4, and for IPv6 with the RDNSS of the router's advertisements, or with DHCPv6.

Each instance discovers the same hosts and has the same zones and records, so they give the same answers. It is the same way two instances that keep [one name](installation.md#several-instances) agree on its addresses. When one instance is down, the clients ask the other.

The instances can differ in two cases, and a client may ask either one meanwhile:

- Right after a host shows up, changes its address or leaves, for a few seconds, until each instance has discovered the change.
- An address that is gone stays on each instance for that instance's own lifetime.

## Security

- **Listen and allow:** `listen` says where a resolver can be reached, and `allow` which of the clients that reach it it answers: without `allow`, every one. A resolver that answers anyone, on an address the internet reaches, is an open resolver. It relays any query upstream. Its answers are also larger than the queries, so an attacker can fake a victim's address in the queries and aim the answers at the victim: an amplification attack. So listen on the LAN's addresses alone, as `dns://192.168.1.0/24`, or write an `allow`. On a router, and on any machine with a global IPv6 address, a port alone does listen on a public address.
- **DNSSEC:** local answers aren't signed. If you give a different answer here to a name in a publicly signed zone, such as `www.example.com` in a signed `example.com`, the name fails on a client that validates DNSSEC itself. That includes every name of a zone such as `lan.example.com`, when `example.com` is signed. Put such names in a zone that isn't signed, such as `home.arpa`, or in a domain of your own that you don't sign. Forwarded answers are relayed as they are. They include their signatures when the client's DO bit asks for them, and are cached separately from the answers asked without it.
- **Upstream:** over plain DNS, the names asked and the answers cross the network unencrypted. Anyone on the path can read the questions and change the answers. An [encrypted upstream](#encrypted-upstream-servers) protects that path up to the server, which still sees every name. The clients' own queries to the resolver are plain DNS, on the LAN, unless they use the [encrypted transports](#encrypted-dns-for-the-clients).
- **Updates:** a key's secret lets its holder change what its permissions say, and nothing else. Keep it in a file, as `${file:tsig_nas}`, give each machine a key of its own, and narrow its `allow` to where it is used. A key's permissions are checked for every record of an update, and an update refused changes nothing.
- **Cache:** an upstream answer is served to every client for its TTL, including a wrong answer, as with any caching resolver. Nothing is answered for longer than `stale.keep` past its TTL, a day by default, or kept across a restart. A stale answer is given only when upstream fails, unless `stale.answer: at_once`. With `cache.size: 0`, the resolver asks every time.
