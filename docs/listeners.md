# Listeners

A listener is a named set of addresses where servers listen, under the top-level `listeners`. Servers use it by name: a [resolver](resolver.md) in its `listeners`, the [web server](web-report.md) in `web.listeners`, and [Home Assistant's device](home-assistant-integration.md) in `homeassistant.listeners`. Every key is in the [reference](reference/configuration.md#listeners).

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

## Entries

Each entry of `listen` starts with a scheme, which sets what is served there and the default port:

| Scheme | Serves | Port |
|---|---|---|
| `dns://` | Plain DNS, over UDP and TCP, for a resolver | 53 |
| `tls://` | [DNS over TLS](dns-encryption.md#encrypted-dns-for-the-clients), for a resolver | 853 |
| `quic://` | [DNS over QUIC](dns-encryption.md#encrypted-dns-for-the-clients), for a resolver | 853 |
| `https://` | DNS over HTTPS at `/dns-query` for a resolver, and the report for the web server | 443 |
| `http://` | The web report | 8053 |
| `esphome://` | ESPHome's native API, for [Home Assistant's device](home-assistant-integration.md) | 6053 |

After the scheme comes where to listen, with an optional `:port`:

| You write | It listens on |
|---|---|
| A network: `dns://192.168.1.0/24` | Each address the machine has in that network |
| An address: `dns://192.168.1.2`, `dns://[fd00::2]:5353` | That address |
| A host name: `http://myhost` | Each of the machine's addresses the name resolves to |
| A port alone: `http://8053` | Every address of the machine |

A network, a host name and a port alone follow the machine's addresses: when it gets a new one, from DHCP or a new prefix, ipv6ddns listens there within seconds. A host name is looked up again every 10 seconds; one that stops resolving keeps the addresses it had. Each address gets its own socket, so replies leave from the address the request came to.

> [!WARNING]
> On a router, or any machine with a public address, a port alone also listens on the public address. Give the LAN's network instead, or write an `allow`.

## `tls`

The [certificate](certificates.md#the-certificate-it-shows) shown on the listener's encrypted entries (`tls://`, `quic://` and `https://`), whichever server answers them. It is required when there is an encrypted entry, and refused when there is none.

## `allow`

The clients the listener's servers answer. A DNS client outside it gets `REFUSED`, and a web client `403`. Without any `allow`, every client that can reach the address is answered.

`allow` takes networks, addresses and tasks. An empty `allow`, such as `allow: ${ALLOWED}` with an empty variable, is an error rather than "everyone".

### Which `allow` applies

`allow` can be written at four levels. A level left out inherits from the one above; a level written replaces it, wider or narrower:

1. **The listener's `allow`**: all of its servers, the resolver, the web server and Home Assistant's device.
2. **A resolver's `allow`**: DNS, on all of the resolver's listeners. The web server and the device keep the listener's.
3. **The resolver's `updates.allow`**: where its [dynamic update](local-zones.md#dynamic-updates) keys may be used from.
4. **A key's own `allow`**: where that key may be used from.

<!-- part -->
```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - http://192.168.1.2
    allow:                      # the report: the LAN only
      - 192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    allow:                      # DNS: wider, the LAN and the VPN
      - 192.168.1.0/24
      - 10.8.0.0/24
    upstream:
      - 192.168.1.1
    updates:
      keys:
        dhcp:
          secret: ${file:tsig_dhcp}
          allow:                # this key: narrower, the DHCP server only
            - 192.168.1.1
          permissions:
            - names:
                zone: lan.example.com
```

| Clients | Allowed |
|---|---|
| The web report | `192.168.1.0/24`, from the listener |
| DNS | `192.168.1.0/24` and `10.8.0.0/24`, from the resolver |
| The key `dhcp` | `192.168.1.1`, its own |
| Any other key | `192.168.1.0/24` and `10.8.0.0/24`, inherited from the resolver |

A key's `allow` can be wider than the resolver's. A client outside the resolver's `allow` can then use the key, but gets `REFUSED` for any other query.

### A different `allow` for each server

To give each server of one listener its own clients, write `allow` as a map: `dns` for the resolver, `web` for the web server, `homeassistant` for Home Assistant's device.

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

A guest at `192.168.50.7` gets answers at `/dns-query`, and `403` from the report, on the same address and port.

Write a key for every server that uses the listener. `--check` reports a missing one, since that server would answer every client. When the resolver has its own `allow`, it replaces `dns`: write only `web` and `homeassistant` here.

### A device by its task

For a client whose address changes, such as a laptop with temporary IPv6 addresses, write `task:` and the name of a [task](configuration.md) that takes the device's addresses. Any `allow` can name tasks, next to networks and addresses.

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

At each query, the task admits the addresses its [filters](filtering.md) take at that moment: the same addresses its names would get.

- **The task needs no `names`.** It can exist only to say whose addresses these are.
- **The MAC is what admits.** Another device that copies the MAC is admitted too. A filter by host name is weaker still: any device can report any name.
- **After a start, the task admits no one** until discovery finds its hosts again: see [after a start](discovery.md#after-a-start). If a device must always get in, list its network or address as well.
- **An address the task no longer takes** is refused from the next query or connection. A connection already open keeps going.

## Rules

- **A listener has at most one resolver.** A server can use several listeners.
- **Every entry needs a server.** `dns://`, `tls://` and `quic://` need a resolver on the listener; `http://` the web server; `esphome://` Home Assistant's device; `https://` a resolver or the web server. A listener no server uses is refused too.
- **Two resolvers can't share an address and port**, however their entries are written: at start, the entries are resolved to the machine's addresses and compared, so a network and an address in it, a host name and its address, or a port alone and any address on that port, are caught. An address already taken by another program fails when the resolver tries to listen, with `address already in use`.

## Sharing an HTTPS port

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

## Several listeners on one port

Encrypted entries of several listeners can share one address and port, such as `tls://192.168.1.2` in two listeners, each with its own resolver. A client is sent to a listener by the name it asks for in the TLS handshake (SNI):

1. the listener whose [`server_name`](dns-encryption.md#discovery-by-the-clients) is that name, in any case, with or without a final dot;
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

What is checked at start, for entries that share a socket now or would once the machine has an address they both cover:

- **Only encrypted entries of the same scheme share**: `tls://` with `tls://`, `quic://` with `quic://`, `https://` with `https://`. Plain `dns://` never does, as it carries no name. `tls://192.168.1.2` and `tls://192.168.1.2:853` are the same entry; `tls://853` (every address) and `tls://192.168.1.2` share only on `192.168.1.2`.
- **Each listener there has a resolver and a certificate.**
- **Overlapping certificates need `server_name`.** When two listeners' certificates cover a common name (the same certificate, or `kids.lan.example.com` and `*.lan.example.com`), that name goes to the first listener, so the later one must set `server_name` to the name its clients ask for. Without it, the configuration is refused. A wildcard covers one label only; for a Let's Encrypt certificate, the names under `acme.names` are compared.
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
- **Updates over a shared `tls://` entry** use the [keys](local-zones.md#dynamic-updates) of the resolver of the listener named in the handshake, or, if the name is unknown or missing, of the first listener.
- **In the report**, the `Listeners:` section shows which names reach each listener on a shared socket: `kids` with `as kids.dns.local.example.com`, and `lan` with `as dns.local.example.com, or no name`. A name the certificate doesn't cover is in amber, `(not in its certificate)`.
