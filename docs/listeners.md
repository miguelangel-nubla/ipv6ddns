# Listeners

A listener is a named set of addresses where servers listen, under the top-level `listeners`. Servers use it by name: a [resolver](resolver.md) in its `listeners`, the [web server](installation.md#the-web-report) in `web.listeners`, and [Home Assistant's device](home-assistant-integration.md) in `homeassistant.listeners`. Every key is in the [reference](reference/configuration.md#listeners).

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
| `tls://` | [DNS over TLS](dns-encryption.md#encrypted-dns-for-the-clients), for a resolver | 853 |
| `quic://` | [DNS over QUIC](dns-encryption.md#encrypted-dns-for-the-clients), over UDP, for a resolver | 853 |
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

- **`tls`** names the certificate shown on its encrypted entries (`tls://`, `quic://` and `https://`), whichever server answers them. It is one of [`certificates`](dns-encryption.md#the-certificate-it-shows). It is required when there is an encrypted entry, and only then.
- **`allow`** sets the clients its servers answer there. A resolver's own `allow` replaces it for DNS on all its listeners, as described under [`allow`](resolver.md#allow). Without either, the resolver and the web server answer everyone that reaches them. An empty `allow`, such as `allow: ${ALLOWED}` with an empty variable, is an error rather than that default. Web clients outside the listener's `allow` get `403`.

The rules:

- **A listener has at most one resolver.** A server can use several listeners.
- **Every entry needs a server to serve it.** A `dns://`, `tls://` or `quic://` entry needs a resolver that uses the listener; an `http://` entry, the web server; an `esphome://` entry, Home Assistant's device; an `https://` entry, a resolver or the web server. A listener that no server uses is also refused at start.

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

Encrypted entries of several listeners can share one address and port, such as `tls://192.168.1.2` in two listeners, each with its own resolver. Each client goes to a listener chosen by the name it asks for in its TLS handshake (its SNI), in this order:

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
- **Updates over a shared `tls://` entry** use the [keys](local-zones.md#dynamic-updates) of the resolver of the listener named in the handshake, or, if the name is unknown or missing, of the first listener.
- **In the report**, the `Listeners:` section ends each encrypted socket with the names that reach each listener there: `kids` with `as kids.dns.local.example.com`, and `lan` with `as dns.local.example.com, or no name`, since it also takes clients that ask for no name or for a name no listener there has. In `/status.json`, these are `names` and `default` on each socket under `listeners`. See [In the report](blocking.md#in-the-report).
