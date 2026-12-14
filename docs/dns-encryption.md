# Encrypted DNS

A [resolver](resolver.md) can use DNS over TLS, HTTPS and QUIC in two directions:

- **[To its upstream servers](#encrypted-upstream-servers)**, so the network in between, such as your ISP's, can't read or change the queries.
- **[For its clients](#encrypted-dns-for-the-clients)**, so nobody on the LAN can read or change theirs.

Every key is in the [reference](reference/configuration.md#resolvers).

## Encrypted upstream servers

Write an upstream server with a scheme to ask it over an encrypted connection:

- **`tls://host[:port]`** is DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)), port 853 by default. It takes no path.
- **`https://host[:port]/path`** is DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), port 443 by default. The path is required: it is where the server answers, `/dns-query` for most servers.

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
      - https://dns.quad9.net/dns-query   # a host name: looked up through bootstrap
      - tls://1.1.1.1                     # an address: no bootstrap needed
      - 192.168.1.1                       # the router, when neither answers
    bootstrap:
      - 9.9.9.9
```

The host is an address or a host name. A host name is looked up through [`bootstrap`](resolver.md#bootstrap), as for a plain upstream. Everything else works as for any upstream: each server gets 2 seconds before the next one is asked, and the client gets `SERVFAIL` when none answers.

Details:

- **DNS over HTTPS** sends each query as a `POST` of `application/dns-message`, over HTTP/2 when the server supports it. Redirects aren't followed, and any proxy set in the environment is ignored.
- **A path other than `/dns-query`** may identify your account, as in `https://dns.nextdns.io/<id>`, so the report, `/status.json` and `/metrics` show it as `<hidden>`. Otherwise they name an encrypted upstream as you wrote it.
- **Queries are padded** to a multiple of 128 bytes, as [RFC 8467](https://www.rfc-editor.org/rfc/rfc8467) recommends, so their size reveals less about the name asked.

### The certificate

The server's certificate is always checked against the system's trusted authorities, for the host as you wrote it:

- For a host name, the certificate must be for that name, which is also sent as the SNI.
- For an address, the certificate must contain that address. `1.1.1.1`'s does, but few others do.

Verification can't be turned off. A server whose certificate doesn't verify is skipped, like one that is down, and counts in `ipv6ddns_resolver_upstream_failures_total`.

Where the trusted authorities come from:

- **On Linux**, from each distribution's usual locations. The packages depend on `ca-certificates`, and the Docker image has them in `/etc/ssl/certs/ca-certificates.crt`. To trust other authorities, such as your own, set `SSL_CERT_FILE` (a file of PEM certificates) or `SSL_CERT_DIR` (directories of them).
- **On macOS and Windows**, the system checks the certificate.

On a machine with no certificate authorities at all, ipv6ddns logs this once, and every HTTPS and DNS-over-TLS server fails its check.

### Connections

Connections are kept and reused, and each closes after 30 seconds without a query:

- **DNS over TLS:** a connection carries one query at a time, so simultaneous queries each open their own. If the server closed a connection meanwhile, the resolver opens a new one and sends the query again.
- **DNS over HTTPS:** one client, whose HTTP/2 connections are shared among concurrent queries. It connects only to the addresses `bootstrap` found, or to the address you gave.

## Encrypted DNS for the clients

The resolver can answer clients over an encrypted connection too. Each transport is a [listener](listeners.md) entry with its own scheme and default port:

| Scheme | Transport | Port |
|---|---|---|
| `tls://` | DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)) | TCP 853 |
| `https://` | DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), at `/dns-query`, by `GET` and `POST`, over HTTP/1.1 and HTTP/2 | TCP 443 |
| `quic://` | DNS over QUIC ([RFC 9250](https://www.rfc-editor.org/rfc/rfc9250)) | UDP 853 |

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

The listener's `tls` names the [certificate](certificates.md) these entries show. Clients check it, so it needs a name in a domain you own, such as `dns.lan.example.com` here: see [certificates](certificates.md#the-certificate-it-shows) for choosing the name and getting the certificate from Let's Encrypt.

Every transport gives the same answers, with the same [`allow`](resolver.md#allow), and is counted the same way in the report and the metrics. The report lists each encrypted address with its scheme, such as `tls://192.168.1.2:853`.

### Ports

Port 443 is often taken already, by a reverse proxy or a web interface. Give DNS over HTTPS another port, such as `https://192.168.1.2:8443`, or another address, and use that port in the clients' URL. ipv6ddns's own web report can share port 443 with DNS over HTTPS on one [listener](listeners.md#sharing-an-https-port).

DNS over TLS and DNS over QUIC share port 853 without conflict: one is TCP, the other UDP.

### Setting up the clients

| Client | Transport | Where |
|---|---|---|
| Android 9 and later | TLS | *Settings → Network → Private DNS*: the name, `dns.lan.example.com` |
| iPhone, iPad and Mac | TLS or HTTPS | A configuration profile of DNS settings, with the name or the URL |
| Windows 11 | HTTPS | *Settings → Network → DNS server assignment*: the address, with DNS over HTTPS on and the template `https://dns.lan.example.com/dns-query` |
| Firefox and Chrome | HTTPS | Their secure DNS setting, with a custom provider: `https://dns.lan.example.com/dns-query` |
| Linux with systemd-resolved | TLS | `DNS=192.168.1.2#dns.lan.example.com` and `DNSOverTLS=yes` |
| AdGuard's apps, dnsproxy | QUIC | `quic://dns.lan.example.com` |

A client given the name looks it up through the DNS it already has, before it switches to the resolver. So the name needs a record wherever that DNS looks: in the resolver's zone, if the clients already use the resolver, or at your public DNS provider, which every DNS server can reach. ipv6ddns can keep that public record itself, with a task that has a [static source](sources.md#types):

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

The public name then has a private address. That is harmless, since nothing on the internet can reach it, but some routers' DNS servers refuse such answers to protect against DNS rebinding: OpenWrt's dnsmasq with `rebind_protection`, and the pfSense and OPNsense resolver with its private address filter. On such a network, allow the name there (OpenWrt's `rebind_domain`, or pfSense's domain overrides), or keep the record in the router's own DNS instead.

### Discovery by the clients

A client set to the resolver's plain address can find its encrypted transports by itself, through Discovery of Designated Resolvers, DDR ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462)). It asks for the `SVCB` records of `_dns.resolver.arpa`, and the resolver answers them itself, never asking upstream.

The answer has one record for each encrypted entry the client's [`allow`](resolver.md#allow) admits, with:

- **the name** the client checks the certificate for: the listener's `server_name`, or else the certificate's first name that isn't a wildcard. An entry whose certificate has only wildcard names, and no `server_name`, isn't announced. The name is read from the certificate at each answer, so a renewal for another name shows at once;
- **the protocol**: `dot`, `h2` with the path `/dns-query{?dns}`, or `doq`;
- **the port**, when it isn't the default;
- **the addresses** it listens on. For an entry on all addresses, such as `tls://853`, that is the address the client asked, never a link-local one.

A listener's **`server_name`** is the name its clients use, such as `kids.dns.local.example.com` with a certificate for `*.dns.local.example.com`. It must be covered by the certificate, which is checked at start. If a renewed certificate no longer covers it, this is logged once, and the certificate's own name is announced instead. On a port that [several listeners share](listeners.md#several-listeners-on-one-port), each resolver announces its own listener's name.

Other record types at `_dns.resolver.arpa` get "no data", and other names under `resolver.arpa` don't exist. A resolver without encrypted entries forwards these names like any other.

**The catch is the certificate.** Windows 11 and Apple's systems use DDR, but most clients accept only verified discovery (RFC 9462, section 4.2), which needs the certificate to contain the IP address of the plain resolver they asked. Public authorities don't sign private addresses such as `192.168.1.2`. That leaves opportunistic discovery (section 4.3), which skips the name check when the encrypted resolver has the same private address as the plain one, but few clients do it. For the rest, have the network announce the name, as [below](#discovery-by-the-network), or set it in the client, as above.

### Discovery by the network

The network can tell its clients the encrypted resolver's name, through Discovery of Network-designated Resolvers, DNR ([RFC 9463](https://www.rfc-editor.org/rfc/rfc9463)): in DHCPv4 option 162, DHCPv6 option 144, and option 144 of IPv6 router advertisements.

The client checks the certificate for that name only. So, unlike [DDR](#discovery-by-the-clients), a Let's Encrypt certificate for `dns.lan.example.com` is enough, even at a private address.

There are two ways to send it:

- **Have ipv6ddns send the router advertisements**, alongside your router's: see [Announced by ipv6ddns](#announced-by-ipv6ddns). This needs no change to the router.
- **Configure your DHCP server or router**, as below. A DHCP server sends the option only to clients that request it, so other clients see no change. macOS requests the DHCPv4 option, then uses DNS over TLS.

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

RouterOS 7.24 can't put it in its advertisements.

#### Announced by ipv6ddns

With `announce`, ipv6ddns announces the listener's encrypted entries in router advertisements of its own, so the router needs no setting:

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

What is announced follows what the listener serves:

| Field | What is announced |
|---|---|
| The interfaces | Each interface discovery runs on where an encrypted entry has an IPv6 address. For an entry on every address, such as `tls://853`, each interface that has an address in a network |
| The addresses | The listener's own addresses on that interface: its ULA if it has one, since a provider's prefix can change and a ULA can't, otherwise its global address. Never a temporary or link-local one. When they change, the new ones are announced and the old ones withdrawn |
| The name | The same as [DDR](#discovery-by-the-clients) announces: the listener's `server_name` if its certificate covers it, otherwise the certificate's first name that isn't a wildcard. Nothing is announced until there is a certificate |
| `alpn` | The transports on their usual ports, in one instance at priority 1, such as `h2,dot,doq`; a transport on another port gets its own instance after it, with its `port` |
| `dohpath` | `/dns-query{?dns}`, with `h2` |

When the interfaces or addresses aren't the listener's own, such as an address several machines share, write them yourself:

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

- **They don't make ipv6ddns a router.** Their router lifetime is 0 and they carry no prefix, so the clients' routers stay as they are.
- **They copy your router's DHCPv6 flags** (M and O), as it last advertised them on the interface. Clients such as Linux and NetworkManager take these flags from the last advertisement they heard, so an advertisement without them would turn DHCPv6 off. The first advertisement on an interface waits up to 4 seconds for your router's, which discovery requests at start; on a network whose routers send nothing, there are no flags to copy.
- **Timing:** three at first, 16 seconds apart, then one every one to three minutes, each from the interface's link-local address. A client that joins asks the routers and gets an answer within seconds. A client keeps the resolver for 10 minutes after the last advertisement. When ipv6ddns stops, or the listener stops serving an entry, a final advertisement withdraws it.
- **They need a raw socket**: the capability `CAP_NET_RAW`, on Linux and macOS.

The [report](web-report.md) lists what is announced on each interface, how many advertisements were sent, and how many clients asked; `/status.json` has the same under `announced`.

Whether clients use it depends on two things:

- **The switch.** A switch with RA guard drops advertisements from ports that aren't a known router's. Allow them from this machine's port, or have the router advertise the resolver instead.
- **The client.** systemd-networkd reads DNR from router advertisements since version 257, with `UseDNR=` under `[IPv6AcceptRA]` (which defaults to `UseDNS=`), and passes the resolver to systemd-resolved, which uses it over TLS and checks the certificate for the announced name. Windows 11 takes DNR from DHCPv4 only. Apple and Android haven't said anything about it.
