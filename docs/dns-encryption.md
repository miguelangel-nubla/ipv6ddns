# Encrypted DNS

A [resolver](resolver.md) can ask its upstream servers over an encrypted connection, and answer its clients over one: DNS over TLS, HTTPS and QUIC. Every key is in the [reference](reference/configuration.md#resolvers).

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

Each transport is a [listener](listeners.md) entry with its own scheme and default port:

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

Everything else is the same on every transport: the same answers, the same [`allow`](resolver.md#allow), the same counts in the status and the metrics. The status lists each encrypted address with its scheme, such as `tls://192.168.1.2:853`.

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

There is one record for each encrypted entry that the client's [`allow`](resolver.md#allow) admits. Each record holds:

- the name the client checks the certificate for: the listener's `server_name`, or else the certificate's first name that isn't a wildcard. An entry whose certificate has only wildcard names, and no `server_name`, isn't announced. The name is read from the certificate at each answer, so a renewal for another name shows up at once;
- the protocol: `dot`, `h2` with the path `/dns-query{?dns}`, or `doq`;
- the port, when it isn't the default;
- the addresses it listens on. For an entry on all addresses, such as `tls://853`, that is the address the client asked, and never a link-local one, which would need its interface.

A listener's **`server_name`** is the name its clients use, such as `kids.dns.local.example.com` with a certificate for `*.dns.local.example.com`. It must be a name the certificate covers, which is checked at start. If a renewed certificate no longer covers it, this is logged once, and the certificate's own name is announced instead. On a port that [several listeners share](listeners.md#several-listeners-on-one-port), each resolver announces its own listener's name, so each client finds its own.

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

ipv6ddns's own web server can share port 443 with DNS over HTTPS, on one [listener](listeners.md#sharing-an-https-port).
