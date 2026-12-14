# Local zones

A zone with the provider `resolver` is answered by ipv6ddns's own [resolver](resolver.md), with the names your tasks publish, records you write, and names that clients such as a DHCP server or certbot send in dynamic updates. Every key is in the [reference](reference/providers.md#resolver).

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

- **DNSSEC.** If your public domain is signed, a client that validates DNSSEC itself rejects the local answers under it: see [security](resolver.md#security). Most devices don't validate; they trust their DNS server. If yours do, use `home.arpa`.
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
- **Only one key can change a given name.** Two keys that could change the same name, or a key that could change the challenge of a name of one of ipv6ddns's own [certificates](dns-encryption.md#a-certificate-from-lets-encrypt), are an error at start.
- **Names are relative to the zone**, as everywhere else: `nas.lan` in the zone `example.com` is `nas.lan.example.com`.

### Where updates may come from

A key is only accepted from its `allow`. Without one, it falls back to `updates.allow`, then to the clients the resolver answers: its own `allow`, else its listener's, else everyone that reaches it. Each level replaces the one above, wider or narrower, as described under [`allow`](resolver.md#allow). So a key for a machine on the internet can be limited to that machine's network:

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
