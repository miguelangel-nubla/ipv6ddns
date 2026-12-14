# DNS providers

<!-- Made of the code by `cargo xtask reference`: edit the configuration's types and their comments, not this page. -->

A zone's `provider` is one of these, and its other keys are the provider's, with `debounce` and `retry`, which [every zone](configuration.md#zones) takes. A key that is not here is an error. Adding a provider: see [CONTRIBUTING](../../CONTRIBUTING.md). After each update, the name's records are read back from the provider: records other than those written are a failed update, which the zone's `retry` runs again.

- [`adguardhome`](#adguardhome)
- [`cloudflare`](#cloudflare)
- [`desec`](#desec)
- [`digitalocean`](#digitalocean)
- [`duckdns`](#duckdns)
- [`gandi`](#gandi)
- [`gravity`](#gravity)
- [`hetzner`](#hetzner)
- [`mikrotik`](#mikrotik)
- [`openwrt`](#openwrt)
- [`opnsense`](#opnsense)
- [`ovh`](#ovh)
- [`pfsense`](#pfsense)
- [`pihole`](#pihole)
- [`porkbun`](#porkbun)
- [`resolver`](#resolver)
- [`rfc2136`](#rfc2136)
- [`route53`](#route53)
- [`technitium`](#technitium)
- [`unifi`](#unifi)
- [`windows`](#windows)

## adguardhome

AdGuard Home, by the API of its web interface: the names are DNS rewrites, which have no zone and no TTL.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `adguardhome`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** Where its web interface is, as `http://192.168.1.2:3000`. |
| `username` | string | The user of the web interface: not needed when it asks for none. |
| `password` | secret | The user's password. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`: AdGuard Home has none, so it only completes a name written without it. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## cloudflare

Cloudflare, by its API: version 4, with an API token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `cloudflare`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `token` | secret | **Required.** An API token that can edit the zone's DNS: *My Profile*, *API Tokens*, with the template *Edit zone DNS*. |
| `zone` | DNS name | **Required.** The zone the names are of, as `example.com`. |
| `ttl` | duration | The TTL of the records: a minute at the least. Without it, Cloudflare's automatic one. |
| `proxied` | boolean | Whether the records go through Cloudflare's proxy, which hides the addresses and only passes HTTP. Off by default. |

## desec

deSEC, by its API: version 1, with a token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `desec`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `token` | secret | **Required.** A token of the account, that can write the domain's records. |
| `zone` | DNS name | **Required.** The domain the names are of, as `example.dedyn.io`. |
| `ttl` | duration | The TTL of the records. Without it, the least the domain takes, which is an hour unless deSEC lowered it for the account: a shorter one is raised to that. |

## digitalocean

DigitalOcean, by its API: version 2, with a personal access token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `digitalocean`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `token` | secret | **Required.** A personal access token that can write: *API*, *Tokens*, with the scope of the domains. |
| `zone` | DNS name | **Required.** The domain the names are of, as `example.com`. |
| `ttl` | duration | The TTL of the records: 30 seconds at the least, and an hour without it. |

## duckdns

Duck DNS, by its update URL: one IPv4 address and one IPv6 address for each name, with no zone of one's own and no TTL. It has no way to read a name's records: the addresses are checked against the answer of the update, and the TXT record is not read back.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `duckdns`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `token` | secret | **Required.** The token of the account, as its page shows it. |

## gandi

Gandi's LiveDNS, by its API: version 5, with a personal access token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `gandi`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `token` | secret | **Required.** A personal access token that can manage the domain's technical configuration. |
| `zone` | DNS name | **Required.** The domain the names are of, as `example.com`: it must use Gandi's LiveDNS. |
| `ttl` | duration | The TTL of the records: five minutes at the least, and three hours without it. |

## gravity

Gravity, by its API: the records of a zone it hosts.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `gravity`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** Where Gravity is, as `http://192.168.1.2:8008`. |
| `token` | secret | **Required.** A token of its API. |
| `zone` | DNS name | **Required.** The zone the names are of, as `home.lan`. It should have the etcd handler alone: with the memory handler first, Gravity answers one record of each type. |
| `ttl` | duration | The TTL of the records: five minutes without it. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## hetzner

Hetzner, by the DNS part of its Cloud API, with a project's token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `hetzner`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `token` | secret | **Required.** A token of the project that has the zone, that can read and write. |
| `zone` | DNS name | **Required.** The zone the names are of, as `example.com`. |
| `ttl` | duration | The TTL of the records. Without it they get the zone's own, and the TTL of a record that is there is left as it is. |

## mikrotik

A MikroTik router, by its API: the names are the static records of its DNS, which have no zone.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `mikrotik`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `address` | string | **Required.** The router: a name or an address, with a port or without. The API's port is 8728, or 8729 with TLS. |
| `username` | string | **Required.** A user of a group with the policies `read`, `write` and `api`. |
| `password` | secret | **Required.** The user's password. |
| `tls` | boolean | Whether the API is spoken over TLS: the service `api-ssl` of the router. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the router's certificate: no other is spoken with. Without it the certificate must be one the system trusts. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`: RouterOS has none, so it only completes a name written without it. |
| `ttl` | duration | The TTL of the records: five minutes without it. |

## openwrt

OpenWrt, over SSH: the names are the `domain` sections of dnsmasq's configuration, which have no zone and no TTL. A static lease of the same name is a `host` section, and is never touched.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `openwrt`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `address` | string | **Required.** The router: a name or an address, with a port or without, as `192.168.1.1`. |
| `username` | string | **Required.** A user of the router that may change its configuration: root, as OpenWrt has it. |
| `password` | secret | The password of the user: not needed with `identity_file`. |
| `identity_file` | string | The file of a private key of the user, tried before the password: read once, at the start, relative to the configuration's folder unless absolute. |
| `host_key` | string | The fingerprint of a key of the router, as `SHA256:...`: nothing is sent to a host that shows none with it. Without it any host is believed, and the log tells the fingerprint to write here. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`: dnsmasq has none, so it only completes a name written without it. |

## opnsense

OPNsense, by the API of its Unbound: the names are host overrides, and Unbound is told to take them in after each change.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `opnsense`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** Where its web interface is, as `https://192.168.1.1`. |
| `key` | string | **Required.** The key of an API key of a user that can change Unbound's overrides. |
| `secret` | secret | **Required.** The secret that came with the key. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`. |
| `ttl` | duration | The TTL of the records: five minutes without it. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## ovh

OVH, by its API: each request signed with the keys of an application and of its user.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `ovh`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `endpoint` | string | Which OVH: `ovh-eu`, `ovh-ca` or `ovh-us`, or the URL of an API. `ovh-eu` without it. |
| `application_key` | string | **Required.** The key of the application made for ipv6ddns. |
| `application_secret` | secret | **Required.** Its secret. |
| `consumer_key` | secret | **Required.** The key that lets the application act for the account: it must allow GET, POST, PUT and DELETE on `/domain/zone/<zone>/*`. |
| `zone` | DNS name | **Required.** The zone the names are of, as `example.com`. |
| `ttl` | duration | The TTL of the records: a minute at the least, and an hour without it. |

## pfsense

pfSense, by the REST API package for it, version 2: the names are the host overrides of its DNS resolver, each a name with all its addresses, and the resolver is told to take them in after each change.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `pfsense`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** Where its web interface is, as `https://192.168.1.1`. |
| `key` | secret | **Required.** An API key of the REST API package, of a user that can change the DNS resolver. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## pihole

Pi-hole, by its API: version 6. The names are its local DNS records, which have no zone and no TTL.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `pihole`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** Where its web interface is, as `http://192.168.1.2`. |
| `password` | secret | The password of the web interface, or an application password, which it takes alone when two-factor login is on. Not needed when it asks for none. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`: Pi-hole has none, so it only completes a name written without it. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## porkbun

Porkbun, by its API: version 3, with the two keys of an account in each request.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `porkbun`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `api_key` | secret | **Required.** The API key of the account, as `pk1_...`. |
| `secret_api_key` | secret | **Required.** The secret key that came with it, as `sk1_...`. |
| `zone` | DNS name | **Required.** The domain the names are of, as `example.com`: *API Access* must be on for it, in *Domain Management*. |
| `ttl` | duration | The TTL of the records: ten minutes at the least, and without it. |

## resolver

A zone that ipv6ddns's own resolvers answer, from memory: an update takes effect at once, and never fails.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `resolver`. |
| `zone` | DNS name | **Required.** The zone, as `lan.example.com`. |
| `ttl` | duration | The TTL of its records. Default: 1m. |
| `resolvers` | list of string | The resolvers that answer it, each one of `resolvers`: without it, every one. |
| `records` | list of string | Its own records, beside the tasks' names: relative to the zone, or in full within it, as `printer A 192.168.1.20` or `_ipp._tcp SRV 0 0 631 printer`. |

## rfc2136

Any DNS server that takes dynamic updates, of RFC 2136, signed with a TSIG key or not: BIND, Knot, PowerDNS, Windows DNS, and others.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `rfc2136`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `server` | string | **Required.** The zone's primary server: a name or an address, with a port or without, as `192.168.1.2` or `ns1.example.com:5353`. |
| `zone` | DNS name | **Required.** The zone the names are of, as `example.com`. |
| `ttl` | duration | The TTL of the records: five minutes without it. |
| `tsig_key` | string | The name of the TSIG key the updates are signed with. Without a key, the server must take updates from this machine's address. |
| `tsig_secret` | secret | The key itself, in base64, as the server's configuration has it. |
| `tsig_algorithm` | string | `hmac-sha256`, `hmac-sha384` or `hmac-sha512`: the first without it. |

## route53

Amazon Route 53, by its API, with the keys of a user: each request signed as AWS signs. The zone is told by its identifier, and its name is asked of Route 53.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `route53`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `access_key_id` | string | **Required.** The access key of a user that may read the zone and change its records. |
| `secret_access_key` | secret | **Required.** Its secret. |
| `hosted_zone_id` | string | **Required.** The identifier of the hosted zone, as `Z0123456789ABCDEFGHIJ`: its name is asked of Route 53. |
| `ttl` | duration | The TTL of the records: five minutes without it. |
| `region` | string | The region of the account, as `cn-north-1`: needed only for China and GovCloud, which are apart from the rest of AWS. Route 53 is one service for every other region. |

## technitium

Technitium DNS Server, by its HTTP API.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `technitium`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** Where the server's web console is, as `http://192.168.1.2:5380`. |
| `token` | secret | **Required.** An API token of the server: *Administration*, *Sessions*, *Create Token*. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan.example.com`. It is there already: ipv6ddns makes no zone. |
| `ttl` | duration | The TTL of the records. Without it a new record has the server's default, and the TTL of one that is there is left as it is. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## unifi

A UniFi gateway, by the API of its Network application: the names are its DNS records, which have no zone.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `unifi`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `url` | string | **Required.** The controller's URL, as `https://192.168.1.1` or `https://unifi.lan:8443`. |
| `api_key` | secret | An API key of a UniFi OS console: in place of `username` and `password`. |
| `username` | string | A local user, without two-factor login. |
| `password` | secret | The user's password. |
| `site` | string | The site, as the API names it: `default`, without it. |
| `zone` | DNS name | **Required.** The zone the names are of, as `lan`: UniFi has none, so it only completes a name written without it. |
| `ttl` | duration | The TTL of the records: a day at the most. Without it, the gateway's own. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the controller's certificate: no other is spoken with. Without it the certificate must be one the system trusts. |

## windows

The DNS server of Windows, by its PowerShell cmdlets: run over SSH, or on the server itself when ipv6ddns runs there.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `windows`. |
| `remove_orphans` | boolean | Whether the names this instance wrote addresses for are kept in `state_dir`, so that a start removes the records of those that nothing has any more, once the discovery's lifetime has passed without a host having them again. Off by default. Not for a zone whose names another instance of ipv6ddns keeps too: it would remove that one's records. |
| `zone` | DNS name | **Required.** The zone the names are of, as `corp.example.com`. |
| `address` | string | The server, reached over SSH: a name or an address, with a port or without. Without it, the cmdlets are run on this machine, which is the server itself. |
| `username` | string | A user of the server that may change the zone's records. |
| `password` | secret | The user's password: not needed with `identity_file`. |
| `identity_file` | string | The file of a private key of the user, tried before the password: read once, at the start, relative to the configuration's folder unless absolute. |
| `host_key` | string | The fingerprint of a key of the server, as `SHA256:...`: nothing is sent to a host that shows none with it. Without it any host is believed, and the log tells the fingerprint to write here. |
| `ttl` | duration | The TTL of the records. Without it they get the zone's own. |
