# DNS providers

<!-- Made of the code by `cargo xtask reference`: edit the configuration's types and their comments, not this page. -->

A zone's `provider` is one of these. Its other keys are the provider's keys below, plus `debounce` and `retry`, which [every zone](configuration.md#zones) takes. Any other key is an error. After each update, ipv6ddns reads the name's records back from the provider: if they differ from what it wrote, the update counts as failed and is retried after the zone's `retry`. To add a provider, see [CONTRIBUTING](../../CONTRIBUTING.md).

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

AdGuard Home, through the API of its web interface. The names are DNS rewrites, which have no zone and no TTL.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `adguardhome`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The URL of its web interface, such as `http://192.168.1.2:3000`. |
| `username` | string | The web interface's user. Not needed when it asks for no login. |
| `password` | secret | The user's password. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `lan`. AdGuard Home has no zones: this only completes names written without a domain. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## cloudflare

Cloudflare, through its API (version 4), with an API token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `cloudflare`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `token` | secret | **Required.** An API token that can edit the zone's DNS: *My Profile*, *API Tokens*, template *Edit zone DNS*. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `example.com`. |
| `ttl` | duration | The TTL of the records, at least a minute. Default: Cloudflare's automatic TTL. |
| `proxied` | boolean | Whether the records go through Cloudflare's proxy, which hides the addresses and passes only HTTP. Off by default. |

## desec

deSEC, through its API (version 1), with a token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `desec`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `token` | secret | **Required.** A token of the account that can write the domain's records. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `example.dedyn.io`. |
| `ttl` | duration | The TTL of the records. A shorter TTL than the domain's minimum is raised to it. Default: the domain's minimum, an hour unless deSEC lowered it for the account. |

## digitalocean

DigitalOcean, through its API (version 2), with a personal access token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `digitalocean`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `token` | secret | **Required.** A personal access token with write access: *API*, *Tokens*, with the scope of the domains. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `example.com`. |
| `ttl` | duration | The TTL of the records, at least 30 seconds. Default: an hour. |

## duckdns

Duck DNS, through its update URL: one IPv4 and one IPv6 address per name, with no zone of your own and no TTL. Duck DNS can't read a name's records back, so the update's answer is checked instead, and the TXT record isn't checked.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `duckdns`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `token` | secret | **Required.** The account's token, as shown on its page. |

## gandi

Gandi LiveDNS, through its API (version 5), with a personal access token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `gandi`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `token` | secret | **Required.** A personal access token that can manage the domain's technical configuration. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `example.com`. It must use Gandi LiveDNS. |
| `ttl` | duration | The TTL of the records, at least five minutes. Default: three hours. |

## gravity

Gravity, through its API: the records of a zone it hosts.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `gravity`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The URL of Gravity, such as `http://192.168.1.2:8008`. |
| `token` | secret | **Required.** An API token. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `home.lan`. Give it only the etcd handler: with the memory handler first, Gravity answers one record of each type. |
| `ttl` | duration | The TTL of the records. Default: five minutes. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## hetzner

Hetzner, through the DNS part of its Cloud API, with a project token.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `hetzner`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `token` | secret | **Required.** A read-write token of the project that has the zone. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `example.com`. |
| `ttl` | duration | The TTL of the records. Default: new records get the zone's TTL, and existing records keep theirs. |

## mikrotik

A MikroTik router, through its API. The names are static records of its DNS, which have no zone.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `mikrotik`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `address` | string | **Required.** The router's name or address, with an optional port. The API's port is 8728, or 8729 with TLS. |
| `username` | string | **Required.** A user in a group with the `read`, `write` and `api` policies. |
| `password` | secret | **Required.** The user's password. |
| `tls` | boolean | Whether to use the API over TLS: the router's `api-ssl` service. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the router's certificate: only that certificate is accepted. Without it, the system must trust the certificate. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `lan`. RouterOS has no zones: this only completes names written without a domain. |
| `ttl` | duration | The TTL of the records. Default: five minutes. |

## openwrt

OpenWrt, over SSH. The names are `domain` sections of dnsmasq's configuration, which have no zone and no TTL. A static lease with the same name is a `host` section, and is never touched.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `openwrt`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `address` | string | **Required.** The router's name or address, with an optional port, such as `192.168.1.1`. |
| `username` | string | **Required.** A user that may change the router's configuration: on OpenWrt, root. |
| `password` | secret | The user's password. Not needed with `identity_file`. |
| `identity_file` | string | A private key file of the user, tried before the password. Read once at start; a relative path is relative to the configuration's folder. |
| `host_key` | string | The fingerprint of one of the router's host keys, such as `SHA256:...`: nothing is sent to a host that doesn't show it. Without it, any host is trusted, and the log prints the fingerprint to write here. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `lan`. dnsmasq has no zones: this only completes names written without a domain. |

## opnsense

OPNsense, through its Unbound API. The names are host overrides, and Unbound reloads them after each change.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `opnsense`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The URL of its web interface, such as `https://192.168.1.1`. |
| `key` | string | **Required.** The key of an API key, of a user that can change Unbound's overrides. |
| `secret` | secret | **Required.** The secret that came with the key. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `lan`. |
| `ttl` | duration | The TTL of the records. Default: five minutes. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## ovh

OVH, through its API. Each request is signed with the keys of an application and of its user.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `ovh`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `endpoint` | string | Which OVH: `ovh-eu`, `ovh-ca`, `ovh-us`, or the URL of an API. Default: `ovh-eu`. |
| `application_key` | string | **Required.** The key of the application created for ipv6ddns. |
| `application_secret` | secret | **Required.** The application's secret. |
| `consumer_key` | secret | **Required.** The key that lets the application act for the account. It must allow GET, POST, PUT and DELETE on `/domain/zone/<zone>/*`. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `example.com`. |
| `ttl` | duration | The TTL of the records, at least a minute. Default: an hour. |

## pfsense

pfSense, through its REST API package (version 2). The names are host overrides of its DNS Resolver, each a name with all its addresses, and the resolver reloads them after each change.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `pfsense`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The URL of its web interface, such as `https://192.168.1.1`. |
| `key` | secret | **Required.** An API key of the REST API package, of a user that can change the DNS Resolver. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `lan`. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## pihole

Pi-hole, through its API (version 6). The names are its local DNS records, which have no zone and no TTL.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `pihole`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The URL of its web interface, such as `http://192.168.1.2`. |
| `password` | secret | The web interface's password, or an application password, which is the only one accepted when two-factor login is on. Not needed when it asks for no login. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `lan`. Pi-hole has no zones: this only completes names written without a domain. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## porkbun

Porkbun, through its API (version 3), with the account's two keys in each request.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `porkbun`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `api_key` | secret | **Required.** The account's API key, such as `pk1_...`. |
| `secret_api_key` | secret | **Required.** The secret key that came with it, such as `sk1_...`. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `example.com`. Turn on *API Access* for it, in *Domain Management*. |
| `ttl` | duration | The TTL of the records, at least ten minutes. Default: ten minutes. |

## resolver

A zone that ipv6ddns's own resolvers answer, from memory: an update takes effect at once, and never fails.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `resolver`. |
| `zone` | DNS name | **Required.** The zone, as `lan.example.com`. |
| `ttl` | duration | The TTL of its records. Default: 1m. |
| `resolvers` | list of string | The resolvers that answer it, each one of `resolvers`: without it, every one. |
| `records` | list of string | Its own records, beside the tasks' names: relative to the zone, or in full within it, as `printer A 192.168.1.20` or `_ipp._tcp SRV 0 0 631 printer`. |
| `ptr` | `first`, `all` | The reverse lookup of an address that names here have: `first`, one name, the first in the configuration's order; or `all`, every one. Default: `first`. |

## rfc2136

Any DNS server that takes dynamic updates (RFC 2136), signed with a TSIG key or not: BIND, Knot, PowerDNS, Windows DNS and others.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `rfc2136`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `server` | string | **Required.** The zone's primary server: a name or address, with an optional port, such as `192.168.1.2` or `ns1.example.com:5353`. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `example.com`. |
| `ttl` | duration | The TTL of the records. Default: five minutes. |
| `tsig_key` | string | The name of the TSIG key that signs the updates. Without a key, the server must accept updates from this machine's address. |
| `tsig_secret` | secret | The key itself, in base64, as in the server's configuration. |
| `tsig_algorithm` | string | `hmac-sha256`, `hmac-sha384` or `hmac-sha512`. Default: `hmac-sha256`. |

## route53

Amazon Route 53, through its API, with a user's access keys; each request is signed with AWS Signature Version 4. The zone is given by its ID, and its name is read from Route 53.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `route53`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `access_key_id` | string | **Required.** The access key of a user that may read the zone and change its records. |
| `secret_access_key` | secret | **Required.** The access key's secret. |
| `hosted_zone_id` | string | **Required.** The hosted zone's ID, such as `Z0123456789ABCDEFGHIJ`. Its name is read from Route 53. |
| `ttl` | duration | The TTL of the records. Default: five minutes. |
| `region` | string | The account's region, such as `cn-north-1`. Needed only for China and GovCloud, which are separate from the rest of AWS: Route 53 is one service for every other region. |

## technitium

Technitium DNS Server, through its HTTP API.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `technitium`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The URL of the server's web console, such as `http://192.168.1.2:5380`. |
| `token` | secret | **Required.** An API token of the server: *Administration*, *Sessions*, *Create Token*. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `lan.example.com`. It must exist already: ipv6ddns creates no zone. |
| `ttl` | duration | The TTL of the records. Default: new records get the server's default TTL, and existing records keep theirs. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## unifi

A UniFi gateway, through the API of its Network application. The names are its DNS records, which have no zone.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `unifi`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `url` | string | **Required.** The controller's URL, such as `https://192.168.1.1` or `https://unifi.lan:8443`. |
| `api_key` | secret | An API key of a UniFi OS console, instead of `username` and `password`. |
| `username` | string | A local user, without two-factor login. |
| `password` | secret | The user's password. |
| `site` | string | The site, as the API names it. Default: `default`. |
| `zone` | DNS name | **Required.** The domain the names are in, such as `lan`. UniFi has no zones: this only completes names written without a domain. |
| `ttl` | duration | The TTL of the records, a day at most. Default: the gateway's own. |
| `tls_fingerprint` | string | The SHA-256 fingerprint of the controller's certificate: only that certificate is accepted. Without it, the system must trust the certificate. |

## windows

Windows DNS Server, through its PowerShell cmdlets: run over SSH, or locally when ipv6ddns runs on the server itself.

| Key | Takes | |
|---|---|---|
| `provider` | string | **Required:** `windows`. |
| `remove_orphans` | boolean | Whether to remember the names this instance wrote, so that at start it removes the records of names no host has had for a discovery lifetime. Off by default. Don't use it on a zone another ipv6ddns instance also writes: it would remove that instance's records. |
| `zone` | DNS name | **Required.** The zone the names are in, such as `corp.example.com`. |
| `address` | string | The server's name or address, with an optional port, reached over SSH. Without it, the cmdlets run on this machine, which must be the server. |
| `username` | string | A user of the server that may change the zone's records. |
| `password` | secret | The user's password. Not needed with `identity_file`. |
| `identity_file` | string | A private key file of the user, tried before the password. Read once at start; a relative path is relative to the configuration's folder. |
| `host_key` | string | The fingerprint of one of the server's host keys, such as `SHA256:...`: nothing is sent to a host that doesn't show it. Without it, any host is trusted, and the log prints the fingerprint to write here. |
| `ttl` | duration | The TTL of the records. Default: the zone's own. |
