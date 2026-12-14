# pfSense

ipv6ddns works with pfSense in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps the hosts it discovers as host overrides of the DNS Resolver, pfSense's Unbound, such as `nas.lan.example.com`. Every device that uses pfSense as its DNS server can then reach them by name.
2. **[Discovery plugin](#discovery-plugin):** it reads the firewall's neighbor tables and DHCP leases, including the names the hosts gave.
3. **[Its public addresses](#its-public-addresses):** pfSense sends its public addresses to ipv6ddns, as it would to a DynDNS service.

## DNS provider

pfSense has no API of its own, so the provider uses version 2 of the REST API package, `pfSense-pkg-RESTAPI`. Install it as [its documentation](https://github.com/jaredhendrickson13/pfsense-api) describes, then create an API key in *System → REST API → Keys* for a user that may read, change and apply the DNS Resolver's host overrides.

```yaml
zones:
  firewall:
    provider: pfsense
    url: https://192.168.1.1
    key: ${file:pfsense_key}
    tls_fingerprint: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    zone: lan.example.com
```

The keys are in the [providers reference](reference/providers.md#pfsense). [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

- **The certificate.** pfSense's web interface uses a self-signed certificate unless you gave it another. Set `tls_fingerprint` to its SHA-256 fingerprint, with an `https://` URL: only that certificate is then accepted, valid or not. When the certificate is replaced or renewed, set the new fingerprint. Without `tls_fingerprint`, the certificate must be one the system trusts. To get the fingerprint:

  ```
  openssl s_client -connect 192.168.1.1:443 </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256
  ```

- **One host override for each name,** with all its addresses, since pfSense keeps one override per host and domain. When a name has no addresses left, its override is removed. Other names' overrides stay.
- **After a change,** ipv6ddns applies the DNS Resolver's changes, so it serves them at once. If applying fails, it is retried at the next update.
- **No TTL.** pfSense's host overrides have none of their own, and the provider takes no `ttl`.
- **No wildcard names,** such as `*.lan.example.com`: pfSense doesn't support them. A task that gives one fails with that error.

## Discovery plugin

The plugin logs in over SSH. Enable SSH in *System → Advanced → Admin Access → Secure Shell*, for a user that can log in with a key, run commands and read the DHCP leases.

```yaml
plugins:
  firewall:
    type: freebsd
    every: 1m
    address: 192.168.1.1
    username: admin
    identity_file: /secrets/pfsense_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

The keys are in the [configuration reference](reference/configuration.md#type-freebsd). Set `host_key` to the firewall's host key fingerprint, so nobody in between can impersonate it. To get it, from a trusted network: `ssh-keyscan 192.168.1.1 | ssh-keygen -lf -`.

What it reads:

- **The neighbor tables**: `ndp -an` for IPv6 and `arp -an` for IPv4. They hold the hosts on every network pfSense routes, including VLANs.
- **The DHCP leases** of whichever server runs: Kea (`/var/lib/kea/dhcp4.leases` and `dhcp6.leases`, plus the older files its hourly cleanup leaves beside them), ISC dhcpd (`/var/dhcpd/var/db/dhcpd.leases`), or dnsmasq. Their names become the hosts' [names](discovery.md#names). A missing file is not an error.

## Its public addresses

pfSense can send its public addresses to an ipv6ddns [push source](sources.md#a-routers-updates) from *Services → Dynamic DNS*, with a custom type and the update URL in the [routers' table](sources.md#a-routers-updates).

With several ISPs, see [multi-WAN](guides/multi-wan.md): pfSense sends replies back out of the WAN the connection came in on.
