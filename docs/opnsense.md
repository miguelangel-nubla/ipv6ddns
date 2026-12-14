# OPNsense

ipv6ddns works with OPNsense in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps the hosts it discovers as host overrides of Unbound, OPNsense's DNS resolver, such as `nas.lan.example.com`. Every device that uses OPNsense as its DNS server can then reach them by name.
2. **[Discovery plugin](#discovery-plugin):** it reads the firewall's neighbor tables and DHCP leases, including the names the hosts gave.
3. **[Its public addresses](#its-public-addresses):** OPNsense sends its public addresses to ipv6ddns, as it would to a DynDNS service.

## DNS provider

The provider uses OPNsense's API. Create a dedicated user in *System → Access → Users*, create an API key and secret under that user, and give the user only the rights for Unbound's host overrides: the provider reads, adds and removes overrides, and reconfigures Unbound.

```yaml
zones:
  firewall:
    provider: opnsense
    url: https://192.168.1.1
    key: ${file:opnsense_key}
    secret: ${file:opnsense_secret}
    tls_fingerprint: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    zone: lan.example.com
    ttl: 5m
```

The keys are in the [providers reference](reference/providers.md#opnsense). [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

- **The certificate.** OPNsense's web interface uses a self-signed certificate unless you gave it another. Set `tls_fingerprint` to its SHA-256 fingerprint, with an `https://` URL: only that certificate is then accepted, valid or not. When the certificate is replaced or renewed, set the new fingerprint. Without `tls_fingerprint`, the certificate must be one the system trusts. To get the fingerprint:

  ```
  openssl s_client -connect 192.168.1.1:443 </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256
  ```

- **One host override for each address.** A name with both an IPv6 and an IPv4 address gets two. Other names' overrides stay.
- **An override you disabled is yours.** ipv6ddns leaves it alone and doesn't write its address again: see [disabled records](configuration.md#disabled-records).
- **After a change,** ipv6ddns reconfigures Unbound, so it serves the overrides at once. If the reconfigure fails, it is retried at the next update.

## Discovery plugin

The plugin logs in over SSH. Enable SSH in *System → Settings → Administration → Secure Shell*, for a user that can log in with a key and read the DHCP leases.

```yaml
plugins:
  firewall:
    type: freebsd
    every: 1m
    address: 192.168.1.1
    username: root
    identity_file: /secrets/opnsense_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

The keys are in the [configuration reference](reference/configuration.md#type-freebsd). Set `host_key` to the firewall's host key fingerprint, so nobody in between can impersonate it. To get it, from a trusted network: `ssh-keyscan 192.168.1.1 | ssh-keygen -lf -`.

What it reads:

- **The neighbor tables**: `ndp -an` for IPv6 and `arp -an` for IPv4. They hold the hosts on every network OPNsense routes, including VLANs.
- **The DHCP leases** of whichever server runs: Kea (`/var/db/kea/kea-leases4.csv` and `kea-leases6.csv`, plus the older files its hourly cleanup leaves beside them), ISC dhcpd, or dnsmasq. Their names become the hosts' [names](discovery.md#names). A missing file is not an error.

## Its public addresses

OPNsense can send its public addresses to an ipv6ddns [push source](sources.md#a-routers-updates) from *Services → Dynamic DNS*, with the settings in the [routers' table](sources.md#a-routers-updates).

With several ISPs, see [multi-WAN](guides/multi-wan.md): OPNsense sends replies back out of the WAN the connection came in on.
