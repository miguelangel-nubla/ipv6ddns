# UniFi

ipv6ddns works with a UniFi gateway in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps the gateway's local DNS records, its *DNS Records*, for the hosts it discovers, such as `nas.lan.example.com`. Every device that uses the gateway as its DNS server, as they do by default, can then reach them by name.
2. **[Discovery plugin](#discovery-plugin):** it reads the clients currently connected to the gateway, with their addresses and names.
3. **[Its public addresses](#its-public-addresses):** the gateway sends its public addresses to ipv6ddns, as it would to a DynDNS service.

It uses the UniFi Network API, on a UniFi OS console (such as a UDM, UDR, UCG or UXG), UniFi OS Server, or a self-hosted UniFi Network Application.

## Logging in

| Where UniFi Network runs | How ipv6ddns logs in |
|---|---|
| A UniFi OS console, or UniFi OS Server | An API key: in the console, *Settings → Control Plane → Integrations → Create API Key*. Or a username and password |
| A self-hosted UniFi Network Application | A username and password: it has no API keys |

- **Prefer an API key.** With a username and password, the provider and the plugin each log in, and UniFi OS refuses logins that come too often, such as from restarts close together. A refused login is retried: the plugin's at its next `every`, the provider's after its zone's `retry`. A user with two-factor authentication can't log in at all.
- **Permissions.** The plugin only reads; the provider changes the network's settings, so its user (or its key's user) must be allowed to. Give each its own user or key, so the plugin's can't change anything.
- **The certificate.** A console's certificate is self-signed, so set `tls_fingerprint` to its SHA-256 fingerprint, with an `https://` URL. Only that certificate is then accepted: if it changes, set the new fingerprint. To get it:

  ```
  openssl s_client -connect 192.168.1.1:443 </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256
  ```

- **The site** is `default` unless you made others.

## DNS provider

```yaml
discovery:
  ipv4: true

zones:
  gateway:
    provider: unifi
    url: https://192.168.1.1
    api_key: ${file:unifi_api_key}
    tls_fingerprint: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    zone: lan.example.com
    ttl: 5m

tasks:
  lan:
    hosts:
      - address:
          family:
            - 4
            - 6
    names:
      gateway:
        - "{hostname}"
```

The keys are in the [providers reference](reference/providers.md#unifi). The task's [filters](filtering.md) choose which hosts get a name, and which of their addresses. [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

### Requirements

- **UniFi Network 8.2.93 or later**, the first with DNS Records.
- **The devices must use the gateway for DNS.** The names live on the gateway: a device that uses another DNS server doesn't see them.

### How the records are kept

- **One record for each address.** A name with both an IPv6 and an IPv4 address gets an AAAA record and an A record.
- **A record you disabled is yours.** ipv6ddns leaves it alone and doesn't write its address again: see [disabled records](configuration.md#disabled-records). The same goes for a record of another type with the same name, such as a CNAME.
- **The TTL** is at most a day. Without one, the gateway answers with its own.
- **`zone`** only completes a name written alone, such as `nas`; UniFi itself has no zones.

## Discovery plugin

```yaml
plugins:
  gateway:
    type: unifi
    every: 1m
    url: https://192.168.1.1
    api_key: ${file:unifi_api_key_read}
    tls_fingerprint: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

The keys are in the [configuration reference](reference/configuration.md#type-unifi).

For each client connected to the gateway, UniFi's own devices included, it reads:

- **Its IPv4 address and its IPv6 addresses**, where UniFi knows them.
- **Two names**: the host name the client gave the gateway's DHCP server, and the name you gave it in UniFi. Names are lowercased, and spaces and underscores become hyphens, as in `living-room-tv`. A name with a character no host name can have, such as an apostrophe, is skipped.

UniFi doesn't always know a client's IPv6 addresses, especially its privacy addresses, so keep ipv6ddns's own discovery on as well.

## Its public addresses

The gateway can send its public addresses to an ipv6ddns [push source](sources.md#a-routers-updates): for example the network's public IPv4, for an A record beside a device's IPv6. In *Settings → Internet → Dynamic DNS*, add a *custom* service, with the server and path from the [routers' table](sources.md#a-routers-updates).
