# MikroTik

ipv6ddns works with MikroTik RouterOS in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps static DNS records (`/ip/dns/static`) on the router for the hosts it discovers, such as `nas.lan`. Every device that uses the router as its DNS server can then reach them by name.
2. **[Discovery plugin](#discovery-plugin):** it reads the router's neighbor tables and DHCP leases, including the names the hosts gave.
3. **[Container](#running-as-a-container-on-routeros):** it runs on the router itself, so you need no separate server.

For example, run ipv6ddns in a container on the router, with the plugin and the provider. When your NAS and cameras come online, it finds them and gives them names in the router's DNS, such as `nas.lan` and `cam.lan`, for every Wi-Fi client to use.

## Logging in

The provider and the plugin both use the RouterOS API.

- **The API service.** Enable `api` (port 8728) or, better, `api-ssl` (port 8729) under `/ip/service`. Without a port in `address`, ipv6ddns uses 8728, or 8729 with `tls`.
- **A user for each.** The plugin only reads, so give it a read-only user, optionally limited to the address ipv6ddns connects from:
  ```
  /user group add name=ipv6ddns-discovery policy=read,api
  /user add name=ipv6ddns-discovery group=ipv6ddns-discovery address=192.168.88.10/32 password=...
  ```
  The provider needs `read`, `write` and `api`, since it changes `/ip/dns/static`. Give it a separate user, so the plugin's user can't change the router.
- **The plugin logs in once and keeps its connection** for its next readings, when they are less than five minutes apart. RouterOS writes a user's last login time to its flash at every login, so a login a minute would wear it for nothing. If the connection closes, as when the router restarts, the plugin logs in again at its next reading. A password changed on the router is asked for only then.

How the connection is secured:

- **`tls: true` with `tls_fingerprint`:** only that certificate is accepted, whatever its names and dates. Use this for the self-signed certificate RouterOS makes. The fingerprint is the certificate's SHA-256, 64 hex digits; colons are allowed.
- **`tls: true` alone:** the router's certificate must be one the system trusts, which RouterOS's self-signed one is not.
- **Without `tls`:** the plain `api` service, and the password crosses the network unencrypted.

`tls_fingerprint` without `tls: true` is an error. If the router presents another certificate, the error shows the fingerprint it got. To read it beforehand:

```bash
openssl s_client -connect 192.168.88.1:8729 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

## DNS provider

```yaml
zones:
  myrouter:
    provider: mikrotik
    address: 192.168.88.1
    tls: true
    tls_fingerprint: "0B:30:55:7A:9F:C4:E9:0E:33:58:7D:A2:C7:EC:11:36:5B:80:A5:CA:EF:14:39:5E:83:A8:CD:F2:17:3C:61:86"
    username: ipv6ddns
    password: ${ROUTER_PASSWORD}
    # Appended to a name written without it, giving nas.lan
    zone: lan
    # The TTL of the records: 5m if not set
    ttl: 5m
```

The keys are in the [providers reference](reference/providers.md#mikrotik). [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

- **One static record for each address.**
- **A record you disabled is yours.** ipv6ddns leaves it alone: see [disabled records](configuration.md#disabled-records).
- **Names are case-sensitive on RouterOS.** ipv6ddns writes every name in lower case, but RouterOS matches records by exact spelling, so a record such as `NAS.lan` (written by hand or by an earlier version) is left alone and still answered. Remove it by hand: `/ip dns static remove [find name="NAS.lan"]`.

## Discovery plugin

Use the plugin when ipv6ddns can't see all the network's traffic itself, such as in a container or on another segment. On the router itself it is the most reliable choice, since it reads the router's own tables.

```yaml
plugins:
  mikrotik-router:
    type: mikrotik
    every: 1m
    address: 192.168.88.1
    username: ipv6ddns-discovery
    password: ${ROUTER_PASSWORD}
    tls: true
    tls_fingerprint: "0B:30:55:7A:9F:C4:E9:0E:33:58:7D:A2:C7:EC:11:36:5B:80:A5:CA:EF:14:39:5E:83:A8:CD:F2:17:3C:61:86"
```

The keys are in the [configuration reference](reference/configuration.md#type-mikrotik).

What it reads:

- **The neighbor tables**: `/ipv6/neighbor/print`, and `/ip/arp/print` for IPv4.
- **The DHCP server's leases**, `/ip/dhcp-server/lease/print`. Their names become the hosts' [names](discovery.md#names).

If the router refuses a table, such as the IPv6 neighbors when the `ipv6` package is off, the plugin treats it as empty and warns once.

## Running as a container on RouterOS

RouterOS v7.4 and later can run ipv6ddns as a container:

1. **Enable containers**, as the [MikroTik Container documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/84901929/Container) describes.
2. **Create a VETH interface and bridge it to your LAN.** With an external DNS provider, such as Cloudflare or Route 53, the container also needs internet access through it, by NAT masquerade or routing.
3. **Upload your `config.yaml`** to the router, over SFTP or by dragging it into Files in WinBox.
4. **Create and start the container** from `ghcr.io/miguelangel-nubla/ipv6ddns:latest`, with the configuration mounted at `/config.yaml`.

> [!TIP]
> On the router, use the [discovery plugin](#discovery-plugin) rather than relying on ipv6ddns's own discovery through the VETH. Its own discovery works if the VETH is bridged correctly, but the plugin is more efficient and reliable.

- **Storage:** keep the image on external storage (USB or SD) if you can; it may be larger than the free internal flash.
- **Flash wear:** ipv6ddns keeps its state in memory, and a plain configuration writes nothing. These features write to `state_dir` (see [the state files](configuration.md#state)), each when it changes, except the hosts, every five minutes:
  - a `push` source, or another source with `remember`;
  - `discovery.remember`;
  - a zone's `remove_orphans`;
  - `blocklists`;
  - `acme` certificates;
  - a resolver's dynamic updates (names and challenges);
  - `homeassistant.key_provisioning`, which keeps Home Assistant's key in `homeassistant.state`, with a lock file. Give the device a [`key`](home-assistant-integration.md#the-key) you set by hand to avoid it.
