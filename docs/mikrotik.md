# MikroTik integration

ipv6ddns works with MikroTik RouterOS in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps static DNS records (`/ip/dns/static`) on the router for the hosts it discovers, for example `nas.lan` -> `fd00::1`.
2. **[Discovery plugin](#discovery-plugin):** it reads the router's neighbor tables to find the hosts on the network, over both IPv4 and IPv6.
3. **[Container host](#running-as-a-container-on-routeros):** it runs on the router itself, so you need no separate server.

For example, you run ipv6ddns in a container on your MikroTik router. When your NAS and your IoT devices come online, it finds them and at once gives them local names in the router's DNS, such as `nas.lan` and `cam.lan`. All your Wi-Fi clients can then reach them by name.

## Discovery plugin

The MikroTik discovery plugin reads the router's neighbor tables to find the active hosts. Use it when ipv6ddns runs somewhere that doesn't see all the network's traffic, for example in a container or on a different segment. It is also the easiest choice when ipv6ddns runs as a container on RouterOS itself.

### Configuration

```yaml
plugins:
  mikrotik-router:
    type: mikrotik
    every: 1m
    address: 192.168.88.1
    username: ipv6ddns-discovery
    password: ${ROUTER_PASSWORD}
    tls: true
    # The SHA-256 of the router's certificate: needed for the self-signed one RouterOS makes
    tls_fingerprint: "0B:30:55:7A:9F:C4:E9:0E:33:58:7D:A2:C7:EC:11:36:5B:80:A5:CA:EF:14:39:5E:83:A8:CD:F2:17:3C:61:86"
```

The plugin's keys are in the [reference](reference/configuration.md#type-mikrotik).

Two keys decide how the connection is secured:

- **`tls: true` with `tls_fingerprint`:** only that certificate is accepted, whatever its names and dates. Use this for the self-signed certificate RouterOS makes. The fingerprint is 64 hex digits; colons are allowed.
- **`tls: true` alone:** the router's certificate must be one the system trusts, which the self-signed one RouterOS makes is not.
- **Without `tls`:** the plugin uses the plain `api` service, and the password crosses the network unencrypted.
- **`tls_fingerprint` without `tls: true`** is an error.

Without a port in `address`, the plugin and the provider use the API port: 8728, or 8729 with `tls`. If the router presents a different certificate from the one in `tls_fingerprint`, the error shows the fingerprint it got. To read the fingerprint beforehand, run:

```bash
openssl s_client -connect 192.168.88.1:8729 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

### Requirements

- **An API user.** Give the plugin a dedicated read-only user, and optionally limit that user to the address ipv6ddns connects from:
  ```
  /user group add name=ipv6ddns-discovery policy=read,api
  /user add name=ipv6ddns-discovery group=ipv6ddns-discovery address=192.168.88.10/32 password=...
  ```
  The plugin only reads the neighbor tables (`/ipv6/neighbor/print`, and `/ip/arp/print` for IPv4) and the DHCP server's leases (`/ip/dhcp-server/lease/print`). If the router refuses a table, such as the IPv6 neighbors when the `ipv6` package is off, the plugin treats it as empty and warns once. If the same router is also the DNS provider, give the provider a separate user (see below), so the plugin's user can't change the router.
- **The API service.** Make sure the `api` service (port 8728) or the `api-ssl` service (port 8729) is enabled under `/ip/service`.

## DNS provider

The MikroTik provider keeps static DNS entries (`/ip/dns/static`) on your router, so the router's DNS resolves your hosts' names locally.

### Configuration

```yaml
zones:
  myrouter:
    provider: mikrotik
    # Add a port only if it isn't the API's default: 8728, or 8729 with TLS
    address: 192.168.88.1
    # Recommended: the API over TLS, the router's api-ssl service
    tls: true
    # The SHA-256 of the router's certificate, for the self-signed one RouterOS makes:
    # only that certificate is accepted, and tls must be true
    tls_fingerprint: "0B:30:55:7A:9F:C4:E9:0E:33:58:7D:A2:C7:EC:11:36:5B:80:A5:CA:EF:14:39:5E:83:A8:CD:F2:17:3C:61:86"
    username: ipv6ddns
    password: ${ROUTER_PASSWORD}
    # Appended to a name written without it, giving nas.lan
    zone: lan
    # The TTL of the records: 5m if not set
    ttl: 5m
```

The provider's keys are in the [reference](reference/providers.md#mikrotik). [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

### Requirements

- **An API user.** Create a user on the router with the `read`, `write` and `api` permissions. `write` is needed to manage `/ip/dns/static`.
- **The API service.** The same as for the [discovery plugin](#requirements).

### Limitations

- **Upper and lower case are part of a name on RouterOS.** ipv6ddns writes every name in lower case, since DNS is case-insensitive. RouterOS matches records by the exact spelling of the name, so a record with the same name in other case, such as `NAS.lan` (written by hand or by an earlier version), is left alone and still answered. Remove it by hand: `/ip dns static remove [find name="NAS.lan"]`.

## Running as a container on RouterOS

You can run ipv6ddns on the MikroTik router itself, with the Container feature of RouterOS v7.4 and later.

### 1. Enable container support

Follow the [MikroTik Container documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/84901929/Container) to enable and configure the container feature.

### 2. Configure network

Create a VETH interface and bridge it to your LAN, so the container can see the network's traffic. Without a plugin, NDP discovery depends on this.

> [!NOTE]
> If you use an external DNS provider, such as Cloudflare or Route53, the container needs internet access through this VETH interface, for example with NAT masquerade or proper routing.

> [!TIP]
> On the router itself, prefer the [MikroTik discovery plugin](#discovery-plugin) to active discovery. Active discovery works if the VETH is bridged correctly, but the plugin is more efficient and reliable, because it reads the router's internal tables.

### 3. Mount configuration

Upload your `config.yaml` to the router, for example over SFTP, or by dragging it into Files in WinBox.

### 4. Create and start the container

Create a container with this image, and mount the configuration file at `/config.yaml`:

`ghcr.io/miguelangel-nubla/ipv6ddns:latest`

### Notes

- **Writes to disk:** ipv6ddns keeps its state in memory. A configuration that uses none of the features below writes nothing, and causes no wear on internal flash. These write to `state_dir` (see [the state files](configuration.md#state)):
  the addresses of a `push` source, or of another source with `remember`; the hosts found, with `discovery.remember`; the names a zone wrote, with its `remove_orphans`; the copies of `blocklists`; the `acme` certificates; the names and challenges a resolver's dynamic updates keep; and, with `homeassistant.key_provisioning`, the key Home Assistant gives, in `homeassistant.state`, with a lock file beside it.
  Each is written when it changes, except the hosts, which are written every five minutes. For Home Assistant, avoid the write by giving the device a `key` you set by hand: see [the Home Assistant integration](home-assistant-integration.md#the-key).
- **Where to store the image:** external storage (USB or SD) is still recommended, because the container image may be larger than the free internal flash on many devices.
