# MikroTik integration

ipv6ddns works with MikroTik RouterOS in three ways, which you can use separately or together:

1. **[DNS provider](#dns-provider):** it keeps static DNS records (`/ip/dns/static`) on the router for the hosts it discovers, for example `nas.lan` -> `fd00::1`.
2. **[Discovery plugin](#discovery-plugin):** it reads the router's neighbor tables to find the hosts of the network. It finds the hosts of both families.
3. **[Container host](#running-as-a-container-on-routeros):** it runs on the router itself, so you need no separate server.

For example, you run ipv6ddns in a container on your MikroTik router. When your NAS and your IoT devices come online, it finds them and at once gives them local names in the router's DNS, such as `nas.lan` and `cam.lan`. All your Wi-Fi clients can then reach them by name.

## Discovery plugin

The MikroTik discovery plugin reads the router's neighbor tables to find the active hosts. Use it when ipv6ddns runs somewhere that doesn't see all the network's traffic, for example in a container or on a different segment. It is also the convenient choice when ipv6ddns runs as a container on RouterOS itself.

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

How the connection is secured depends on two keys:

- **`tls: true` alone:** the router's certificate must be one the system trusts. That fails for the self-signed certificate RouterOS makes itself.
- **`tls: true` with `tls_fingerprint`:** only that certificate is accepted, whatever its names and dates. Use this for a self-signed certificate. The fingerprint is 64 hex digits, and colons are allowed.
- **Without `tls`:** the plugin uses the plain `api` service, and the password crosses the network unencrypted.
- **`tls_fingerprint` without `tls: true`** is an error.

Without a port in `address`, the plugin and the provider use the API's: 8728, or 8729 with `tls`. When the router shows another certificate than the one of `tls_fingerprint`, the error says the fingerprint it shows. To read it before, run:

```bash
openssl s_client -connect 192.168.88.1:8729 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

### Requirements

- **An API user.** The plugin only reads the neighbor tables, `/ipv6/neighbor/print`, and `/ip/arp/print` for IPv4, and the DHCP server's leases, `/ip/dhcp-server/lease/print`. A table the router refuses, as the IPv6 neighbors where the `ipv6` package is off, is read as empty, with a warning once. Give it a dedicated read-only user, and optionally limit that user to the address ipv6ddns connects from:
  ```
  /user group add name=ipv6ddns-discovery policy=read,api
  /user add name=ipv6ddns-discovery group=ipv6ddns-discovery address=192.168.88.10/32 password=...
  ```
  If the same router is also the DNS provider, use a separate user for the provider (see below). The plugin's user then can't change the router.
- **The API service.** Make sure the `api` service (port 8728) or the `api-ssl` service (port 8729) is enabled under `/ip/service`.

## DNS provider

The MikroTik provider updates static DNS entries (`/ip/dns/static`) on your router. Use it to resolve your hosts' names locally, through the router's DNS.

### Configuration

```yaml
zones:
  myrouter:
    provider: mikrotik
    # With a port, unless it is the API's: 8728, or 8729 with TLS
    address: 192.168.88.1
    # Recommended: the API over TLS, the router's service api-ssl
    tls: true
    # The SHA-256 of the router's certificate, for the self-signed one RouterOS makes: only
    # that certificate is accepted, and tls must be true
    tls_fingerprint: "0B:30:55:7A:9F:C4:E9:0E:33:58:7D:A2:C7:EC:11:36:5B:80:A5:CA:EF:14:39:5E:83:A8:CD:F2:17:3C:61:86"
    username: ipv6ddns
    password: ${ROUTER_PASSWORD}
    # What a name written without it is completed with, as nas.lan
    zone: lan
    # The TTL of the records: 5m without it
    ttl: 5m
```

The provider's keys are in the [reference](reference/providers.md#mikrotik). [Every device by name, in your router's DNS](guides/router-dns.md) is the whole setup.

### Requirements

- **An API user.** Create a user on the router with the `read`, `write` and `api` permissions. `write` is needed to manage `/ip/dns/static`.
- **The API service.** The same as for the [discovery plugin](#requirements).

### Limitations

- **Upper and lower case are part of a name on RouterOS.** ipv6ddns writes every name in lower case, as DNS tells no case apart. RouterOS finds the records to change by the exact letters of the name, so a record of the same name in other letters, as `NAS.lan`, written by hand or by an earlier version, is left as it is, and still answered. Remove it by hand: `/ip dns static remove [find name="NAS.lan"]`.

## Running as a container on RouterOS

You can run ipv6ddns on the MikroTik router itself, with the Container feature of RouterOS v7.4 and later.

### 1. Enable container support

Follow the [MikroTik Container documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/84901929/Container) to enable and configure the container feature.

### 2. Configure network

Create a VETH interface and bridge it to your LAN, so the container can see the network's traffic. Without plugins, NDP discovery depends on this.

> [!NOTE]
> If you use an external DNS provider, such as Cloudflare or Route53, the container needs internet access through this VETH interface, for example with NAT masquerade or proper routing.

> [!TIP]
> On the router itself, prefer the [MikroTik discovery plugin](#discovery-plugin) to active discovery. Active discovery works if the VETH is bridged correctly, but the plugin is more efficient and reliable here, because it reads the router's internal tables.

### 3. Mount configuration

Upload your `config.yaml` to the router, for example over SFTP, or by dragging it into Files in WinBox.

### 4. Create and start the container

Create a container with this image, and mount the configuration file at `/config.yaml`:

`ghcr.io/miguelangel-nubla/ipv6ddns:v0`

### Notes

- **Writes to disk:** ipv6ddns keeps its state in memory, and writes to `state_dir` only what a part of the configuration asks to keep: the addresses of a `push` source, and of another source with `remember`, with `discovery.remember` the hosts found, with a zone's `remove_orphans` the names it wrote, the copies of `blocklists`, the certificates of `acme`, the names and challenges a resolver's dynamic updates keep (see [the state files](configuration.md#state)), and with `homeassistant.key_provisioning`, the key Home Assistant gives, in `homeassistant.state`, with a lock file beside it. Each is written when it changes, but the hosts, every five minutes. A configuration without those writes nothing, and causes no wear on internal flash. For Home Assistant, give the device a `key` that you set by hand instead: see [the Home Assistant integration](home-assistant-integration.md#the-key).
- **Where to store the image:** external storage (USB or SD) is still recommended, because the container image may be larger than the free internal flash of many devices.
