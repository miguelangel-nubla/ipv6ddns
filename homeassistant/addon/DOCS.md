# Home Assistant app: ipv6ddns

[ipv6ddns](https://github.com/miguelangel-nubla/ipv6ddns) gives every device
on your network a DNS name, and keeps the name right when the device's
addresses change: a new IPv6 prefix from your ISP, a new address on a device,
a new public IPv4 for the network. It finds the hosts on the network, then
keeps their names at your DNS provider or your router, or answers for them
itself as the LAN's DNS server.

All of its documentation is at [ipv6ddns.com](https://ipv6ddns.com).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/miguelangel-nubla/ipv6ddns/main/docs/images/architecture-dark.svg">
  <img src="https://raw.githubusercontent.com/miguelangel-nubla/ipv6ddns/main/docs/images/architecture-light.svg" alt="ipv6ddns, a single instance anywhere on the LAN, finds the devices on your network, such as a server, a camera, a laptop or a printer, with no software on them, and keeps a DNS name pointing at each: at your DNS provider, in your router, or in its own DNS server. When a device's address changes, its name follows: server.mydomain.com has its AAAA record move from 2001:db8:1::a to 2001:db8:2::a, and its A record from 203.0.113.7 to 203.0.113.9; and a name on the LAN too: printer.mydomain.com keeps its AAAA record, of the ULA address fd12:3456:789a::20, and has its A record move from 192.168.1.20 to 192.168.1.35.">
</picture>

Home Assistant used to call apps add-ons. This is the same thing.

**Already running ipv6ddns?** You don't need the app. Use the app only to run
ipv6ddns on the Home Assistant machine itself. If ipv6ddns runs anywhere else
on your network, such as in Docker, on a NAS or router, or as a plain binary,
add a `homeassistant` block to its `config.yaml`. Home Assistant then adds it
as an ESPHome device; every Home Assistant already has that integration, so
there's nothing to install. See the
[integration](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/home-assistant-integration.md).

## Installation

1. Add this app repository to Home Assistant, as its
   [README](https://github.com/miguelangel-nubla/hassio-repository) says, and
   install ipv6ddns.
2. Start the app. It writes a starting `config.yaml` in its folder,
   `addon_configs/<id>_ipv6ddns` (`app_configs` in recent versions of Home
   Assistant), and starts discovering. Its page lists the hosts on your
   network, with their MAC addresses.
3. Edit that `config.yaml` with the File editor or Studio Code Server app,
   and restart the app.

For common setups, such as every machine on the network by name, see the
[guides for the app](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/guides/home-assistant/README.md).

## Configuration

Every setting is in `config.yaml`, as in any other install of ipv6ddns; the
app has no options of its own. The
[configuration documentation](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/configuration.md)
describes the file.

- **Secrets.** The app sees a file next to `config.yaml` as
  `/config/<file>`. To keep a token out of `config.yaml`, put it in a file and
  write `${file:/config/cloudflare_token}`.
- **The log level** is `log.level`: `debug`, `info`, `warn` or `error`.
  The starting configuration sets `info`.

Keep these lines from the starting configuration. They serve the report on
[the app's page](#the-apps-page):

<!-- part -->
```yaml
listeners:
  app:
    listen:
      - http://172.30.32.1:8053
web:
  listeners:
    - app
```

## Upgrading

Before you update the app, read
[upgrading](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/migration.md)
for what to change, newest version first. Coming from 0.31, the app doesn't
start until you rewrite `config.yaml`, or remove it so the app writes the
starting one.

## Publishing Home Assistant itself

To publish Home Assistant, use `self: true` in a task's `hosts`. It takes the
addresses of the machine the app runs on, which are Home Assistant's and its
apps' addresses, so there's no MAC to look up.

This example is the starting configuration plus a task, its source and its
zone. It publishes the machine's stable public IPv6 addresses, and the
network's public IPv4 for a router that forwards a port to the machine:

```yaml
listeners:
  app:
    listen:
      - http://172.30.32.1:8053
  homeassistant:
    listen:
      - esphome://6053
web:
  listeners:
    - app
homeassistant:
  listeners:
    - homeassistant
  key_provisioning: true
log:
  level: info
discovery:
  exclude_interfaces:
    - hassio
    - docker0
    - "veth*"

sources:
  wan:
    type: dns
tasks:
  homeassistant:
    hosts:
      - self: true
        address:
          type:
            - global
            - "!temporary"
    sources:
      - wan
    names:
      cloudflare:             # ha.example.com
        - ha
zones:
  cloudflare:
    provider: cloudflare
    token: ${file:/config/cloudflare_token}
    zone: example.com
    ttl: 1h
```

This one task can carry the names of all your apps, such as `ha`, `mqtt` and
`nodered`:

- Home Assistant, and the apps on the host's network, have the host's
  addresses.
- The other apps have their own addresses, but on `hassio`, a network inside
  the host that nothing outside can reach. From outside, you reach them at the
  host's addresses, on the ports they publish.

For a local DNS, use the machine's LAN address instead: `self: true` with
`address` `family` `4` and `type` `private`. The other filters and options are in
[filtering](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/filtering.md).

## In Home Assistant

The starting configuration makes ipv6ddns an ESPHome device in Home
Assistant, with `key_provisioning: true`. Home Assistant finds the device
under *Settings → Devices & services → Discovered*. When you add it, Home
Assistant makes an encryption key and gives it to the device, as it does for
ESPHome devices. The app keeps the key in `homeassistant.state`, in the
`state` folder inside its folder, so it survives restarts and updates.

The device shows each name's addresses, its last update and any problem with
the update. It also shows the number of hosts discovered, and has a button to
update now. In the other direction, `homeassistant` sources can read your
entities, such as a router's WAN address. See the
[integration](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/home-assistant-integration.md).

## The app's page

The app's page shows the ipv6ddns report: the names and their records, and
the hosts discovered.

The report is served only to Home Assistant, not to your network, at
`172.30.32.1:8053`: the address where Home Assistant's Supervisor reaches the
app. The `app` listener in the starting `config.yaml` sets that address.

## Network

The app runs on the host's network, with the `NET_RAW` capability, so
discovery hears and probes the network just as ipv6ddns would running directly
on the host. The
[plugins](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/discovery.md#plugins)
can read your routers' tables as well.

The starting configuration excludes the bridges of Home Assistant's own
containers, `hassio`, `docker0` and `veth*`, with
`discovery.exclude_interfaces`. Keep that setting.

## Encrypted DNS

With a certificate, the resolver can answer the network over DNS over TLS,
HTTPS and QUIC: see
[encrypted DNS for the clients](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/dns-encryption.md#encrypted-dns-for-the-clients).
The app sees Home Assistant's `ssl` folder, where the Let's Encrypt app writes
its certificates, at `/ssl`. Add these to the configuration:

<!-- part -->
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
    certificate: /ssl/fullchain.pem
    key: /ssl/privkey.pem
```

The app reads the two files as its own user, uid 65532, because it rereads
them when they are renewed: see
[what it runs as](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/installation.md#what-it-runs-as).
If the key is readable only by root, the app doesn't start, and the log says
which file.

The certificate must be for the name the clients use, such as
`dns.lan.example.com`. Ask the Let's Encrypt app for it with its DNS
challenge. Or let ipv6ddns get and renew it itself with
[`acme`](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/dns-encryption.md#a-certificate-from-lets-encrypt),
which keeps it in the app's folder.

Port 443 may already be taken on the Home Assistant machine, by an app such
as NGINX. Then give DNS over HTTPS another port, with the machine's address,
such as `https://192.168.1.2:8443`.

## A router's updates

A [push source](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/sources.md#a-routers-updates)
takes the addresses your router sends, as it would to a DynDNS service,
through the web server. The starting configuration serves the web server only
to Home Assistant, so add the machine's LAN address for the router to reach
it:

<!-- part -->
```yaml
listeners:
  app:
    listen:
      - http://172.30.32.1:8053
      - http://192.168.1.2:8053
web:
  listeners:
    - app
```
