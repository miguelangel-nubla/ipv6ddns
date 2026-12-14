# ipv6ddns

[![build](https://img.shields.io/github/actions/workflow/status/miguelangel-nubla/ipv6ddns/release.yaml?label=build)](https://github.com/miguelangel-nubla/ipv6ddns/actions/workflows/release.yaml)
[![release](https://img.shields.io/github/v/release/miguelangel-nubla/ipv6ddns?color=blue)](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest)

**DNS names for every device on your network, on the LAN and on the internet, wherever its addresses move.**

The documentation is at **[ipv6ddns.com](https://ipv6ddns.com)**, and in [docs](docs/README.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" alt="ipv6ddns, a single instance anywhere on the LAN, finds the devices on your network, such as a server, a camera, a laptop or a printer, with no software on them, and keeps a DNS name pointing at each: at your DNS provider, in your router, or in its own DNS server. When a device's address changes, its name follows: server.mydomain.com has its AAAA record move from 2001:db8:1::a to 2001:db8:2::a, and its A record from 203.0.113.7 to 203.0.113.9; and a name on the LAN too: printer.mydomain.com keeps its AAAA record, of the ULA address fd12:3456:789a::20, and has its A record move from 192.168.1.20 to 192.168.1.35.">
</picture>

ipv6ddns finds every host on your LAN, over IPv6 and IPv4, and keeps a DNS name pointing at each one. The names can live at your DNS provider, at your router, or in ipv6ddns itself, acting as the LAN's DNS server. You install nothing on the devices and need no static addresses.

- **Dynamic DNS for any device.** A server, a camera or a container is found by its MAC address, and its name is kept up to date at Cloudflare, Route 53, deSEC, Hetzner, Porkbun, DigitalOcean, Gandi, OVH, DuckDNS and others. The name can carry the network's public IPv4 next to the device's IPv6. When your ISP changes the IPv6 prefix, or a laptop picks a new address, `myserver.example.com` keeps working.
- **Every machine by name, with nothing to set per host.** Each host gets the name it calls itself, such as `printer.lan.example.com` or `laptop.lan.example.com`. Names appear and disappear as hosts come and go.
- **The LAN's DNS server, if you want one.** ipv6ddns can answer those names itself, along with records you write and the reverse names. It forwards every other query, over TLS or HTTPS if you like, and caches the answers.

It runs on one machine on the network. It can also run as a [Home Assistant app](homeassistant/addon/DOCS.md) (formerly called an add-on), which makes it a device in Home Assistant too.

## Features

**Finding the devices**

- **Nothing on the devices, no static addresses.** Each host is found by its MAC, over IPv6 and IPv4: [discovery](docs/discovery.md#families).
- **The names the hosts call themselves**, heard over mDNS, LLMNR, NetBIOS, SSDP, WS-Discovery, DHCP and LLDP: [names](docs/discovery.md#names).
- **A name for every host, with nothing to write per host**, by `{hostname}`, `{n}` and `{mac}`: [names by the hosts' names](docs/hostnames.md).
- **Plugins for the routers**, MikroTik, OpenWrt, pfSense, OPNsense, UniFi, and Linux and NixOS, which find the hosts of other VLANs and read the DHCP leases: [plugins](docs/discovery.md#plugins).
- **The networks and their routers**, from the routers' advertisements: [networks](docs/discovery.md#networks).
- **The services each host announces** over mDNS, as `_ipp._tcp` or `_googlecast._tcp`, which filters can ask for: [services](docs/discovery.md#services).

**Choosing the addresses**

- **Filters** by the kind of address (global, stable, temporary, ULA…), by prefix, by service, and by where an address was seen: [filtering](docs/filtering.md).
- **`--explain`** says why each address of a host is taken or left: [why](docs/filtering.md#why-an-address-is-taken-or-left).
- **The addresses of a prefix on its way out leave their names** as soon as the router says so, with no address to wait for: [`deprecated`](docs/filtering.md#address).
- **Multi-WAN**: one name on a network of several ISPs, or a name for each: [the guide](docs/guides/multi-wan.md).

**Where the names go**

- **DNS providers**: Cloudflare, Route 53, deSEC, Hetzner, Porkbun, DigitalOcean, Gandi, OVH and DuckDNS, and any server of RFC 2136 updates, as BIND: [providers](docs/reference/providers.md).
- **The DNS of your router or your DNS server**: MikroTik, OpenWrt, OPNsense, pfSense, UniFi, AdGuard Home, Pi-hole, Technitium, Windows DNS and Gravity: [your router's DNS instead](docs/guides/network-wide-names.md#your-routers-dns-instead).
- **Your own records are left alone**, and a record you disabled stays as you left it: [disabled records](docs/configuration.md#disabled-records).
- **Two instances can keep one name**, so that one stands in for the other: [one name kept by two instances](docs/installation.md#one-name-kept-by-two-instances).

**Addresses without a MAC**

- **The network's public IPv4**, asked of public DNS or web services: [the public IPv4](docs/sources.md#the-public-ipv4).
- **A push API**: a script puts its addresses at `/push/<source>`, one per line, with `PUT`, or takes them away with `DELETE`, with a Bearer token, an answer in JSON, and a `lifetime` after which they go: [a script's updates](docs/sources.md#a-scripts-updates).
- **dyndns2's `/nic/update`**, for the dynamic DNS a router already has: [a router's updates](docs/sources.md#a-routers-updates).
- **RFC 2136 updates signed with TSIG**, from a VPS or a router: [a key's updates](docs/sources.md#a-keys-updates).
- **Addresses you write**, and **the state of a Home Assistant entity**: [fixed addresses](docs/sources.md#a-name-with-fixed-addresses), [an entity's addresses](docs/home-assistant-integration.md#an-entitys-addresses).

**Its own DNS server**

- **Zones of the names it finds**, changed in memory the moment an address does, with records of your own: [a zone](docs/resolver.md#a-zone).
- **DNS over TLS, over HTTPS (HTTP/1.1 and HTTP/2), and over QUIC** for the clients: [encrypted DNS](docs/resolver.md#encrypted-dns-for-the-clients).
- **DDR** (RFC 9462): a client set to the plain address finds the encrypted transports by itself: [discovery by the clients](docs/resolver.md#discovery-by-the-clients).
- **DNR** (RFC 9463): ipv6ddns tells the clients its encrypted resolver in router advertisements of its own, beside the router's, with `announce: true`, and the docs give what to tell them by DHCP, so they check the certificate for the resolver's name: [announced by ipv6ddns](docs/resolver.md#announced-by-ipv6ddns), [discovery by the network](docs/resolver.md#discovery-by-the-network).
- **Several resolvers on one port**, each for the name the client asks in its TLS handshake, as one for the children with its own blocking: [several listeners on one port](docs/resolver.md#several-listeners-on-one-port).
- **Encrypted upstream servers**, over TLS or HTTPS: [encrypted upstream servers](docs/resolver.md#encrypted-upstream-servers).
- **A cache that asks again before an answer expires, and answers stale when upstream fails**: [the cache](docs/resolver.md#the-cache).
- **Blocklists**, downloaded and kept up to date: [blocking](docs/resolver.md#blocking).
- **Reverse names** of every address it has a name for: [reverse names](docs/resolver.md#reverse-names).
- **A domain forwarded** to the server that knows it: [forwarding a domain](docs/resolver.md#forwarding-a-domain).
- **Who it answers**, by network, or by the addresses a task has now, as a laptop's wherever it is: [`allow`](docs/resolver.md#allow).
- **RFC 2136 dynamic updates signed with TSIG**, each key allowed only what its permissions say: [dynamic updates](docs/resolver.md#dynamic-updates).
- **The names your DHCP server gives**, from Kea or ISC dhcpd: [the guide](docs/guides/dhcp-server-names.md).
- **Two or more instances as one DNS service**, for when a machine is down: [several resolvers](docs/resolver.md#several-resolvers).

**Certificates**

- **Its own, from Let's Encrypt**, by the DNS challenge, renewed, and taken without a restart: [a certificate from Let's Encrypt](docs/resolver.md#a-certificate-from-lets-encrypt).
- **Your other machines' certificates, each for its own names alone.** certbot, lego or acme.sh on a NAS or a reverse proxy gets its certificate through ipv6ddns, with a key of its own. The machine never holds your DNS provider's token, which can change the whole zone, and its key writes the challenge of its own names and of no other: `a.example.com` can't get a certificate for `b.example.com`: [certificates for other machines](docs/guides/certificates-for-other-machines.md), [permissions](docs/resolver.md#permissions).

**Running it**

- **Alerts of rogue routers and DHCP servers, ARP and NDP spoofing, and address conflicts**, from what discovery already hears, sent to an [Apprise API](https://github.com/caronc/apprise-api) server, and so to Discord, Slack, Telegram, Gotify, ntfy, email and the rest, or to a webhook as JSON, and shown as problems on the Home Assistant device: [alerts](docs/alerts.md).
- **Least privilege**: it gives root up at its start, and keeps only `CAP_NET_RAW`, with `CAP_NET_BIND_SERVICE` for a port under 1024 on the host's network: [what it runs as](docs/installation.md#what-it-runs-as).
- **An image of ipv6ddns alone**, with no shell, and its own health check, `--health`: [with Docker Compose](docs/installation.md#with-docker-compose), [flags](docs/installation.md#flags).
- **A web report, the same in the terminal with `--live`, `/status.json`, and Prometheus metrics at `/metrics`**: [the web report](docs/installation.md#the-web-report).
- **The report over HTTPS**, on the same port as DNS over HTTPS if you like: [over HTTPS](docs/installation.md#over-https).
- **What it knew, kept across a restart**, if you like: the hosts found, so a restart publishes them at once, [`discovery.remember`](docs/discovery.md#after-a-start); a source's last addresses, while its service is still down, [`remember`](docs/sources.md#runs); and the records of names that nothing has any more, removed at the start, [`remove_orphans`](docs/hostnames.md#when-a-host-leaves).
- **`--check`** tells every problem of the configuration at once, each with what to write instead: [validation](docs/configuration.md#validation).
- **Secrets** from the environment, `${NAME}`, or from files, `${file:PATH}`: [secrets](docs/configuration.md#secrets).
- **A device in Home Assistant**, through the ESPHome integration it already has: each name's addresses, its last update and its problem, and a button to update now: [the integration](docs/home-assistant-integration.md).
- **Wherever you run things**: packages for Debian, Fedora, Arch and Alpine that install a service, a NixOS module, Homebrew, Docker, a Home Assistant app, and a container on RouterOS: [installation](docs/installation.md), [on RouterOS](docs/mikrotik.md#running-as-a-container-on-routeros).

## What you can do with it

| You want | Start here |
|---|---|
| Every machine on the network reachable by name, from every device | [Guide: every machine on the network by name](docs/guides/network-wide-names.md) |
| A server's public name kept up to date when its IPv6 prefix changes | [Quick start](#quick-start), then [filtering](docs/filtering.md) to choose which of its addresses |
| Home Assistant itself at a public name, such as `ha.example.com` | [The app: publishing Home Assistant](homeassistant/addon/DOCS.md#publishing-home-assistant-itself) |
| The names in your router's DNS: MikroTik, OpenWrt, OPNsense, pfSense, UniFi | [Your router's DNS instead](docs/guides/network-wide-names.md#your-routers-dns-instead), and the [providers reference](docs/reference/providers.md) |
| A DNS server for the LAN, with your own records | [The resolver](docs/resolver.md) |
| The network's public IPv4 under the same name as the IPv6 | [Sources](docs/sources.md) |

There is more in the [guides](docs/guides/README.md), and in the [guides for the Home Assistant app](docs/guides/home-assistant/README.md).

## What it looks like

The web report, or `--live` in a terminal, shows each name, with its addresses, the tasks that give it, and the state of its updates, then what each task took, each host found, with its names, how each address was seen, and the network it is in with the router that network belongs to, and the built-in DNS server if you use it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.svg">
  <img src="docs/images/report-light.svg" alt="The report: every name with its addresses, the names in green, then what happened lately, what each task took and left, the network of the link with the router that advertises it, the hosts found, each with its names and addresses, how each was seen, and the network it is in, then the built-in DNS server, serving, in green, with its queries and its cache, and the listeners.">
</picture>

How to read it:

- **Colors:** a state is red when it fails, amber when it waits or has no address, and green when it works; every state is also written out in words. The other colors only tell the kinds of things apart: [host names](docs/discovery.md#names) in green, [MACs](docs/filtering.md#mac-and-mac_type) in orange, [addresses](docs/filtering.md#address) in cyan, [interfaces](docs/discovery.md#interfaces) in blue, [zones](docs/reference/configuration.md#zones) in violet and [tasks](docs/reference/configuration.md#tasks) in pink.
- **Links:** in a browser, what names a thing leads to that thing's own lines: a host's name or MAC to the host, a task to what it took, an address to the host that has it.
- **Folding and the filter:** in a browser, every section, zone, name, host and task folds to one line, and those of a large network start folded. The filter box shows only what has the text you type, as a name, a MAC or an address.
- **The two times** beside a host's name or address are how long ago it was first seen, and how long it has left before it expires.
- **Warnings**, at the top, are the parts of the configuration that do nothing. **Recent**, after the names, is what happened lately.
- **Traffic**, near the end, is what discovery sent and received: see [what it sends](docs/discovery.md#what-it-sends).

The page refreshes every 5 seconds. The same state is at `/status.json` as JSON and at `/metrics` for Prometheus: see [what it serves](docs/installation.md#what-it-serves).

## How it works

1. **Discovery** finds the hosts on the network and their addresses, each identified by its MAC. It listens to the network, probes it, and reads your routers' tables, for IPv6 and for local IPv4. It also learns what each host calls itself, from mDNS, DHCP, NetBIOS and other protocols.
2. **Tasks** give names their addresses. A task's filters choose which addresses it takes: this MAC, only global addresses, only the stable one. A task's name can also be a template, such as `{hostname}`, which makes a name for every host the task matches.
3. **Sources** add addresses that have no MAC: the network's public IPv4, what a router or a script pushes, or a Home Assistant entity.
4. **The names are kept up to date** wherever you choose, as the addresses change:
   - at a DNS provider, a router or the DNS server you already run: Cloudflare, Route 53, deSEC, Hetzner, Porkbun, DigitalOcean, Gandi, OVH, DuckDNS, MikroTik, OpenWrt, pfSense, OPNsense, UniFi, AdGuard Home, Pi-hole, Technitium, Windows DNS, Gravity, and any server that takes RFC 2136 updates, such as BIND;
   - or in ipv6ddns itself, which is then the LAN's DNS server: its [resolver](docs/resolver.md) answers the names to the devices that use it, and asks an upstream server for every other name.

[How it works](docs/how-it-works.md) explains the problem with DDNS on IPv6, why ipv6ddns is designed this way, and what else it can do, such as a name on a network with several ISPs: see [multi-WAN](docs/guides/multi-wan.md).

## Quick start

This `config.yaml` keeps one server's global addresses at Cloudflare, for the internet, and answers the LAN for its name there, with every address it has:

```yaml
listeners:
  lan:
    listen:
      - dns://53               # DNS, on every address of this machine, IPv4 and IPv6
      - http://8053            # the report
    allow:                     # for these clients alone: the private networks
      - 127.0.0.0/8
      - ::1
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
      - fd00::/8
      - fe80::/10
web:
  listeners:
    - lan

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 9.9.9.9                # asked for every other name

tasks:
  webserver:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      cloudflare:
        - www                  # www.example.com
  webserver-lan:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      lan:
        - localonly            # localonly.example.com

zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 1h
  lan:
    provider: resolver         # answered by ipv6ddns itself as dns server
    zone: example.com
```

Run it with Docker, on the host's network and with `CLOUDFLARE_TOKEN` in its environment: see [installation](docs/installation.md#with-docker-compose). The report is then at port 8053 of the machine, as `http://192.168.1.2:8053`.

The devices of the LAN get `localonly.example.com` once they ask this machine: give them its address as their DNS server, in the router's DHCP settings. The [resolver](docs/resolver.md) has the rest, and [network-wide names](docs/guides/network-wide-names.md) names every device this way. A machine that already runs a DNS server, as systemd-resolved does on most Linux systems, has port 53 taken on some address: write the listener the machine's network in its place, as `dns://192.168.1.0/24`. For the public name alone, leave out `resolvers`, the `dns://53` line, the `webserver-lan` task and the `lan` zone.

For a complete setup, pick a [guide](docs/guides/README.md) instead. Upgrading from 0.31, whose configuration 0.32 doesn't read: see [upgrading to 0.32](docs/migration.md).

## Install

- **Binaries** for Linux and macOS, and for Windows, FreeBSD and NetBSD, where discovery finds no host by itself yet, are on the [releases page](https://github.com/miguelangel-nubla/ipv6ddns/releases). Discovery listens to the network, so it needs [a few privileges](docs/installation.md#what-discovery-needs).
- **Packages** for Debian and Ubuntu (`.deb`), Fedora and RHEL (`.rpm`), Arch (`.pkg.tar.zst`) and Alpine (`.apk`) are on the same page. They install ipv6ddns as a service, with a starting configuration. See [as a service](docs/installation.md#as-a-service).
- **NixOS**: the repository is a flake, with a module. See [on NixOS](docs/installation.md#on-nixos).
- **Homebrew**, on macOS: `brew install miguelangel-nubla/tap/ipv6ddns`.
- **Docker**: run `ghcr.io/miguelangel-nubla/ipv6ddns` on the host's network. See [installation](docs/installation.md).
- **Home Assistant**: install [the app](homeassistant/addon/DOCS.md).

## Documentation

The full index is in [docs](docs/README.md), and the same on [ipv6ddns.com](https://ipv6ddns.com/documentation/).

| | |
|---|---|
| **Getting started** | |
| [Installation and running](docs/installation.md) | Binaries, packages, Docker, flags, the web report, health and metrics, several instances at once |
| [Guides](docs/guides/README.md) | Common setups from start to end, also [for the Home Assistant app](docs/guides/home-assistant/README.md) |
| **Configuring** | |
| [Configuration](docs/configuration.md) | The file's structure, secrets, validation |
| [Filtering](docs/filtering.md) | Choosing which addresses a name gets |
| [Discovery](docs/discovery.md) | How hosts are found: IPv6 and IPv4, the protocols, the hosts' names, plugins, interfaces, lifetimes |
| [Names by the hosts' names](docs/hostnames.md) | A name for every host on the LAN, from what the host calls itself: `{hostname}`, `{n}`, `{mac}` |
| [Sources](docs/sources.md) | The public IPv4, and other addresses without a MAC |
| [Resolver](docs/resolver.md) | ipv6ddns as the LAN's DNS server: its zones, records, and what it forwards |
| **Home Assistant** | |
| [The app](homeassistant/addon/DOCS.md) | Installing it, its configuration, and [how it is made](docs/home-assistant.md) |
| [The integration](docs/home-assistant-integration.md) | ipv6ddns as a device in Home Assistant, and entity states used as addresses |
| **Platforms** | |
| [MikroTik](docs/mikrotik.md) | RouterOS as a DNS provider, a discovery plugin, and a container host |
| [UniFi](docs/unifi.md) | A UniFi gateway as a DNS provider, a discovery plugin, and a source of its public addresses |
| [NixOS](docs/nixos.md) | The router as a discovery plugin, with a module for its login |
| [OpenWrt](docs/openwrt.md) | dnsmasq as a DNS provider, the router as a discovery plugin, and a source of its public addresses |
| [OPNsense](docs/opnsense.md) | Unbound as a DNS provider, the firewall as a discovery plugin, and a source of its public addresses |
| [pfSense](docs/pfsense.md) | The DNS Resolver as a DNS provider, the firewall as a discovery plugin, and a source of its public addresses |
| **Reference** | |
| [Configuration reference](docs/reference/configuration.md) | Every key, made of the code |
| [Providers reference](docs/reference/providers.md) | Every provider's settings |
| **Background** | |
| [How it works](docs/how-it-works.md) | The problem, and the design |
| [Upgrading to 0.32](docs/migration.md) | The configuration of 0.31, key by key, in 0.32's words |

To contribute, for example by adding a DNS provider, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security issue, see [SECURITY.md](SECURITY.md).
