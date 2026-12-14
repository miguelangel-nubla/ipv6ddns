# ipv6ddns

[![build](https://img.shields.io/github/actions/workflow/status/miguelangel-nubla/ipv6ddns/release.yaml?label=build)](https://github.com/miguelangel-nubla/ipv6ddns/actions/workflows/release.yaml)
[![release](https://img.shields.io/github/v/release/miguelangel-nubla/ipv6ddns?color=blue)](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest)

**DNS names for every device on your network, on the LAN and on the internet, wherever its addresses move.**

**[ipv6ddns.com](https://ipv6ddns.com)** has the documentation, the guides and every feature.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" alt="ipv6ddns, a single instance anywhere on the LAN, finds the devices on your network, such as a server, a camera, a laptop or a printer, with no software on them, and keeps a DNS name pointing at each: at your DNS provider, in your router, or in its own DNS server. When a device's address changes, its name follows: server.mydomain.com has its AAAA record move from 2001:db8:1::a to 2001:db8:2::a, and its A record from 203.0.113.7 to 203.0.113.9; and a name on the LAN too: printer.mydomain.com keeps its AAAA record, of the ULA address fd12:3456:789a::20, and has its A record move from 192.168.1.20 to 192.168.1.35.">
</picture>

ipv6ddns finds every host on your LAN, over IPv6 and IPv4, and keeps a DNS name pointing at each one. The names can live at your DNS provider, at your router, or in ipv6ddns itself, acting as the LAN's DNS server. You install nothing on the devices and need no static addresses.

- **Dynamic DNS for any device.** A server, a camera or a container is found by its MAC address, or by the services it announces, and its name is kept up to date at Cloudflare, Route 53, deSEC, Hetzner, Porkbun, DigitalOcean, Gandi, OVH, DuckDNS and others. The name can carry the network's public IPv4 alongside the device's IPv6. When your ISP changes the IPv6 prefix, or a laptop picks a new address, `myserver.example.com` keeps working. [Filters](docs/filtering.md) choose which of its addresses the name gets: only the public ones, only the stable ones, or only those on one of several internet lines.
- **Every machine by name, with nothing to set per host.** Each host gets the name it calls itself, such as `printer.lan.example.com` or `laptop.lan.example.com`. Names appear and disappear as hosts come and go.
- **The LAN's DNS server, if you want one.** ipv6ddns can answer those names itself, along with records you write and the reverse names. It forwards every other query, over TLS or HTTPS if you like, and caches the answers.

It runs on one machine on the network, or as a [Home Assistant app](homeassistant/addon/DOCS.md) (formerly called an add-on), where it also shows up as a device. From the traffic it already hears, it can warn you about a rogue router or DHCP server, and about ARP and NDP spoofing.

## Documentation

**It's all at [ipv6ddns.com](https://ipv6ddns.com)**, and in [docs](docs/README.md) here:

- [Quick start](docs/quick-start.md): one server's name, at Cloudflare and on the LAN.
- [Guides](docs/guides/README.md): common setups from start to end, such as [every machine on the network by name](docs/guides/network-wide-names.md) and [a public name for any device, over IPv6](docs/guides/public-ipv6-names.md).
- [Features](docs/features.md): everything ipv6ddns does, each with a link to its documentation.
- [How it works](docs/how-it-works.md): the problem with dynamic DNS on IPv6, and the design.
- [Configuration reference](docs/reference/configuration.md): every key, generated from the code, and [every provider's settings](docs/reference/providers.md).
- [Upgrading](docs/migration.md): what to change when you update.

## Install

- **Binaries** for Linux, macOS, Windows, FreeBSD and NetBSD are on the [releases page](https://github.com/miguelangel-nubla/ipv6ddns/releases). On Windows, FreeBSD and NetBSD, discovery can't find hosts by itself yet. Discovery listens to the network, so it needs [a few privileges](docs/installation.md#what-discovery-needs).
- **Packages** for Debian and Ubuntu (`.deb`), Fedora and RHEL (`.rpm`), Arch (`.pkg.tar.zst`) and Alpine (`.apk`) are on the same page. They install ipv6ddns as a service, with a starting configuration. See [as a service](docs/installation.md#as-a-service).
- **NixOS**: the repository is a flake, with a module. See [on NixOS](docs/installation.md#on-nixos).
- **Homebrew**, on macOS: `brew install miguelangel-nubla/tap/ipv6ddns`.
- **Docker**: run `ghcr.io/miguelangel-nubla/ipv6ddns` on the host's network. See [installation](docs/installation.md).
- **Home Assistant**: install [the app](homeassistant/addon/DOCS.md).

## Contributing

To contribute, for example by adding a DNS provider, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security issue, see [SECURITY.md](SECURITY.md).
