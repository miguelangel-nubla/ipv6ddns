# ipv6ddns documentation

ipv6ddns gives every device on your network a DNS name that follows the device as its addresses change. It finds the hosts, and keeps their names up to date at your DNS provider, at your router, or in its own resolver.

New here? The [README](../README.md) explains what ipv6ddns does. Each [guide](guides/README.md) sets up one thing, from start to end.

## Getting started

- [Quick start](quick-start.md): one server's name, at Cloudflare and on the LAN, in one configuration.
- [Features](features.md): everything ipv6ddns does, each with a link to its documentation.
- [Installation and running](installation.md): binaries, packages, Docker, NixOS, what discovery needs, flags, several instances at once.
- [The web report](web-report.md): the report and how to read it, over HTTP or HTTPS, with `/healthz`, `/status.json` and `/metrics`.
- [Upgrading](migration.md): what to change when you update, newest version first, including how each 0.31 configuration key is written in 0.32.
- [Guides](guides/README.md): common setups from start to end, such as [every machine on the network by name](guides/network-wide-names.md) and [a public name for any device, over IPv6](guides/public-ipv6-names.md). Others write the names into the DNS you already run: [your router's DNS](guides/router-dns.md), [AdGuard Home](guides/adguard-home.md) or [Pi-hole](guides/pi-hole.md).
- [Guides for the Home Assistant app](guides/home-assistant/README.md): what changes in each guide when ipv6ddns runs as the app.

## Configuring

- [Configuration](configuration.md): the file's structure, its parts, secrets and validation.
- [Discovery](discovery.md): how hosts are found over IPv6 and IPv4, the hosts' names, the IPv6 networks and their routers, the plugins that read your routers, interfaces, and lifetimes.
- [Filtering](filtering.md): which addresses of which hosts a name gets.
- [Names from host names](hostnames.md): a name for every host, from the name the host gives itself, with `{hostname}`, `{n}` and `{mac}`, or from the services it announces, with `{service}`, `{instance}` and `{txt:KEY}`.
- [Sources](sources.md): addresses without a MAC, such as the network's public IPv4.
- [Alerts](alerts.md): alarms for rogue routers and DHCP servers, spoofed addresses and address conflicts, sent to Apprise or a webhook.
- [Listeners](listeners.md): the addresses and ports where the resolver, the web server and Home Assistant's device answer, and which clients they answer (`allow`).
- [Certificates](certificates.md): the certificates of the encrypted listeners, from your files or from Let's Encrypt.
- [The resolver](resolver.md): ipv6ddns as the LAN's DNS server: how it answers, upstream and forwarded domains, reverse names and the cache.
- [Local zones](local-zones.md): the resolver's zones, records you write, and dynamic updates.
- [Encrypted DNS](dns-encryption.md): DNS over TLS, HTTPS and QUIC, upstream and for the clients.
- [Blocking](blocking.md): blocking ads, trackers and malware from lists.

## Home Assistant

- [The app](../homeassistant/addon/DOCS.md): installing it, and its configuration.
- [The integration](home-assistant-integration.md): ipv6ddns as a device in Home Assistant, and entity states used as addresses.

## Platforms

- [MikroTik](mikrotik.md): RouterOS as a DNS provider, a discovery plugin, and a container host.
- [UniFi](unifi.md): the gateway's DNS Records as a DNS provider, and its clients as a discovery plugin.
- [OpenWrt](openwrt.md): the router's dnsmasq as a DNS provider, and its neighbor table and leases as a discovery plugin.
- [OPNsense](opnsense.md): Unbound's host overrides as a DNS provider, and the firewall's neighbor tables and leases as a discovery plugin.
- [pfSense](pfsense.md): the DNS Resolver's host overrides as a DNS provider, and the firewall's neighbor tables and leases as a discovery plugin.
- [NixOS](nixos.md): a NixOS router's neighbor table and leases as a discovery plugin, with a module for the router's login.

## Reference

- [Configuration reference](reference/configuration.md): every key, generated from the code, and its [schema](reference/config.schema.json), for your editor.
- [Providers reference](reference/providers.md): every DNS provider's keys.

## Background

- [How it works](how-it-works.md): the problem with DDNS on IPv6, and how the design solves it.
