---
title: DNS names for every device on your network
description: DNS names for every device on your network, on the LAN and on the internet, wherever its addresses move.
hide:
  - navigation
  - toc
  - path
---

<!-- The site's home page. Links are written like the README's, relative to the top of the repository; site/stage.py turns them into site links. -->

<div class="hero" markdown>

# ipv6ddns

<p class="hero-tagline">DNS names for every device on your network, on the LAN and on the internet, wherever its addresses move.</p>

ipv6ddns finds every host on your LAN, over IPv6 and IPv4, and keeps a DNS name pointing at each one: at your DNS provider, at your router, or in ipv6ddns itself, acting as the LAN's DNS server. You install nothing on the devices and need no static addresses.

[Get started](docs/installation.md){ .md-button .md-button--primary }
[Pick a guide](docs/guides/README.md){ .md-button }
[GitHub](https://github.com/miguelangel-nubla/ipv6ddns){ .md-button }

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" alt="ipv6ddns, a single instance anywhere on the LAN, finds the devices on your network, such as a server, a camera, a laptop or a printer, with no software on them, and keeps a DNS name pointing at each: at your DNS provider, in your router, or in its own DNS server.">
</picture>

## What it does

<div class="grid cards" markdown>

-   :lucide-globe: **Dynamic DNS for any device**

    ---

    ipv6ddns finds a server, a camera or a container by its MAC, and keeps its name up to date at Cloudflare, Route 53, deSEC, Hetzner, Porkbun and others, with the network's public IPv4 next to the device's IPv6. When the ISP changes the prefix, the name follows. [Filters](docs/filtering.md) choose which of its addresses the name gets: only the public ones, only the stable ones, or those on one line of several.

    [:octicons-arrow-right-24: A public name for any device](docs/guides/public-ipv6-names.md)

-   :lucide-network: **Every machine by name**

    ---

    Each host gets the name it calls itself, such as `printer.lan.example.com`, heard over mDNS, DHCP, NetBIOS, LLMNR and more. Names come and go with the hosts, with nothing to write per host.

    [:octicons-arrow-right-24: Every machine on the network by name](docs/guides/network-wide-names.md)

-   :lucide-server: **The LAN's DNS server, if you want one**

    ---

    ipv6ddns answers those names itself, along with your own records and reverse names, over plain DNS, TLS, HTTPS and QUIC. It forwards everything else, caches the answers, and can block domains from lists.

    [:octicons-arrow-right-24: The resolver](docs/resolver.md)

-   :lucide-router: **Your router's DNS instead**

    ---

    The names can go into the DNS you already run: MikroTik, OpenWrt, OPNsense, pfSense, UniFi, AdGuard Home, Pi-hole, Technitium, Windows DNS, or any server that takes RFC 2136 updates, such as BIND.

    [:octicons-arrow-right-24: Your router's DNS](docs/guides/router-dns.md)

-   :lucide-shield-check: **Certificates for your other machines**

    ---

    certbot, lego or acme.sh on a NAS or a proxy gets its Let's Encrypt certificate through ipv6ddns, with a key that can only write the challenges for its own names. The machine never holds your DNS provider's token.

    [:octicons-arrow-right-24: Certificates for other machines](docs/guides/certificates-for-other-machines.md)

-   :lucide-house: **At home in Home Assistant**

    ---

    It runs as a Home Assistant app, and shows up as a device through the ESPHome integration: each name's addresses, its last update, and a button to update now.

    [:octicons-arrow-right-24: The Home Assistant app](homeassistant/addon/DOCS.md)

-   :lucide-siren: **A network guard**

    ---

    From what discovery already hears, it raises an alarm for a rogue router or DHCP server, ARP or NDP spoofing, and address conflicts, and sends it to Apprise, a webhook or Home Assistant.

    [:octicons-arrow-right-24: Alerts](docs/alerts.md)

-   :lucide-history: **Picks up where it left off**

    ---

    Optionally, a restart picks up the hosts found before and the sources' last addresses, so names keep their records from the first moment. Names that no longer belong to anything are removed.

    [:octicons-arrow-right-24: After a start](docs/discovery.md#after-a-start)

-   :lucide-split: **Several ISPs, one name**

    ---

    On a network with two internet connections, one name gets the addresses of both, or each connection gets its own name, and the names follow when a connection goes down.

    [:octicons-arrow-right-24: Multi-WAN](docs/guides/multi-wan.md)

</div>

[All the features :octicons-arrow-right-24:](docs/features.md){ .md-button }

## Install

=== "Docker"

    `compose.yaml`, on the host's network so that discovery hears the LAN, with `./config/config.yaml` beside it:

    <!-- compose: the Compose file of docs/installation.md, put here by site/stage.py -->

    [With Docker Compose](docs/installation.md#with-docker-compose), and [what discovery needs](docs/installation.md#what-discovery-needs).

=== "Packages"

    `.deb`, `.rpm`, Arch and Alpine packages install ipv6ddns as a service, with a starting configuration. They are on the [releases page](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest).

    [As a service](docs/installation.md#as-a-service).

=== "NixOS"

    The repository is a flake, with a NixOS module, `services.ipv6ddns`, which runs it as a systemd service: add `github:miguelangel-nubla/ipv6ddns/stable` to your system's inputs, and `ipv6ddns.nixosModules.default` to its modules.

    [On NixOS](docs/installation.md#on-nixos).

=== "Homebrew"

    ```sh
    brew install miguelangel-nubla/tap/ipv6ddns
    ```

=== "Home Assistant"

    Add [the apps repository](https://github.com/miguelangel-nubla/hassio-repository) to Home Assistant, and install ipv6ddns. It writes a starting `config.yaml`, and its page lists the hosts on your network.

    [The Home Assistant app](homeassistant/addon/DOCS.md#installation).

=== "Binaries"

    For Linux and macOS, and for Windows, FreeBSD and NetBSD, on the [releases page](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest).

    [Installation and running](docs/installation.md).

## What it looks like

The web report, or `--live` in a terminal, shows every name with its addresses and the state of its updates, then each host found, with its names, how each address was seen, and its network. The same data is at `/status.json`, and at `/metrics` for Prometheus.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.svg">
  <img src="docs/images/report-light.svg" alt="The report: every name with its addresses, then what happened lately, what each task took and left, the hosts found, each with its names and addresses, and the built-in DNS server.">
</picture>

[:octicons-arrow-right-24: The web report](docs/web-report.md)

## Where to go next

<div class="grid cards" markdown>

-   **[Guides](docs/guides/README.md)**

    Common setups, from start to end: every machine by name, a public name over IPv6, multi-WAN, AdGuard Home, Pi-hole.

-   **[How it works](docs/how-it-works.md)**

    The problem with dynamic DNS on IPv6, and why ipv6ddns is made this way.

-   **[Configuration reference](docs/reference/configuration.md)**

    Every configuration key, generated from the code, and [every provider's settings](docs/reference/providers.md).

-   **[Upgrading](docs/migration.md)**

    What to change when you update, newest version first.

</div>
