# Guides

Each guide sets up one thing from start to finish: what you end up with, what you need, the whole configuration, how to check that it works, and what usually goes wrong. You don't need to read anything else first. Each guide links to the rest of the documentation for details.

Running ipv6ddns as the Home Assistant app? Start at the [guides for the app](home-assistant/README.md). They cover what is different in the app, then send you back here.

| You want | Guide |
|---|---|
| Every machine on the network by name, `nas.lan.example.com`, from every device, with nothing set per host | [Every machine on the network by name](network-wide-names.md) |
| A public name for a device, `nas.example.com`, that follows it when the ISP changes the IPv6 prefix | [A public name for any device, over IPv6](public-ipv6-names.md) |
| The same name, `nas.example.com`, from the internet and from the LAN, where it answers with the device's LAN addresses, so you need no NAT loopback | [The same name inside and outside](same-name-inside-and-outside.md) |
| A public name on a network with several ISPs, such as fiber and LTE or two providers, with the addresses of each, that fails over when one goes down | [Multi-WAN: a public name on a network with several ISPs](multi-wan.md) |
| Every device by name, in your router's DNS or the DNS server you already run: MikroTik, OpenWrt, OPNsense, pfSense, UniFi, Technitium, Windows DNS, Gravity or BIND | [Every device by name, in your router's DNS](router-dns.md) |
| Every device by name, in the AdGuard Home you already run | [Every device by name, in AdGuard Home](adguard-home.md) |
| Every device by name, in the Pi-hole you already run | [Every device by name, in Pi-hole](pi-hole.md) |
| Names for devices on other VLANs, such as an IoT or guest network, read from the router's tables | [Names for the devices of other VLANs](other-vlans.md) |
| Every device by the name it asked your DHCP server for, Kea or ISC dhcpd, with its IPv6 addresses too | [Names from your DHCP server](dhcp-server-names.md) |
| Every device asking DNS over TLS, HTTPS or QUIC, with a certificate from Let's Encrypt that ipv6ddns gets and renews | [Encrypted DNS for every device](encrypted-dns.md) |
| A Let's Encrypt certificate for another machine, such as the NAS or a proxy, through its own ACME client, without giving it your DNS provider's token | [Certificates for other machines](certificates-for-other-machines.md) |
