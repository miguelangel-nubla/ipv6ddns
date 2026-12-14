# Features

Everything ipv6ddns does, each with a link to its documentation.

## Finding the devices

- **Nothing on the devices, no static addresses.** Each host is found by its MAC, over IPv6 and IPv4: [discovery](discovery.md#families).
- **The names the hosts call themselves**, heard over mDNS, LLMNR, NetBIOS, SSDP, WS-Discovery, DHCP and LLDP: [names](discovery.md#names).
- **A name for every host, with nothing to write per host**, by `{hostname}`, `{n}` and `{mac}`: [names by the hosts' names](hostnames.md).
- **Router plugins** for MikroTik, OpenWrt, pfSense, OPNsense, UniFi, Linux and NixOS, which find hosts on other VLANs and read the DHCP leases: [plugins](discovery.md#plugins), [the guide](guides/other-vlans.md).
- **The networks and their routers**, from the routers' advertisements: [networks](discovery.md#networks).
- **The services each host announces** over mDNS, such as `_ipp._tcp` or `_googlecast._tcp`, which filters can select on: [services](discovery.md#services).

## Choosing the addresses

- **Filters** by the kind of address (global, stable, temporary, ULA…), by prefix, by service, and by where an address was seen: [filtering](filtering.md).
- **`--explain`** shows why each address of a host is taken or left: [why](filtering.md#why-an-address-is-taken-or-left).
- **Addresses of a prefix being phased out leave their names** as soon as the router says so, without waiting for the addresses to expire: [`deprecated`](filtering.md#address).
- **Multi-WAN**: one name on a network of several ISPs, or a name for each: [the guide](guides/multi-wan.md).

## Where the names go

- **DNS providers**: Cloudflare, Route 53, deSEC, Hetzner, Porkbun, DigitalOcean, Gandi, OVH and DuckDNS, and any server that takes RFC 2136 updates, such as BIND: [providers](reference/providers.md).
- **The DNS of your router or your DNS server**: MikroTik, OpenWrt, OPNsense, pfSense, UniFi, AdGuard Home, Pi-hole, Technitium, Windows DNS and Gravity: [every device by name, in your router's DNS](guides/router-dns.md).
- **Your own records are left alone**, and a record you disabled stays as you left it: [disabled records](configuration.md#disabled-records).
- **Two instances can keep one name**, so one can stand in for the other: [one name kept by two instances](installation.md#one-name-kept-by-two-instances).

## Addresses without a MAC

- **The network's public IPv4**, looked up from public DNS or web services: [the public IPv4](sources.md#the-public-ipv4).
- **A push API**: a script sends its addresses to `/push/<source>`, one per line, with `PUT`, or removes them with `DELETE`. It uses a Bearer token, answers in JSON, and the addresses go after a `lifetime`: [a script's updates](sources.md#a-scripts-updates).
- **dyndns2's `/nic/update`**, for the dynamic DNS a router already has: [a router's updates](sources.md#a-routers-updates).
- **RFC 2136 updates signed with TSIG**, from a VPS or a router: [a key's updates](sources.md#a-keys-updates).
- **Addresses you write**, and **the state of a Home Assistant entity**: [fixed addresses](sources.md#a-name-with-fixed-addresses), [an entity's addresses](home-assistant-integration.md#an-entitys-addresses).

## Its own DNS server

- **Zones of the names it finds**, updated in memory the moment an address changes, plus records of your own: [a zone](local-zones.md#a-zone).
- **The same name inside and outside**: the resolver gives the LAN a public name's LAN addresses, and the internet gets its public ones, with no NAT loopback: [the guide](guides/same-name-inside-and-outside.md).
- **DNS over TLS, over HTTPS (HTTP/1.1 and HTTP/2), and over QUIC** for the clients: [encrypted DNS](dns-encryption.md#encrypted-dns-for-the-clients), [the guide](guides/encrypted-dns.md).
- **DDR** (RFC 9462): a client set to the plain address finds the encrypted transports by itself: [discovery by the clients](dns-encryption.md#discovery-by-the-clients).
- **DNR** (RFC 9463): with `announce: true`, ipv6ddns sends router advertisements of its own, beside the router's, that tell clients about its encrypted resolver, so they check the certificate for the resolver's name. The docs also show what to send them by DHCP: [announced by ipv6ddns](dns-encryption.md#announced-by-ipv6ddns), [discovery by the network](dns-encryption.md#discovery-by-the-network).
- **Several resolvers on one port**, chosen by the name the client asks for in its TLS handshake, such as one for the children with its own blocking: [several listeners on one port](listeners.md#several-listeners-on-one-port).
- **Encrypted upstream servers**, over TLS or HTTPS: [encrypted upstream servers](dns-encryption.md#encrypted-upstream-servers).
- **A cache that refreshes answers before they expire, and serves stale answers when upstream fails**: [the cache](resolver.md#the-cache).
- **Blocklists**, downloaded and kept up to date: [blocking](blocking.md).
- **Reverse names** of every address it has a name for: [reverse names](resolver.md#reverse-names).
- **A domain forwarded** to the server that knows it: [forwarding a domain](resolver.md#forwarding-a-domain).
- **Who it answers**, by network, or by the addresses a task currently has, such as a laptop's, wherever it is: [`allow`](resolver.md#allow).
- **RFC 2136 dynamic updates signed with TSIG**, each key allowed only what its permissions say: [dynamic updates](local-zones.md#dynamic-updates).
- **The names your DHCP server gives**, from Kea or ISC dhcpd: [the guide](guides/dhcp-server-names.md).
- **Two or more instances as one DNS service**, in case a machine is down: [several resolvers](resolver.md#several-resolvers).

## Certificates

- **Its own, from Let's Encrypt**, by the DNS challenge, renewed and reloaded without a restart: [a certificate from Let's Encrypt](dns-encryption.md#a-certificate-from-lets-encrypt).
- **Your other machines' certificates, each for its own names only.** certbot, lego or acme.sh on a NAS or a reverse proxy gets its certificate through ipv6ddns, with a key of its own. The machine never holds your DNS provider's token, which can change the whole zone, and its key can only write the challenges for its own names: `a.example.com` can't get a certificate for `b.example.com`: [certificates for other machines](guides/certificates-for-other-machines.md), [permissions](local-zones.md#permissions).

## Running it

- **Alerts for rogue routers and DHCP servers, ARP and NDP spoofing, and address conflicts**, from what discovery already hears. They go to an [Apprise API](https://github.com/caronc/apprise-api) server, and from there to Discord, Slack, Telegram, Gotify, ntfy, email and the rest, or to a webhook as JSON, and show as problems on the Home Assistant device: [alerts](alerts.md).
- **Least privilege**: it drops root at start, and keeps only `CAP_NET_RAW`, plus `CAP_NET_BIND_SERVICE` for a port under 1024 on the host's network: [what it runs as](installation.md#what-it-runs-as).
- **An image with only ipv6ddns in it**, no shell, and its own health check, `--health`: [with Docker Compose](installation.md#with-docker-compose), [flags](installation.md#flags).
- **A web report, the same in the terminal with `--live`, `/status.json`, and Prometheus metrics at `/metrics`**: [the web report](installation.md#the-web-report).
- **The report over HTTPS**, optionally on the same port as DNS over HTTPS: [over HTTPS](installation.md#over-https).
- **State kept across a restart**, optionally: the hosts found, so a restart publishes them at once ([`discovery.remember`](discovery.md#after-a-start)); a source's last addresses, while its service is still down ([`remember`](sources.md#runs)); and removal at start of the records of names that nothing has any more ([`remove_orphans`](hostnames.md#when-a-host-leaves)).
- **`--check`** reports every problem in the configuration at once, each with what to write instead: [validation](configuration.md#validation).
- **Secrets** from the environment, `${NAME}`, or from files, `${file:PATH}`: [secrets](configuration.md#secrets).
- **A device in Home Assistant**, through the ESPHome integration it already has: each name's addresses, its last update and its problem, and a button to update now: [the integration](home-assistant-integration.md).
- **Wherever you run things**: packages for Debian, Fedora, Arch and Alpine that install a service, a NixOS module, Homebrew, Docker, a Home Assistant app, and a container on RouterOS: [installation](installation.md), [on RouterOS](mikrotik.md#running-as-a-container-on-routeros).

