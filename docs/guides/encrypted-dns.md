# Encrypted DNS for every device

Have your network's devices ask ipv6ddns over an encrypted connection, DNS over TLS, over HTTPS or over QUIC, so that nothing else on the network, such as another device on the Wi-Fi, can read the names they ask or change the answers. ipv6ddns gets the certificate itself, from Let's Encrypt, for a name such as `dns.lan.example.com`, and renews it. The name needs no address on the internet.

This guide adds to [every machine on the network by name](network-wide-names.md). Set that up first: the resolver, its zone and the task are the same here.

## What you need

- **ipv6ddns as the DNS server of the LAN**, as in [every machine on the network by name](network-wide-names.md).
- **A domain of your own, at a DNS provider where ipv6ddns can write TXT records**, for the challenge that proves the name is yours: `cloudflare`, `desec`, `digitalocean`, `gandi`, `hetzner`, `ovh`, `porkbun`, `rfc2136` or `route53`. The examples use Cloudflare, with `example.com`, and an API token that may edit the zone's DNS.
- **Ports 853 and 443 free** on the machine that runs ipv6ddns: 853 over TCP for TLS and over UDP for QUIC, 443 for HTTPS. If something else has 443, such as a reverse proxy, see [port 443 is taken](#common-problems).

The examples use `192.168.1.0/24` for the LAN, `192.168.1.1` for the router, and `192.168.1.2` for the machine that runs ipv6ddns. Use your own.

## The configuration

Put the Cloudflare token in a file `cloudflare_token`, beside the configuration.

```yaml
discovery:
  ipv4: true

listeners:
  lan:
    listen:
      - dns://192.168.1.0/24   # plain DNS, port 53, as before
      - tls://192.168.1.0/24   # DNS over TLS, port 853
      - https://192.168.1.0/24 # DNS over HTTPS, port 443, at /dns-query
      - quic://192.168.1.0/24  # DNS over QUIC, port 853 over UDP
    tls: home                  # the certificate they present, from certificates
  web:
    listen:
      - http://8053

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

certificates:
  home:
    acme:
      names:
        - dns.lan              # dns.lan.example.com, in the zone public
      zone: public

zones:
  public:                      # your domain at its DNS provider: for the challenge
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
  home:
    provider: resolver
    zone: lan.example.com
    records:
      - dns A 192.168.1.2      # the certificate's name, at this machine

tasks:
  lan:
    hosts:
      - address:
          family:
            - 4
            - 6
    names:
      home:
        - "{hostname}"
        - "{n}.{hostname}"

web:
  listeners:
    - web
```

What changes from the network-wide guide:

- **The listener `lan`** has the three encrypted transports beside plain DNS, on the same address. They give the same answers as plain DNS. `tls` names the certificate they present.
- **`certificates.home`** is a certificate from Let's Encrypt for `dns.lan.example.com`. ipv6ddns proves the name is yours with the DNS challenge: it writes a TXT record at Cloudflare, through the zone `public`, and removes it once Let's Encrypt has read it. It renews the certificate 30 days before it expires, and the servers pick up the new one without a restart. See [a certificate from Let's Encrypt](../dns-encryption.md#a-certificate-from-lets-encrypt).
- **`zones.public`** is only there for the challenge here: no task writes to it.
- **The record `dns A 192.168.1.2`** points the certificate's name at this machine. A client given the name looks it up through the resolver, connects to the address, and checks that the certificate is for that name.

Restart ipv6ddns. Plain DNS answers at once. The encrypted transports refuse connections for the minute or so it takes to get the certificate.

The certificate, its key and the account key are kept in `tls/home/` in the [state folder](../configuration.md#state). Keep that folder across restarts and updates, on a volume in Docker, so that a new certificate is requested only when one is due.

## Set up the devices

A device given only the plain address keeps using plain DNS. Give each device the name or the URL:

| Device | Transport | Where |
|---|---|---|
| Android 9 and later | TLS | *Settings → Network → Private DNS*: `dns.lan.example.com` |
| iPhone, iPad and Mac | TLS or HTTPS | A configuration profile of DNS settings, with the name or the URL |
| Windows 11 | HTTPS | *Settings → Network → DNS server assignment*: `192.168.1.2`, with DNS over HTTPS on and the template `https://dns.lan.example.com/dns-query` |
| Firefox and Chrome | HTTPS | Their secure DNS setting, with a custom provider: `https://dns.lan.example.com/dns-query` |
| Linux with systemd-resolved | TLS | `DNS=192.168.1.2#dns.lan.example.com` and `DNSOverTLS=yes` |
| AdGuard's apps, dnsproxy | QUIC | `quic://dns.lan.example.com` |

A device set up this way uses the resolver wherever it is. Away from home, it can't reach `192.168.1.2` unless it has a VPN to the LAN. Without one, Android's Private DNS fails every name, and a browser falls back to the system's DNS or not, depending on its settings. Set it on devices that stay home, or that have a VPN home.

## Let the network tell the devices

Some devices find the encrypted transports by themselves, without a setting:

- **From the plain address, by DDR.** Windows 11 and Apple's systems ask the resolver what it offers besides plain DNS, and the resolver tells them; there is nothing to configure. Most of them use it only when the certificate includes the address they asked, which a Let's Encrypt certificate doesn't for a private address: see [discovery by the clients](../dns-encryption.md#discovery-by-the-clients).
- **From DHCP, by DNR.** The DHCP server gives the name along with the address, in DHCPv4 option 162, and the device checks the certificate for that name. macOS and Windows 11 support it. The option's bytes, and how to give them on RouterOS, are in [discovery by the network](../dns-encryption.md#discovery-by-the-network).
- **From ipv6ddns's own router advertisements.** With `announce: true` on the listener, ipv6ddns advertises its encrypted transports at its IPv6 addresses on the LAN, and systemd-networkd 257 and later picks them up. The listener then also needs IPv6 entries, in a ULA network, which the ISP doesn't change: see [announced by ipv6ddns](../dns-encryption.md#announced-by-ipv6ddns).

<!-- part -->
```yaml
# The listener above, also announced in router advertisements.
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24
      - tls://192.168.1.0/24
      - tls://fd00::/64
      - https://192.168.1.0/24
      - https://fd00::/64
    tls: home
    announce: true
```

## Check that it works

Open the web report, at `http://192.168.1.2:8053`. Its `Certificates:` section shows the certificate for `dns.lan.example.com` and when it expires. Until there is one, it says so, and says why if an attempt failed.

Then ask over each transport with `kdig`, from Knot's `knot-dnsutils`, which checks that the certificate is for the name:

```
kdig @192.168.1.2 +tls-ca +tls-hostname=dns.lan.example.com printer.lan.example.com
kdig @192.168.1.2 +https +tls-ca +tls-hostname=dns.lan.example.com printer.lan.example.com
kdig @192.168.1.2 +quic +tls-ca +tls-hostname=dns.lan.example.com printer.lan.example.com
```

Each gives the printer's address. On a device you set up, its settings show whether the encrypted resolver is in use: Android's Private DNS says `Connected` or `Couldn't connect`.

## Common problems

- **The report shows no certificate.** It says why. With Cloudflare, check that the token may edit DNS in `example.com`, and that `zone` is the zone's own name. A failed attempt is retried an hour later; a restart retries at once.
- **`address already in use`, of port 443.** Something else has 443, such as a reverse proxy or a router's web interface. Give DNS over HTTPS another port, such as `https://192.168.1.2:8443`, and put it in the clients' URL: `https://dns.lan.example.com:8443/dns-query`. ipv6ddns's own web report can [share the port](../listeners.md#sharing-an-https-port) with DNS over HTTPS.
- **A device refuses the certificate.** It was given the address, not the name. Give it the name, `dns.lan.example.com`, or the URL with the name.
- **Android's Private DNS says `Couldn't connect`.** The phone looks the name up through the network's DNS first: check that the network gives it ipv6ddns, and that `dig dns.lan.example.com @192.168.1.2` answers. Away from home, see [set up the devices](#set-up-the-devices).
- **A device away from the LAN's DNS can't find the name.** Publish it at your provider too, with its private address, as [setting up the clients](../dns-encryption.md#setting-up-the-clients) shows. Some routers' DNS servers refuse a public name that resolves to a private address, to protect against DNS rebinding: allow the name there.

## More

- [Encrypted DNS for the clients](../dns-encryption.md#encrypted-dns-for-the-clients): every transport, the certificate, and how the clients find it.
- [Encrypted upstream servers](../dns-encryption.md#encrypted-upstream-servers): the resolver's own questions, over TLS or HTTPS too.
- [Certificates for other machines](certificates-for-other-machines.md): Let's Encrypt for the NAS or a proxy, through ipv6ddns.
