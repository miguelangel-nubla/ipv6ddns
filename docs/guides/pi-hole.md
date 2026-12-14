# Every device by name, in Pi-hole

You already run Pi-hole as the DNS server of your network. ipv6ddns can write the name of every device into it, such as `nas.lan.example.com` and `printer.lan.example.com`, and keep each name's addresses right as they change. Nothing changes on your router or your devices: they ask Pi-hole as before.

ipv6ddns finds the hosts on the network and learns what each one is called. It keeps each name in Pi-hole as local DNS records, the list under *Settings → Local DNS Records*, through Pi-hole's own API. It doesn't answer DNS itself here, so the two don't compete for port 53.

## What you need

- **Pi-hole 6 or later, as the DNS server your devices already use.** Earlier versions have no API for these records.
- **A machine on the same LAN that is always on**, to run ipv6ddns. It can be the machine Pi-hole runs on. [Install it](../installation.md) as a binary, or in Docker on the host's network.
- **Pi-hole's password**: the web interface password, or an application password from *Settings → Web interface / API*. With two-factor authentication, only an application password works.

The examples use `192.168.1.2` for the machine that runs both, and `http://192.168.1.2` for Pi-hole's web interface. Use the address you open Pi-hole at, without `/admin`.

## The configuration

Put the password in a file `pihole_password`, beside the configuration.

```yaml
discovery:
  ipv4: true               # look for IPv4 hosts too, by ARP; the default is IPv6 only

zones:
  pihole:
    provider: pihole
    url: http://192.168.1.2
    password: ${file:pihole_password}
    zone: lan.example.com

tasks:
  lan:
    hosts:
      - address:
          family:
            - 4
            - 6
    names:
      pihole:
        - "{hostname}"     # printer.lan.example.com
        - "{n}.{hostname}" # 1.printer.lan.example.com, 2.printer.lan.example.com when two say printer

listeners:
  web:
    listen:
      - http://8053        # the web report: http://192.168.1.2:8053

web:
  listeners:
    - web
```

What each part does:

- **`discovery`** finds the hosts. IPv6 is on by default. `ipv4: true` looks for the IPv4 addresses too, by ARP, so that a name also works for devices and clients without IPv6. IPv4 addresses from a router plugin are kept even without it.
- **`zones.pihole`** is your Pi-hole, at the `url` of its web interface. `zone` is the domain the names are under. Pi-hole has no zones, so any domain works: a subdomain of a domain you own, or `home.arpa`, which is [set aside for home networks](https://www.rfc-editor.org/rfc/rfc8375). Don't use `.local`.
- **`tasks.lan`** gives every host a name. Its `hosts` takes every address of every host, of both families. Link-local addresses, which only work on one link, are left out unless a filter asks for them. `{hostname}` is the name the host announces. `{n}.{hostname}` gives each host a unique name, numbered from 1 in the order of their MACs: `1.printer`, `2.printer`. A host that is alone with its name still gets `1.printer` as well as `printer`.
- **`web`** serves the [web report](../installation.md#the-web-report), on the listener `web`: the hosts found, their names, and the state of each update. The report has no password. If the machine also faces the internet, give a LAN address, such as `http://192.168.1.2:8053`.

How a host gets its name, and what to do about one that announces none, is in [every machine on the network by name](network-wide-names.md#the-configuration). To give a device a name of your choice, by its MAC, see [a name that matters](network-wide-names.md#a-name-that-matters): the task there works here, with `pihole` as its zone under `names`.

## Check that it works

Open the web report, at `http://192.168.1.2:8053`. Under `DNS`, it lists each name with its addresses and its last update. A name whose update fails is in red, with what Pi-hole answered.

In Pi-hole, open *Settings → Local DNS Records*. Each name is there, once for each of its addresses.

Then ask from any device on the network:

```
dig printer.lan.example.com
dig printer.lan.example.com AAAA
dig -x 192.168.1.20
```

The first two commands give the printer's addresses. The third gives the printer's name back.

To make a bare `printer` work too, see [point the network at it](network-wide-names.md#point-the-network-at-it).

## What to know

- **One record for each address.** A device with one IPv4 and two IPv6 addresses has three records. With many devices, the list in Pi-hole gets long.
- **Your own records stay.** ipv6ddns only touches records for names it keeps that are written as one address and that one name. A record you wrote with several names on its line is left alone.
- **Reverse names work.** Pi-hole answers an address back to its name from these records.
- **One session.** ipv6ddns logs in once and keeps the session, so it uses only one of the sessions Pi-hole's API allows at a time.
- **A device that left keeps its name for a while**, like any name ipv6ddns keeps: see [common problems](network-wide-names.md#common-problems).

## Common problems

- **`Pi-hole refuses the password`.** Check it. With two-factor authentication on, make an application password and give that one.
- **`not an answer of the API of Pi-hole 6`.** The `url` isn't Pi-hole's web interface, or Pi-hole is older than version 6. Give the address without `/admin`, with its port if it isn't 80, and `https://` if it has a certificate. For Pi-hole's own certificate, see `tls_fingerprint` in the [providers reference](../reference/providers.md#pihole).
- **Pi-hole refuses the change.** A setting given to Pi-hole through its container's environment can't be changed through the API. If your local DNS records are set with `FTLCONF_dns_hosts`, move them to Pi-hole's own settings.
- **A device has no name, or doesn't resolve the names that are in Pi-hole:** see [common problems](network-wide-names.md#common-problems); they are the same with any DNS server.

## More

- [Names by the hosts' names](../hostnames.md): the placeholders, and what happens when hosts share a name.
- [A public name for any device, over IPv6](public-ipv6-names.md): the same devices, by name from the internet.
- [Every machine on the network by name](network-wide-names.md): without Pi-hole, with ipv6ddns answering DNS itself.
