# Every device by name, in AdGuard Home

You already run AdGuard Home as the DNS server of your network. ipv6ddns can write the name of every device into it, such as `nas.lan.example.com` and `printer.lan.example.com`, and keep each name's addresses right as they change. Nothing changes on your router or your devices: they ask AdGuard Home as before.

ipv6ddns finds the hosts on the network and learns what each one is called. It keeps each name in AdGuard Home as DNS rewrites, the list under *Filters → DNS rewrites*, through AdGuard Home's own API. It doesn't answer DNS itself here, so the two don't compete for port 53.

Running both as Home Assistant apps? Start with [the app's side of this guide](home-assistant/adguard-home.md), which sends you back here.

## What you need

- **AdGuard Home, as the DNS server your devices already use.** Any recent version works. Version 0.107.68 or later is needed for ipv6ddns to see which rewrites you disabled.
- **A machine on the same LAN that is always on**, to run ipv6ddns. It can be the machine AdGuard Home runs on. [Install it](../installation.md) as a binary, in Docker on the host's network, or as the Home Assistant app.
- **A user of AdGuard Home's web interface**, and its password.

The examples use `192.168.1.2` for the machine that runs both, and `http://192.168.1.2:3000` for AdGuard Home's web interface. Use the address you open AdGuard Home at.

## The configuration

Put the password in a file `adguard_password`, beside the configuration.

```yaml
discovery:
  ipv4: true               # look for IPv4 hosts too, by ARP; the default is IPv6 only

zones:
  adguard:
    provider: adguardhome
    url: http://192.168.1.2:3000
    username: admin
    password: ${file:adguard_password}
    zone: lan.example.com

tasks:
  lan:
    hosts:
      - address:
          family:
            - 4
            - 6
    names:
      adguard:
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

**`zones.adguard`** is your AdGuard Home, at the `url` of its web interface. `zone` is the domain the names go under. AdGuard Home has no zones, so any domain works: a subdomain of a domain you own, or `home.arpa`. Don't use `.local`.

`discovery`, `tasks.lan` and `web` are the same as in [every machine on the network by name](network-wide-names.md#the-configuration), which also explains where host names come from. To give a device a name of your choice, by its MAC, use [a name that matters](network-wide-names.md#a-name-that-matters) with `adguard` as the zone. To name only some hosts, or only some of their addresses, see [filtering](../filtering.md).

## Check that it works

Open the web report, at `http://192.168.1.2:8053`. Under `DNS`, it lists each name with its addresses and its last update. A name whose update fails is in red, with what AdGuard Home answered.

In AdGuard Home, open *Filters → DNS rewrites*. Each name is there, once for each of its addresses.

Then ask from any device on the network:

```
dig printer.lan.example.com
dig printer.lan.example.com AAAA
```

To make a bare `printer` work too, see [point the network at it](network-wide-names.md#point-the-network-at-it).

## What to know

- **One rewrite for each address.** A device with one IPv4 and two IPv6 addresses has three rewrites. With many devices, the list in AdGuard Home gets long.
- **Your own rewrites stay.** ipv6ddns only touches rewrites for the names it keeps whose answer is an address. A rewrite with another answer, such as an alias to another name, is left alone. So is a rewrite you disabled: ipv6ddns leaves it as it is, and doesn't write its address again.
- **A name with a rewrite answers nothing else.** Once a name has a rewrite, AdGuard Home no longer asks upstream for it. Choose a domain for these names that has no records of its own elsewhere.
- **No reverse names.** AdGuard Home doesn't answer an address back to its name from a rewrite.
- **AdGuard Home sets the TTL.** It answers a rewrite with its own short TTL, so a change is seen within seconds.
- **A device that left keeps its name for a while**, like any name ipv6ddns keeps: see [common problems](network-wide-names.md#common-problems).

## Common problems

- **`AdGuard Home refused the login`.** Check `username` and `password`. After several failed logins, AdGuard Home blocks the address, for 15 minutes by default, and that blocks your own browser too when it runs on the same machine as ipv6ddns. Fix the password, wait, and restart ipv6ddns.
- **`not an answer from AdGuard Home's API`.** The `url` isn't AdGuard Home's web interface. Give the address you open in the browser, with its port, and `https://` if it has a certificate. For a certificate of your own, see `tls_fingerprint` in the [providers reference](../reference/providers.md#adguardhome).
- **A device has no name, or doesn't resolve the names that are in AdGuard Home:** see [common problems](network-wide-names.md#common-problems); they are the same with any DNS server.

## More

- [Names from host names](../hostnames.md): the placeholders, and what happens when hosts share a name.
- [A public name for any device, over IPv6](public-ipv6-names.md): the same devices, by name from the internet.
- [Every machine on the network by name](network-wide-names.md): without AdGuard Home, with ipv6ddns answering DNS itself.
