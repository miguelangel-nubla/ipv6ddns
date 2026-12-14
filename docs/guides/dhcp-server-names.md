# Names from your DHCP server

Your DHCP server knows the name each device asks for with its lease. With its dynamic DNS, it can send those names to ipv6ddns, signed with a key. ipv6ddns gives each name to the device that discovery found at that address. From then on, the name works as if the device had announced it itself: a task's `{hostname}` publishes it, with every address of the device, IPv6 included, wherever the task writes.

That's more than the DHCP server's own DNS updates give. The server knows the IPv4 address it leased; ipv6ddns adds the IPv6 addresses the device got without DHCP.

## What you need

- ipv6ddns running with a [resolver](../resolver.md), here on `192.168.1.2`, and with IPv4 discovery on, so that it finds the devices at their leased addresses.
- A DHCP server with RFC 2136 dynamic DNS signed with TSIG: Kea, with its DHCP-DDNS daemon, or ISC dhcpd. Kea is the one tested.

## The configuration

Make a key for the DHCP server: `tsig-keygen -a hmac-sha256 kea`, and put its secret, the base64 after `secret`, in a file beside the configuration, `tsig_kea`.

```yaml
discovery:
  ipv4: true

zones:
  home:
    provider: resolver
    zone: lan.example.com

listeners:
  lan:
    listen:
      - dns://192.168.1.2

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 1.1.1.1
    updates:
      keys:
        kea:
          secret: ${file:tsig_kea}
          permissions:
            - names:
                zone: lan.example.com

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
```

- **`names`** lets the key send names in `lan.example.com`, with their addresses. It may change nothing else: no other zone, and no records except A, AAAA, and the DHCID records used by the conflict checks.
- **The task** is the one from [every machine on the network by name](network-wide-names.md): the names from the DHCP server become some of the `{hostname}` names it publishes. A task can write them to any zone instead, such as a DNS server of yours or a public zone.

## Kea

In `kea-dhcp4.conf` or `kea-dhcp6.conf`, send the names to the DHCP-DDNS daemon:

```json
"dhcp-ddns": {
  "enable-updates": true
},
"ddns-send-updates": true,
"ddns-update-on-renew": true,
"ddns-qualifying-suffix": "lan.example.com.",
"ddns-conflict-resolution-mode": "check-with-dhcid"
```

`ddns-update-on-renew` sends a name again each time its lease is renewed. Without it, Kea sends a name only for a new lease, and the name [lasts](#how-names-are-kept) one lease from then, so a device that renews the same lease loses its name mid-lease.

In `kea-dhcp-ddns.conf`, have the daemon send them to ipv6ddns:

```json
{
  "DhcpDdns": {
    "tsig-keys": [
      {
        "name": "kea",
        "algorithm": "HMAC-SHA256",
        "secret": "<the secret of tsig_kea>"
      }
    ],
    "forward-ddns": {
      "ddns-domains": [
        {
          "name": "lan.example.com.",
          "key-name": "kea",
          "dns-servers": [
            {
              "ip-address": "192.168.1.2",
              "port": 53
            }
          ]
        }
      ]
    },
    "reverse-ddns": {
      "ddns-domains": []
    }
  }
}
```

Leave `reverse-ddns` empty: the resolver answers the [reverse names](../resolver.md#reverse-names) of the names it has, and refuses an update of a reverse zone.

## ISC dhcpd

```
ddns-update-style standard;
ddns-domainname "lan.example.com.";
update-optimization false;

key kea {
	algorithm hmac-sha256;
	secret "<the secret of tsig_kea>";
};

zone lan.example.com. {
	primary 192.168.1.2;
	key kea;
}
```

`update-optimization false` sends a name again at each renewal, as Kea's `ddns-update-on-renew` does. dhcpd sets its own TTL: if `ddns-ttl` makes it shorter than a third of the lease, a name lasts less than a lease.

## Check that it works

Renew a device's lease, or reconnect it. ipv6ddns logs the update:

```
key kea: an update of its names changed printer.lan.example.com
```

The web report lists the name under the device, `reported by kea`, and the resolver answers it: `dig printer.lan.example.com`, with every address of the device.

## How names are kept

- **A name goes to the device at its address.** Discovery finds the device at its leased address once the device sends traffic, and the name is given to it. A name whose address discovery hasn't seen yet waits until it has.
- **The DHCP server resolves conflicts**, as RFC 4703 describes: a DHCID record for each name says which client owns it. If another client asks for the name, it is refused, and the first keeps it. With `ddns-conflict-resolution-mode: no-check-without-dhcid`, Kea sends no checks, and the last client to ask gets the name.
- **The checks only see names the DHCP server sent.** A name a device announces itself, over mDNS, or a record of the resolver's own, is not "in use" to them. Two devices with one name both have it, with the addresses of both, unless the task tells them apart with `{n}`: `{n}.{hostname}` gives `1.printer` and `2.printer`.
- **A name lasts one lease after the server last sent it**, unless the server removes it first. ipv6ddns takes the lease as three times the TTL the server sends with the name's address, because Kea's TTL is a third of the lease, as RFC 4702 suggests. A TTL under twenty seconds, including zero, gives a minute. Each time the server sends the name again, at a renewal, its lease starts over. If the server stops, or a removal is lost, the name goes by itself. Discovery's [`lifetime`](../reference/configuration.md#discovery) doesn't end it, and a device found later gets it too.
- **The TTL decides how long the name lasts.** Kea's `ddns-ttl-percent` or `ddns-ttl` change it if you set them: a TTL under a third of the lease drops names mid-lease.
- **A name the server removes**, when the lease is released or expires, goes at once, unless the device announces that name some other way.
- **A restart keeps the names**: each key's names are saved in `state_dir`, in `names-<key>,<zone>.json`, with when the server last sent each one. A name lasts the rest of its lease, and one whose lease ended while ipv6ddns was stopped is dropped.
- **A name is one label below the zone**, such as `printer.lan.example.com`. A name with more labels, such as `a.printer.lan.example.com`, or a wildcard, belongs to no device: the update is answered `REFUSED`, as if it were outside the key's permissions, and changes nothing.
- **The TTLs the server sends are not published**: the zone the task writes to sets its own.
- **Names written in the configuration win**, as always: a task that names a device by its MAC keeps that name.

## Common problems

- **Nothing in the log.** The server's updates don't reach ipv6ddns: check the address in `dns-servers`, and that the DHCP server is in the resolver's `allow`.
- **`NOTAUTH`, with `BADSIG` or `BADKEY`.** The secret, the key's name or its algorithm differ: they must be the same on both sides.
- **`REFUSED`.** The log says why, such as a zone other than the permission's, or a reverse zone.
- **A name that never reaches a device.** Discovery hasn't found the device at its address: check that IPv4 discovery is on, and that the device is in the web report.
- **Names that go mid-lease**, with `the name ... is removed: its DHCP server did not send it again within its lease` in the log. The server doesn't send names at renewals: set Kea's `ddns-update-on-renew: true`, or dhcpd's `update-optimization false`.

## More

- [Dynamic updates](../local-zones.md#dynamic-updates): the keys, the permissions, and the answers.
- [Names by the hosts' names](../hostnames.md): how a name becomes a name of a task, and when two devices share one.
- [The configuration reference](../reference/configuration.md#updates): every key.
