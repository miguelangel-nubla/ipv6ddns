# Names from your DHCP server

Your DHCP server knows the name each device asks for with its lease. With dynamic DNS, it can send those names to ipv6ddns, signed with a key. ipv6ddns gives each name to the device discovery found at that address, as if the device had announced the name itself. A task's `{hostname}` then publishes it with every address of the device, IPv6 included, wherever the task writes.

That's more than the DHCP server's own DNS updates give: the server only knows the IPv4 address it leased, while ipv6ddns adds the IPv6 addresses the device got without DHCP.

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

`ddns-update-on-renew` sends the name again at every renewal. Without it, Kea sends a name only for a new lease, and a device that keeps renewing loses its name after one lease: see [how names are kept](#how-names-are-kept).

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

**Which device gets the name.** The name goes to whatever device discovery finds at the leased address, once that device sends traffic. Until then the name waits. Names written in the configuration, by MAC, still win.

**How long it lasts.** One lease after the server last sent it, or until the server removes it (when the lease is released or expires), whichever comes first. A device that also announces the name some other way, such as mDNS, keeps it.

- ipv6ddns takes the lease as three times the TTL the server sends, since Kea's TTL is a third of the lease (RFC 4702). A TTL under 20 seconds, including 0, counts as a minute.
- Each renewal that sends the name again starts the lease over. That is why the server must send names at renewals (`ddns-update-on-renew`, or dhcpd's `update-optimization false`). If you shorten the TTL below a third of the lease with Kea's `ddns-ttl-percent` or `ddns-ttl`, names drop mid-lease.
- If the server stops, or a removal is lost, the name still expires on its own. Discovery's [`lifetime`](../reference/configuration.md#discovery) doesn't end it.
- A restart keeps the names, in `names-<key>,<zone>.json` in the [state folder](../configuration.md#state). A name whose lease ended while ipv6ddns was stopped is dropped.
- The TTL the server sends is not published: the zone the task writes to uses its own.

**Conflicts.** The DHCP server resolves them with DHCID records (RFC 4703): if another client asks for a name already owned, it is refused. With `ddns-conflict-resolution-mode: no-check-without-dhcid`, Kea skips the check and the last client wins. The check only sees names the DHCP server sent, so a device that announces the same name over mDNS shares it; `{n}.{hostname}` tells such devices apart.

**One label only.** A name must be directly below the zone, such as `printer.lan.example.com`. Deeper names and wildcards are refused (`REFUSED`) and change nothing.

## Common problems

- **Nothing in the log.** The server's updates don't reach ipv6ddns: check the address in `dns-servers`, and that the DHCP server is in the resolver's `allow`.
- **`NOTAUTH`, with `BADSIG` or `BADKEY`.** The secret, the key's name or its algorithm differ: they must be the same on both sides.
- **`REFUSED`.** The log says why, such as a zone other than the permission's, or a reverse zone.
- **A name that never reaches a device.** Discovery hasn't found the device at its address: check that IPv4 discovery is on, and that the device is in the web report.
- **Names that go mid-lease**, with `removed the name ...: its DHCP server neither renewed nor deleted it within its lease` in the log. The server doesn't send names at renewals: set Kea's `ddns-update-on-renew: true`, or dhcpd's `update-optimization false`.

## More

- [Dynamic updates](../local-zones.md#dynamic-updates): the keys, the permissions, and the answers.
- [Names from host names](../hostnames.md): how a name becomes a name of a task, and when two devices share one.
- [The configuration reference](../reference/configuration.md#updates): every key.
