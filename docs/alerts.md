# Alerts

ipv6ddns already hears every router advertisement, ARP message, neighbor advertisement and DHCP message on the links it runs on. The guard uses that to raise an alarm when something on the network pretends to be what it isn't:

| Alarm | What it means |
|---|---|
| **Rogue router advertisement** | A router that isn't one of yours advertised itself. Hosts that listen may take it as their router, or take addresses and DNS servers from it: the attack of a rogue RA, or a device plugged in with its own router turned on. |
| **Rogue DHCP server** | A DHCP server that isn't one of yours answered, over IPv4 or IPv6. Hosts may take their address, router and DNS servers from it. |
| **Spoofed address** | Another MAC answered for an address that is a router's, one you protect, or this machine's own: ARP spoofing or NDP spoofing, to have the hosts' traffic sent to it. |
| **Address conflict** | An address went back and forth between two MACs: two hosts claim it. |

The guard runs wherever discovery runs, with nothing to write. Every key is in the [configuration reference](reference/configuration.md#alerts).

## Where the alarms go

An alarm is always:

- in the log, as a warning when it begins and a line when it ends;
- in the report's `Guard:` section, with the routers and DHCP servers heard, and in `/status.json` as `guard`;
- in `Recent:`, the report's last events;
- in the metrics, as `ipv6ddns_guard_alarms{kind="rogue_router"}`, the alarms of each kind that go on;
- on the [Home Assistant device](home-assistant-integration.md#the-entities), as a problem entity of each kind, and the last alarm's text.

To also be notified, list where to send each alarm, as it begins and as it ends:

```yaml
alerts:
  notify:
    - apprises://apprise.example.com/${APPRISE_KEY}?tags=security
    - https://hooks.example.com/ipv6ddns
```

Each is a [secret](configuration.md#secrets), as it often holds a key. Two kinds are sent to:

- **`apprise://` or `apprises://`**, of an [Apprise API](https://github.com/caronc/apprise-api) server, which sends it on to Discord, Slack, Telegram, Gotify, ntfy, email, Pushover and the hundred other services Apprise knows. ipv6ddns knows none of them: the server holds their URLs and keys, by the key of its configuration that you write after the host. `apprises://` is over HTTPS. A path before the key is kept, for a server behind a proxy at `apprises://example.com/apprise/KEY`; a login in the URL, as `apprises://user:password@apprise.example.com/KEY`, is sent as basic authentication; and `?tags=` chooses which of the configuration's services are sent to. ipv6ddns posts `{"title", "body", "type", "tag"}` to `/notify/KEY`, with the type `failure` as an alarm begins and `success` as it ends.
- **`https://` or `http://`**, a webhook: the alarm is posted as JSON, for a program to read, as Home Assistant's webhook trigger, n8n or Node-RED:

```json
{
  "source": "ipv6ddns",
  "host": "nas",
  "state": "began",
  "kind": "rogue_dhcp",
  "title": "Rogue DHCP server on nas",
  "message": "192.168.1.66 at 02:11:22:33:44:55 offered 192.168.1.150 on eth0.",
  "subject": "192.168.1.66 on eth0",
  "interface": "eth0",
  "text": "192.168.1.66 at 02:11:22:33:44:55 offered 192.168.1.150 on eth0",
  "first": "2026-12-14T20:01:12Z",
  "last": "2026-12-14T20:01:12Z",
  "count": 1,
  "held_before": 0
}
```

`state` is `began` or `ended`. `kind` is `rogue_router`, `rogue_dhcp`, `spoofed_address` or `address_conflict`. `subject` tells one alarm from the others of its kind.

A message that isn't delivered is tried again after 10 seconds, a minute and 5 minutes, then given up; the report says how many were sent and given up, and the last error, which never has the URL. The report, `/status.json` and the metrics name a target by its scheme and host alone, as `apprises://apprise.example.com`: keep a secret in its path or its login, not in its host. The messages to one target arrive in their order.

An alarm is sent once as it begins, however often it is seen while it goes on, and once as it ends. Of each kind, at most 5 are sent at once, and then one each 10 minutes: a flood of made-up routers or servers is in the log and the report, and the next message sent says how many of its kind weren't.

## What is allowed

### Routers and DHCP servers

With nothing written, the guard learns: the routers and DHCP servers heard on an interface in its first 10 minutes are yours, from the start, or from when the interface comes. It asks for them so that each is heard: the routers by a router solicitation, the DHCP servers by a DISCOVER over IPv4 whose answer is to be broadcast, and an INFORMATION-REQUEST over IPv6, three times within the 10 minutes. It asks the DHCP servers again every hour after, as a server answers a host to its MAC alone, where no other host hears it.

A router or a server heard after the 10 minutes is an alarm. One that is yours and was off at the start, as a second router of a pair, is an alarm too: write yours so that it is never one. So is a device that advertises routes without being your router, as a Thread border router (an Apple TV, a HomePod, a Nest hub) that comes later: write it in `routers` too.

```yaml
alerts:
  routers:
    - fe80::1                # the address of the link it advertises from
    - 00:00:5e:00:02:01      # or its MAC: of VRRP, the group's
  dhcp_servers:
    - 192.168.1.1
    - fe80::1
```

With `routers` written, only those may advertise, from the start, and the guard doesn't learn routers; the same of `dhcp_servers`. A DHCP server over IPv4 is known by the identifier it says, its option 54, or by the address it sends from; over IPv6, by the address it sends from.

This machine's own router advertisements, as those it sends with [`announce`](resolver.md#announced-by-ipv6ddns), are never an alarm: from one of its addresses, at one of its MACs. An advertisement with this machine's MAC written in it, from another address, is.

A DHCP server that names itself as one of yours, from another MAC, is an alarm too: a rogue server that copies your server's identifier.

The DISCOVER over IPv4 is sent only with [`discovery.ipv4`](discovery.md#families) on, as this machine sends nothing over IPv4 without it. It is from this machine's MAC and from no address, as a host's that has none. Your DHCP server offers that MAC an address, and keeps it for a moment for it, as of any host that asks. Some servers log that the offer wasn't taken.

### Protected addresses

Each router's address of the link is protected: from its first advertisement, it may only be at the MAC it advertised from. So is this machine's own: another MAC that answers for it is an alarm, though not one of this machine's other interfaces, which Linux lets answer for each other's addresses. Write the others you want guarded, as a router's IPv4 address or a DNS server's:

```yaml
alerts:
  protected:
    - 192.168.1.1 00:11:22:33:44:55        # an address and the MACs that may have it
    - 192.168.1.53                         # without MACs: the first it is seen at
```

The virtual MACs of VRRP, `00:00:5e:00:01:xx` of IPv4 and `00:00:5e:00:02:xx` of IPv6, may have any protected address: a group's address goes between its routers.

Any other address may move: when a device takes the place of another, or a container is made again with a new MAC. It is an alarm only when it goes back to the MAC it left within 10 minutes: two hosts that claim it. A VRRP group's MACs and this machine's own are left out. A host with two interfaces on one network, as a Raspberry Pi on its cable and its Wi-Fi, may answer for its address from both, and be one; write it in `protected` with both MACs, and it isn't.

## How long an alarm lasts

An alarm goes on while it is seen, and ends once it hasn't been for an hour, or `quiet`:

```yaml
alerts:
  quiet: 15m
```

`quiet` is 10 minutes or more: an address that goes back and forth is said once in 10 minutes, and a router advertises every 10 minutes at the most by default, so a shorter one would end an alarm that goes on. The report lists the alarms that ended in the last day. One that begins again after it ended is sent again.

## Turning it off

```yaml
alerts:
  enabled: false
```

## What it can't see

- It sees what reaches this machine's interfaces. A switch sends a host's unicast traffic to that host alone, so an attack on another host's traffic is seen only through what it broadcasts: the ARP and neighbor advertisements a spoofer sends to all, the router advertisements, and the DHCP answers to this machine's questions.
- A rogue DHCP server that answers only some hosts, by their MACs, is seen only when it answers one where this machine hears it.
- A switch's RA guard or DHCP snooping that drops what a rogue sends drops it before it reaches this machine too: the guard has nothing to see, which is what you want.
- DHCP is heard where discovery hears [names](discovery.md#names), which needs `CAP_NET_RAW` on Linux and root on macOS.
