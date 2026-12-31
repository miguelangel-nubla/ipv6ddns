# Alerts

The guard raises an alarm when a device on the network pretends to be something it isn't. It needs no setup: it uses the router advertisements, ARP messages, neighbor advertisements and DHCP messages that discovery already hears.

| Alarm | What it means |
|---|---|
| **Rogue router advertisement** | A router that isn't yours advertised itself. Hosts that listen may use it as their router, or take addresses and DNS servers from it. This is the rogue RA attack, or a device plugged in with its own router turned on. |
| **Rogue DHCP server** | A DHCP server that isn't yours answered, over IPv4 or IPv6. Hosts may take their address, router and DNS servers from it. |
| **Spoofed address** | Another MAC answered for a router's address, an address you protect, or this machine's own address. This is ARP or NDP spoofing, done to get the hosts' traffic sent to the spoofer. |
| **Address conflict** | An address went back and forth between two MACs: two hosts claim it. |

The guard runs wherever discovery runs. All its keys are in the [configuration reference](reference/configuration.md#alerts).

## Where the alarms go

Every alarm shows up:

- in the log, as a warning when it begins and a line when it ends;
- in the report's `Problems:` section, first of all, while it goes on and for a day after it ended;
- in the report's `Guard:` section, together with the routers and DHCP servers heard, and in `/status.json` as `guard`;
- in `Recent:`, the report's last events;
- in the metrics, as `ipv6ddns_guard_alarms{kind="rogue_router"}`: the number of active alarms of each kind;
- on the [Home Assistant device](home-assistant-integration.md#the-entities), as a problem entity for each kind, plus the text of the last alarm.

To also get notified when an alarm begins and when it ends, list where to send it:

```yaml
alerts:
  notify:
    - apprises://apprise.example.com/${APPRISE_KEY}?tags=security
    - https://hooks.example.com/ipv6ddns
```

Each target is a [secret](configuration.md#secrets), since it often holds a key. Two kinds of target work:

- **`apprise://` or `apprises://`** sends to an [Apprise API](https://github.com/caronc/apprise-api) server, which passes the message on to Discord, Slack, Telegram, Gotify, ntfy, email, Pushover or any of the other services Apprise supports. The Apprise server holds those services' URLs and keys, under a configuration key that you write after the host: `apprises://apprise.example.com/KEY`.
  - `apprises://` uses HTTPS, `apprise://` plain HTTP.
  - A path before the key is kept, for a server behind a proxy: `apprises://example.com/apprise/KEY`.
  - A login, as in `apprises://user:password@apprise.example.com/KEY`, is sent as basic authentication.
  - `?tags=` chooses which of the configuration's services get the message.
  - ipv6ddns posts `{"title", "body", "type", "tag"}` to `/notify/KEY`, with type `failure` when an alarm begins and `success` when it ends.
- **`https://` or `http://`** is a webhook: the alarm is posted as JSON for a program to read, such as Home Assistant's webhook trigger, n8n or Node-RED:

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

`state` is `began` or `ended`. `kind` is `rogue_router`, `rogue_dhcp`, `spoofed_address` or `address_conflict`. `subject` tells one alarm apart from others of the same kind.

An alarm is sent once when it begins, however often it is seen while it lasts, and once when it ends. Messages to one target arrive in order.

A message that fails is retried after 10 seconds, 1 minute and 5 minutes, then dropped. The report shows how many were sent and dropped, and the last error, which never includes the URL. The report, `/status.json` and the metrics name a target by its scheme and host only, as in `apprises://apprise.example.com`: so keep a secret in the path or the login, not in the host.

For each kind, at most 5 messages are sent at once, then one every 10 minutes. A flood of fake routers or servers still shows in full in the log and the report, and the next message sent says how many of its kind were held back.

## What is allowed

### Routers and DHCP servers

By default the guard learns your routers and DHCP servers: the ones heard on an interface during its first 10 minutes count as yours, starting when ipv6ddns starts or when the interface comes up. To make sure each one is heard, the guard asks for them three times within those 10 minutes: a router solicitation for the routers, and for the DHCP servers an IPv4 DISCOVER whose answer is to be broadcast and an IPv6 INFORMATION-REQUEST. After that it asks the DHCP servers again every hour, because a server answers a host at its MAC alone, where no other host hears it.

A router or server first heard after the 10 minutes is an alarm. That includes one of yours that was off at the start, such as the second router of a pair, and a device that advertises routes without being your router, such as a Thread border router (an Apple TV, a HomePod, a Nest hub) that joins later. Write these down so that they never raise an alarm:

```yaml
alerts:
  routers:
    - fe80::1                # the link-local address it advertises from
    - 00:00:5e:00:02:01      # or its MAC; for VRRP, the group's virtual MAC
  dhcp_servers:
    - 192.168.1.1
    - fe80::1
```

With `routers` written, only those routers may advertise, from the start, and the guard doesn't learn any. `dhcp_servers` works the same way. An IPv4 DHCP server is recognized by the identifier it gives (option 54) or by the address it sends from; an IPv6 one by the address it sends from.

Some details:

- This machine's own router advertisements, such as those it sends with [`announce`](dns-encryption.md#announced-by-ipv6ddns), are never an alarm when they come from one of its addresses at one of its MACs. An advertisement that carries this machine's MAC but comes from another address is an alarm.
- A DHCP server that gives the identifier of one of yours, from another MAC, is an alarm: it is a rogue server copying your server's identifier.
- The IPv4 DISCOVER is sent only with [`discovery.ipv4`](discovery.md#families) on, because without it this machine sends nothing over IPv4. It comes from this machine's MAC with no address, like a host that has none yet. Your DHCP server offers that MAC an address and reserves it briefly, as for any host that asks. Some servers log that the offer wasn't taken.

### Protected addresses

These addresses are protected automatically:

- **Each router's link-local address.** From its first advertisement, it may only be at the MAC it advertised from.
- **This machine's own addresses.** Another MAC that answers for one is an alarm. This machine's other interfaces are allowed, since Linux lets them answer for each other's addresses.

List any other address you want guarded, such as a router's IPv4 address or a DNS server's:

```yaml
alerts:
  protected:
    - 192.168.1.1 00:11:22:33:44:55        # an address and the MACs that may have it
    - 192.168.1.53                         # without MACs: the first one it is seen at
```

The VRRP virtual MACs, `00:00:5e:00:01:xx` for IPv4 and `00:00:5e:00:02:xx` for IPv6, may have any protected address, because a group's address moves between its routers.

Any other address may move, for example when a device replaces another, or a container is recreated with a new MAC. It is an alarm only when it goes back to the MAC it left within 10 minutes, which means two hosts claim it. VRRP MACs and this machine's own MACs are ignored for this. A host with two interfaces on one network, such as a Raspberry Pi on both cable and Wi-Fi, may answer for its address from both and look like a conflict: list it in `protected` with both MACs to avoid that.

## How long an alarm lasts

An alarm stays active while it is seen, and ends once it hasn't been seen for an hour, or for `quiet`:

```yaml
alerts:
  quiet: 15m
```

`quiet` must be at least 10 minutes. An address that flips back and forth is reported once every 10 minutes, and by default a router advertises at most every 10 minutes, so a shorter value would end alarms that are still going on. The report lists the alarms that ended in the last day. An alarm that begins again after it ended is sent again.

## Turning it off

```yaml
alerts:
  enabled: false
```

## What it can't see

- It sees only what reaches this machine's interfaces. A switch sends a host's unicast traffic to that host alone, so an attack on another host's traffic is seen only through what is broadcast: the ARP and neighbor advertisements a spoofer sends to everyone, router advertisements, and DHCP answers to this machine's own requests.
- A rogue DHCP server that answers only some hosts, by their MACs, is seen only when it answers one where this machine can hear it.
- A switch's RA guard or DHCP snooping drops a rogue's packets before they reach this machine too, so the guard sees nothing. That is what you want.
- DHCP is heard where discovery hears [names](discovery.md#names), which needs `CAP_NET_RAW` on Linux and root on macOS.
