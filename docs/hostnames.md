# Names from host names

A task's name can be a template. Instead of one fixed name, a template makes a name for every host the task matches, from the name the host gives itself. Every device on the LAN that announces a name then gets one in DNS, such as `printer.lan.example.com` or `laptop.lan.example.com`, without a task of its own. Names appear as hosts arrive, and go when they leave.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

zones:
  home:
    provider: resolver
    zone: lan.example.com

tasks:
  lan:
    hosts:
      - address:
          type:
            - ula
    names:
      home:
        - "{hostname}"
        - "{n}.{hostname}"
```

- **The host names** come from [discovery](discovery.md#names): mDNS, other protocols that carry names, or a plugin that reads your router's DHCP leases.
- **The task's [filters](filtering.md)** decide which hosts get a name, and which of each host's addresses the name gets, as for any task.
- **The zone** can be any: a [resolver](resolver.md) zone, a DNS provider, or both. Here it is a subdomain of a domain you own; if you don't own one, use `home.arpa`: see [choosing a domain](local-zones.md#choosing-a-domain).

For a complete setup, see the guide [every machine on the network by name](guides/network-wide-names.md).

## The placeholders

| In the name | It is | The name's addresses |
|---|---|---|
| `{hostname}` | A name of the host | Those of every host with that name that the filters match |
| `{n}` | The host's position among hosts with the same name, from 1, ordered by MAC. Needs `{hostname}` | The host's own |
| `{mac}` | The host's MAC, as twelve digits: `001122334455` | The host's own |

Quote a template: YAML gives a bare `{` a meaning of its own. You can add text around the placeholders: `"{hostname}.lan"`, `"{n}.{hostname}"`, `"dev-{mac}"`, or `"*.{hostname}"` for a wildcard.

- **`{hostname}` on its own** is one name shared by every host called that. If two devices both say `printer`, `printer` has the addresses of both. A host with several names, say one from mDNS and another from the router's leases, gets each of them.
- **`{n}.{hostname}`** tells hosts with the same name apart: `1.printer`, `2.printer`, in MAC order. The number is only the host's position among the hosts present right now: when `1.printer` leaves, `2.printer` becomes `1.printer`. A host alone with its name is `1.printer`, alongside `printer` from `{hostname}`.
- **`{mac}`** never changes, whichever hosts come and go and whatever the host calls itself. It needs no name at all, so `"dev-{mac}"` names every host the filters match.

## A name written wins

Any device on the network can claim to be called `nas` or `router`. So a name written in the configuration always beats a template:

- **A task's fixed name** keeps only the addresses its own tasks give it. A host whose template name would collide with it is left out; at a provider, the log says so once.
- **A resolver zone's record** stays as written. A host with the same name doesn't change its answer.

For a name that matters, write it in a task with a [filter by MAC](filtering.md#mac-and-mac_type), and leave templates for everything else.

A name that isn't in the configuration has no such protection. Say you created a record `www` by hand at a provider. A `"{hostname}"` template takes it over as soon as a host on the network calls itself `www`: the record gets that host's addresses, and yours are removed. To keep host names apart from your own records, put something around the placeholder, such as `"{hostname}.lan"` or `"{hostname}.hosts"`.

Details:

- **A template never makes the zone's own name.** If the zone is `lan` and a device calls itself `lan`, `"{hostname}"` gives it no name, and the zone's own records stay as they are. The log says so once.
- **Host names are cleaned before use.** Each becomes one DNS label of lower-case letters, digits and hyphens, never `*` and never containing a dot.

## When a host leaves

When discovery drops a host at the end of its [lifetime](discovery.md#lifetimes), the host's names lose its addresses. A name left with no address has its records removed, and is then forgotten. A resolver stops answering it at once, and from then on forwards it upstream like any name it doesn't have.

A host that leaves while ipv6ddns isn't running is a problem at a DNS provider: by default, ipv6ddns doesn't know about names it wrote before its last start, so that host's records stay. (Records of hosts still present are corrected as they are found again, and a resolver keeps its names in memory, so neither has this problem.) Two settings help:

- **[`discovery.remember`](discovery.md#after-a-start)**: a host that left less than its lifetime before the start is restored from the file, expires when it would have, and its records are removed then.
- **`remove_orphans`**, in a zone: ipv6ddns keeps the names it wrote addresses for in `published-<zone>.json` in the [state folder](configuration.md#state). After a start, a name in that file that nothing has any more, such as a host that left long ago or a task removed from the configuration, has its records removed once discovery's `lifetime` has passed (an hour by default), unless a host has it again by then. The wait lets the hosts still present be found first. The report shows each such name, and when it goes.

<!-- part -->
```yaml
zones:
  home:
    provider: cloudflare
    zone: example.com
    token: ${CLOUDFLARE_TOKEN}
    remove_orphans: true
```

`remove_orphans` is off by default. It only knows names written since it was turned on, and only their address records.

Don't turn it on in a zone whose names [another instance](installation.md#one-name-kept-by-two-instances) also keeps: each instance would remove the names that only the other has, and the other doesn't write them again until their addresses change.

## What it doesn't do

- **Sources:** a source's addresses belong to no host, so they go only to a task's fixed names, never to a template. A task whose names are all templates can't have [`sources`](sources.md).
- **Rate limits:** each name from a template is a separate update. With many named hosts, that is as many updates at start, and a provider that limits requests may slow them down. The zone's `retry` handles any update that is refused.

Template mistakes, such as an unknown placeholder or `{n}` without `{hostname}`, stop the start; `--check` shows them, with the key and what to write instead.
