# Names by the hosts' names

A task's name can be a template. Instead of one fixed name, a template makes a name for every host the task matches, from what the host calls itself. Every device on the LAN that announces a name gets one in DNS, such as `printer.lan.example.com` or `laptop.lan.example.com`, with no task of its own. Names appear as hosts arrive, and go when they leave.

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

How the parts fit together:

- **The hosts' names** come from [discovery](discovery.md#names): mDNS, other protocols that carry names, or a plugin that reads your router's DHCP leases.
- **The task's filters** decide which hosts get a name, and which of each host's addresses the name has, as they do for any task.
- **The zone** can be any: a [resolver](resolver.md) zone, a DNS provider, or both.

The zone here is a subdomain of a domain you own. Without one, use `home.arpa`: see [choosing a domain](resolver.md#choosing-a-domain).

For a complete setup, see the guide [every machine on the network by name](guides/network-wide-names.md).

## The placeholders

| In the name | It is | The name's addresses |
|---|---|---|
| `{hostname}` | A name of the host | Those of every host with that name that the filters match |
| `{n}` | The host's position among hosts with the same name, from 1, ordered by MAC. Needs `{hostname}` | The host's own |
| `{mac}` | The host's MAC, as twelve digits: `001122334455` | The host's own |

Write a template in quotes, because YAML gives a bare `{` a meaning of its own. You can add text around the placeholders: `"{hostname}.lan"`, `"{n}.{hostname}"`, `"dev-{mac}"`, or `"*.{hostname}"` for a wildcard.

- **`{hostname}` on its own** is one name shared by every host called that. If two devices both say `printer`, `printer` has the addresses of both. A host with several names, say one from mDNS and another from the router's leases, gets each of them.
- **`{n}.{hostname}`** tells hosts with the same name apart: `1.printer`, `2.printer`, in MAC order. The number is only the host's position among the hosts present right now: when `1.printer` leaves, the other one becomes `1.printer`. A host that is alone with its name is `1.printer`, beside `printer` of `{hostname}`.
- **`{mac}`** stays the same whichever hosts come and go, and whatever the host calls itself. It needs no name at all, so `"dev-{mac}"` names every host the filters match.

## A name written wins

Any device on the network can claim to be called `nas` or `router`. So a name written in the configuration always beats a template:

- **A task's fixed name** keeps only its own tasks' addresses. A host that calls itself the same, and would get that name from a template in the same zone, is left out of it. At a provider, the log says so once.
- **A resolver zone's record** stays as written. A host with the same name doesn't change its answer.

A name that isn't in the configuration has no such protection. Say you created a record by hand at a provider, `www`. A template `"{hostname}"` takes it over as soon as a host on the network says it's called `www`. The record gets that host's addresses, and the addresses you gave it are removed. To keep the hosts' names apart from your own records, put something around the placeholder, such as `"{hostname}.lan"` or `"{hostname}.hosts"`.

For a name that matters, write it in a task, with a filter by MAC, and leave templates for everything else.

A template never makes the zone's own name. Say the zone is `lan`, and a device calls itself `lan`. With `"{hostname}"` it gets no name, because that name would be the zone itself, and the zone's own records stay as they are. The log says so once.

Names are cleaned before use. Each becomes one DNS label of lower-case letters, digits and hyphens. A cleaned name is never `*` and never contains a dot.

## When a host leaves

When discovery lets a host go, at the end of its [lifetime](discovery.md#lifetimes), the host's names lose its addresses. A name left with no address has its records removed, and is then forgotten. A resolver stops answering the name straight away. From then on it asks its upstream servers for it, as for any name it doesn't have.

Without more, ipv6ddns can't know about the names it created before it was last started. If a host left while ipv6ddns wasn't running, the host's records stay at the DNS provider, and nothing removes them. The records of hosts that are still there are corrected as the hosts are found. A resolver doesn't have this problem, since it keeps its names in memory. Two settings change that:

- **[`discovery.remember`](discovery.md#after-a-start)**: a host that left less than its lifetime before the start comes back from the file, and expires as it would have, and its records are removed then.
- **`remove_orphans`**, in a zone: ipv6ddns keeps the names it wrote addresses for, in `published-<zone>.json` in the [state folder](configuration.md#state). At a start, a name in it that nothing has, as a host that left long ago or a task taken out of the configuration, has its records removed once the discovery's `lifetime` has passed, an hour by default, unless a host has it again by then. The wait lets the hosts that are there be found again first. The report shows each such name, and when it goes.

<!-- part -->
```yaml
zones:
  home:
    provider: cloudflare
    zone: example.com
    token: ${CLOUDFLARE_TOKEN}
    remove_orphans: true
```

`remove_orphans` is off by default. Don't turn it on in a zone whose names [another instance](installation.md#one-name-kept-by-two-instances) keeps too: each instance removes the names that it alone doesn't have, and the other doesn't write them again until their addresses change. It knows of the names written since it was turned on, and only of address records: a name it never wrote stays as it is.

## What it doesn't do

- **Sources:** the addresses of a task's [`sources`](sources.md), which have no MAC, go only to the names written in the task. A template's names belong to hosts, and a source's addresses don't belong to any host. A task whose names are all templates can't have sources: that is an error.
- **Rate limits:** each name from a template is updated on its own. On a network with many named hosts, that means as many updates when ipv6ddns starts, and a provider that limits requests may slow them down. The zone's `retry` takes care of any update that is refused.

## The errors

| The mistake | The error |
|---|---|
| A placeholder that doesn't exist | `tasks.lan.names.home[0]: "{host}" has {host}, which is nothing a name is made of: write {hostname}, {mac} or {n}` |
| `{n}` without `{hostname}` | `tasks.lan.names.home[0]: "{n}.lan" has {n} without {hostname}: {n} tells apart the hosts of one name, as {n}.{hostname}` |
| A brace on its own | `tasks.lan.names.home[0]: "nas}" is not a name: the character '}' can't be in a DNS name: a name has letters, digits, hyphens and underscores, with dots between its parts` |
