# The web report

The web server shows the report: every name with its addresses, what each task took, the hosts found, and the state of every part of ipv6ddns. It also serves `/healthz` for health checks, `/status.json` and Prometheus `/metrics`.

Turn it on by naming a [listener](listeners.md) in `web.listeners`. It serves the listener's `http://` entries, port 8053 by default, and its `https://` entries, port 443:

```yaml
listeners:
  web:
    listen:
      - http://192.168.1.0/24     # this machine's address in the LAN, port 8053
    allow:                        # anyone else gets 403
      - 192.168.1.0/24

web:
  listeners:
    - web
```

The report has no login. Limit who can read it with the listener's [`allow`](listeners.md#allow), or, behind a reverse proxy, listen only on an address the proxy reaches. The configuration it shows contains no secrets.

To serve the report on port 443 next to a resolver's DNS over HTTPS, as `https://dns.lan.example.com/`, use one [listener for both](listeners.md#sharing-an-https-port).

## Over HTTPS

An `https://` entry serves HTTPS, HTTP/1.1 and HTTP/2, on port 443 unless it gives another. The `http://` entries stay HTTP, so the web server can serve both: for example, HTTP on the address the Home Assistant app's page uses, and HTTPS on the LAN. If port 443 is taken, give another, such as `https://192.168.1.2:8443`.

The listener's `tls` names the [certificate](certificates.md) it shows: files you provide, or one that ipv6ddns gets from Let's Encrypt and renews, as here. A resolver and the web server can share a certificate.

```yaml
listeners:
  web:
    listen:
      - http://172.30.32.1:8053
      - https://192.168.1.0/24
    tls: home

web:
  listeners:
    - web

certificates:
  home:
    acme:
      names:
        - status.lan               # status.lan.example.com, in the zone public
      zone: public

zones:
  public:                          # your public domain, at its DNS provider
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
    ttl: 1h
```

- Until the first certificate arrives, the HTTPS entries refuse connections, and the report says why. When a certificate's files are replaced, by ipv6ddns or anything else, the next client gets the new one without a restart. See [a certificate from Let's Encrypt](certificates.md#a-certificate-from-lets-encrypt).
- Browsers check that the certificate matches the name in the address. Open `https://status.lan.example.com`, not the IP address, with a [record](local-zones.md#records) or a task that points the name at the server.
- [Push sources](sources.md#a-routers-updates) can receive updates over HTTPS too, if the router's client checks the certificate.

## What it serves

| Path | Serves |
|---|---|
| `/` | The report: see [reading the report](#reading-the-report). A browser gets it as a web page; anything else, such as `curl`, gets it as text |
| `/status.txt` | The report as text, for a browser too |
| `/healthz` | `ok` while the process runs and its [resolvers](resolver.md) answer; 503, with the reason, when one doesn't. For health checks |
| `/status.json` | Everything in the report, as JSON: see below |
| `/metrics` | Prometheus metrics: see below |
| `/nic/update` | Where a router sends a [push source](sources.md#a-routers-updates) its addresses |

`/status.json` has, at the top level:

- `problems`, with how many things are `failing`, how many `alarms_ended` in the last day and how many `warnings` there are;
- `warnings` and the last `events`, as in the report;
- `zones`, with each name's addresses and the state of its updates;
- `tasks`, with the hosts each filter took and left, and [why](filtering.md#why-an-address-is-taken-or-left);
- `hosts`, the discovered hosts with their `names`, `services` and `addresses`. Each address has its `network`, `types`, `found_by`, `checking`, and the names it went to, `taken`;
- `networks`, the IPv6 networks of the links and who announced each, and the discovery's `traffic`;
- `sources`, `plugins` and `homeassistant`;
- `resolvers`, `listeners`, `certificates`, `blocklists`, and `announced`, the [encrypted DNS ipv6ddns announces](dns-encryption.md#announced-by-ipv6ddns);
- the guard's `alarms`, the `routers` and `dhcp_servers` it heard, and `notify`, how [alerts](alerts.md) are sent.

`/metrics` has, for each name, its addresses, its updates by result and its last success; metrics for the sources, the [resolvers](resolver.md#in-the-report), the blocklists, the certificates and the discovered hosts; the packets discovery sent and received, by interface and protocol; the guard's active alarms, `ipv6ddns_guard_alarms`, and the alerts sent and failed, `ipv6ddns_alerts_sent_total` and `ipv6ddns_alerts_failed_total`; and on Linux, `process_resident_memory_bytes` and `process_open_fds`.

## Reading the report

The web report, or `--live` in a terminal, shows each name with its addresses, the tasks that give it and the state of its updates. Then it shows what each task took, and each host found, with its names, how each address was seen, the network it is in and that network's router, and the built-in DNS server if you use it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/report-dark.svg">
  <img src="images/report-light.svg" alt="The report: every name with its addresses, the names in green, then what happened lately, what each task took and left, the network of the link with the router that advertises it, the hosts found, each with its names and addresses, how each was seen, and the network it is in, then the built-in DNS server, serving, in green, with its queries and its cache, and the listeners.">
</picture>

From top to bottom:

- **Problems** is there only when something is wrong, and says it by how much it matters. First what is **failing** now, anywhere in the report, in red: a name whose update failed, a source, a plugin, a certificate, a resolver that isn't serving, a blocklist never downloaded, an ongoing [alarm](alerts.md) of the guard, a router or DHCP server that isn't allowed. Each is under its section's title, as that section says it, with its error. Then the guard's **alarms that ended** in the last day. Then the **warnings**: parts of the configuration that run but do nothing, such as a name a task gives that isn't in its zone. Each is listed once, with when it was first reported; the log has them too.
- **The names**: each zone's names and their addresses, in the order of the zone's tree. A name comes before the names under it, and names at the same level are sorted A to Z, with numbers by value: `example.com`, `2.a.example.com`, `10.a.example.com`, `b.example.com`. Each name says which tasks give it, and why its next update waits: `writing now`, `next update in 8s, after a change`, `retry in 40s, after an error`, or `next update now, as asked`.
- **Recent** is the last 30 events, newest first, each with its time in UTC: a name written, or its update failed; a host given a name, or no longer named; a source's addresses changed, or it failed or works again; a plugin's reading failed or works again; a certificate obtained, renewed, or failing; a blocklist downloaded, or its download failed; Home Assistant connected or gone; and the warnings. A host seen again is not an event.
- **Why**: the tasks, with the hosts each took and left, the sources, the plugins, the networks of the links, and the [discovered hosts](discovery.md#the-hosts-in-the-report) with their names. The **two times** beside a host's name or address are how long ago it was first seen, and how long it has left before it expires.
- **The services and the program**: the resolvers, the listeners, the certificates, the blocklists, Home Assistant's device, the **traffic** discovery [sent and received](discovery.md#what-it-sends), the configuration as read, and the version, with how long it has been running.

Anything that fails has its last error on the line below it, worded as the provider, the service or the program gave it.

In a browser:

- **Colors** follow the browser's light or dark theme. A state is red when it fails, amber when it waits or has no address, and green when it works; every state is also written out in words. The other colors only tell kinds of things apart: [zones](reference/configuration.md#zones) in violet, [tasks](reference/configuration.md#tasks) in pink, hosts, [host names](discovery.md#names) and the names in DNS in green, [MACs](filtering.md#mac-and-mac_type) in orange, [interfaces](discovery.md#interfaces) in blue, the rest of the configuration in indigo, [addresses](filtering.md#address) in cyan, and details in grey. Titles are bold.
- **Links:** anything that names a thing leads to that thing's own lines: a host's name or MAC to the host under discovery, a task to what it took, a zone to its names, a name to its records, an address to the host that has it, a network to its routers, and a resolver, a listener, a source or a plugin to its section.
- **Folding:** a line with lines under it has a mark on its left that folds them away, and a section also folds at its title. A folded zone shows how many names it has, a folded name its addresses, and a folded host its names and how many addresses it has. When a line has more than 20 lines under it, such as the hosts of a large network or the names of a zone, each of them starts folded. The browser remembers what you folded and opened, and a link opens whatever its target is folded in.
- **The filter** box at the top shows only the lines directly under a title, and a zone's names, that contain the text you type: for example, a host by part of its name, its MAC or an address.
- **Refresh:** the page redraws itself every 5 seconds, and waits while you select text. Without JavaScript it stays as it was sent, with nothing folded.

