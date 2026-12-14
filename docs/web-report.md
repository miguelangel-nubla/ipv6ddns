# The web report

The web server, `web`, serves the report on its `listeners`. [Listeners](listeners.md) are defined under the top-level `listeners`, each with a name of your choice; a listener's `listen` takes one entry or a list. The web server serves its listeners' `http://` entries, on port 8053 by default, and their `https://` entries, on port 443:

```yaml
listeners:
  web:
    listen:
      - http://127.0.0.1:8053
      - http://10.2.3.0/24

web:
  listeners:
    - web
```

After the scheme, an `http://` entry is one of these:

| Entry | Listens on |
|---|---|
| `8053` | that port, on every address of the machine |
| `192.0.2.1:8053`, `[2001:db8::1]:8053` | that address and port |
| `192.0.2.1`, `2001:db8::1`, `[2001:db8::1]` | that address, port 8053 |
| `10.2.3.0/24`, `10.2.3.0/24:8080` | each address the machine has in that network, port 8053, or the one given |
| `myhost:8053`, `myhost` | every address the name resolves to, looked up again every 10 seconds |

A port alone, or a network, follows the machine's addresses: when the machine gets a new address, for example from DHCP or a new prefix, ipv6ddns listens on it within seconds. Each address gets its own socket, so an answer leaves from the address the request came to. A host name is looked up again every 10 seconds; if it isn't found, the listener keeps the addresses it had.

[Home Assistant's device](home-assistant-integration.md#where-it-listens) listens on `esphome://` entries, with its own default port, 6053.

The report has no authentication. Use a listener's `allow` to limit it to some networks, such as `192.168.1.0/24`; any other client gets `403`. Behind a reverse proxy, listen only on an address the proxy reaches.

To serve the report on port 443 next to a resolver's DNS over HTTPS, as `https://dns.lan.example.com/`, use one [listener](listeners.md#sharing-an-https-port) for both.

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
| `/status.json` | The same state as JSON: `warnings`, the last `events`, `zones`, `resolvers`, `blocklists`, `certificates`, `listeners`, what router advertisements say about each listener, `announced` (see [Announced by ipv6ddns](dns-encryption.md#announced-by-ipv6ddns)), the `guard`'s `alarms`, the `routers` and `dhcp_servers` it heard, and how its alarms are sent, `notify` (see [alerts](alerts.md)), `sources`, `plugins`, `homeassistant`, the discovery's `traffic`, the `networks` of the links with who announced each, and the discovered `hosts`, each with its `addresses` and `names`. Each address has its `network`, its `types`, `found_by` and `checking`, as in the report, and the names it went to, `taken`. Last, the `tasks`, with the hosts each filter took and those it left, each with its reason: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left) |
| `/metrics` | Prometheus metrics: for each name, its addresses, its updates by result and its last success; for the sources, the resolvers, the blocklists, the certificates and the discovered hosts; the packets discovery sent and received, by interface and protocol, and the most it sent in one second; the guard's active alarms by kind, `ipv6ddns_guard_alarms`, and the alerts sent and given up by target, `ipv6ddns_alerts_sent_total` and `ipv6ddns_alerts_failed_total`; and on Linux, the program's `process_resident_memory_bytes` and `process_open_fds` |
| `/nic/update` | Where a router sends a [push source](sources.md#a-routers-updates) its addresses |

## Reading the report

The web report, or `--live` in a terminal, shows each name with its addresses, the tasks that give it and the state of its updates. Then it shows what each task took, and each host found, with its names, how each address was seen, the network it is in and that network's router, and the built-in DNS server if you use it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/report-dark.svg">
  <img src="images/report-light.svg" alt="The report: every name with its addresses, the names in green, then what happened lately, what each task took and left, the network of the link with the router that advertises it, the hosts found, each with its names and addresses, how each was seen, and the network it is in, then the built-in DNS server, serving, in green, with its queries and its cache, and the listeners.">
</picture>

From top to bottom:

- **Warnings** are parts of the configuration that run but do nothing, such as a name a task gives that isn't in its zone. Each is listed once, with when it was first reported. The log shows them too, but `--live` shows no log. In `/status.json` they are `warnings`, each with its `text` and `since`.
- **The names**: each zone's names and their addresses, in the order of the zone's tree. A name comes before the names under it, and names at the same level are sorted A to Z, with numbers by value: `example.com`, `2.a.example.com`, `10.a.example.com`, `b.example.com`. Each name says which tasks give it, and why its next update waits: `writing now`, `next update in 8s, after a change`, `retry in 40s, after an error`, or `next update now, as asked`. In `/status.json`, each name has `tasks`, `writing`, and `next_update_reason`, which is `change`, `retry`, `asked`, or `null` when none waits.
- **Recent** is the last 30 events, newest first, each with its time in UTC: a name written, or its update failed; a host given a name, or no longer named; a source's addresses changed, or it failed or works again; a plugin's reading failed or works again; a certificate obtained, renewed, or failing; a blocklist downloaded, or its download failed; Home Assistant connected or gone; and the warnings. A host seen again is not an event. In `/status.json` they are `events`, each with `at`, `mood` (`info`, `works`, `waits` or `fails`), and `text`.
- **Why**: the tasks, with the hosts each took and left, the sources, the plugins, the networks of the links, and the discovered hosts with their [names](discovery.md#names). The **two times** beside a host's name or address are how long ago it was first seen, and how long it has left before it expires.
- **The services and the program**: the resolvers, the listeners, the certificates, the blocklists, Home Assistant's device, the **traffic** discovery [sent and received](discovery.md#what-it-sends), the configuration as read, and the version, with how long it has been running.

Anything that fails has its last error on the line below it, in the report and in `--live`, worded as the provider, the service or the program gave it. The configuration in the report contains no secrets. Limit who can read the report with the listener's `allow`, as above.

In a browser:

- **Colors** follow the browser's light or dark theme. A state is red when it fails, amber when it waits or has no address, and green when it works; every state is also written out in words. The other colors only tell kinds of things apart: [zones](reference/configuration.md#zones) in violet, [tasks](reference/configuration.md#tasks) in pink, hosts, [host names](discovery.md#names) and the names in DNS in green, [MACs](filtering.md#mac-and-mac_type) in orange, [interfaces](discovery.md#interfaces) in blue, the rest of the configuration in indigo, [addresses](filtering.md#address) in cyan, and details in grey. Titles are bold.
- **Links:** anything that names a thing leads to that thing's own lines: a host's name or MAC to the host under discovery, a task to what it took, a zone to its names, a name to its records, an address to the host that has it, a network to its routers, and a resolver, a listener, a source or a plugin to its section.
- **Folding:** a line with lines under it has a mark on its left that folds them away, and a section also folds at its title. A folded zone shows how many names it has, a folded name its addresses, and a folded host its names and how many addresses it has. When a line has more than 20 lines under it, such as the hosts of a large network or the names of a zone, each of them starts folded. The browser remembers what you folded and opened, and a link opens whatever its target is folded in.
- **The filter** box at the top shows only the lines directly under a title, and a zone's names, that contain the text you type: for example, a host by part of its name, its MAC or an address.
- **Refresh:** the page redraws itself every 5 seconds, and waits while you select text. Without JavaScript it stays as it was sent, with nothing folded.

The same state is at `/status.json` as JSON, and at `/metrics` for Prometheus: see [what it serves](#what-it-serves).
