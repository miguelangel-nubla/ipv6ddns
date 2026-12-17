# Names from host names

A task's name can be a template. Instead of one fixed name, a template makes a name for every host the task matches, from the name the host gives itself, or from the services it announces. Every device on the LAN that announces a name then gets one in DNS, such as `printer.lan.example.com` or `laptop.lan.example.com`, without a task of its own. Names appear as hosts arrive, and go when they leave.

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
| `{n}` | The host's position among hosts that make the same name, from 1, ordered by MAC. Needs `{hostname}`, `{service}`, `{instance}` or `{txt:KEY}` | The host's own |
| `{mac}` | The host's MAC, as twelve digits: `001122334455` | The host's own |
| `{service}` | The type of a service the host announces, without its underscore and protocol: `ipp` for `_ipp._tcp` | Those of every host offering it that the filters match |
| `{instance}` | A service's instance name, written as a [free-text name](#how-a-claimed-name-is-written): `brother-hl-l2350dw-series` for `Brother HL-L2350DW series` | Those of every host with that instance name that the filters match |
| `{txt:KEY}` | The value of a key of a service's TXT record, written as a free-text name: `{txt:friendly_name}` is `living-room-sensor` for an ESPHome device that says `friendly_name=Living Room Sensor` | Those of every host with that value that the filters match |

Quote a template: YAML gives a bare `{` a meaning of its own. You can add text around the placeholders: `"{hostname}.lan"`, `"{n}.{hostname}"`, `"dev-{mac}"`, or `"*.{hostname}"` for a wildcard.

- **`{hostname}` on its own** is one name shared by every host called that. If two devices both say `printer`, `printer` has the addresses of both. A host with several names, say one from mDNS and another from the router's leases, gets each of them.
- **`{n}.{hostname}`** tells hosts with the same name apart: `1.printer`, `2.printer`, in MAC order. The number is only the host's position among the hosts present right now: when `1.printer` leaves, `2.printer` becomes `1.printer`. A host alone with its name is `1.printer`, alongside `printer` from `{hostname}`.
- **`{mac}`** never changes, whichever hosts come and go and whatever the host calls itself. It needs no name at all, so `"dev-{mac}"` names every host the filters match.

## Names from services

`{service}`, `{instance}` and `{txt:KEY}` make a name of each [service](discovery.md#services) a host announces over mDNS, rather than of the host's own name. They work like `{hostname}`: a name shared by several hosts has the addresses of all of them, and `{n}` tells them apart.

<!-- part -->
```yaml
tasks:
  printers:
    hosts:
      - service: _ipp._tcp
    names:
      home:
        - "{instance}.printers"  # brother-hl-l2350dw-series.printers
        - "{txt:note}.printers"  # office.printers, from the location set in the printer
  esphome:
    hosts:
      - service: _esphomelib._tcp
    names:
      home:
        - "{txt:friendly_name}.esphome" # living-room-sensor.esphome
```

- **The services that make names** are those the task's [`service` filters](filtering.md#service) select, by type, instance, port and TXT. Here only the printers' `_ipp._tcp` makes names, not the `_http._tcp` of their web pages or their `_scanner._tcp`. When one of the task's filters has no `service`, every service of the host makes a name: `"{service}.{hostname}"` then lists everything a host offers, such as `http.nas`, `smb.nas` and `ssh.nas`.
- **`{txt:KEY}`** is the value a service gives a key in its TXT record. Many devices put a better name there than their host name: an ESPHome device gives the name you wrote in its configuration as `friendly_name`, and a printer its location as `note`. A service without the key, or with the key alone and no value, makes no name. The report shows each service's TXT record.
- **A name per service, and per host name.** A host offering two selected services gets a name for each. With `{hostname}` too, it gets one for each pair of host name and service.
- **The name has the host's addresses**, not the service's port: DNS address records have none. A client must know the port, as it does for a host's own name.
- **A name comes and goes with its service**: it appears when the host announces the service, and goes when the service does.

## Choosing a host's names

A host often has several names: the one it answers with for its address, the one it sends over DHCP, its lease's at the router, and the names that programs on it announce over mDNS, such as a dashboard's own name or the random names a browser uses to hide local addresses. A name written as `name` with settings chooses which of them fill `{hostname}`:

<!-- part -->
```yaml
tasks:
  lan:
    hosts:
      - address:
          type: [ula]
    names:
      home:
        # The host's own name: from the first source in the list that has one
        - name: "{hostname}"
          sources: [mdns_reverse, llmnr_reverse, netbios, lease, dhcp, mdns_address]
          pick: first
        # What programs on it announce, under a subdomain of their own, with no reverse lookup
        - name: "{hostname}.apps"
          sources: [mdns_address]
          ptr: false
```

- **`sources`** lists the [sources](discovery.md#names) whose names may fill `{hostname}`, in order, each once: `mdns_reverse`, `llmnr_reverse`, `netbios`, `lease`, `ddns`, `dhcp`, `lldp`, `ssdp`, `wsd`, `mdns_address` and `dns_reverse`. Without it, every source, in this order.
- **`pick`** is `all`, every name from the sources listed, or `first`, the names of the first source in the list that has any. Default: `all`. With `first`, a computer whose system answers `macmini` for its address gets `macmini` only, whatever its programs announce, while a sensor that only announces its name still gets that name, from the last source in the list.
- **`ptr`**: see [the reverse lookup](#the-reverse-lookup).
- **`sources` and `pick` need `{hostname}`.** A name without it has no host name to choose.
- **A name written as a string** is the same as `name` alone: every name from every source, and the reverse lookup.

The report shows each host's names with their sources, as `sources` names them, so you can see what a list would take.

## The reverse lookup

A [resolver](resolver.md#reverse-names) answers the reverse lookup of an address with one name: of the names the address has, the first task's in the configuration, then the task's first name in the zone, then the one whose host name's source comes first in the name's `sources`. So the order of the tasks and of their names decides a host's reverse name:

<!-- part -->
```yaml
tasks:
  servers:                    # first: their reverse name is the one written here
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      home:
        - nas
        - name: files         # an alias, never the reverse name
          ptr: false
  lan:
    hosts:
      - address:
          type: [ula]
    names:
      home:
        - name: "{hostname}"
          sources: [mdns_reverse, lease, dhcp, mdns_address]
          pick: first
```

- **`ptr: false`** keeps a name out of the reverse lookup of its addresses: for aliases, service names and names made of `{mac}`. It still resolves.
- **A zone with `ptr: all`** answers with every name instead: see [reverse names](resolver.md#reverse-names).
- **Other providers** have no reverse lookup from ipv6ddns: `ptr` changes nothing there.

## How a claimed name is written

A DNS name is made of letters, digits and hyphens, so each name a device claims is written as one such label:

| The device says | The name |
|---|---|
| `nas.local` | `nas`: a dotted name gives its first label |
| `ESP_1A2B3C` | `esp-1a2b3c`: lower case, and an underscore or a space becomes a hyphen |
| `Ana's iPhone` | `anas-iphone`: apostrophes are dropped |
| `Sonos - Kitchen` | `sonos-kitchen`: each run of other punctuation becomes one hyphen |
| `Salón TV` | `salon-tv`: Latin letters lose their accents |
| `Кухня` | `xn--j1agri5c`: other scripts are written in punycode |
| `Philips hue (192.168.1.10)`, an SSDP friendly name | `philips-hue-192-168-1-10`: a friendly name, or a UniFi alias, is free text, so its dots are punctuation |

- **A punycode name works everywhere** written as `xn--j1agri5c`: DNS itself only sees that form. Browsers, and Windows, also take it written as `кухня`; many command-line tools don't. The report shows both.
- **A name longer than 63 characters** is cut, at a hyphen if there is one near the end.
- **No name at all** comes from an IP address given as a name, a service's label such as `_http._tcp`, or what devices say when they have none: `localhost`, `(none)` or `null`.

## When a host's name isn't the one you want

A host goes by what it claims, and that is often a model or a serial number, such as `esp-1a2b3c` or `galaxy-s23`. Fix the name where it comes from, in this order:

1. **Rename the device.** It then says the new name over every protocol, and every `{hostname}` name follows. Use plain letters, digits and hyphens, and the name comes through as you wrote it.
2. **Name it in your router**, for a device you can't rename, if the router's [plugin](discovery.md#plugins) reads that name.
3. **Write a name in the configuration**, in a task with a [filter by MAC](filtering.md#mac-and-mac_type): see [a name written wins](#a-name-written-wins).

Where to rename common devices:

| Device | Where |
|---|---|
| Mac | *System Settings → General → Sharing → Local hostname* |
| iPhone, iPad | *Settings → General → About → Name* |
| Android | *Settings → About phone → Device name*. Some versions send their DHCP server a name of their own anyway |
| Windows | *Settings → System → About → Rename this PC* |
| Linux | `hostnamectl set-hostname NAME` |
| ESPHome | `name:` under `esphome:` in the device's configuration |
| Tasmota | The command `Hostname NAME` |
| Printers, cameras, NAS | Their web interface, under network settings: *host name* or *device name* |

What the router plugins read:

| Plugin | The names it reads |
|---|---|
| `unifi` | The client's host name, and the alias you give the client in UniFi Network |
| `mikrotik` | The host name each DHCP client sends. A lease's comment is not read |
| `linux` | The names in dnsmasq's, odhcpd's and Kea's leases. On OpenWrt, a static lease's name is the one dnsmasq writes there |
| `freebsd` | The host name each DHCP client sends |

Keep in mind:

- **A host can have several names**, one from each source that says one: mDNS, its DHCP request, NetBIOS, the router's leases. A `{hostname}` template makes a name of each. Renaming a device in one place, such as its mDNS name only, leaves the others.
- **An old name stays a while.** A name stays for its [lifetime](discovery.md#lifetimes), an hour by default, after anything last said it. A router's lease may keep the old name until the device renews it.
- **A phone's private Wi-Fi address.** Phones, tablets and Windows use a MAC of their own making on each network, and some change it from time to time. A name tied to the MAC, `{mac}`, a written name or a MAC filter, is lost when it changes, and the device turns up as a new host. Set the phone's private address for your network to fixed, or turn it off.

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

Template mistakes, such as an unknown placeholder or `{n}` alone with `{mac}`, stop the start; `--check` shows them, with the key and what to write instead.
