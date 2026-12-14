# Configuration

The configuration is a single file, in YAML, which you pass with `--config`. JSON is YAML too, so a file in JSON reads as well.

- Every key is in the [configuration reference](reference/configuration.md).
- The [example configuration](../packaging/example.config.yaml) shows every part in use.
- The [guides](guides/README.md) have complete setups to start from.
- Coming from 0.31: [upgrading to 0.32](migration.md) says what each key is now.

`ipv6ddns --check --config FILE` reads a configuration and says what is wrong with it, without starting.

## Its parts

```yaml
tasks:          # the names to keep, and which addresses they get
  nas:
    hosts:      # which discovered addresses the task takes
      - mac: 00:11:22:33:44:55
    sources:    # plus the addresses of these sources
      - wan
    names:
      home:     # the names to keep in the zone home
        - nas

zones:          # the DNS zones, each at its provider, with the provider's keys
  home:
    provider: technitium
    url: http://127.0.0.1:5380
    token: ${TECHNITIUM_TOKEN}
    zone: lan.example.com
    ttl: 5m

sources:        # addresses without a MAC
  wan:
    type: dns

discovery:      # how hosts are found: IPv6, and IPv4 when asked
  ipv4: true
```

- **A task** gives names their addresses.
  - Its `hosts` are [filters](filtering.md): they choose which of the addresses that [discovery](discovery.md) finds belong to the task.
  - Its `sources` add the addresses of the [sources](sources.md) it lists.
  - Its `names` say which names get those addresses, in which zones.

  A name used in several tasks gets the addresses of all of them.
- **A zone** is a DNS zone at a provider, with the provider's keys beside `provider`. Each provider's keys are in the [providers reference](reference/providers.md). A zone also has two timings:
  - `debounce` is a short wait that gathers several changes into one update.
  - `retry` is how long to wait after a failed update. Until then, ipv6ddns leaves the provider alone. Addresses that change in the meantime are sent with the retry, not before it.
  - `remove_orphans`, off by default, removes at a start the records of names it wrote before that nothing has any more: see [when a host leaves](hostnames.md#when-a-host-leaves).
  - After an update, ipv6ddns reads the name's records back from the provider. Records other than those it wrote make the update a failed one, whose error says what the provider has, as `after the update, the provider has 2001:db8::1, 2001:db8::2 for nas.example.com AAAA, not 2001:db8::1`, and the retry runs it again. So a provider that answers a change as made and doesn't make it shows up. Duck DNS has no way to read a name but the answer of an update, which is checked in its place, and its TXT record is not read back.
- **Sources** and **discovery** are where the addresses come from.
- **A resolver**, under `resolvers`, is ipv6ddns's own DNS server for the clients on the network. It answers the zones of the provider `resolver`: see the [resolver](resolver.md).

### How names are written

A task's name is relative to the zone:

- `nas` is `nas.lan.example.com`;
- `"@"` is the zone itself;
- `"*.nas"` is a wildcard.

You can also write the name in full, `nas.lan.example.com`, or in another letter case. It is still the same name, and all the tasks that use it, however they write it, give it their addresses together. A name written in full with a dot at its end, as `nas.lan.example.com.`, must be of the zone.

Write names in lower case in the records at the provider too. Some providers match a record's name exactly as written, so a record you created by hand in another case, such as `NAS`, may not be found. It is then neither updated nor removed, and the provider answers it alongside the name's own records.

### Disabled records

At a MikroTik, OPNsense, AdGuard Home or UniFi provider, ipv6ddns treats a disabled record as your own choice. It leaves the record as it is, whatever its address, and adds no record next to it. So that address stays unanswered, even when the name has it again.

Technitium is different: it enables a name's disabled records of a type whenever a record of that type is added to the name, so a record can't stay disabled beside the name's records. There, disabled records behave like any other record: one of an address the name has is enabled, and one of an address it no longer has is removed.

## State

ipv6ddns writes a few files of its own, and reads them back at start, so that a restart loses nothing:

| What | File |
|---|---|
| The addresses a [push source](sources.md#a-routers-updates) was sent last | `push-<source>.json` |
| The hosts the discovery found, with [`discovery.remember`](discovery.md#after-a-start) | `discovery.json` |
| The addresses an `http`, `dns` or `homeassistant` [source](sources.md#runs) told last, with its `remember` | `source-<source>.json` |
| The names a zone wrote addresses for, with its [`remove_orphans`](hostnames.md#when-a-host-leaves) | `published-<zone>.json` |
| The certificates of [ACME](resolver.md#a-certificate-from-lets-encrypt), their keys, the account's key, `acme-account.key`, and the directory each certificate was got from, `<certificate>.directory`, beside them | `tls/<certificate>/`, or its `certificate` and `key` |
| The [blocklists](resolver.md#blocking), and what their servers said of them, each named after a hash of its `url` | `blocklists/<hash>.txt` and `blocklists/<hash>.json` |
| The names a DHCP server sent a key of a resolver's [dynamic updates](guides/dhcp-server-names.md) | `names-<key>,<zone>.json` |
| The key Home Assistant gave the [device](home-assistant-integration.md) | `homeassistant.state` |
| The challenges of an ACME certificate, while they may be at the zone, so that the next start removes them | `<certificate>.challenges`, beside its `certificate`, as `tls/<certificate>/fullchain.pem.challenges` |
| The values a key's [`challenges`](guides/certificates-for-other-machines.md) permission added, with when each was added, for the hour after which one its client left is removed. The hash is of the permission's `names`, and a file no permission uses is removed at the start | `challenges-<resolver>,<key>,<zone>,<hash>.json` |

The addresses a key of a resolver's [dynamic updates](resolver.md) changed are kept in the push source's file, `push-<source>.json`, as a router's.

The files are in the folder `state`, beside the configuration, unless `state_dir` gives another, relative to the configuration's folder or absolute. ipv6ddns makes the folder at its start, readable by its owner alone. Give another when the configuration's folder is read-only, as a mounted secret's is:

```yaml
state_dir: /var/lib/ipv6ddns
```

- **On Linux, the folder is the user's ipv6ddns runs as.** At its start, as root, ipv6ddns makes it and what is in it that user's, unless it already is: see [what it runs as](installation.md#what-it-runs-as). A link in it is left as it is, and so is a file of more than one name, so that nothing outside the folder becomes the user's.
- **It must not hold a file root reads at the start**: the configuration, as the configuration's own folder would, a file a [`${file:}`](#secrets) names, or an `identity_file`. The user owns what is in it, and could put another file in its place, or a link to one of root's. ipv6ddns refuses such a `state_dir`, and says which file.
- **A folder becomes the user's only when it is private, or empty**: one of mode `0700`, as ipv6ddns, systemd's `StateDirectory` and the packages' OpenRC service make it, or a new, empty volume. A `state_dir` that is not private and has files in it, as a folder others use, is refused before anything in it changes: if it is ipv6ddns's own, `chmod 700` it. A folder of the system, as `/var` or `/etc`, is refused always.
- **What is mounted in it**, and what can't be made the user's, is left as it is, and the log says which.
- **Each folder above it must let the user through**: a folder above it that is closed to the user, as one of mode `0700`, stops the start, and the log says which. Open it with `chmod o+x`, which lets the user through and read nothing there.
- **Before 0.35 the files were beside the configuration.** Where `state_dir` is not written and `state` is not there yet, ipv6ddns moves them into `state` at its start, and the log says each.

The `certificate` and `key` of an ACME certificate are then relative to `state_dir` too. The files of a certificate you give, without ACME, are yours, and stay relative to the configuration's folder.

## Secrets

Any text in the configuration can contain:

| You write | It becomes |
|---|---|
| `${NAME}` | The environment variable `NAME` |
| `${file:PATH}` | The content of a file, without its final newline. This is how Docker and Kubernetes provide secrets. A relative path is relative to the configuration's folder |
| `$${` | A literal `${` |

A `$` anywhere else is as written: `pa$$word` stays `pa$$word`.

```yaml
zones:
  cloudflare:
    provider: cloudflare
    token: ${file:/run/secrets/cloudflare_token}
    zone: example.com
    ttl: 1h
```

They are put in after the YAML is read, so what a secret has in it is never read as YAML. A missing variable or file is an error. The error names the key, not the value.

## Proxies

Some of what ipv6ddns sends over HTTP goes through a proxy when `HTTPS_PROXY` is set, or `HTTP_PROXY` for `http://`, except to the hosts in `NO_PROXY`. The others connect directly, whatever the environment says.

| Through the proxy | Directly |
|---|---|
| An [`http` source](sources.md), whose address is then the one the proxy goes out from | Every DNS provider, Cloudflare and Route 53 among them, and the plugins |
| The [blocklists'](resolver.md#blocking) downloads | The resolver's upstream servers, DNS over HTTPS too |

So on a network whose only way out is a proxy, the providers can't be reached. The machine ipv6ddns runs on needs a direct way out to them.

## Validation

The configuration is checked as it loads, and every problem is told, not only the first. Any of these stops the start, with an error that says where it is, what is wrong, and what to write instead:

- an unknown key, such as a typo;
- a value of the wrong type;
- a missing required key;
- a zone with a key its provider doesn't take, a plugin with a key of another plugin type, or a source with a key of another type of source, such as `addresses` in an `http` one;
- a name of something that doesn't exist, as a task's zone or a resolver's listener.

The [schema](reference/config.schema.json) is the same keys, for an editor: put `# yaml-language-server: $schema=https://raw.githubusercontent.com/miguelangel-nubla/ipv6ddns/main/docs/reference/config.schema.json` at the top of the file.

In YAML, a key written twice in one block is an error too, instead of the last one silently winning. Typical cases are two tasks with the same name after a copy and paste, or two `zones:` blocks. A key that a merge (`<<:`) brought in, and the block then writes itself, is not written twice: the block's own wins.

The file is read as YAML 1.2: `yes`, `no`, `on` and `off` are words, not true and false. Only `true` and `false` are.
