# Configuration

The configuration is a single YAML file, passed with `--config`. JSON is valid YAML, so a JSON file works too.

- Every key is in the [configuration reference](reference/configuration.md).
- The [example configuration](../packaging/example.config.yaml) shows every part in use.
- The [guides](guides/README.md) have complete setups to start from.
- Updating from an earlier version: [upgrading](migration.md) says what each key is now.

`ipv6ddns --check --config FILE` checks a configuration and reports what is wrong with it, without starting.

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
  - Its `hosts` are [filters](filtering.md): they choose which addresses found by [discovery](discovery.md) belong to the task.
  - Its `sources` add the addresses of the [sources](sources.md) it lists.
  - Its `names` say which names get those addresses, in which zones.

  A name used in several tasks gets the addresses of all of them.
- **A zone** is a DNS zone at a provider, with the provider's keys next to `provider`. Each provider's keys are in the [providers reference](reference/providers.md). A zone also has two timings, and an option:
  - `debounce` is a short wait that gathers several changes into one update.
  - `retry` is how long to wait after a failed update. Until then, ipv6ddns leaves the provider alone. Addresses that change in the meantime are sent with the retry, not before it.
  - `remove_orphans`, off by default, removes at start the records of names it wrote earlier that nothing has any more: see [when a host leaves](hostnames.md#when-a-host-leaves).

  After an update, ipv6ddns reads the name's records back from the provider. This catches a provider that reports a change as made without making it. If the records differ from what it wrote, the update counts as failed, the retry runs it again, and the error says what the provider has, such as `after the update, the provider has 2001:db8::1, 2001:db8::2 for nas.example.com AAAA, not 2001:db8::1`. Duck DNS has no way to read a name, so the update's answer is checked instead, and its TXT record is not read back.
- **Sources** and **discovery** are where the addresses come from.
- **A resolver**, under `resolvers`, is ipv6ddns's own DNS server for the clients on the network. It answers the zones whose provider is `resolver`: see the [resolver](resolver.md).

### How names are written

A task's name is relative to the zone:

- `nas` is `nas.lan.example.com`;
- `"@"` is the zone itself;
- `"*.nas"` is a wildcard.

You can also write the name in full, `nas.lan.example.com`, or in another letter case. It is still the same name, and every task that uses it, however written, adds its addresses to it. A full name with a trailing dot, such as `nas.lan.example.com.`, must be inside the zone.

Use lower case for names in the provider's records too. Some providers match a record's name exactly as written, so a record you created by hand in another case, such as `NAS`, may not be found. It is then neither updated nor removed, and the provider serves it alongside the name's own records.

### Disabled records

At a MikroTik, OPNsense, AdGuard Home or UniFi provider, ipv6ddns treats a disabled record as your choice. It leaves the record as it is, whatever its address, and adds no record next to it. So that address stays unanswered, even when the name has it again.

Technitium is different: whenever a record of a type is added to a name, it enables the name's disabled records of that type, so a record can't stay disabled there. On Technitium, disabled records are treated like any other: one with an address the name has is enabled, and one with an address it no longer has is removed.

## State

ipv6ddns writes a few files of its own and reads them back at start, so that a restart loses nothing:

| What | File |
|---|---|
| The addresses a [push source](sources.md#a-routers-updates) was sent last | `push-<source>.json` |
| The hosts the discovery found, with [`discovery.remember`](discovery.md#after-a-start) | `discovery.json` |
| The addresses an `http`, `dns` or `homeassistant` [source](sources.md#runs) told last, with its `remember` | `source-<source>.json` |
| The names a zone wrote addresses for, with its [`remove_orphans`](hostnames.md#when-a-host-leaves) | `published-<zone>.json` |
| The [ACME](resolver.md#a-certificate-from-lets-encrypt) certificates and their keys, with the account's key, `acme-account.key`, and the directory each certificate came from, `<certificate>.directory`, beside them | `tls/<certificate>/`, or its `certificate` and `key` |
| The [blocklists](resolver.md#blocking), and what their servers said about them, each named after a hash of its `url` | `blocklists/<hash>.txt` and `blocklists/<hash>.json` |
| The names a DHCP server sent with a key of a resolver's [dynamic updates](guides/dhcp-server-names.md) | `names-<key>,<zone>.json` |
| The key Home Assistant gave the [device](home-assistant-integration.md) | `homeassistant.state` |
| An ACME certificate's challenges, while they may still be in the zone, so that the next start removes them | `<certificate>.challenges`, beside its `certificate`, such as `tls/<certificate>/fullchain.pem.challenges` |
| The values a key's [`challenges`](guides/certificates-for-other-machines.md) permission added, with when each was added, so that one its client left behind is removed after an hour. The hash is of the permission's `names`, and a file no permission uses is removed at start | `challenges-<resolver>,<key>,<zone>,<hash>.json` |

Addresses changed by a key of a resolver's [dynamic updates](resolver.md) are kept in the push source's file, `push-<source>.json`, as a router's are.

The files go in the folder `state`, next to the configuration, unless `state_dir` names another, either absolute or relative to the configuration's folder. ipv6ddns creates the folder at start, readable by its owner only. Set `state_dir` when the configuration's folder is read-only, as a mounted secret is:

```yaml
state_dir: /var/lib/ipv6ddns
```

An ACME certificate's `certificate` and `key` are relative to `state_dir` too. The files of a certificate you supply yourself, without ACME, stay relative to the configuration's folder.

- **On Linux, the folder belongs to the user ipv6ddns runs as.** At start, still root, ipv6ddns hands the folder and its contents to that user, unless they already belong to it: see [what it runs as](installation.md#what-it-runs-as). Links inside it, and files with more than one name (hard links), are left alone, so that nothing outside the folder changes owner.
- **It must not hold a file root reads at start**: the configuration (as the configuration's own folder would), a file named by [`${file:}`](#secrets), or an `identity_file`. The user owns the folder's contents, and could replace such a file, or swap in a link to one of root's. ipv6ddns refuses such a `state_dir`, and names the file.
- **It is handed over only if it is private or empty**: mode `0700`, as ipv6ddns, systemd's `StateDirectory` and the packages' OpenRC service create it, or a new, empty volume. A `state_dir` that isn't private and has files in it, such as a shared folder, is refused before anything in it changes; if it really is ipv6ddns's own, `chmod 700` it. A system folder, such as `/var` or `/etc`, is always refused.
- **Anything mounted in it**, or that can't be handed to the user, is left as it is, and the log says which.
- **Every folder above it must let the user through.** A parent closed to the user, such as one with mode `0700`, stops the start, and the log names it. Open it with `chmod o+x`, which lets the user pass through without reading anything there.
- **Before 0.35 the files were next to the configuration.** If `state_dir` isn't set and `state` doesn't exist yet, ipv6ddns moves them into `state` at start, and logs each one.

## Secrets

Any text in the configuration can contain:

| You write | It becomes |
|---|---|
| `${NAME}` | The environment variable `NAME` |
| `${file:PATH}` | The content of a file, without its final newline. This is how Docker and Kubernetes provide secrets. A relative path is relative to the configuration's folder |
| `$${` | A literal `${` |

Any other `$` is kept as written: `pa$$word` stays `pa$$word`.

```yaml
zones:
  cloudflare:
    provider: cloudflare
    token: ${file:/run/secrets/cloudflare_token}
    zone: example.com
    ttl: 1h
```

Secrets are substituted after the YAML is parsed, so a secret's content is never read as YAML. A missing variable or file is an error, which names the key, not the value.

## Proxies

When `HTTPS_PROXY` is set (or `HTTP_PROXY`, for `http://`), some of ipv6ddns's HTTP requests go through the proxy, except to hosts in `NO_PROXY`. The rest connect directly, whatever the environment says.

| Through the proxy | Directly |
|---|---|
| An [`http` source](sources.md), whose address is then the one the proxy goes out from | Every DNS provider, Cloudflare and Route 53 among them, and the plugins |
| The [blocklists'](resolver.md#blocking) downloads | The resolver's upstream servers, DNS over HTTPS too |

So on a network whose only way out is a proxy, the providers can't be reached: the machine ipv6ddns runs on needs direct access to them.

## Validation

The configuration is checked as it loads, and every problem is reported, not just the first. Any of these stops the start, with an error that says where the problem is, what is wrong, and what to write instead:

- an unknown key, such as a typo;
- a value of the wrong type;
- a missing required key;
- a zone with a key its provider doesn't take, a plugin with a key of another plugin type, or a source with a key of another type of source, such as `addresses` in an `http` one;
- a reference to something that doesn't exist, such as a task's zone or a resolver's listener.

The [schema](reference/config.schema.json) describes the same keys for editors: put `# yaml-language-server: $schema=https://ipv6ddns.com/reference/config.schema.json` at the top of the file.

A key written twice in one YAML block is an error too, rather than the last one silently winning. Typical cases are two tasks with the same name after a copy and paste, or two `zones:` blocks. A key brought in by a merge (`<<:`) and then written in the block itself doesn't count as a duplicate: the block's own value wins.

The file is read as YAML 1.2: `yes`, `no`, `on` and `off` are plain words, not booleans. Only `true` and `false` are.
