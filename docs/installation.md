# Installation and running

## Getting it

- **A release**: download the archive for your system from the [latest release](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest), as `ipv6ddns_Linux_arm64.tar.gz`. It has the binary, the manual page and an example configuration. The release's `checksums.txt` has each file's SHA-256.

  | System | Processors |
  |---|---|
  | Linux | `x86_64`, `i386`, `arm64`, `armv5`, `armv6`, `armv7`, `riscv64`, `ppc64`, `ppc64le`, `loong64` |
  | macOS (`Darwin`) | `arm64`, `x86_64` |
  | Windows | `x86_64`, `i386`, `arm64` |
  | FreeBSD | `x86_64`, `i386` |
  | NetBSD | `x86_64` |

  - **Linux's binaries are static**: they run on any distribution, and on a router's own system.
  - **On a router**, pick by its processor: `arm64` for most recent ones, as UniFi gateways and newer OpenWrt devices. Use `armv7` for 32-bit ARM with a floating point unit, and `armv5` for ARM without one, as the Broadcom routers of Asuswrt-Merlin: `armv6` and `armv7` stop there with `Illegal instruction`. There is no build for MIPS.
  - **It is about 20 MB**, so a router with 16 MB of flash needs USB storage or the like to hold it.
  - **On FreeBSD, NetBSD and Windows** it runs without its own discovery: the [plugins](discovery.md#plugins) find the hosts there, and the sources, providers and resolvers work as anywhere.
- **A package**, from the [latest release](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest), for your architecture. See [as a service](#as-a-service).

  | System | Package | Install it with |
  |---|---|---|
  | Debian, Ubuntu and their kin | `.deb` | `sudo apt install ./ipv6ddns_*.deb` |
  | Fedora, RHEL and theirs | `.rpm` | `sudo dnf install ./ipv6ddns_*.rpm` |
  | Arch and its kin | `.pkg.tar.zst` | `sudo pacman -U ./ipv6ddns_*.pkg.tar.zst` |
  | Alpine | `.apk` | `apk add --allow-untrusted ./ipv6ddns_*.apk` |

  The packages are for `amd64`, `arm64`, `riscv64` and 32-bit ARM. On other architectures, use the archive.

  - **On a Raspberry Pi with a 32-bit system**, the `.deb` is the `armv6` one, for every model: it is the only 32-bit ARM `.deb`, and it also runs on ARMv7.
  - **The `.rpm` and the `.apk` have one for each**, `armv6` and `armv7`, as their systems tell the two apart.
  - **Arch's package** is for `amd64`, `arm64` and `armv7`, the architectures Arch and Arch Linux ARM have.
  - **They depend on `ca-certificates`**, which every server of HTTPS is checked against.
- **With [Homebrew](https://brew.sh)**, on macOS: `brew install miguelangel-nubla/tap/ipv6ddns`. It installs the release's archive for your processor. See [as a service](#as-a-service).
- **With [Nix](https://nixos.org)**: the repository is a flake, with the package and a module for NixOS. See [on NixOS](#on-nixos).
- **Docker**: `ghcr.io/miguelangel-nubla/ipv6ddns`, for linux/386, amd64, arm/v6, arm/v7 and arm64. `:latest` and `:v0` follow the latest release, `:v0.32` follows that minor version's patches, and `:v0.32.0` stays on that exact version.
- **From source**, with [Rust](https://rustup.rs): `cargo install --locked --git https://github.com/miguelangel-nubla/ipv6ddns ipv6ddns`. The repository's `rust-toolchain.toml` names the version of Rust it builds with.
- **On a MikroTik router**, as a container: see [MikroTik](mikrotik.md#running-as-a-container-on-routeros).
- **In Home Assistant**, as an app: see [its documentation](../homeassistant/addon/DOCS.md).

Updating from an earlier version: [upgrading](migration.md) says what to change.

## What it runs as

On Linux, ipv6ddns starts as root, and gives root up at once, before it opens a socket or reads a byte from the network. It runs the same way everywhere: in a container, as the packages' service, as Home Assistant's app, and started by hand with `sudo`.

1. **As root**, it reads the configuration, every [secret](configuration.md#secrets) it names and each SSH login's `identity_file`, and makes its [state folder](configuration.md#state) its user's. None of them is read as root again, so they stay readable by root alone.
2. **Then it becomes its user**: uid and gid 65532, or the one `--user` names, as `--user ipv6ddns` or `--user 1000:1000`. Never root: `--user 0` is refused.
3. **It keeps two capabilities at the most**: `CAP_NET_RAW`, for discovery's raw sockets, and `CAP_NET_BIND_SERVICE` only when a listener's port is under the lowest one the kernel lets any user open, as 53 or 443. It empties its bounding set, and sets *no new privileges*, so it can't get root or another capability back, not even by running a program, and it runs none.

The log says what it became: `runs as uid 65532 and gid 65532, with CAP_NET_RAW`. `grep -E 'Uid|Cap|NoNewPrivs' /proc/$(pidof ipv6ddns)/status` shows it.

- **Started without root,** it doesn't start, and says so. So does a start without the capabilities it keeps, as a container started with fewer.
- **What it reads while it runs** must be readable by its user: the files of a [certificate you give](resolver.md#the-certificate-it-shows), which it reads again when they are renewed. Give the user, or one of its groups, read access to them. A user given by name keeps the groups the system gives it, as `ssl-cert` on Debian: `sudo usermod -aG ssl-cert ipv6ddns`. One given by number has its own group alone.
- **The state folder must not hold the configuration**: the user owns what is in it, and could put a configuration of its own in place of the one root reads at the next start. ipv6ddns refuses one that does.

## What discovery needs

Local discovery listens to the network and sends probes. Both need raw sockets:

- **On Linux:** `CAP_NET_RAW`, which ipv6ddns keeps from its start as root: see [what it runs as](#what-it-runs-as). Without it, ipv6ddns doesn't start, and says why.
- **On macOS:** as root. Without root, macOS tells ipv6ddns no other host's MAC, so it has this machine's own addresses and what a plugin reports: see [what discovery needs](discovery.md).
- **In Docker:**
  - **Use the host's network**, `network_mode: host` or `--network host`. On a Docker network of its own, the container sees none of the hosts. You don't need Docker's `"ipv6": true` in `daemon.json`: it only affects the networks Docker creates, not the host's.
  - **Keep `NET_RAW`.** Docker grants it by default, but other runtimes, or a Kubernetes `securityContext`, can drop it.

On a machine that runs other containers, exclude their bridges from discovery: see [interfaces](discovery.md#interfaces).

## As a service

The packages, and Homebrew, install ipv6ddns as a service, with a starting configuration and a manual page, `man ipv6ddns`. The service is systemd's in the `.deb`, the `.rpm` and Arch's package, OpenRC's in Alpine's `.apk`, and launchd's with Homebrew.

1. **Edit the configuration**: `/etc/ipv6ddns/config.yaml`, or with Homebrew `config.yaml` in the folder `ipv6ddns` of `$(brew --prefix)/etc`. Only root, and with Homebrew you, can read it, since it holds the credentials. As installed, it only discovers, and serves the report at `http://127.0.0.1:8053`. `ipv6ddns --check` tells what is wrong with it, if anything.
2. **Start it**, now and at every boot. Installing the package starts nothing.
3. **After a change** to the configuration, restart it.

| | systemd | OpenRC, on Alpine | Homebrew, on macOS |
|---|---|---|---|
| Start it, now and at every boot | `sudo systemctl enable --now ipv6ddns` | `rc-update add ipv6ddns default && rc-service ipv6ddns start` | `sudo brew services start ipv6ddns` |
| Restart it | `sudo systemctl restart ipv6ddns` | `rc-service ipv6ddns restart` | `sudo brew services restart ipv6ddns` |
| The log | `journalctl -u ipv6ddns` | `/var/log/messages`, by syslog | `ipv6ddns.log` in `$(brew --prefix)/var/log` |

- **A failure restarts it**, 5 seconds later, under systemd and OpenRC: as when a port it listens on is another program's. A configuration it can't use ends it with the exit code 78. systemd doesn't restart it then, as it would fail again: the error is in the log, and the service starts again once you fix the configuration and restart it. OpenRC restarts it either way.
- **An upgrade** keeps your configuration, and restarts the service if it runs.
- **A removal** stops the service and leaves the configuration you changed.
- **The service runs as the user `ipv6ddns`**, which the package makes, a system user with no home and no login. It starts as root, and gives root up at once, `--user ipv6ddns`, keeping `CAP_NET_RAW` for discovery and `CAP_NET_BIND_SERVICE` for a [resolver](resolver.md) on port 53, and nothing else: see [what it runs as](#what-it-runs-as). Under systemd and OpenRC alike.
- **Under systemd, it starts with what it needs for that alone**: the two it keeps, and `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP` and `CAP_CHOWN`, which it gives up with root. The file system is read-only to it, except `/etc/ipv6ddns`, where its [state folder](configuration.md#state) is, `/etc/ipv6ddns/state`, and `/var/lib/ipv6ddns`, for a [`state_dir`](configuration.md#state) there. To loosen them, use `sudo systemctl edit ipv6ddns` rather than editing the unit, which an upgrade replaces.
- **OpenRC makes `/var/lib/ipv6ddns`** for it, the user's, as systemd does.
- **With Homebrew, the service runs as root**: macOS gives raw sockets to root alone, and ipv6ddns gives root up on Linux alone.

The packages have no repository yet, so `apt`, `dnf`, `pacman` and `apk` don't upgrade them by themselves: install the new release's package over the old one.

## On NixOS

The repository is a flake. It has the package, built from source, and a NixOS module, `services.ipv6ddns`, which runs it as a systemd service under the same limits as the packages' service.

Add the flake to your system's, and enable the service:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.ipv6ddns.url = "github:miguelangel-nubla/ipv6ddns";

  outputs =
    { nixpkgs, ipv6ddns, ... }:
    {
      nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          ipv6ddns.nixosModules.default
          {
            services.ipv6ddns = {
              enable = true;
              environmentFile = "/run/secrets/ipv6ddns.env";
              settings = {
                listeners.web.listen = [ "http://127.0.0.1:8053" ];
                web.listeners = [ "web" ];
                tasks.server = {
                  hosts = [
                    {
                      self = true;
                      address.type = [ "global" ];
                    }
                  ];
                  names.public = [ "server" ];
                };
                zones.public = {
                  provider = "cloudflare";
                  token = "''${CLOUDFLARE_TOKEN}";
                  zone = "example.com";
                };
              };
            };
          }
        ];
      };
    };
}
```

| Option | |
|---|---|
| `enable` | Run the service |
| `settings` | The [configuration](reference/configuration.md), as Nix. Without `tasks`, it only discovers |
| `environmentFile` | A file of `NAME=value` lines, for the secrets the configuration names as `${NAME}` |
| `configFile` | A configuration file of your own, used in place of `settings` |
| `package` | The package to run. Default: the flake's |

- **Keep secrets out of `settings`.** It is written to the Nix store, which every user can read. Name a secret as `${NAME}` and put it in `environmentFile`, as above, or as `${file:/run/secrets/name}`. In Nix, write `''${NAME}` so that Nix leaves it alone.
- **What ipv6ddns [writes](configuration.md#state)** goes to `/var/lib/ipv6ddns`, the service's state directory: `settings` has it as its `state_dir`. A `configFile` of your own must set `state_dir: /var/lib/ipv6ddns` itself, because the service can't write beside it.
- **The flake follows `main`**, which is the latest release. To stay on a version, name its tag: `github:miguelangel-nubla/ipv6ddns/v0.32.0`.
- **On a NixOS router** that ipv6ddns reads, `nixosModules.router` makes the plugin's login: see [a NixOS router](nixos.md).
- **Without NixOS**, `nix run github:miguelangel-nubla/ipv6ddns -- --version` runs the command, and `nix profile install github:miguelangel-nubla/ipv6ddns` installs it.

## With Docker Compose

<!-- not ipv6ddns -->
```yaml
services:
  ipv6ddns:
    image: ghcr.io/miguelangel-nubla/ipv6ddns:v0
    network_mode: host
    restart: unless-stopped
    command:
      - "--config"
      - "/config/config.yaml"
    volumes:
      - ./config:/config
    environment:
      CLOUDFLARE_TOKEN: ${CLOUDFLARE_TOKEN}
    # It starts as root, and gives root up at once: these are what it needs for that, and the
    # two it keeps. NET_BIND_SERVICE is for a port under 1024, as a resolver's 53.
    cap_drop:
      - ALL
    cap_add:
      - NET_RAW
      - NET_BIND_SERVICE
      - SETUID
      - SETGID
      - SETPCAP
      - CHOWN
    security_opt:
      - no-new-privileges:true
    read_only: true
    healthcheck:
      test:
        - "CMD"
        - "/usr/local/bin/ipv6ddns"
        - "--health"
        - "http://127.0.0.1:8053/healthz"
```

`./config` has `config.yaml`, readable by root alone (`chmod 600`), and the files it names. The folder and the files are root's, `sudo chown -R root: config`: root in the container has no right to read another user's files, nor to write in their folders. ipv6ddns keeps what it writes in `./config/state`, the [state folder](configuration.md#state), which it makes its user's, uid 65532, at its start.

- **The image is ipv6ddns alone**, with the certificates the system trusts: no shell, no `curl`, nothing a break-in could use. The health check is ipv6ddns's own `--health`, which asks the web server, so give the web server a listener with `http://8053` or `http://127.0.0.1:8053`.
- **What it runs as:** root at its start, and then uid and gid 65532 with `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` for a port under 1024 on the host's network: see [what it runs as](#what-it-runs-as). Don't give the container a `user:`: it must start as root to read root's files and give that up. `SETUID` and `SETGID` change its user, `SETPCAP` empties its bounding set, and `CHOWN` makes the state folder its user's when it isn't yet. None of them is left after its start.
- **A configuration mounted read-only**, as a secret, needs a [`state_dir`](configuration.md#state) of a writable volume, outside it.

To make the container a [Home Assistant](home-assistant-integration.md) device, give it the device's key yourself. Generate the key once with `openssl rand -base64 32`. Then pass it in the container's environment, as `HOMEASSISTANT_KEY: ${HOMEASSISTANT_KEY}` next to the token, and use it in the configuration:

<!-- part -->
```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24    # the network Home Assistant is on
homeassistant:
  listeners:
    - homeassistant
  key: ${HOMEASSISTANT_KEY}
```

This way nothing is written to disk: the configuration stays mounted read-only, and the container needs no data volume.

The alternative is `key_provisioning: true`, where Home Assistant provides the key. ipv6ddns then keeps the key in `homeassistant.state`, in the state folder. That file disappears with the container unless the folder is a writable volume: see [the key](home-assistant-integration.md#the-key).

## Flags

| Flag | |
|---|---|
| `--config FILE` | The configuration file. Without it: `config.yaml` in the working directory, or else `/etc/ipv6ddns/config.yaml` |
| `--check` | Read the configuration, tell what is wrong with it, and end without starting. It ends with the exit code 78 when the configuration can't be used |
| `--live` | Show the report in the terminal, as it changes, instead of the log. It needs a terminal. `q`, Esc or Ctrl-C ends it |
| `--explain HOST` | Say why each task's filters take or leave each address of a host, given by its MAC, an address, or a name, and the names each address goes to. It reads the configuration as it is now, and asks the running ipv6ddns for its hosts: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left) |
| `--health URL` | Ask a running ipv6ddns's web server whether it is well, at a URL of `http://`, as `http://127.0.0.1:8053/healthz`, and end with 0 when it answers 200 within 5 seconds, or else 1: a container's health check, for an image that has no `curl`. See [`/healthz`](#what-it-serves) |
| `--version` | Print the version |
| `--help` | Print the flags |

Everything else is set in the [configuration file](reference/configuration.md). For example, `log.level` sets the log level, `web` and `listeners` set where the web report is served, and `discovery.lifetime` sets how long addresses last.

An unknown flag is an error, which says what to write instead.

## The web report

The web server, `web`, serves the report on its `listeners`: [listeners](resolver.md#listeners), under the top-level `listeners`, each with a name of your choice. A listener's `listen` takes one entry, or a list. The web server serves its listeners' `http://` entries, port 8053 by default, and their `https://` ones, port 443:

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

After its scheme, an `http://` entry is one of these:

| Entry | Listens on |
|---|---|
| `8053` | that port, on every address of the machine |
| `192.0.2.1:8053`, `[2001:db8::1]:8053` | that address and port |
| `192.0.2.1`, `2001:db8::1`, `[2001:db8::1]` | that address, port 8053 |
| `10.2.3.0/24`, `10.2.3.0/24:8080` | each address the machine has in that network, port 8053, or the one given |
| `myhost:8053`, `myhost` | every address the name resolves to, looked up again every 10 seconds |

A port alone, and a network, follow the machine's addresses: an address the machine gets later, as from DHCP or a new prefix, is listened on within seconds, each address with a socket of its own, so that an answer leaves from the address it was asked at. A host name is looked up again every 10 seconds, and one that isn't found keeps the addresses it had.

[Home Assistant's device](home-assistant-integration.md#where-it-listens) listens on entries of the scheme `esphome://`, with its own default port, 6053.

The report has no authentication. A listener's `allow` limits it to some networks, as `192.168.1.0/24`; any other client gets `403`. If you put it behind a reverse proxy, listen only on an address the proxy reaches.

To serve the report on port 443 beside a resolver's DNS over HTTPS, as `https://dns.lan.example.com/`, use a [listener](resolver.md#sharing-an-https-port) that both name.

### Over HTTPS

An entry that starts with `https://` serves HTTPS there, HTTP/1.1 and HTTP/2, on port 443 when it gives none. The `http://` entries stay HTTP, so the web server can serve both, for example HTTP on the address the Home Assistant app's page reaches and HTTPS on the LAN. The listener's `tls` names its certificate, of the top-level `certificates`, as for a resolver's [encrypted DNS](resolver.md#the-certificate-it-shows): files you give, or one ipv6ddns gets from Let's Encrypt by the DNS challenge and renews. A resolver and the web server can show the same one. When port 443 is taken, give another, as `https://192.168.1.2:8443`.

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

The keys of `acme` are in [a certificate from Let's Encrypt](resolver.md#a-certificate-from-lets-encrypt).

- With `acme`, the certificate and its key are written to `tls/home/` in the [state folder](configuration.md#state), unless the certificate's `certificate` and `key` say elsewhere. Until the first one is got, the HTTPS entries refuse their connections, and the report says why.
- A certificate written over its files, by ipv6ddns or anything else, is shown to the next client without a restart.
- Browsers check the certificate is for the name in the address: open `https://status.lan.example.com`, with a [record](resolver.md#records) or a task that gives the name the server's address, not the address itself.
- [Push sources](sources.md#a-routers-updates) can take their updates over HTTPS too, if the router's client checks the certificate.

### What it serves

| Path | Serves |
|---|---|
| `/` | The report: the warnings, if any, then each zone's names and their addresses, in the order of the zone's tree: a name before the names under it, and the names under one A to Z with the numbers by their value, as `example.com`, `2.a.example.com`, `10.a.example.com`, `b.example.com`; then what happened lately. After what there is comes why: the tasks, with the hosts each took and left, the sources, the plugins, the networks of the links, and the discovered hosts with their [names](discovery.md#names). Last are the services and the program: the resolvers, the listeners, the certificates, the blocklists, Home Assistant's device, what discovery [sent and received](discovery.md#what-it-sends), the configuration as read, and the version, with how long it has run. A browser gets it as a web page with colors, in the browser's light or dark theme: each kind of thing in a color of its own: zones in violet, tasks in pink, hosts and the names in DNS in green, MACs in orange, interfaces in blue, the rest of the configuration in indigo, addresses in cyan, and the details in grey; the titles in bold; and what fails in red and what waits or has no address in amber. What names a thing is a link to that thing's own lines in the page: a host's name or MAC to the host under the discovery, a task to what it took, a zone to its names, a name to its records, an address to the host that has it, a network to its routers, and a resolver, a listener, a source or a plugin to its section. The page folds: a line with lines under it has a mark at its left that folds them away, and a section folds at its title too. A folded zone says how many names it has, a folded name its addresses, and a folded host its names and how many addresses. Where a line has more than 20 lines under it, as the hosts of a large network or the names of a zone, each of them starts folded. The browser remembers what you folded and opened, and a link opens what its target is folded in. The `filter` box at the top shows only the lines right under a title, and the names of a zone, that have its text, as a host by a part of its name, its MAC or an address. The page draws itself again every 5 seconds, and waits while you select text; without JavaScript it stays as it was sent, with nothing folded. Anything else, such as `curl`, gets the same report as text |
| `/status.txt` | The report as text, for a browser too |
| `/healthz` | `ok` while the process runs and its [resolvers](resolver.md) answer; 503, with the reason, when one doesn't. For health checks |
| `/status.json` | The same state as JSON: `warnings`, the last `events`, `zones`, `resolvers`, `blocklists`, `certificates`, `listeners`, what router advertisements tell of each listener, `announced` (see [Announced by ipv6ddns](resolver.md#announced-by-ipv6ddns)), the `guard`'s `alarms`, the `routers` and `dhcp_servers` it heard, and how its alarms are sent, `notify` (see [alerts](alerts.md)), `sources`, `plugins`, `homeassistant`, the discovery's `traffic`, the `networks` of the links with who told of each, and the discovered `hosts`, each with its `addresses` and `names`; each address has its `network`, its `types`, `found_by` and `checking`, as in the report, and the names it went to, `taken`; and the `tasks`, with the hosts each filter took and those it left, each with its reason: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left) |
| `/metrics` | Prometheus metrics: of each name, its addresses, its updates by result and its last success; of the sources, the resolvers, the blocklists, the certificates and the discovered hosts; the packets discovery sent and received, by interface and protocol, and the most it sent in one second; the guard's alarms that go on, by kind, `ipv6ddns_guard_alarms`, and the alarms sent and given up by target, `ipv6ddns_alerts_sent_total` and `ipv6ddns_alerts_failed_total`; and on Linux, the program's `process_resident_memory_bytes` and `process_open_fds` |
| `/nic/update` | Where a router sends a [push source](sources.md#a-routers-updates) its addresses |

Each name says which tasks give it, and why its next update waits: `writing now`, `next update in 8s, after a change`, `retry in 40s, after an error`, or `next update now, as asked`. In `/status.json`, each name has `tasks`, `writing`, and `next_update_reason`, which is `change`, `retry`, `asked`, or `null` when none waits.

`Warnings:`, at the top, is what in the configuration runs and does nothing, as a name a task gives that isn't of its zone: each once, with when it was first said. The log says them too, but `--live` shows no log. `/status.json` has them as `warnings`, each with its `text` and `since`.

`Recent:` is the last 30 things that happened, the newest first, each with its time, in UTC: a name written, or its update failed; a host given a name, or no longer named; a source's addresses changed, or it failed or works again; a plugin's reading failed or works again; a certificate got or renewed, or failing; a blocklist downloaded, or its download failed; Home Assistant connected or gone; and the warnings. A host seen again isn't one. `/status.json` has them as `events`, each with `at`, `mood` (`info`, `works`, `waits` or `fails`), and `text`.

The report's configuration has nothing of it that is a secret. What fails has its last error on a line under it, in the report and in `--live` alike, as the provider, the service or the program said it. Limit who reads it with the listener's `allow`, as above.

### Reading the report

The web report, or `--live` in a terminal, shows each name, with its addresses, the tasks that give it, and the state of its updates, then what each task took, each host found, with its names, how each address was seen, and the network it is in with the router that network belongs to, and the built-in DNS server if you use it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/report-dark.svg">
  <img src="images/report-light.svg" alt="The report: every name with its addresses, the names in green, then what happened lately, what each task took and left, the network of the link with the router that advertises it, the hosts found, each with its names and addresses, how each was seen, and the network it is in, then the built-in DNS server, serving, in green, with its queries and its cache, and the listeners.">
</picture>

How to read it:

- **Colors:** a state is red when it fails, amber when it waits or has no address, and green when it works; every state is also written out in words. The other colors only tell the kinds of things apart: [host names](discovery.md#names) in green, [MACs](filtering.md#mac-and-mac_type) in orange, [addresses](filtering.md#address) in cyan, [interfaces](discovery.md#interfaces) in blue, [zones](reference/configuration.md#zones) in violet and [tasks](reference/configuration.md#tasks) in pink.
- **Links:** in a browser, what names a thing leads to that thing's own lines: a host's name or MAC to the host, a task to what it took, an address to the host that has it.
- **Folding and the filter:** in a browser, every section, zone, name, host and task folds to one line, and those of a large network start folded. The filter box shows only what has the text you type, as a name, a MAC or an address.
- **The two times** beside a host's name or address are how long ago it was first seen, and how long it has left before it expires.
- **Warnings**, at the top, are the parts of the configuration that do nothing. **Recent**, after the names, is what happened lately.
- **Traffic**, near the end, is what discovery sent and received: see [what it sends](discovery.md#what-it-sends).

The page refreshes every 5 seconds. The same state is at `/status.json` as JSON and at `/metrics` for Prometheus: see [what it serves](#what-it-serves).

## Several instances

You can run any number of instances at once, each with its own configuration file, on one machine or on several machines of a network. Each instance has its own tasks, filters, zones, sources, lifetimes and discovery. It discovers, updates and serves exactly what it would if it ran alone.

### On one machine

Two instances on one machine must differ in anything both would claim:

| Setting | Each instance needs | Otherwise |
|---|---|---|
| The [listeners](#the-web-report) of the web server and the resolvers | Its own port, or address | The one started second doesn't start, and says which address is taken |
| The listener of [Home Assistant's device](home-assistant-integration.md#several-devices) | Its own port, when both have the device. The default is 6053 | The same |
| The [`state_dir`](configuration.md#state), with a Home Assistant device | Its own: the device's `homeassistant.state` is there, locked while it runs. Two configurations in one folder must each name theirs | The one started second doesn't start, and says which file |
| `homeassistant.name` | Its own name. The default is `ipv6ddns` | The one started second runs, but isn't announced to Home Assistant, and logs why |
| `--live` | Its own terminal | |

- An instance that fails to start for one of these reasons has updated nothing and announced nothing.
- Stopping one instance leaves the others as they were. Its ports are free at once, and only its own device is withdrawn from Home Assistant.

### On several machines of one network

Each instance hears the others' probes. To each instance, the machine another instance runs on is just a host, with its real addresses at its MAC. A [`self`](filtering.md#self) filter only takes the instance's own machine.

- A host that leaves is dropped by each instance after that instance's own lifetime.
- With a Home Assistant device, each instance needs its own [name](home-assistant-integration.md#several-devices).

### One name kept by two instances

Two instances can keep the same name at the same provider. For example, a second machine can stand in for the first when it's down. This works as long as both give the name the same addresses: the same filters, for the same hosts, on a network both discover.

An update makes a name's records exactly the addresses its instance has. It only runs when those addresses change, never just to check. So two instances that find the same addresses end up with the same records. Each writes only what's missing, and then both leave the records alone.

- **An instance that starts** writes the addresses it has found so far, and removes the ones it hasn't found yet. A single instance does the same when it restarts. Finding an address takes seconds if its host is using it, and longer if the host keeps it quiet: see [after a start](discovery.md#after-a-start). With `discovery.remember`, an instance starts from what it found before it stopped.
- **A host that leaves** disappears from the name as soon as the first instance drops it, which is after the shorter of the two lifetimes.
- **Two updates at the same moment** can collide at the provider. The instance that is refused logs the error, tries again after its `retry`, and finds the records already there.

This doesn't work when the instances would give the name different addresses:

- a `self` filter, which means each instance's own machine;
- different filters or [sources](sources.md);
- hosts that only one of the instances reaches.

Nothing merges the two sets of addresses. The records are whatever was written last, and they flip whenever either instance's addresses change. To give one name the addresses of two machines, let a single instance take both, each with its own `mac` filter.

Leave a zone's [`remove_orphans`](hostnames.md#when-a-host-leaves) off in both. An instance that starts removes the names that it alone doesn't have, and the other one, whose addresses didn't change, doesn't write them again.

## Stopping

On SIGINT or SIGTERM, ipv6ddns stops discovering and stops scheduling updates. It gives an update in progress up to 10 seconds to end, and the whole stop up to 30. A second signal during that wait stops it at once. With `--live`, a key that quits the view stops it the same way.
