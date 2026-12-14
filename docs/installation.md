# Installation and running

## Getting it

- **A release**: download the archive for your system from the [latest release](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest), such as `ipv6ddns_Linux_arm64.tar.gz`. It contains the binary, the manual page and an example configuration. The release's `checksums.txt` lists each file's SHA-256.

  | System | Processors |
  |---|---|
  | Linux | `x86_64`, `i386`, `arm64`, `armv5`, `armv6`, `armv7`, `riscv64`, `ppc64`, `ppc64le`, `loong64` |
  | macOS (`Darwin`) | `arm64`, `x86_64` |
  | Windows | `x86_64`, `i386`, `arm64` |
  | FreeBSD | `x86_64`, `i386` |
  | NetBSD | `x86_64` |

  - **The Linux binaries are static**: they run on any distribution, including a router's own system.
  - **On a router**, pick the build for its processor: `arm64` for most recent ones, such as UniFi gateways and newer OpenWrt devices; `armv7` for 32-bit ARM with a floating-point unit; `armv5` for ARM without one, such as the Broadcom routers that run Asuswrt-Merlin, where `armv6` and `armv7` stop with `Illegal instruction`. There is no MIPS build.
  - **The binary is about 20 MB**, so a router with 16 MB of flash needs USB storage or similar to hold it.
  - **On FreeBSD, NetBSD and Windows** there is no built-in discovery: [plugins](discovery.md#plugins) find the hosts, and sources, providers and resolvers work as everywhere else.
- **A package**, from the [latest release](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest), for your architecture. See [as a service](#as-a-service).

  | System | Package | Install it with |
  |---|---|---|
  | Debian, Ubuntu and their kin | `.deb` | `sudo apt install ./ipv6ddns_*.deb` |
  | Fedora, RHEL and theirs | `.rpm` | `sudo dnf install ./ipv6ddns_*.rpm` |
  | Arch and its kin | `.pkg.tar.zst` | `sudo pacman -U ./ipv6ddns_*.pkg.tar.zst` |
  | Alpine | `.apk` | `apk add --allow-untrusted ./ipv6ddns_*.apk` |

  The packages are for `amd64`, `arm64`, `riscv64` and 32-bit ARM. On other architectures, use the archive.

  - **On a Raspberry Pi with a 32-bit system**, use the `armv6` `.deb`, whatever the model. It is the only 32-bit ARM `.deb`, and it also runs on ARMv7.
  - **The `.rpm` and the `.apk` come in both `armv6` and `armv7`**, because those systems tell the two apart.
  - **Arch's package** is for `amd64`, `arm64` and `armv7`, the architectures Arch and Arch Linux ARM support.
  - **They depend on `ca-certificates`**, which ipv6ddns uses to check every HTTPS server.
- **With [Homebrew](https://brew.sh)**, on macOS: `brew install miguelangel-nubla/tap/ipv6ddns`. It installs the release archive for your processor. See [as a service](#as-a-service).
- **With [Nix](https://nixos.org)**: the repository is a flake, with the package and a NixOS module. See [on NixOS](#on-nixos).
- **Docker**: `ghcr.io/miguelangel-nubla/ipv6ddns`, for linux/386, amd64, arm/v6, arm/v7 and arm64. `:latest` follows the latest release. To stay on a version, name its tag: `:vX.Y` gets that minor version's patches, and `:vX.Y.Z` stays on that exact version.
- **From source**, with [Rust](https://rustup.rs): `cargo install --locked --git https://github.com/miguelangel-nubla/ipv6ddns ipv6ddns`. The repository's `rust-toolchain.toml` sets the Rust version it builds with.
- **On a MikroTik router**, as a container: see [MikroTik](mikrotik.md#running-as-a-container-on-routeros).
- **In Home Assistant**, as an app: see [its documentation](../homeassistant/addon/DOCS.md).

Updating from an earlier version? [Upgrading](migration.md) lists what to change.

## What it runs as

On Linux, ipv6ddns starts as root and drops root immediately, before it opens a socket or reads anything from the network. It works this way everywhere: in a container, as the packages' service, as the Home Assistant app, and when you start it by hand with `sudo`.

1. **As root**, it reads the configuration, every [secret](configuration.md#secrets) the configuration references and each SSH login's `identity_file`, and hands its [state folder](configuration.md#state) to its user. It never reads these files as root again, so they can stay readable by root only.
2. **Then it switches to its own user**: uid and gid 65532, or the one `--user` gives, such as `--user ipv6ddns` or `--user 1000:1000`. It never runs as root: `--user 0` is refused.
3. **It keeps at most two capabilities**: `CAP_NET_RAW`, for discovery's raw sockets, and `CAP_NET_BIND_SERVICE`, only when a listener uses a port below the lowest one the kernel lets any user open, such as 53 or 443. It empties its bounding set and sets *no new privileges*, so it can't get root or any other capability back, not even by running a program, and it runs none.

The log says what it became: `runs as uid 65532 and gid 65532, with CAP_NET_RAW`. To check, run `grep -E 'Uid|Cap|NoNewPrivs' /proc/$(pidof ipv6ddns)/status`.

- **Started without root,** it refuses to start and says so. The same happens without the capabilities it keeps, for example in a container started with fewer.
- **Files it reads while running must be readable by its user.** These are the files of a [certificate you provide](dns-encryption.md#the-certificate-it-shows), which it reads again when they are renewed. Give the user, or one of its groups, read access to them. A user given by name keeps the groups the system gives it, such as `ssl-cert` on Debian: `sudo usermod -aG ssl-cert ipv6ddns`. A user given by number has only its own group.
- **The state folder must not contain the configuration.** The user owns everything in the state folder, so it could replace the configuration that root reads at the next start. ipv6ddns refuses a state folder that contains it.

## What discovery needs

Local discovery listens to the network and sends probes. Both need raw sockets:

- **On Linux:** `CAP_NET_RAW`, which ipv6ddns keeps when it drops root: see [what it runs as](#what-it-runs-as). Without it, ipv6ddns doesn't start, and says why.
- **On macOS:** root. Without root, macOS doesn't tell ipv6ddns any other host's MAC, so it only knows this machine's own addresses and what a plugin reports: see [what discovery needs](discovery.md).
- **In Docker:**
  - **Use the host's network**, `network_mode: host` or `--network host`. On a Docker network of its own, the container sees none of the hosts. You don't need `"ipv6": true` in Docker's `daemon.json`: it only affects the networks Docker creates, not the host's.
  - **Keep `NET_RAW`.** Docker grants it by default, but other runtimes, or a Kubernetes `securityContext`, can drop it.

On a machine that runs other containers, exclude their bridges from discovery: see [interfaces](discovery.md#interfaces).

## As a service

The packages and Homebrew install ipv6ddns as a service, with a starting configuration and a manual page, `man ipv6ddns`. The service is a systemd service in the `.deb`, the `.rpm` and Arch's package, an OpenRC service in Alpine's `.apk`, and a launchd service with Homebrew.

1. **Edit the configuration**: `/etc/ipv6ddns/config.yaml`, or with Homebrew, `config.yaml` in the `ipv6ddns` folder of `$(brew --prefix)/etc`. It holds credentials, so only root can read it (with Homebrew, only you). As installed, it only discovers hosts and serves the report at `http://127.0.0.1:8053`. `ipv6ddns --check` tells you what is wrong with it, if anything.
2. **Start it**, now and at every boot. Installing the package doesn't start it.
3. **After changing the configuration**, restart it.

| | systemd | OpenRC, on Alpine | Homebrew, on macOS |
|---|---|---|---|
| Start it, now and at every boot | `sudo systemctl enable --now ipv6ddns` | `rc-update add ipv6ddns default && rc-service ipv6ddns start` | `sudo brew services start ipv6ddns` |
| Restart it | `sudo systemctl restart ipv6ddns` | `rc-service ipv6ddns restart` | `sudo brew services restart ipv6ddns` |
| The log | `journalctl -u ipv6ddns` | `/var/log/messages`, by syslog | `ipv6ddns.log` in `$(brew --prefix)/var/log` |

- **If it fails, it restarts** 5 seconds later, under systemd and OpenRC: for example, when another program holds a port it listens on. A configuration it can't use makes it exit with code 78. systemd doesn't restart it then, since it would only fail again: the error is in the log, and the service starts again once you fix the configuration and restart it. OpenRC restarts it either way.
- **Upgrading** keeps your configuration, and restarts the service if it is running.
- **Removing** stops the service and keeps the configuration if you changed it.
- **The service runs as the user `ipv6ddns`**, a system user with no home and no login that the package creates. Under both systemd and OpenRC it starts as root and drops root at once (`--user ipv6ddns`), keeping only `CAP_NET_RAW` for discovery and `CAP_NET_BIND_SERVICE` for a [resolver](resolver.md) on port 53: see [what it runs as](#what-it-runs-as).
- **Under systemd, it starts with only what it needs**: the two capabilities it keeps, plus `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP` and `CAP_CHOWN`, which it gives up along with root. The file system is read-only to it, except `/etc/ipv6ddns`, which holds its [state folder](configuration.md#state) `/etc/ipv6ddns/state`, and `/var/lib/ipv6ddns`, for a [`state_dir`](configuration.md#state) there. To loosen these limits, use `sudo systemctl edit ipv6ddns` rather than editing the unit, which an upgrade replaces.
- **OpenRC creates `/var/lib/ipv6ddns`**, owned by the user, as systemd does.
- **With Homebrew, the service runs as root**: macOS gives raw sockets only to root, and ipv6ddns only drops root on Linux.

The packages have no repository yet, so `apt`, `dnf`, `pacman` and `apk` don't upgrade them: install the new release's package over the old one.

## On NixOS

The repository is a flake. It has the package, built from source, and a NixOS module, `services.ipv6ddns`, which runs it as a systemd service with the same limits as the packages' service.

Add the flake to your system's flake, and enable the service:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.ipv6ddns.url = "github:miguelangel-nubla/ipv6ddns";

  outputs =
    { nixpkgs, ipv6ddns, ... }:
    {
      nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
        modules = [
          ipv6ddns.nixosModules.default
          {
            # hardware-configuration.nix sets this too, if it is in the list.
            nixpkgs.hostPlatform = "x86_64-linux";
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

- **Keep secrets out of `settings`.** It is written to the Nix store, which every user can read. Reference a secret as `${NAME}` and put it in `environmentFile`, as above, or use `${file:/run/secrets/name}`. In Nix, write `''${NAME}` so that Nix leaves it alone.
- **What ipv6ddns [writes](configuration.md#state)** goes to `/var/lib/ipv6ddns`, the service's state directory, which `settings` sets as its `state_dir`. A `configFile` of your own must set `state_dir: /var/lib/ipv6ddns` itself, because the service can't write beside the file.
- **The flake follows `main`**, which is the latest release. To stay on a version, name its tag: `github:miguelangel-nubla/ipv6ddns/vX.Y.Z`.
- **On a NixOS router** that ipv6ddns reads, `nixosModules.router` creates the plugin's login: see [a NixOS router](nixos.md).
- **Without NixOS**, `nix run github:miguelangel-nubla/ipv6ddns -- --version` runs the command, and `nix profile install github:miguelangel-nubla/ipv6ddns` installs it.

## With Docker Compose

<!-- not ipv6ddns -->
```yaml
services:
  ipv6ddns:
    image: ghcr.io/miguelangel-nubla/ipv6ddns:latest
    network_mode: host
    restart: unless-stopped
    command:
      - "--config"
      - "/config/config.yaml"
    volumes:
      - ./config:/config
    environment:
      CLOUDFLARE_TOKEN: ${CLOUDFLARE_TOKEN}
    # It starts as root and drops root at once: these are what it needs to do that,
    # plus the two it keeps. NET_BIND_SERVICE is for a port under 1024, such as a resolver's 53.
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

`./config` holds `config.yaml`, readable by root only (`chmod 600`), and the files it references. The folder and its files must belong to root (`sudo chown -R root: config`): root in the container can't read another user's files or write in their folders. ipv6ddns keeps what it writes in `./config/state`, the [state folder](configuration.md#state), and hands that folder to its user, uid 65532, when it starts.

- **The image contains only ipv6ddns** and the system's trusted certificates: no shell, no `curl`, nothing an intruder could use. The health check is ipv6ddns's own `--health`, which queries the web server, so give the web server a listener with `http://8053` or `http://127.0.0.1:8053`.
- **What it runs as:** root at start, then uid and gid 65532 with `CAP_NET_RAW`, plus `CAP_NET_BIND_SERVICE` for a port under 1024 on the host's network: see [what it runs as](#what-it-runs-as). Don't give the container a `user:`: it must start as root to read root's files before it drops root. `SETUID` and `SETGID` let it change user, `SETPCAP` lets it empty its bounding set, and `CHOWN` lets it hand the state folder to its user when needed. None of them remains after start.
- **A configuration mounted read-only**, such as a secret, needs a [`state_dir`](configuration.md#state) on a writable volume outside it.

To make the container a [Home Assistant](home-assistant-integration.md) device, give it the device's key yourself. Generate the key once with `openssl rand -base64 32`, pass it in the container's environment as `HOMEASSISTANT_KEY: ${HOMEASSISTANT_KEY}` next to the token, and use it in the configuration:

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

Alternatively, with `key_provisioning: true`, Home Assistant provides the key, and ipv6ddns keeps it in `homeassistant.state` in the state folder. That file is lost with the container unless the folder is a writable volume: see [the key](home-assistant-integration.md#the-key).

## Flags

| Flag | |
|---|---|
| `--config FILE` | The configuration file. Default: `config.yaml` in the working directory, or else `/etc/ipv6ddns/config.yaml` |
| `--check` | Read the configuration, report what is wrong with it, and exit without starting. Exits with code 78 when the configuration can't be used |
| `--live` | Show the report in the terminal, updated as it changes, instead of the log. Needs a terminal. `q`, Esc or Ctrl-C quits |
| `--explain HOST` | Explain why each task's filters take or leave each address of a host, and which names each address goes to. The host is given by its MAC, an address, or a name. It reads the current configuration and asks the running ipv6ddns for its hosts: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left) |
| `--health URL` | Ask a running ipv6ddns's web server, at an `http://` URL such as `http://127.0.0.1:8053/healthz`, whether it is healthy. Exits with 0 if it answers 200 within 5 seconds, otherwise 1. Meant as a container health check, for an image with no `curl`. See [`/healthz`](#what-it-serves) |
| `--version` | Print the version |
| `--help` | Print the flags |

Everything else is set in the [configuration file](reference/configuration.md). For example, `log.level` sets the log level, `web` and `listeners` set where the web report is served, and `discovery.lifetime` sets how long addresses last.

An unknown flag is an error, which says what to write instead.

## The web report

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

### Over HTTPS

An `https://` entry serves HTTPS, HTTP/1.1 and HTTP/2, on port 443 unless it gives another. The `http://` entries stay HTTP, so the web server can serve both: for example, HTTP on the address the Home Assistant app's page uses, and HTTPS on the LAN. The listener's `tls` names its certificate, from the top-level `certificates`, as for a resolver's [encrypted DNS](dns-encryption.md#the-certificate-it-shows): either files you provide, or a certificate that ipv6ddns gets from Let's Encrypt by the DNS challenge and renews. A resolver and the web server can share a certificate. If port 443 is taken, give another, such as `https://192.168.1.2:8443`.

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

The keys of `acme` are described in [a certificate from Let's Encrypt](dns-encryption.md#a-certificate-from-lets-encrypt).

- With `acme`, the certificate and its key are written to `tls/home/` in the [state folder](configuration.md#state), unless the certificate's `certificate` and `key` say otherwise. Until the first certificate arrives, the HTTPS entries refuse connections, and the report says why.
- When a certificate's files are replaced, by ipv6ddns or anything else, the next client gets the new certificate without a restart.
- Browsers check that the certificate matches the name in the address. Open `https://status.lan.example.com`, not the IP address, with a [record](resolver.md#records) or a task that points the name at the server.
- [Push sources](sources.md#a-routers-updates) can receive updates over HTTPS too, if the router's client checks the certificate.

### What it serves

| Path | Serves |
|---|---|
| `/` | The report: see [reading the report](#reading-the-report). A browser gets it as a web page; anything else, such as `curl`, gets it as text |
| `/status.txt` | The report as text, for a browser too |
| `/healthz` | `ok` while the process runs and its [resolvers](resolver.md) answer; 503, with the reason, when one doesn't. For health checks |
| `/status.json` | The same state as JSON: `warnings`, the last `events`, `zones`, `resolvers`, `blocklists`, `certificates`, `listeners`, what router advertisements say about each listener, `announced` (see [Announced by ipv6ddns](dns-encryption.md#announced-by-ipv6ddns)), the `guard`'s `alarms`, the `routers` and `dhcp_servers` it heard, and how its alarms are sent, `notify` (see [alerts](alerts.md)), `sources`, `plugins`, `homeassistant`, the discovery's `traffic`, the `networks` of the links with who announced each, and the discovered `hosts`, each with its `addresses` and `names`. Each address has its `network`, its `types`, `found_by` and `checking`, as in the report, and the names it went to, `taken`. Last, the `tasks`, with the hosts each filter took and those it left, each with its reason: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left) |
| `/metrics` | Prometheus metrics: for each name, its addresses, its updates by result and its last success; for the sources, the resolvers, the blocklists, the certificates and the discovered hosts; the packets discovery sent and received, by interface and protocol, and the most it sent in one second; the guard's active alarms by kind, `ipv6ddns_guard_alarms`, and the alerts sent and given up by target, `ipv6ddns_alerts_sent_total` and `ipv6ddns_alerts_failed_total`; and on Linux, the program's `process_resident_memory_bytes` and `process_open_fds` |
| `/nic/update` | Where a router sends a [push source](sources.md#a-routers-updates) its addresses |

### Reading the report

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

## Several instances

You can run any number of instances at once, each with its own configuration file, on one machine or on several machines of a network. Each instance has its own tasks, filters, zones, sources, lifetimes and discovery, and does exactly what it would if it ran alone.

### On one machine

Two instances on one machine must not claim the same things:

| Setting | Each instance needs | Otherwise |
|---|---|---|
| The [listeners](#the-web-report) of the web server and the resolvers | Its own port, or address | The one started second doesn't start, and says which address is taken |
| The listener of [Home Assistant's device](home-assistant-integration.md#several-devices) | Its own port, when both have the device. The default is 6053 | The same |
| The [`state_dir`](configuration.md#state), with a Home Assistant device | Its own: the device's `homeassistant.state` is there, locked while it runs. Two configurations in one folder must each set theirs | The one started second doesn't start, and says which file |
| `homeassistant.name` | Its own name. The default is `ipv6ddns` | The one started second runs, but isn't announced to Home Assistant, and logs why |
| `--live` | Its own terminal | |

- An instance that fails to start for one of these reasons has updated and announced nothing.
- Stopping one instance leaves the others as they are. Its ports are free at once, and only its own device is withdrawn from Home Assistant.

### On several machines of one network

Each instance hears the others' probes. To each instance, the machine another instance runs on is just a host, with its real addresses at its MAC. A [`self`](filtering.md#self) filter only takes the instance's own machine.

- Each instance drops a host that leaves after its own lifetime.
- With a Home Assistant device, each instance needs its own [name](home-assistant-integration.md#several-devices).

### One name kept by two instances

Two instances can keep the same name at the same provider, for example so that a second machine stands in when the first is down. This works as long as both give the name the same addresses: the same filters, for the same hosts, on a network both discover.

An update sets a name's records to exactly the addresses its instance has, and it only runs when those addresses change, never just to check. So two instances that find the same addresses end up with the same records: each writes only what is missing, and then both leave the records alone.

- **An instance that starts** writes the addresses it has found so far, and removes those it hasn't found yet, as a single instance does when it restarts. Finding an address takes seconds if its host is using it, and longer if the host keeps it quiet: see [after a start](discovery.md#after-a-start). With `discovery.remember`, an instance starts from what it found before it stopped.
- **A host that leaves** disappears from the name as soon as the first instance drops it, after the shorter of the two lifetimes.
- **Two updates at the same moment** can collide at the provider. The instance that is refused logs the error, tries again after its `retry`, and finds the records already there.

It doesn't work when the instances would give the name different addresses:

- a `self` filter, which means each instance's own machine;
- different filters or [sources](sources.md);
- hosts that only one of the instances reaches.

Nothing merges the two sets of addresses. The records are whatever was written last, and they flip whenever either instance's addresses change. To give one name the addresses of two machines, let a single instance take both, each with its own `mac` filter.

Leave the zone's [`remove_orphans`](hostnames.md#when-a-host-leaves) off in both. Otherwise an instance that starts removes the names that only the other one has, and the other one, whose addresses didn't change, doesn't write them again.

## Stopping

On SIGINT or SIGTERM, ipv6ddns stops discovering and stops scheduling updates. It gives an update in progress up to 10 seconds to finish, and the whole stop up to 30. A second signal during that wait stops it at once. With `--live`, the keys that quit the view stop it the same way.
