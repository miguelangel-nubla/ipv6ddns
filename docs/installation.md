# Installation and running

## Getting it

| How | |
|---|---|
| Docker | `ghcr.io/miguelangel-nubla/ipv6ddns`: see [with Docker Compose](#with-docker-compose) |
| A Linux package | `.deb`, `.rpm`, Arch's `.pkg.tar.zst` or Alpine's `.apk`: see [packages](#packages) |
| Homebrew, on macOS | `brew install miguelangel-nubla/tap/ipv6ddns`, which installs the release archive for your processor: see [as a service](#as-a-service) |
| Nix | The repository is a flake, with the package and a NixOS module: see [on NixOS](#on-nixos) |
| A release archive | The binary alone, for Linux, macOS, Windows, FreeBSD and NetBSD: see [release archives](#release-archives) |
| From source | With [Rust](https://rustup.rs): `cargo install --locked --git https://github.com/miguelangel-nubla/ipv6ddns ipv6ddns`. The repository's `rust-toolchain.toml` sets the Rust version |
| On a MikroTik router | As a container: see [MikroTik](mikrotik.md#running-as-a-container-on-routeros) |
| In Home Assistant | As an app: see [its documentation](../homeassistant/addon/DOCS.md) |

Updating from an earlier version? [Upgrading](migration.md) lists what to change.

### Docker images

The image is `ghcr.io/miguelangel-nubla/ipv6ddns`, for linux/386, amd64, arm/v6, arm/v7 and arm64. `:latest` follows the latest release. To stay on a version, name its tag: `:vX.Y` gets that minor version's patches, and `:vX.Y.Z` stays on that exact version.

### Packages

Download the package for your architecture from the [latest release](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest), and install it as a service: see [as a service](#as-a-service).

| System | Package | Install it with |
|---|---|---|
| Debian, Ubuntu and derivatives | `.deb` | `sudo apt install ./ipv6ddns_*.deb` |
| Fedora, RHEL and derivatives | `.rpm` | `sudo dnf install ./ipv6ddns_*.rpm` |
| Arch and derivatives | `.pkg.tar.zst` | `sudo pacman -U ./ipv6ddns_*.pkg.tar.zst` |
| Alpine | `.apk` | `apk add --allow-untrusted ./ipv6ddns_*.apk` |

- **Architectures:** `amd64`, `arm64`, `riscv64` and 32-bit ARM. Arch's package is for `amd64`, `arm64` and `armv7` only, the ones Arch and Arch Linux ARM support. On other architectures, use the archive.
- **32-bit ARM:** the `.rpm` and `.apk` come as `armv6` and `armv7`. The `.deb` comes only as `armv6`, which also runs on ARMv7: use it on any Raspberry Pi with a 32-bit system.
- **They depend on `ca-certificates`**, which ipv6ddns uses to check every HTTPS server.
- **There is no package repository yet**, so `apt`, `dnf`, `pacman` and `apk` don't upgrade ipv6ddns: install the new release's package over the old one.

### Release archives

Download the archive for your system from the [latest release](https://github.com/miguelangel-nubla/ipv6ddns/releases/latest), such as `ipv6ddns_Linux_arm64.tar.gz`. It contains the binary, the manual page and an example configuration. The release's `checksums.txt` lists each file's SHA-256.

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
- **On FreeBSD, NetBSD and Windows** there is no built-in discovery: [plugins](discovery.md#plugins) find the hosts. Sources, providers and resolvers work as everywhere else.

## With Docker Compose

Run the container on the host's network, so that discovery hears the LAN: see [what discovery needs](#what-discovery-needs). Put `config.yaml` in `./config`, beside the Compose file.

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

To make the container a [Home Assistant](home-assistant-integration.md) device, give it a key of your own, so that nothing is written to disk and the container needs no data volume. Make it once with `openssl rand -base64 32`, pass it in the container's environment as `HOMEASSISTANT_KEY: ${HOMEASSISTANT_KEY}`, and use it in the configuration:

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

With `key_provisioning: true` instead, the key is kept in the state folder, which must then be a writable volume: see [the key](home-assistant-integration.md#the-key).

## As a service

The packages and Homebrew install ipv6ddns as a service, with a starting configuration and a manual page, `man ipv6ddns`. The service is a systemd service in the `.deb`, the `.rpm` and Arch's package, an OpenRC service in Alpine's `.apk`, and a launchd service with Homebrew.

1. **Edit the configuration**: `/etc/ipv6ddns/config.yaml`, or with Homebrew, `config.yaml` in the `ipv6ddns` folder of `$(brew --prefix)/etc`. It holds credentials, so only root can read it (with Homebrew, only you). As installed, it only discovers hosts and serves the [report](web-report.md) at `http://127.0.0.1:8053`. `ipv6ddns --check` tells you what is wrong with it, if anything.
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

## On NixOS

The repository is a flake. It has the package, built from source, and a NixOS module, `services.ipv6ddns`, which runs it as a systemd service with the same limits as the packages' service.

Add the flake to your system's flake, and enable the service:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.ipv6ddns.url = "github:miguelangel-nubla/ipv6ddns/stable";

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
- **`stable` is the latest release**: each release moves the branch to its tag. To stay on a version, name its tag instead: `github:miguelangel-nubla/ipv6ddns/vX.Y.Z`. Without either, the flake follows `main`, which has what is not released yet.
- **On a NixOS router** that ipv6ddns reads, `nixosModules.router` creates the plugin's login: see [a NixOS router](nixos.md).
- **Without NixOS**, `nix run github:miguelangel-nubla/ipv6ddns/stable -- --version` runs the command, and `nix profile install github:miguelangel-nubla/ipv6ddns/stable` installs it.

## Flags

| Flag | |
|---|---|
| `--config FILE` | The configuration file. Default: `config.yaml` in the working directory, or else `/etc/ipv6ddns/config.yaml` |
| `--user USER` | On Linux, the user to switch to after starting as root: a name, or `uid:gid`. Default: `65532:65532`. Never root: see [what it runs as](#what-it-runs-as) |
| `--starter FILE` | If the file `--config` names doesn't exist yet, copy this one there first and start with it: a starting configuration, as the Home Assistant app uses |
| `--check` | Read the configuration, report what is wrong with it, and exit without starting. Exits with code 78 when the configuration can't be used |
| `--live` | Show the report in the terminal, updated as it changes, instead of the log. Needs a terminal. `q`, Esc or Ctrl-C quits |
| `--explain HOST` | Explain why each task's filters take or leave each address of a host, and which names each address goes to. The host is given by its MAC, an address, or a name. It reads the current configuration and asks the running ipv6ddns for its hosts: see [why an address is taken or left](filtering.md#why-an-address-is-taken-or-left) |
| `--health URL` | Ask a running ipv6ddns's web server, at an `http://` URL such as `http://127.0.0.1:8053/healthz`, whether it is healthy. Exits with 0 if it answers 200 within 5 seconds, otherwise 1. It reads no configuration. Meant as a container health check, for an image with no `curl`. See [`/healthz`](web-report.md#what-it-serves) |
| `--version` | Print the version |
| `--help` | Print the flags |

Everything else is set in the [configuration file](reference/configuration.md). For example, `log.level` sets the log level, `web` and `listeners` set where the [web report](web-report.md), its health check and its metrics are served, and `discovery.lifetime` sets how long addresses last.

An unknown flag is an error, which says what to write instead.

## What it runs as

On Linux, ipv6ddns starts as root and drops root immediately, before it opens a socket or reads anything from the network. It works this way everywhere: in a container, as the packages' service, as the Home Assistant app, and when you start it by hand with `sudo`.

1. **As root**, it reads the configuration, every [secret](configuration.md#secrets) the configuration references and each SSH login's `identity_file`, and hands its [state folder](configuration.md#state) to its user. It never reads these files as root again, so they can stay readable by root only.
2. **Then it switches to its own user**: uid and gid 65532, or the one `--user` gives, such as `--user ipv6ddns` or `--user 1000:1000`. It never runs as root: `--user 0` is refused.
3. **It keeps at most two capabilities**: `CAP_NET_RAW`, for discovery's raw sockets, and `CAP_NET_BIND_SERVICE`, only when a listener uses a port below the lowest one the kernel lets any user open, such as 53 or 443. It empties its bounding set and sets *no new privileges*, so it can't get root or any other capability back, not even by running a program, and it runs none.

The log says what it became: `running as uid 65532 and gid 65532, with CAP_NET_RAW`. To check, run `grep -E 'Uid|Cap|NoNewPrivs' /proc/$(pidof ipv6ddns)/status`.

- **Started without root,** it refuses to start and says so. The same happens without the capabilities it keeps, for example in a container started with fewer.
- **Files it reads while running must be readable by its user.** These are the files of a [certificate you provide](certificates.md#the-certificate-it-shows), which it reads again when they are renewed. Give the user, or one of its groups, read access to them. A user given by name keeps the groups the system gives it, such as `ssl-cert` on Debian: `sudo usermod -aG ssl-cert ipv6ddns`. A user given by number has only its own group.
- **The state folder must not contain the configuration.** The user owns everything in the state folder, so it could replace the configuration that root reads at the next start. ipv6ddns refuses a state folder that contains it.

## What discovery needs

Local discovery listens to the network and sends probes. Both need raw sockets:

- **On Linux:** `CAP_NET_RAW`, which ipv6ddns keeps when it drops root: see [what it runs as](#what-it-runs-as). Without it, ipv6ddns doesn't start, and says why.
- **On macOS:** root. Without root, macOS doesn't tell ipv6ddns any other host's MAC, so it only knows this machine's own addresses and what a plugin reports: see [what discovery needs](discovery.md).
- **In Docker:**
  - **Use the host's network**, `network_mode: host` or `--network host`. On a Docker network of its own, the container sees none of the hosts. You don't need `"ipv6": true` in Docker's `daemon.json`: it only affects the networks Docker creates, not the host's.
  - **Keep `NET_RAW`.** Docker grants it by default, but other runtimes, or a Kubernetes `securityContext`, can drop it.

On a machine that runs other containers, exclude their bridges from discovery: see [interfaces](discovery.md#interfaces).

## Several instances

You can run any number of instances at once, each with its own configuration file, on one machine or on several machines of a network. Each instance has its own tasks, filters, zones, sources, lifetimes and discovery, and does exactly what it would if it ran alone.

### On one machine

Two instances on one machine must not claim the same things:

| Setting | Each instance needs | Otherwise |
|---|---|---|
| The [listeners](listeners.md) of the web server and the resolvers | Its own port, or address | The one started second doesn't start, and says which address is taken |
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
