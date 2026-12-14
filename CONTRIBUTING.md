# Contributing

Issues and pull requests are welcome. For a security issue, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Developing

You need Rust, at the version [`rust-toolchain.toml`](rust-toolchain.toml) pins: rustup installs it by itself. Before opening a pull request, run:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs the three on Linux, macOS and Windows. It also runs:

- `cargo deny check`: the licences, the advisories and the sources of the crates, as [`deny.toml`](deny.toml) allows them;
- the lints of what differs by system, for every target of the release;
- the live tests described below.

What is slow runs for a release, weekly, and by hand (*Actions*, *ci*, *Run workflow*): the build of every target, each Linux one's start under QEMU's emulation of its processor, the package test, the Nix check, and UniFi OS. A push to `dev` or a pull request runs, of it, only what its files change, as [`tools/ci-plan.sh`](tools/ci-plan.sh) says: the packages for `packaging/`, the Nix check for `nix/`, and the crates' hash for `Cargo.lock`. Run it by hand before a release whose change may build on one system and not on another, as a new crate with C code.

The code is a workspace of crates, in [`crates/`](crates/): `discovery`, the host table and the protocols; `config`, the configuration's types and its loader; `providers`, `plugins` and `sources`; `resolver`, the DNS server's answers, with no socket; `esphome`, Home Assistant's protocol; and `ipv6ddns`, the program, which puts them together. [REWRITE.md](REWRITE.md) has the design, and why each part is as it is.

`unsafe` is denied in every crate, and allowed, file by file, in `discovery`'s modules of system calls alone, where a socket of the system's needs it.

### Before looking into something that seems wrong

[REVIEW.md](REVIEW.md) has what a review of the whole project looked into: what it found fine, with the test or the comment that says why, what it left open, and what it fixed. Search it first. When you look into something and find it fine, add it there, and record why at the code: a test where one is cheap, a comment otherwise.

### Live tests

The live tests check what only a real socket, a real kernel or a real server can show, and a fake can't. Each is a script that starts what it needs, in containers that are removed at the end:

- `tools/live-test.sh`: the discovery and the program on a real Linux kernel, in network namespaces, in a privileged container: NDP, ARP, the names' protocols, and the resolver asked with `dig` from another namespace.
- `tools/live-test-macos.sh`: the discovery on macOS's own kernel, on a pair of fake Ethernet interfaces. It needs root, and asks for the password.
- `tools/live-providers.sh`: each provider against its real server. Technitium DNS Server, Gravity, AdGuard Home, Pi-hole, BIND and OpenWrt; MikroTik RouterOS with `ROUTEROS=1`, a machine under QEMU; and the UniFi Network Application with `UNIFI=1`. Each provider writes, and the server's own DNS is asked what it answers. UniFi has no DNS without a gateway, so its records are read back by its API.
- `tools/live-plugins.sh`: the plugins against a Linux router over SSH and the UniFi Network Application.
- `tools/unifi-os-server.sh <file>`: UniFi OS Server, which no container runs, installed on a Linux machine with Podman, set up offline with a local admin, and its settings written to the file. Source it, and run `cargo test -p providers --test live_unifi` and `cargo test -p plugins --test live_unifi` against it. On macOS, `tools/unifi-os-vm.sh up` does it in a Debian VM under QEMU. CI runs it for a release, weekly and by hand, as its installer is large and it takes minutes to start.
- `tools/live-acme.sh`: a certificate got by ACME from Pebble, Let's Encrypt's own test server, with BIND as the zone's provider.
- `tools/live-esphome.sh`: Home Assistant's device against aioesphomeapi, the library Home Assistant speaks to it with.

A change whose effect only a real socket or server shows must come with a live test, and you must have seen that test fail without the change.

- The servers are pinned to the versions in the scripts, so a failing run points at the code and not at whatever was released that day. Moving to a newer version of a server is a change to the script.
- When a real server and its fake behave differently, that is a bug in both the fake and the provider.
- Cloudflare, deSEC, DigitalOcean, Duck DNS, Gandi, Hetzner, OVH, Porkbun, Route 53, OPNsense, pfSense and Windows DNS are tested against a fake of their API alone: each needs an account, or is a whole system with no image to start and throw away.

### The packages

[`packaging/`](packaging/) has what the packages add to the binary: the service, which is a systemd unit in the `.deb`, the `.rpm` and Arch's package and an OpenRC script in Alpine's `.apk`, the starting configuration, the scripts that run at an install, an upgrade or a removal, and the manual page. [`packaging/nfpm.yaml`](packaging/nfpm.yaml) puts them together.

`tools/package-test.sh` builds the packages as a release does, and tests them with Docker, in Debian, Fedora, Arch and Alpine containers that boot their own init. Arch has an image for amd64 only, and its systemd doesn't start emulated: on another architecture, as an Apple silicon Mac, its package is only installed, upgraded and removed, and CI, on amd64, tests its service. In each one it:

- installs the package, and checks that nothing was started;
- starts the service, and checks that it discovers a host on a link with it: its addresses by NDP and by ping, and its names by mDNS and by DHCP. This is what shows that the limits the service runs under leave discovery its sockets;
- upgrades the package, and checks that the configuration was kept and the service restarted;
- removes it, and checks that the service stopped and the configuration stayed.

It also runs the 32-bit ARM `.deb` and `.apk` on an emulated ARMv6 processor, as a Raspberry Pi Zero has. There is one 32-bit ARM `.deb`, built for ARMv6: Debian calls ARMv6 and ARMv7 both `armhf`, so a second one, for ARMv7, would install on a Pi Zero and not run there.

`PACKAGES_BUILT=1 tools/package-test.sh` tests the packages already in `dist/`, without building them again.

A change to the service's limits must pass this test, and a new limit that discovery could meet must be seen to fail it when set too tight.

### The flake

[`flake.nix`](flake.nix) has the package for Nix, [`nix/package.nix`](nix/package.nix), and the NixOS module, [`nix/module.nix`](nix/module.nix). The module runs the service by the packages' own unit, [`packaging/ipv6ddns.service`](packaging/ipv6ddns.service), which the Nix package brings with it: the limits of the service are written there alone.

`tools/nix-test.sh` checks it with Docker, as CI does: the package builds, and a NixOS virtual machine runs the module's service, which must discover a second machine on its network.

The package pins a hash of the crates of `Cargo.lock`, which is behind after any change to it. CI fails then, and says so. Run this, and commit what it writes:

```bash
tools/nix-test.sh --update
```

### The Homebrew formula

The formula is in its own repository, [`miguelangel-nubla/homebrew-tap`](https://github.com/miguelangel-nubla/homebrew-tap). It installs the release's archive of macOS or Linux, of the machine's processor, so a release changes only its version, its URLs and their checksums, which its `update.sh` reads from the release's `checksums.txt`. The tap does that by itself: every day, a workflow there makes the formula of the latest release, installs and tests it, and keeps it. A release here has nothing to do for it, and a prerelease is not followed.

To test a change to the formula, use a container, `docker run --rm -it homebrew/brew`, rather than your own Homebrew.

### The Home Assistant app

The app is installed from the [app repository](https://github.com/miguelangel-nubla/hassio-repository), on Home Assistant OS and Supervised installations, on amd64 and aarch64. Its user documentation is [`homeassistant/addon/DOCS.md`](homeassistant/addon/DOCS.md), which the app store shows.

- **The app itself** is the folder [`homeassistant/addon/`](homeassistant/addon/): the manifest (`config.yaml`), the pages and the icons. The app repository publishes it as it is.
- **Its image**, `ghcr.io/miguelangel-nubla/ipv6ddns-addon`, is the ipv6ddns image with a [starting configuration](homeassistant/starter.config.yaml) and a different entry point: `ipv6ddns --config /config/config.yaml --starter /usr/share/ipv6ddns/config.yaml`. On the first start, ipv6ddns writes the starting configuration to `/config/config.yaml`, readable only by root, and runs with it. The app has no options of its own and passes no other flags. At each release, [`tools/release.sh`](tools/release.sh) builds both images from [`packaging/Dockerfile`](packaging/Dockerfile) and tags them with the release's version, which is the tag the app pulls.
- **Publishing:** a release tells the app repository, which publishes the new version to Home Assistant. This needs the secret `DISPATCH_TOKEN` in this repository, a token allowed to dispatch to the app repository. Without it, the release's dispatch step is skipped while its job still succeeds, and the app repository only picks the version up on its daily schedule: run its updater by hand, `gh workflow run repository-updater.yaml -R miguelangel-nubla/hassio-repository -f app=ipv6ddns`.
- **Network:** the app runs on the host's network with `NET_RAW`, so discovery works as it would on the host. The starting configuration excludes Home Assistant's own bridges from discovery.
- **The app's page:** the report is served only at `172.30.32.1`, the host's address on the Supervisor's network, which the Supervisor uses as the app's address; the outside network doesn't see it. The starting configuration sets this in the `app` listener, named in `web.listeners`, on the port the manifest gives as `ingress_port`.
- **Testing** is on Home Assistant OS in QEMU on aarch64. Run the program on the host's network, as the app runs: Home Assistant finds it, adds it in one step and gives it its key, reads its entities and presses its button. Install the released app from the app repository: it starts, writes its configuration and discovers hosts, and its page, `/healthz` and `/status.json` work through ingress.

## The documentation

### Made of the code

The [configuration reference](docs/reference/configuration.md), the [providers reference](docs/reference/providers.md) and the configuration's [JSON schema](docs/reference/config.schema.json) are made of the configuration's types: each key's text is its doc comment. After changing a type or its comments, make them again:

```bash
cargo xtask schema
cargo xtask reference
```

The manual page, [`packaging/ipv6ddns.1`](packaging/ipv6ddns.1), is made of the flags, and of the text in [`crates/xtask/man/`](crates/xtask/man/). After changing either:

```bash
cargo xtask man
```

A test fails when a made file differs from what the code makes, when a key has no doc comment, or when a configuration that ships isn't what the schema takes.

The pictures of the report, the `.svg` files in `docs/images/`, are drawn from a real report: `tools/report-pictures.sh` runs ipv6ddns on a link of network namespaces, with two hosts of documentation's addresses and MACs, and keeps its page as `<name>.report`. Then `cargo xtask pictures` draws each in the light theme and the dark one, in the colors of the report's page. Make them again after a change to the report.

The picture of how ipv6ddns works, `architecture-light.svg`, is a drawing: edit it, and `cargo xtask pictures` makes `architecture-dark.svg` of it, in the dark colors. Check that every text still fits its box, in a browser.

### Examples

Every YAML example of the documentation is read as the program reads it, by a test, `cargo test -p xtask every_example`:

- An example is a whole configuration, and is loaded by the loader itself, with a stand-in for each `${NAME}` and `${file:PATH}`.
- An example that is a part of one has the line `<!-- part -->` before it, and is checked against the schema.
- A block of another program's YAML, as Docker Compose's, has the line `<!-- not ipv6ddns -->` before it.

### Guides

The [guides](docs/guides/README.md) are linked from posts elsewhere, which nobody updates. So once a guide is published, its file name and its headings stay as they are, because those links use the headings' anchors.

- A new guide is a new file. It covers one setup, and is named after what it sets up.
- Add it to the guides' index, and to the [app's index](docs/guides/home-assistant/README.md) too. Write a page for the app's side only where the app changes something.
- Give its configuration whole, ready to copy. It is tested like every other example.

### Writing style

The pages, the doc comments of the configuration's types and the program's messages are written in plain words, for someone setting ipv6ddns up, not for someone who knows the code. Put the point first, in short sentences.

An error message starts with where the problem is, such as `resolvers.lan.upstream:`. Then it says what's wrong and what to write instead, with an example: `resolvers.lan.upstream: it is missing: write one or more servers to ask about the names that are not the resolver's own, as - 192.168.1.1`.

Many messages are quoted in the pages and the tests, so search for the old text when you change one.

## Adding a DNS provider

1. **Copy an existing provider** in [`crates/providers/src/`](crates/providers/src/), such as `cloudflare.rs`, together with its tests.
2. **Describe its settings** in its `Settings` type: each key a field with a doc comment, which the reference and the schema are made of. Its module's first paragraph is the provider's description on the providers' page.
3. **Register it** in [`crates/providers/src/lib.rs`](crates/providers/src/lib.rs): in `PROVIDERS`, in the enum `Settings`, and in its `read`, `schema` and `build`.
4. **Write its update.** It makes a name's records exactly the addresses given: it adds the missing ones and removes the others, for both A and AAAA.
   - It runs when the addresses change, and again after an error. It never runs periodically.
   - It returns success only once the change is applied and served. That holds even when the previous update failed halfway.
   - It reads the name's records back after it changed them, and returns the error of `records::check` or `records::verify` when they are not exactly the values: what the provider has, and what was written. A name it found as it should be needs no second read. A provider whose API can't read says so in its doc comment. A provider of one record for each value does this through `records::apply`.
   - It looks up what it needs of the provider's, as a zone's identifier, at each update: a zone deleted and made again has another.
   - Every wait for the provider has a timeout.
5. **Write TXT records too, whenever its API can, and read them, in `texts`.** A challenge's value is added to what the name has, and removed alone, so the values of another writer stay: a provider whose API can't read them, as Duck DNS, leaves `texts` as it is, and its name gets one writer's values. That makes its zone one that writes the DNS challenge, for ipv6ddns's own certificates and for the [challenges of other machines](docs/guides/certificates-for-other-machines.md). When you change a provider whose API has TXT records, and it can't write them yet, add it.
6. **Test it against a fake of the provider's API**, as the other providers do. Cover prefix changes, and an update that fails halfway. Where the real server runs in a container, add it to `tools/live-providers.sh` and `crates/providers/tests/live.rs`.
7. **Make the reference again**, with `cargo xtask schema` and `cargo xtask reference`.

## A job without a runner

GitHub is at times short of macOS runners. A job it has none for waits, is cancelled with nothing run, and its CI run ends as failed, though nothing was tested. The [rerun](.github/workflows/rerun.yaml) workflow runs such jobs again by itself, up to three times, and only when that is all that went wrong: a job that ran and failed is left for you to look at. `DRY_RUN=1 tools/ci-rerun.sh <owner/repository> <run id>` tells what it would do with a run.

It runs as `main` has it, so a change to it takes effect once it is merged there.

## Releases

A tag makes a release. Work goes to `dev`, where CI runs on every push. It reaches `main` when it is released.

- **The version is in the source**: set it in `Cargo.toml`'s `[workspace.package]`, and tag that commit `v` and the version, as `v0.32.0`. The release fails when the tag and `Cargo.toml` differ, so that a build from the source says the same version as the release.
- **The tag runs all of CI, once**, and publishes the very binaries and packages it tested. Nothing is published when a job fails: one that failed by chance is run again with *Re-run failed jobs*; a real failure needs a fix, and the next patch version's tag. `main` has no run of its own.
- **It is made by scripts**: [`tools/build.sh`](tools/build.sh) builds every target with cargo-zigbuild, and [`tools/release.sh`](tools/release.sh) makes of them the archives, the packages, `checksums.txt` and the images. `SNAPSHOT=1 tools/release.sh files` makes the files of a release without one. It needs GNU tar.
- **A prerelease** is a tag on `dev` with a prerelease part: `v0.33.0-rc.1`, `-rc.2`, `-beta.1`.
  - GitHub marks it as a prerelease, not as the latest release.
  - Its images only get its own tags. `latest`, `vX` and `vX.Y` stay on the last release, so nobody gets a prerelease without asking for it.
  - The app repository is only told of releases, so Home Assistant users never get a prerelease.
- **A release** is `dev` merged into `main`, and tagged there: `v0.32.0`.

A tag whose commit message contains `[skip ci]` starts no release. GitHub skips every workflow of that push, including the tag's. Either tag a commit without it, or run the release on the tag by hand: *Actions*, *release*, *Run workflow*, with the tag under *Use workflow from*.
