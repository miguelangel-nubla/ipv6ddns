# Contributing

Issues and pull requests are welcome. For a security issue, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## How a change lands

Every change, the maintainer's too, is a pull request to `main`, the only long-lived branch:

1. Branch from `main`, and push the branch.
2. Open a pull request whose title is a [conventional commit](https://www.conventionalcommits.org/): `type(scope): summary`, with a summary of 72 characters or fewer, such as `fix(providers): retry Cloudflare after a 429`. The types are `feat`, `fix`, `perf`, `build` (packaging, Nix, images), `docs`, `test`, `ci`, `refactor`, `style`, `chore` and `revert`. Mark a breaking change with `!`, as in `feat(config)!: …`, and explain it in the description.
3. CI runs, and `ci-ok` must pass. The branch needn't be up to date with `main`: what reaches a release is tested together by the release pull request, and a push to `main` runs CI too.
4. It is squash-merged: the title becomes the commit on `main`, and the description its body.

The title decides the release: `feat` and `fix` are listed in the changelog and make a new version, while `docs`, `test`, `ci`, `refactor`, `style` and `chore` alone do not.

## Developing

You need Rust, at the version pinned in [`rust-toolchain.toml`](rust-toolchain.toml); rustup installs it automatically. Before opening a pull request, run:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs all three on Linux, macOS and Windows. It also runs:

- `cargo deny check`: the crates' licences, advisories and sources, against [`deny.toml`](deny.toml);
- `tools/secret-scan.sh`: secrets, and real public addresses, MACs and domains, in the commits, against [`.gitleaks.toml`](.gitleaks.toml);
- the platform-specific lints, for every release target;
- the live tests described below.

The repository is public, so a secret that CI finds is already out. To have each commit checked before it is made, install [gitleaks](https://github.com/gitleaks/gitleaks) and turn on the hook:

```bash
git config core.hooksPath .githooks
```

In examples and tests, use the addresses reserved for documentation: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` and `3fff::/20`, the MACs `00:00:5e:00:53:00` to `00:00:5e:00:53:ff`, and the domains `example.com`, `example.net` and `example.org`, or a name under `.test`. A site that a page links to, or that the program talks to, is added to the `domain` rule's lists in `.gitleaks.toml`. If gitleaks stops something that is neither a secret nor a real address, allow its value in `.gitleaks.toml`, or end the line with a `gitleaks:allow` comment.

The slow jobs run on the release pull request, weekly, and by hand (*Actions*, *ci*, *Run workflow*): building every target, starting each Linux build under QEMU emulation of its processor, the package test, the Nix check, and UniFi OS. A pull request or a push to `main` runs only the slow jobs its files affect, as decided by [`tools/ci-plan.sh`](tools/ci-plan.sh): the packages for `packaging/`, the Nix package for `nix/` and `Cargo.lock`, and discovery's live test on macOS for `crates/discovery/` and `Cargo.lock` (macOS runners are often short). Run the full set by hand on a branch whose change might build on one system and not another, such as a new crate with C code. `ci-ok`, the last job, passes when every other job passed or was skipped, and is the one check `main` requires.

The code is a workspace of crates in [`crates/`](crates/):

- `discovery`: the host table and the protocols;
- `config`: the configuration types and the loader;
- `providers`, `plugins` and `sources`;
- `resolver`: the DNS server's answers, without sockets;
- `esphome`: Home Assistant's protocol;
- `ipv6ddns`: the program, which puts them together.

[ARCHITECTURE.md](ARCHITECTURE.md) has the design, and the reasons behind each part.

`unsafe` is denied in every crate. It is allowed, file by file, only in `discovery`'s system-call modules, where the system's socket APIs need it.

### Before looking into something that seems wrong

[REVIEW.md](REVIEW.md) records what a review of the whole project looked into: what it found fine (with the test or comment that shows why), what it left open, and what it fixed. Search it first. When you look into something and find it fine, add it there, and record why in the code: a test where one is cheap, a comment otherwise.

### Live tests

The live tests check what only a real socket, kernel or server can show. Each is a script that starts what it needs in containers, and removes them at the end:

- `tools/live-test.sh`: discovery and the program on a real Linux kernel, in network namespaces inside a privileged container: NDP, ARP, the name protocols, and the resolver queried with `dig` from another namespace.
- `tools/live-test-macos.sh`: discovery on macOS's own kernel, on a pair of fake Ethernet interfaces. It needs root, and asks for your password.
- `tools/live-providers.sh`: each provider against its real server: Technitium DNS Server, Gravity, AdGuard Home, Pi-hole, BIND and OpenWrt; MikroTik RouterOS with `ROUTEROS=1`, in a QEMU machine; and the UniFi Network Application with `UNIFI=1`. Each provider writes, then the server's own DNS is queried for what it answers. UniFi has no DNS without a gateway, so its records are read back through its API.
- `tools/live-plugins.sh`: the plugins against a Linux router over SSH and against the UniFi Network Application.
- `tools/unifi-os-server.sh <file>`: installs UniFi OS Server, which doesn't run in a container, on a Linux machine with Podman, sets it up offline with a local admin, and writes its settings to the file. Source that file, then run `cargo test -p providers --test live_unifi` and `cargo test -p plugins --test live_unifi` against it. On macOS, `tools/unifi-os-vm.sh up` does the same in a Debian VM under QEMU. CI runs it only for a release, weekly and by hand, since the installer is large and the server takes minutes to start.
- `tools/live-acme.sh`: a certificate obtained over ACME from Pebble, Let's Encrypt's test server, with BIND as the zone's provider.
- `tools/live-esphome.sh`: Home Assistant's device against aioesphomeapi, the library Home Assistant uses to talk to it.

A change whose effect only a real socket or server can show must come with a live test, and you must have seen that test fail without the change.

- Servers are pinned to the versions in the scripts, so a failing run points at the code, not at whatever was released that day. Moving to a newer server version is a change to the script.
- When a real server and its fake behave differently, both the fake and the provider have a bug.
- Cloudflare, deSEC, DigitalOcean, Duck DNS, Gandi, Hetzner, OVH, Porkbun, Route 53, OPNsense, pfSense and Windows DNS are tested only against a fake of their API: each needs an account, or is a whole system with no disposable image.

### The packages

[`packaging/`](packaging/) has what the packages add to the binary: the service (a systemd unit in the `.deb`, the `.rpm` and the Arch package, and an OpenRC script in Alpine's `.apk`), the starting configuration, the install, upgrade and removal scripts, and the manual page. [`packaging/nfpm.yaml`](packaging/nfpm.yaml) puts them together.

`tools/package-test.sh` builds the packages as a release does, and tests them with Docker in Debian, Fedora, Arch and Alpine containers that boot their own init. Arch has an amd64 image only, and its systemd doesn't start under emulation: on another architecture, such as an Apple silicon Mac, its package is only installed, upgraded and removed, and CI tests its service on amd64. In each container the test:

- installs the package, and checks that nothing was started;
- starts the service, and checks that it discovers a host on a shared link: its addresses by NDP and ping, and its names by mDNS and DHCP. This shows that the service's limits still leave discovery its sockets;
- upgrades the package, and checks that the configuration was kept and the service restarted;
- removes it, and checks that the service stopped and the configuration stayed.

It also runs the 32-bit ARM `.deb` and `.apk` on an emulated ARMv6 processor, like a Raspberry Pi Zero's. There is a single 32-bit ARM `.deb`, built for ARMv6: Debian calls both ARMv6 and ARMv7 `armhf`, so a separate ARMv7 package would install on a Pi Zero and fail to run.

`PACKAGES_BUILT=1 tools/package-test.sh` tests the packages already in `dist/`, without building them again.

A change to the service's limits must pass this test, and a new limit that discovery could hit must be seen to fail it when set too tight.

### The flake

[`flake.nix`](flake.nix) has the Nix package, [`nix/package.nix`](nix/package.nix), and the NixOS module, [`nix/module.nix`](nix/module.nix). The module runs the service with the packages' own unit, [`packaging/ipv6ddns.service`](packaging/ipv6ddns.service), which the Nix package ships: the service's limits are written only there.

`tools/nix-test.sh` checks it with Docker, as CI does: the package builds, and a NixOS virtual machine runs the module's service, which must discover a second machine on its network.

The package reads the crates from `Cargo.lock`, each by its checksum there, so a change to the lock file needs no hash written. CI builds the package after any change to `Cargo.lock`; to build it alone:

```bash
tools/nix-test.sh --build
```

### The Homebrew formula

The formula lives in its own repository, [`miguelangel-nubla/homebrew-tap`](https://github.com/miguelangel-nubla/homebrew-tap). It installs the release archive for the machine's system (macOS or Linux) and processor, so a release changes only the version, the URLs and their checksums, which its `update.sh` reads from the release's `checksums.txt`. The tap updates itself: a daily workflow there writes the formula for the latest release, installs and tests it, and commits it. A release here needs no action for it, and prereleases are not picked up.

To test a change to the formula, use a container, `docker run --rm -it homebrew/brew`, rather than your own Homebrew.

### The Home Assistant app

The app is installed from the [app repository](https://github.com/miguelangel-nubla/hassio-repository), on Home Assistant OS and Supervised installations, on amd64 and aarch64. Its user documentation is [`homeassistant/addon/DOCS.md`](homeassistant/addon/DOCS.md), which the app store shows.

- **The app itself** is the folder [`homeassistant/addon/`](homeassistant/addon/): the manifest (`config.yaml`), the pages and the icons. The app repository publishes it unchanged.
- **Its image**, `ghcr.io/miguelangel-nubla/ipv6ddns-addon`, is the ipv6ddns image with a [starting configuration](homeassistant/starter.config.yaml) and a different entry point: `ipv6ddns --config /config/config.yaml --starter /usr/share/ipv6ddns/config.yaml`. On the first start, ipv6ddns copies the starting configuration to `/config/config.yaml`, readable only by root, and runs with it. The app has no options of its own and passes no other flags. At each release, [`tools/release.sh`](tools/release.sh) builds both images from [`packaging/Dockerfile`](packaging/Dockerfile) and tags them with the release version, which is the tag the app pulls.
- **Publishing:** the app repository checks every app's latest release daily and publishes a new version to Home Assistant, so a release here needs no token and no step for it. To publish sooner, run its updater by hand: `gh workflow run repository-updater.yaml -R miguelangel-nubla/hassio-repository -f app=ipv6ddns`.
- **Network:** the app runs on the host's network with `NET_RAW`, so discovery works as it would on the host. The starting configuration excludes Home Assistant's own bridges from discovery.
- **The app's page:** the report is served only at `172.30.32.1`, the host's address on the Supervisor's network, which the Supervisor uses as the app's address; the outside network can't reach it. The starting configuration sets this in the `app` listener, named in `web.listeners`, on the port the manifest gives as `ingress_port`.
- **Testing** happens on Home Assistant OS in QEMU on aarch64. Run the program on the host's network, as the app does: Home Assistant finds it, adds it in one step, gives it its key, reads its entities and presses its button. Then install the released app from the app repository: it starts, writes its configuration and discovers hosts, and its page, `/healthz` and `/status.json` work through ingress.

## The documentation

### Generated from the code

The [configuration reference](docs/reference/configuration.md), the [providers reference](docs/reference/providers.md) and the configuration's [JSON schema](docs/reference/config.schema.json) are generated from the configuration types: each key's text is its doc comment. After changing a type or its comments, regenerate them:

```bash
cargo xtask schema
cargo xtask reference
```

The manual page, [`packaging/ipv6ddns.1`](packaging/ipv6ddns.1), is generated from the flags' help and the text in [`crates/xtask/man/`](crates/xtask/man/). After changing either:

```bash
cargo xtask man
```

A test fails when a generated file differs from what the code generates, when a key has no doc comment, or when a shipped configuration doesn't match the schema.

The report pictures, the `.svg` files in `docs/images/`, are drawn from a real report: `tools/report-pictures.sh` runs ipv6ddns on a link of network namespaces, with two hosts using documentation addresses and MACs, and saves its page as `<name>.report`. Then `cargo xtask pictures` draws each one in the light and dark themes, in the report page's colors. Regenerate them after a change to the report.

The architecture picture, `architecture-light.svg`, is drawn by hand: edit it, and `cargo xtask pictures` makes `architecture-dark.svg` from it, in the dark colors. Check in a browser that every label still fits its box.

### Examples

A test, `cargo test -p xtask every_example`, reads every YAML example in the documentation the way the program would:

- An example is a whole configuration, loaded by the loader itself, with a stand-in for each `${NAME}` and `${file:PATH}`.
- A partial example has the line `<!-- part -->` before it, and is checked against the schema.
- Another program's YAML, such as a Docker Compose file, has the line `<!-- not ipv6ddns -->` before it.

### Guides

The [guides](docs/guides/README.md) are linked from posts elsewhere that nobody updates. So once a guide is published, its file name and headings stay as they are, because those links use the headings' anchors.

- A new guide is a new file. It covers one setup, and is named after what it sets up.
- Add it to the guides' index, and to the [app's index](docs/guides/home-assistant/README.md) too. Write a page for the app's side only where the app changes something.
- Give its configuration whole, ready to copy. It is tested like every other example.

### Writing style

The pages, the doc comments of the configuration types, the code's comments and the program's messages are written in plain English, for someone setting ipv6ddns up, not for someone who knows the code.

- Put the point first, in short sentences. Common cases come first; rare cases and internals go after, in a "Details" list.
- Write "such as `x`", not "as `x`", and avoid chains of possessives: "the addresses discovery finds", not "the discovery's addresses of its hosts".
- Say each thing once, on the page it belongs to, and link to it from elsewhere.

An error message starts with where the problem is, such as `resolvers.lan.upstream:`. Then it says what's wrong and what to write instead, with an example: `resolvers.lan.upstream: it is missing: write one or more servers to ask about the names that are not the resolver's own, as - 192.168.1.1`.

Many messages are quoted in the pages and the tests, so search for the old text when you change one.

## Adding a DNS provider

1. **Copy an existing provider** in [`crates/providers/src/`](crates/providers/src/), such as `cloudflare.rs`, together with its tests.
2. **Describe its settings** in its `Settings` type: each key is a field with a doc comment, from which the reference and the schema are generated. The first paragraph of its module comment is the provider's description on the providers page.
3. **Register it** in [`crates/providers/src/lib.rs`](crates/providers/src/lib.rs): in `PROVIDERS`, in the enum `Settings`, and in its `read`, `schema` and `build`.
4. **Write its update.** It sets a name's records to exactly the addresses given, adding the missing ones and removing the others, for both A and AAAA.
   - It runs when the addresses change, and again after an error. It never runs periodically.
   - It returns success only once the change is applied and served, even when the previous update failed halfway.
   - After changing the records, it reads them back, and returns the error from `records::check` or `records::verify` when they aren't exactly the values: what the provider has, and what was written. A name that was already correct needs no second read. A provider whose API can't read records says so in its doc comment. A provider with one record per value gets all of this from `records::apply`.
   - It looks up what it needs from the provider, such as a zone's identifier, at every update: a zone deleted and recreated has a new one.
   - Every wait for the provider has a timeout.
5. **Write and read TXT records too, in `texts`, whenever its API can.** A challenge's value is added to the name's existing values, and removed on its own, so other writers' values stay. A provider whose API can't read them, such as Duck DNS, keeps the default `texts`, and its name holds one writer's values only. Supporting TXT records lets its zones answer DNS challenges, for ipv6ddns's own certificates and for [other machines' challenges](docs/guides/certificates-for-other-machines.md). When you change a provider whose API has TXT records but which can't write them yet, add it.
6. **Test it against a fake of the provider's API**, like the other providers. Cover prefix changes, and an update that fails halfway. Where the real server runs in a container, add it to `tools/live-providers.sh` and `crates/providers/tests/live.rs`.
7. **Regenerate the reference** with `cargo xtask schema` and `cargo xtask reference`.

## A job without a runner

GitHub is sometimes short of macOS runners. A job with no runner waits, is cancelled without running, and its CI run ends as failed although nothing was tested. The [rerun](.github/workflows/rerun.yaml) workflow reruns such jobs automatically, up to three times, and only when that was the only problem: a job that ran and failed is left for you to look at. `DRY_RUN=1 tools/ci-rerun.sh <owner/repository> <run id>` shows what it would do with a run.

It runs from `main`, so a change to it takes effect only once merged there.

## Releases

A release is the merge of the release pull request. Nothing is tagged by hand.

- **The release pull request** is kept by [`release-pr.yaml`](.github/workflows/release-pr.yaml) on the branch `release/next`, titled `chore(release): vX.Y.Z`, and updated with each merge to `main`. [`tools/release-pr.sh`](tools/release-pr.sh) writes it with [git-cliff](https://git-cliff.org) and [`cliff.toml`](cliff.toml): the next version, from the conventional commits since the last release, set in `Cargo.toml` and `Cargo.lock` by [`tools/set-version.sh`](tools/set-version.sh), and its section at the top of [`CHANGELOG.md`](CHANGELOG.md). If a line of the changelog needs an edit, make it in the pull request as the last thing before merging: each run writes the branch again. When nothing since the last release is to be released, there is none.
- **The version**, before 1.0: a `feat` or a breaking change makes the next minor version, and anything else released the next patch: `fix`, `perf`, `build`, `revert`.
- **Its CI is the full set**, every target and every live test, run on each update of it: by the time you merge, it has passed. The repository's GitHub App opens and pushes it, so that its CI runs as for anyone's pull request; one opened with `GITHUB_TOKEN` would have its CI held until approved.
- **Merging it releases.** [`release.yaml`](.github/workflows/release.yaml) sees the merge change the version on `main` to one with no tag, and builds every target with `ci.yaml` in mode `build`: no tests, which ran on the same files in the pull request. It pushes the images, attests the files and the images (`gh attestation verify <file> -R miguelangel-nubla/ipv6ddns`), and creates the release with its section of the changelog as notes; that makes the tag `vX.Y.Z`, last. Then it deploys the site, moves the `stable` branch to the tag for the flake, and starts the next release pull request. The app repository publishes it to Home Assistant on its daily run. Other merges release nothing, even while it runs: a release that failed is re-run (*Re-run failed jobs*) on its own commit.
- **A failed release** costs no version, as the tag is made last: re-run the failed jobs, or run *release* by hand on `main`. Tags and releases are never moved or rewritten.
- **Scripts build it.** [`tools/build.sh`](tools/build.sh) builds every target with cargo-zigbuild, and [`tools/release.sh`](tools/release.sh) turns them into the archives, the packages, `checksums.txt` and the images. `SNAPSHOT=1 tools/release.sh files` makes a release's files without releasing. It needs GNU tar.
- **A prerelease** is *Actions*, *release*, *Run workflow* on `main`, with a version such as `0.36.0-rc.1`: `main` as it is, built as that version and tagged `v0.36.0-rc.1`.
  - GitHub marks it as a prerelease, not as the latest release.
  - Its images get only its own tags. `latest`, `vX` and `vX.Y` stay on the last release, so nobody gets a prerelease without asking for it.
  - Neither the site nor `stable` moves, and the app repository takes only the latest release, which a prerelease never is: Home Assistant and Nix users never get a prerelease.

### The repository's settings

What the workflows rely on, set once in the repository's settings:

- merging by squash alone, with the pull request's title and description as the commit; branches deleted after merge; auto-merge allowed;
- a GitHub App of the repository's own, installed on it alone, with *Contents* and *Pull requests* read and write: `release-pr.yaml` opens the release pull request with it. Its client ID is the variable `RELEASE_APP_CLIENT_ID`, and its private key the secret `RELEASE_APP_PRIVATE_KEY`;
- a ruleset on `main`: pull requests only, `ci-ok` required (branches not required up to date), linear history, no force push or deletion;
- a ruleset on `v*` tags: no update and no deletion; one on `stable`: no force push and no deletion;
- immutable releases;
- the secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` for the site.
