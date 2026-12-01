# The Rust rewrite

ipv6ddns and ipv6disc, rewritten in Rust as one Cargo workspace. The work is on the `rust` branch. The Go code stays in the tree as the reference until the cutover, and Go keeps releasing from `dev` and `main` meanwhile.

## Decided

- **One workspace for both.** Discovery is a crate of the workspace, not a library of another repository. The ipv6disc repository stays as it is until the cutover.
- **A clean break.** The configuration, the flags, `/status.json` and `/metrics` may change where a better shape is possible. A migration page tells users what to change.
- **The targets with a prebuilt Rust standard library only.** Against the Go release, that loses every MIPS, OpenBSD, and the BSDs on ARM: FreeBSD and NetBSD have a prebuilt standard library on x86 alone. ARMv5, v6 and v7 stay.
- **The name stays ipv6ddns.** The repository, the binary, the packages, the image, the tap and the app keep it.
- **A long-lived `rust` branch.** At the cutover, the Rust replaces the Go in one release, under the same repository, packages, image, tap and app.

## What changes in the design

The Go code is not ported line by line. These are the differences:

1. **One owner for each state.** The host table is owned by one task, and the protocols send it what they see as events. Readers get immutable snapshots. One timer queue expires every address, instead of a goroutine and its timers for each.
2. **The desired records, then the difference.** What each name should have is a pure function of the hosts, the sources and the configuration. Each credential has a reconciler that compares it with what was applied last, and applies the difference, with its debounce and its retry. In Go, `worker.go` does all of that in one place.
3. **The types are the schema.** The configuration is Rust types: serde reads them, and schemars makes the JSON schema from them. The reference pages are generated from the same types, so no hand-written `schema.json` sits beside the code.
4. **The logic is pure, and the sockets are at the edges.** The protocols' wire formats, the resolver's answers, the filters and the templates are functions, tested without a socket. The sockets are in thin modules for each system.
5. **Time is tokio's.** The tests run on paused time, so lifetimes, debounces and retries are tested exactly, without waiting.
6. **The error messages keep their style.** Where the problem is first, then what is wrong and what to write instead, as CONTRIBUTING's writing style says.

## The workspace

```
Cargo.toml        the workspace: members, shared dependencies, lints, profiles
crates/
  ipv6disc/       the discovery library, published: the host table, the protocols, the sockets
                  of each system, the plugins
  config/         the configuration: its types, loading, secrets, validation, the schema
  providers/      the DNS providers: the trait, and a module for each provider
  resolver/       the DNS server: zones, forwarding, the cache, blocking, DoT, DoH, DoQ, updates
  esphome/        the Home Assistant device: ESPHome's native API, over Noise
  ipv6ddns/       the command: tasks, sources, the report, metrics, the terminal view
```

A crate is added in the phase that gives it code, not before. More may be split off when a part earns it, as `acme`.

The other crates are named by what they do, without the product's name: they are parts of the command, not products of their own, and aren't published.

### ipv6disc

The discovery is a library for other programs too, as ipv6disc is in Go. It is the crate `ipv6disc`, published on crates.io from this repository: no repository or package of its own.

- **One crate.** The host table is a module of it, with no I/O, not a crate apart: every program that discovers needs it, and two crates would be two versions to publish.
- **Features for what not every program wants.** The MikroTik and UniFi plugins, and the reading of its configuration file, are features, so that a program that doesn't use them doesn't build an HTTP client or YAML.
- **Its API is public.** It follows semver and is documented on docs.rs. The other crates have no API to keep.
- **No command of its own.** ipv6ddns with no tasks and no credentials runs the discovery alone, and its report and `--live` show the hosts, as the ipv6disc command does. The ipv6disc command, its packages and its image are retired at the cutover, and the Go repository is archived.

## Libraries

| For | Crate |
|---|---|
| The runtime | tokio |
| DNS messages, TSIG | hickory-proto |
| TLS | rustls, with the ring provider, which cross-compiles without cmake |
| DNS over QUIC | quinn |
| HTTP server: the report, DoH, metrics | axum, hyper |
| HTTP client | reqwest, with rustls |
| YAML | serde-saphyr, if it holds up in phase 3. It reads YAML 1.2, where `yes` and `on` are strings, which removes a mistake the Go version has to catch |
| The JSON schema | schemars |
| ACME | instant-acme, rcgen |
| Noise, protobuf | snow, prost |
| Linux's links, addresses and neighbor table | rtnetlink |
| Raw sockets | socket2, libc |
| The log | tracing |
| Metrics | prometheus-client |
| Route 53 | aws-sigv4 over reqwest. The provider takes static keys alone, so the SDK's credential chain isn't needed |

No C library is linked: the Linux binaries are static, with musl, as the Go ones are without cgo.

## What each system gets

The same as with Go. Packet sockets, for ARP and for hearing DHCP and LLDP, are on Linux alone. macOS and the BSDs have ICMPv6, the UDP protocols and their neighbor table. Windows and Solaris find less. Each system's sockets are in `ipv6disc::sys`, the only module where `unsafe` is allowed.

The release targets:

- **Linux:** x86_64, i686, aarch64, ARMv5, ARMv6, ARMv7, riscv64, ppc64, ppc64le, s390x, loongarch64; static, with musl.
- **macOS:** aarch64, x86_64.
- **Windows:** x86_64, i686, aarch64.
- **FreeBSD:** x86_64, i686. **NetBSD:** x86_64.
- **Solaris:** x86_64.

How each target is linked from the release's machine, with zig or with cross's images, is settled in phase 9. A target that can only be linked on its own system is dropped then, and the release notes say so.

## Testing

- **REVIEW.md is the specification of the behavior.** Each entry under *Checked and fine* and *Fixed* names a test. The port of a part has a test for each entry of that part, or a line in REVIEW.md that says why the entry no longer applies.
- **Each crate has its tests**, on paused time.
- **The providers** are tested against a fake of each API, as now, and live against the real servers, in the containers of `tools/live-providers.sh`.
- **The live tests** are ported part by part, with the new configuration, to a Rust harness of network namespaces, as `internal/livetest` is. They need Linux and root, and run with `cargo test --features live`.
- **CI** checks the formatting, runs clippy with warnings as errors, runs the tests on Linux, macOS and Windows, and from phase 2 on FreeBSD too. It checks licenses and advisories with cargo-deny, and builds every target of the release.

## The phases

Each phase ends with its tests passing, committed on `rust`. A phase that adds a part of the configuration shows that part for review before it is built.

0. **The skeleton.** The workspace, the toolchain, the lints, CI.
1. **The host table.** The `ipv6disc` crate's host table, with the tests of ipv6disc's state, records, names and moves.
2. **Discovery on Linux, the least of it.** The interfaces, this machine's own addresses, NDP, ICMPv6 ping, and the neighbor table by netlink. The harness of the live tests.
3. **The first slice.** The new configuration, the filters, the tasks, the reconciler, two providers, Technitium and Cloudflare, and `/status.json`. The first binary that keeps a name up to date.
4. **The rest of discovery.** IPv4 by ARP; the names, by mDNS, LLMNR, NetBIOS, DHCP, LLDP, SSDP, WSD and reverse DNS; solicitation; macOS, the BSDs and Windows; the plugins: the kernel's tables, MikroTik and UniFi.
5. **The providers and the sources.** The other providers, TXT records, and the sources: dns, http, command, push and Home Assistant's entities.
6. **The resolver.** Zones, records, forwarding, the cache, blocking, reverse names, the encrypted listeners and upstreams, DDR, and dynamic updates with TSIG.
7. **TLS and the report.** The certificates, ACME, the web report, metrics, and the terminal view.
8. **Home Assistant.** The device, its mDNS announcement, and the app.
9. **The release and the cutover.** goreleaser's Rust builder, for the archives, the packages and the images; the Nix flake; the Homebrew formula; the documentation and the migration page. Then the release that replaces the Go.

The first slice comes before the rest on purpose. It runs the design end to end along one path, while changing that design is still cheap.
