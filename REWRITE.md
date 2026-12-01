# The Rust rewrite

ipv6ddns and ipv6disc, rewritten in Rust as one Cargo workspace. The work is on the `rust` branch. The Go code stays in the tree until the cutover, to read, and Go keeps releasing from `dev` and `main` meanwhile.

## Decided

- **One workspace for both.** Discovery is a crate of the workspace, not a library of another repository. The ipv6disc repository stays as it is until the cutover.
- **A clean break.** The configuration, the flags, `/status.json` and `/metrics` may change where a better shape is possible. A migration page tells users what to change.
- **The targets with a prebuilt Rust standard library only.** Against the Go release, that loses every MIPS, OpenBSD, and the BSDs on ARM: FreeBSD and NetBSD have a prebuilt standard library on x86 alone. ARMv5, v6 and v7 stay.
- **The name stays ipv6ddns.** The repository, the binary, the packages, the image, the tap and the app keep it.
- **A long-lived `rust` branch.** At the cutover, the Rust replaces the Go in one release, under the same repository, packages, image, tap and app.

## A rewrite, not a port

The program is designed again, from what it is for: a name for every device, kept right as its addresses move. The Go is not the specification. It is where to learn from: what a network really does, what each provider's API really does, and what went wrong before.

- **Each part is designed before it is built.** A phase starts from what the part must do for its user, and shows its shape for review: its types, its configuration, its report. Only then is the Go read, for what that shape forgot.
- **Nothing is carried because the Go has it.** A behavior that is there because of how the Go is built, as a debounce on the built-in resolver's own records, is not kept. A key, a flag, a metric or a feature may be merged with another, renamed, left out or added, where the design is better for it. The migration page says what became of each.
- **What is kept is what users rely on and can't see a reason to lose:** the providers, the protocols of discovery, the resolver's features, the Home Assistant device. The phases list them.
- **The lessons are kept.** A problem that any design has, as removing a name's records before its first address was ever seen, is held here by a test too. REVIEW.md is the list of those.

## What changes in the design

### The state

1. **One owner for each state.** The host table is owned by one task. The protocols and the plugins send it what they see, as events, and never touch it. Nothing is locked, so the Go's lock order, and the comments that keep it, have no counterpart.
2. **Readers get immutable snapshots.** The host table publishes a snapshot on a `watch` channel after each change. A snapshot has everything a reader needs, with each address's expiry in it as a time. The Go resolver asks a live address for its expiry while it answers: here it reads the snapshot.
3. **One timer queue.** One queue in the table's task expires every address and every name, and asks for the pings before an expiry. Go has a goroutine and four timers for each address.
4. **Indexed by what is looked up.** The table has an index from each address to its host, so a sighting doesn't scan every host for a move, as Go does.
5. **The system tells of changes, where it can.** On Linux, one netlink subscription gives the links, the addresses and the neighbors as they change, with whether an address is still tentative. That replaces the poll of the interfaces every minute, the retry of a bind that failed on a tentative address, and the read of `/proc` for the temporary ones. The other systems are polled where they have nothing as cheap: settled in phase 4.

### The records

6. **The desired records are a pure function.** What every name should have, at every credential, is computed from the snapshot of the hosts, the sources' addresses and the configuration. The filters and the templates are part of that function. A template's name is a name like any other: it is in the result while a host has it, and absent after.
7. **A name is always in full.** A name is resolved against its credential's zone before anything uses it, so `nas`, `nas.` and `nas.example.com` are one key by construction. A provider that must ask for its zone, as Route 53, asks in its reconciler, which waits and retries until it has it: the start needs no network, and no name changes its key while running. The Go worker's `rename`, and its open questions in REVIEW.md, have no counterpart.
8. **A reconciler for each credential.** It is one task that owns what was applied at that credential. It compares that with the desired records and calls the provider for each name that differs, with the credential's debounce and retry. One task means one call at a time at a credential, by ownership, where Go has a mutex for each name and each endpoint. A name that left the desired records is removed at the provider, and then forgotten.
9. **The provider's contract stays.** A provider makes a name's records exactly the set given, from what the server has now, and returns once the server answers with it. It finishes an update that failed halfway. The reconciler's memory decides when to call, never what the server is believed to have.
10. **One shape for every record.** A provider applies record sets: A and AAAA for the names, TXT for the challenges. Writing TXT is a capability a provider declares, not a second interface.
11. **The built-in resolver reads the desired records itself.** Its zones are a view of the same snapshot, with no reconciler, no debounce and no retry between: nothing can fail there.

Three lessons of the Go, each held by a test: nothing is removed for a name that never had an address; "update now" goes past the retry; a change during an update that fails waits for the retry.

### The configuration

12. **The types are the schema.** The configuration is Rust types: serde reads them, and schemars makes the JSON schema from them. The reference pages are generated from the same types and their doc comments. No hand-written `schema.json` sits beside the code, and no test has to hold the two together.
13. **Each crate owns the types of its part.** The discovery's are in `ipv6disc`, each provider's settings beside the provider, the resolver's in `resolver`. A credential is an enum by its `provider`, so a setting of the wrong provider doesn't compile into a value. The `config` crate composes them, and loads.
14. **A value that was read is valid.** A MAC, a prefix, a name in full, a duration, a listener's address are types that only a valid text makes. What a later check would refuse can't be built. The checks across keys, as a task naming a credential that isn't there, run once after reading, and give every error they find, not the first.
15. **A secret is a type.** It doesn't print, in the log or in a debug dump. In the report a setting is hidden unless its type says it may be shown, as now: forgetting to mark one hides it.
16. **The errors keep their style.** Where the problem is first, then what is wrong and what to write instead, as CONTRIBUTING's writing style says. serde's own messages aren't in that style: the loader tracks the path of each value and the line it is at, and words the errors itself.
17. **The examples are tested by loading them.** Every configuration in the pages is read by the real loader, in a test. The schema is for editors.

### The sockets and the time

18. **The logic is pure, and the sockets are at the edges.** The protocols' wire formats, the resolver's answers, the filters and the templates are functions, tested without a socket. The sockets are in thin modules for each system.
19. **One part opens the listeners.** It binds every socket of `listeners` before anything starts, accepts, does the TLS handshake, and hands each connection to the resolver or the web server by its listener and the name the client asked. The resolver takes queries, not sockets. In Go the first resolver of a shared socket opens it, and the web server reaches its HTTPS port through the resolver.
20. **Time is tokio's.** The tests of the logic run on paused time, so lifetimes, debounces and retries are tested exactly, without waiting: Go's tests sleep. Paused time and real sockets don't mix, so those tests speak through in-memory transports. The date, for a certificate's end and the report's times, comes from a clock the tests set.
21. **The tasks are a tree.** Each task is started by its parent and ends with its token. A stop cancels from the root and waits for the leaves, in the time the program gives it. A start that fails stops what it started the same way.

## The workspace

```
Cargo.toml        the workspace: members, shared dependencies, lints, profiles
crates/
  ipv6disc/       the discovery library, published: the host table, the protocols, the sockets
                  of each system, the plugins
  config/         the configuration: loading, secrets, the checks across keys, the schema
  providers/      the DNS providers: the trait, and a module for each provider
  resolver/       the DNS server: zones, forwarding, the cache, blocking, DDR, updates
  esphome/        the Home Assistant device: ESPHome's native API, over Noise
  ipv6ddns/       the command: the desired records, the reconcilers, the sources, the listeners,
                  the certificates, the report, metrics, the terminal view
  xtask/          what `cargo xtask` runs: the schema, the reference pages, the manual page,
                  the report's pictures
```

A crate is added in the phase that gives it code, not before. More may be split off when a part earns it, as `acme`.

The other crates are named by what they do, without the product's name: they are parts of the command, not products of their own, and aren't published.

What `go test -update` regenerates today, `cargo xtask` does: CI fails when a generated file is out of date.

### ipv6disc

The discovery is a library for other programs too, as ipv6disc is in Go. It is the crate `ipv6disc`, published on crates.io from this repository: no repository or package of its own. Its first version is published at the cutover.

- **One crate.** The host table is a module of it, with no I/O, not a crate apart: every program that discovers needs it, and two crates would be two versions to publish.
- **Features for what not every program wants.** `serde` and `schemars`, for its configuration's types to be read and described: reading a file is the program's, and the library has no YAML. `mikrotik`, `unifi` and `ssh`, for the plugins and the clients they speak with, so that a program without them doesn't build an HTTP client or SSH.
- **The routers' clients are its own.** The RouterOS API, UniFi's API and the SSH connection with its pinned host key are used by the plugins and by the providers of the same routers, as in Go. A published crate can't depend on one that isn't, so they are modules of `ipv6disc`, behind those features.
- **Its API is public.** It follows semver and is documented on docs.rs. The other crates have no API to keep.
- **No command of its own.** ipv6ddns with no tasks and no credentials runs the discovery alone, and its report and `--live` show the hosts, as the ipv6disc command does. The ipv6disc command, its packages and its image are retired at the cutover, and the Go repository is archived.

## Libraries

| For | Crate |
|---|---|
| The runtime | tokio, tokio-util |
| DNS messages, TSIG | hickory-proto: the messages alone. The server, the forwarding and the updates are ours, as they are over miekg/dns |
| TLS | rustls, with the ring provider, which cross-compiles without cmake |
| The system's trusted certificates | rustls-native-certs |
| Reading a certificate's names and end | x509-parser |
| DNS over QUIC | quinn |
| HTTP server: the report, DoH, metrics | hyper, hyper-util. There are six routes, and each connection needs its listener and the client's name, which a framework hides |
| HTTP client | reqwest, with rustls |
| SSH: OpenWrt, Windows, the Linux and FreeBSD plugins | russh |
| MikroTik's RouterOS API | ours, as the protocol is small, unless a crate does it over TLS with a pinned certificate: settled in phase 4 |
| YAML | serde-saphyr, if it holds up in phase 3: see below |
| The JSON schema | schemars |
| The flags, the manual page | clap, clap_mangen |
| ACME | instant-acme, rcgen |
| Noise, protobuf | snow, prost |
| mDNS, for the names and for Home Assistant's announcement | ours, over hickory-proto's messages, on one socket for both |
| Linux's links, addresses and neighbor table | rtnetlink |
| Raw sockets | socket2, libc |
| Processes, file locks | std, rustix |
| The terminal view | crossterm |
| The log | tracing |
| Metrics | prometheus-client |
| Route 53 | aws-sigv4 over reqwest, and quick-xml for its bodies. The provider takes static keys alone, so the SDK's credential chain isn't needed |
| Hashes: OVH's signature, fingerprints | sha1, sha2 |
| Fuzzing | cargo-fuzz |

Cloudflare and Gravity are plain requests, as the other providers: no SDK, and no generated client.

**No system library is linked.** The Linux binaries are static, with musl, as the Go ones are without cgo. ring builds its own C and assembly into the binary, so every target needs a C compiler for it: that is why how each target is linked is settled early, in phase 2, and not at the release.

**One TLS library.** reqwest, quinn, instant-acme and hickory-proto each can bring aws-lc or OpenSSL by a default feature. Each is taken with ring alone, and cargo-deny refuses `aws-lc-sys` and `openssl-sys`, so a default that changes fails CI and not a cross build.

**What serde-saphyr must do**, checked at the start of phase 3 with a test for each:

- A key written twice is an error, also under a merge key.
- An error tells the line and the path of its value.
- The order of a map's keys is kept, as the listeners' order means something.
- `yes`, `on` and `010` are strings, as YAML 1.2 says, which removes a mistake the Go version has to catch.

If it fails one, the YAML is read into a tree by another parser, and the types are read from the tree. `${ENV}` and `${file:PATH}` are expanded on the values after the YAML is read, so a secret is never read as YAML.

## What each system gets

Packet sockets, for ARP and for hearing DHCP and LLDP, are on Linux alone. macOS and the BSDs have ICMPv6, the UDP protocols and their neighbor table. Windows and Solaris find less. Each system's sockets are in `ipv6disc::sys`, the only module where `unsafe` is allowed.

A control message of each packet tells the interface it came by and its hop limit, which tokio's sockets don't give: `sys` reads them with `recvmsg`, on a socket tokio watches. The neighbor table of macOS and the BSDs is read from the system, not from the output of `arp`, where that needs no more than a `sysctl`.

The release targets:

- **Linux, static, with musl:** x86_64, i686, aarch64, ARMv5, ARMv6, ARMv7, riscv64, ppc64, ppc64le, loongarch64.
- **Linux, with glibc:** s390x. Rust has no prebuilt standard library for it with musl, so its binary needs the system's glibc, of a version the build pins.
- **macOS:** aarch64, x86_64.
- **Windows:** x86_64, i686, aarch64.
- **FreeBSD:** x86_64, i686. **NetBSD:** x86_64.
- **Solaris:** x86_64.

From phase 2, the first with code that differs by system, a CI job builds every target, and how each is linked from the release's machine, with zig or with cross's images or on a runner of its own system, is settled then. It is checked again in phase 3, the first with ring. A target that can't be built is dropped then, and the release notes say so.

## What is kept of an installed version

The clean break is of what a user writes and reads. Of the files the program keeps in its state folder:

- **Home Assistant's identity and key are read as they are.** Without them the device is a new one to Home Assistant, with new entities.
- **ACME's account and certificates are read as they are.** Without them every certificate is asked again at the upgrade.
- **The others start empty:** a push source's addresses, the challenges, the names of a DHCP server and the blocklists' copies. Each is written again within its lifetime.

The packages keep what their tests hold: the exit code 78 for a configuration that can't be used, the capabilities, and that an upgrade keeps the configuration. The migration page says that the configuration must be rewritten before the upgrade, and `ipv6ddns --check` reads one and tells its errors without starting.

## Testing

- **The tests are written for this design**, not translated. A test says what the part must do, in the part's own terms.
- **REVIEW.md is read for each part, as a list of lessons.** An entry about a problem any design has gets a test here. An entry about how the Go is built, as most of those about a mutex, is passed over.
- **Each crate has its tests**, on paused time.
- **The providers** are tested against a fake of each API, and live against the real servers, in the containers of `tools/live-providers.sh`. What the Go's fakes learned of each API, as an answer that pages or a record that is disabled, is in the Rust fakes too.
- **Every parser of what comes from the network or from a file has a fuzz target**, run each night.
- **The live tests** run in a Rust harness of network namespaces. They need Linux and root, and run with `cargo test --features live`. The scripts in Python that play the other side, as Home Assistant's client, are used as they are.
- **CI** checks the formatting, runs clippy with warnings as errors, runs the tests on Linux, macOS and Windows, and from phase 2 on FreeBSD too. It checks licenses and advisories with cargo-deny, and from phase 2 builds every target of the release.

## While Go goes on

Go changes while the rewrite goes on. `dev` is merged into `rust` often, so the Go in the tree is the one released. A fix in Go is a lesson with its entry in REVIEW.md: it is read against the part already written here, which may not have the problem at all.

## The phases

Each phase starts with the design of its part, shown for review, and ends with its tests passing, committed on `rust`. The lists below are what the Go does today, as the scope: what each becomes is the phase's design.

0. **The skeleton.** The workspace, the toolchain, the lints, CI.
1. **The host table.** The `ipv6disc` crate's host table: the events, the snapshots, the timer queue, the records, the names, the moves, and what is held of an address until its MAC is known. 
2. **Discovery on Linux, the least of it.** The netlink subscription, this machine's own addresses, NDP and ICMPv6 ping. The harness of the live tests. The job that builds every target, and how each is linked.
3. **The first slice.** The YAML check above, the loader and its errors, the types of a name, a MAC, a prefix, a duration and a secret; the filters, the templates, the desired records and the reconciler; the listeners' part, with `/status.json`; the flags, the log, the exit codes and the stop. Two providers, Technitium and Cloudflare, and a fake one that learns its zone late, as Route 53 does, to prove point 7. The first binary that keeps a name up to date.
4. **The rest of discovery.** IPv4 by ARP; the names, by mDNS, LLMNR, NetBIOS, DHCP, LLDP, SSDP, WSD and reverse DNS; solicitation; macOS, the BSDs and Windows; the plugins: the kernel's tables over SSH, MikroTik and UniFi.
5. **The providers and the sources.** The other providers, with SSH and the RouterOS API; TXT records; and the sources: static, dns, http, command, push with its file, and Home Assistant's entities.
6. **The resolver.** Zones, records, forwarding, the cache, reverse names; the blocklists, with their download and their copies; the encrypted listeners and upstreams, with certificates from files and the sharing of a socket by the client's name; DDR; and dynamic updates with TSIG, with their three permissions: challenges, names and addresses.
7. **ACME and the report.** ACME, the web report, `/healthz`, metrics, and the terminal view.
8. **Home Assistant.** The device, its mDNS announcement, and the app.
9. **The release and the cutover.** goreleaser's Rust builder, for the archives, the packages and the images, the app's among them; the Nix flake, with its hash kept by CI; the Homebrew formula, in the tap's repository; `tools/package-test.sh` and `tools/live-providers.sh` running the Rust; the documentation and the migration page. Then the release that replaces the Go.

The first slice comes before the rest on purpose. It runs the design end to end along one path, while changing that design is still cheap.

The order has two constraints. The resolver serves before ACME and the blocklists run, as the system's resolver may be ipv6ddns itself. And the challenges' permission of phase 6 needs the TXT records of phase 5.

## Open questions

- **Whether a reconciler keeps what it applied across a restart.** Go doesn't: a template's name whose host left while ipv6ddns was stopped keeps its records at the provider for good. A file of the names applied, for each credential, would remove them at the next start. Settled in phase 3.
- **The log's format.** JSON lines, as now, or text for a terminal and JSON otherwise. Settled in phase 3.
