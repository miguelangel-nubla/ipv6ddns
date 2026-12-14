# Architecture

How ipv6ddns is built, and why. For how to work on it, see [CONTRIBUTING.md](CONTRIBUTING.md).

## The crates

```
crates/
  values/      shared value types: a full DNS name, a duration, a network, a secret
  discovery/   the host table, the protocols, and each system's sockets
  plugins/     reading routers' neighbor tables and leases, and feeding them to discovery;
               kept apart so discovery needs no TLS and builds for every target
  routers/     clients shared by plugins and providers: the RouterOS API, UniFi's API, SSH
               with a pinned host key
  config/      the configuration: loading, secrets, cross-key checks, the schema
  providers/   the DNS providers: the trait, and one module per provider
  sources/     addresses not found on the network: fetched, pushed, or written
  resolver/    the DNS server's answers: zones, forwarding, the cache, blocking, DDR, updates
  esphome/     the Home Assistant device: ESPHome's native API, over Noise
  ipv6ddns/    the program: desired records, reconcilers, listeners, certificates, the report,
               metrics, the terminal view
  xtask/       `cargo xtask`: the schema, the reference pages, the man page, the report's pictures
```

Crates are named by what they do. None is published, so a boundary between two of them moves whenever the design is better for it. CI fails when a file that `cargo xtask` generates is out of date.

## State

- **One owner per state.** The host table is owned by one task. Protocols and plugins send it what they see as events, and never touch it, so nothing is locked.
- **Readers get immutable snapshots.** After each change the table publishes a snapshot on a `watch` channel, with each address's expiry in it. The resolver, the reconcilers and the report read snapshots.
- **One timer queue.** A single queue in the table's task expires every address and name, and schedules the probes before an expiry.
- **Indexed by what is looked up.** An index from each address to its host means a sighting never scans every host.
- **The system reports changes where it can.** On Linux, one netlink subscription gives links, addresses and neighbors as they change, including whether an address is still tentative. Other systems are polled.

## Records

- **The desired records are a pure function** of the host snapshot, the sources' addresses and the configuration. Filters and templates are part of that function: a template's name is in the result while a host has it, and absent after.
- **A name is always in full.** Names are resolved against their zone before anything uses them, so `nas`, `nas.` and `nas.example.com` are one key by construction. A provider that has to look up its zone, such as Route 53, does so in its reconciler, retrying until it can; starting needs no network.
- **One reconciler per zone,** as one task, so a zone gets one call at a time. A pass gives the provider what a name should have; the provider reads what the server has and changes what differs. A pass runs when the desired records change (after `debounce`), when a failed pass's `retry` comes, and when an update is asked for. The reconciler never decides what the server is believed to have; with `remove_orphans` it only remembers which names it wrote, to clean them up after a restart.
- **The provider contract.** A provider makes a name's records exactly the given set, from what the server has now, then reads them back: anything other than the set is an error, so a server that reports a change it didn't make is caught and retried. It finishes an update that failed halfway, and caches nothing of the server's, such as a zone id.
- **One shape for every record.** Providers apply record sets: A and AAAA for names, TXT for ACME challenges. Writing TXT is a capability a provider declares, not a second interface.
- **The resolver reads the desired records directly.** Its zones are a view of the same snapshot, with no reconciler, debounce or retry: nothing can fail there.

Lessons held by tests: nothing is removed for a name that never had an address; "update now" skips the retry wait; a change during a failing update waits for the retry; a name that returns to its last written state after a failure keeps its retry; and a name whose first update failed is not forgotten when its host leaves.

## Configuration

- **The types are the schema.** serde reads the Rust types, schemars makes the JSON schema from them, and the reference pages come from the same types and their doc comments. There is no hand-written schema to keep in step.
- **Each crate owns its part's types.** Discovery's are in `discovery`, each provider's settings beside the provider. A zone is an enum by its `provider`, so another provider's key can't be built into it. `config` composes them and loads.
- **A value that was read is valid.** A MAC, a prefix, a full name, a duration or a listener address can only be built from valid text. Cross-key checks, such as a task naming a zone that doesn't exist, run once after reading and report every error, not just the first.
- **A secret is a type.** It never prints, in the log or a debug dump. In the report a setting is hidden unless its type says it may be shown, so forgetting to mark one hides it.
- **Errors say where, what, and what to write.** serde's own messages don't, so the loader tracks each value's path and line and words the errors itself (see the writing style in [CONTRIBUTING.md](CONTRIBUTING.md)).
- **The examples are loaded in tests.** Every configuration in the docs is read by the real loader.

## Sockets and time

- **Logic is pure; sockets are at the edges.** Wire formats, the resolver's answers, filters and templates are functions, tested without sockets. System-specific sockets live in `discovery::sys`, the only place `unsafe` is allowed.
- **One part opens the listeners.** It binds every socket in `listeners` before anything starts, accepts, does the TLS handshake, and hands each connection to the resolver or the web server by listener and requested name. The resolver takes queries, not sockets.
- **Time is tokio's.** Logic tests run on paused time, so lifetimes, debounces and retries are tested exactly without waiting; those tests use in-memory transports. Wall-clock dates (certificate expiry, the report's times) come from a clock the tests set.
- **Tasks form a tree.** Each task is started by its parent and ends with its cancellation token. A stop cancels from the root and waits for the leaves; a failed start stops what it started the same way.

## Dependencies

Mostly the usual crates: tokio, hyper, reqwest, rustls, quinn, hickory-proto (DNS messages only), clap, schemars, serde-saphyr, tracing, russh, instant-acme. The choices that aren't obvious:

- **TLS is rustls with ring only.** Dependencies are taken without their aws-lc or OpenSSL defaults, and `deny.toml` refuses `aws-lc-sys` and `openssl-sys`, so a changed default fails CI rather than a cross build.
- **No system library is linked.** Linux binaries are static, with musl. ring compiles its own C, so every target needs a C compiler; cargo-zigbuild provides one, with a linker, for every target from one Linux machine.
- **Written in-house:** the DNS server, forwarding and updates (over hickory-proto's messages); the RouterOS API; DHCP, LLDP and NetBIOS parsing (dhcproto lost Windows' host names and panicked on truncated options; no well-used crate reads LLDP); mDNS as a protocol (libraries don't say who sent a record or on which interface, which is how a name is tied to its host); and the metrics text format (every value is read from state when asked).
- **etherparse** for ARP, ICMPv6 and IP/UDP headers. smoltcp can't be used for parsing alone.
- **Raw sockets** through socket2, nix and libc. pnet's datalink blocks with a thread per interface and sets no kernel filter on Linux.
- **Route 53** through aws-sigv4 and quick-xml, not the SDK: only static keys are supported.

## Release targets

- **Linux, static, musl:** x86_64, i686, aarch64, ARMv5, ARMv6, ARMv7, riscv64, ppc64, ppc64le, loongarch64.
- **macOS:** aarch64, x86_64.
- **Windows (GNU ABI):** x86_64, i686, aarch64.
- **FreeBSD:** x86_64, i686. **NetBSD:** x86_64.

Only targets with a prebuilt Rust standard library are built. That leaves out MIPS, s390x, OpenBSD and the BSDs on ARM. Solaris was dropped: cross's Solaris 10 sysroot doesn't link against what the `libc` crate expects from Solaris 11. The `targets` CI job lints discovery for every target and builds the whole program for each, the same way the release does ([`tools/build.sh`](tools/build.sh)).
