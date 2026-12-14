# The Rust rewrite

ipv6ddns, rewritten in Rust as one Cargo workspace, with the discovery that ipv6disc does today inside it. The work is on the `rust` branch. The Go code stays in the tree until the cutover, to read, and Go keeps releasing from `dev` and `main` meanwhile.

## Decided

- **One program.** ipv6disc is not needed any more: not as a command, not as a library, not as a repository. Discovery is a part of ipv6ddns, and ipv6ddns with no tasks does what the ipv6disc command does: it discovers, and its report and `--live` show the hosts. At the cutover the ipv6disc command, its packages and its image are retired, and its repository is archived.
- **A clean break.** The configuration, the flags, `/status.json` and `/metrics` may change where a better shape is possible. A migration page tells users what to change.
- **The targets with a prebuilt Rust standard library only.** Against the Go release, that loses every MIPS, s390x, OpenBSD, and the BSDs on ARM: s390x has none with musl, and the Linux binaries are static; FreeBSD and NetBSD have a prebuilt standard library on x86 alone. ARMv5, v6 and v7 stay.
- **Nothing applied is kept across a restart.** A reconciler starts clean: a template's name whose host left while ipv6ddns was stopped keeps its records at the provider.
- **The log is text on a terminal and JSON otherwise**, unless `log.format` says which.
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
8. **A reconciler for each credential.** It is one task, and it keeps nothing of what it wrote: a pass of a name is one call of the provider with what the name should have, which reads what is there and changes what differs. A pass is made when what a name should have changes, after the credential's debounce; when the retry of one that failed comes, which starts again from what the server has; and when an update is asked for. A failure goes up to that retry, and a request's own retries are the provider's, below. One task means one call at a time at a credential, by ownership, where Go has a mutex for each name and each endpoint. A name that left the desired records is kept until a pass made it empty, and then forgotten.
9. **The provider's contract stays.** A provider makes a name's records exactly the set given, from what the server has now, and returns once the server answers with it. It reads back what it changed, and records other than the set are an error, as of a write that failed: a server that answers a change as made and doesn't make it shows up, and the retry runs the pass again. It finishes an update that failed halfway. It keeps no lookup of the server's, as a zone's identifier: each pass asks it again. The reconciler decides when to call, never what the server is believed to have.
10. **One shape for every record.** A provider applies record sets: A and AAAA for the names, TXT for the challenges. Writing TXT is a capability a provider declares, not a second interface.
11. **The built-in resolver reads the desired records itself.** Its zones are a view of the same snapshot, with no reconciler, no debounce and no retry between: nothing can fail there.

Three lessons of the Go, each held by a test: nothing is removed for a name that never had an address; "update now" goes past the retry; a change during an update that fails waits for the retry. And two of the rewrite's first reconciler, which kept what it last wrote: a name that went back to that after a failure lost its retry, with the zone half written; and a name whose first update failed was forgotten when its host left, with what that update may have written still there.

### The configuration

12. **The types are the schema.** The configuration is Rust types: serde reads them, and schemars makes the JSON schema from them. The reference pages are generated from the same types and their doc comments. No hand-written `schema.json` sits beside the code, and no test has to hold the two together.
13. **Each crate owns the types of its part.** The discovery's are in `discovery`, each provider's settings beside the provider, the resolver's in `resolver`. A credential is an enum by its `provider`, so a setting of the wrong provider doesn't compile into a value. The `config` crate composes them, and loads.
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
  discovery/      the host table, the protocols, the sockets of each system
  plugins/        what asks a router for its neighbors and its leases, and tells the discovery:
                  apart from it, so that the discovery needs no TLS and compiles for every target
  routers/        the clients of the routers that a plugin and a provider both speak with:
                  the RouterOS API, UniFi's API, SSH with its pinned host key
  config/         the configuration: loading, secrets, the checks across keys, the schema
  providers/      the DNS providers: the trait, and a module for each provider
  sources/        the addresses that are not found on the network: asked of a service, sent,
                  or written
  resolver/       the DNS server: zones, forwarding, the cache, blocking, DDR, updates
  esphome/        the Home Assistant device: ESPHome's native API, over Noise
  ipv6ddns/       the command: the desired records, the reconcilers, the sources, the listeners,
                  the certificates, the report, metrics, the terminal view
  xtask/          what `cargo xtask` runs: the schema, the reference pages, the manual page,
                  the report's pictures
```

A crate is added in the phase that gives it code, not before. More may be split off when a part earns it, as `acme`.

The crates are named by what they do, without the product's name: they are parts of the command, not products of their own. None is published and none has an API to keep, so a boundary between two of them moves whenever the design is better for it.

What `go test -update` regenerates today, `cargo xtask` does: CI fails when a generated file is out of date.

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
| MikroTik's RouterOS API | ours: the protocol is words with their lengths, and the TLS with a pinned certificate is the one the other routers use |
| YAML | serde-saphyr, if it holds up in phase 3: see below |
| The JSON schema | schemars |
| The flags, the manual page | clap, clap_mangen |
| ACME | instant-acme, rcgen |
| Noise, protobuf | snow, prost |
| ARP, ICMPv6 with neighbor discovery, and the IP and UDP headers of what is heard | etherparse: it reads and writes them, and nothing else. smoltcp was tried first, and can't be had for its parsing alone: it builds its whole network stack |
| DNS messages: mDNS, LLMNR, reverse DNS | hickory-proto, as the resolver's. What the discovery takes of a message, and how many records, stays ours |
| DHCP, LLDP and NetBIOS messages | ours. dhcproto was tried: it loses the name a host sends as text in its option for the name in full, as Windows does, and panics in a debug build on that option cut short. NetBIOS has the header of DNS and is not DNS. No well-used crate reads LLDP |
| mDNS as a protocol, for the names | ours, over those messages: a library of mDNS doesn't tell who sent a record nor by which interface, which is how a name is given to its host |
| mDNS, for Home Assistant's announcement | ours, over hickory-proto's messages |
| Linux's links, addresses and neighbor table | rtnetlink |
| Raw sockets, packet sockets, the packet filter of macOS | socket2, nix, libc. pnet's datalink was weighed and left: it blocks, with a thread for each interface and protocol, and sets no filter in the kernel on Linux, so every IP packet of the machine would be copied to hear DHCP |
| Processes, file locks | std, rustix |
| The terminal view | crossterm |
| The log | tracing |
| Metrics | ours: the text format is a line a value, every value is read from the state when it is asked for, and the Go writes it itself too. prometheus-client keeps counts of its own, which there are none of |
| Route 53 | aws-sigv4, AWS's own, over reqwest, and quick-xml for its bodies. The provider takes static keys alone, so the SDK and its credential chain aren't needed |
| The documents of SSDP and WS-Discovery, and Route 53's bodies | quick-xml |
| Asking a device for its document | hyper's client, as the web server is hyper's |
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

Packet sockets, for ARP and for hearing DHCP and LLDP, are Linux's. macOS has a packet filter for root, which ARP and what is heard of DHCP and LLDP use there. macOS and the BSDs have ICMPv6, the UDP protocols and their neighbor table. macOS gives anyone a socket that sends pings and hears every ICMPv6 message, so the discovery runs there without root. Windows and Solaris find less. Each system's sockets are in `discovery::sys`, the only module where `unsafe` is allowed.

A control message of each packet tells the interface it came by and its hop limit, which tokio's sockets don't give: `sys` reads them with `recvmsg`, on a socket tokio watches. The neighbor table of macOS is read from what its `arp` and `ndp` print: the call that gave it to any program gives an empty one now, and the parsers are those of the FreeBSD plugin.

The release targets:

- **Linux, static, with musl:** x86_64, i686, aarch64, ARMv5, ARMv6, ARMv7, riscv64, ppc64, ppc64le, loongarch64.
- **macOS:** aarch64, x86_64.
- **Windows:** x86_64, i686, aarch64, of the GNU ABI, which zig links.
- **FreeBSD:** x86_64, i686. **NetBSD:** x86_64.

Solaris was one, and is dropped: cross's image of it has the system library of Solaris 10, and Rust's `libc` crate links what Solaris 11's has, so it compiles and doesn't link.

A CI job, `targets`, lints the discovery for every target, and builds the program whole for each: ring needs a C compiler for each target, and cargo-zigbuild gives one, with its linker, for every target from one Linux machine, macOS's and Windows' too. That was tried in phase 9, in its image, and is how the release builds them.

## The upgrade

Nothing of an installed version is read: not its configuration, and not the files of its state folder. The migration page says so, and what follows from it:

- **The configuration is written again**, before the upgrade. `ipv6ddns --check` reads one and tells its errors without starting, so it can be tried while the old version runs.
- **Home Assistant sees a new device.** The old one, and its entities, are removed there by hand.
- **Every ACME certificate is asked again**, with a new account.
- **The rest fills again by itself:** a push source's addresses, the challenges, the names of a DHCP server and the blocklists' copies.

The packages keep what their tests hold: the exit code 78 for a configuration that can't be used, the capabilities, and that a package's upgrade leaves the configuration file alone.

## The configuration, as it is so far

This is the shape the first slice was built with. It is for review: the types that read it are in `crates/config`, and changing a key's name or place is a small change there.

```yaml
log:
  level: info                # debug, info, warn, error
  format: auto               # text on a terminal, JSON otherwise
discovery:
  interfaces:                # all of them, without it
    - eth0
  lifetime: 1h
  ipv4: true                 # the IPv4 addresses too, by ARP: not without it
  name_servers:              # asked for the name of an address: none, without it
    - 192.168.1.1
plugins:                     # what asks a router for the hosts it knows
  router:
    type: linux              # or freebsd: read by a command over SSH. mikrotik and unifi
                             # are read by their APIs, each with its own keys
    address: 192.168.1.1
    username: root
    password: ${ROUTER_PASSWORD}
    host_key: SHA256:...     # the router's key: without it, any host is believed
    every: 1m
sources:                     # addresses that are not found on the network
  wan:
    type: dns                # or http, static, push: each with its own keys
    family:                  # IPv4 alone, without it
      - 4
    every: 5m                # was interval: what it told stays while it fails, however long
  router:
    type: push               # what a router sends to /nic/update of web.listen, as to a
    password: ${PUSH}        # DynDNS service: its hostname is the source's name
zones:                       # was credentials: a zone at a provider, with the access to it
  lan:
    provider: technitium     # the provider's settings beside it, with no settings: under it
    url: http://192.168.1.2:5380
    token: ${TECHNITIUM_TOKEN}
    zone: lan.example.com
    ttl: 5m
    debounce: 10s
    retry: 1m
tasks:
  nas:
    sources:                 # their addresses too, for the names written as they are
      - wan
    hosts:                   # was filter
      - mac: 00:11:22:33:44:55
        address:             # was ip
          type:
            - global
          prefix: 2000::/3
    names:                   # was endpoints
      lan:
        - nas
        - "*.nas"
        - "{hostname}"
listeners:                   # where the servers listen, by a name of your choice
  lan:
    listen:
      - dns://192.168.1.0/24 # each of the machine's addresses in the network, port 53
      - http://8053          # a port alone: every address of the machine
resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1
web:
  listeners:                 # was web.listen
    - lan
state_dir: /var/lib/ipv6ddns # where what a push source was sent is kept: the
                             # configuration's folder, without it
```

What differs from the Go's, and why:

- **`zones`, not `credentials`.** The Go calls one thing a credential, an endpoint and a zone. It is a zone at a provider.
- **A provider's settings are the zone's own keys.** The provider tells which keys there are, and a key of another provider is an error at its place.
- **`hosts`, `address` and `names`** say what each is: which hosts, which of their addresses, and the names that get them.
- **`mac` is a list of MACs, each with a mask or without**, in place of `mac.address` and `mac.mask`.
- **A name with a dot at its end is in full**, and must be of the zone. `@` is the zone itself, in place of the empty name.
- **A link-local address is in no record unless a filter asks for it** with `link_local` among its `type`. The discovery always has them now.
- **The web server names listeners**, as a resolver does: one part opens every socket.

Not there yet, each with its phase: `discovery` has no names' protocols and no plugins until the rest of phase 4. A push source takes a router's updates at the web server; a key's dynamic updates come with the resolver, in phase 6, and until then its `password` is not optional. A push source's file is always `push-<name>.json` in `state_dir`: there is no `state_file`. The `homeassistant` source comes with Home Assistant's connection, in phase 8. An international zone's name at Cloudflare must be written in its ASCII form.

## Phase 6, the resolver: its design, for review

What the resolver does is what the Go's does: `docs/resolver.md` is the scope, and its order of a query's steps is kept. What follows is how the rewrite writes it down and builds it.

### The configuration

```yaml
listeners:                   # where servers listen: opened by one part, before anything starts
  lan:
    listen:
      - dns://192.168.1.0/24 # a network, an address, a host name or a port alone
      - tls://192.168.1.0/24
      - https://192.168.1.0/24
      - quic://192.168.1.0/24
      - http://8053
    tls: home                # of certificates: with an encrypted entry, and only then
    server_name: dns.lan.example.com
    allow:
      - 192.168.1.0/24
certificates:
  home:
    certificate: fullchain.pem
    key: privkey.pem         # acme comes in phase 7
resolvers:
  lan:
    listeners:
      - lan
    allow:
      - 192.168.1.0/24
    upstream:
      - https://dns.quad9.net/dns-query
      - 192.168.1.1
    bootstrap:
      - 9.9.9.9
    cache:
      size: 10000
    records:
      - www.example.com. CNAME nas.lan.example.com.
    forward:
      - domain: 3.2.10.in-addr.arpa
        upstream:
          - 10.2.3.204
    private_reverse: answer  # or forward: was forward_unknown_private_reverse_queries
    block:
      lists:
        - pro
      allow:
        - school.example.com
      answer: nxdomain       # or null
      ttl: 1m
    updates:
      allow:
        - 192.168.1.0/24
      keys:
        nas:
          secret: ${file:tsig_nas}
          permissions:
            - challenges:
                zone: public # was credential
                names:
                  - nas.lan
blocklists:
  pro:
    url: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt
    every: 24h               # was interval
zones:
  home:
    provider: resolver
    resolvers:               # one key, a list: was resolver or resolvers. All of them, without it
      - lan
    zone: lan.example.com
    ttl: 1m
    records:
      - printer A 192.168.1.20
web:
  listeners:                 # was web.listen, of phase 3: the web server is on listeners too
    - lan
```

What differs from the Go's, beside the names already changed:

- **`web.listeners` replaces `web.listen`.** One part opens every socket, so the web server names listeners as a resolver does. There is one web server: the Go's `webservers`, a map, had one entry in every configuration seen.
- **A zone's `resolvers` is one key**, a list. Without it, every resolver answers the zone: with one resolver that is the Go's default, and with several it is said in the log at the start.
- **`private_reverse: forward`** in place of a long boolean.
- **A permission of `challenges` names a `zone`**, as everything else does.
- **No debounce and no retry on a resolver's zone**: they are refused there as keys that mean nothing, and not zero by default.

### How it is built

- **`resolver` is a crate without sockets.** Its heart is one function: a query, who asks, and a view of what the resolver knows, to an answer or to "ask upstream this". The view is made from the desired records, the written records and the blocklists, and swapped whole when one changes: a query reads one view from start to end. Every step of "how a query is answered" is tested there, with no socket.
- **The zones are a view of the desired records** (point 11): the same `Desired` the reconcilers read, with each address's expiry, so an answer's TTL never outlasts its address. Nothing is written, so nothing fails.
- **`listeners` is the part that opens sockets** (point 19), in `ipv6ddns`: it resolves every entry to the machine's addresses, refuses two servers on one address and port however written, binds all of them before anything starts, and hands each datagram or connection to its server. Encrypted entries of several listeners share a socket by the name of the TLS handshake.
- **The transports are thin**: UDP and TCP by tokio; TLS by tokio-rustls; HTTPS by hyper, with `/dns-query` beside the web server's paths; QUIC by quinn. Each turns bytes into a message, calls the crate, and writes the answer with its own limits: the size of UDP, the padding of the encrypted ones.
- **Forwarding is ours**, over hickory-proto's messages: in order, two seconds each, the first answer relayed whatever its code, EDNS of the resolver's own. Plain upstreams by UDP with TCP when truncated, `tls://` over kept connections, `https://` by reqwest. hickory's own client streams are tried first for the encrypted ones, and kept if they give the answer as it came.
- **The cache** is a map with an order of use, keyed by name, type, class and the DO, CD and RD bits.
- **A blocklist** is held once, as sorted names in one buffer, and shared by the resolvers that name it. Its copy is in `state_dir`.
- **An update is checked in the crate and applied outside it**: the crate verifies the TSIG, finds the permission that holds all of the update, and returns what to change; `ipv6ddns` changes it, as a set of TXT records for a zone's reconciler, the addresses of a push source, or the names of hosts for the discovery. This is where the TXT records go through the reconcilers.

### The order of the work

Each step ends with its tests, and with a live test where it listens: a container with `dig`, `kdig` and `nsupdate` against the program, as `tools/live-test-rust.sh` does for the discovery.

1. **The crate's core and plain DNS.** The view, the zones and their records, wildcards, CNAMEs, no data and its SOA, reverse names and the private networks; `listeners` with `dns://` and `http://`, and the web server moved onto them; `allow`; forwarding over plain DNS with `bootstrap`; the cache.
2. **`forward` and blocking**, with the lists' downloads and copies.
3. **The encrypted side**: certificates from files, read again when they change; `tls://`, `https://` and `quic://` for the clients, with the sharing of a socket by name; `tls://` and `https://` upstreams; DDR.
4. **Dynamic updates**: TSIG, the three permissions, the signed SOA queries, and the TXT records through the reconcilers.

## Phase 7, ACME and the report: its design, for review

The scope is the Go's: a certificate from Let's Encrypt by the DNS challenge, the report as a page and as text, `/healthz`, `/metrics`, and the report in the terminal with `--live`.

### The configuration

```yaml
certificates:
  home:
    acme:
      names:
        - dns.lan            # relative to the zone, as a task's names; a wildcard is one too
      zone: public           # was credential: a zone of a provider that writes TXT records
      email: me@example.com  # optional
      directory: https://acme-v02.api.letsencrypt.org/directory   # Let's Encrypt's, without it
    certificate: tls/home/fullchain.pem   # where it is written: these, in state_dir, without them
    key: tls/home/privkey.pem
```

Nothing else is new: the report, the metrics and the terminal view have no settings. `--live` is a flag, as it is.

### How it is built

- **A certificate may be none yet.** With `acme`, the start doesn't wait for it: the plain entries serve at once, the encrypted ones refuse their connections until it is there, and the report says so. What is got is written to its files, and read from them by the same code that reads a certificate of files: there is one way a certificate comes to be shown.
- **ACME is instant-acme's**, with rcgen for the request. The account's key is kept beside the certificate, `acme-account.key`. A certificate is asked again once two thirds of its life have passed, and an attempt that failed is tried again an hour later.
- **A challenge is written as a key's is**: through the same part that phase 6 made for the updates, which holds the TXT records of each `_acme-challenge` name and writes the set at the zone's provider. A name of a certificate of ipv6ddns's own and a key's permission of the same name are an error when the configuration is read, as in the Go.
- **Before the authority is told to look**, the record is asked of the zone's own name servers, found by the system's resolver, until each answers it: two minutes at the most, and then the authority is told anyway. The resolvers serve before any certificate is asked for, as the system's resolver may be this program.
- **The report is one tree, drawn three ways.** A function makes it from the state: sections, lines, and for each line whether it works, waits or fails. The text of `/status.txt`, the page of `/`, and the terminal view draw that tree, so they can't differ. A browser gets the page and anything else the text, as now.
- **`/status.json` stays its own shape**, made from the same state, and gains what the Go's has and this lacks: the listeners with their sockets, the certificates, the configuration with its secrets hidden, the warnings, and the process.
- **`/healthz` fails with 503 while a resolver has no socket open**, and says which.
- **Metrics are written here**, as the Go writes them: every value is read from the state when it is asked for, so a library that keeps counts has nothing to keep. The names are the Go's, with `zone` where it had `endpoint`, but for the program's own: `go_goroutines` and `go_memstats_heap_inuse_bytes` have no meaning here, and `process_resident_memory_bytes` and `process_open_fds` take their place, on Linux.
- **The terminal view is crossterm's**: the same tree, drawn again when the state changes, with the log kept off the screen as in the Go.

### The order of the work

1. **The report**: the tree, the text and the page, `/status.txt`, what `/status.json` lacks, and `/healthz`.
2. **Metrics.**
3. **ACME**, tested against Pebble, Let's Encrypt's own test server, in a container, with BIND beside it as the zone's provider, by dynamic updates, and as the server Pebble asks: so the whole of it runs with no account anywhere.
4. **The terminal view.**

## Phase 8, Home Assistant: its design, for review

The scope is the Go's: ipv6ddns is a device of Home Assistant's ESPHome integration, found by mDNS, with each name's addresses, last update and problem, the hosts discovered and a button to update now; and a `homeassistant` source reads an entity's state. The app is the same program in Home Assistant's own packaging.

### The configuration

```yaml
listeners:
  lan:
    listen:
      - esphome://192.168.1.0/24   # the device, port 6053: was homeassistant.listen
homeassistant:
  listeners:                 # where Home Assistant connects
    - lan
  name: ipv6ddns             # its name on the network, which each instance needs its own of
  friendly_name: ipv6ddns
  key: ${file:homeassistant.key}   # or key_provisioning: true
  announce: true
sources:
  router-wan:
    type: homeassistant
    entity: sensor.router_wan_ip
    attribute: wan_ip        # optional
```

What differs from the Go's:

- **The device listens on listeners**, as every server does now: `esphome://` is a scheme of an entry, with the port 6053, and `homeassistant.listeners` names them. So `homeassistant.listen` and `homeassistant.port` are gone, and the device follows the machine's addresses as they change: the Go listened on those of the start alone.
- **The state file has no key of its own**: it is `homeassistant.state` in `state_dir`, as a push source's file is there. Two instances in one folder give each its own `state_dir`.
- **An entity is named by its zone and its name as written**, `<zone>_<name>_addresses`, where the Go had the endpoint: the same thing under the rewrite's word. Home Assistant sees a new device after the upgrade in any case, as the migration page says.

### How it is built

- **`esphome` is a crate without knowledge of ipv6ddns**: the frames of ESPHome's native API, plain and over Noise (`Noise_NNpsk0_25519_ChaChaPoly_SHA256`, by snow), its messages (prost, with the messages written as Rust types, so that no build needs `protoc`), and a server that is given the device's entities and tells what a client asks: a button pressed, a state of Home Assistant's, a key to keep.
- **The device's entities are made from the state** the report is made from, and sent again when it changes.
- **Before it has its key**, with `key_provisioning`, a connection sees the entities and can do nothing: its button presses and the states it sends are not taken, and it doesn't count as Home Assistant being connected.
- **The announcement is ours**, over hickory-proto's messages, as the plan has it: `_esphomelib._tcp`, on the interfaces of the addresses it listens on, after a second and a half of looking for another device of its name or its MAC, which stops the announcement and nothing else.
- **A `homeassistant` source is not asked**: it is given its entity's state when Home Assistant sends it, as a push source is given its router's. While Home Assistant is away, or the entity has no value, it waits, and what it had stays. It has no lifetime: Home Assistant sends a state only when it changes, and every state again when it connects, so nothing of it expires by time.
- **The lock of the state file** is the standard library's, which has file locks now.

### The order of the work

1. **The crate**: frames, Noise, messages, and the server, tested against `aioesphomeapi`, the library Home Assistant itself speaks with, in a container.
2. **The device**: its entities, the button, the key and its state file, and the `homeassistant` source.
3. **The announcement**, tested in network namespaces, with the check for another device.
4. **The app's files**, and the whole of it in the Home Assistant VM: found by Home Assistant's own discovery, added, its entities read, and the button pressed.

## Phase 9, the release and the cutover: its design, for review

The scope is what a Go release gives: the archives of every system, the packages of Linux with their services, the images, the app's among them, the Nix flake and its NixOS module, and the Homebrew formula; the documentation; and then the release that replaces the Go.

### How each target is built

Settled before this design, as its first step: **every target is built whole by cargo-zigbuild, from one Linux machine**, in its image, with zig as each one's C compiler and linker. That is 18 targets: the Linux ones of musl (x86_64, i686, aarch64, ARMv5, ARMv6, ARMv7, riscv64, ppc64, ppc64le, loongarch64), macOS (aarch64, x86_64), Windows of the GNU ABI (x86_64, i686, aarch64), FreeBSD (x86_64, i686) and NetBSD (x86_64). CI's job `targets` builds them all.

- **Solaris is dropped**: cross's image of it has the system library of Solaris 10, and Rust's `libc` crate links what Solaris 11's has. It compiles, and doesn't link. The release notes say so.
- **Built is not run**: Linux and macOS are tested on their kernels; Windows and the BSDs are built alone, as the plan has it, with their discovery put off.
- **Two things kept targets from building, now fixed**: counters of 64 bits, which ARMv5 has no atomics for, are portable-atomic's; and the device's announcement, whose sockets are of Linux and macOS, is not made elsewhere, where Home Assistant adds the device by its address.

### What is built, and how

- **The release is made by scripts, without goreleaser**: its builder of prebuilt binaries is of its paid edition, and its free builder of Rust refuses ten of the targets. `tools/build-rust.sh` builds every target by cargo-zigbuild; `tools/release-rust.sh` makes of them the archives, with the Go's names, the packages of Linux by nfpm (`packaging/nfpm.yaml`), in the same formats of each processor as the Go's, `checksums.txt`, and the images by `docker buildx` (`packaging/Dockerfile`, with the Go's tags); and the release job publishes them with `gh release create`, its notes the commits since the tag before, but those of the documentation and the tests.
- **The program starts where the system trusts no certificate**: it says so once in the log, and each request to a server of HTTPS fails, but nothing else does. The package test found it, in a Debian without its certificates, where the program stopped; the packages now depend on `ca-certificates`.
- **A binary that is built and doesn't start fails before a release**: CI runs each Linux one's `--version` under QEMU's emulation of its processor, as the Go's ARMv5 and MIPS ones once stopped on an instruction their processor lacked.
- **The release job doesn't run the tests again**: it checks that CI passed on the commit of the tag. Run again under the release runner's load, a test once failed where CI had passed, and that tag was never released.
- **The version is in the source**: the workspace's version, `0.0.0` now, is set in `Cargo.toml` by the commit that is tagged, so that `--version`, the report, the device and every User-Agent say it, also of a build from the source archive, as Homebrew's. The release job fails when the tag and `Cargo.toml` differ.
- **The packages keep their files**: the systemd unit, the OpenRC script, the scripts of install and removal, `/etc/ipv6ddns/config.yaml` written once and never replaced. That configuration, and the example the archives have, are written again in the rewrite's keys. The manual page is made by `clap_mangen`, of the flags themselves, by `cargo xtask man`.
- **The images are the binary alone**: `FROM scratch`, with the certificates the system trusts, and no shell; the app's image the same with its starting configuration, which `--starter` writes. ipv6ddns starts as root in them and gives root up itself, so they name no `USER`. Their platforms are those that have a static binary.
- **Nix**: `nix/package.nix` builds with `rustPlatform.buildRustPackage`, its `cargoHash` written in the file and kept by CI as the Go's `vendorHash` is: a pull request that changes the lock file fails its check, and the hash it should have is in the failure. The NixOS module and its VM test stay, with the configuration they write in the new keys.
- **Homebrew**: the formula, in the tap's repository, installs the release's archive of macOS, of its processor, and no longer builds from source: building Rust there would need a toolchain of a gigabyte and minutes of compiling. The zig-built macOS binary was run on a Mac, with the system's trust of certificates, before this was decided. The new formula and the tap's `update.sh`, which reads each archive's checksum from the release's `checksums.txt`, are in `packaging/homebrew/` until the cutover, when they go to the tap.
- **`tools/package-test.sh` and `tools/live-providers.sh`** run against the Rust: the first installs the packages in their systems and checks the service starts, discovers and stops; the second is `tools/live-providers-rust.sh`, which takes its place.

### The documentation

- **The reference is made of the code**: `cargo xtask reference` writes `docs/reference/configuration.md` of the configuration's types and their comments, and `providers.md` of each provider's settings, as the Go's are made of its schema. CI fails when they differ from what is committed.
- **The pages are written again** for the new keys and what changed. Each example is read by the program in a test, so that one that doesn't work fails CI.
- **The migration page**: what is written again, key by key, from the Go's configuration; what is not kept, as a push source's addresses and the certificates; and that Home Assistant sees a new device.

### The cutover

The Go is removed on `rust`; `rust` is merged into `dev` and `dev` into `main`; and the tag is pushed. Each of those is pushed only when you say so. Then the app's repository is updated, by hand, as it is for every release.

The version is **0.32.0**, by decision.

### The order of the work

1. **The packages and the images**: the version, the manual page, the packages' configuration, the release's scripts, run with `SNAPSHOT=1` in a container, and `tools/package-test.sh` on what they make.
2. **Nix**: the package, the module and its test.
3. **The documentation**: the reference made of the code, the pages, the migration page.
4. **The cutover**, with your word at each push.

## Testing

- **The tests are written for this design**, not translated. A test says what the part must do, in the part's own terms.
- **REVIEW.md is read for each part, as a list of lessons.** An entry about a problem any design has gets a test here. An entry about how the Go is built, as most of those about a mutex, is passed over.
- **Each crate has its tests**, on paused time.
- **The providers** are tested against a fake of each API, and live against the real servers, in containers: `tools/live-providers-rust.sh`, with the images of `tools/live-providers.sh`. What the Go's fakes learned of each API, as an answer that pages or a record that is disabled, is in the Rust fakes too.
- **Every parser of what comes from the network or from a file has a fuzz target**, run each night.
- **The live tests** run in a Rust harness of network namespaces. They need Linux and root, and run with `cargo test --features live`. The scripts in Python that play the other side, as Home Assistant's client, are used as they are.
- **CI** checks the formatting, runs clippy with warnings as errors, runs the tests on Linux, macOS and Windows, and from phase 2 on FreeBSD too. It checks licenses and advisories with cargo-deny, and from phase 2 compiles every target of the release and runs the live tests.

## While Go goes on

Go changes while the rewrite goes on. `dev` is merged into `rust` often, so the Go in the tree is the one released. A fix in Go is a lesson with its entry in REVIEW.md: it is read against the part already written here, which may not have the problem at all.

## The phases

Each phase starts with the design of its part, shown for review, and ends with its tests passing, committed on `rust`. The lists below are what the Go does today, as the scope: what each becomes is the phase's design.

0. **The skeleton.** The workspace, the toolchain, the lints, CI.
1. **The host table.** The `discovery` crate's host table: the events, the snapshots, the timer queue, the records, the names, the moves, and what is held of an address until its MAC is known. 
2. **Discovery on Linux, the least of it.** The netlink subscription, this machine's own addresses and the kernel's neighbors, NDP and ICMPv6 ping. The live tests, in network namespaces: `tools/live-test-rust.sh`. The job that compiles every target.
3. **The first slice.** The YAML check above, the loader and its errors, the types of a name, a MAC, a prefix, a duration and a secret; the filters, the templates, the desired records and the reconciler; the listeners' part, with `/status.json`; the flags, the log, the exit codes and the stop. Two providers, Technitium and Cloudflare, and a fake one that learns its zone late, as Route 53 does, to prove point 7. The first binary that keeps a name up to date.
4. **The rest of discovery.** IPv4 by ARP; the names, by mDNS, LLMNR, NetBIOS, DHCP, LLDP, SSDP, WSD and reverse DNS; solicitation; macOS, the BSDs and Windows; the plugins: the kernel's tables over SSH, MikroTik and UniFi.
5. **The providers and the sources.** The other providers, with SSH and the RouterOS API; TXT records; and the sources: static, dns, http, command, push with its file, and Home Assistant's entities.
6. **The resolver.** Zones, records, forwarding, the cache, reverse names; the blocklists, with their download and their copies; the encrypted listeners and upstreams, with certificates from files and the sharing of a socket by the client's name; DDR; and dynamic updates with TSIG, with their three permissions: challenges, names and addresses.
7. **ACME and the report.** ACME, the web report, `/healthz`, metrics, and the terminal view.
8. **Home Assistant.** The device, its mDNS announcement, and the app.
9. **The release and the cutover.** The release's own scripts, with cargo-zigbuild and nfpm, for the archives, the packages and the images, the app's among them; the Nix flake, with its hash kept by CI; the Homebrew formula, in the tap's repository; `tools/package-test.sh` and `tools/live-providers.sh` running the Rust; the documentation and the migration page. Then the release that replaces the Go.

**Where it is.** Phases 0 to 4 are done, on Linux and on macOS. The discovery finds the hosts over IPv6 and, when asked, over IPv4; it asks them their names by mDNS, reverse DNS, NetBIOS and LLMNR, hears those they tell a DHCP server and the link, and asks the devices of SSDP and WS-Discovery for the document that names them. The plugins read a Linux and a FreeBSD router over SSH, a MikroTik one and a UniFi controller by their APIs. Each part has a live test against a real kernel or a real server, but for MikroTik, which is tested against a fake of its API: `tools/live-test-rust.sh` for Linux, `tools/live-test-macos.sh` for macOS, which needs root, and `tools/live-plugins-rust.sh` and `tools/live-providers-rust.sh` for the servers.

**Phase 5.** Every provider but the built-in resolver, which is phase 6. Eight are tested against their real servers (`tools/live-providers-rust.sh`): Technitium, AdGuard Home, Pi-hole, Gravity, dynamic updates (RFC 2136, at BIND), OpenWrt, and with `ROUTEROS=1` MikroTik, by asking each server's own DNS what it answers after an update; and with `UNIFI=1` UniFi, whose records are read back by its API. Cloudflare, deSEC, DigitalOcean, Duck DNS, Gandi, Hetzner, OVH, Porkbun, Route 53, OPNsense and pfSense are tested against a fake of each API alone, as each needs an account or has no container. The Windows provider's scripts and what it reads of their output are tested, and it was never run against a Windows server. The sources `static`, `dns`, `http` and `command` are there, in a crate of their own: the last three were run against the real services and a real program, beside their tests. A source's addresses go to the names its tasks write as they are, and to no template. The `push` source takes dyndns2 updates at `/nic/update`, keeps them in a file across a restart, and gives the prefix of the router's LAN to the filters with `address.prefix_source`: it was run with curl against the program, beside its tests. Phase 5 ends here. Two parts of it wait for what they need: the TXT records through the reconcilers, for what asks for them first, the challenges of phase 6's dynamic updates; and the `homeassistant` source, for Home Assistant's connection, of phase 8.

**Phase 6.** The first of its four steps, plain DNS, is there: the `resolver` crate, with no socket, answers from the zones, the records, the reverse names and the private networks' own zones, and keeps the cache; `ipv6ddns` opens the listeners' sockets, serves UDP and TCP, and asks the upstream servers, with `bootstrap`. A network or a port alone is the machine's addresses there, each with a socket of its own, read again every ten seconds: an answer leaves from the address asked, and an IPv6 prefix that changes is followed. The live test asks the resolver with `dig` from the other namespace, on a real kernel. Not done of the step: `/healthz` failing while a resolver doesn't serve, which can't happen yet, as a socket that can't be opened stops the start. The second step is there too: a domain of `forward` is asked of its own servers alone, the deepest that holds a name; and a resolver's `block` answers the names of its lists as blocked, with their copies in `state_dir`, downloaded again every `every` with what their server said of them, and never taken when what comes is no list. Both were run with `dig` against the program, with a list served over HTTP and a restart without its server. The third step, the encrypted side, is there: certificates of files, read again when a renewal writes them; `tls://`, `https://` and `quic://` for the clients, with DNS over HTTPS beside the web server on one port, and the entries of several listeners on one address and port told apart by the name a client asks; `tls://` and `https://` upstreams, checked as the system trusts certificates; and DDR. It was asked with `kdig` over the three transports, with the certificate checked, and forwarded through real servers over TLS and over HTTPS, which found that a server may take HTTP/2 alone. The fourth step, the dynamic updates, is there too: a message is believed by its key, its signature and its time; an update is of one permission of its key, whole; a challenge is written at its zone's provider before it is answered, the addresses of a name go to a push source, which needs no password then, and the names of a DHCP server's clients go to the hosts of their addresses. `nsupdate` found its zone by the signed questions and updated over UDP and over TCP. So phase 6 is done, but for what follows. Of the updates: what a key changed is in memory alone, so after a restart a client sends it again, as the plan has it; and a name a DHCP server takes back stays until it expires, as the table has no event that takes a name away. Of the third step, a certificate with `acme`, which is phase 7, and the answers padded for the clients, which the Go does not do either.

**Phase 7.** The report is one tree, drawn as text at `/status.txt` and as a page at `/`; `/healthz` fails while a resolver has no socket open; `/metrics` has the Go's names. A certificate is got by ACME, with instant-acme: tested against Pebble, Let's Encrypt's own test server, with BIND as the zone's provider (`tools/live-acme-rust.sh`), for a name and its wildcard. `acme.root` is new: the certificate that signs the directory's own, of an authority of one's own, which is also how the test believes Pebble. The terminal view, `--live`, draws the same tree with crossterm, and was run in a real terminal. The report has a `Config:` section, of what each task takes and names and what each zone is, with nothing that is a secret; and `/metrics` the program's own memory and open files, on Linux. `/status.json` has the warnings and the last events; the configuration is in the report's text alone, and the process in `/metrics`.

**Phase 8.** The `esphome` crate is ESPHome's native API, plain and over Noise: tested against aioesphomeapi, the library Home Assistant speaks with (`tools/live-esphome-rust.sh`), which showed that a device without a key is spoken to over Noise with a key of zeros, and not plainly, when it is given its key. The device is in the program: its identity of its key, or of `homeassistant.state` in `state_dir`, locked while it runs; its entities of the program's state; the button; and the `homeassistant` source, given its entity's state. The same script drives the program with that library: it is given its key, read, told a state that a name of its resolver then answers, and its button pressed. The announcement by mDNS is there: the device's records on the interfaces of the addresses it listens on, the answers to who asks, and the check for another device of its name or MAC, which macOS's own `dns-sd` and another device on a real network showed working. The app's starting configuration is in the rewrite's keys. The whole of it ran in the Home Assistant VM, on its host's network as the app runs: found by Home Assistant's own discovery, added in one step, given its key over a second connection, which showed that the device must let the first, without the key, go; and then its entities read, its button pressed, and an entity's state given to its source. Not done: the app's image, which is phase 9's.

**Phase 9.** Its first three steps are done. The release is made by scripts, without goreleaser: every target built by cargo-zigbuild, the archives with the Go's names, the packages by nfpm, the checksums and the images; the package test passes on every system, and found that the program stopped where the system trusts no certificate, which it now says once and runs. Nix builds the Rust, and its VM test passes. The documentation is in the rewrite's keys: the schema and the reference made of the configuration's types, every example read by the loader in a test, every link checked, the report's pictures drawn from a real run, a migration page and CONTRIBUTING for the Rust. Rewriting the pages found two promises of the Go the Rust had lost, now kept again: a name written in a task wins over a host that says it is called so, and a resolver zone's record over a host's name.

The Go is removed on `rust`, with its workflows: the Rust's CI is `ci.yaml`, run on `main`, `dev`, the pull requests and weekly, with the app's lint and UniFi OS beside it; the tools lost their `-rust` names; Dependabot reads Cargo. The Go's fuzzing and its nightly soak have no Rust counterpart yet. `dev` has the Rust; `Cargo.toml` is at 0.32.0. What the cutover has left: `rust` pushed to `dev`, `dev` merged into `main`, the tag `v0.32.0`, the app's repository updated by hand, and the formula and `update.sh` of `packaging/homebrew/` moved to the tap. The Home Assistant device was run again in the VM before it: a restart of ipv6ddns keeps each zone's device and the entities turned on there.

What 0.32 does otherwise than 0.31, which the migration page tells: a DHCP server's name, kept in a file and gone at once when the server deletes it, as the table's `Event::Unnamed` takes a name away, lasts one lease after the server last sent it, by decision: three times its TTL, as Kea's TTL is a third of the lease, a minute at the least. It is told the discovery once with what is left of it, as the table keeps a name by its address, and again at each update that sends it; Kea needs `ddns-update-on-renew` for that. A key's update of addresses works on what the push source has, whoever sent it, as 0.31's did: what the update doesn't name stays. The copies of the blocklists are named after their URL's hash. `private` is IPv4's alone, by decision: IPv6's are `ula`, and both are a filter each. A filter's `seen` and `mask` had become "any one of them", and `{n}` without a number for the first host: each is 0.31's again, by decision, as a change of meaning that a configuration doesn't show gains nothing. Solicitation is back too, of IPv6, as `discovery.solicit.ipv6`, tested on a real kernel with a host whose stable address no traffic shows; IPv4's is not, as the sweep asks every address of a /22 or smaller.

**Put off, by decision:** the discovery on FreeBSD, NetBSD, Windows and Solaris. It runs nothing of its own there yet, and the plugins work: each of the four needs code of its own and a real kernel to test it against, which is a virtual machine for three of them and a runner of CI for Windows. FreeBSD comes first when it is taken up, as it shares most of macOS's.

The first slice comes before the rest on purpose. It runs the design end to end along one path, while changing that design is still cheap.

The order has two constraints. The resolver serves before ACME and the blocklists run, as the system's resolver may be ipv6ddns itself. And the challenges' permission of phase 6 needs the TXT records of phase 5.

## Open questions

- **IPv4 on macOS.** As root it is found by ARP, as on Linux, through the system's packet filter, `/dev/bpf`: tested by `tools/live-test-macos.sh`, and it found the 153 IPv4 addresses of a real network in 14 seconds. Without root there is no way: macOS 27 gives the MACs of the neighbors to root, and to a program signed by a developer Apple knows, and to no other. To a build signed by nobody, `arp -an` prints nothing, and the routing socket answers with this machine's own MAC for every address. So an unsigned ipv6ddns without root has, over IPv4, this machine's own addresses and what a plugin reports, and its log says why. A release signed with a Developer ID would have the system's table without root: whether to sign the releases is a decision of its own.
