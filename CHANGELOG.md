# Changelog

What changed in each release of ipv6ddns. Releases up to v0.31.2 are described in their
[GitHub releases](https://github.com/miguelangel-nubla/ipv6ddns/releases); those from 0.32.0 to 0.35.0 are withdrawn. The
[migration page](https://ipv6ddns.com/migration/) says what changed from 0.31 on.

## [0.38.0](https://github.com/miguelangel-nubla/ipv6ddns/releases/tag/v0.38.0)

### Features

- **certificates:** A name of another domain, by a challenge at an alias (#80) ([20855b3](https://github.com/miguelangel-nubla/ipv6ddns/commit/20855b3f40e5b01fcab8fa796a6d9855af0fffda))
- **report:** What is wrong first, by severity, and in Home Assistant (#88) ([63b7619](https://github.com/miguelangel-nubla/ipv6ddns/commit/63b7619bd5f1f6855ff824321be73bc291d06eeb))

### Fixes

- **plugins:** Keep the router's connection between readings (#78) ([2df8de2](https://github.com/miguelangel-nubla/ipv6ddns/commit/2df8de26c08c05e4340b7b02818485d3ba801c98))
- **certificates:** A name of another domain covers a server_name (#81) ([a92423b](https://github.com/miguelangel-nubla/ipv6ddns/commit/a92423b3eeb13a2aa6a87976d8d79867021b4a8c))

### Dependencies

- **deps:** Bump the cargo group across 1 directory with 9 updates (#87) ([2edcb20](https://github.com/miguelangel-nubla/ipv6ddns/commit/2edcb200463a75df1f867793fc45fb25df68dfed))

## [0.37.3](https://github.com/miguelangel-nubla/ipv6ddns/releases/tag/v0.37.3)

### Fixes

- **web:** Scroll the report with the window (#75) ([c7901e9](https://github.com/miguelangel-nubla/ipv6ddns/commit/c7901e97f75e1e3f43ba4649da6db89026d18248))
- Host names with marks, --explain's TXT, and the release's re-runs (#77) ([8944006](https://github.com/miguelangel-nubla/ipv6ddns/commit/894400620e7ba15fb395c3726dd095c3a70a9989))

## [0.37.2](https://github.com/miguelangel-nubla/ipv6ddns/releases/tag/v0.37.2) - 2026-12-18

The same program as 0.37.1 and 0.37.0. It replaces every release from 0.32.0 to 0.37.1, which are withdrawn. What changed since 0.35 is under 0.36.0 and 0.37.0 in [CHANGELOG.md](https://github.com/miguelangel-nubla/ipv6ddns/blob/main/CHANGELOG.md), with one breaking change: how the host names that a name takes are chosen.

## 0.37.0 - 2026-12-17

### Features

- **Breaking:** Choose the host names a name takes, and answer one reverse name (#70) ([9c7ab61](https://github.com/miguelangel-nubla/ipv6ddns/commit/9c7ab6118122fdc8ab504d40fd053258bc216373))

### Fixes

- Count the zones the resolvers answer in --check (#64) ([a862d54](https://github.com/miguelangel-nubla/ipv6ddns/commit/a862d547c66acf9af5783fa34507eaf91416c100))

### Dependencies

- **deps:** Bump indexmap from 2.14.2 to 2.15.0 in the cargo group (#68) ([2c5ec58](https://github.com/miguelangel-nubla/ipv6ddns/commit/2c5ec58f843ead5b61a6ced3218f18eda9aaf499))

## 0.36.0 - 2026-12-15

### Features

- **config:** Name and select hosts by their services and TXT records (#60) ([62bcd2e](https://github.com/miguelangel-nubla/ipv6ddns/commit/62bcd2eef20049c601e4abc5de55028c7846d84e))

### Fixes

- **plugins:** Expect the colon in the SSH connection error ([a12bf94](https://github.com/miguelangel-nubla/ipv6ddns/commit/a12bf943ff0ef3032b39bc182aa994059e34f992))
- **discovery:** Turn the names devices claim into labels, not drop them (#48) ([5eda627](https://github.com/miguelangel-nubla/ipv6ddns/commit/5eda6278f727f5210b491d181191b52e6aff44b4))

### Packaging

- **nix:** Read the crates from Cargo.lock, no hash to keep ([3bfb2f2](https://github.com/miguelangel-nubla/ipv6ddns/commit/3bfb2f241e93da3f000642df19cb5d7b8d3c752e))

### Dependencies

- **deps:** Bump the aws group across 1 directory with 2 updates (#43) ([04f72dc](https://github.com/miguelangel-nubla/ipv6ddns/commit/04f72dc1eb789b7804d0b0107e5eb067e24331ce))
- **deps:** Bump russh to 0.66.1, jsonschema to 0.65.0, rcgen to 0.14.12 (#50) ([088dfaf](https://github.com/miguelangel-nubla/ipv6ddns/commit/088dfaf628859141b11b46341c4836abe593e3b0))
- **deps:** Bump rustls to 0.23.49 and instant-acme to 0.8.6 (#49) ([9eb1e6c](https://github.com/miguelangel-nubla/ipv6ddns/commit/9eb1e6c6e0b329db30279e4523fa288b51ce8e30))
- **deps:** Bump if-addrs from 0.15.0 to 0.16.0 (#55) ([6ba7097](https://github.com/miguelangel-nubla/ipv6ddns/commit/6ba7097139bc17cd7e6f384e31ad9247f8f7e0fd))
- **deps:** Bump the cargo group across 1 directory with 4 updates (#58) ([be9bbb1](https://github.com/miguelangel-nubla/ipv6ddns/commit/be9bbb123f557fcafc3180a47596a1c3475bf2d7))
- **deps:** Bump serde-saphyr from 2.2.0 to 3.0.0 (#56) ([9a9c9e5](https://github.com/miguelangel-nubla/ipv6ddns/commit/9a9c9e5a2d4d2c9f8599b825e0b27ec8ad4c1c53))
