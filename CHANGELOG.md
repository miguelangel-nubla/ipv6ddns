# Changelog

What changed in each release of ipv6ddns. Releases up to v0.35.0 are described in their
[GitHub releases](https://github.com/miguelangel-nubla/ipv6ddns/releases).

## [0.37.1](https://github.com/miguelangel-nubla/ipv6ddns/releases/tag/v0.37.1) - 2026-12-18

The same program as 0.37.0. It replaces 0.36.0 and 0.37.0, whose releases are withdrawn: what they changed is below.

## 0.37.0 - 2026-12-17

### Features

- **Breaking:** Choose the host names a name takes, and answer one reverse name (#70) ([40f6d19](https://github.com/miguelangel-nubla/ipv6ddns/commit/40f6d19001fa62126868130bc483c6a988e298cc))

### Fixes

- Count the zones the resolvers answer in --check (#64) ([d18570d](https://github.com/miguelangel-nubla/ipv6ddns/commit/d18570d47a543b81a1f821c511147e3827453481))

### Dependencies

- **deps:** Bump indexmap from 2.14.2 to 2.15.0 in the cargo group (#68) ([cad9cb1](https://github.com/miguelangel-nubla/ipv6ddns/commit/cad9cb17da9de1064c05cf7125cdd1d1ef79c930))

## 0.36.0 - 2026-12-15

### Features

- **config:** Name and select hosts by their services and TXT records (#60) ([16c2e27](https://github.com/miguelangel-nubla/ipv6ddns/commit/16c2e27b8bf707f9c567cbf65de4186bbc200b0d))

### Fixes

- **plugins:** Expect the colon in the SSH connection error ([c76dea9](https://github.com/miguelangel-nubla/ipv6ddns/commit/c76dea9c3276de58a71780c4c206eac27eb454b0))
- **discovery:** Turn the names devices claim into labels, not drop them (#48) ([e62c271](https://github.com/miguelangel-nubla/ipv6ddns/commit/e62c271986e31b6941aa5dd49ef2fa7317726887))

### Packaging

- **nix:** Read the crates from Cargo.lock, no hash to keep ([807bf59](https://github.com/miguelangel-nubla/ipv6ddns/commit/807bf59c023ac502f9ce655e4149f5b2bfa82800))

### Dependencies

- **deps:** Bump the aws group across 1 directory with 2 updates (#43) ([b7dee61](https://github.com/miguelangel-nubla/ipv6ddns/commit/b7dee614d86ca951d5e9180789b6b443d6160df6))
- **deps:** Bump russh to 0.66.1, jsonschema to 0.65.0, rcgen to 0.14.12 (#50) ([21dd8ec](https://github.com/miguelangel-nubla/ipv6ddns/commit/21dd8eca7fc7187337a5a1796062a202430fc6e8))
- **deps:** Bump rustls to 0.23.49 and instant-acme to 0.8.6 (#49) ([8884a58](https://github.com/miguelangel-nubla/ipv6ddns/commit/8884a580db4012102f901ebe25348647754dae48))
- **deps:** Bump if-addrs from 0.15.0 to 0.16.0 (#55) ([b3d4a34](https://github.com/miguelangel-nubla/ipv6ddns/commit/b3d4a343c934d4e89586f2518140f757b9b8aef9))
- **deps:** Bump the cargo group across 1 directory with 4 updates (#58) ([0f6e773](https://github.com/miguelangel-nubla/ipv6ddns/commit/0f6e773fe8d007581dd7689e18fb499bd838306b))
- **deps:** Bump serde-saphyr from 2.2.0 to 3.0.0 (#56) ([1c83b5d](https://github.com/miguelangel-nubla/ipv6ddns/commit/1c83b5d632c52271698609bfe3b4600c9ea3431b))
