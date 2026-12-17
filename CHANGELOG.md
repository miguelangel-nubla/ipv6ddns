# Changelog

What changed in each release of ipv6ddns. Releases up to v0.35.0 are described in their
[GitHub releases](https://github.com/miguelangel-nubla/ipv6ddns/releases).

## [0.37.0](https://github.com/miguelangel-nubla/ipv6ddns/releases/tag/v0.37.0) - 2026-12-17

### Features

- **Breaking:** Choose the host names a name takes, and answer one reverse name (#70) ([0c0f95b](https://github.com/miguelangel-nubla/ipv6ddns/commit/0c0f95bb174c4904b32a3ac8a615922c67f09d74))

### Fixes

- Count the zones the resolvers answer in --check (#64) ([13a28c1](https://github.com/miguelangel-nubla/ipv6ddns/commit/13a28c15eccb8f09d5134f1284a6d88e0dd930ef))

### Dependencies

- **deps:** Bump indexmap from 2.14.2 to 2.15.0 in the cargo group (#68) ([6c79c1c](https://github.com/miguelangel-nubla/ipv6ddns/commit/6c79c1c8df16167898c5679e590696ab2bcf52fb))

## [0.36.0](https://github.com/miguelangel-nubla/ipv6ddns/releases/tag/v0.36.0) - 2026-12-15

### Features

- **config:** Name and select hosts by their services and TXT records (#60) ([27d1f69](https://github.com/miguelangel-nubla/ipv6ddns/commit/27d1f698a9558a1b2189c4e4fd35da7fcd19ca8c))

### Fixes

- **plugins:** Expect the colon in the SSH connection error ([42367c3](https://github.com/miguelangel-nubla/ipv6ddns/commit/42367c377d617b7397fceb10b2beb1ab6d9cf8aa))
- **discovery:** Turn the names devices claim into labels, not drop them (#48) ([c2bbbf2](https://github.com/miguelangel-nubla/ipv6ddns/commit/c2bbbf28bcdf933f1fdb159701ecccf6e4d17b9b))

### Packaging

- **nix:** Read the crates from Cargo.lock, no hash to keep ([6ec59c2](https://github.com/miguelangel-nubla/ipv6ddns/commit/6ec59c2b25e48ddc63fa21e4729516badba95ea4))

### Dependencies

- **deps:** Bump the aws group across 1 directory with 2 updates (#43) ([fff1107](https://github.com/miguelangel-nubla/ipv6ddns/commit/fff110757c30a7b52e655f344b20df54e9948a78))
- **deps:** Bump russh to 0.66.1, jsonschema to 0.65.0, rcgen to 0.14.12 (#50) ([059d9e8](https://github.com/miguelangel-nubla/ipv6ddns/commit/059d9e8542fe4df7dc5d3c7c49eb6a8f7acff84f))
- **deps:** Bump rustls to 0.23.49 and instant-acme to 0.8.6 (#49) ([c062a73](https://github.com/miguelangel-nubla/ipv6ddns/commit/c062a73428d018757566eb53ab3aa3d62b763ebc))
- **deps:** Bump if-addrs from 0.15.0 to 0.16.0 (#55) ([8a66c57](https://github.com/miguelangel-nubla/ipv6ddns/commit/8a66c57812ce93f1de35a7fee523dd2b18a840e0))
- **deps:** Bump the cargo group across 1 directory with 4 updates (#58) ([7fcc20f](https://github.com/miguelangel-nubla/ipv6ddns/commit/7fcc20fbb7382b803b4b5a429d4c86f4265e465a))
- **deps:** Bump serde-saphyr from 2.2.0 to 3.0.0 (#56) ([84bf4f3](https://github.com/miguelangel-nubla/ipv6ddns/commit/84bf4f3ae4355ef4331084dfee7046a75d626918))
