# Home Assistant app

ipv6ddns runs as a Home Assistant app. You install it from the [app repository](https://github.com/miguelangel-nubla/hassio-repository), on Home Assistant OS and Supervised installations, on amd64 and aarch64.

This page is about how the app is built. To use the app, read its user documentation, [DOCS.md](../homeassistant/addon/DOCS.md), which the app store shows.

## How it is made

- **The app itself** is the folder [`homeassistant/addon/`](../homeassistant/addon/): the manifest (`config.yaml`), the pages and the icons. The app repository publishes it as it is.
- **Its image**, `ghcr.io/miguelangel-nubla/ipv6ddns-addon`, is the ipv6ddns image with a [starting configuration](../homeassistant/starter.config.yaml) and a different entry point: `ipv6ddns --config /config/config.yaml --starter /usr/share/ipv6ddns/config.yaml`. On the first start, ipv6ddns writes the starting configuration to `/config/config.yaml`, readable only by root, and runs with it. The app has no options of its own and passes no other flags. At each release, [`tools/release.sh`](../tools/release.sh) builds both images from [`packaging/Dockerfile`](../packaging/Dockerfile) and tags them with the release's version, which is the tag the app pulls.
- **Publishing:** a release notifies the app repository, which publishes the new version to Home Assistant. This needs the secret `DISPATCH_TOKEN` in this repository: a token allowed to dispatch to the app repository.
- **Network:** the app runs on the host's network with `NET_RAW`, so discovery works as it would on the host. The starting configuration excludes Home Assistant's own bridges from discovery.
- **The app's page:** the report is served only at `172.30.32.1`, the host's address on the Supervisor's network, which the Supervisor uses as the app's address; the outside network doesn't see it. The starting configuration sets this in the `app` listener, named in `web.listeners`, on the port the manifest gives as `ingress_port`.
- **Tested** on Home Assistant OS 18.4 with Supervisor 2026.11.0, in QEMU on aarch64:
  - The 0.32 program, run on the host's network as the app runs: Home Assistant finds it, adds it in one step and gives it its key, reads its entities and presses its button.
  - The app's 0.31 image, installed from the app repository: it starts, writes its configuration and discovers hosts, and its page, `/healthz` and `/status.json` work through ingress. The 0.32 image is to be tested the same way at its release.
