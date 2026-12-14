# Two images from one file: ipv6ddns, and the Home Assistant app, which is the same image started
# with the configuration in the app folder. tools/release.sh builds each with its --target, from
# a context it lays out: the binary of each platform at <platform>/ipv6ddns, and the app file.
#
# The image holds the binary and the certificates the system trusts, and nothing else: no shell,
# no package manager, no tool an intruder could use. ipv6ddns starts as root and at once gives up
# root for the user it runs as, 65532, keeping CAP_NET_RAW, and CAP_NET_BIND_SERVICE for a port
# under 1024: see What it runs as, in docs/installation.md. So the image sets no USER.

FROM alpine:3.22 AS certificates

RUN apk add --no-cache ca-certificates

FROM scratch AS ipv6ddns

COPY --from=certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/ipv6ddns /usr/local/bin/ipv6ddns

# Without --config, the configuration is config.yaml in the working directory: /config.yaml.
WORKDIR /

ENTRYPOINT ["/usr/local/bin/ipv6ddns"]

FROM ipv6ddns AS addon

COPY homeassistant/starter.config.yaml /usr/share/ipv6ddns/config.yaml

# The configuration is config.yaml in the app folder, addon_configs/<id>_ipv6ddns (app_configs in
# recent versions), mounted at /config: the starter one is copied there when there is none yet.
ENTRYPOINT ["/usr/local/bin/ipv6ddns", "--config", "/config/config.yaml", "--starter", "/usr/share/ipv6ddns/config.yaml"]
