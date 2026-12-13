# Two images from one: ipv6ddns, and the Home Assistant app, which is the same started with the
# configuration of the app's folder. tools/release.sh builds each with its --target, of a
# context it lays out: each platform's binary at <platform>/ipv6ddns, and the app's file.
#
# The image is the binary and the certificates the system trusts, and nothing else: no shell,
# no package manager, no tool a break-in could use. ipv6ddns starts as root and gives root up at
# once for the user it runs as, 65532, keeping CAP_NET_RAW, and CAP_NET_BIND_SERVICE for a port
# under 1024: see docs/installation.md, "What it runs as". So the image names no USER.

FROM alpine:3.22 AS certificates

RUN apk add --no-cache ca-certificates

FROM scratch AS ipv6ddns

COPY --from=certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/ipv6ddns /usr/local/bin/ipv6ddns

# Without --config the configuration is config.yaml of the working directory: /config.yaml.
WORKDIR /

ENTRYPOINT ["/usr/local/bin/ipv6ddns"]

FROM ipv6ddns AS addon

COPY homeassistant/starter.config.yaml /usr/share/ipv6ddns/config.yaml

# The configuration is config.yaml in the app's folder, addon_configs/<id>_ipv6ddns
# (app_configs in recent versions), at /config here: the starting one where there is none yet.
ENTRYPOINT ["/usr/local/bin/ipv6ddns", "--config", "/config/config.yaml", "--starter", "/usr/share/ipv6ddns/config.yaml"]
