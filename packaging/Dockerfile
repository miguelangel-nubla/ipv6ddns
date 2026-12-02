# Two images from one: ipv6ddns, and the Home Assistant app, which is the same started with the
# configuration of the app's folder. tools/release-rust.sh builds each with its --target, of a
# context it lays out: each platform's binary at <platform>/ipv6ddns, and the app's two files.

FROM alpine:3.22 AS ipv6ddns

# The tools the scripts of command sources usually need.
RUN apk add --no-cache \
    bash \
    iputils \
    iproute2 \
    curl \
    ca-certificates \
    bind-tools \
    jq \
    && update-ca-certificates

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/ipv6ddns /usr/local/bin/ipv6ddns

# Without --config the configuration is config.yaml of the working directory: /config.yaml.
WORKDIR /

ENTRYPOINT ["ipv6ddns"]

FROM ipv6ddns AS addon

COPY homeassistant/run.sh /run.sh
COPY homeassistant/starter.config.yaml /usr/share/ipv6ddns/config.yaml

ENTRYPOINT ["/run.sh"]
