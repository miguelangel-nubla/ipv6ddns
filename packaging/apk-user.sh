#!/bin/sh
# Before the package's files are in place, on Alpine, at an install and at an upgrade: the user
# ipv6ddns runs as, a system user with no home and no login, made once.
getent passwd ipv6ddns >/dev/null && exit 0
addgroup -S ipv6ddns 2>/dev/null || true
adduser -S -D -H -h /var/empty -s /sbin/nologin -G ipv6ddns -g ipv6ddns ipv6ddns
