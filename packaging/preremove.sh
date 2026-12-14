#!/bin/sh
# Before the package files are removed. A removal stops the service; an upgrade leaves it
# running, and the new version restarts it.
set -e

# The first argument: for a deb, remove or upgrade; for an rpm, 0 at removal and 1 at upgrade.
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac

[ -d /run/systemd/system ] || exit 0

systemctl disable --now ipv6ddns.service
