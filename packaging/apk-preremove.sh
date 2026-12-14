#!/bin/sh
# Before the package files are removed, on Alpine: stops the service and removes it from boot.
# An upgrade does not run this.

# Without OpenRC running, as in a container, there is no service to stop.
[ -e /run/openrc/softlevel ] || exit 0

rc-service --quiet --ifstarted ipv6ddns stop
# From whichever runlevels it was added to.
rc-update --quiet --all del ipv6ddns 2>/dev/null || true
