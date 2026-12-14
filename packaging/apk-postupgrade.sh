#!/bin/sh
# After an upgrade, on Alpine: restarts the service if it is running.

# Without OpenRC running, as in a container, there is no service to restart.
[ -e /run/openrc/softlevel ] || exit 0

rc-service --quiet --ifstarted ipv6ddns restart
