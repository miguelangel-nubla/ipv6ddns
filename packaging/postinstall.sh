#!/bin/sh
# After the package files are in place. A first install starts nothing: the user writes the
# configuration first. An upgrade restarts the service if it is running.
set -e

# The first argument: for a deb, configure, with the previous version as the second when there
# was one; for an rpm, 1 at install and 2 at upgrade.
upgrade=no
case "$1" in
configure) [ -z "${2:-}" ] || upgrade=yes ;;
2) upgrade=yes ;;
esac

# Creates the user it runs as, once, before the service restarts: the systemd way where there is
# systemd, which the sysusers.d file of the package is for, and useradd otherwise.
if ! getent passwd ipv6ddns >/dev/null; then
	if command -v systemd-sysusers >/dev/null; then
		systemd-sysusers /usr/lib/sysusers.d/ipv6ddns.conf
	else
		useradd --system --user-group --no-create-home --home-dir / --shell /usr/sbin/nologin ipv6ddns
	fi
fi

# Without systemd, as in a container, there is no service to restart.
[ -d /run/systemd/system ] || exit 0

systemctl daemon-reload
if [ "$upgrade" = yes ]; then
	systemctl try-restart ipv6ddns.service
else
	echo "ipv6ddns: edit /etc/ipv6ddns/config.yaml, and then: systemctl enable --now ipv6ddns"
fi
