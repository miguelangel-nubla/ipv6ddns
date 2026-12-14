# After an upgrade, on Arch: restarts the service if it is running. Without systemd, as in a
# container, there is no service to restart.
# Creates the user it runs as, from the sysusers.d file of the package: the pacman hook does
# too, but after this, and the service would start without it.
systemd-sysusers /usr/lib/sysusers.d/ipv6ddns.conf
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl try-restart ipv6ddns.service
fi
