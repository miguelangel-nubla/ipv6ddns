# After an upgrade, on Arch: the service is restarted, when it runs. Without systemd, as in a
# container, there is no service to tell.
# The user it runs as, by the package's sysusers.d file: pacman's hook makes it too, but after
# this, and the service would start without it.
systemd-sysusers /usr/lib/sysusers.d/ipv6ddns.conf
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl try-restart ipv6ddns.service
fi
