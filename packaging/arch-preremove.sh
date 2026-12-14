# Before the package files are removed, on Arch: stops the service and removes it from boot.
# An upgrade does not run this.
if [ -d /run/systemd/system ]; then
	systemctl disable --now ipv6ddns.service
fi
