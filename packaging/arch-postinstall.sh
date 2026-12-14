# After the package's files are in place, on Arch. An install starts nothing: the configuration
# is the user's to write first. A part of the function pacman calls, so it ends by itself.
# The user it runs as, by the package's sysusers.d file: pacman's hook makes it too, but after
# this, and the service would start without it.
systemd-sysusers /usr/lib/sysusers.d/ipv6ddns.conf
echo "ipv6ddns: edit /etc/ipv6ddns/config.yaml, and then: systemctl enable --now ipv6ddns"
