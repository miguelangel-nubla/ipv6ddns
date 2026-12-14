# After the package files are in place, on Arch. An install starts nothing: the user writes the
# configuration first. This is part of a function pacman calls, so it has no exit of its own.
# Creates the user it runs as, from the sysusers.d file of the package: the pacman hook does
# too, but after this, and the service would start without it.
systemd-sysusers /usr/lib/sysusers.d/ipv6ddns.conf
echo "ipv6ddns: edit /etc/ipv6ddns/config.yaml, and then: systemctl enable --now ipv6ddns"
