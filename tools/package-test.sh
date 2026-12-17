#!/bin/sh
# Tests the packages as a release builds them, each installed on its own system, from any
# machine with Docker: the deb on Debian, the rpm on Fedora and the Arch package on Arch, each
# with systemd, and the apk on Alpine, with OpenRC. Each runs in a throwaway container that boots
# its init. In each:
#
# - an install starts nothing;
# - the service runs with the configuration the package ships, and discovers a host on its link,
#   as far as the package allows: its addresses by NDP and ping, its IPv4, and its names, from
#   mDNS and from its DHCP requests;
# - an upgrade keeps the configuration and restarts the service;
# - a removal stops it and leaves the configuration.
#
# It also tests the 32-bit ARM packages, on the emulated processor of a Raspberry Pi Zero: the
# single deb, whose Debian architecture name, armhf, lets a Pi Zero install it, and the ARMv6 apk.
#
# The build takes minutes, for every system of a release. PACKAGES_BUILT=1 tests the packages
# already in dist/.
set -eu
# An interruption ends it through its EXIT traps, which dash does not run on a signal by itself:
# otherwise a privileged container would be left behind.
trap 'exit 1' INT TERM
cd "$(dirname "$0")/.."

if [ -z "${PACKAGES_BUILT:-}" ]; then
	# The binaries for every processor that has packages, and the packages, as a release makes them.
	docker run --rm -v "$PWD":/src -w /src -v ipv6ddns-zig-target:/target -v ipv6ddns-zig-registry:/usr/local/cargo/registry \
		-e CARGO_TARGET_DIR=/target "${ZIGBUILD_IMAGE:-ghcr.io/rust-cross/cargo-zigbuild:0.24.1@sha256:3abe26afb5537ea225c223c6790c1bf056271ef51ea52d2c4e343c569c8f129a}" \
		sh -euc 'tools/build.sh $(tools/build.sh --list packages)'
	SNAPSHOT=1 tools/release.sh files
fi

# package_of: the single package in dist/ for an architecture and a format.
package_of() {
	set -- dist/ipv6ddns_*_linux_"$1.$2"
	[ $# -eq 1 ] && [ -f "$1" ] || {
		echo "package-test: not one such package in dist/: $*" >&2
		exit 1
	}
	basename "$1"
}
# The packages for the architecture Docker runs. Every container names its platform: Docker keeps
# an image for one platform only, so the ARMv6 one below would otherwise be found here next time.
arch=$(docker version --format '{{.Server.Arch}}')
package() { package_of "$arch" "$1"; }

# How to manage the service under each init.
systemd='
	service_file=/usr/lib/systemd/system/ipv6ddns.service
	service_enabled() { systemctl -q is-enabled ipv6ddns.service 2>/dev/null; }
	service_active() { systemctl -q is-active ipv6ddns.service; }
	service_start() { systemctl enable -q --now ipv6ddns.service; }
	service_pid() { systemctl show -P MainPID ipv6ddns.service; }
	service_log() { journalctl -u ipv6ddns.service --no-pager; }
	# systemd has no warnings about the unit.
	service_limits() {
		verified=$(systemd-analyze verify --man=no "$service_file" 2>&1) || fail "the unit: $verified"
		[ -z "$verified" ] || fail "the unit: $verified"
	}
	# Debian starts the avahi it installs, which would answer for this machine, not for the host.
	systemctl disable -q --now avahi-daemon.socket avahi-daemon.service 2>/dev/null || true
'
openrc='
	service_file=/etc/init.d/ipv6ddns
	service_enabled() { rc-update show | grep -q ipv6ddns; }
	service_active() { rc-service -q ipv6ddns status >/dev/null 2>&1; }
	service_start() { rc-update -q add ipv6ddns default && rc-service -q ipv6ddns start 2>/dev/null; }
	service_pid() { pidof ipv6ddns; }
	service_log() { grep " ipv6ddns: " /var/log/messages; }
	service_limits() { :; }
	# apk only upgrades to a different version, so the installed package is made older in its
	# database, in both its version and its checksum, which is how apk tells packages apart.
	older() {
		awk '"'"'
			/^C:/ { checksum = $0; next }
			/^P:/ { mine = $0 == "P:ipv6ddns"; print mine ? "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=" : checksum }
			mine && /^V:/ { print "V:0.0.1"; next }
			{ print }
		'"'"' /lib/apk/db/installed >/tmp/installed && cat /tmp/installed >/lib/apk/db/installed
	}
'

inside='
	fail() {
		echo "package-test: $*" >&2
		service_log >&2 || true
		exit 1
	}
	config=/etc/ipv6ddns/config.yaml
	status() { curl -fsS http://127.0.0.1:8053/status.json; }
	# The process gave up root for the package user, keeping only raw sockets: the configuration
	# listens on no port under 1024. Nothing can give it more, or give root back.
	runs_as_its_user() {
		process=/proc/$(service_pid)/status
		uid=$(id -u ipv6ddns) gid=$(id -g ipv6ddns)
		grep -q "^Uid:.$uid.$uid.$uid.$uid$" "$process" || fail "the user: $(grep ^Uid "$process")"
		grep -q "^Gid:.$gid.$gid.$gid.$gid$" "$process" || fail "the group: $(grep ^Gid "$process")"
		for set in CapEff CapPrm CapBnd; do
			grep -q "^$set:.0000000000002000$" "$process" || fail "the capabilities: $(grep ^Cap "$process")"
		done
		grep -q "^NoNewPrivs:.1$" "$process" || fail "it may gain privileges"
		[ "$(stat -c "%U %a" /etc/ipv6ddns/state)" = "ipv6ddns 700" ] || fail "the state folder is not of its user alone: $(stat -c "%U %a" /etc/ipv6ddns/state)"
	}
	healthy() {
		for _ in $(seq 30); do
			[ "$(curl -fsS http://127.0.0.1:8053/healthz 2>/dev/null)" = ok ] && return
			sleep 1
		done
		return 1
	}

	# An install: the files are in place, and nothing has started.
	eval "$INSTALL" >/dev/null
	ipv6ddns --version | grep -q "^ipv6ddns " || fail "the command does not say its version"
	[ "$(stat -c "%a %U" "$config")" = "600 root" ] || fail "the configuration is not of root alone: $(stat -c "%a %U" "$config")"
	zcat /usr/share/man/man1/ipv6ddns.1.gz | grep -q "^\.TH IPV6DDNS 1 " || fail "no manual page"
	! service_enabled || fail "the install enabled the service"
	! service_active || fail "the install started the service"
	[ "$(id -u ipv6ddns)" -gt 0 ] || fail "the install made no user ipv6ddns"

	# A host on a link with this machine, in a network namespace, with an address of each family
	# (exempt from duplicate detection, so they are usable at once) and an mDNS responder that
	# announces pkgpeer.local. Docker leaves IPv6 off where its network has none.
	echo 0 >/proc/sys/net/ipv6/conf/all/disable_ipv6
	echo 0 >/proc/sys/net/ipv6/conf/default/disable_ipv6
	ip netns add peer
	ip link add lan0 type veth peer name eth0 netns peer
	ip addr add fd00:db8::1/64 dev lan0 nodad
	ip addr add 192.0.2.1/24 dev lan0
	ip link set lan0 up
	ip -n peer addr add fd00:db8::2/64 dev eth0 nodad
	ip -n peer addr add 192.0.2.2/24 dev eth0
	ip -n peer link set lo up
	ip -n peer link set eth0 up
	mac=$(ip -n peer -o link show eth0 | sed "s/.*link\/ether \([0-9a-f:]*\).*/\1/")
	mkdir -p /run/avahi-daemon /tmp/avahi
	chown avahi:avahi /run/avahi-daemon
	printf "[server]\nhost-name=pkgpeer\nuse-ipv4=yes\nuse-ipv6=yes\nenable-dbus=no\nallow-interfaces=eth0\n[publish]\npublish-workstation=no\n" >/tmp/avahi/avahi-daemon.conf
	ip netns exec peer avahi-daemon -f /tmp/avahi/avahi-daemon.conf -D

	# The service, with the configuration the package ships, plus IPv4, which that configuration
	# leaves off. Its state folder is the default, /etc/ipv6ddns/state, which the service creates
	# and hands to its user: the upgrade then restarts it as a root that cannot read what its user
	# owns. An IPv4 sweep is spread over a tenth of rediscover: with 30s, the /24 of the peer is
	# covered in 3s, where the default would take two minutes, longer than the wait below.
	printf "\ndiscovery:\n  ipv4: true\n  rediscover: 30s\n" >>"$config"
	service_start
	healthy || fail "the service does not answer"
	service_limits
	runs_as_its_user
	pid=$(service_pid)

	# It discovers the host as it would anywhere: nothing in the service blocks its sockets.
	# The host keeps asking for an address by DHCP, with its name, until it is found by that name.
	found="
		.hosts[] | select(.mac == \$mac)
		| ([.addresses[] | select(.address == \"fd00:db8::2\") | .seen[]] | any(test(\"^ndp[: ]\")) and any(test(\"^ping[: ]\")))
			and any(.addresses[]; .address == \"192.0.2.2\")
			and any(.names[]?; .name == \"pkgpeer\" and any(.said_by[]; test(\"^mdns_(reverse|address)[: ]\")))
			and any(.names[]?; .name == \"pkgdhcp\" and any(.said_by[]; test(\"^dhcp[: ]\")))
	"
	discovered=no
	for _ in $(seq 20); do
		ip netns exec peer busybox udhcpc -i eth0 -x hostname:pkgdhcp -s /bin/true -n -q -t 1 -T 1 >/dev/null 2>&1 || true
		if status | jq -e --arg mac "$mac" "$found" >/dev/null; then
			discovered=yes
			break
		fi
		sleep 2
	done
	[ "$discovered" = yes ] || fail "the host $mac is not discovered with its two addresses, by NDP and by ping, and its two names, by mDNS and by DHCP: $(status | jq -c --arg mac "$mac" ".hosts[] | select(.mac == \$mac)")"
	! service_log | grep -Ei "not permitted|permission denied|read-only file system|\"level\":\"(error|fatal)\"" || fail "the log has errors"

	# An upgrade: the configuration stays as it was, and the service runs the new version.
	echo "# mine" >>"$config"
	eval "$UPGRADE" >/dev/null
	grep -q "^# mine$" "$config" || fail "the upgrade replaced the configuration"
	healthy || fail "the service does not answer after the upgrade"
	[ "$(service_pid)" != "$pid" ] || fail "the upgrade did not restart the service"
	runs_as_its_user
	service_enabled || fail "the upgrade disabled the service"

	# A removal: the service is stopped and gone, but the configuration stays.
	eval "$REMOVE" >/dev/null
	! service_active || fail "the removal left the service running"
	! service_enabled || fail "the removal left the service enabled"
	[ ! -e "$service_file" ] && [ ! -e /usr/bin/ipv6ddns ] || fail "the removal left files"
	grep -qs "^# mine$" "$config" "$config.rpmsave" "$config.pacsave" || fail "the removal took the configuration"
'

# check tests a package in a container of the given image: prepare installs what the test needs
# and then runs the init system, which has started once ready says so. The container uses the
# architecture Docker runs, or the one given last, for an image that has no other.
check() {
	image=$1 service=$2 prepare=$3 ready=$4 file=$5 install=$6 upgrade=$7 remove=$8 platform=${9:-$arch}
	name=ipv6ddns-package-test-$$
	echo "package-test: $file in $image"
	docker run -d --rm --name "$name" --platform "linux/$platform" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
		-v "$PWD/dist":/dist:ro "$image" sh -euc "$prepare" >/dev/null
	trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
	started=no
	for _ in $(seq 600); do
		if docker exec "$name" sh -c "$ready" >/dev/null 2>&1; then
			started=yes
			break
		fi
		docker inspect "$name" >/dev/null 2>&1 || break
		sleep 1
	done
	[ "$started" = yes ] || {
		echo "package-test: the init of $image did not start" >&2
		exit 1
	}
	docker exec -e INSTALL="$install /dist/$file" -e UPGRADE="$upgrade /dist/$file" -e REMOVE="$remove" \
		"$name" sh -euc "$service$inside"
	docker rm -f "$name" >/dev/null
	trap - EXIT
}

# Each system is its latest release, by tag rather than by digest, unlike the servers in
# tools/live-providers.sh: a package is installed on what is released, and finding a release
# that breaks it is the point.
apt='DEBIAN_FRONTEND=noninteractive apt-get install -yqq'
check debian:stable "$systemd" '
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq >/dev/null
	apt-get install -yqq --no-install-recommends systemd curl jq iproute2 avahi-daemon busybox >/dev/null
	exec /lib/systemd/systemd
' 'systemctl is-system-running | grep -Eq "running|degraded"' \
	"$(package deb)" "$apt" "$apt --reinstall" 'DEBIAN_FRONTEND=noninteractive apt-get remove -yqq ipv6ddns'

check fedora:latest "$systemd" '
	dnf install -yq systemd curl jq iproute avahi busybox >/dev/null
	exec /usr/lib/systemd/systemd
' 'systemctl is-system-running | grep -Eq "running|degraded"' \
	"$(package rpm)" 'dnf install -yq' 'dnf reinstall -yq' 'dnf remove -yq ipv6ddns'

# Arch is amd64 only. Where Docker runs another architecture, Arch is emulated and its systemd
# does not start: the package is installed, upgraded and removed with no service to manage, and
# the test says so. The pacman sandbox does not start emulated either, so it is turned off.
# The image leaves out the manual pages of every package, which the test looks for: not here.
pacman='pacman --disable-sandbox --noconfirm'
extract='sed -i "/^NoExtract/d" /etc/pacman.conf'
pkg=$(package_of amd64 pkg.tar.zst)
if [ "$arch" = amd64 ]; then
	check archlinux:latest "$systemd" "
		$extract
		$pacman -Syu --needed systemd curl jq iproute2 avahi busybox >/dev/null 2>&1
		exec /usr/lib/systemd/systemd
	" 'systemctl is-system-running | grep -Eq "running|degraded"' \
		"$pkg" "$pacman -U" "$pacman -U" "$pacman -R ipv6ddns"
else
	echo "package-test: $pkg in archlinux:latest, emulated: its files and its configuration alone, without the service, which only amd64 tests"
	docker run --rm --platform linux/amd64 -v "$PWD/dist":/dist:ro -e PACMAN="$pacman" -e EXTRACT="$extract" -e PKG="$pkg" archlinux:latest sh -euc '
		fail() {
			echo "package-test: $*" >&2
			exit 1
		}
		config=/etc/ipv6ddns/config.yaml
		eval "$EXTRACT"
		$PACMAN -U "/dist/$PKG" >/dev/null 2>&1 || fail "the install"
		ipv6ddns --version | grep -q "^ipv6ddns " || fail "the command does not say its version"
		id ipv6ddns >/dev/null || fail "the install made no user ipv6ddns"
		[ "$(stat -c "%a %U" "$config")" = "600 root" ] || fail "the configuration is not of root alone"
		[ -s /usr/share/man/man1/ipv6ddns.1.gz ] && [ -s /usr/lib/systemd/system/ipv6ddns.service ] || fail "no manual page, or no unit"
		echo "# mine" >>"$config"
		$PACMAN -U "/dist/$PKG" >/dev/null 2>&1 || fail "the upgrade"
		grep -q "^# mine$" "$config" || fail "the upgrade replaced the configuration"
		$PACMAN -R ipv6ddns >/dev/null 2>&1 || fail "the removal"
		[ ! -e /usr/bin/ipv6ddns ] && [ ! -e /usr/lib/systemd/system/ipv6ddns.service ] || fail "the removal left files"
		grep -qs "^# mine$" "$config" "$config.pacsave" || fail "the removal took the configuration"
	'
fi

check alpine:latest "$openrc" '
	apk add -q openrc busybox-openrc curl jq iproute2 avahi
	rc-update -q add syslog boot
	exec /sbin/init
' '[ "$(rc-status -r)" = default ]' \
	"$(package apk)" 'apk add -q --allow-untrusted' 'older && apk add -q --allow-untrusted' 'apk del -q ipv6ddns'

# The 32-bit ARM packages. A deb is armhf for ARMv6 and ARMv7 alike, so there is a single deb,
# of the binary that runs on both: with one of each, a Raspberry Pi Zero could install either,
# and could not run the ARMv7 one.
deb=$(package_of armv6 deb)
echo "package-test: $deb, on ARMv6"
if ls dist/ipv6ddns_*_linux_armv7.deb >/dev/null 2>&1; then
	echo "package-test: a deb for ARMv7, which a machine of ARMv6 would install too" >&2
	exit 1
fi
# Its files, for the ARMv6 container to run: in a Docker volume, since they belong to root, so
# no file on this machine is left for its user to remove.
out=ipv6ddns-package-test-$$
docker volume create "$out" >/dev/null
trap 'docker volume rm -f "$out" >/dev/null 2>&1' EXIT
docker run --rm --platform "linux/$arch" -v "$PWD/dist":/dist:ro -v "$out":/out debian:stable sh -euc '
	[ "$(dpkg-deb -f "/dist/$1" Architecture)" = armhf ] || {
		echo "package-test: $1 is of $(dpkg-deb -f "/dist/$1" Architecture), not armhf" >&2
		exit 1
	}
	dpkg-deb -x "/dist/$1" /out
' sh "$deb"
# As a Pi Zero: the processor of the first Raspberry Pis, which has no ARMv7 instructions.
armv6() {
	docker run --rm --platform linux/arm/v6 -e QEMU_CPU=arm1176 -v "$PWD/dist":/dist:ro -v "$out":/out:ro alpine:latest sh -euc "$1"
}
[ "$(armv6 'uname -m')" = armv6l ] || {
	echo "package-test: Docker does not emulate ARMv6 here: it needs QEMU, as docker/setup-qemu-action installs" >&2
	exit 1
}
armv6 '/out/usr/bin/ipv6ddns --version' | grep -q '^ipv6ddns ' || {
	echo "package-test: the binary of $deb does not run on ARMv6" >&2
	exit 1
}
apk=$(package_of armv6 apk)
echo "package-test: $apk, on ARMv6"
armv6 "apk add -q --allow-untrusted /dist/$apk >/dev/null && ipv6ddns --version" | grep -q '^ipv6ddns ' || {
	echo "package-test: $apk does not install and run on ARMv6" >&2
	exit 1
}
docker volume rm -f "$out" >/dev/null
trap - EXIT

echo "package-test: ok"
