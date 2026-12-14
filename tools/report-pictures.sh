#!/bin/sh
# Makes the sources of the report pictures, docs/images/*.report, from a real run: ipv6ddns on a
# link of network namespaces, in a privileged container removed at the end, with two hosts and a
# router that advertises the network of the link, all with documentation addresses and MACs, so
# nothing of a real network is in them. The page at / is kept, as the lines of its <pre>, for
# cargo xtask pictures to draw.
#
#   tools/report-pictures.sh [binary]
#
# The binary is a static Linux one for the processor of this machine: by default, the one
# tools/build.sh built in binaries/. It needs Docker.
set -eu
cd "$(dirname "$0")/.."

case $(uname -m) in
arm64 | aarch64) target=aarch64-unknown-linux-musl ;;
*) target=x86_64-unknown-linux-musl ;;
esac
binary=${1:-binaries/$target/ipv6ddns}
[ -x "$binary" ] || {
	echo "report-pictures: $binary is not a binary: build it with tools/build.sh $target" >&2
	exit 1
}

docker run --rm --privileged -v "$PWD/$binary":/usr/local/bin/ipv6ddns:ro -v "$PWD/docs/images":/out debian:stable sh -euc '
	apt-get update -qq >/dev/null
	apt-get install -yqq --no-install-recommends iproute2 avahi-daemon radvd procps curl dnsutils ca-certificates >/dev/null 2>&1
	echo 0 >/proc/sys/net/ipv6/conf/all/disable_ipv6
	echo 0 >/proc/sys/net/ipv6/conf/default/disable_ipv6

	# The LAN: a bridge with this machine on it, and two hosts, each in a namespace, with an
	# address of each family and an mDNS responder that announces its name.
	ip link add lan0 type bridge
	ip addr add 192.168.1.2/24 dev lan0
	ip addr add fd12:3456:789a::2/64 dev lan0 nodad
	ip link set lan0 up
	mkdir -p /run/avahi-daemon
	host() {
		name=$1 mac=$2 v4=$3 v6=$4
		ip netns add "$name"
		ip link add "veth-$name" type veth peer name eth0 netns "$name"
		ip link set "veth-$name" master lan0 up
		ip -n "$name" link set eth0 address "$mac"
		ip -n "$name" addr add "$v4/24" dev eth0
		ip -n "$name" addr add "$v6/64" dev eth0 nodad
		ip -n "$name" link set lo up
		ip -n "$name" link set eth0 up
		mkdir -p "/tmp/avahi-$name"
		printf "[server]\nhost-name=%s\nuse-ipv4=yes\nuse-ipv6=yes\nenable-dbus=no\nallow-interfaces=eth0\n[publish]\npublish-workstation=no\n" "$name" >"/tmp/avahi-$name/avahi-daemon.conf"
		# Each responder gets its own folder for its PID file, in a mount namespace.
		ip netns exec "$name" unshare --mount sh -c "mount -t tmpfs tmpfs /run/avahi-daemon && chown avahi:avahi /run/avahi-daemon && avahi-daemon -f /tmp/avahi-$name/avahi-daemon.conf -D"
	}
	host nas 00:11:22:33:44:55 192.168.1.50 fd12:3456:789a::50
	host laptop 00:11:22:33:44:66 192.168.1.60 fd12:3456:789a::60
	# The router: a host that forwards and advertises the network of the link. The hosts already
	# have their addresses, so it leaves them alone: the pictures show only the addresses written
	# here.
	host router 00:11:22:33:44:01 192.168.1.1 fd12:3456:789a::1
	ip netns exec router sysctl -qw net.ipv6.conf.all.forwarding=1
	printf "interface eth0 {\n\tAdvSendAdvert on;\n\tMaxRtrAdvInterval 30;\n\tprefix fd12:3456:789a::/64 {\n\t\tAdvOnLink on;\n\t\tAdvAutonomous off;\n\t};\n};\n" >/tmp/radvd.conf
	ip netns exec router radvd -C /tmp/radvd.conf -p /tmp/radvd.pid -m stderr

	common="
discovery:
  ipv4: true
  interfaces:
    - lan0
zones:
  home:
    provider: resolver
    zone: lan.example.com
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          family:
            - 4
            - 6
    names:
      home:
        - nas
  laptop:
    hosts:
      - mac: 00:11:22:33:44:66
        address:
          family:
            - 4
            - 6
    names:
      home:
        - laptop
web:
  listeners:
    - web
state_dir: /tmp/state
"
	# run <file> <configuration>: runs the program, queried by the hosts, and keeps its page.
	run() {
		printf "%s\n%s" "$2" "$common" >/tmp/config.yaml
		ipv6ddns --config /tmp/config.yaml >/tmp/log 2>&1 &
		pid=$!
		# Not /healthz, which fails while a resolver is not serving, as one of these is not.
		for _ in $(seq 30); do
			curl -fsS http://127.0.0.1:8053/status.txt >/dev/null 2>&1 && break
			sleep 1
		done
		# A program that never started would overwrite the existing report with an empty one.
		curl -fsS http://127.0.0.1:8053/status.txt >/dev/null 2>&1 || {
			echo "report-pictures: ipv6ddns did not start:" >&2
			tail -20 /tmp/log >&2
			exit 1
		}
		# The hosts are queried, and query in turn: their names, each other, and a name upstream.
		for _ in $(seq 20); do
			ip netns exec nas ping -c1 -W1 192.168.1.2 >/dev/null 2>&1 || true
			ip netns exec laptop ping -c1 -W1 192.168.1.2 >/dev/null 2>&1 || true
			ip netns exec router ping -c1 -W1 192.168.1.2 >/dev/null 2>&1 || true
			if curl -fsS http://127.0.0.1:8053/status.txt | grep -q "laptop.lan.example.com:$" &&
				curl -fsS http://127.0.0.1:8053/status.txt | grep -q "of router$"; then break; fi
			sleep 2
		done
		for name in nas.lan.example.com laptop.lan.example.com example.com example.com nothing.lan.example.com; do
			ip netns exec laptop dig +short +time=2 +tries=1 @192.168.1.2 "$name" >/dev/null 2>&1 || true
		done
		sleep 2
		curl -fsS -H "Accept: text/html" http://127.0.0.1:8053/ >/tmp/page || {
			echo "report-pictures: no page:" >&2
			tail -20 /tmp/log >&2
			exit 1
		}
		# The lines of the page as they are, with its links and the markup that folds it and
		# hides the link-local addresses: the pictures are drawn without them.
		# Written to /out only when there is a report, so that a failure keeps the existing one.
		sed -n "/<pre>/,/<\/pre>/p" /tmp/page | sed "1s/.*<pre>//; \$s/<\/pre>.*//" >/tmp/report
		[ -s /tmp/report ] || {
			echo "report-pictures: the page has no report" >&2
			exit 1
		}
		cp /tmp/report "/out/$1.report"
		kill "$pid"
		wait "$pid" 2>/dev/null || true
		rm -rf /tmp/state
	}

	# The report for the README: where everything works.
	run report "
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24
  web:
    listen:
      - http://127.0.0.1:8053
resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 9.9.9.9
"
	# The resolvers for the resolver page: one that serves, and one that does not, because this
	# machine has no address in its network.
	run resolvers "
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24
  guests:
    listen:
      - dns://192.168.50.0/24
  web:
    listen:
      - http://127.0.0.1:8053
resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 9.9.9.9
  guests:
    listeners:
      - guests
    upstream:
      - 9.9.9.9
"
	# The README shows the report without its summary of the configuration.
	sed "/<span class=\"heading\">Config:<\/span>/,\$d" /out/report.report | sed -e :a -e "/^\n*\$/{\$d;N;ba" -e "}" >/tmp/report
	cat /tmp/report >/out/report.report
	# The resolver page shows only the resolvers.
	sed -n "/<span class=\"[a-z]*\">Resolvers:/,/^\$/p" /out/resolvers.report | sed "\${/^\$/d}" >/tmp/resolvers
	cat /tmp/resolvers >/out/resolvers.report
'
echo "report-pictures: docs/images/report.report and resolvers.report; cargo xtask pictures draws them"
