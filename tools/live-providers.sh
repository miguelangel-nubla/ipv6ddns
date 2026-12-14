#!/bin/sh
# Tests the providers against real servers, each in a container removed at the end: Technitium
# DNS Server, Gravity, AdGuard Home, Pi-hole, BIND and OpenWrt. Each provider writes records, and
# the DNS of its server is asked what it answers.
#
#   tools/live-providers.sh [arguments for the test binary, such as a test name]
#
# With ROUTEROS=1 it also starts MikroTik RouterOS, a QEMU machine in a container: its image is
# downloaded the first time and kept in a Docker volume. The MikroTik plugin is tested against
# it too.
#
# With UNIFI=1 it also starts the UniFi Network Application, with its MongoDB: it takes minutes
# to come up and has no DNS to query, so its records are read back over its API.
#
# It needs Docker, curl, openssl, ssh-keygen, ssh-keyscan and cargo. The images are pinned here.
set -eu
cd "$(dirname "$0")/.."

TECHNITIUM_IMAGE=${TECHNITIUM_IMAGE:-technitium/dns-server:15.6.2@sha256:eb48ac5c135f4ab936b536f74f853d53e15ab39ef37fdbc9598a089b90d9f245}
GRAVITY_IMAGE=${GRAVITY_IMAGE:-ghcr.io/beryju/gravity:v0.34.0@sha256:477047a127d07a5c5d96691a668939e74ab7a348aa8e766b5ba9c35b30135acc}
ADGUARDHOME_IMAGE=${ADGUARDHOME_IMAGE:-adguard/adguardhome:v1.0.0@sha256:f00a586f0d1caa74f149340bfb225014960310488ffa838406b89256900a96c2}
# The ISC image is amd64 only.
BIND_IMAGE=${BIND_IMAGE:-internetsystemsconsortium/bind9:9.20@sha256:978201d91548ec63c3b1c1befd5e6a3c9fa127f79f9058fd82d8e3493fe90ce1}
UNIFI_IMAGE=${UNIFI_IMAGE:-lscr.io/linuxserver/unifi-network-application:10.6.109-ls155@sha256:053a608b25f578bb92b7b4f59e3835f6cc6dd0c7500c30b24ac0e27e1742ab20}
MONGO_IMAGE=${MONGO_IMAGE:-mongo@sha256:41e8195b2791692695e1dc9bd21cd51d0a3af05fff8ace9304a5c1acf94f1ae1}
# The machine RouterOS runs in, under QEMU: Alpine 3.22 has QEMU 10.0; the 11.0 of later
# releases forwards no UDP to the machine, so its DNS never answers.
ROUTEROS_RUNNER_IMAGE=${ROUTEROS_RUNNER_IMAGE:-alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f}
ROUTEROS_VERSION=${ROUTEROS_VERSION:-7.20.4}
ROUTEROS_SHA256=${ROUTEROS_SHA256:-336946180bc979e04118e718c157b6cfc214a7f0ed5d9e4a6a9f3ac64b9c417c}
OPENWRT_VERSION=${OPENWRT_VERSION:-25.12.6}
# OpenWrt publishes one image per target, without an index: a digest for each.
case $(docker version --format '{{.Server.Arch}}') in
arm64 | aarch64) openwrt_target=armsr-armv8 openwrt_platform=linux/aarch64_generic openwrt_digest=sha256:22f13387da208c0fb4150c41f3ec12e34cc5994a0717a49e50aa9f9ae6cb5e7b ;;
*) openwrt_target=x86-64 openwrt_platform=linux/amd64 openwrt_digest=sha256:14401c04218c2e0da0448f099710ada2460636a92395f353351cc616cf3f67af ;;
esac
[ "$OPENWRT_VERSION" = 25.12.6 ] || openwrt_digest=""
OPENWRT_IMAGE=${OPENWRT_IMAGE:-openwrt/rootfs:$openwrt_target-$OPENWRT_VERSION${openwrt_digest:+@$openwrt_digest}}
PIHOLE_IMAGE=${PIHOLE_IMAGE:-pihole/pihole:2026.11.0@sha256:66c798d79a95c2691f280329c3611dba1746117c61c9f331907ca35a06a52778}

prefix=ipv6ddns-live-rust-$$
password=live-$$
zone=live-rust.example
servers="technitium gravity adguardhome pihole bind unifi unifi-mongo routeros openwrt"
work=$(mktemp -d)

cleanup() {
	for server in $servers; do
		docker rm -f "$prefix-$server" >/dev/null 2>&1 || true
	done
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

# port <server> <port/protocol>: the port on this machine that maps to that port of the server.
port() {
	docker port "$prefix-$1" "$2" | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1
}

# wait_for <what> <command...>: retries the command until it succeeds, for two minutes at most.
wait_for() {
	what=$1
	shift
	tries=0
	until "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -gt 240 ]; then
			echo "live-providers: $what did not come up within two minutes" >&2
			docker ps -a --filter "name=$prefix-" --format '{{.Names}}: {{.Status}}' >&2
			exit 1
		fi
		sleep 0.5
	done
}

# The value of a key in the JSON on standard input, for a text value.
json_field() {
	sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"
}

publish='-p 127.0.0.1::53/udp'

# They all start at once, and each is set up as it comes up.
docker run -d --name "$prefix-technitium" $publish -p 127.0.0.1::5380/tcp \
	-e DNS_SERVER_ADMIN_PASSWORD="$password" "$TECHNITIUM_IMAGE" >/dev/null
docker run -d --name "$prefix-gravity" $publish -p 127.0.0.1::8008/tcp \
	-e ADMIN_PASSWORD="$password" -e ADMIN_TOKEN="$password" "$GRAVITY_IMAGE" >/dev/null
# AdGuard Home starts with its setup on port 3000, and serves its web interface on 80 once set up.
docker run -d --name "$prefix-adguardhome" $publish -p 127.0.0.1::3000/tcp -p 127.0.0.1::80/tcp "$ADGUARDHOME_IMAGE" >/dev/null
docker run -d --name "$prefix-pihole" $publish -p 127.0.0.1::80/tcp \
	-e FTLCONF_webserver_api_password="$password" -e FTLCONF_dns_listeningMode=all "$PIHOLE_IMAGE" >/dev/null

# RouterOS: an x86 machine, emulated unless the container has KVM.
if [ -n "${ROUTEROS:-}" ]; then
	kvm=
	if [ -w /dev/kvm ]; then
		kvm='--device /dev/kvm'
	fi
	# shellcheck disable=SC2086 # The ports are several arguments.
	docker run -d --name "$prefix-routeros" $kvm $publish -p 127.0.0.1::80/tcp -p 127.0.0.1::8728/tcp -p 127.0.0.1::8729/tcp \
		-v ipv6ddns-live-routeros:/cache -e VERSION="$ROUTEROS_VERSION" -e SHA256="$ROUTEROS_SHA256" "$ROUTEROS_RUNNER_IMAGE" sh -euc '
			apk add -q qemu-system-x86_64
			if [ ! -f "/cache/chr-$VERSION.img" ]; then
				wget -q -O /tmp/chr.zip "https://download.mikrotik.com/routeros/$VERSION/chr-$VERSION.img.zip"
				echo "$SHA256  /tmp/chr.zip" | sha256sum -c -s || {
					echo "chr-$VERSION.img.zip is not of the SHA-256 $SHA256" >&2
					exit 1
				}
				unzip -q -o /tmp/chr.zip -d /tmp
				mv "/tmp/chr-$VERSION.img" /cache/
			fi
			cp "/cache/chr-$VERSION.img" /tmp/chr.img
			accel=tcg
			if [ -w /dev/kvm ]; then
				accel=kvm
			fi
			forward=hostfwd=tcp::80-:80,hostfwd=tcp::8728-:8728,hostfwd=tcp::8729-:8729,hostfwd=udp::53-:53
			exec qemu-system-x86_64 -accel "$accel" -m 256 -nographic -drive file=/tmp/chr.img,format=raw,if=virtio \
				-device virtio-net-pci,netdev=net -netdev "user,id=net,$forward"' >/dev/null
fi

# UniFi first, as it takes longest: in the network of its MongoDB, which publishes the port, with
# a user for each of its databases, created at the first start of MongoDB.
if [ -n "${UNIFI:-}" ]; then
	cat >"$work/unifi-mongo.js" <<MONGO
for (const name of ["unifi", "unifi_stat", "unifi_audit"]) {
	db.getSiblingDB(name).createUser({user: "unifi", pwd: "$password", roles: [{role: "dbOwner", db: name}]});
}
MONGO
	docker run -d --name "$prefix-unifi-mongo" -p 127.0.0.1::8443/tcp \
		-v "$work/unifi-mongo.js:/docker-entrypoint-initdb.d/unifi.js:ro" "$MONGO_IMAGE" >/dev/null
	sleep 2
	docker run -d --name "$prefix-unifi" --network "container:$prefix-unifi-mongo" \
		-e MONGO_USER=unifi -e MONGO_PASS="$password" -e MONGO_HOST=127.0.0.1 -e MONGO_PORT=27017 \
		-e MONGO_DBNAME=unifi -e MONGO_AUTHSOURCE=unifi "$UNIFI_IMAGE" >/dev/null
fi

# BIND: the primary of the zone, which accepts updates signed by a TSIG key, plus a record that
# no update touches. Its zone file is copied to where BIND can write its journal.
bind_secret=$(head -c 32 /dev/urandom | base64)
mkdir -p "$work/bind"
cat >"$work/bind/named.conf" <<CONF
options {
	directory "/var/cache/bind";
	listen-on { any; };
	listen-on-v6 { none; };
	recursion no;
	allow-query { any; };
	dnssec-validation no;
};
key "live-key." {
	algorithm hmac-sha256;
	secret "$bind_secret";
};
zone "$zone" {
	type primary;
	file "/var/lib/bind/$zone.zone";
	update-policy { grant live-key. zonesub ANY; };
};
CONF
cat >"$work/bind/$zone.zone" <<ZONE
\$TTL 300
@	IN SOA ns.$zone. hostmaster.$zone. 1 3600 600 86400 60
@	IN NS ns.$zone.
@	IN TXT "keep"
ns	IN A 127.0.0.1
other	IN AAAA 2001:db8::f
live	IN TXT "keep"
ZONE
chmod -R a+rX "$work/bind"
docker run -d --name "$prefix-bind" --platform linux/amd64 $publish -p 127.0.0.1::53/tcp -v "$work/bind:/etc/bind/live:ro" --entrypoint sh "$BIND_IMAGE" -c "
	cp /etc/bind/live/$zone.zone /var/lib/bind/ && chown bind:bind /var/lib/bind/$zone.zone
	exec named -u bind -g -c /etc/bind/live/named.conf" >/dev/null

# OpenWrt boots as on a router, with procd, which a dnsmasq reload goes through: its lan is the
# interface of the container, and the firewall, which has no zone for this machine, stays off.
# A domain section for another name, and a static lease for the name the test writes: an
# update touches neither.
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
# shellcheck disable=SC2086 # The ports are several arguments.
docker run -d --name "$prefix-openwrt" --platform "$openwrt_platform" --privileged $publish -p 127.0.0.1::22/tcp \
	-e PUBKEY="$(cat "$work/key.pub")" "$OPENWRT_IMAGE" sh -c '
		rm -f /etc/rc.d/S*firewall /etc/rc.d/S*odhcpd /etc/rc.d/S*sysntpd /etc/rc.d/S*uhttpd
		address=$(ip -4 -o addr show eth0 | awk "{print \$4}")
		gateway=$(ip -4 route show default | awk "{print \$3}")
		cat >/etc/config/network <<NETWORK
config interface loopback
	option device lo
	option proto static
	list ipaddr 127.0.0.1/8

config interface lan
	option device eth0
	option proto static
	list ipaddr $address
	option gateway $gateway
NETWORK
		cat >>/etc/config/dhcp <<DHCP

config domain fixture_other
	option name other.lan
	option ip 2001:db8::f

config host fixture_host
	option name live.lan
	option ip 192.0.2.99
	option mac 02:00:00:00:00:99
DHCP
		mkdir -p /etc/dropbear
		echo "$PUBKEY" >/etc/dropbear/authorized_keys
		chmod 600 /etc/dropbear/authorized_keys
		exec /sbin/init' >/dev/null

# Technitium: an API token, a primary zone, and a record that no update touches.
technitium=http://127.0.0.1:$(port technitium 5380/tcp)
wait_for Technitium curl -fs "$technitium/api/user/login?user=admin&pass=$password"
token=$(curl -fs "$technitium/api/user/createToken?user=admin&pass=$password&tokenName=live" | json_field token)
technitium_api() {
	path=$1
	shift
	curl -fs "$technitium/api/zones/$path?token=$token&zone=$zone" "$@" | grep -q '"status":"ok"' || {
		echo "live-providers: Technitium refused $path $*" >&2
		exit 1
	}
}
technitium_api create --data-urlencode type=Primary -G
technitium_api records/add -G -d "domain=other.$zone" -d type=AAAA -d ipAddress=2001:db8::f -d ttl=300
export IPV6DDNS_LIVE_TECHNITIUM="{\"url\":\"$technitium\",\"token\":\"$token\",\"zone\":\"$zone\",\"ttl\":\"5m\"}"
export IPV6DDNS_LIVE_TECHNITIUM_DNS="127.0.0.1:$(port technitium 53/udp)"

# Gravity: the token is the one it starts with. An authoritative zone answered from etcd, without
# the memory handler in front of it, which answers only one record per type.
gravity=http://127.0.0.1:$(port gravity 8008/tcp)
gravity_api() {
	path=$1
	shift
	curl -fs -o /dev/null -H "Authorization: Bearer $password" -H 'Content-Type: application/json' "$gravity/api/v1/dns/$path" "$@"
}
wait_for Gravity gravity_api zones
gravity_api "zones?zone=$zone." -d '{"authoritative":true,"handlerConfigs":[{"type":"etcd"}],"defaultTTL":86400,"hook":""}'
gravity_api "zones/records?zone=$zone.&hostname=other&uid=fixture" -d '{"type":"AAAA","data":"2001:db8::f","ttl":300}'
gravity_api "zones/records?zone=$zone.&hostname=live&uid=fixture" -d '{"type":"TXT","data":"keep","ttl":300}'
export IPV6DDNS_LIVE_GRAVITY="{\"url\":\"$gravity\",\"token\":\"$password\",\"zone\":\"$zone\",\"ttl\":\"5m\"}"
export IPV6DDNS_LIVE_GRAVITY_DNS="127.0.0.1:$(port gravity 53/udp)"

# AdGuard Home: its setup, as its first page would do it, and a rewrite owned by someone else.
# It has no upstream for names without a rewrite, so the other names of the zone do not exist.
setup=http://127.0.0.1:$(port adguardhome 3000/tcp)
adguardhome=http://127.0.0.1:$(port adguardhome 80/tcp)
wait_for 'AdGuard Home' curl -fs "$setup/control/install/get_addresses"
curl -fs -o /dev/null -H 'Content-Type: application/json' "$setup/control/install/configure" \
	-d "{\"web\":{\"ip\":\"0.0.0.0\",\"port\":80},\"dns\":{\"ip\":\"0.0.0.0\",\"port\":53},\"username\":\"admin\",\"password\":\"$password\"}"
adguardhome_api() {
	curl -fs -o /dev/null -u "admin:$password" -H 'Content-Type: application/json' "$adguardhome/control/$1" -d "$2"
}
wait_for 'AdGuard Home, set up' adguardhome_api rewrite/add "{\"domain\":\"other.$zone\",\"answer\":\"2001:db8::f\"}"
adguardhome_api filtering/set_rules "{\"rules\":[\"||$zone^\$dnsrewrite=NXDOMAIN;;\"]}"
export IPV6DDNS_LIVE_ADGUARDHOME="{\"url\":\"$adguardhome\",\"username\":\"admin\",\"password\":\"$password\",\"zone\":\"$zone\"}"
export IPV6DDNS_LIVE_ADGUARDHOME_DNS="127.0.0.1:$(port adguardhome 53/udp)"

# Pi-hole: a record owned by someone else, written with a session that is then released, as it
# has few sessions.
pihole=http://127.0.0.1:$(port pihole 80/tcp)
pihole_login() {
	curl -fs -H 'Content-Type: application/json' "$pihole/api/auth" -d "{\"password\":\"$password\"}"
}
# Ready once it accepts the password: each successful try uses one of its few sessions, so the
# first that succeeds is the one used.
tries=0
until sid=$(pihole_login 2>/dev/null | json_field sid) && [ -n "$sid" ]; do
	tries=$((tries + 1))
	if [ "$tries" -gt 240 ]; then
		echo "live-providers: Pi-hole did not take its password within two minutes" >&2
		exit 1
	fi
	sleep 0.5
done
curl -fs -o /dev/null -X PUT -H "X-FTL-SID: $sid" "$pihole/api/config/dns/hosts/2001:db8::f%20other.$zone"
curl -fs -o /dev/null -X DELETE -H "X-FTL-SID: $sid" "$pihole/api/auth"
export IPV6DDNS_LIVE_PIHOLE="{\"url\":\"$pihole\",\"password\":\"$password\",\"zone\":\"$zone\"}"
export IPV6DDNS_LIVE_PIHOLE_DNS="127.0.0.1:$(port pihole 53/udp)"

wait_for BIND docker exec "$prefix-bind" dig +short +tcp @127.0.0.1 "$zone" SOA
export IPV6DDNS_LIVE_RFC2136="{\"server\":\"127.0.0.1:$(port bind 53/tcp)\",\"zone\":\"$zone\",\"ttl\":\"5m\",\"tsig_key\":\"live-key\",\"tsig_secret\":\"$bind_secret\"}"
export IPV6DDNS_LIVE_RFC2136_DNS="127.0.0.1:$(port bind 53/udp)"

# The UniFi Network Application: its first start, set up as its wizard would, with an admin.
# Its certificate is self-signed: the test pins it.
tests="--test live --test live_technitium"
if [ -n "${UNIFI:-}" ]; then
	unifi=https://127.0.0.1:$(port unifi-mongo 8443/tcp)
	tries=0
	until curl -fsk "$unifi/status" 2>/dev/null | grep -q '"up":true'; do
		tries=$((tries + 1))
		if [ "$tries" -gt 600 ]; then
			echo "live-providers: UniFi did not come up within 10 minutes" >&2
			exit 1
		fi
		sleep 1
	done
	curl -fsk -H 'Content-Type: application/json' "$unifi/api/cmd/sitemgr" \
		-d "{\"cmd\":\"add-default-admin\",\"name\":\"admin\",\"email\":\"admin@example.test\",\"x_password\":\"$password\"}" >/dev/null
	curl -fsk -H 'Content-Type: application/json' "$unifi/api/cmd/system" -d '{"cmd":"set-installed"}' >/dev/null
	fingerprint=$(openssl s_client -connect "${unifi#https://}" </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256 -r | cut -d' ' -f1)
	export IPV6DDNS_LIVE_UNIFI="{\"url\":\"$unifi\",\"username\":\"admin\",\"password\":\"$password\",\"zone\":\"$zone\",\"ttl\":\"5m\",\"tls_fingerprint\":\"$fingerprint\"}"
	tests="$tests --test live_unifi"
	echo "live-providers: UniFi Network ($UNIFI_IMAGE)"
fi

# OpenWrt: up once dnsmasq serves and dropbear has made its host keys, whose fingerprints these
# are: the test pins each in turn.
openwrt_ssh=$(port openwrt 22/tcp)
openwrt_scan() {
	ssh-keyscan -t rsa,ed25519 -p "$openwrt_ssh" 127.0.0.1 2>/dev/null | grep -v '^#' >"$work/host_keys"
	[ "$(grep -c . "$work/host_keys")" -eq 2 ]
}
wait_for OpenWrt docker exec "$prefix-openwrt" nslookup other.lan 127.0.0.1
wait_for "OpenWrt's SSH" openwrt_scan
openwrt_host_keys=$(ssh-keygen -lf "$work/host_keys" | awk '{print $2}' | tr '\n' ' ')
export IPV6DDNS_LIVE_OPENWRT="{\"address\":\"127.0.0.1:$openwrt_ssh\",\"username\":\"root\",\"identity_file\":\"$work/key\",\"host_key\":\"${openwrt_host_keys%% *}\",\"zone\":\"lan\"}"
export IPV6DDNS_LIVE_OPENWRT_DNS="127.0.0.1:$(port openwrt 53/udp)"
export IPV6DDNS_LIVE_OPENWRT_HOST_KEYS="$openwrt_host_keys"

# RouterOS: as at its first boot, with the user admin and no password. Over its REST API: its DNS
# answers this machine, a record that no update touches, and a self-signed certificate for the
# API over TLS, which the tests pin.
plugins=
if [ -n "${ROUTEROS:-}" ]; then
	routeros=http://127.0.0.1:$(port routeros 80/tcp)
	routeros_api() {
		path=$1
		shift
		curl -fs -m 60 -u admin: -H 'Content-Type: application/json' "$routeros/rest/$path" "$@"
	}
	tries=0
	until curl -fs -m 5 -u admin: "$routeros/rest/system/resource" >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -gt 300 ]; then
			echo "live-providers: RouterOS did not come up within 5 minutes" >&2
			docker logs --tail 5 "$prefix-routeros" >&2 || true
			exit 1
		fi
		sleep 1
	done
	routeros_api ip/dns/set -d '{"allow-remote-requests":"yes"}' >/dev/null
	routeros_api ip/dns/static/add -d "{\"name\":\"other.$zone\",\"type\":\"AAAA\",\"address\":\"2001:db8::f\"}" >/dev/null
	routeros_api ip/dns/static/add -d "{\"name\":\"live.$zone\",\"type\":\"TXT\",\"text\":\"keep\"}" >/dev/null
	routeros_api certificate/add -d '{"name":"live","common-name":"router.lan","key-size":"prime256v1"}' >/dev/null
	routeros_api certificate/sign -d '{".id":"live"}' >/dev/null
	routeros_api ip/service/set -d '{".id":"api-ssl","certificate":"live"}' >/dev/null
	routeros_fingerprint=$(routeros_api 'certificate?name=live' | json_field fingerprint)
	# Its own addresses, for the plugin: on a bridge with a MAC, one disabled, one on a bridge that
	# is off, which RouterOS marks invalid, and on two WireGuard interfaces, which have no MAC: the
	# test gives the first a virtual one.
	routeros_api interface/bridge/add -d '{"name":"lan","auto-mac":"no","admin-mac":"02:00:00:00:00:01"}' >/dev/null
	routeros_api interface/bridge/add -d '{"name":"off","disabled":"yes"}' >/dev/null
	routeros_api interface/wireguard/add -d '{"name":"wg-live"}' >/dev/null
	routeros_api interface/wireguard/add -d '{"name":"wg-other"}' >/dev/null
	routeros_api ip/address/add -d '{"address":"192.0.2.1/24","interface":"lan"}' >/dev/null
	routeros_api ipv6/address/add -d '{"address":"2001:db8:9::1/64","interface":"lan","advertise":"yes"}' >/dev/null
	routeros_api ipv6/address/add -d '{"address":"2001:db8:9::2/64","interface":"lan","advertise":"no","disabled":"yes"}' >/dev/null
	routeros_api ipv6/address/add -d '{"address":"2001:db8:9::3/64","interface":"off","advertise":"no"}' >/dev/null
	routeros_api ip/address/add -d '{"address":"10.9.0.1/24","interface":"wg-live"}' >/dev/null
	routeros_api ipv6/address/add -d '{"address":"fd00:9::1/64","interface":"wg-live","advertise":"no"}' >/dev/null
	routeros_api ip/address/add -d '{"address":"10.8.0.1/24","interface":"wg-other"}' >/dev/null
	routeros_settings="\"username\":\"admin\",\"password\":\"\",\"zone\":\"$zone\",\"ttl\":\"5m\""
	export IPV6DDNS_LIVE_MIKROTIK="{\"address\":\"127.0.0.1:$(port routeros 8728/tcp)\",$routeros_settings}"
	export IPV6DDNS_LIVE_MIKROTIK_TLS="{\"address\":\"127.0.0.1:$(port routeros 8729/tcp)\",\"tls\":true,\"tls_fingerprint\":\"$routeros_fingerprint\",$routeros_settings}"
	IPV6DDNS_LIVE_MIKROTIK_DNS="127.0.0.1:$(port routeros 53/udp)"
	export IPV6DDNS_LIVE_MIKROTIK_DNS IPV6DDNS_LIVE_MIKROTIK_TLS_DNS="$IPV6DDNS_LIVE_MIKROTIK_DNS"
	plugins=yes
	echo "live-providers: RouterOS $(routeros_api system/resource | json_field version)"
fi

echo "live-providers: BIND ($BIND_IMAGE), Technitium ($TECHNITIUM_IMAGE), Gravity ($GRAVITY_IMAGE), AdGuard Home ($ADGUARDHOME_IMAGE), Pi-hole ($PIHOLE_IMAGE)"
# shellcheck disable=SC2086 # The tests are several arguments.
cargo test --locked -p providers $tests -- --nocapture --test-threads=1 "$@"
# The static lease for the name the test wrote is unchanged.
lease=$(docker exec "$prefix-openwrt" uci get dhcp.fixture_host.ip)
if [ "$lease" != 192.0.2.99 ]; then
	echo "live-providers: the static lease of live.lan was changed: its address is ${lease:-gone}" >&2
	exit 1
fi
if [ -n "$plugins" ]; then
	cargo test --locked -p plugins --test live_mikrotik -- --nocapture "$@"
fi
