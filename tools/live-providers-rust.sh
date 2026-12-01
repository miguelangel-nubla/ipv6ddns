#!/bin/sh
# The providers of the Rust rewrite against the real servers, each in a container that is
# removed at the end: Technitium DNS Server, Gravity, AdGuard Home, Pi-hole and BIND. Each
# provider writes, and its server's own DNS is asked what it answers.
#
#   tools/live-providers-rust.sh [the arguments of the test binary, as a test's name]
#
# It needs Docker, curl and cargo. The images are those of tools/live-providers.sh, pinned.
set -eu
cd "$(dirname "$0")/.."

TECHNITIUM_IMAGE=${TECHNITIUM_IMAGE:-technitium/dns-server:15.6.2@sha256:eb48ac5c135f4ab936b536f74f853d53e15ab39ef37fdbc9598a089b90d9f245}
GRAVITY_IMAGE=${GRAVITY_IMAGE:-ghcr.io/beryju/gravity:v0.34.0@sha256:477047a127d07a5c5d96691a668939e74ab7a348aa8e766b5ba9c35b30135acc}
ADGUARDHOME_IMAGE=${ADGUARDHOME_IMAGE:-adguard/adguardhome:v1.0.0@sha256:f00a586f0d1caa74f149340bfb225014960310488ffa838406b89256900a96c2}
# ISC's image is of amd64 alone.
BIND_IMAGE=${BIND_IMAGE:-internetsystemsconsortium/bind9:9.20@sha256:978201d91548ec63c3b1c1befd5e6a3c9fa127f79f9058fd82d8e3493fe90ce1}
PIHOLE_IMAGE=${PIHOLE_IMAGE:-pihole/pihole:2026.11.0@sha256:66c798d79a95c2691f280329c3611dba1746117c61c9f331907ca35a06a52778}

prefix=ipv6ddns-live-rust-$$
password=live-$$
zone=live-rust.example
servers="technitium gravity adguardhome pihole bind"
work=$(mktemp -d)

cleanup() {
	for server in $servers; do
		docker rm -f "$prefix-$server" >/dev/null 2>&1 || true
	done
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

# port <server> <port/protocol>: where this machine has that port of the server's.
port() {
	docker port "$prefix-$1" "$2" | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1
}

# wait_for <what> <command...>: until the command succeeds, for two minutes at the most.
wait_for() {
	what=$1
	shift
	tries=0
	until "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -gt 240 ]; then
			echo "live-providers-rust: $what did not come up within two minutes" >&2
			docker ps -a --filter "name=$prefix-" --format '{{.Names}}: {{.Status}}' >&2
			exit 1
		fi
		sleep 0.5
	done
}

# The value of a key of the JSON on standard input, of a text value.
json_field() {
	sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"
}

publish='-p 127.0.0.1::53/udp'

# They all start at once, and are set up as each comes up.
docker run -d --name "$prefix-technitium" $publish -p 127.0.0.1::5380/tcp \
	-e DNS_SERVER_ADMIN_PASSWORD="$password" "$TECHNITIUM_IMAGE" >/dev/null
docker run -d --name "$prefix-gravity" $publish -p 127.0.0.1::8008/tcp \
	-e ADMIN_PASSWORD="$password" -e ADMIN_TOKEN="$password" "$GRAVITY_IMAGE" >/dev/null
# AdGuard Home starts with its setup, on port 3000, and has its web interface on 80 once set up.
docker run -d --name "$prefix-adguardhome" $publish -p 127.0.0.1::3000/tcp -p 127.0.0.1::80/tcp "$ADGUARDHOME_IMAGE" >/dev/null
docker run -d --name "$prefix-pihole" $publish -p 127.0.0.1::80/tcp \
	-e FTLCONF_webserver_api_password="$password" -e FTLCONF_dns_listeningMode=all "$PIHOLE_IMAGE" >/dev/null

# BIND: the primary of the zone, which takes the updates a TSIG key signs, with a record that
# is none of an update's. Its zone file is copied where BIND can write its journal.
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

# Technitium: an API token, a primary zone, and a record that is none of an update's.
technitium=http://127.0.0.1:$(port technitium 5380/tcp)
wait_for Technitium curl -fs "$technitium/api/user/login?user=admin&pass=$password"
token=$(curl -fs "$technitium/api/user/createToken?user=admin&pass=$password&tokenName=live" | json_field token)
technitium_api() {
	path=$1
	shift
	curl -fs "$technitium/api/zones/$path?token=$token&zone=$zone" "$@" | grep -q '"status":"ok"' || {
		echo "live-providers-rust: Technitium refused $path $*" >&2
		exit 1
	}
}
technitium_api create --data-urlencode type=Primary -G
technitium_api records/add -G -d "domain=other.$zone" -d type=AAAA -d ipAddress=2001:db8::f -d ttl=300
export IPV6DDNS_LIVE_TECHNITIUM="{\"url\":\"$technitium\",\"token\":\"$token\",\"zone\":\"$zone\",\"ttl\":\"5m\"}"
export IPV6DDNS_LIVE_TECHNITIUM_DNS="127.0.0.1:$(port technitium 53/udp)"

# Gravity: the token is the one it starts with. An authoritative zone that answers from etcd,
# without the memory handler in front of it, which answers one record of each type.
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

# AdGuard Home: its setup, as its first page would do it, and a rewrite that is another's. It
# has no server to ask for what it has no rewrite of: the zone's other names are none.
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

# Pi-hole: a record that is another's, written with a session that is given back, as it has
# few of them.
pihole=http://127.0.0.1:$(port pihole 80/tcp)
pihole_login() {
	curl -fs -H 'Content-Type: application/json' "$pihole/api/auth" -d "{\"password\":\"$password\"}"
}
# Ready once it takes the password: each try that works takes one of its few sessions, so the
# first that does is the one used.
tries=0
until sid=$(pihole_login 2>/dev/null | json_field sid) && [ -n "$sid" ]; do
	tries=$((tries + 1))
	if [ "$tries" -gt 240 ]; then
		echo "live-providers-rust: Pi-hole did not take its password within two minutes" >&2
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

echo "live-providers-rust: BIND ($BIND_IMAGE), Technitium ($TECHNITIUM_IMAGE), Gravity ($GRAVITY_IMAGE), AdGuard Home ($ADGUARDHOME_IMAGE), Pi-hole ($PIHOLE_IMAGE)"
cargo test --locked -p providers --test live --test live_technitium -- --nocapture --test-threads=1 "$@"
