#!/bin/sh
# Gets a certificate over ACME against Pebble, the test server of Let's Encrypt, with BIND as the
# provider of the zone and as the server Pebble queries: each in a container removed at the end,
# so the whole test runs without any account.
#
#   tools/live-acme.sh [arguments for the test binary]
#
# It needs Docker and cargo.
set -eu
cd "$(dirname "$0")/.."

# The ISC image is amd64 only.
BIND_IMAGE=${BIND_IMAGE:-internetsystemsconsortium/bind9:9.20@sha256:978201d91548ec63c3b1c1befd5e6a3c9fa127f79f9058fd82d8e3493fe90ce1}
PEBBLE_IMAGE=${PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble:2.8.0@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b}

prefix=ipv6ddns-live-acme-$$
zone=live-acme.example
other=live-other.example
work=$(mktemp -d)

cleanup() {
	docker rm -f "$prefix-bind" "$prefix-pebble" >/dev/null 2>&1 || true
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
			echo "live-acme: $what did not come up within two minutes" >&2
			docker logs "$prefix-bind" 2>&1 | tail -n 20 >&2
			docker logs "$prefix-pebble" 2>&1 | tail -n 20 >&2
			exit 1
		fi
		sleep 0.5
	done
}

# BIND: the primary of the zone, which accepts updates signed by a TSIG key.
bind_secret=$(head -c 32 /dev/urandom | base64)
mkdir -p "$work/bind"
cat >"$work/bind/named.conf" <<CONF
options {
	directory "/var/cache/bind";
	listen-on { any; };
	listen-on-v6 { none; };
	# As the resolver Pebble asks: it follows the other domain's CNAME into the zone.
	recursion yes;
	allow-recursion { any; };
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
zone "$other" {
	type primary;
	file "/var/lib/bind/$other.zone";
};
CONF
cat >"$work/bind/$zone.zone" <<ZONE
\$TTL 300
@	IN SOA ns.$zone. hostmaster.$zone. 1 3600 600 86400 60
@	IN NS ns.$zone.
ns	IN A 127.0.0.1
ZONE
# Another domain, which no key can change: the challenge name of its name is a CNAME into the zone.
cat >"$work/bind/$other.zone" <<ZONE
\$TTL 300
@	IN SOA ns.$zone. hostmaster.$zone. 1 3600 600 86400 60
@	IN NS ns.$zone.
_acme-challenge.dns	IN CNAME alias.$zone.
ZONE
chmod -R a+rX "$work/bind"
docker run -d --name "$prefix-bind" --platform linux/amd64 -p 127.0.0.1::53/udp -p 127.0.0.1::53/tcp -v "$work/bind:/etc/bind/live:ro" --entrypoint sh "$BIND_IMAGE" -c "
	cp /etc/bind/live/$zone.zone /etc/bind/live/$other.zone /var/lib/bind/ && chown bind:bind /var/lib/bind/$zone.zone /var/lib/bind/$other.zone
	exec named -u bind -g -c /etc/bind/live/named.conf" >/dev/null
wait_for BIND docker exec "$prefix-bind" dig +short +tcp @127.0.0.1 "$zone" SOA
bind_address=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$prefix-bind")

# Pebble: it asks BIND for the challenge records, and checks them as Let's Encrypt does.
# Its own certificate is from an authority of its own, which the test is told to trust.
docker run -d --name "$prefix-pebble" -p 127.0.0.1::14000/tcp -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
	"$PEBBLE_IMAGE" -config /test/config/pebble-config.json -dnsserver "$bind_address:53" >/dev/null
directory="https://127.0.0.1:$(port pebble 14000/tcp)/dir"
wait_for Pebble curl -fsk "$directory"
docker cp "$prefix-pebble:/test/certs/pebble.minica.pem" "$work/pebble-root.pem" >/dev/null

export IPV6DDNS_LIVE_ACME="{\"directory\":\"$directory\",\"root\":\"$work/pebble-root.pem\",\"zone\":\"live\",\"names\":[\"acme\",\"*.acme\"],\"email\":\"live@$zone\"}"
export IPV6DDNS_LIVE_ACME_ALIAS="{\"directory\":\"$directory\",\"root\":\"$work/pebble-root.pem\",\"zone\":\"live\",\"names\":[\"dns.$other.\"],\"alias\":\"alias\"}"
export IPV6DDNS_LIVE_RFC2136="{\"server\":\"127.0.0.1:$(port bind 53/tcp)\",\"zone\":\"$zone\",\"ttl\":\"5m\",\"tsig_key\":\"live-key\",\"tsig_secret\":\"$bind_secret\"}"
IPV6DDNS_LIVE_RFC2136_DNS="127.0.0.1:$(port bind 53/udp)"
export IPV6DDNS_LIVE_RFC2136_DNS

echo "live-acme: Pebble ($PEBBLE_IMAGE), BIND ($BIND_IMAGE)"
cargo test --locked -p ipv6ddns --test live_acme -- --nocapture "$@"
