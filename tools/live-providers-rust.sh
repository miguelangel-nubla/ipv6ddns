#!/bin/sh
# The providers of the Rust rewrite against the real servers, each in a container that is
# removed at the end. So far: Technitium DNS Server.
#
#   tools/live-providers-rust.sh [the arguments of the test binary, as a test's name]
#
# It needs Docker, curl and cargo. The images are those of tools/live-providers.sh, pinned.
set -eu
cd "$(dirname "$0")/.."

TECHNITIUM_IMAGE=${TECHNITIUM_IMAGE:-technitium/dns-server:15.6.2@sha256:eb48ac5c135f4ab936b536f74f853d53e15ab39ef37fdbc9598a089b90d9f245}

prefix=ipv6ddns-live-rust-$$
password=live-$$
zone=live-rust.example

cleanup() {
	docker stop "$prefix-technitium" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# The value of a key of the JSON on standard input, of a text value.
json_field() {
	sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"
}

docker run -d --rm --name "$prefix-technitium" -p 127.0.0.1::5380/tcp \
	-e DNS_SERVER_ADMIN_PASSWORD="$password" "$TECHNITIUM_IMAGE" >/dev/null
port=$(docker port "$prefix-technitium" 5380/tcp | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1)
technitium=http://127.0.0.1:$port

tries=0
until curl -fs "$technitium/api/user/login?user=admin&pass=$password" >/dev/null 2>&1; do
	tries=$((tries + 1))
	if [ "$tries" -gt 60 ]; then
		echo "live-providers-rust: Technitium did not start within a minute" >&2
		exit 1
	fi
	sleep 1
done
token=$(curl -fs "$technitium/api/user/createToken?user=admin&pass=$password&tokenName=live" | json_field token)
curl -fs "$technitium/api/zones/create?token=$token&zone=$zone&type=Primary" | grep -q '"status":"ok"' || {
	echo "live-providers-rust: Technitium refused to make the zone $zone" >&2
	exit 1
}

echo "live-providers-rust: Technitium ($TECHNITIUM_IMAGE)"
export IPV6DDNS_LIVE_TECHNITIUM="{\"url\":\"$technitium\",\"token\":\"$token\",\"zone\":\"$zone\",\"ttl\":\"5m\"}"
cargo test --locked -p providers --test live_technitium -- --nocapture "$@"
