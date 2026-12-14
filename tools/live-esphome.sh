#!/bin/sh
# Tests the device of crates/esphome, and then ipv6ddns itself, against aioesphomeapi, the
# library Home Assistant uses to talk to ESPHome devices: in a container removed at the end.
#
#   tools/live-esphome.sh
#
# It needs Docker, xxd, dig and cargo, and on Linux, unless run as root, sudo.
set -eu
cd "$(dirname "$0")/.."

PYTHON_IMAGE=${PYTHON_IMAGE:-python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7}
AIOESPHOMEAPI=${AIOESPHOMEAPI:-aioesphomeapi==46.33.0}
work=$(mktemp -d)
# On Linux, ipv6ddns starts as root and gives it up for its user, 65532: run as another user,
# this starts it with sudo, and uses sudo to read and remove what that user came to own.
root=""
if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 0 ]; then
	root=sudo
fi
# The user it runs as may pass through to its state folder, and reads nothing else there.
chmod 711 "$work"
keyed=0
bare=0
program=0
cleanup() {
	[ "$program" = 0 ] || $root kill "$program" 2>/dev/null || true
	[ "$keyed" = 0 ] || kill "$keyed" 2>/dev/null || true
	[ "$bare" = 0 ] || kill "$bare" 2>/dev/null || true
	$root rm -rf "$work"
}
trap cleanup EXIT INT TERM

cargo build --locked -q -p esphome --example device
cargo build --locked -q -p ipv6ddns
hex=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
key=$(printf '%s' "$hex" | xxd -r -p | base64)
target/debug/examples/device 16053 "$hex" >"$work/keyed.log" 2>&1 &
keyed=$!
target/debug/examples/device 16054 none >"$work/bare.log" 2>&1 &
bare=$!
sleep 1

# ipv6ddns itself: its device waits for its key, and a source reads a Home Assistant entity,
# whose addresses go to a name of its resolver.
mkdir -p "$work/state"
cat >"$work/config.yaml" <<CONF
state_dir: state
listeners:
  ha:
    listen:
      - esphome://16055
      - http://127.0.0.1:18661
  dns:
    listen:
      - dns://127.0.0.1:5360
homeassistant:
  listeners:
    - ha
  key_provisioning: true
  announce: false
resolvers:
  lan:
    listeners:
      - dns
    upstream: 127.0.0.1:1
sources:
  wan:
    type: homeassistant
    entity: sensor.router_wan_ip
zones:
  home:
    provider: resolver
    zone: lan.example.com
tasks:
  vpn:
    sources:
      - wan
    names:
      home:
        - vpn
web:
  listeners:
    - ha
CONF
$root target/debug/ipv6ddns --config "$work/config.yaml" >"$work/program.log" 2>&1 &
program=$!
sleep 2
if ! $root kill -0 "$program" 2>/dev/null; then
	echo "live-esphome: ipv6ddns ended at its start:" >&2
	cat "$work/program.log" >&2
	exit 1
fi

docker run --rm --add-host host.docker.internal:host-gateway -v "$PWD/tools:/tools:ro" "$PYTHON_IMAGE" sh -c "
	pip install -q --root-user-action=ignore '$AIOESPHOMEAPI' && pip show aioesphomeapi | sed -n 's/^Version: /live-esphome: aioesphomeapi /p' &&
	python /tools/esphome-client.py host.docker.internal 16053 '$key' 16054 && python /tools/esphome-program.py host.docker.internal 16055"

# What the devices were told by their clients.
fail() {
	echo "live-esphome: $1" >&2
	cat "$work/keyed.log" "$work/bare.log" "$work/program.log" >&2
	exit 1
}
grep -q 'Pressed("update_now")' "$work/keyed.log" || fail "the press of the button did not reach the device"
grep -q 'entity: "sensor.router_wan_ip", attribute: "", state: "203.0.113.7"' "$work/keyed.log" || fail "the state of Home Assistant's did not reach the device"
grep -q 'entity: "sensor.router", attribute: "wan_ip", state: "203.0.113.8"' "$work/keyed.log" || fail "the state of an attribute did not reach the device"
grep -q 'a key was given' "$work/bare.log" || fail "the key did not reach the device"
grep -q 'the key was taken away' "$work/bare.log" || fail "the device was not told that its key is taken away"
if grep -q 'Pressed' "$work/bare.log"; then fail "a client without the key pressed the button"; fi
echo "live-esphome: the devices were told what their clients did, and nothing by one without the key"

# What ipv6ddns did with it: the key kept, the name answered, and every name it was asked to write.
$root grep -q '"key"' "$work/state/homeassistant.state" || fail "the key Home Assistant gave is not in the state file"
answer=$(dig +short -p 5360 @127.0.0.1 vpn.lan.example.com A)
[ "$answer" = 203.0.113.7 ] || fail "the name does not have the entity's address: it answers ${answer:-nothing}"
grep -q 'Home Assistant asked to write every name again now' "$work/program.log" || fail "the button did not reach ipv6ddns"
echo "live-esphome: ipv6ddns kept its key, gave the entity's address to a name, and took the press of its button"
