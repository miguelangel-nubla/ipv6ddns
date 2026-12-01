#!/bin/sh
# The device of crates/esphome against aioesphomeapi, the library Home Assistant itself
# speaks to ESPHome devices with: in a container that is removed at the end.
#
#   tools/live-esphome-rust.sh
#
# It needs Docker, xxd and cargo.
set -eu
cd "$(dirname "$0")/.."

PYTHON_IMAGE=${PYTHON_IMAGE:-python:3.13-slim}
AIOESPHOMEAPI=${AIOESPHOMEAPI:-aioesphomeapi}
work=$(mktemp -d)
keyed=0
bare=0
cleanup() {
	[ "$keyed" = 0 ] || kill "$keyed" 2>/dev/null || true
	[ "$bare" = 0 ] || kill "$bare" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

cargo build --locked -q -p esphome --example device
hex=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
key=$(printf '%s' "$hex" | xxd -r -p | base64)
target/debug/examples/device 16053 "$hex" >"$work/keyed.log" 2>&1 &
keyed=$!
target/debug/examples/device 16054 none >"$work/bare.log" 2>&1 &
bare=$!
sleep 1

docker run --rm --add-host host.docker.internal:host-gateway -v "$PWD/tools/esphome-client.py:/client.py:ro" "$PYTHON_IMAGE" sh -c "
	pip install -q --root-user-action=ignore '$AIOESPHOMEAPI' && pip show aioesphomeapi | sed -n 's/^Version: /live-esphome-rust: aioesphomeapi /p' && python /client.py host.docker.internal 16053 '$key' 16054"

# What the devices were told by their clients.
fail() {
	echo "live-esphome-rust: $1" >&2
	cat "$work/keyed.log" "$work/bare.log" >&2
	exit 1
}
grep -q 'Pressed("update_now")' "$work/keyed.log" || fail "the press of the button did not reach the device"
grep -q 'entity: "sensor.router_wan_ip", attribute: "", state: "203.0.113.7"' "$work/keyed.log" || fail "the state of Home Assistant's did not reach the device"
grep -q 'entity: "sensor.router", attribute: "wan_ip", state: "203.0.113.8"' "$work/keyed.log" || fail "the state of an attribute did not reach the device"
grep -q 'a key was given' "$work/bare.log" || fail "the key did not reach the device"
grep -q 'the key was taken away' "$work/bare.log" || fail "the device was not told that its key is taken away"
if grep -q 'Pressed' "$work/bare.log"; then fail "a client without the key pressed the button"; fi
echo "live-esphome-rust: the devices were told what their clients did, and nothing by one without the key"
