#!/bin/sh
# The plugins of the Rust rewrite against the real servers, each in a container that is removed
# at the end. So far: a Linux router read over SSH, which is OpenSSH's server on Alpine.
#
#   tools/live-plugins-rust.sh [the arguments of the test binary, as a test's name]
#
# It needs Docker, ssh-keygen and cargo.
set -eu
cd "$(dirname "$0")/.."

prefix=ipv6ddns-live-plugins-$$
password=live-$$
work=$(mktemp -d)

cleanup() {
	docker stop "$prefix-ssh" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

docker build -q -t ipv6ddns-live-ssh - <<'DOCKERFILE' >/dev/null
FROM alpine:3
RUN apk add --no-cache openssh iproute2 && ssh-keygen -A \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
DOCKERFILE

docker run -d --rm --name "$prefix-ssh" --cap-add NET_ADMIN -p 127.0.0.1::22/tcp ipv6ddns-live-ssh >/dev/null
port=$(docker port "$prefix-ssh" 22/tcp | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1)

ssh-keygen -q -t ed25519 -N '' -f "$work/id"
docker exec -i "$prefix-ssh" sh -c "echo 'root:$password' | chpasswd 2>/dev/null; mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys" <"$work/id.pub"
# What the router knows: a neighbor it confirmed, one it did not, and a lease.
docker exec "$prefix-ssh" sh -c "
	ip neigh add 192.0.2.9 lladdr 02:00:00:00:00:09 dev eth0 nud permanent
	ip neigh add 192.0.2.10 lladdr 02:00:00:00:00:0a dev eth0 nud stale
	echo '1700003600 02:00:00:00:00:09 192.0.2.9 laptop *' > /tmp/dhcp.leases"

fingerprint() {
	docker exec "$prefix-ssh" ssh-keygen -lf "/etc/ssh/ssh_host_$1_key.pub" | cut -d' ' -f2
}

tries=0
until docker logs "$prefix-ssh" 2>&1 | grep -q 'Server listening'; do
	tries=$((tries + 1))
	if [ "$tries" -gt 30 ]; then
		echo "live-plugins-rust: the SSH server did not start within 30 seconds" >&2
		exit 1
	fi
	sleep 1
done

echo "live-plugins-rust: SSH (OpenSSH on Alpine)"
export IPV6DDNS_LIVE_SSH="{\"address\":\"127.0.0.1:$port\",\"username\":\"root\",\"password\":\"$password\",\"identity_file\":\"$work/id\",\"ed25519\":\"$(fingerprint ed25519)\",\"rsa\":\"$(fingerprint rsa)\",\"ecdsa\":\"$(fingerprint ecdsa)\"}"
cargo test --locked -p plugins --test live_ssh -- --nocapture "$@"
