#!/bin/sh
# Tests the plugins against real servers, each in a container removed at the end: a Linux router
# read over SSH, which is the OpenSSH server on Alpine, and the self-hosted UniFi Network
# Application, with its MongoDB.
#
#   tools/live-plugins.sh [arguments for the test binary, such as a test name]
#
# UniFi takes minutes to come up: SKIP_UNIFI=1 leaves it out. It needs Docker, curl, openssl,
# ssh-keygen and cargo. The images are pinned here.
set -eu
cd "$(dirname "$0")/.."

UNIFI_IMAGE=${UNIFI_IMAGE:-lscr.io/linuxserver/unifi-network-application:10.6.109-ls155@sha256:053a608b25f578bb92b7b4f59e3835f6cc6dd0c7500c30b24ac0e27e1742ab20}
MONGO_IMAGE=${MONGO_IMAGE:-mongo@sha256:41e8195b2791692695e1dc9bd21cd51d0a3af05fff8ace9304a5c1acf94f1ae1}

prefix=ipv6ddns-live-plugins-$$
password=live-$$
work=$(mktemp -d)

cleanup() {
	docker stop "$prefix-ssh" >/dev/null 2>&1 || true
	docker rm -f "$prefix-unifi" "$prefix-unifi-mongo" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

# UniFi first, as it takes longest: in the network of its MongoDB, which publishes the port, with
# a user for each of its databases, created at the first start of MongoDB.
if [ -z "${SKIP_UNIFI:-}" ]; then
	cat >"$work/unifi-mongo.js" <<MONGO
for (const name of ["unifi", "unifi_stat", "unifi_audit"]) {
	db.getSiblingDB(name).createUser({user: "unifi", pwd: "$password", roles: [{role: "dbOwner", db: name}]});
}
MONGO
	docker run -d --name "$prefix-unifi-mongo" -p 127.0.0.1::8443/tcp \
		-v "$work/unifi-mongo.js:/docker-entrypoint-initdb.d/unifi.js:ro" "$MONGO_IMAGE" >/dev/null
	sleep 2
	if [ "$(docker inspect -f '{{.State.Running}}' "$prefix-unifi-mongo")" != true ]; then
		echo "live-plugins: MongoDB, of UniFi, ended:" >&2
		docker logs --tail 40 "$prefix-unifi-mongo" 2>&1 | sed 's/^/  mongo: /' >&2
		exit 1
	fi
	docker run -d --name "$prefix-unifi" --network "container:$prefix-unifi-mongo" \
		-e MONGO_USER=unifi -e MONGO_PASS="$password" -e MONGO_HOST=127.0.0.1 -e MONGO_PORT=27017 \
		-e MONGO_DBNAME=unifi -e MONGO_AUTHSOURCE=unifi "$UNIFI_IMAGE" >/dev/null
fi

docker build -q -t ipv6ddns-live-ssh - <<'DOCKERFILE' >/dev/null
FROM alpine:3
RUN apk add --no-cache openssh iproute2 && ssh-keygen -A \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
DOCKERFILE

docker run -d --rm --name "$prefix-ssh" --cap-add NET_ADMIN -p 127.0.0.1::22/tcp \
	--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
	ipv6ddns-live-ssh >/dev/null
port=$(docker port "$prefix-ssh" 22/tcp | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1)

ssh-keygen -q -t ed25519 -N '' -f "$work/id"
docker exec -i "$prefix-ssh" sh -c "echo 'root:$password' | chpasswd 2>/dev/null; mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys" <"$work/id.pub"
# What the router knows: a confirmed neighbor, an unconfirmed one, a dnsmasq lease, and a Kea
# lease in its memfile, named as NixOS names it. And its own addresses: on an interface with a
# MAC, on a WireGuard one, which has none and is given one, and on a tunnel, which has none and
# is not given one.
docker exec "$prefix-ssh" sh -c "
	ip neigh add 192.0.2.9 lladdr 02:00:00:00:00:09 dev eth0 nud permanent
	ip neigh add 192.0.2.10 lladdr 02:00:00:00:00:0a dev eth0 nud stale
	echo '1700003600 02:00:00:00:00:09 192.0.2.9 laptop *' > /tmp/dhcp.leases
	mkdir -p /var/lib/kea
	printf '%s\\n' address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state \\
		192.0.2.20,02:00:00:00:00:14,,86400,1800000000,1,0,0,printer,0 > /var/lib/kea/dhcp4.leases
	ip link add lan0 address 02:00:00:00:00:01 type dummy && ip link set lan0 up
	ip addr add 192.0.2.1/24 dev lan0 && ip -6 addr add 2001:db8:9::1/64 dev lan0 nodad
	ip link add wg0 type wireguard && ip link set wg0 up && ip -6 addr add fd00:9::1/64 dev wg0
	ip link add wan0 type ipip local 127.0.0.1 remote 127.0.0.2 && ip link set wan0 up
	ip addr add 198.51.100.7/32 dev wan0"

fingerprint() {
	docker exec "$prefix-ssh" ssh-keygen -lf "/etc/ssh/ssh_host_$1_key.pub" | cut -d' ' -f2
}

tries=0
until docker logs "$prefix-ssh" 2>&1 | grep -q 'Server listening'; do
	tries=$((tries + 1))
	if [ "$tries" -gt 30 ]; then
		echo "live-plugins: the SSH server did not start within 30 seconds" >&2
		exit 1
	fi
	sleep 1
done

# The UniFi Network Application: its first start, set up as its wizard would, with an admin.
# Its certificate is self-signed: the test pins it.
if [ -z "${SKIP_UNIFI:-}" ]; then
	unifi=https://127.0.0.1:$(docker port "$prefix-unifi-mongo" 8443/tcp | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1)
	tries=0
	until curl -fsk "$unifi/status" 2>/dev/null | grep -q '"up":true'; do
		tries=$((tries + 1))
		if [ "$tries" -gt 600 ]; then
			echo "live-plugins: UniFi did not come up within 10 minutes" >&2
			docker logs --tail 20 "$prefix-unifi" 2>&1 | sed 's/^/  unifi: /' >&2
			exit 1
		fi
		sleep 1
	done
	curl -fsk -H 'Content-Type: application/json' "$unifi/api/cmd/sitemgr" \
		-d "{\"cmd\":\"add-default-admin\",\"name\":\"admin\",\"email\":\"admin@example.test\",\"x_password\":\"$password\"}" >/dev/null
	curl -fsk -H 'Content-Type: application/json' "$unifi/api/cmd/system" -d '{"cmd":"set-installed"}' >/dev/null
	unifi_fingerprint=$(openssl s_client -connect "${unifi#https://}" </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256 -r | cut -d' ' -f1)
	echo "live-plugins: UniFi Network ($UNIFI_IMAGE)"
	export IPV6DDNS_LIVE_UNIFI="{\"url\":\"$unifi\",\"username\":\"admin\",\"password\":\"$password\",\"tls_fingerprint\":\"$unifi_fingerprint\"}"
fi

echo "live-plugins: SSH (OpenSSH on Alpine)"
export IPV6DDNS_LIVE_SSH="{\"address\":\"127.0.0.1:$port\",\"username\":\"root\",\"password\":\"$password\",\"identity_file\":\"$work/id\",\"ed25519\":\"$(fingerprint ed25519)\",\"rsa\":\"$(fingerprint rsa)\",\"ecdsa\":\"$(fingerprint ecdsa)\"}"
cargo test --locked -p plugins --test live_ssh --test live_unifi -- --nocapture "$@"
