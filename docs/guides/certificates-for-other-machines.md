# Certificates for other machines

Your NAS, a reverse proxy or any other machine can get a certificate from Let's Encrypt for its name, such as `nas.lan.example.com`, with the DNS challenge. Its ACME client (certbot, lego or acme.sh) sends the challenge's TXT record to ipv6ddns, signed with its own key. ipv6ddns writes the record at your public zone's provider, as it does for its [own certificates](../dns-encryption.md#a-certificate-from-lets-encrypt).

So the machine never holds your DNS provider's token. Its key can write the challenges for its own names, and nothing else. Nothing about the name needs to be public, except the certificate itself, which every certificate authority logs.

## What you need

- ipv6ddns running with a [resolver](../resolver.md), here on `192.168.1.2`.
- Your public zone, in `zones`, at a provider where ipv6ddns can write TXT records: `cloudflare`, `desec`, `digitalocean`, `duckdns`, `gandi`, `hetzner`, `ovh`, `porkbun`, `rfc2136` or `route53`. Here, Cloudflare, with `example.com`.
- On the machine, an ACME client that speaks RFC 2136: certbot with its `dns-rfc2136` plugin, lego, or acme.sh with `nsupdate`.

## The configuration

Make a key for the machine, on any machine with BIND's tools:

```
tsig-keygen -a hmac-sha256 nas
```

It prints the key. Its secret is the base64 after `secret`: put it in a file beside the configuration, `tsig_nas`.

```yaml
zones:
  public:
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com

listeners:
  home:
    listen:
      - dns://192.168.1.2

resolvers:
  home:
    listeners:
      - home
    upstream:
      - 1.1.1.1
    updates:
      keys:
        nas:
          secret: ${file:tsig_nas}
          permissions:
            - challenges:
                zone: public
                names:
                  - nas.lan
                  - "*.nas.lan"
```

- **`keys.nas`** is the key, under the name the client uses for it.
- **`challenges`** lets it write the DNS challenge's TXT records, `_acme-challenge.nas.lan.example.com`, at the provider of the zone `public`. The names are relative to that zone. A wildcard shares its parent's challenge, so `*.nas.lan` allows nothing more than `nas.lan` does, but listing it records what the certificate is for.
- **Who may send.** The key works from wherever the resolver's `allow` permits, by default anywhere that can reach the resolver. To narrow it, give the key its own `allow`: see [where updates may come from](../local-zones.md#where-updates-may-come-from).

Restart ipv6ddns. Its log says nothing more until the first update.

## The client

### certbot

Install the plugin: `apt install python3-certbot-dns-rfc2136`, or the `certbot/dns-rfc2136` container. Write its settings, `/etc/letsencrypt/rfc2136.ini`, readable by root alone:

```
dns_rfc2136_server = 192.168.1.2
dns_rfc2136_port = 53
dns_rfc2136_name = nas
dns_rfc2136_secret = <the secret of tsig_nas>
dns_rfc2136_algorithm = HMAC-SHA256
dns_rfc2136_sign_query = true
```

```
certbot certonly --dns-rfc2136 --dns-rfc2136-credentials /etc/letsencrypt/rfc2136.ini \
  --dns-rfc2136-propagation-seconds 30 -d nas.lan.example.com -d '*.nas.lan.example.com'
```

- **`dns_rfc2136_server`** is an address: certbot's plugin takes no name.
- **`sign_query = true`** is required: certbot finds the zone with SOA queries, and ipv6ddns answers those for the key's names only when they are signed.
- **`--dns-rfc2136-propagation-seconds`** is how long certbot waits before Let's Encrypt checks. ipv6ddns replies once the provider has accepted the record; 30 seconds gives the provider's servers time to serve it.

certbot renews by itself, with the same settings.

### lego

```
DNSUPDATE_NAMESERVER=192.168.1.2:53 \
DNSUPDATE_TSIG_KEY=nas \
DNSUPDATE_TSIG_SECRET=<the secret of tsig_nas> \
DNSUPDATE_TSIG_ALGORITHM=hmac-sha256. \
lego run --email you@example.com --dns dnsupdate --domains nas.lan.example.com
```

lego finds the zone through public DNS, and checks the record itself before Let's Encrypt does, through the machine's own DNS servers. If those cache, that check can fail: see [the record doesn't show](#common-problems). Give it a public resolver to ask, `--dns.resolvers 1.1.1.1:53`, and it sees the record as Let's Encrypt does. Before lego 5, the provider was `rfc2136`, with variables `RFC2136_NAMESERVER` and so on.

### acme.sh

Write the key as BIND does, `/etc/acme/nas.key`:

```
key "nas" {
	algorithm hmac-sha256;
	secret "<the secret of tsig_nas>";
};
```

```
NSUPDATE_SERVER=192.168.1.2 NSUPDATE_KEY=/etc/acme/nas.key \
acme.sh --issue --dns dns_nsupdate -d nas.lan.example.com
```

## Check that it works

The client says it got the certificate. ipv6ddns logs each record it wrote and removed:

```
key nas: an update of its challenges changed _acme-challenge.nas.lan.example.com
```

The web report lists the key under the resolver, with the updates applied and refused. `/status.json` has them too, with the key's last update. If nothing is logged, the client's updates don't reach ipv6ddns: check `dns_rfc2136_server`, and that the machine is in the key's `allow`.

## Common problems

- **`NOTAUTH`, and `BADSIG` in the log.** The secret is wrong. Copy it again from `tsig_nas`, the base64 alone.
- **`NOTAUTH`, and `BADKEY`.** The key's name isn't one of `keys`, or its algorithm isn't `HMAC-SHA256`, the only one ipv6ddns takes.
- **`NOTAUTH`, and `BADTIME`.** The clocks of the machine and ipv6ddns are more than 5 minutes apart. Set up NTP on both.
- **`REFUSED`.** The log says why: a name outside the key's `names`, a machine outside its `allow`, or an update without a signature.
- **`SERVFAIL`.** The provider refused to write the record: the log has its error, such as a token without the permission to edit DNS.
- **certbot can't find the zone.** `dns_rfc2136_sign_query` must be `true`.
- **Let's Encrypt doesn't see the record.** Wait longer before it checks: a larger `--dns-rfc2136-propagation-seconds`.
- **The client times out waiting for the record, which the provider has.** The client checks the record itself, through a DNS server on the network that cached the name as absent from an earlier try. A missing name stays cached as absent for the zone's negative TTL, half an hour at Cloudflare. lego does this check: give it `--dns.resolvers 1.1.1.1:53`, which asks a public resolver, or wait that long. certbot only waits its propagation seconds, and doesn't check.

## What to know

- **A key per machine.** One machine's key writes only its own names, so a machine taken over can't get certificates for others.
- **60 updates a minute per key.** Each update is a write at the provider. A client that retries over and over is refused beyond that, so it can't use up your account's limits at the provider. A certificate for 30 names, each added and removed, stays within it.
- **Each value is added to what the name has.** ipv6ddns reads the name's TXT records at the provider, adds or removes the values the client sends, and writes the rest back unchanged. So anything else that writes the name at the provider, such as another program or another of your ACME clients, keeps its values. An update's prerequisites are also checked against what the provider has. A client that deletes all of the name's TXT records removes only the values its key added, not another writer's. Duck DNS can't read its records: there, the values the key added are taken as all the name has.
- **Its records are removed** when the client removes them, as clients do once Let's Encrypt has checked. A record the client leaves behind, as one stopped halfway does, is removed an hour after it was written, and the name's other values stay. ipv6ddns records each value it added, and when, in a file of its own, [`challenges-<resolver>,<key>,<zone>,<hash>.json`](../configuration.md#state), so the hour still applies after a restart. The hash is of the permission's `names`, in any order: reordering the names, or the permissions, keeps the same file. At the start, a file that no permission uses, because a key or permission was removed or its names changed, is removed along with the values it lists.
- **An update of several names that fails on one** restores the others, and the client is told it failed: nothing is left half written.
- **ipv6ddns's own certificates** stay its own: a name in `certificates` can't also belong to a key.
- **Several names, or zones.** A key can have several `challenges` permissions, each for its own zone, to cover names in several zones.

## More

- [Dynamic updates](../local-zones.md#dynamic-updates): the keys, the permissions, and the answers.
- [Encrypted DNS for the clients](../dns-encryption.md#encrypted-dns-for-the-clients): ipv6ddns's own certificate, for DNS over TLS.
- [The configuration reference](../reference/configuration.md#updates): every key.
