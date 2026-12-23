# Certificates

A listener's encrypted entries show a certificate: `tls://` and `quic://` for [encrypted DNS](dns-encryption.md), and `https://` for DNS over HTTPS and the [web report](web-report.md#over-https). Define certificates under the top-level `certificates`, each with a name of your choice, and name one in the listener's `tls`. Every key is in the [reference](reference/configuration.md#certificates).

## The certificate it shows

Each certificate is either:

- **Files you provide**, `certificate` and `key`: PEM files of the certificate with its chain, and of its private key, relative to the configuration's folder unless absolute. Let's Encrypt names them `fullchain.pem` and `privkey.pem`. ipv6ddns doesn't start if they don't match as a pair.
- **[`acme`](#a-certificate-from-lets-encrypt)**, to have ipv6ddns get it and renew it.

Several listeners can show the same certificate, for the resolvers and the web server alike. It is read, obtained and renewed once for all of them, so give it every name the clients use. Two certificates can't share a file, and a certificate that no listener shows stops the start, so a mistyped name doesn't go unnoticed.

Clients check the certificate, and most accept only one signed by a public authority for the name they were told to use. So:

1. Pick a name in a domain you own, such as `dns.lan.example.com`.
2. Point it at this machine, with a [record](local-zones.md#records) such as `dns A 192.168.1.2` in the zone `lan.example.com`. Clients look this name up, and the certificate is for it.
3. Get the certificate: let ipv6ddns do it, as [below](#a-certificate-from-lets-encrypt), or do it yourself with certbot, acme.sh or the Home Assistant Let's Encrypt app, using the DNS challenge, which works for names the internet can't reach.

When a renewal writes new files, the servers pick them up within seconds, without a restart. If a renewed file can't be read, they keep showing the certificate they had, and the report and the log say why.

A name in `home.arpa`, or a self-signed certificate, works only with clients you can give your own authority to, such as `dig` and `kdig` on Linux.

The report's `Certificates:` section shows each certificate's names and expiry date, in amber from two weeks before it expires and in red once it has. `/status.json` has them under `certificates`.

## A certificate from Let's Encrypt

With `acme`, ipv6ddns gets the certificate from Let's Encrypt and renews it. It proves the name is yours with the DNS challenge: it writes a TXT record, `_acme-challenge.dns.lan.example.com`, at your public domain's DNS provider, Let's Encrypt reads it, and ipv6ddns removes it. The name needs no address on the internet.

```yaml
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24
      - tls://192.168.1.0/24
    tls: home

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1

certificates:
  home:
    acme:
      names:
        - dns.lan                  # dns.lan.example.com, in the zone public
      zone: public

zones:
  public:                          # your public domain, at its DNS provider
    provider: cloudflare
    token: ${file:cloudflare_token}
    zone: example.com
  home:
    provider: resolver
    zone: lan.example.com
    records:
      - dns A 192.168.1.2          # the name in the certificate, at this machine
```

- **`names`** are the names the certificate is for, relative to the zone in `zone`, like a task's names. A wildcard such as `*.lan` works too.
- **`zone`** is your public domain's zone, one of `zones`, where the challenge record is written. Its provider must be able to write TXT records, as marked in the [providers reference](reference/providers.md). A DuckDNS name has only one TXT record, so its certificate can only be for that name.
- **`alias`** is for [a name of another domain](#a-name-of-another-domain).
- **`email`** (optional) is an address Let's Encrypt may write to about the account. It no longer sends mail about expiring certificates.
- **`directory`** is the authority, Let's Encrypt by default. Its staging directory, `https://acme-staging-v02.api.letsencrypt.org/directory`, has no rate limits but signs certificates no client trusts: use it to try out the setup. Once it works, switch to the real one; the staging certificate is replaced at the next start.
- **`root`** is the PEM certificate of your own authority that signs the directory's certificate. Without it, the directory's certificate is checked against the system's trusted authorities.

The certificate and its key are written to `certificate` and `key`, by default `tls/<name>/fullchain.pem` and `privkey.pem` in the [state folder](configuration.md#state) (here `tls/home/`), with the account key, `acme-account.key`, beside them. Changing `directory` or `email` keeps the same account key. Keep that folder across restarts and updates, so a certificate is requested again only when it is due.

- **At the first start** there is no certificate yet. Plain DNS and HTTP are served at once; encrypted connections are refused for the minute or so it takes. The report says `home: for dns.lan.example.com; none yet: it is being got`.
- **Renewal** happens once two thirds of the certificate's lifetime have passed (30 days before the end, for a 90-day certificate), without a restart.
- **A failed attempt** is retried an hour later. The report and the log say why, and the servers keep showing the certificate they have meanwhile.
- **A name added to `names`** is requested at the next start, not at the next renewal. A certificate with an extra name no longer in `names` is kept until it is due.
- **A changed `directory`** also takes effect at the next start: a certificate from another directory is requested again. The directory is recorded beside the certificate, in `fullchain.pem.directory`; without that file, the certificate is requested again too.
- **Challenge records are always removed**, however an attempt ends: success, an error, or a stop. They are recorded in a file beside the certificate while they may still be at the zone, so a start after ipv6ddns was killed mid-attempt removes them too.
- **Other TXT records of the name stay.** Each challenge value is added beside the name's existing TXT records and removed on its own. Duck DNS can't read its records, so there the name gets only the certificate's values.

## A name of another domain

A key that can write a domain's records can get a certificate for any name in it. To get a certificate for one name without holding such a key, point that name's challenge at a zone this machine may write:

1. At the name's own DNS, add one CNAME, once: `_acme-challenge.dns.lan.example.com` to `dns-challenge.example.net`.
2. Write the name in full, with a dot at its end, and `alias`, the CNAME's target, relative to the zone:

<!-- part -->
```yaml
certificates:
  home:
    acme:
      names:
        - dns.lan.example.com.     # in full: it is not in the zone challenges
      zone: challenges
      alias: dns-challenge         # dns-challenge.example.net

zones:
  challenges:
    provider: cloudflare
    token: ${file:cloudflare_token}  # of example.net only
    zone: example.net
```

The authority follows the CNAME and reads the challenge at `dns-challenge.example.net`, where ipv6ddns writes it and removes it. The key of `example.net` can get this certificate and no other of `example.com`.

- **Every name of another domain uses the one `alias`**, each with its own CNAME to it. Names in the zone keep their own `_acme-challenge` names.
- **The CNAME is not looked up**: a resolver at home often answers for the name's domain itself. If it is missing, the authority finds no challenge, and the report says so.
- **A wildcard's CNAME** is the one of the name it is under: `*.lan.example.com.` needs `_acme-challenge.lan.example.com`.
