# Blocking

A resolver can block the names of ads, trackers or malware, using lists that others maintain, such as [hagezi's](https://github.com/hagezi/dns-blocklists). Define the lists under `blocklists`, each with a name of your choice, and name the ones a resolver uses in its `block`. Two resolvers can block differently: the children's network more than the rest.

```yaml
blocklists:
  pro:                                    # a name of your choice
    url: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt
    every: 24h                            # how often it is downloaded again (the default)
  tif:
    url: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt

listeners:
  lan:
    listen:
      - dns://192.168.1.2
  kids:
    listen:
      - dns://192.168.2.2

resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 192.168.1.1
    block:
      lists:
        - tif
  kids:
    listeners:
      - kids
    upstream:
      - 192.168.1.1
    block:
      lists:                              # the lists whose names it blocks
        - pro
        - tif
      allow:                              # never blocked, with every name below them
        - school.example.com
      answer: nxdomain                    # or null: 0.0.0.0 and ::
      ttl: 1m                             # the TTL of blocked answers (the default)
```

## What is blocked

- **A listed name, and every name below it.** A list with `ads.example.com` blocks `ads.example.com` and `x.ads.example.com`, but not `example.com`. That is how hagezi's wildcard (`onlydomains`) lists are meant to work.
- **Only names it would forward.** Names the resolver answers itself are never blocked, whatever the lists say: its zones, its own records, the reverse names it answers (including the [private networks'](resolver.md#private-networks)), and `resolver.arpa`. A name in a [forwarded domain](resolver.md#forwarding-a-domain) can be blocked.
- **A local CNAME whose target is blocked** gets the CNAMEs, then the blocked answer for the target. The target isn't asked upstream.
- **`allow` wins over the lists.** A name in `allow`, or below it, is answered like any other name.
- **Case and a final dot don't matter.** A name with non-ASCII letters is matched as the lists write it, in punycode: `xn--bcher-kva.example`, not `bücher.example`.

## The answer

- **`nxdomain`** (the default): "no such name", `NXDOMAIN`, for any type. The client gives up at once.
- **`null`**: `0.0.0.0` for an `A` query and `::` for an `AAAA` query, and "no data" for any other type. Some apps keep retrying a name that doesn't exist, but quietly accept an address that leads nowhere.

Either answer comes with an SOA whose TTL, `ttl`, sets how long the client keeps it: a minute by default, from `1s` to `24h`. So a name you add to `allow` resolves again within that time. A blocked answer is counted as `blocked` in the report and the metrics.

## The lists

A list is a text file, read line by line. Each line may be:

- **A name**, as in hagezi's `onlydomains` lists: `ads.example.com`. A single label, such as `com`, is a name too: it blocks every name below it, as a list may intend.
- **A hosts-file line**: `0.0.0.0 ads.example.com` or `127.0.0.1 ads.example.com`, with any address and one or more names: `0.0.0.0 a.example.com b.example.com` blocks both. The machine's own names, such as `localhost`, are skipped. One invalid name makes the whole line unreadable.
- **An adblock domain rule**: `||ads.example.com^` or `*.ads.example.com`. Each is the same as the name alone.
- **A comment**, which is skipped: a line that starts with `#` or `!`, and anything after a `#` that follows a name and a space, as in `0.0.0.0 ads.example.com # ads`.
- **An adblock header** (a line that starts with `[`, such as `[Adblock Plus 2.0]`) or **a blank line**, which are also skipped.

Any other line is skipped and counted as unreadable, and the report shows the count: for example an adblock rule for a page, `||example.com/ads^`, one with options, `||example.com^$third-party`, or a name with a comment right after it, `ads.example.com#ads`. Lists made for DNS, such as hagezi's `wildcard` or `hosts` formats, have none. Windows line endings and a byte order mark are fine.

**Memory:** a list takes the length of its names plus 4 bytes each, about 25 MiB for a million names, held once however many resolvers use it. Reading a list briefly takes about twice that, one list at a time, so only the largest list's reading counts.

## Downloads

- **At start,** each list is read from its copy in `state_dir`, under `blocklists/`, so blocking works at once and needs no network. A list without a copy, as at the first start, is downloaded then; until that succeeds, the resolvers answer without it, and the report and the log say so. The start never waits for a list.
- **Every `every`** (24 hours by default, an hour at least), the list is downloaded again. The server is asked whether it changed since the copy, with `If-None-Match` and `If-Modified-Since`, so an unchanged list isn't sent again.
- **A failed download** keeps the list as it was, on disk and in memory, and is retried 10 minutes later. The log names only the list's server, never its whole `url`, which may contain a token.
- **A download that isn't a list** counts as failed: one with no names it could read, or one that looks like an error page instead of the list (more unreadable lines than names, and fewer than half the names of the copy). A list of browser rules, such as EasyList, is still accepted: its domain rules are its names.
- **Limits:** a download has 2 minutes, and a list may be 64 MiB at most. It follows at most 5 redirects, and never from an `https://` list to `http://`, which would send it in plain text.
- `https://` URLs are checked against the system's certificate authorities. A proxy set in `HTTPS_PROXY` is used.
- **The list's host is looked up by the system's resolver**, which may be this resolver itself; downloads start once the resolvers serve. Don't let a list block its own host, or it is never downloaded again: if a list has it, put it in `allow`.
- **Copies on disk** are named after a hash of the list's `url`. A list whose `url` changed is downloaded at once rather than serving the old copy, and copies no list uses any more are removed at start. A copy with no names, such as one emptied by hand, is downloaded again.

## In the report

The [web report](web-report.md) lists each blocklist under `Blocklists:` with its names, memory, unreadable lines, last success and next download. A failed download is in amber; a list that has no names yet is in red. Each resolver has a `Block:` line with its lists, `allow`, answer and TTL.

`/status.json` has the same under `blocklists` and each resolver's `block`. `/metrics` has `ipv6ddns_blocklist_names`, `ipv6ddns_blocklist_last_success_timestamp_seconds` and `ipv6ddns_blocklist_last_refresh_failed`, by `blocklist`.
