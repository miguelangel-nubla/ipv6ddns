# Blocking

A resolver can answer the names of ads, trackers or malware as blocked, using lists that others maintain, such as [hagezi's](https://github.com/hagezi/dns-blocklists). The lists go under `blocklists`, each with a name of your choice. A resolver's `block` names the lists it uses, so two resolvers can block differently: the children's network more than the rest.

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
- **Only names it would forward.** The names of its zones, its own records, the reverse names it answers, the [private networks' reverse names](resolver.md#private-networks) it answers itself, and `resolver.arpa` are never blocked, whatever the lists say. A name in a [forwarded domain](resolver.md#forwarding-a-domain) is forwarded, so it can be blocked.
- **A local CNAME whose target is blocked** is answered as blocked: the CNAMEs, then the blocked answer for the target. The target isn't asked upstream.
- **`allow` wins over the lists.** A name in `allow`, or below it, is answered like any other name.
- Names are matched in any case, with or without a final dot. A name with non-ASCII letters is matched as the lists write it, in punycode: `xn--bcher-kva.example`, not `bücher.example`.

## The answer

- **`nxdomain`** (the default): "no such name", `NXDOMAIN`, for any type. The client gives up at once.
- **`null`**: `0.0.0.0` for an `A` query and `::` for an `AAAA` query, and "no data" for any other type. Some apps keep retrying a name that doesn't exist, but quietly accept an address that leads nowhere.

Either comes with an SOA for the name, whose TTL, `ttl`, tells the client how long to keep the answer: a minute by default, from `1s` to `24h`. A name you add to `allow` is answered normally within that time.

A blocked answer is counted as `blocked`, in the status and in [the metrics](resolver.md#at-start-and-stop).

## The lists

A list is a text file, read line by line. Each line may be:

- **A name**, as in hagezi's `onlydomains` lists: `ads.example.com`. A single label, such as `com`, is a name too: it blocks every name below it, as a list may intend.
- **A hosts-file line**: `0.0.0.0 ads.example.com` or `127.0.0.1 ads.example.com`, with any address and one or more names: `0.0.0.0 a.example.com b.example.com` blocks both. The machine's own names, such as `localhost`, are skipped. One invalid name makes the whole line unreadable.
- **An adblock domain rule**: `||ads.example.com^` or `*.ads.example.com`. Each is the same as the name alone.
- **A comment**, which is skipped: a line that starts with `#` or `!`, and anything after a `#` that follows a name and a space, as in `0.0.0.0 ads.example.com # ads`.
- **An adblock header** (a line that starts with `[`, such as `[Adblock Plus 2.0]`) or **a blank line**, which are also skipped.

Any other line is unreadable, such as an adblock rule for a page, `||example.com/ads^`, or one with options, `||example.com^$third-party`. So is a name with a comment right after it, `ads.example.com#ads` or `ads.example.com ! ads`. Unreadable lines are skipped and counted, and the report shows the count. Lists made for DNS, such as hagezi's `wildcard` or `hosts` formats, have none.

A file saved on Windows is fine: its line endings, and a byte order mark at its start, aren't read as part of the names.

A list takes little memory: the length of its names plus 4 bytes each, about 25 MiB for a million names. Each list is held once, however many resolvers use it. Reading a list briefly takes about twice that, and lists are read one at a time, at start and after each download, so only the largest list's reading counts.

## Downloads

- **At start,** each list is read from its copy in `state_dir`, under `blocklists/`, so blocking works at once and needs no network. A list without a copy, as at the first start, is downloaded then; until that succeeds, the resolvers answer without it, and the report and the log say so. The start never waits for a list.
- **Every `every`** (24 hours by default, an hour at least), the list is downloaded again. The server is asked whether it changed since the copy, with `If-None-Match` and `If-Modified-Since`, so an unchanged list isn't sent again.
- **A failed download** keeps the list as it was, on disk and in memory, and is retried 10 minutes later. The log names only the list's server, never its whole `url`, which may contain a token. A download that isn't a list counts as failed too: one with no names it could read, or one that looks like an error page a server or proxy sent instead of the list, meaning more unreadable lines than names and fewer than half the names of the copy.
- **A list of browser rules,** such as EasyList, is accepted, at the first download and at every update: its domain rules are its names, and the rest are counted as unreadable.
- **Limits:** a download has 2 minutes, and a list may be 64 MiB at most. It follows at most 5 redirects, and never from an `https://` list to `http://`, which would send it in plain text.
- `https://` URLs are checked against the system's certificate authorities. A proxy set in `HTTPS_PROXY` is used.
- **The list's host is looked up by the system's resolver.** That may be this resolver itself, when the machine's DNS points to it: downloads start once the resolvers serve, so the lookup is forwarded upstream like any other name. Don't let a list block its own host, or the list is never downloaded again: if one of the lists has it, put it in `allow`.

Copies on disk:

- A copy is named after a hash of its list's `url`. A list whose `url` changed has no copy, and is downloaded at once instead of serving the old list. Copies that no list's `url` matches any more are removed at start.
- A copy with no names, such as one emptied by hand, isn't used: the whole list is downloaded again at start.

## In the report

The [web report](installation.md#the-web-report) has the lists under `Blocklists:`, each with its names, the memory they take, the lines it couldn't read, its last success, whether its last download failed (in amber), and its next download. A list without names, which none of its downloads has filled yet, is in red. Each resolver has a `Block:` line, with its lists, its `allow`, its answer and its TTL.

- **`/status.json`** has them under `blocklists`, each with `names`, `bytes`, `unreadable`, `last_success_seconds_ago`, `last_refresh_seconds_ago`, `next_refresh_in_seconds` and `error`; and each resolver's `block`, with its `lists`, `allow`, `answer` and `ttl`.
- **`/metrics`** has `ipv6ddns_blocklist_names`, `ipv6ddns_blocklist_last_success_timestamp_seconds` and `ipv6ddns_blocklist_last_refresh_failed`, by `blocklist`.
