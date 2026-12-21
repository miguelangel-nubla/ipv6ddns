# Reviews

What the reviews of the whole project looked at: what they found fine, what they left open, and what they fixed. It is here so that the next review doesn't look into the same things again. The first part is the review of the Rust code, in December 2026; the files and tests it names are in this tree. The second is the review of 0.31, the Go version, in November 2026, before the rewrite. The files and tests it names are gone, but the behavior it describes is what the rewrite kept, so it stays for its lessons.

- **Before looking into something that seems wrong**, search this page for it. What is under *Checked and fine* was looked into and is correct as it is; each entry names the test or code comment that shows it.
- **Under *Open questions*** is what was deliberately left as it is, with what would settle it. Start here.
- **Under *Fixed*** is what was wrong, with the test that now guards it. Don't remove or loosen a test named here without reading its entry.
- **When you look into something and find it fine**, add it to the part's *Checked and fine*, and record why in the code: a test where one is cheap, a comment otherwise. When you fix something, add its test with the fix, and a line here.

The parts:
- [The review of the rewrite in Rust (December 2026)](#the-review-of-the-rewrite-in-rust-december-2026)
  - [The resolver: `crates/resolver`](#the-resolver-cratesresolver)
  - [The DNS server, the listeners and the certificates: `dns`, `forward`, `listen`, `encrypted`, `web`, `acme`, `certs`, `blocklists`](#the-dns-server-the-listeners-and-the-certificates-dns-forward-listen-encrypted-web-acme-certs-blocklists)
  - [The records, the updates and the report: the rest of `crates/ipv6ddns`](#the-records-the-updates-and-the-report-the-rest-of-cratesipv6ddns)
  - [The discovery: `crates/discovery`](#the-discovery-cratesdiscovery)
  - [The providers and the routers: `crates/providers`, `crates/routers`](#the-providers-and-the-routers-cratesproviders-cratesrouters)
  - [The configuration: `crates/config`, `crates/values`](#the-configuration-cratesconfig-cratesvalues)
  - [The sources and the plugins: `crates/sources`, `crates/plugins`](#the-sources-and-the-plugins-cratessources-cratesplugins)
  - [ESPHome: `crates/esphome`](#esphome-cratesesphome)
  - [The packages, the release, CI, the tools and the pages](#the-packages-the-release-ci-the-tools-and-the-pages)
  - [What came after: the privilege drop, the guard, the state kept, DNR and push](#what-came-after-the-privilege-drop-the-guard-the-state-kept-dnr-and-push)
  - [What came after: the host names, the services, the release by pull request](#what-came-after-the-host-names-the-services-the-release-by-pull-request)
- [The review of 0.31, the Go (November 2026)](#the-review-of-031-the-go-november-2026)
  - [The resolver: `pkg/resolver`](#the-resolver-pkgresolver)
  - [The worker: the root package](#the-worker-the-root-package)
  - [The DNS providers: `ddns`](#the-dns-providers-ddns)
  - [The configuration, the command and the sources: `config`, `cmd/ipv6ddns`, `source`](#the-configuration-the-command-and-the-sources-config-cmdipv6ddns-source)
  - [The other packages: `pkg/esphome`, `acme`, `blocklist`, `listen`, `filter`, `certfile`, `duration`](#the-other-packages-pkgesphome-acme-blocklist-listen-filter-certfile-duration)
  - [The packages, the release, CI and the tools](#the-packages-the-release-ci-and-the-tools)

## The review of the rewrite in Rust (December 2026)

### The resolver: `crates/resolver`

#### Checked and fine

- **A query with QR set answered FORMERR could loop.** The caller drops responses before `View::answer`. Doc comment of `View::answer` (`answer.rs`); comment in `crates/ipv6ddns/src/dns.rs`.
- **CNAME loops or long chains.** Refused at load; more than 8 CNAMEs end in SERVFAIL. `a_cname_is_followed_among_the_local_names_and_asked_upstream_past_them`.
- **Expired addresses and TTLs.** `left()` drops an address at or past its expiry and caps the TTL. `a_tasks_name_has_its_addresses_for_as_long_as_they_last`.
- **A name given addresses stops the wildcard above it.** `an_empty_name_between_or_a_name_given_stops_the_wildcard_above`.
- **The blocklist can't hide local or reverse names.** `blocked()` is asked only after local data and reverse names give nothing. `the_resolvers_own_names_and_reverse_names_are_never_blocked`.
- **The reverse of a local CNAME's target.** Only the asked name is answered as a reverse name; a target can be written as a PTR. Comment in the loop of `View::answer` (`answer.rs`).
- **Odd labels in reverse names.** An escaped dot is treated as part of the zone and answered NXDOMAIN, as upstream would. Doc comment of `private_zone_of` (`reverse.rs`).
- **EDNS and the AD bit.** The reply's OPT is the resolver's own, only the EDE carried over; AD is cleared when the reply starts with a local CNAME. `edns_goes_neither_way_but_the_resolvers_own_and_why_upstream_failed`; comment in `Pending::complete`.
- **ANY at the apex of a private reverse zone gives no data.** RFC 8482 allows less. Comment at the apex in `View::reverse` (`answer.rs`).
- **A wildcard among the resolver's own records.** They are looked up by exact name only. Comment in `data_at` (`answer.rs`).
- **The cost of `named()` and `data_at()`.** Linear in the view's names, no state kept. Doc comment of `View::named`.
- **`refreshing` can't stick, and the cache's three indexes stay in step.** Every path ends in `put` or `let_go`, and every removal goes through `remove()`. `an_answer_is_prefetched_in_its_last_tenth_once_until_put_or_let_go`, `a_full_cache_drops_a_stale_answer_before_any_other`.
- **OPT and TSIG counted in the lowest TTL; a TTL with the high bit set.** hickory parses them separately; a huge TTL is capped at a day, and upstream answers are deliberately not checked. Comments in `lifetime()` (`cache.rs`).
- **The TSIG MAC is checked before the time; truncated MACs; another algorithm.** `badkey_and_badsig_carry_no_mac_and_the_signature_is_checked_before_the_time`.
- **A TSIG that is not last, or two of them.** The message doesn't parse and is dropped. Comment at the top of `signed()` (`update.rs`).
- **No replay cache.** By choice; the window is now five minutes at most. Comment at the time check in `signed()`; `a_signature_is_believed_within_the_clients_fudge_and_five_minutes_at_most`.
- **A signed UDP reply stays within its limit.** For key names of a usual length. `a_signed_answer_with_a_long_key_name_stays_within_the_limit`.
- **The blocklist's u32 offsets, and an escaped dot in it.** The second buffer is no longer than the first; an escaped dot can only over-block a name no host has. Comment at the offset and doc comment of `Blocklist::blocks` (`blocklist.rs`).
- **An ANY or CNAME query at a CNAME's name.** It is answered with the CNAME, not followed. `a_cname_is_followed_among_the_local_names_and_asked_upstream_past_them`.
- **A private reverse zone that is forwarded.** `reverse()` leaves it to its servers. Comment in `View::reverse` (`answer.rs`).
- **An update's delete with a TTL, or an addition of a meta type.** A delete's TTL is ignored either way; hickory reads no data for a meta type, and the key's grant still limits name and type. Comments in `Update::read` (`update.rs`).
- **An UPDATE with no zone section.** The guard asks for exactly one question before `queries[0]`. Comment there in `Update::read`.
- **An IPv4-mapped IPv6 reverse name, or a class other than IN for a local name.** No host has a mapped address and it is in no private reverse zone, so it is asked upstream like any public reverse name; a CH query for a local name is asked upstream with no local record in the chain. `a_mapped_address_or_a_class_other_than_in_is_asked_upstream_without_local_data` (`answer.rs`).
- **TTL arithmetic going below zero.** `left()` gives nothing at or past the end before it takes any time away; the cache saturates. Doc comment of `left()` (`answer.rs`).
- **An UPDATE or TSIG reply that can't be encoded.** It is never unwrapped: an empty reply or the unsigned one is sent. Comment above `refused` in `signed()` (`update.rs`).
- **CNAMEs in an update.** `apply` doesn't follow RFC 2136 3.4.2.2 for a CNAME, and needn't: no grant allows the CNAME type (`Grant::types`, `crates/ipv6ddns/src/updates.rs`).
- **A stale answer's `keep` added to an `Instant`.** The configuration bounds `stale.keep` to 7 days (`crates/config/src/dns.rs`).

#### Open questions

- **The loop check's copy of the wildcard walk.** `cname_of` in `crates/config/src/dns.rs` doesn't stop at a name with names below it, so it may report a loop the resolver wouldn't follow. Rare.
- **An empty non-terminal with no wildcard above is asked upstream.** As `docs/resolver.md` says; whether a zone's empty non-terminals should get no data is the owner's call. The zone's apex with nothing written at `@` is the same case: `dig SOA lan.example.com` is asked upstream, though the zone's no-data answers carry an SOA owned by that apex, so upstream's NXDOMAIN there contradicts it. Answering it locally would hide a public apex's records upstream. Settled by the owner: handle `name == zone.origin` in `data_at` before `wildcard()` (the SOA for SOA, no data otherwise), or say in `docs/resolver.md` that the apex is forwarded.
- **A zone's record under a deeper zone is silently dead.** It could be refused at load, with a message saying to write it in the deeper zone.
- **UDP answers are capped at 1232 bytes.** The Go entry "UDP answers sent up to the client's EDNS size" no longer holds. `a_reply_too_long_for_udp_says_so_and_edns_is_the_resolvers_own`; `docs/resolver.md` now says so.
- **An SOA query for `resolver.arpa.` gets no data, with that same SOA in its authority section** (`ddr.rs`). The same shape as the zone's apex above; RFC 9462 doesn't say.

#### Fixed

- **An answer upstream gave but that can't be kept left a stale one.** NXDOMAIN or no data without an SOA, or TTL 0, let the expired entry be served for all of `stale.keep`. Now a whole NoError or NXDomain answer removes it; a failure or a truncated answer still keeps it. `an_answer_upstream_gave_but_that_cant_be_kept_ends_a_stale_one_and_a_failure_doesnt` (`cache.rs`).
- **A CNAME that leads to no such name or to no data was kept stale.** A lone CNAME counted as an answer with records. Now an answer is positive only with a record of the asked type, so it gets the negative lifetime and is never kept stale. `a_cname_to_no_such_name_or_to_no_data_is_never_kept_stale` (`cache.rs`).
- **A wildcard answered an empty non-terminal.** Now a name with names below it gets no data with the SOA (RFC 4592). `an_empty_name_between_or_a_name_given_stops_the_wildcard_above` (`answer.rs`).
- **A parent zone's record under a deeper zone had a reverse.** Its PTR named a name never answered. Records now go through the same filter as hosts in `named()`. `an_empty_name_between_or_a_name_given_stops_the_wildcard_above` (the `pc2.lab` lines).
- **DDR answered queries with a bad EDNS version, several questions or another class.** Now these go on to `View::answer`. `a_query_the_resolver_would_not_answer_as_it_is_is_left_to_it` (`ddr.rs`).
- **A TSIG signature was accepted within the client's whole fudge.** A fudge of 65535 meant 18 hours. Now the smaller of the fudge and five minutes, both ends included. `a_signature_is_believed_within_the_clients_fudge_and_five_minutes_at_most` (`update.rs`).
- **A client's AD bit was not sent upstream.** A client asking with AD and without DO (dig, or glibc with `trust-ad`) never got AD, as a validating upstream sets it only when asked (RFC 6840 5.7). Now `Pending` keeps the bit and `upstream()` sets it; the cache key leaves it out, as the comment on `Key` says. `the_clients_ad_bit_is_asked_upstream_for_its_answer_to_have_it` (`answer.rs`).
- **The cache was bounded by count alone.** 10000 answers of up to 64 KiB could hold hundreds of MiB. Now each entry keeps its length on the wire and the cache a running total; the bound is 4 KiB times `cache.size`, 1 MiB at the least, and `put` drops stale entries, then the least asked, while the count or the bytes would go over. An answer longer than the whole bound is not kept. `a_cache_of_long_answers_keeps_so_many_bytes_at_the_most` (`cache.rs`, `BYTES_EACH`, `BYTES_LEAST`).
- **Every forwarded query walked all local names and built the private reverse zones again.** `reverse()` now returns before `named()` for a name that is no reverse name, and the zones are built once (`PRIVATE_ZONES`, `reverse.rs`). The reverse tests, and two lines added to `the_private_networks_have_zones_of_their_own` for a zone's suffix.

#### What a user can notice

- With `stale.answer: at_once`, a name upstream now says is gone, or has TTL 0, stops getting its old records at the next refresh.
- When upstream fails, a dangling CNAME gets SERVFAIL, not a stale negative answer.
- A middle name such as `iot.<zone>` under a wildcard gets no data instead of the wildcard's records.
- `dig +edns=1 +noednsneg _dns.resolver.arpa SVCB` gets BADVERS.
- A client signing with a fudge over 300 is held to five minutes.
- `dig` without `+dnssec` gets the `ad` flag on forwarded answers from a validating upstream.
- A cache full of long answers holds 40 MiB at the most with the default `cache.size` of 10000; with a very small `cache.size`, an answer longer than 1 MiB is not cached.

### The DNS server, the listeners and the certificates: `dns`, `forward`, `listen`, `encrypted`, `web`, `acme`, `certs`, `blocklists`

#### Checked and fine

- **A TCP answer past 65535 bytes.** `to_vec` cuts it and sets TC. `an_answer_past_65535_bytes_is_sent_truncated_over_tcp` (`dns.rs`).
- **A TCP client that says nothing, or half a frame.** Every read and write has `IDLE`. `clients_of_tcp_that_say_nothing_or_half_hold_up_no_one_and_are_let_go`.
- **A client outside `allow`.** Checked per datagram and per connection; nothing goes upstream. `a_client_outside_the_allow_is_refused_over_tcp_and_nothing_goes_upstream`; `a_resolver_without_an_allow_answers_every_client_that_reaches_it` (no `allow` is everyone, and IPv4-mapped clients are made canonical first).
- **A task in `allow`.** It admits the addresses the task takes at each query, which `follow` publishes on its own channel, so a change to them doesn't wake the zones. A task with no addresses admits no one, as after a start until discovery finds its hosts. It is only as strong as its filters: a MAC can be copied on its network, and a host name is whatever the device claims, as the docs say. `an_allow_of_a_task_admits_its_addresses_as_they_are_at_each_question` (`dns.rs`), `a_task_an_allow_names_admits_the_addresses_its_names_get` (`desired.rs`).
- **A listener's `allow` by server.** Each server that uses the listener must have its key, and no other server may, since one left out would answer everyone; `dns` and a resolver's own `allow` are mutually exclusive. `a_listeners_allow_of_each_server_has_each_that_uses_it_and_no_other` (`tests/load.rs`).
- **A flood of queries or connections.** 1024 UDP queries in flight and 256 TCP connections; stale and prefetch refreshes share 64 slots. Comments at `AT_ONCE` and `CONNECTIONS` (`dns.rs`); `a_burst_of_answers_to_ask_again_asks_upstream_so_many_at_once_at_the_most`.
- **A stale ask cut short leaves `refreshing` set.** Outside `at_once` it is never set; inside, a refresh that gets no slot gives up. Comment in `Runtime::ask`.
- **Upstream answers: case, no question, wrong replies, extended codes.** Names compare without case, an answer must match a random id on a connected socket, reads are under `EACH`, and a code above 15 is a failure. `a_server_that_echoes_the_question_or_answers_another_is_no_answer`, `an_extended_code_upstream_is_counted_a_failure_and_its_client_told_servfail` (`forward.rs`); comments in `answers()` and at `new_id`.
- **DoT kept connections.** Put back only after the answer is taken; the idle pool holds at most the peak in use. Comments above `let kept` in `over_tls`; `a_kept_connection_of_tls_gone_silent_is_asked_again_on_a_new_one_in_time`.
- **DoH upstream: large bodies, redirects, proxies.** Over 65535 bytes fails; no proxy, no redirect, only 200. `a_body_over_https_larger_than_a_message_is_a_failure`, `a_server_of_https_that_answers_an_error_or_a_redirect_failed_and_the_next_is_asked`.
- **A server by name: a failed look-up, a cancelled one, and the status.** Old addresses are kept until a non-empty result, a cancelled look-up is made again, and `status()` holds no lock across it. Comment above `if due` in `addresses()`; `the_addresses_of_a_server_by_name_are_kept_and_what_was_found_outlives_a_failure`, `the_status_does_not_wait_for_a_server_name_being_looked_up`.
- **Encrypted listeners: silent clients, bodies, streams and the stop.** DoT goes through `dns::connection`'s `IDLE`; a DoH POST is limited to 65535 (413); a DoQ stream reads 65537 at most, 100 at once, 30 s idle; connections end with their socket's token. Comments in `encrypted.rs` (`serve`, `over_quic`, at `Limited::new`); `dns_over_https_bounds_a_body_reads_padding_and_refuses_what_is_no_base64url`, `after_a_stop_the_sockets_no_longer_accept_and_quic_closes_its_connections`.
- **The certificate a client sees and the resolver it gets.** Both choose by the same server name, read at each handshake. `dns_over_quic_gives_each_client_the_listener_of_the_name_it_asks`, `a_renewed_certificate_is_shown_to_the_next_client_and_one_not_got_yet_to_no_one`.
- **The web server: slow clients, refused clients, secrets.** 30 s for headers and for a body, 403 before any password, no secret on the pages. `a_request_whose_headers_never_end_is_let_go`, `an_update_whose_body_never_ends_is_let_go`, `a_client_outside_those_allowed_is_refused`, `no_secret_of_the_configuration_is_shown` (`web.rs`).
- **A socket opened at bind and not used.** Bounded by what bind opened, and freed with the task. Comment above `ready` in `Bound::run` (`listen.rs`).
- **ACME: challenges left, half-written pairs, a failed attempt, a nameless zone.** Challenges are removed on every path and at start, a pair that doesn't match is ordered again, a failure waits an hour, a nameless zone a minute. `the_challenges_a_run_before_left_are_removed_at_the_start`, `an_attempt_that_fails_is_kept_with_its_error_and_made_again_an_hour_later`, `the_names_are_looked_at_again_a_minute_after_the_zone_did_not_tell_its_name` (`acme.rs`); `a_renewal_writes_the_key_first_and_the_certificate_after` (`certs.rs`).
- **Blocklists: bombs, redirects, pages, the time of a copy, tokens, parsing.** 64 MiB after decoding, five redirects and never to http, a page or an error keeps the copy, a copy dated in the future is due within `every`, logs name only the host, one list parsed at a time. `a_download_longer_than_any_list_is_refused`, `more_than_5_redirects_are_refused`, `a_copy_that_is_due_is_asked_whether_it_changed_and_what_is_no_list_is_not_taken`, `a_log_says_a_lists_server_alone`, `one_list_is_read_at_a_time_even_when_the_task_that_asked_is_stopped` (`blocklists.rs`); comment above its `use crate::files` (the copies hold only public data).
- **A response, or a frame that is no message, is answered.** `answer_to` returns nothing for both, and the connection ends. Comment in `answer_to` and doc of `Runtime::answer` (`dns.rs`).
- **The UDP socket's own address is the wildcard.** `listen.rs` opens one socket per address of the machine. Comment above `let at` in `serve_udp` (`dns.rs`).
- **A provider's `zone()` not raced with the stop.** Each provider bounds its requests in time. Comment above the origin loop in `run` (`zone.rs`).
- **A DoH answer of id 0.** It still has to match the question's name and type. Comment above the match in `over_https` (`forward.rs`); `a_server_that_echoes_the_question_or_answers_another_is_no_answer`.
- **A socket member without a resolver, or a choice out of bounds.** The connection ends without one, and the members are never empty. Doc of `choose()` (`encrypted.rs`).
- **HEAD on the report.** Answered as GET; hyper leaves out the body. Comment above the method check in `answer()` (`web.rs`).
- **A `.new` copy taken for an unused list.** The stem is taken before the first dot. Comment above `let stem` in `remove_unused` (`blocklists.rs`).
- **A directory file that fails to write after a certificate was got.** Only when something other than a file sits at its path. Comment above the writes (`acme.rs`).
- **A `listen` on a name with uppercase letters, or two listeners of one `server_name`.** `is_for` lowercases the name asked for and certificate names are kept lowercase; the configuration refuses a repeated `server_name`.

#### Open questions

- **DoH tries one address per family** (`forward.rs`). reqwest is given the addresses and tries one of each family, so a dead first address isn't passed over for a second. Settled by a client per address, or a connector that tries each, with a test of two IPv4 addresses, the first dead.
- **`listen.rs`:** a failed `getifaddrs` closing every socket, a collision freezing every listener, a served socket keeping its old members, the first listener's `allow` alone answering a shared socket, and a stop that doesn't wait for queries in flight. Making the pass in `Bound::run` testable comes first.
- **Others:** idle DoT connections closed only when the next question comes, the plain web server's write timeout, three in `acme` (the renewal wait, a limit on each attempt, a longer retry), the key folder made only at the end, per-client TCP limits, and a Host check against DNS rebinding (the last two are the owner's call).
- **The test `a_bootstrap_that_goes_on_failing_is_warned_of_once_until_it_tells_again` sometimes sees no warning when run with the others** (`forward.rs`). It passes alone. Likely tracing's per-callsite interest cache, shared with threads that log with no subscriber. Settled by capturing the warning without tracing's global state.
- **A new TLS server setup for each DoT or DoH connection** (`encrypted.rs: serve`), so session resumption never works. Settled by keeping the setup for each certificate key.
- **`forward::ask_at` reads UDP into 4096 bytes.** A server that ignores the EDNS size of 1232 and sends more reads as no answer until the timeout.

#### Fixed

- **A zone began the next name's update after the stop.** Now `run` returns at the top of its loop once stopped. No test; `zone.rs: run`.
- **`cache_prefetches` counted answers not asked again.** Now only those really asked again. `a_burst_of_answers_to_ask_again_asks_upstream_so_many_at_once_at_the_most` (`dns.rs`).
- **An upstream by name counted a failure for each address that failed.** Now one per question, when none of its addresses answered. No test; `forward.rs`.
- **A DoT connection that read a wrong answer was kept.** Now it is put back only after the answer is taken. No test; `forward.rs: over_tls`.
- **Certificate files that failed to read were read again only when their time changed.** Now they are read at every look while the error stands, so a `chown` or `chmod` is seen within seconds. No test; `certs.rs: renew`.
- **A blocklist copy that failed to write still saved the new ETag.** Now the `.json` is written empty, so the whole list is asked again. No test; `blocklists.rs`.
- **Blocklist copies were written without a sync.** Now synced before the rename. `files.rs: write_whole_public`.
- **DNS over QUIC answered a query whose id was not 0.** RFC 9250 says to end the connection; the Go did. Now it is not answered and the connection closes with DOQ_PROTOCOL_ERROR. `a_quic_query_whose_id_is_not_0_is_not_answered_and_ends_its_connection` (`encrypted.rs`).
- **A bootstrap server that kept failing was warned of every 10 s.** Now once, when it goes from working to failing. `a_bootstrap_that_goes_on_failing_is_warned_of_once_until_it_tells_again` (`forward.rs`).
- **A wall clock far ahead ordered a certificate again right after each one.** The due time came out in the past. Now the next attempt is at least an hour after the last success. `a_certificate_just_got_is_not_asked_for_again_within_the_hour_whatever_the_clock` (`acme.rs: not_again_before`).
- **A DoH upstream's private path (a NextDNS id) showed on the report, `/status.json` and `/metrics`.** Now shown as `<hidden>` unless it is `/dns-query`, numbered when two come out alike; logs still name it whole. `a_path_of_https_other_than_dns_query_is_not_shown` (`crates/config/src/dns.rs: shown`), used by `Forwarder::status`.
- **A bootstrap look-up longer than the wait to ask again was made again at every question, by every question.** Its time was counted from its start. Now from its end; one question looks the name up at a time, the others use the addresses found and wait only when there are none. `a_look_up_longer_than_the_wait_to_ask_again_is_not_made_again_at_once`, `while_a_server_name_is_looked_up_again_other_questions_use_what_was_found` (`forward.rs`).
- **The status test measured wall-clock time.** Now it asserts only that the look-up has not finished, which on one thread proves `status()` didn't wait. `the_status_does_not_wait_for_a_server_name_being_looked_up` (`forward.rs`).
- **A renewal read by two at once could give one the old certificate.** Now the lock is held from the look at the files until what was read is stored. `a_renewal_read_by_two_at_once_is_shown_to_both_when_they_return` (`certs.rs`).
- **Over DoH and DoQ, `_dns.resolver.arpa` was asked upstream, and a signed message was logged as from 0.0.0.0.** The client and the socket's address were not passed. Now they are. `designated_resolvers_are_told_over_https_and_quic_and_not_asked_upstream` (`encrypted.rs`).
- **Encrypted entries that could share a socket once an address appeared were never checked for being distinguishable.** Now every pair that could meet is checked at start, and each new socket in `Bound::run`. `encrypted_entries_that_could_share_a_socket_are_told_apart_before_the_machine_has_one` (`listen.rs: told_apart_wherever_they_meet`).
- **A second entry of a server on an address another of its entries listens on stopped the start with "the machine has no such address".** Now an entry's addresses are asked of `here()` directly. `an_address_another_entry_of_the_server_listens_on_too_is_no_missing_address` (`listen.rs`).
- **The open-files limit was never raised.** Now the soft limit is raised to the hard one, or 10240 where macOS refuses more. `the_files_the_process_may_open_are_raised_to_the_most_it_may` (`dns.rs: raise_open_files`).
- **A failed accept was tried again at once, holding a core.** Now it waits 200 ms, or the stop. `a_failed_accept_waits_before_the_next_and_not_past_the_stop` (`dns.rs: after_failed_accept`), used by `dns.rs`, `encrypted.rs` and `web.rs`.
- **DNS over QUIC had no connection limit, and a stream could wait for its query forever.** Now 512 connections, as TLS and HTTPS, and 10 s for a query. `dns_over_quic_has_so_many_connections_at_once_at_the_most` (`encrypted.rs`).
- **An HTTPS connection had no time limit after its handshake.** Now 30 s for headers and between requests, HTTP/2 pings, and 30 s for a POST body (then 408). `a_client_of_https_that_stalls_is_let_go` (`encrypted.rs`).
- **The plain web server had no connection limit.** Now 512; past them a connection is closed unanswered. `the_web_server_has_so_many_connections_at_once_at_the_most` (`web.rs`).
- **The same code written out several times.** `forward.rs`: the answer check (`answer_of`), the timeout with its extended code (`within`) and the TCP framing (`exchange`) once each; a reqwest error without its URL is `forward::said`, shared with `blocklists.rs`. `web.rs`: one `pushed` for both kinds of push. `listen.rs`: the report part of `Bound::run`'s pass is `sockets()` and `encrypted_of()`. The writing of whole files and `seconds_now` are in `files.rs`, once; a link-local check is `Ipv6Addr::is_unicast_link_local`. No change in behavior; `a_file_is_written_whole_or_not_at_all` moved to `files.rs`, beside `a_private_file_is_its_owners_alone_and_a_public_one_follows_the_umask`.

#### What a user can notice

- The report's "prefetched" and `ipv6ddns_resolver_cache_prefetches_total` count only names asked again.
- On an IPv6-only machine an upstream by name is no longer shown in amber while it answers.
- A DoQ client sending a nonzero id has its connection closed.
- An upstream given by name that can't be looked up is warned about once, not every 10 s.
- With a clock weeks ahead, a certificate is ordered at most once an hour.
- A DoH upstream such as `https://dns.nextdns.io/<id>` shows as `https://dns.nextdns.io/<hidden>`.
- When the bootstrap servers go silent, an upstream by name goes on answering with the addresses it knows.
- A client asking `SVCB _dns.resolver.arpa` over DoH or DoQ gets the local encrypted entries.
- Two encrypted listeners that would share a socket once an address comes, and can't be told apart, are refused at start.
- `http://8053` and `http://127.0.0.1:8053` under one listener no longer stop the start.
- Past 512 DoQ or web connections at once, new ones are refused; a DoH client that stalls is disconnected after 30 s.

### The records, the updates and the report: the rest of `crates/ipv6ddns`

#### Checked and fine

- **Two permissions of names for one zone in one key.** `lan` and `lan.` are one grant of one file. Comment "a zone written twice is one grant" at `names_of` (`app.rs`).
- **Names gone, never addressed, passed twice, or a template's host leaking.** `a_name_whose_first_pass_failed_is_emptied_when_its_host_goes`, `a_name_that_never_had_an_address_is_forgotten_at_once`, `a_change_during_a_pass_makes_another_after_it`, `a_template_never_names_the_zone` (`reconcile.rs`).
- **Tasks left after a late start error.** Dropping the `JoinSet` aborts them. Comment at `let mut tasks = JoinSet::new()` (`app.rs`).
- **Sixty challenges a minute.** The 61st is refused. The loop "Past sixty updates of challenges in a minute" in `updates_tests.rs`.
- **A wall clock stepped back gives a longer lease.** A future `sent` counts as now. Comment at the lease in `load_names` (`updates.rs`).
- **`/nic/update` says nohost before badauth.** Harmless: the names are on the report. Comment before the nohost check (`push.rs`).
- **HTML in a name on the page; a subtraction in `/metrics`.** `escaped()` covers `&`, `<` and `>`, tested in `report_tests.rs`; the counters grow together. Comments at the two subtractions (`metrics.rs`).
- **The device's key file.** Opened 0600, and a test asserts it (`device.rs`).
- **A notify of a change lost between its reading and the select.** `notify_one` keeps a permit while no task waits. Comment above `let given_changed` (`app.rs: run_with`); comments above the selects of `Written::expire` and `Held::expire` (`updates.rs`).
- **Host names in events carrying terminal escapes.** Discovery turns control characters into `?` where it reads them. Comment above the "host {mac} named" loop (`events.rs`).
- **A lease or records left without the other.** Every IN add gets a lease, and leases are kept only of names with records. Comment above `leases.retain` (`updates.rs: change_names`).
- **A lease of a negative or huge TTL.** A TTL with its high bit set counts as zero; a lease lasts at least 60 s and at most 3*2^31 s. Doc of `lease_of` (`updates.rs`).
- **A signature trusted over HTTPS or QUIC.** Refused before any key is looked at. Comment above `if message.signature.is_some() && !signable` (`updates.rs: Updates::handle`).
- **The device's addresses past 255 characters.** An address is at most 45 characters, so the first always fits. `a_names_addresses_are_one_state_of_255_characters_at_the_most` (`device.rs`).
- **The device's own mDNS query taken as a conflict.** Only a response can conflict. Comment at the top of `Announced::conflicts`.
- **A subtraction in the report's line of time.** The text is built from it. Comment above `when_at` (`report.rs`).
- **`is_public` with an IPv4-mapped address.** It is judged as its IPv4 address. `an_address_is_public_when_the_internet_reaches_it` (`push.rs`, `::ffff:100.64.0.7`).

#### Open questions

- **The device's mDNS answers legacy unicast queries from anywhere** (`announce.rs`). A query not from port 5353 is answered by unicast to its source, with no on-link check: a reflection. Settled by the hop limit or the prefix lengths carried in discovery's `Datagram`, then dropping off-link queries, seen in `tools/live-test.sh`.
- **A lease's expiry notifies discovery after it releases the names lock** (`updates.rs: Held::expire`). With a full report channel, a name updated again in between can be reported and then unreported. Settled by sending `untell_name` before `drop(names)`, once a test can hold the channel full.
- **A name deleted or expired in one zone of a key unnames that host in the key's other zones.** All of a key's grants share one reporter. A reporter per key and zone changes "reported by" and filters: the owner's call.
- **At a start, a name of a host and a source loses the source's records until the source answers.** Between the rewrite's original "nothing applied is kept" (since then, a source's opt-in `remember` keeps its addresses across a restart) and `docs/sources.md`'s "a failing source never takes a record away": the owner's call.
- **Left for a later look:** an http source's URL in the web page, the zone's biased select, the device's count of connections, duplicate upstream series (a refusal at load in `crates/config`), folder sync after a rename, and the device's growing entities (documented as meant).

#### Fixed

- **A Retry-After or debounce past what an Instant holds panicked the zone's task.** Now both go through `later()`, at most a century. `a_wait_past_what_an_instant_holds_is_a_century` (`reconcile.rs`).
- **A change during an update asked for after a failure waited for the old retry.** Now, once the update worked, it waits only the debounce. `a_change_during_an_update_asked_for_after_a_failure_waits_no_retry_once_it_worked` (`reconcile.rs`).
- **The warnings of names left out grew without bound.** Now at most 4096 messages are logged, and 256 warnings kept. `what_is_said_of_names_left_out_is_bounded` (`reconcile.rs`), `the_warnings_kept_are_bounded` (`events.rs`).
- **The test of that bound could not fail.** Its names were valid below 1000, so the clear never ran. Now every label is too long, and the test goes past the bound and sees a message logged again. `what_is_said_of_names_left_out_is_bounded` (`reconcile.rs`).
- **Control characters of an error reached `--live` and `/status.txt`.** Now shown as `?`. `a_control_of_an_error_is_shown_as_a_question_mark` (`events.rs`).
- **Resident memory assumed 4096-byte pages.** Now read as VmRSS in kB. `the_resident_memory_is_read_in_kb_whatever_the_page_size` (`metrics.rs`).
- **On Windows, `--live` took each key twice.** Key releases are now dropped. No test; `live.rs`.
- **A provider's Retry-After had no ceiling.** One huge value held a name's writes for that long. Now at most an hour, or the retry if longer; "update now" still goes past it. `a_provider_that_asks_for_a_year_is_left_alone_for_an_hour` (`reconcile.rs`, `ASKED_AT_MOST`).
- **The stop could wait forever on blocking threads, and a second Ctrl-C did nothing.** A look-up or an `ndp` run still going held the runtime. Now the runtime ends with a 1 s `shutdown_timeout`. No test; `main.rs: LEFT`.
- **Warnings of unsigned or refused updates were not limited.** Each message was logged, from any source. Now each kind is logged once per client, and the set is cleared past 4096. `a_refusal_that_needs_no_key_is_told_once_a_client` (`updates_tests.rs`).
- **A challenge value sent again kept its first time,** and was removed an hour after the first add, in the middle of a validation. Now a value sent again starts its hour again. `a_challenge_sent_again_starts_its_time_again` (`updates_tests.rs`).
- **A due removal could take out a value written again while it waited for the lock.** Now what is due is worked out under the lock. `a_value_written_again_while_its_removal_waited_stays` (`updates_tests.rs`; `updates.rs: change_texts_held`).
- **The DHCP names file was written without a sync, readable by all.** Now written atomically, mode 0600. `the_names_file_is_its_owners_alone` (`updates_tests.rs`).
- **Signed TXT reads of a challenge were outside the 60 a minute.** Now they share the window with the updates, and past it get REFUSED. `past_sixty_reads_of_a_challenge_in_a_minute_a_key_is_refused` (`updates_tests.rs`; `updates.rs: once_more`).
- **An announcement still going could follow the goodbye at the stop.** Now a new one ends the one before, and the stop ends it before the goodbye. `nothing_of_an_announcement_goes_once_it_is_ended` (`announce.rs`).
- **The several-ports warning was logged every 10 s, and said "the first".** Now once, naming the lowest. No test of the once; `the_port_and_the_interfaces_announced_are_those_the_device_listens_on` (`announce.rs`).
- **An mDNS question asked twice was answered twice.** Now each answer is sent once. `a_question_asked_twice_is_answered_once` (`announce.rs`).
- **`--explain` said there was no web server when its entries were networks.** Now it asks at this machine's addresses in them, or says why it can't. `a_web_server_written_as_networks_is_asked_at_this_machines_addresses_in_them` (`explain.rs`).
- **A clock behind the challenge file held a left-behind challenge for years.** `Written::expire` slept until the wall-clock time it was due, and a start before NTP made that decades, which setting the clock didn't shorten. Now it looks again at least every `expiry`. `a_clock_behind_the_files_times_holds_no_removal_past_its_expiry` (`updates_tests.rs`).
- **`report.rs` and `updates.rs` were 4100 and 3500 lines, two thirds tests.** The tests are in `report_tests.rs` and `updates_tests.rs`, as `discovery`'s `table_tests.rs`. The zone's warning text is `Warning::THE_ZONE`, once.

#### What a user can notice

- The Warnings section holds at most 256 entries.
- Memory figures are right on kernels with 16K or 64K pages.
- A name whose provider asks to wait more than an hour is tried again after an hour.
- Stopping no longer hangs on a look-up still going.
- A refused unsigned or badly signed update is logged once per client and kind.
- An ACME client that retries one authorization near the hour keeps its challenge.
- A key's signed TXT queries of challenges count toward its 60 a minute.
- `names-<key>,<zone>.json` is readable only by its owner.
- After a stop, Home Assistant no longer sees the device announced again after its goodbye.
- `--explain` works with web listeners written as networks.
- After a start before the clock is set, a challenge a client left behind is still removed about an hour after it was written.

### The discovery: `crates/discovery`

#### Checked and fine

- **Stale entries of the deadline queue.** Each is checked against its queued time. Comments at `Table::deadlines` and `address_due`; `many_sightings_leave_one_entry_in_the_queue`.
- **The cached view of a host going stale.** Every change to a host clears or rebuilds its view. `a_snapshot_tells_what_changed_by_its_number`.
- **When the generation grows.** At every change to a host, address, name or service; changes of times alone don't count. Doc comment of `Snapshot::generation` (`model.rs`).
- **The table hanging on a request.** `by_family` always drains the channel. Comment at `REQUESTS` (`run.rs`).
- **`expire()` looping for ever.** What is requeued is in the future. Comment in `Table::expire`.
- **The side maps of the table: hints, claims, names, services, moves.** Each has its bound. Doc comments of `CLAIMS_MOST`, `SERVICES_EACH`, `Table::crowded`, and the comment in `note_move` (`table.rs`).
- **A flood of events starving expiry.** `select!` is not biased. Comment at `tokio::select!` in `own()` (`run.rs`).
- **Hostile NDP, ARP, LLDP, DHCP and DNS packets.** Every slice is taken with a check, and NDP needs hop limit 255. `what_is_not_well_formed_is_no_message`, `what_passed_a_router_is_nobodys`, `a_device_that_leaves_and_a_frame_cut_short_say_nothing`, `what_is_not_a_hosts_own_message_is_not_read`, `nothing_is_taken_from_a_message_that_is_wrong`; comment at `rest = &after[length..]` (`wire/dhcp.rs`).
- **A sweep of a large network.** A /24 at the most. `no_sweep_asks_more_than_a_thousand_addresses_whatever_the_network` (`arp.rs`).
- **BPF records and NetBIOS node status.** Comments before `next` in `frames()` (`sys/apple/bpf.rs`) and at `chunks_exact` (`names/netbios.rs`).
- **A name claimed over LLMNR, unicast mDNS or an mDNS goodbye for another host.** A sender speaks only for its own addresses. Comment at `Answer::Name` in `heard()` (`names/ask.rs`); doc of `read()` (`mdns.rs`).
- **Device documents fetched elsewhere, or too large.** Asked of the sender only, limited, with a timeout and no redirect. `a_document_is_asked_for_and_read` (`names/fetch.rs`).
- **`Discovery::stopped` hanging.** Its own `Reports` is dropped first. Comment at `Discovery::stopped` (`discover.rs`).
- **The pace bucket spinning, and the names workers' backoff.** Floored at 1 ms; saturated then capped. Comments in `try_take` (`pace.rs`) and `waits()` (`names/mod.rs`).
- **Lifetimes of networks and services overflowing the clock.** They are u32 seconds, and the configured ones are capped. Comments above `let expires` in `Table::name` and `Table::offer`.
- **A kernel neighbor with a zero or group MAC.** `Table::seen` refuses it. Comment at `Change::Neighbor` (`links.rs: Links::apply`).
- **NDP targets not held to the link's prefixes.** Hop limit 255 proves the sender is on the link, and an off-link target only adds to the sender's own MAC. Doc of `ndp::interpret`.
- **Browse answers making the worker send without bound.** Only `_x._tcp` and `_udp` types, each once a round. Comment above `browse_type` (`names/worker.rs`).
- **The guard's `quiet` added to an `Instant`.** Durations are capped at 10 years (`LONGEST`, `values/src/duration.rs`).
- **Interface-name patterns with multibyte names.** They are matched by chars, not bytes. `links::of`.

#### Open questions

- **On a link with only /128 addresses (DHCPv6), global ping replies are ignored.** It needs another source of on-link prefixes, and a live test.
- **macOS: each join after a link drop adds a `groups` entry and a SIOCADDMULTI** (`sys/apple/bpf.rs: join`). Three per carrier drop. Skipping a pair already held settles it, seen first as root in `tests/live_macos.rs`.
- **The live test `it_sends_within_its_budget_on_a_busy_network` fails in the container.** The ARP sweep sent 34, not 253. Not yet run on a tree before the last change, nor in CI's live job.
- **An address refused past the table's bounds is not logged.** Whether to log it is the owner's call.
- **`Guard::new`'s `now` is unused**, since learning starts for each interface in `seen_interface`. Dropping it changes a public signature and 17 tests.
- **The packet socket doesn't check the hardware address's length** (`sys/linux/packet.rs: receive`). Harmless for ARP, DHCP and LLDP; a change needs the live test.

#### Fixed

- **A made-up device document could make the names worker take gigabytes.** Now only the texts read are kept, 64 at most of 1024 bytes each, and a long element name ends the read. `a_document_made_up_to_fill_the_memory_keeps_little` (`names/upnp.rs`).
- **A device name with `&amp;`, `&apos;` or CDATA was cut.** Now read whole. `a_name_is_read_whole_with_its_entities_and_cdata` (`names/upnp.rs`).
- **The maker of a MAC was looked up in usize.** Wrong on 32-bit targets; now u64. `the_block_of_a_mac_is_counted_in_64_bits` (`vendor.rs`).
- **Linux: a netlink overrun was ignored.** Now the links are read again from scratch, after a warning. `changes_the_kernel_dropped_make_everything_read_again` (`sys/linux/netlink.rs`).
- **Linux: a port leaving a bridge was taken for an interface gone.** Link messages of another family are now ignored. `a_port_that_leaves_a_bridge_is_no_interface_gone` (`sys/linux/netlink.rs`).
- **IPv4-mapped NDP targets and sources were accepted.** Now refused. `an_ipv4_address_written_as_ipv6_is_nobodys` (`ndp.rs`).
- **A link-local name server's answers were never trusted.** The scope is now compared only when the server has one. `a_server_at_a_link_local_address_is_believed_on_its_interface` (`names/ask.rs`).
- **Hints that keep coming never asked for the MAC again.** Now again after `HINT_WAIT`. `hints_that_keep_coming_ask_for_the_mac_again_once_in_a_while` (`table_tests.rs`).
- **A very long discovery lifetime panicked the table.** Now capped at 100 years. `a_lifetime_meant_as_never_is_kept_for_long_without_overflow` (`table_tests.rs`).
- **The ARP worker's queues of questions had no bound.** Now 4096, the newest first. `the_questions_that_wait_are_bounded_and_the_newest_go_first` (`arp.rs`).
- **Stopped mDNS readers stayed in the worker's set.** Now drained at each change of the links. No test; `names/worker.rs`.
- **macOS without root: the kernel's table was read at once after the ping.** Now a second after. No test; `ndp.rs`.
- **After a link dropped and came back, joining its groups failed forever.** The socket kept the groups, the kernel said EADDRINUSE, and every change of the links joined again. Now EADDRINUSE counts as joined. `a_group_joined_before_the_link_dropped_is_joined_once_it_is_back` (`tests/live.rs`; `sys/unix/udp.rs: LinkUdp::join`).
- **Hosts and addresses in the table had no bound.** Now 65536 addresses in all and 1024 for a host; past those a new address is refused, nothing is evicted, and this machine's own addresses are always taken. `addresses_made_up_fill_no_more_than_their_share` (`table_tests.rs`).
- **The deadline queue grew by one entry per packet for flapping addresses and names.** Now rebuilt from the live times when it grows past twice its last size plus 1024. `an_address_that_goes_between_two_macs_leaves_few_entries_in_the_queue` (`table_tests.rs`; `table.rs: Table::queue`).
- **An mDNS message with an empty TXT record was dropped whole.** Now read record by record; any other malformed record still refuses the message. `a_record_of_no_data_is_read_with_the_others` (`wire/dns.rs`).
- **A name announced again kept every address its host ever had.** Now it has only the addresses the host still has. `a_name_said_again_is_of_the_addresses_its_host_still_has` (`table_tests.rs`).
- **A reverse answer through a CNAME (RFC 2317) was read as no name.** Now CNAMEs are followed within the answer, four names at most. `a_name_given_by_an_alias_of_a_smaller_zone_is_followed` (`names/pointer.rs`).
- **A DHCPv4 host message whose options ended in padding, with no end option, was dropped whole.** `server4` read it, and `client4` read it without the padding. Now one walk, `options4`, reads both. `options_padded_to_the_end_without_an_end_option_are_read_as_without_padding` (`wire/dhcp.rs`).
- **Each datagram from a name socket kept a 9000-byte buffer while it waited for the worker.** Now only its length is copied out, as `icmp6.rs` and `packet.rs` do. No test; `sys/unix/udp.rs: receive`, with `tools/live-test.sh`.

#### What a user can notice

- Names like "AT&T Router" or "Bob's TV" are shown whole.
- The maker shown is right on i686 and ARMv5/6/7.
- Taking an interface out of a bridge no longer makes it lose its addresses.
- `discovery.name_servers` with a scoped link-local address gives names.
- After a cable or Wi-Fi comes back, the debug log no longer says at every change that LLDP and DHCP can't be heard.
- Devices whose mDNS answers carry an empty TXT record give their names and services.
- Hosts in a reverse zone delegated by CNAME, smaller than a /24, get their names from `discovery.name_servers`.
- Past 65536 addresses in all, or 1024 for one host, new addresses are not shown until some go.

### The providers and the routers: `crates/providers`, `crates/routers`

#### Checked and fine

- **RFC 2136: a TTL over 2^32 seconds cut by `as u32`.** A time is at most ten years, so that never happens. `a_ttl_is_never_more_than_a_record_can_have` (`rfc2136.rs`); comment above `ttl as u32`.
- **Cloudflare's 429 without Retry-After.** The reconciler waits its own retry. Comment above the `Err` in Cloudflare's `call`.
- **Duck DNS's clear wiping the TXT.** Its API says a clear without `txt` clears only the addresses; not checked against the live service. Comment at `let clear` (`duckdns.rs`).
- **OPNsense: a change of TTL alone.** Only the read-back is skipped; the change is still applied. Comment at the `setHostOverride` call (`opnsense.rs`).
- **Injection into OpenWrt's shell, PowerShell, RouterOS words, the UniFi site.** `the_changes_are_one_command_that_a_name_can_not_break` (`openwrt.rs`), `a_text_can_not_end_its_string` (`windows.rs`), `a_sentence_reads_as_it_was_written` (`routeros.rs`); comment in `Client::call` (`routers/src/unifi.rs`).
- **Secrets to an unpinned SSH host; hangs.** The host key is checked before any password; timeouts at every layer. `host_key_may_be_any_of_the_hosts_keys_and_another_gets_no_password`, `a_host_that_stops_answering_fails_within_the_timeout` (`ssh.rs`).
- **Answers without bound from Gravity.** `http::send` reads at most 1 MiB. Comment above `send(request)` (`gravity.rs`).
- **Read-modify-write races in pfSense and OpenWrt.** One at a time. Comments at `ONE_AT_A_TIME`.
- **Names in providers' answers in another case.** Compared without case. Comment above the find in `Hetzner::rrset`.
- **Hetzner: a change of TTL alone not read back.** The values were just read, and the action is waited on. Comment above the `change_ttl` call.
- **RouterOS lengths overflowing.** At most four bytes, and the answer is bounded. Comment at the end of `read_length` (`routeros.rs`).
- **Detached tasks and a plain password compare in the routers.** Only in test fakes. Comments at the fake router's spawn (`routeros.rs`) and in `Handler::auth_password` (`ssh_server.rs`).

#### Open questions

- **SSH: a non-zero exit status is not looked at** (`routers/ssh.rs: run_on`). A cut connection now fails, but exit 1 with empty output is taken as the output. Which commands refuse a non-zero status is a choice per caller: OpenWrt's `uci` and the Windows read should; the SSH plugin's may not.
- **Windows: a failed read is taken as no records.** `-ErrorAction SilentlyContinue` prints `[]`; needs a real Windows DNS server to check.
- **Gravity and Hetzner read a list they can't parse as no records** (`unwrap_or_default`). Gravity may answer `records: null`; a strict parse needs the real API's shapes.
- **Porkbun's rate-limit wait is lost when a 503 isn't JSON** (`call` parses the body first). Unverified against Porkbun.

#### Fixed

- **RFC 2136: the zone's own name couldn't lose a type's records at a primary that answers only its own zones.** The wildcard check asked a name outside the zone and got REFUSED. Now it asks only under the zone. `the_zone_itself_loses_its_records_at_a_primary_that_answers_its_zone_alone` (`rfc2136.rs`).
- **RFC 2136: a wildcard's records were known only in one order.** Now compared sorted. `a_wildcard_of_several_records_is_known_in_any_order` (`rfc2136.rs`).
- **UniFi took `tls_fingerprint` beside an http:// URL.** Now refused at load. `a_key_or_a_user_and_never_both` (`routers/src/unifi.rs`).
- **UniFi without a fingerprint stopped the start on a machine without CA certificates.** Now it uses the shared trust roots. No test; comment at `Client::new` (`unifi.rs`).
- **OVH kept the clock offset forever.** Now asked again after a refusal. `a_clock_set_right_since_is_asked_again_after_a_refusal` (`ovh.rs`).
- **OVH: a change made during another update's refresh was not published.** The flag is now cleared before the request. No test of its own; `what_was_not_published_is_by_the_next_update` still holds the failure case.
- **OVH failed on a null `ttl`, `subDomain` or `target`.** Now read as missing. `a_ttl_that_is_null_is_read_as_none` (`ovh.rs`).
- **A RouterOS answer was bounded per word and per row, not in all.** A peer sending words without end was kept until the timeout. Now at most 16 MiB per answer, counting every length. `an_answer_longer_than_any_router_sends_is_refused_before_it_is_all_kept` (`routeros.rs`, `LONGEST_ANSWER`).
- **RFC 2136: a name whose own records equal a wildcard's above it never lost them.** They were mistaken for the wildcard's. Now records of a type with no wanted values are always deleted. `a_name_loses_its_own_records_that_are_the_same_as_a_wildcards` (`rfc2136.rs`).
- **SSH: a command whose connection was cut was taken as done.** Now it fails without an exit status or signal. `a_command_whose_connection_is_cut_is_not_taken_as_done` (`routers/src/ssh.rs`).
- **RFC 2136: BADTIME was told as a key problem.** Now it names the clock. `what_the_server_refuses_says_what_to_check` (`rfc2136.rs`).
- **Windows over SSH without `host_key` gave no warning.** Now once, with the key to pin. `over_ssh_unpinned_it_warns_once_with_the_key_to_pin` (`windows.rs`).
- **Route 53: an alias set made a malformed DELETE, and the whole batch was refused.** Now an alias of a type with no wanted values is left as it is. `an_alias_of_a_type_none_is_wanted_of_is_left_as_it_is` (`route53.rs`).
- **The 1 MiB answer limit cut whole-server listings.** Listings now read 16 MiB. `an_answer_is_read_up_to_a_mebibyte_and_a_listing_up_to_16` (`http.rs: send_listing`).
- **AdGuard Home, Pi-hole, UniFi and Windows removed records before adding.** Now missing addresses are added first. `a_new_address_is_made_before_the_old_one_goes` (`adguardhome.rs`, `pihole.rs`, `unifi.rs`), `a_record_of_another_ttl_is_made_again_and_the_names_under_it_are_left` (`windows.rs`).
- **OpenWrt: a removed address that a lease still serves failed the update.** Now, when every wanted address is served, it is taken as served from elsewhere; a reload that didn't take is no longer seen by the look-up for a removal alone. `an_address_removed_that_a_lease_still_serves_is_no_failure` (`openwrt.rs`).
- **Cloudflare wrote a TXT text with quotes or backslashes unescaped, and compared what it had with the escapes kept.** Such a text was removed and written again at each pass. Now it is written with `quoted` and read with `unquoted`, as the other providers do. `a_text_with_quotes_is_written_escaped_and_read_as_the_same` (`cloudflare.rs`); the fake keeps the content as given, so how Cloudflare itself reads it is not shown.
- **SSH with `host_key`: a host that showed the pinned key and then failed was told as having another key.** Now that arm takes only a key other than the pinned one, and the failure itself is told. No test: the fake SSH server can't fail after showing its key. `routers/src/ssh.rs: connect`.
- **Every command over SSH was a connection and a login of its own**: one a minute for a plugin, and four or more for one OpenWrt update. The connection of a command that ended is now kept for the next, and closes by itself after five minutes without one. A kept connection that closed, or that doesn't open a channel within 10 seconds, is replaced before the command is sent; a command already sent is never sent again, since it may have changed the host. `commands_close_together_share_a_login_and_ones_far_apart_do_not`, `a_kept_connection_that_closed_or_went_silent_is_replaced_before_the_command`, `a_command_cut_on_a_kept_connection_is_not_sent_again` (`routers/src/ssh.rs`).
- **The same code in several providers.** `PerRecord::delete` takes the name, so Gravity's wrapper is gone; `canonical_set` and `written` (`records.rs`) are the one place for a set's canonical values and its TXT quoting; `Http::build` makes the client once; `routers::ssh::check_host_key` is the one check of `host_key`, for OpenWrt, Windows and the SSH plugin.

#### What a user can notice

- A zone's own name at an authoritative-only BIND, Knot, NSD or PowerDNS can be updated.
- A UniFi zone or plugin with an http:// URL and a `tls_fingerprint` is refused at load.
- After NTP steps the clock, OVH recovers at the next retry.
- A MikroTik router or plugin sending more than 16 MiB in one answer fails at once.
- A name with its own records equal to a wildcard's loses them; under a wildcard, a name that wants no records of a type gets one no-op update per pass.
- An OpenWrt or Windows zone, or the SSH plugin, whose connection drops during a command fails and retries.
- An SSH plugin, and an OpenWrt or Windows zone over SSH, log in once for commands less than five minutes apart.
- During a prefix change a name keeps its old address until the new one is written.
- A wrong clock is named as the cause of an RFC 2136 refusal; a Windows zone over SSH without `host_key` warns once.
- Large OPNsense, pfSense, AdGuard Home and Pi-hole servers keep working; a Route 53 alias stays.
- Removing an address a lease also serves no longer fails, though it still waits 10 s.

### The configuration: `crates/config`, `crates/values`

#### Checked and fine

- **A name template is checked with the shortest sample.** A name that comes out too long is left out, with a warning. Comment at `NameSpec`'s parse (`names.rs`).
- **Secrets are substituted once, and never printed.** `a_variable_is_put_in_as_text_whatever_it_has`, `it_does_not_print`, `a_secret_is_in_no_dump_of_the_configuration`.
- **An IPv4-mapped address in a filter.** Every address is made canonical before it gets there. Comment at `MaskedAddress::matches` (`filter.rs`).
- **An instance pattern of many stars.** Linear, going back to the last star. Comment in `InstancePattern::matches`.
- **Alias expansion filling memory.** The file is the machine owner's. Doc of `yaml::tree`.
- **A huge `cache.size`.** Nothing is allocated ahead. Comment at `CacheSection.size` (`dns.rs`).
- **Overflow of times, duplicate keys, YAML 1.1 words.** `it_is_read_from_a_text_or_a_number` (`duration.rs`), `a_key_written_twice_is_an_error_with_its_line`, `the_words_of_yaml_1_1_are_words` (`yaml.rs`).
- **`global` taking benchmark and documentation ranges.** No host of a network has them. Comment at the `Kind::Global` arms (`filter.rs`).
- **A password written as a number shown in a load error.** It is the file's own text, shown to its owner at start. Comment in `reword` at the "invalid type" return (`load.rs`).

#### Open questions

- **A `server_name` may not appear twice in the whole file, but `docs/listeners.md` says per shared address and port.** The comparison also keeps case and a final dot. The owner picks the rule; then the code or the page follows.

- **The schema and the loader disagree on times in quotes ("300") and families as text.** Which side wins is the owner's call.
- **`0.0.0.0` and `[::]` in `listen` load but bind nothing.** Read them as every address, or refuse them with a hint.
- **Small loader gaps.** `type:` or `provider:` written as a non-string says `"" is not a plugin type`; `family: [4, 4]` asks twice; the schema allows `_TCP` but not `_Tcp`, which the loader takes.
- **`crates/config/src/dns.rs` is 2270 lines** along clear seams (listeners, certificates, resolvers, zones and loops, permissions). A split into `dns/` with `pub use` keeps the paths.

#### Fixed

- **A null `allow` meant the wider default.** Now refused with "it is empty". `an_empty_allow_is_refused_wherever_it_is_written` (`tests/load.rs`).
- **`block.answer: null` unquoted meant nxdomain.** Now null. `a_blocked_answer_is_nxdomain_for_a_minute_without_more`.
- **A zone's `resolvers:` with nothing after it meant every resolver.** Now refused. `a_zone_of_resolvers_is_answered_by_those_it_names`.
- **The docs gave `dns://:53` and `tls://:853`, which the parser refuses.** They now say `dns://53` and `tls://853`. The made-files check.
- **Push source names with a backslash, `.`, `..`, or differing only by case.** Now refused. `a_push_source_is_named_as_its_router_sends_it`.
- **Under ACME, a certificate or key could be the account key's file.** Now refused. `a_certificate_of_acme_with_its_files_and_one_without`.
- **A time had no upper bound.** Now at most ten years. `it_says_what_to_write_instead` (`values/src/duration.rs`).
- **An https:// entry in a listener used only by the device loaded.** Now refused. `an_entry_of_home_assistant_is_in_a_listener_of_the_device_alone`.
- **A plugin named `kernel` or after another type made `reported.by` ambiguous.** Now refused. `what_is_wrong_in_a_plugin_is_said_at_its_key`.
- **An empty section was reported with a Rust type name.** Now described in words. `a_section_or_an_entry_that_is_no_mapping_is_said_at_its_key`.
- **One wrong key in a resolver, web or homeassistant section also asked to delete the listeners and blocklists it uses.** The section was left out of the checks of use. Now what it names is read from the raw tree. `a_section_whose_settings_are_wrong_still_uses_what_it_names` (`tests/load.rs`; `load.rs: written_names`).
- **A key written as `8` and as `"8"` in one map merged silently.** Now the YAML is read by its own visitor, which refuses it with its line. `a_name_written_as_a_number_and_in_quotes_is_written_twice` (`yaml.rs`).
- **`bootstrap: []` let a host-name upstream load that could never be looked up.** It is now refused as with no bootstrap. `a_bootstrap_and_the_upstream_servers_it_looks_up` (`tests/load.rs`).
- **Two sources with `remember` whose names differ only in case shared one file on a case-insensitive file system.** Now refused, as push sources already were. `a_sources_name_names_a_file_and_has_no_slash`.
- **The "there is no X" text was written out nine times.** Now `no_such()` (`load.rs`), with the same messages; `config::names::hostnames`, used by nothing, is gone.

#### What a user can notice

- An `allow:` or `resolvers:` with nothing after it is an error, where it used to open to everyone.
- `answer: null` answers 0.0.0.0 and ::.
- New load errors: push names, ACME files, times over ten years, https:// in a device listener, plugin names.
- A wrong key in a resolver, web or homeassistant section is reported on its own, without "no ... uses it".
- A map that writes one key both as a number and in quotes fails to load.
- `bootstrap: []` with a host-name upstream is now an error, and so are two `remember` sources whose names differ only in case.

### The sources and the plugins: `crates/sources`, `crates/plugins`

#### Checked and fine

- **Garbage on the dns source's socket.** One buffer is reused, within the try's timeout. Comment above the buffer in `sources/src/dns.rs: ask`.
- **A push lifetime of ten years overflowing the clock.** A time is at most ten years. `the_longest_lifetime_adds_to_the_clock_without_overflow` (`push.rs`).
- **An empty push update wiping the source.** With no family named, nothing changes. `an_update_of_nothing_keeps_what_there_is` (`push.rs`).
- **The push password.** Compared over its whole length; an empty one is refused. Doc comment of `Push::accepts`; `without_a_password_it_accepts_none_not_even_an_empty_one`.
- **A push lifetime across a restart or a clock moved back.** `a_restart_keeps_what_was_sent_for_what_is_left_of_its_lifetime` (`push.rs`).
- **`killpg` after `wait` hitting another process.** The group id stays taken while any member lives. Comment in `command.rs: end`.
- **A failed or partial answer removing addresses.** Only the families reported are replaced. `an_answer_is_all_there_is_and_a_failure_keeps_what_it_could_not_tell` (`sources/src/lib.rs`).
- **A plugin reading cut by the stop.** It only asks the router and writes nothing. Comment above the select in `run` (`plugins/src/poll.rs`).
- **The dns and http deadlines going below zero.** Saturating; a try of none fails at once. Comments above `family_end` (`sources/src/dns.rs`, `sources/src/http.rs`).

#### Open questions

- **A homeassistant source can say "sent no state" of a state it took.** A race with the device task; it needs a `connected()` called from `device.rs`.
- **The UniFi plugin's `ipv6_address` was never checked against a real console.**
- **Kea rows are taken without their expire time.** Needs a live run against Kea.
- **MikroTik ARP and neighbor rows marked `invalid` or `disabled` are still reported** (`mikrotik.rs: neighbors`), though `own()` leaves both out. Needs a RouterOS check of what such rows carry.

#### Fixed

- **An http source's error showed its URL whole, with any password.** Now only its scheme, host and port. `an_error_names_a_url_by_its_scheme_host_and_port_alone` (`sources/src/http.rs`).
- **A push file left by 0.31 stopped the start.** Now skipped with a warning. `a_file_of_0_31_is_passed_over` (`push.rs`).
- **Only the current Kea lease file was read.** Now the older files first. `keas_files_are_read_oldest_first_as_kea_loads_them` (`plugins/src/parse/freebsd.rs`).
- **The MikroTik plugin failed whole when one table trapped.** Now that table is empty, with a warning. `a_router_is_read_whole_and_a_table_it_refuses_is_none` (`mikrotik.rs`).
- **The MikroTik plugin logged in at every reading, and RouterOS writes its flash at every login** (the user's last login time: two sectors each on RouterOS 7.24, none for a command on an open connection; measured on a CRS317 with `/system resource`'s `write-sect-total`). The connection is now kept for readings less than five minutes apart, and a reading on a kept connection that closed, or that doesn't answer within 10 seconds, is asked again on a new one. `it_logs_in_once_for_readings_close_together`, `a_kept_connection_that_closed_or_went_silent_is_read_again_on_a_new_one` (`plugins/src/mikrotik.rs`); six readings of a real CRS317 were one login.
- **Every command source failed when the configuration was given without its folder**, as `--config config.yaml`: its folder was the empty path, which no program can be run in ("No such file or directory"). It is now `.`. `a_configuration_given_without_its_folder_is_of_the_folder_ipv6ddns_runs_in` (`crates/ipv6ddns/src/main.rs`); found in the HAOS VM.
- **What a command prints was read without bound.** Now at most 64 KiB, then the program is ended. `a_program_is_run_and_one_that_fails_or_hangs_is_an_error` (`command.rs`).
- **A UniFi answer of JSON that is not a list read as a router with no clients.** Now an error with what the console said. `an_answer_that_is_no_list_is_an_error_and_not_a_router_with_no_clients` (`plugins/src/unifi.rs`).
- **A Kea lease released or deleted was read as live.** Kea writes the row again with `valid_lifetime` 0. Now such a row holds no lease. `kea_tells_its_columns_and_its_last_row_holds` (`plugins/src/parse/leases.rs`).
- **Kea's DHCPv6 prefix delegations were read as host addresses,** and the router that got one was given an AAAA record of the prefix. A row with `lease_type` 2 is now left out. `kea_tells_its_columns_and_its_last_row_holds` (`parse/leases.rs`).
- **The wall clock in seconds was written four times in `sources`.** Now `seconds_now()` in `lib.rs`.

#### What a user can notice

- On pfSense and OPNsense with Kea, hosts no longer drop out after the hourly cleanup.
- RouterOS 6 without the ipv6 package reports its ARP neighbors and leases.
- A MikroTik router shows one API login of the plugin, not one a minute, and its flash is no longer written for each.
- A UniFi plugin whose console answers an error shows failing, not 0 neighbors.
- On pfSense or OPNsense with Kea, a host that releases its lease stops being reported with its DHCP name.
- With Kea's DHCPv6, delegated prefixes no longer become AAAA records.

### ESPHome: `crates/esphome`

#### Checked and fine

- **A frame's length, varints and a Noise message's inner length.** Checked before use; no panic. `a_plain_frame_that_is_broken_is_an_error`, `a_noise_frame_that_is_broken_is_an_error`.
- **A plain connection or the key of zeros when the device has a key.** Refused. `a_client_without_the_key_can_give_it_and_do_nothing_else`.
- **A connection of the old key after a change.** Trust is checked at every message. `a_key_that_changes_lets_go_every_connection_of_the_one_before`.
- **Two keys given at once.** One write lock. `of_two_keys_given_at_once_one_is_taken`.
- **The reading task left when `serve` is dropped.** Comment at `reading.abort()` (`serve.rs`).
- **A Noise frame said again or out of turn.** The receive nonce refuses it. `a_noise_frame_said_again_or_out_of_turn_is_an_error` (`frame.rs`).
- **A silent client.** Pinged after 60 s of silence, disconnected after 180 s. `a_client_is_let_go_after_it_says_nothing_for_a_while` (`serve.rs`).
- **The trusted count going below zero or leaking.** Added once, taken away only if added. `the_trusted_clients_are_counted_after_their_hello`.
- **A key given while another is told, and a trusted client waiting on room.** Comment "Told after the lock is let go" at `NOISE_ENCRYPTION_SET_KEY_REQUEST` (`serve.rs`).
- **A state longer than Home Assistant holds.** Cut to 255 characters. Comment at `stated`.
- **No key with provisioning off.** Not reachable from ipv6ddns. Doc comment of `Server::provisioning` (`lib.rs`).
- **A hostile Noise handshake against the 128-byte buffers.** snow errors, never panics, and every error is a wrong key. Comment at the buffers in `frame.rs: accept`.
- **The reading task buffering frames without bound.** At most 8 frames of 64 KiB, then it waits. Comment at its `mpsc::channel` (`serve.rs`).

#### Open questions

Nothing at present.

#### Fixed

- **A client that didn't finish its handshake was held forever.** Now 10 s. `a_client_that_does_not_finish_its_handshake_is_let_go` (`serve.rs`).
- **A client that stopped reading blocked its connection.** Now a write has 30 s. `a_client_that_does_not_read_is_let_go` (`serve.rs`).
- **Entities that came between a client's list and its subscription were never listed.** Now the client is disconnected so that it lists again. `an_entity_that_comes_between_the_list_and_the_subscription_lets_the_client_go` (`serve.rs`).
- **The count of trusted clients could arrive out of order.** Now read from the counter itself. No test; `crates/ipv6ddns/src/device.rs: run`.
- **Home Assistant was disconnected every 3 minutes, its entities unavailable until it connected again.** aioesphomeapi counts any message from the device as a ping reply, so while states arrive it sends nothing, and the device dropped it after 180 s of silence. The device now pings a client that has been quiet for 60 s, as ESPHome devices do, and drops it only when that goes unanswered. `a_client_told_states_that_answers_the_device_pings_is_kept` (`serve.rs`); aioesphomeapi `connection.py`, "Any valid message from the remote cancels the pending ping".
- **Home Assistant was disconnected every 10 minutes while new names kept appearing**, as the device grew its list of entities, which Home Assistant reads only when it connects (its ESPHome integration's `_on_connect`; aioesphomeapi takes a listing only as the answer to its own request). The list now grows only while no client with the key is connected: a new name's entities wait for the next connection. `new_entities_wait_while_home_assistant_is_connected` (`device.rs`).
- **Home Assistant kept one entity of each name that is in two zones, and logged an error for the other at every connection.** Its ESPHome integration makes an entity's unique id of its sub-device and its name (aioesphomeapi's `build_unique_id`, version 3: `{mac}/{device_id}/{type}/{name}`), not of the device's `object_id`, and both were "<name> addresses" of the device itself. Each zone is now a sub-device of its own, and its names' entities are of it. `each_zone_is_a_sub_device_of_its_own` (`device.rs`); the unique id built by aioesphomeapi in `tools/esphome-program.py`.
- **An entity could be listed under a sub-device its client had not been told about**, when a zone's first name came between the client's request for the device's information and its request for the list. The list now holds only entities of the sub-devices the client was told about, and the subscription disconnects the client so that it asks again. `the_entities_listed_are_those_the_sub_devices_were_told_of` (`serve.rs`).
- **A zone's sub-device was named "ipv6ddns", whatever `friendly_name` the device has**, so two instances with a zone of one key were two devices of one name. It is now named after the device. `each_zone_is_a_sub_device_of_its_own` (`device.rs`).
- **Two zones whose keys hash to one id were one sub-device**, and a name in both one entity again. Each zone now has its own id: its key's, or, when two keys give the same one, the next free id for the second, in key order. `two_zones_whose_keys_give_one_id_are_two_sub_devices` (`device.rs`).
- **A name's entities, one set per name, were all added enabled.** They are listed `disabled_by_default`, for the user to enable the ones wanted; the device's own stay enabled. `tools/esphome-program.py`, run by `tools/live-esphome.sh`, checks it against aioesphomeapi.
- **A restart of ipv6ddns removed every zone's device from Home Assistant, with the entities a user had turned on, and their names came back only at Home Assistant's next connection.** Home Assistant connects again within seconds, before the names are known; its ESPHome integration removes a sub-device the device's information doesn't list, and the list didn't grow while it was connected. Every configured zone's sub-device is now listed from the start, and in the first minute the list grows while Home Assistant is connected, at most every 10 s. `every_configured_zone_is_a_sub_device_from_the_start`, `new_entities_wait_while_home_assistant_is_connected` (`device.rs`), `the_device_lists_its_own_sub_devices_with_entities_or_not` (`serve.rs`); found and checked in the HAOS VM, the entity turned on kept through a restart.
- **No limit on connections per listener, and accept errors retried at once.** Now 32 slots, as in the Go version, past which a connection is dropped, and 100 ms after a failed accept. `a_listener_lets_go_a_connection_past_its_places` (`crates/ipv6ddns/src/device.rs`).
- **A client that pinged but never said hello held a device's connection slot for good.** `BEGINNING` covered only the handshake. Now a connection with no hello 10 s after it began ends at the next tick. `a_client_that_does_not_say_hello_is_let_go` (`serve.rs`).

#### What a user can notice

- A frozen Home Assistant host no longer shows as connected forever.
- A name that appears while Home Assistant reconnects shows up there.
- A device listener holds at most 32 connections.
- A restart of ipv6ddns no longer takes away a zone's device and the entities turned on there.
- Home Assistant is no longer dropped every 3 minutes, nor every 10 for new names, which it gets at its next connection; and a name's entities are added to it turned off.

### The packages, the release, CI, the tools and the pages

#### Checked and fine

- **`release.sh` and `build.sh` going on after a failure inside a piped loop.** `set -e` ends the subshell of the loop, the last command of the pipeline. Comments at `tools/release.sh` `binary()` and in `tools/build.sh`.
- **The service file: exit 78 and the stop's time.** `EXIT_CONFIGURATION` is 78; 40 s covers the 30 s `STOP`. Comments in `packaging/ipv6ddns.service`.
- **The rpm and deb scripts on upgrade.** `tools/package-test.sh` checks upgrade and removal.
- **The app binding port 53.** Comment in `homeassistant/addon/config.yaml`.
- **The release run without tests or on another tag.** Comments in `.github/workflows/release.yaml`.
- **The metrics the pages name.** Each is in the code. `every_metric_the_documentation_names_is_in_the_code` (`crates/xtask/src/examples.rs`).
- **The flags the pages name.** `the_command_takes_its_flags_and_nothing_else` (`flags.rs`).
- **The systemd unit's `MemoryDenyWriteExecute` and `RestrictAddressFamilies`.** No JIT, no program run on Linux, every family discovery needs. Comments above both in `packaging/ipv6ddns.service`.
- **Alpine and Arch scripts with no init running.** They look for it first. Comments in `packaging/arch-*.sh`, `apk-postupgrade.sh` and `apk-preremove.sh`.
- **Not read line by line yet:** the provider pages, the router guides, `filtering.md`, `sources.md`, `migration.md`, `SECURITY.md`.

#### Open questions

- **Unpinned test images and `aioesphomeapi`** (`live-plugins.sh`, `live-test.sh`, `unifi-os-vm.sh`, `report-pictures.sh`). Settled by pinning each by digest, then a run of each.
- **The UniFi API-key path is never run against the real server.** `tools/unifi-os-server.sh` exports a key no test reads.

#### Fixed

- **Ten pages contradicted the code** (`resolver.md`, `installation.md`, `configuration.md`, `mikrotik.md`, five guides). They now say what it does. `cargo test -p xtask` (links and examples).
- **The manual page said Linux runs without raw sockets.** It doesn't start without them. The xtask test of the made manual page.
- **`filtering.md` gave `http://0.0.0.0:8080` for every address.** Now `http://8080`.
- **`resolver.md` described a `Shared:` line and a `shared` key that no longer exist.** It now names the `Listeners:` section and each socket's `names` and `default` in `/status.json`. `every_link_of_the_documentation_leads_somewhere` (the new anchor).
- **CI ran no ACME or ESPHome live test,** though CONTRIBUTING.md said it did. Now each is a job, `acme` and `esphome`, of `.github/workflows/ci.yaml`.
- **`dist-rust/` binaries were tracked in git,** 373 MB. Removed; the history still has them.
- **The release took any one green CI run of the commit.** Now the tag runs all of CI itself, and publishes what that run built and tested. No test; `.github/workflows/release.yaml`.
- **`release.sh`'s tar pipes hid failures, and made empty archives on macOS.** Now through files, and it stops without GNU tar. No test; `tools/release.sh: files`.
- **`report-pictures.sh` wrote an empty report over the tracked one.** Now it stops when the program doesn't answer, and copies only a report that is not empty. No test; `tools/report-pictures.sh`.
- **`resolver.md`'s list of cache keys left out `stale.ttl`.** Now listed, and in the example. `cargo test -p xtask`.

### What came after: the privilege drop, the guard, the state kept, DNR and push

What landed between bedab30 and cc38627, reviewed on 2026-12-14: `privilege.rs` and the packages, `guard.rs` and `alerts`, `discovery.remember`, `remove_orphans` and a source's `remember`, `advertise.rs`, and `push`.

#### Checked and fine

- **The privilege drop's order.** Bounding set, ambient, the check of what is needed, inheritable, keepcaps, the groups and ids, then permitted and effective cut to what is needed, no_new_privs, and the check that root can't be taken back. Without CAP_SETPCAP it is still safe, as the permitted set is cut. Comments in `give_up` (`privilege.rs`).
- **The walk that makes the state folder the user's.** By an `O_PATH|O_NOFOLLOW` handle with `AT_EMPTY_PATH`; links, files with more than one name and other file systems are left alone, and the top folder goes last. `--starter` writes with `create_new` and mode 0600.
- **The guard's parsing of DHCP, RS and RA.** Every slice is taken with a check (`split_first_chunk`, `get(..len)?`); the BPF jumps of `FILTER_V4` and `FILTER_V6` are right. Memory is bounded: 64 sources, 200 alarms, and the alert service's sets are pruned. The HTTP client has a 30 s timeout and no redirects, and `told` and `without_url()` keep the secrets of a URL out of the log and the report.
- **The state files are written whole.** Written beside, `sync_all`, renamed, 0600; a file that is corrupt, of another version or unreadable is skipped, and never fails the start.
- **`remove_orphans` across a crash.** A crash between the provider's write and the file's leaves the name out of it, so it is never removed; a failed removal is tried again; an orphan's timer is reset by nothing but its own name.
- **The DNR option.** Byte for byte as radvd's; router lifetime 0, no flags nor prefixes; from the link-local address to ff02::1 at hop limit 255; an RS counts only at 255; the advertisements are withdrawn at the stop and when a listener or certificate goes.
- **The push PUT.** Its password is checked before any change, in constant time, a 401 waits a second, the body is bounded in size and time, one bad line refuses all of it, and the read-modify-write holds the lock.

#### Open questions

- **An ACME certificate written outside the state folder.** `state_dir.join(certificate)` takes an absolute path or one with `..`, which the user 65532 may not write: the renewal fails at run time. It could be refused at load.
- **systemd's `StateDirectory=` and `own()`.** With `state_dir: /var/lib/ipv6ddns` (the NixOS module's), systemd makes the folder root's at each start and `own()` makes it the user's again. `tmpfiles.d` in place of `StateDirectory=` would end it. Not checked under systemd.
- **A protected address an impostor holds without a break.** The Spoofed alarm comes only from a move: one move and then silence ends it after `quiet`, though the impostor still holds the address. The `Seen` path could check `owners` as it checks this machine's own addresses.
- **A router allowed by MAC is trusted on its word.** The MAC of an advertisement is its source link-layer option, which the sender writes; the ICMPv6 socket never sees the frame's. Read RAs from the packet socket, or say so in `docs/alerts.md`.
- **Link-local addresses are compared across interfaces.** `own_ips` and `owners` are keyed by the address alone: one `fe80::1` on two watched VLANs is a Spoofed alarm for good. Rare.
- **A flood of made-up routers logs each alarm.** About 400 lines a second while it lasts; one alarm per interface past a few would be one line.
- **DNR across IPv6 addresses.** The instances are the listener's, not each address's: `tls://[fd00::53]` with `https://[fd00::54]` announces `h2,dot` at both. Instances by address would settle it.
- **`announce: true` with an entry on `::`** advertises on every interface the discovery runs on, a router's WAN too, as the docs say.
- **`/push/<source>` is matched before percent-decoding.** A push source named with a space or `%` can't be reached; its names could be refused.
- **A Home Assistant source with `remember` writes its file on a worker of tokio.** Small and rare; `spawn_blocking` as the zones and the discovery do.
- **`discovery.remember` with no address in the file and a clock behind it.** `written` bounds the file's time, from this review on; a file from before it, with only names, still takes them at their written expiry.

#### Fixed

- **`remove_orphans` removed a name another zone of the same ipv6ddns wrote.** A task moved to a zone of the same domain lost its records an hour after the start. Now an orphan another zone has is dropped without a pass. `a_name_written_before_the_start_that_another_zone_has_now_is_left_as_it_is` (`zone.rs`).
- **`discovery.json` lost the addresses waiting for their network.** A write before a router advertised the network, or a stop, left them out. Now `Restore::kept` writes them too. `an_address_that_waits_for_its_network_is_written_again` (`remember.rs`).
- **A clock behind `discovery.json` stretched its lifetimes.** A start before NTP, at 1970, gave a name 56 years. Now the file has when it was written, and a clock behind it or its newest address is taken as at that time. `a_clock_behind_the_file_stretches_nothing` (`remember.rs`).
- **A source's name with `/` was accepted.** Its file could never be written. Now it is refused at load. `a_sources_name_names_a_file_and_has_no_slash` (`tests/load.rs`).
- **DNR announced a protocol served only over IPv4 at the IPv6 addresses.** Now the instances come from the IPv6 entries, unless the addresses are written; IPv4-only entries need `interfaces` too, as nothing else says where. `the_usual_ports_are_one_resolver_and_each_other_port_its_own` (`listen.rs`), `announce_is_true_or_where_and_says_what_it_can_t_be` (`tests/load.rs`).
- **A withdrawal came after what replaced it in one RA.** Now it comes first. `a_resolver_no_longer_told_is_withdrawn_once_and_an_interface_told_nothing_is_let_go` (`advertise.rs`).
- **A flood of made-up routers ended an alarm that went on.** Past 200 alarms the oldest active went, of any kind, and its end was sent. Now the room is made from the flood's own kind. `a_flood_of_made_up_routers_ends_no_alarm_of_another_kind` (`guard.rs`).
- **`alerts.quiet` under 10 minutes made a lasting conflict flap.** Now 10 minutes is the least (`QUIET_LEAST`, `config/src/alerts.rs`).
- **The folders above a new state folder were made 0700, root's.** The user ipv6ddns runs as could not reach it. Now only the state folder is. Comment in `make_folder` (`privilege.rs`).
- **A start that couldn't give up root had already moved the pre-0.35 files.** `prepare_state` ran before `give_up`'s checks, so a start that exited 78 had moved them into `state/` and made them 65532's: going back to 0.34 found no ACME certificate nor Home Assistant key. Now `ready()` checks the capabilities, the user's groups and where the state folder is (or of its nearest existing parent, when it doesn't exist yet) before anything is done. The check of a state folder that isn't private needs none: the pre-0.35 files only move into a state folder that doesn't exist yet. `a_start_that_cant_give_root_up_moves_nothing_of_before` (`tests/live.rs`), `a_folder_not_made_yet_is_where_its_nearest_one_that_is_says` (`privilege.rs`).
- **The router advertisements of DNR had M and O clear.** Linux takes them from the last RA heard (`ndisc_router_discovery`, "Remember the managed/otherconf flags from most recently received RA message"), and NetworkManager's ndisc as well, so on a DHCPv6 network ours turned the hosts' DHCPv6 off until the router's next RA. Now they carry the flags a router on the link sent last (a router being one with a lifetime or a prefix), and the first waits up to 4 seconds for them (`ROUTERS_WAIT`). `what_is_sent_has_the_flags_of_dhcpv6_of_the_links_routers` (`advertise.rs`), `the_flags_of_dhcpv6_are_taken_of_a_router_that_is_one` (`ndp.rs`), and the live `it_tells_its_resolver_in_router_advertisements_answers_a_host_that_asks_and_withdraws_it_at_its_stop`.
- **A frame from another VLAN looked like one from the interface's own network.** On a port that carries VLANs tagged, with no interface of this machine of one of them, Linux takes the tag off, marks the frame of another host and still gives it to a packet socket of its protocol, and to the macvlans of the interface: the NAS guard mistook the house DHCP server on VLAN 100, answering a host there, for a rogue one on the LAN. Now a frame addressed to another host, `PACKET_OTHERHOST`, is ignored, like one this machine sent. A filter on the tag can't do it: the kernel clears the tag before a socket bound to a protocol sees the frame. `a_dhcp_server_of_a_vlan_this_machine_is_not_of_is_no_alarm` (`tests/live.rs`), which raised the alarm before.
- **The move of the pre-0.35 files took `blocklists.txt` or `homeassistant.state.bak`.** Now those two are matched by name. `the_files_of_before_move_into_state_once_and_the_configurations_own_stay` (`privilege.rs`).
- **The live test of the privilege drop looked for messages as they were before they were reworded** ("a folder of the system", "is not private"), and failed. It compiles only on Linux, so no other check saw it. Now it looks for the messages of `privilege.rs`. `it_starts_again_without_root_reading_what_it_gave_its_user_and_refuses_what_would_give_it_more` (`tests/live.rs`), with `tools/live-test.sh`.

#### What a user can notice

- A name moved to another zone of the same domain keeps its records after a restart.
- After a power cut where the router comes up last, the next restart still has the hosts' IPv6 addresses.
- `alerts.quiet: 5m` is refused: write 10m or more.
- An `announce` of `tls://192.168.1.2` with `addresses` alone asks for `interfaces` too.
- A source named `office/wan` is refused.
- A start without a capability it needs, or with `--user` of root's group, moves none of the pre-0.35 files.
- On a network of DHCPv6, the hosts keep it while ipv6ddns announces its resolver.
- On a port carrying tagged VLANs, the guard and discovery hear only the interface's own network: a DHCP server on another VLAN raises no alarm.

### What came after: the host names, the services, the release by pull request

What landed between e88e976 and cef07c3, reviewed on 2026-12-18: names made labels (`hostname.rs`), the services and TXT records in filters and names, the host names a name takes and the one reverse name, the report's page in files of its own, and the release pull request with its workflows and scripts.

#### Checked and fine

- **`HostName::clean` on any text.** 300,000 made-up inputs of mixed scripts, pictures and `xn--` pieces: no panic, every name 1 to 63 characters of letters, digits and hyphens with no hyphen at an end, and a clean name cleans to itself. `a_clean_name_cleans_to_itself` (`hostname.rs`) has the cases kept.
- **Whether a name came by a reverse query.** Every place that makes a `NameOrigin::Protocol` agrees (LLMNR and DNS do, mDNS by the record's type, the rest don't), and an mDNS name of a memory file from before the flag is skipped and counted.
- **The one reverse name.** The rank, the shortest TTL, `ptr: false` names left out before the empty name between is looked for, and the ranks merged across spellings in `view_of`.
- **`mac: []` and `hostname: []` are no rule,** as any filter's empty list; only `service: []` is refused, since a service filter without a type selects nothing.
- **`{service}` takes the services of every filter of the task** (`Task::services`, `crates/config/src/lib.rs`), not only of the filter that took the host. Meant: a task's filters say together what it takes, and hosts named by different services go in a task each, as `docs/filtering.md` says.
- **The report's page.** `filled` goes over the template once, so a name in the report can't be taken for a place. `the_page_has_its_parts_and_the_report_cannot_name_one` (`report_tests.rs`).
- **The workflows.** `actionlint` and `shellcheck` pass; no untrusted text reaches a `run:` but through `env`, and no workflow runs on `pull_request_target`.

#### Open questions

- **A name of Latin and Hebrew or Arabic letters loses one of the two** (`hostname.rs: punycode`). IDNA allows no label of both directions, and the cut from the end keeps what comes first: `TV סלון` is `tv`, and every `Samsung` with a room in Hebrew is `samsung`. The owner's call: keep the longer part, write a label IDNA would refuse (still a DNS label, shown as `xn--`), or leave it.

#### Fixed

- **`--explain` read a service without its TXT record.** A filter of `txt` left every host, and a `{txt:KEY}` name was never shown. `a_service_is_read_back_with_its_txt_record` (`explain.rs`).
- **A mark or a joiner of another script became a hyphen.** A Thai word was cut at each tone, and a Hindi one at its virama. Now every mark stays on its letter, a joiner stays where IDNA allows it, and what is never seen (the soft hyphen, the spaces of no width) is dropped, in Latin names too: `na\u{ad}s` was `na-s`. `keeps_the_marks_and_joiners_a_script_is_written_with` (`hostname.rs`).
- **Dependabot's pull request of a group was merged by its first update alone.** `previous-version` is the first crate's, so a minor update before 1.0 listed second, which Cargo takes for a breaking change, was merged without a review. Now every update of the pull request is looked at (`dependabot-auto-merge.yaml`).
- **A failure of git-cliff read as nothing to release,** which closes the open release pull request: in the pipe, jq read nothing and ended well. Now git-cliff is run alone and its failure ends the script (`tools/release-pr.sh`).
- **A failed move of `stable` could not be run again,** as it was a step of `publish`, after the release was out. Now it is a job of its own (`release.yaml`).
- **The release pull request invited an edit of the changelog that the next run wrote over.** Its text now says to make it last (`release-pr.yaml`).

- **A service filter's `txt` keys were not checked.** `FN` and `fn` in one filter kept one of the two, and a key with `=` or a space loaded and matched nothing. Both are refused now, as `{txt:KEY}` in a name is. `txt_keys` (`filter.rs`), in the test of the filters' errors (`tests/filter.rs`).
- **`hostname` with `pattern: []` and `sources` was no rule,** its sources ignored. Now it is refused, and the schema asks for a pattern; `hostname: []` alone stays no rule.
- **A release that failed between the draft and its publishing met its draft when run again.** Now the draft is deleted first (`release.yaml: publish`).
- **The release pull request was written again every day it was open,** as its heading had the day's date: a full CI run each day. The heading has the version alone now (`cliff.toml`); the release it links to has the date.
- **A release run waiting could be replaced by a newer run that releases nothing,** since GitHub keeps one pending run for a group. Now `publish` alone is one at a time, and a second run of a version stops before it writes over the images of the first (`release.yaml`).

#### What a user can notice

- A `service` filter with a TXT key written twice in different case, or with `=` or a space, is refused, and so is `hostname` with `sources` and `pattern: []`.
- `ipv6ddns --explain` shows what a `txt` filter takes and the names of `{txt:KEY}`.
- A device named in Thai, Hindi, Persian or another script written with marks gets its whole name, not one with hyphens in it: its `xn--` name changes once.

## The review of 0.31, the Go (November 2026)

### The resolver: `pkg/resolver`

#### Checked and fine

- **No failover on SERVFAIL/REFUSED from the first upstream.** By design, documented ("The first answer, whatever its code, is relayed"). `TestUpstreamFailover`.
- **UDP answers sent up to the client's EDNS size.** Documented. `TestTruncation`.
- **Names a zone doesn't have go upstream, not NXDOMAIN.** Documented. `TestAnswers`.
- **A parent zone's record under a deeper zone is never answered.** Intended; comment at `reverse.go:indexReverse`, `TestGivenNames`.
- **Records keyed without lower-casing while `lookup` lower-cases.** `ParseRecord` lower-cases every owner. Comment at `table.go:build`; `TestParseRecord` (`Printer` becomes `printer`).
- **IPv4-mapped addresses.** Unmapped everywhere. `TestDDREntriesOfSockets` ("IPv4-mapped"), `TestDDRHintsOf`.
- **Expired addresses.** Clamped to 1s. `TestCapTTL`, `TestAnswerTTLCappedByExpiry`.
- **CNAME loops.** Refused at load, bounded by `MaxChain`. `TestCheck`, `TestLongChain`.
- **`isAnswerTo` doesn't compare the class, and no 0x20.** Connected UDP socket, random port and id. Comment at `upstream.go:isAnswerTo`; `TestAnswerIsOfItsQuestionOnly`, `TestQueryEchoedIsNoAnswer`.
- **What the cache keeps.** `TestCache`, `TestCacheNegative`, `TestCacheTruncation`.
- **No bailiwick or DNSSEC validation of upstream answers.** Documented ("The cache adds no validation"); comment at `cache.go:put`.
- **DoT pool timer races.** `TestEncryptedShutdownCloses`, `TestDoTReconnect`.
- **The DoT dial deadline covers the handshake.** `tls.Dialer` applies it. Comment at `upstream.go:askTLS`; new `TestDoTSilentHandshake` in `encrypted_test.go`.
- **Bootstrap look-ups never under the status mutex.** `TestUpstreamByNameStatusDoesNotWait`, `TestUpstreamByNameKept`.
- **TSIG MAC verified before the time.** miekg/dns does so, so BADTIME is only signed for a right MAC. Comment at `update.go:serveSigned`; `TestUpdateSignatures`, new case "a wrong secret, an hour ago" (BADSIG, unsigned).
- **Truncated MACs.** Compared whole. Comment at `update.go:keyring.Verify`; new `TestSignatureWhole` in `update_test.go`.
- **No TSIG replay cache.** By choice, as most servers: a replay within the fudge makes again a change its key may make. Comment at `update.go:tsigFudge`.
- **TSIG not last, or over DoH/DoQ.** Refused. `TestSignedOverEncryptedRefused`, `TestUpdateWithoutKeys`.
- **TSIG on a shared DoT socket.** Refused unless the opener's. `TestServeSharedSigned`.
- **TTL of a present record not updated; no RFC 2136 CNAME rule.** Documented; no grant holds CNAMEs. Comment at `update.go:update`.
- **Prerequisites see the grant's records alone.** By design. `TestUpdatePrerequisites`.
- **A signed query in scope is answered from the grant alone.** Documented. `TestSignedQueries`, `TestSignedQueryBetweenIsForwarded`.
- **A key can't widen the query ACL.** `TestUpdateAllow`.
- **`warned` map growth.** Reset past 4096; comment at `update.go:shouldWarn`, `TestUpdateRefusedSignaturesLogged`.
- **Oversize updates.** `TestUpdateTooBig`.
- **A slow TLS handshake doesn't block the DoT accept loop.** `TestSilentTCPClients`, `TestManyClients`.
- **`started.Wait()` can't hang.** The sockets are bound before the servers are started. Comment at `server.go:Start`.
- **DoH client address from `RemoteAddr` alone.** `TestServeEncryptedRefused`, `TestServeSocketAllow`.
- **DoQ message id must be 0; no 0-RTT.** `TestServeQUICProtocolError`; comment at `serve_encrypted.go:serveQUIC`.
- **TLS session tickets per certificate.** Each certificate has its own config and ticket keys. Comment at `shared.go:tlsConfig`.
- **DDR and `resolver.arpa`.** `TestDDR`, `TestDDRWithoutEncrypted`.
- **Deadlocks.** `Status` holds the mutex throughout and nothing it calls takes it again; comment at `server.go:Status`. The new `ddrEntries` accessor is not called from it.

#### Open questions

- **HTTP/2 connection coalescing across listeners on a shared `https://` socket.** Unchanged. A request is routed by the handshake's server name whatever its Host, so a browser that reuses one connection for two listeners' names of one certificate has the second's queries answered by the first's resolver. What would settle it: a test with an HTTP/2 client that coalesces (one `http2.Transport` connection, two authorities) against two listeners of one certificate, and the owner's decision whether to answer `421 Misdirected Request` when the Host names another route. The 421 costs clients that send a Host other than the server name on purpose.
- **Routine DHCP conflict checks are logged as warnings** (`update.go:update`, a prerequisite that doesn't hold). Unchanged. What would settle it: a count from `TestLiveUpdatesKea`, or a real Kea, of how many YXDOMAIN/NXRRSET a normal renewal makes, and whether the owner wants them at info, or counted apart from `refused`.
- **The other choice.** An upstream BADCOOKIE over UDP could be asked again over TCP, or with a cookie, before the server counts as failed. Not done: no upstream at hand that requires cookies. A resolver that does (BIND with `require-server-cookie`) in the live tests would settle whether it matters.
- **The cost of a silent kept connection.** A kept connection gone silent now takes up to twice the server's time, 4 seconds, before the next server. A shorter time for the kept try would cut it, at the price of giving up on a slow answer.
- **Live tests.** `pkg/resolver` has no `TestLive`. The default allow of a port alone is held on a real link by the case "ports alone, without allow" of `TestLiveResolverDDR` in `cmd/ipv6ddns/live_resolver_ddr_test.go`: the case before it sets `allow` to everyone, which is why it never saw the bug. Seen failing against the old families, of the bound address, in a copy of the sources: "ports alone, without allow" and "ports alone" fail, an IPv4 client getting no `ipv4hint`, and refused without `allow`; and before them `TestPortAloneDefaultAllow` and `TestDDREntriesOfSockets`, which `tools/live-test.sh` runs first. Still missing there: a case with `[::]` entries, asked over IPv6, which must have no `ipv4hint`. The closed QUIC sockets have no live home: the process exits at shutdown in every live test, which closes the socket anyway.
- **The AD bit is not in the cache key.** An answer fetched for a query with AD set can be served, with its AD bit, to one without. As before this work; harmless to a client that ignores AD, and not a finding of the review.

#### Fixed

- **A port-alone listener refused every IPv4 client by default.** The default allow re-derived the family from the bound address, and a port alone is bound to `[::]` as `[::]` is. Each listened address now carries the families it is listened over (`listenedAddr`, `listenedAt`), from the entry's own address. The mirror image in DDR is fixed with it: an explicit `[::]` entry is IPv6 alone, and no longer hinted to IPv4 clients; a port alone is both. Files: `server.go` (`listenedAddr`, `listenedAt`, `listenedNetworks`, `Start`), `ddr.go` (`ddrEntries`), `serve_encrypted.go` (`encryptedListeners.open`), `shared.go` (`sharedAddr` comment). Tests: `TestPortAloneDefaultAllow` in `resolver_test.go`; `TestDDREntriesOfSockets` in `ddr_test.go` (cases "a port alone", "[::]: all of IPv6 alone", "0.0.0.0 and [::], apart").
- **A resolver was served through a shared socket before its own Start, and after a failed one: a data race on `s.ddr`, and a nil dereference with an encrypted upstream.** A `started` state, set under the mutex once Start has all it answers with, is checked where `stopping` was (`answering()` replaces `isStopping()`: DoT shared socket, DoH, the QUIC connection). The upstream clients (`dot`, `doh`) are made in `New` (`openUpstreams`). `s.ddr` is read under the mutex (`Server.ddrEntries`). Files: `server.go`, `shared.go`, `serve_encrypted.go`, `ddr.go`, `upstream.go`. Tests: `TestServeSharedBeforeStart` in `shared_test.go` (not answered before the start, nor after a start that failed, answered after; asked all the while it starts, under `-race`); `TestEncryptedUpstreamBeforeStart` in `encrypted_test.go`. `TestServeSharedSigned` now starts its servers, since one not started is handed no client.
- **An answer to an RD=0 query was served from the cache to RD=1 clients.** RD is in the cache key. Files: `cache.go`. Test: `TestCacheRecursionDesired` in `cache_test.go`.
- **Shutdown left the UDP sockets of DNS over QUIC open.** They are kept (`quicSockets`) and closed after the listeners and the connections. Files: `server.go`, `serve_encrypted.go`. Test: `TestEncryptedShutdown` in `serve_encrypted_test.go`, extended: the UDP address can be listened on again. Closing them lost a connection's close: one accepted was registered in its own goroutine, so one registered after Shutdown looked, or still in quic-go's queue, was closed after its socket, and its client waited out the 30 s idle timeout. The release job of v0.31.0, which runs `go test ./...` on a loaded runner, failed on it twice, where CI's `ci` job had passed three times. The accept loop registers the connection now (`registerQUIC`), and Shutdown waits for the loops (`quicAccepting`), which close what quic-go still has queued once the listener is closed, before it closes the connections and then the sockets. Test: `TestEncryptedShutdownClosesNewConnections`, 16 connections shut down right after their handshakes, which failed 12 times in 60 in a Linux container of half a CPU before, and none after.
- **EDNS was passed through, both ways.** The query sent upstream is built by the resolver (`upstreamQuery`): the question, the RD, AD and CD bits, and, when the client has EDNS, the resolver's OPT: size 1232, the client's DO, padding when encrypted, no option of the client's. The forwarded answer gets a fresh OPT as cached and local ones do (`relayed`), with only an Extended DNS Error (RFC 8914) carried over from upstream. `unpadded` is gone: `relayed` does its work. Files: `server.go`, `upstream.go`. Tests: `TestEDNSHopByHop` in `resolver_test.go` (cookie, client subnet and NSID don't reach the upstream; forwarded, cached and local answers have the same EDNS; an EDE is carried over, and not to a client without EDNS); `TestEDNS` changed (the upstream gets 1232, not the client's 3000). `TestDoT`, `TestDoH`, `TestPadded`, `TestTruncation`, `TestCache`, `TestServeLargeForwardedAnswer` hold unchanged.
- **NXDOMAIN for an empty non-terminal of a private reverse zone with names below it.** `table.reverseAt` tells whether a name is at or above something the resolver answers: an address with a name (tasks', templates', A/AAAA records'), a written record, or a zone of the reverse below. Such a name is NOERROR with no data. Files: `server.go`, `reverse.go` (`reversePrefix`, `reverseAt`, `reverses`; `reverseAddr` is now `reversePrefix` of a whole address), `private.go` (comment). Tests: `TestPrivateEmptyNonTerminal` in `private_test.go` (above a task's address, IPv4 and IPv6, above a record's, above a written PTR, in a zone of the reverse, and the names beside each, which stay NXDOMAIN); `TestPrivateReverse`'s assertion changed, with the two NXDOMAIN cases that remain right.
- **A kept DoT connection gone silent cost the query.** The retry on a new connection has a deadline of its own. Files: `upstream.go` (`askTLS`). Test: `TestDoTSilentKeptConnection` in `encrypted_test.go`.
- **BADTIME carried the server's time and fudge.** It is signed with the client's time signed and fudge, the server's time in Other Data, RFC 8945 5.2.3; the comment says so. Files: `update.go`. Tests: `TestUpdateBadTime` in `update_test.go` (time, fudge, other data, and the MAC made again over the request's MAC and the response); `TestUpdateSignatures` comment fixed. **About miekg/dns's client:** `dns.Client.Exchange` returns `dns: bad authentication` (`ErrAuth`) for this response before and after the fix. Its `stripTsig` refuses any NOTAUTH response before it looks at the signature, so it can verify no BADTIME at all; the test therefore sends the message by hand and recomputes the MAC with `dns.TsigGenerate`.
- **A name given addresses didn't stop the wildcard above it from answering names below it.** `names.owner` stops at a parent that has addresses now. Files: `table.go`. Test: `TestGivenNameStopsWildcard` in `given_test.go` (and the wildcard answers again once the addresses are gone).
- **An EDNS version other than 0 was answered normally.** It is answered BADVERS with an OPT of version 0, after the allow check. Files: `server.go` (`answer`). Test: `TestEDNSVersion` in `resolver_test.go`.
- **A DoQ answer past 65535 bytes was sent with a wrapped length; a DoH upstream body past it was read cut short.** The DoQ answer is truncated as over TCP; the DoH body is refused. Files: `serve_encrypted.go` (`answerQUIC`), `upstream.go` (`askHTTPS`). Tests: `TestServeQUICAnswerTooLarge` in `serve_encrypted_test.go`, `TestDoHAnswerTooLarge` in `encrypted_test.go`.
- **An upstream answer with an extended rcode ended in a silent drop for a client without EDNS** (and, after A5, would have on every transport). Decision: it is not mapped to its low 4 bits, which would be wrong (BADVERS, 16, would read NOERROR with no data; BADCOOKIE, 23, YXRRSET). miekg/dns's `Pack` returns `ErrExtendedRcode` without an OPT, and RFC 6891 gives no way to tell such a code to a client without EDNS. These codes are about the resolver's own query (its EDNS, a cookie, a signature), so the server counts as failed (`extendedCode`): the next is asked, and of none the client gets SERVFAIL, with EDNS or without. Files: `server.go` (`exchange`, `extendedCode`). Test: `TestUpstreamExtendedCode` in `resolver_test.go`.
- **The Grant comment said every method is called one at a time.** It now says what the code does: `Records` and `Apply` are serialised (under `updateMutex`); `Kind`, `Scope` and `Types` are called at any time, concurrently. Checked in `updates.go` (read only): `namesGrant` and `addressesGrant` return constants from them, `challengeGrant.Scope` takes its own mutex, so all three are safe. Files: `update.go` (comment only).
- **The page and the comments said what the code did not.** `Shutdown`'s comment names the QUIC sockets. "Private networks" says a name above a named address gets "no data". "The cache" names RD beside DO and CD, and says the cached answer has the resolver's EDNS. "Forwarded queries" says EDNS is the resolver's own on each side, what goes upstream, what comes back, and what an extended code does. "Answers too big for UDP" has BADVERS.

#### What a user can notice

- A resolver listening on a port alone (`dns://53`, `tls://853`) answers the machine's IPv4 networks by default, as the documentation said; before, only the IPv6 ones.
- DDR: an entry on `[::]` no longer gives IPv4 hints; a port alone gives both, as before.
- A client's EDNS options (cookie, client subnet, NSID, keepalive) are no longer forwarded upstream, and the upstream server's are no longer relayed back, except an Extended DNS Error. The size sent upstream is the resolver's 1232 bytes, not the client's.
- Forwarded answers carry the resolver's EDNS (size 1232, the client's DO bit), the same as cached and local answers.
- An upstream server that answers with an extended code (BADVERS, BADCOOKIE and the like) counts as failed: the next server is asked, or the client gets SERVFAIL. Before, the code was relayed, or the answer dropped.
- A query with an EDNS version other than 0 gets BADVERS.
- A query without the RD bit is cached apart from one with it.
- In a private reverse zone, a name above an address that has a name (or above a written record) is NOERROR with no data, not NXDOMAIN.
- A wildcard no longer answers names below a name that currently has addresses given by a task's template.
- The TSIG BADTIME response is signed with the client's time and fudge, so a client with a wrong clock can verify it and read the server's time.
- A DoT upstream connection that went silent no longer fails the query: it is retried on a new connection (up to twice the 2 seconds for that server).
- On a port shared by listeners, a client of a resolver that hasn't started yet (or failed to) has its connection closed (DoT, DoQ) or gets 503 "the resolver isn't answering" (HTTPS, its web server's paths too) instead of an answer. The 503's text was "the resolver is shut down".
- Shutdown frees the UDP port of DNS over QUIC.
- A DoQ answer past 65535 bytes is truncated (`TC`); a DoH upstream answer past it is a failure of that server.

### The worker: the root package

#### Checked and fine

- **A start with nothing discovered deletes records?** No: an empty set equal to the first is no change. Recorded by `TestHostnameUpdatesOnlyOnceItHadAddresses`, and now for the button too by `TestHostnameScheduleUpdateOnlyOnceItHadAddresses`.
- **An update running twice at once, or two names of an endpoint at once?** No: one mutex a name, one an endpoint. `TestEndpointUpdatesOneAtATime`, `TestShutdownWaitsForTheUpdateRunning`.
- **A timer firing as the name is stopped starts an update?** No. `TestHostnameStoppedUpdatesNoMore`.
- **A retry storm?** No. `TestHostnameChangesWaitForTheRetry`, `TestHostnameRetryHasAFloor`, `TestTemplatesAtAProviderThatLimits`. (The one hole, a change queued during the failing update, is under Fixed.)
- **`idle` forgets a name never updated?** Right: nothing was written. Comment at `hostname.go: Hostname.updatedChanges`, and an assertion in `TestHostnameScheduleUpdateOnlyOnceItHadAddresses`.
- **`Worker.hostname` looks up and adds under two holds of the mutex.** Only `NewWorker` and then the matching goroutine add names. Comment at `worker.go: Worker.hostname`.
- **Map iteration order in `expandTemplates`.** It only decides whose spelling and task the log tells a shared name by; the addresses are merged either way, and `{n}` goes by the MACs' order. Comment at `worker.go: expandTemplates`, above the loop over `called`.
- **Nil `w.homeAssistant` for a `homeassistant` source without the block?** `source.New` refuses it first. Comment at `worker.go: NewWorker`.
- **`Start` failing after the certificates and blocklists started leaks goroutines?** They end with Start's context, which the caller of a failed start cancels, as cmd does by ending. Comment at `worker.go: Start`.
- **`Shutdown` of a worker never started.** Returns at once. `TestShutdownWithoutStart` in `worker_e2e_test.go`.
- **`w.stopped` written in `Start` and read in `Shutdown` with no lock.** The two are called one after the other by one caller. Comment at `worker.go: Worker.stopped`.
- **`Shutdown` holds `dynamicMutex` across `Wait`.** An update never takes it, and the matching has ended by then. Comment at `worker.go: Shutdown`.
- **`challengeGrant.start` ranges `g.records` while `set` assigns into it.** Only names already there are assigned. Comment at `updates.go: challengeGrant.start`; `TestChallengeKeptAcrossARestart`.
- **A stale expiry timer removes newer records? Timers after the stop? `Apply` half applied?** No. `TestChallengeExpiryOfOlderRecords`, `TestChallengeTimersStop`, `TestChallengeApplyPutsBack`.
- **Home Assistant's state file: permissions, atomic write, two instances.** `TestHomeAssistantStateFileCorrupt`, `TestHomeAssistantStateFileReadOnlyFolder`, `TestHomeAssistantStateFileOfOne`.
- **Hidden data: is there a third path of an error to the status or the page?** Checked every error string of `Status` and `Page`: names, sources, plugins, blocklists (hidden before), certificates and failed key updates (hidden now). Two are left on purpose, both of the machine's own sockets and no provider's: a resolver's `error` when it doesn't serve, and `announce_error` of Home Assistant's device. Comment at `status.go: Worker.Status`; `TestPrettyPrintHidesSensibleData`.
- **The names retry loop of a certificate spins or outlives the worker?** No. `TestCertificateACMEFailing`.
- **`follow` builds the whole status every 5 s.** Cost only. Comment at `homeassistant.go: follow`.
- **A /64 that goes and comes back is not asked again?** It is. `TestEUI64SolicitorAsksOnNewPrefixes`.

#### Open questions

- **At the worker's level.** The review's worker-level test (`TemplateNameForgottenBeforeItsRemoval`) depends on which waiter gets the endpoint's mutex, and skips otherwise; it was not added. The `Hostname`-level test is exact, and `expandTemplates` only asks `idle()`.
- **An update asked for with a delay during a failing one becomes a retry.** Not changed: only `ScheduleUpdate(0)` is called today, and that one runs (an asked update goes past both the "already sent" and the retry checks). If a delayed one is ever used, the failure branch of `Hostname.update` should leave a scheduled asked update alone.
- **What remains by design.** Until Route 53's zone is learned, a host's `nas` from a template and a written `nas.example.com` are two names, and the template writes first. Once the zone is known the template's name is stopped, with nothing sent, and the written name sends its addresses again; if the written name never had an address, what the template wrote stays until it has one. `docs/hostnames.md` now says to write the name without its zone there. Likewise a template's name made before the zone was learned that turns out to be the zone itself is emptied, which removes the address records it wrote at the zone's own name.
- **Two *written* spellings of one name at Route 53 are still two `Hostname`s**, each writing the records with its own addresses, as the start's warning says. Merging them would need `w.targets` to change while running (it has no lock, and Home Assistant's entities are made from it at start). Only the metrics are fixed.
- **A file of before that two grants shared.** Each of them reads it, so after the upgrade each has the other's left-over values too, and removes them at their expiry, an hour after they were written. Telling them apart would need each grant's names in full, which Route 53 only knows by asking AWS. The file held only the last writer's records in that case anyway.
- **In `config/`:** `config/updates.go` could refuse a key that names one zone in two `names` permissions, as it does two `challenges` of one credential. The root package no longer needs it.
- **The warning of an expiry that failed changed its end** (`: it is tried again in 1m0s`). No page or test outside the root package quoted the old text.
- **No live test was needed:** nothing here changes what a socket does. `GOOS=linux go vet` passes with the `integration` and `live` tags; the live tests were run later, with `tools/live-test.sh`, and pass. `TestLive…` tests that read `challenges-…json` by name: none do.

#### Fixed

- **`writeJSON`'s fixed `.tmp` name, and no fsync.** It was left by choice, as an empty file after a power cut is an error at the start; but the start then stops, and a router has power cuts. Fixed with the push file's: see the configuration's area.
- **A template's name forgotten with its removal still waiting.** `Hostname.idle()` told "nothing left to do" by the times, which also held while the removal had fired and waited for the endpoint, so the name was stopped and its records stayed at the provider for good. Now it goes by a change counter: `updatedChanges`, the count of the addresses' changes the last successful update sent, must equal `addrsChanges`. Files: `hostname.go`. Test: `TestHostnameNotIdleWithARemovalWaiting` in `worker_test.go`.
- **One provider call for each change that came during a slow update.** Every timer that fired queued an update of its own, each sending the same addresses of the end. An update that was not asked for now returns without calling the provider when the last successful update already sent the current change count. Files: `hostname.go`. Test: `TestHostnameChangesWhileAnUpdateRunsAreOneUpdate` in `worker_test.go`.
- **Found while there: a change during a failing update went past the retry.** Its timer had fired and waited behind the update that then failed, so it ran at once after the failure, with no pause; with a debounce of zero or a provider that fails by timing out, that is the usual case. A queued update that is not asked for now leaves it to the retry the failure scheduled. Files: `hostname.go`. Test: `TestHostnameChangeDuringAFailureWaitsForTheRetry` in `worker_test.go`.
- **"Update now" removed the records of names with no address yet.** `ScheduleUpdate` sent whatever the name had, so pressed just after a start it sent an update with no address for every name. It now schedules nothing for a name that never had an address; one that had addresses and lost them still sends the empty update. Files: `hostname.go`, `worker.go` (comment of `updateNow`), `docs/home-assistant-integration.md` (the button's row, and the automation's bullet). Tests: `TestHostnameScheduleUpdateOnlyOnceItHadAddresses` in `worker_test.go`, `TestUpdateNowBeforeAnyAddress` in `worker_e2e_test.go`.
- **Templates at a provider that learns its zone later (Route 53).** The names were kept by the name of their records, which changes from `printer` to `printer.example.com` at the first update: a second `Hostname` was made, the first was emptied and removed the records of a present host, and a name written was no longer found, so a template wrote over it. Design chosen, explained in the comment of `Worker.rename`: at each matching the endpoint's names and `w.dynamic` are keyed again by the names of now, so each `Hostname` stays; the record name of each spelling is read once for the round; two template names that turn out to be one become one (the other is stopped with nothing sent, and the one kept sends its addresses again). `w.dynamic` now holds `*dynamicName` (the `Hostname` and its spelling), and `newHostname` takes the name it was looked up by, so that it can't be read twice. The warning of a name written is told once by its text, so at Route 53 it is told once before the zone is learned and once after, with the name in full. Files: `worker.go`, `docs/hostnames.md` (a paragraph on Route 53 under "A name written wins"). Tests: `TestTemplateAtAProviderThatLearnsItsZone`, `TestWrittenNameWinsAtAProviderThatLearnsItsZone`, `TestTemplatesThatAreOneNameOnceTheZoneIsLearned` in `worker_templates_test.go`.
- **Duplicate metric series for two spellings of one name.** `nas` and `nas.example.com` at a Route 53 endpoint had the same `hostname` label once the zone was learned, and Prometheus refuses a scrape with a series twice. Names of one endpoint that share a domain are now labelled by their spelling; all others by their domain, as before. Files: `status.go` (`WriteMetrics`). Test: `TestMetricsOfTwoNamesOfOneDomain` in `worker_e2e_test.go`.
- **A template naming the zone itself.** With a single-label zone such as `lan`, a device calling itself `lan` got its addresses written to the zone's own records, since `ddns.FQDN("lan", "lan")` is `lan`. `expandTemplates` leaves out an expansion whose record name is that of `""` at the endpoint, warned once; a name written in a task is untouched. Files: `worker.go`, `docs/hostnames.md`. Test: `TestTemplateNeverNamesTheZone` in `worker_templates_test.go`.
- **Provider errors served with the sensible data hidden.** A certificate's `renewal_error` and `error`, and the `last_message` of a key's update that failed, carried the provider's or the ACME authority's error on `/status.json` and the web page. They are now `<sensible data hidden>` there, and whole in the unhidden view; the metric of a failed renewal still says 1. Only a *failed* update's message is hidden: what an update did and why one was refused are the resolver's own words. Files: `certificates.go` (`certificateStatuses(hideSensible)`), `worker.go` (`resolverStatuses(hideSensible)`, the two pages), `status.go`. Tests: `TestCertificateErrorHidden` in `certificates_test.go`, `TestUpdatesKeyErrorHidden` in `updates_test.go`. `TestUpdatesChallenges` now reads the key's message from the unhidden status.
- **Two challenge grants sharing one state file.** The file was `challenges-<key>-<credential>.json`, so two resolvers with a key of one name, or key `a-b` with credential `c` and key `a` with credential `b-c`, wrote over each other. It is now `challenges-<resolver>,<key>,<credential>.json`, each part escaped by `stateName` (letters, digits, `.`, `-`, `_` kept, any other byte `%XX`), which also keeps a name from being a path. A file under the old name is read when the new one doesn't exist, and at `start`, once every grant has read, the new file is written and the old one removed. Files: `updates.go`. Tests: `TestChallengeFilesOfTwoResolvers`, `TestChallengeFileOfBefore`, `TestStateName` in `updates_test.go`; `TestStateDir` in `state_test.go` has the new name.
- **Two `names` permissions of one zone.** The configuration accepts a key that names a zone twice (it was confirmed: the test's configuration loads), and each grant wrote `names-<zone>.json` with its own names alone. The root package is now safe on its own: a file has one grant, and a second permission of the same file gets that grant. Files: `updates.go`, `worker.go` (`namesGrants`). Test: `TestNamesOfAZoneTwiceAreOneGrant` in `updates_test.go`.
- **A challenge's expiry that failed was never tried again.** `expire` now arms the timer again after `challengeRetry` (a minute; a variable the test shortens), until the removal is done, the records change or the grant closes. The warning now ends with `: it is tried again in 1m0s`. Files: `updates.go`. Test: `TestChallengeExpiryThatFailsIsTriedAgain` in `updates_test.go`.

Every test above was seen failing against the old `hostname.go`, `worker.go`, `updates.go`, `status.go` and `certificates.go`, in a copy of the sources.

- **Rewrite: a permission of challenges took its own file for what the zone has.** Its prerequisites were checked against the file, and each update wrote the name's whole TXT set from it, so another writer's values went, a lost file made a client's deletion of one value empty the name, and the hour's expiry emptied it too. The file was named by the permission's place, so another order of the permissions read another's, and a removed key's file stayed. Now each update reads the name's values at the provider (`Provider::texts`, by each provider's own read, none of Duck DNS, where the key's own values are taken as all), checks the prerequisites against them, and adds or removes the client's values. A deletion of the whole set removes the values the key added. The file lists those values alone, each with when, for the hour's removal of them alone; it is `challenges-<resolver>,<key>,<zone>,<hash of the names>.json`, and a file no permission uses is removed at the start, with its values at its zone. Files: `crates/ipv6ddns/src/updates.rs`, `app.rs`, `crates/providers/src/*.rs`, the guide and `docs/configuration.md`. Tests in `updates_tests.rs`: `two_writers_of_one_name_keep_each_others_values`, `a_provider_that_cant_read_has_what_the_key_wrote`, `a_permissions_file_is_of_its_names_and_not_of_its_place`, `the_files_no_permission_uses_are_removed_with_their_values`; and `texts` of each provider in its own test.

### The DNS providers: `ddns`

#### Checked and fine

- **`FQDN("lan", "lan")` is the zone itself, not `lan.lan`.** By design: a name that is the zone, or ends with it, is one written in full, as `FQDN("example.com", "example.com")`. What keeps a `{hostname}` template of a device called `lan` from writing the zone's records is the worker, not `FQDN`, which can't tell the two apart. Recorded by the case "hostname that is a zone of one label" of `TestFQDN` in `ddns/utils_test.go`, and the comment at `ddns/utils.go:FQDN`.
- **Route 53's `Update` returns while the change is PENDING.** Left so: a change Route 53 took is one it serves, within a minute or so, and the wait would hold the updates of the credential's other names, which run one at a time. `SetTXT` waits, as the ACME authority asks for the record as soon as it returns. Recorded by the comment at `ddns/route53.go:Update`, above `ChangeResourceRecordSets`. See also the open questions.
- **A token in the query string** (DuckDNS, Technitium) is in no error: every error of the HTTP client goes through `withoutURL`. Recorded by `TestTokenNotInErrors` and `TestWithoutURL` in `ddns/duckdns_test.go`, and the comment at `ddns/technitium.go:technitiumCall`.
- **Shell injection over SSH, OpenWrt.** Names go through `shellQuote`, addresses come from `netip`, section ids from the router's own `uci show`. Recorded by `FuzzUCIDomains` and `TestUCIDomains`.
- **A name concatenated into a RouterOS word** (`?name=`, `=name=`). A word is sent with its length, so no character of the name ends it or starts another. Recorded by `TestMikrotikNameIsOneWord` in `ddns/mikrotik_test.go` and the comment at `ddns/mikrotik.go:Update`.
- **URL building.** Zone, name, record id and Pi-hole's entry are escaped; Hetzner's zone goes unescaped because it is the id Hetzner gave, a number. Recorded by the comments at `ddns/hetzner.go:rrset` and `ddns/pihole.go:request`.
- **`InsecureSkipVerify: true`** in `ddns/transport.go`: `VerifyConnection` does the whole verification, and an empty fingerprint matches nothing. Recorded by `TestTLSConfigs`, `TestVerifiedTLSConfigWithoutServerName`, `TestMikrotikTLS`.
- **SSH host key.** A mismatch is refused before any password or command. Recorded by `TestSSHHostKeyAnyOfTheHost`, `TestOpenWrtOverSSH`.
- **Missing timeouts.** None found. Recorded by `TestUpdatesTimeOut`, `TestUpdatesLeaveNoConnections`, `TestWindowsLocalUpdateTimeout`, `TestGravityUpdateTimeout`, `TestCloudflareUpdateTimeoutEndsTheTriesAgain`, `TestRoute53RequestTimeoutLeavesTimeToTryAgain`.
- **A request refused with 429 (Porkbun's 503 too) is sent again, a POST that makes a record included.** Fine: refused is not applied, so the second makes one record, and the tries end with the update's two minutes. Recorded by the comment at the 429 branch of `call` in `ddns/{desec,digitalocean,gandi,hetzner,ovh,porkbun}.go`.
- **Pagination.** DigitalOcean follows pages (`TestDigitalOceanPages`); cloudflare-go pages by itself; deSEC, Hetzner, Gandi, Porkbun and OVH list by name and type; Route 53's ten sets from the name are explained at `ddns/route53.go:Update`. OPNsense and pfSense: see the open questions.
- **`reconcile`** makes first, removes after, and reads again each time, so a failure halfway is finished by the next update. Recorded by `fakeDNS.check` in each provider's test and `Test*Refused`.
- **Other types and other names stay** in every provider. Recorded by the type filters' comments, `TestRFC2136Update` (the TXT stays), the comment on `-Node` at `ddns/windows.go:Update`, `TestGravityRecordsOfOtherNames`, and now `TestOVHRecordsOfOtherNames` and `TestPorkbunRecordsOfOtherNames`.
- **The zone itself, case and final dots.** Recorded by `Test*ZoneItself`, `TestFQDN`, `TestRelativeName`, `FuzzFQDN`, `TestOpenWrtNameInAnotherCase`, `TestUnboundOverridesInAnotherCase`.
- **A disabled record with no enabled one beside it** leaves the name without that address, and the update returns nil. By design, and documented. Recorded by `TestUniFiDisabled`, `fakeDNS.checkDisabled`, `TestTechnitiumDisabled` (which does the opposite, by design).
- **Hetzner and Windows without `ttl` keep the TTL a set has.** Recorded by `TestHetznerTTL`, `TestWindowsNoTTL`.
- **`pending` is in memory only** (OPNsense, pfSense, and now OVH): ipv6ddns stopped between a change and its reconfigure, apply or refresh leaves it for the next change. Their APIs tell of no change left to apply, as `uci changes` does. Recorded by the comments at the `pending` field of `OpnsenseUnbound`, `PfsenseRestapiUnbound` and `OVH`, and `TestOpnsenseUnboundReconfiguresAfterFailure`, `TestPfsenseRestapiUnboundAppliesAfterFailure`.
- **PfSense's ids are positions in a list.** Fine with `lockDevice`. Recorded by `TestPfsenseRestapiUnboundConcurrentDeletes`.
- **`uci commit dhcp` commits what someone else staged on the router too.** uci has one staging area, and no commit of some. Recorded by the comment at `ddns/openwrt.go:Update`, above the commit.
- **OpenWrt's section id is 32 bits of a hash.** Two records of a router would share one only among tens of thousands. Recorded by the comment at `ddns/openwrt.go:Update`, where the id is made.
- **TXT values over 255 bytes, or with a quote, are not written right by every provider** (RFC 2136 would fail to pack one, Route 53 doesn't escape). Fine: the callers pass the DNS challenge's values, short and of letters, digits, `-` and `_`. Recorded by the comment at `ddns/ddns.go:TXTWriter.SetTXT`, and `Test*SetTXT`.
- **DuckDNS keeps one TXT record.** Two values are an error. Recorded by `TestDuckDNSSetTXT`.
- **Concurrency.** `go test -race ./ddns/...` is clean; OVH's `pending` is read and set under its mutex, as SetTXT and Update can run at once.
- **Schemas match the structs.** Recorded by `TestSettingsSchemasMatchProviders`, `TestUnknownSettingsAreRefused`.
- **CONTRIBUTING's "returns nil only once the change is applied and served", against Route 53.** See *Route 53's `Update` returns while the change is PENDING*, above.
- **The rewrite reads back what a provider wrote, at once, also of Route 53.** `ListResourceRecordSets` lists a change as soon as `ChangeResourceRecordSets` took it: PENDING is of the name servers, not of the API. So the read right after the write needs no wait, at any provider whose API reads. Recorded by the comment at the read back in `crates/providers/src/route53.rs`, and by `what_is_written_is_read_back` in `records.rs`.

#### Open questions

- **Route 53 `Update` and the contract's letter.** The comment at the site gives the reasons to leave it, which the code supports (one update of a credential at a time; `SetTXT`'s "within a minute or so"), but no earlier comment, test or page says it was chosen. If the contract is to hold to the letter, `Update` waits for INSYNC as `SetTXT` does, and the other names of the credential wait up to a minute behind each change.
- **MikroTik: a dynamic entry of `/ip/dns/static`** with the name's exact spelling and another address would be taken as the name's and removed, which RouterOS refuses, at every update. Not changed: it needs a router with such entries to see what the API gives (`dynamic=true`?) and whether the remove fails.
- **The generated Gravity client reads an answer whole** (`ddns/gravity/client.gen.go`, not to be edited). A limit needs a wrapping `http.RoundTripper` or `http.MaxBytesReader` on the client given to it.
- **Whether OPNsense's `searchHostOverride` without `rowCount`, and the pfSense REST API's plural GET without `limit`, give every override.** Understood so, not checked on a firewall with many. A page alone would make a duplicate of each override past it. The comments at both `getOverrides` say it is unchecked. A live test with a few hundred overrides would settle it.
- **Four fixes are held by fakes only.** BIND's case for a key's name, OVH's and Porkbun's answer to an empty name, the firewalls' case for a stored host, and PowerShell's typographic quotes were not seen on the real thing. Each fix is harmless if the real one never does it.

#### Fixed

- **Cloudflare with `ttl: 0s`** was taken, and sent as 0 with every record, which Cloudflare's API refuses: every update failed. `NewCloudflare` refuses it now: `invalid settings: ttl: 0s is a TTL Cloudflare refuses: write 1s for its automatic one, or 60s at the least, 30s of an Enterprise zone`. The schema's description says so. Between 2s and 59s still goes to Cloudflare, which refuses it below its least, the zone's plan deciding. Test: `TestCloudflareZeroTTL` in `ddns/ddns_test.go`.
- **What goes through `HTTPS_PROXY` was not said.** No provider uses it: `newHTTPClient` has no `Proxy`, and cloudflare-go's and the AWS SDK's clients are replaced by it. The `http` sources (`source/http.go`, `ProxyFromEnvironment`), the blocklists' downloads and ACME (both `http.DefaultTransport`) do; the resolver's upstream servers don't. Decided: the providers stay direct, as a proxy between ipv6ddns and a router on the LAN is as likely unwanted, and the docs say it: the section Proxies of `docs/configuration.md`, which the providers' reference links. Giving the providers the proxy would be `Proxy: http.ProxyFromEnvironment` in `newHTTPClient`, and that table changed.
- **OVH: a refresh that failed was never tried again.** The next update found the records as wanted, sent no refresh and returned nil, with the records written and not served. `OVH.pending` now remembers a change no refresh has served, and `refreshPending` refreshes for it. Files: `ddns/ovh.go`. Test: `TestOVHRefreshesAfterFailedRefresh` in `ddns/ovh_test.go` (addresses and TXT).
- **RFC 2136: a name under a wildcard could never be left without records.** The server answers such a name with the wildcard's records, which were taken as its own: the update "was updated, but after 5s the server answers with…", for ever. With no records wanted, an answer equal to that of a random name beside it (`beside`) is now the wildcard's and not the name's; the same for `SetTXT(name, nil)`. The first version of the fix also took a wildcard's own records for nobody's, so `Update("*", none)` removed nothing: `beside` now gives none for a name whose first label is `*`. Files: `ddns/rfc2136.go`. Tests: `TestRFC2136NameUnderWildcard` (addresses, TXT, and addresses again) and `TestRFC2136WildcardItself` in `ddns/rfc2136_test.go`, with the fake `wildcardRFC2136`.
- **A `tls_fingerprint` beside an `http://` address was taken, with nothing checked and the secret in the clear.** The six HTTP providers (adguardhome, pihole, technitium, opnsense_unbound, pfsense_restapi_unbound, unifi) now refuse it at load, by one check, `fingerprintNeedsTLS`: `invalid settings: tls_fingerprint needs an address that starts with https://: without TLS there is no certificate to check`. Files: `ddns/transport.go`, the six constructors, `docs/unifi.md`, `docs/opnsense.md`, `docs/pfsense.md`. Test: `TestFingerprintNeedsTLS` in `ddns/ddns_test.go`.
- **A `ttl` below one second became no ttl.** Gandi's default with no warning, DigitalOcean's and OVH's default though 29s and 59s are refused, Cloudflare a `ttl: 0` it refuses with every record. `decodeSettings` now refuses, for every provider, a `ttl` that is not whole seconds: `invalid settings: ttl: 900ms is not whole seconds: write it as 30s, 5m or 1h`. That refuses `1500ms` too, which was read as 1s before. Files: `ddns/ddns.go`. Test: `TestTTLWholeSeconds` in `ddns/ddns_test.go` (every provider whose schema has a `ttl`).
- **The schemas refused a fingerprint with colons, which the code and `docs/mikrotik.md` take.** The pattern of `tls_fingerprint` in the seven schemas is now `^([a-fA-F0-9]{2}(:?[a-fA-F0-9]{2}){31})?$`, and the description says "as 64 hex digits, colons allowed", as the plugins'. Files: `ddns/schemas/{mikrotik,adguardhome,pihole,technitium,opnsense_unbound,pfsense_restapi_unbound,unifi}.json`, `docs/reference/providers.md` (regenerated). Test: `TestFingerprintWithColons` in `ddns/ddns_test.go` (it also counts the seven).
- **RFC 2136: a `tsig_key` written with capitals failed every exchange** against a server that names the key in lower case in its answer ("dns: no secrets defined"). The key is now `dns.CanonicalName`. Confirmed against a fake only: no `named` here. Files: `ddns/rfc2136.go`. Test: `TestRFC2136KeyNameCase` in `ddns/rfc2136_test.go`.
- **OVH and Porkbun took every record a listing gave for the name's.** Should either API take the zone's empty name for "no filter", the zone's update would delete the addresses of every name. The records are now filtered by `SubDomain` (OVH) and `Name` (Porkbun), whatever the case, as Gravity's. Not confirmed against the real APIs. Files: `ddns/ovh.go`, `ddns/porkbun.go`. Tests: `TestOVHRecordsOfOtherNames` in `ddns/ovh_test.go`, `TestPorkbunRecordsOfOtherNames` in `ddns/porkbun_test.go` (the fakes' `wholeZone`).
- **OPNsense and pfSense matched host and domain by exact case.** An override kept as `NAS.LAN` was not found for `nas.lan`: OPNsense got one more at each update, pfSense's add was refused as a duplicate. They now compare as DNS does. Not confirmed against the real firewalls. Files: `ddns/opnsense_unbound.go`, `ddns/pfsense_restapi_unbound.go`. Test: `TestUnboundOverridesInAnotherCase` in `ddns/providers_test.go`.
- **OPNsense, pfSense and DuckDNS read answers without limit, and put them whole in their errors.** They now read up to `answerLimit` (1 MiB; `listingLimit`, 16 MiB, for the listing of every override), and an error has the first 500 bytes, by `readAnswer` and `brief`. Files: `ddns/transport.go`, `ddns/opnsense_unbound.go`, `ddns/pfsense_restapi_unbound.go`, `ddns/duckdns.go`. Test: `TestAnswersAreBounded` in `ddns/ddns_test.go`. The generated Gravity client still reads everything: see the open questions.
- **`psQuote` left PowerShell's other single quotes alone.** PowerShell ends a single-quoted string at U+2018, U+2019, U+201A and U+201B as at `'`. Only a zone or a name the operator writes can have one, so it was no way in, but the script would have broken. Each is now doubled, as PowerShell's `CodeGeneration.EscapeSingleQuotedStringContent` does. Not run against a real PowerShell: none here. Files: `ddns/windows.go`. Test: `TestWindowsHelpers` in `ddns/ddns_test.go`.
- **A `tls_fingerprint` pinned nothing in the HTTP providers.** AdGuard Home, OPNsense, pfSense, Pi-hole, Technitium and UniFi accepted the certificate with that fingerprint, and also any the system verifies, whatever its fingerprint; MikroTik's provider and the discovery plugins pinned alone, so one console was checked two ways. Decided: a fingerprint pins alone everywhere. `serverTLSConfig` in `ddns/transport.go` is `pinnedTLSConfig` with one, `verifiedTLSConfig` without. A certificate that changes, as at a renewal, needs its new fingerprint: the schemas, `docs/opnsense.md`, `docs/pfsense.md` and `docs/unifi.md` say so. Test: `TestTLSConfigs` in `ddns/ddns_test.go`, "trusted, another fingerprint" refused and "pinned, for another name" accepted.
- **OVH's comment on `Update`** said it refreshes "even of an update that failed halfway", which held within one call only. It now says what the code does.

### The configuration, the command and the sources: `config`, `cmd/ipv6ddns`, `source`

#### Checked and fine

- **The push token is compared in constant time, and an empty password matches none.** Already recorded: `TestPushWithoutPassword`, and the comment at `source/push.go:Accepts`.
- **An unbounded POST body.** Now bounded at 64 KiB before any password. Recorded: `TestPushBodyIsBounded` in `cmd/ipv6ddns/push_test.go`.
- **A password in the URL gets logged.** It doesn't: a refusal logs its own text and the address, and an update its addresses. Recorded: `TestPushLogsNoPassword` in `cmd/ipv6ddns/push_test.go`.
- **`nohost` against `badauth` lets anyone list the sources.** Their names are on the report anyway. Already recorded: the comment in `cmd/ipv6ddns/push.go:pushHandler`.
- **`[::ffff:192.168.1.1]` passes as public.** It doesn't: `isPublic` unmaps first. Recorded: `TestPushFromAnAddressThatIsNotPublic`, which has it and `[::ffff:100.64.0.7]`.
- **`myip` takes loopback, link-local, mapped and zoned addresses.** With the password, a source's addresses are published as given, as `docs/sources.md` says; a mapped one is the IPv4 one, and a zone is left out. Recorded: `TestPushAddressForms` in `cmd/ipv6ddns/push_test.go`.
- **Path traversal, and a POST to `/status.json`.** No file is served. Already recorded: `TestStatusHandlerHidesSensibleData`.
- **HTML injection through names on the network.** Every span is escaped, and the page's policy loads nothing. Already recorded: the same test.
- **`allow` passed with a zoned or mapped address.** Already recorded: `TestAllowOnlyLinkLocal`.
- **Live mode hangs after a key, and a second signal is ignored.** Already recorded: the comment in `cmd/ipv6ddns/ipv6ddns.go:main`.
- **`log_level` taken by the schema and refused by zap.** Already recorded: `TestSetLogLevel`.
- **`address` and `server` show a user or a token.** Already recorded: `TestPrettyPrintServers`; `TestHiddenURLs` adds `endpoint` and `server`.
- **A new provider's secret shows.** The shown settings are a list of those known to tell none. Already recorded: the comment at `config/print.go:shownSettings`.
- **A DoH upstream's path, as `dns.nextdns.io/<id>`, showed on the report.** Hidden now: see Fixed of the configuration's area. A blocklist's URL keeps its path: lists are public, and its user, password and query are hidden already.
- **An http source's URLs and a command's arguments show.** Already recorded: `TestSourceDescribeHides`.
- **An expanded secret is expanded again, or shows in an error.** Already recorded: `TestExpandString`, `TestNewConfigWithSecrets`.
- **Negative or zero durations.** Already recorded: `TestCredentialTimes`, `TestDurationPattern`; `TestInvalidSources` now has "an interval under 1s".
- **Zone identifiers, port 0 and host bits in a resolver's `allow` and `upstream`.** Already recorded: `TestResolverConfigErrors`.
- **A port out of range.** Refused. Recorded: the case "a port out of range" of `TestListenerErrors` in `config/listener_test.go`, and of `TestHomeAssistantConfig`'s errors in `config/discovery_test.go`.
- **Two resolver credentials of one zone, differing by case or a final dot.** Refused. Already recorded: the case "one zone twice" of `TestResolverConfigErrors`, whose second zone is `Home.Arpa.`.
- **TSIG keys `nas` and `NAS` both load.** The reading takes both, and the resolver refuses the second when the worker is made, before anything starts. Recorded: `TestWorkerRefusesWhatTheConfigurationLeaves` in `cmd/ipv6ddns/ipv6ddns_test.go`, and the comment in `config/updates.go` above the keys' loop.
- **Two keys claim one name by case or dot.** Already recorded: `TestUpdatesTwoKeysOneName`.
- **`resolvers.x.listeners: [lan, lan]` opens two sockets.** It doesn't. Recorded: `TestListenerNamedTwiceByAResolver` in `config/listener_test.go`.
- **`ip.prefix` with host bits, or garbage.** Already recorded: `TestTaskMatch`.
- **A file named `.YAML`.** Read as JSON, by design. Already recorded: `TestConfigFileNames`.
- **A key twice in JSON.** The pages promise the error for YAML alone. Already recorded: `TestDuplicateKeysAreErrors`.
- **An unknown provider loads.** The worker's making refuses it, before anything starts. Recorded: `TestWorkerRefusesWhatTheConfigurationLeaves`.
- **A corrupt or empty push file stops the start.** Deliberate. Already recorded: `TestPushFileErrors`, `TestPushKeptAcrossARestart`.
- **The push file's permissions.** Already recorded: `TestPushConcurrent`.
- **`Status` deadlocks on `Addresses()` under the mutex.** The collection has its own lock. Recorded: the comment at `source/source.go:Status`; the tests run with `-race`.
- **`cmd.Process` nil in a command's `Cancel`.** Already recorded: `TestCommandTimeoutKillsItsChildren`.
- **An echo service's answer is unbounded.** It is read up to 256 bytes. Recorded: `TestHTTPAnswerIsBounded` in `source/source_test.go`.
- **A reload races, or applies in part.** There is no reload.
- **The web server on a resolver's HTTPS entry has no timeouts** It has: that socket is the resolver's server, with 10s to read and to write and 2m idle, in `pkg/resolver/serve_encrypted.go`. Nothing to record on this side.
- **A number of seconds in quotes.** Refused for its missing unit, as the schema now says. Recorded: `TestDurationNumberOfSeconds` in `config/config_test.go`.

#### Open questions

- **ACME names are not checked.** `"bad name!"` or `*.*.x` under `acme.names` still load, and fail at the order. Their check belongs with the ACME code in the root package and `pkg/acme`, which knows what an authority takes.
- **A resolver credential's `zone` and `ttl`.** `zone: "bad zone!/"` and `ttl: 0` pass the reading. Not looked into: whether the resolver provider's schema refuses them at `NewWorker` is the provider's area.
- **`isPublic` is local to `cmd/ipv6ddns/push.go`.** `pkg/filter`'s `global` type is not exported as a function of an address, and is narrower: it leaves out the carrier's NAT alone. So a task's `type: global` still takes 198.18.0.0/15 or a documentation address that discovery or a source gives. One exported helper in `pkg/filter`, used by both, would settle it; it changes what `global` matches, which is that package's call.
- **Two entries of one web server that meet but aren't the same address**, as `http://8053` and `http://10.2.3.0/24` in one listener, still load, and fail at the start on a machine with an address in that network. `TestSettings` loads exactly that, and the resolvers' check leaves two entries of one resolver alone the same way, so it stays. Whether such a pair should be refused, or the port alone should stand for both, is a decision.
- **The `discovery` durations' description**, the `discoveryDuration` of the schema, still says "or a number of seconds" with no more. It is ipv6disc's text, which `TestSchemaHasTheDiscoveryOfIPv6disc` holds to that schema. Fixing it means changing it in ipv6disc.
- **Other pages.** `docs/home-assistant-integration.md` (Several devices) and `docs/installation.md` (the table of what each instance needs) now say the state file is beside the configuration or in its `state_dir`. `docs/resolver.md`'s table of blocklist errors has the row for two names that differ by case. The command reference text in `docs/sources.md`, "runs in the configuration's directory", is right.
- **TSIG keys that differ by case** could be refused at the reading rather than at the worker's making, with a message that names both. It works as it is.

#### Fixed

- **The files ipv6ddns keeps were not synced.** A power cut, which a router has more than most, could leave the push file, the challenges' and names' files, the Home Assistant device's key, or ACME's certificates and keys empty or half written: the start then stopped, or the device was unknown to Home Assistant. `internal/atomicfile`'s `Write` writes beside the file, syncs it, renames it over the file and syncs the folder; the push source, `writeJSON` in `updates.go`, `deviceState.save` in `homeassistant.go` and `writeAtomic` in `pkg/acme` use it. The blocklists synced already. Its temporary file is hidden and of its own name, so no glob of the folder takes one a cut left. Where a folder can't be synced, as on Windows, the rename is the system's to keep. Test: `TestWrite` in `internal/atomicfile`; a power cut itself isn't tested.
- **The start didn't unwind when a web server couldn't listen.** The web servers listened after `worker.Start`, so a port another program holds ended the process with the resolvers listening and the Home Assistant device announced, and no `worker.Shutdown`. `main` now opens the web servers' sockets first (`listenWeb` in `cmd/ipv6ddns/ipv6ddns.go`), then starts the worker, then serves; a web server that fails while serving stops everything as a signal does, and the process ends with 1 after the shutdown. Test: `TestWebPortTakenStartsNothing` in `cmd/ipv6ddns/start_e2e_test.go`, seen failing against the old order: the resolver was listening.
- **An `allow` given empty meant its default.** `allow: []`, `allow: ""` or `allow: ${ALLOWED}` of a variable that is empty read as no `allow`: everyone for a web server, the networks it listens on for a resolver. Refused now, of a listener, a web server, a resolver, its updates and a key: `AllowList` in `config/discovery.go` tells an empty list given from none, and `parseAllow` in `config/resolver.go` refuses it with its path. `allow:` alone is null, which the schema refused already, as `[""]`. Test: `TestEmptyAllow` in `config/allow_test.go`.
- **`$$${VAR}` couldn't mean `$` and then the variable.** Each `$${` lost one `$` and stopped there. Right before a `{`, each pair of `$` is one `$` now, and an odd one left starts the `${`: `$${` is a literal `${` as before, `$$${NAME}` a `$` and the variable. A `$` anywhere else is as written: Compose's rule, `$$` is `$` everywhere, would have changed a password as `pa$$word`. Files: `config/secrets.go`, `docs/configuration.md`. Test: `TestExpandString` in `config/secrets_test.go`.
- **A DoH upstream's path was public on the report.** An account's id, as of `https://dns.nextdns.io/<id>`, showed to anyone the web server answers. With the sensible data hidden, a path other than `/dns-query` is `<sensible data hidden>`, in the configuration section (`config/print.go`), and in the resolvers' status, so on the report, `/status.json` and `/metrics` (`Status.WithPathsHidden` in `pkg/resolver/upstream.go`, called by `resolverStatuses`). Two servers of one host are numbered from the second, so that a metric's series is once. The console's report has them whole. Tests: `TestPathsHidden` in `pkg/resolver/hidden_test.go`, `TestHiddenUpstreamPaths` in `config/print_test.go`, `TestWorkerResolverUpstreamPathsHidden` in `worker_resolver_test.go`.
- **A stalled request held the web server and the stop.** The web servers had only a header timeout, so a body that never came held its goroutine for good and took the whole 30s of the stop, leaving the worker none. Now `newWebServer` gives each a read (30s), write (1m) and idle (2m) timeout, the push handler bounds its body (64 KiB, 413 over it), and `stopWeb` stops all web servers at once in 5s of their own, closing what is left, before the worker gets its full 30s. Files: `cmd/ipv6ddns/ipv6ddns.go`, `cmd/ipv6ddns/push.go`. Tests: `TestWebServerEndsAStalledBody`, `TestWebServerTimes`, `TestStopWebCutsOffARequestThatStays` in `cmd/ipv6ddns/serveweb_test.go`; `TestPushBodyIsBounded` in `cmd/ipv6ddns/push_test.go`. The times are variables, which the tests shorten (`shortWebTimes`).
- **The hidden view showed a URL's user and query.** The ACME directory was printed raw, and a credential's `endpoint` was in the shown-as-is list. Both are now reduced to scheme and host, as `address` is. Files: `config/print.go`. Test: `TestHiddenURLs` in `config/print_test.go`.
- **A push without `myip` published addresses that are not public.** The check left out the carrier's NAT (100.64.0.0/10, as a tunnel's too), 198.18.0.0/15, 192.0.0.0/24, 0.0.0.0/8, 240.0.0.0/4, the documentation ranges and, in IPv6, 64:ff9b:1::/48, 100::/64, 2001:db8::/32 and 3fff::/20. `isPublic` in `cmd/ipv6ddns/push.go` refuses them; the log line now names the address. Files: `cmd/ipv6ddns/push.go`, `docs/sources.md`. Test: `TestPushFromAnAddressThatIsNotPublic` in `cmd/ipv6ddns/push_test.go`. `TestPushHandler`'s "from a public address" now uses 9.9.9.9, as 198.51.100.7 is a documentation address.
- **A restart renewed pushed addresses the router did not send again.** The file kept one time for all addresses. It now has `addresses_at`, a time per address, and a restart gives each what is left of its own lifetime. A file of the old format loads, its `at` taken as every address's; `addresses` and `at` are still written, so an older version reads a new file. Files: `source/push.go`, `source/source.go`. Tests: `TestPushRestartDoesNotRenewTheOtherFamily`, `TestPushFileWithOneTime` in `source/push_test.go`.
- **A source's key of another type was ignored without a word.** `checkKeys` in `config/source.go` refuses `urls`, `command`, `args`, `addresses`, `entity` and `attribute` outside their types, by the table `sourceKeys`, and a static source refuses `interval` and `lifetime`. Files: `config/source.go`, `config/schema.json`, `docs/sources.md`, `docs/configuration.md`. Tests: the new cases of `TestInvalidSources`, and `TestSourceKeysOfItsType`, in `config/source_test.go`.
- **A web server with no http:// or https:// entry loaded and served nowhere.** `checkWebserversServe` in `config/webserver.go` refuses it, after the listeners' own errors, and `HasWebserver` now means a web server has a socket, its own or a resolver's shared one. The check that a push source with a password has a web server moved there from `setUpSources`. Files: `config/webserver.go`, `config/config.go`, `config/source.go`. Tests: `TestWebserverWithNoEntry`, and the case "a web server without an entry of its own" of `TestListenerErrors`, in `config/listener_test.go`.
- **Two web sockets on one address and port loaded, and the start died after the rest had started.** A listener a web server names twice, and an entry written twice, are now one socket, as a resolver's are. `checkWebSockets` refuses a web socket on the address and port of another web server's, of another listener of the same web server, or of an entry a resolver listens on over TCP. The comment at `config/share.go` in `checkListenersShared` now names the two checks. Files: `config/webserver.go`, `config/share.go`. Test: `TestWebserverSocketsTwice` in `config/listener_test.go`.
- **Push source names and files were not checked.** `checkPushName` refuses a name with a comma, a slash, a backslash, a space around it, or `.` and `..`; `setUpSources` refuses two push sources of one file, by `state_file`, by one's default, however written, and by case. Files: `config/source.go`, `config/schema.json`, `docs/sources.md`. Tests: `TestPushSourceNames`, `TestPushSourcesOneStateFile` in `config/source_test.go`; `TestPushSourcesEachItsFile` in `source/push_test.go` records that a file each keeps them apart.
- **An unquoted `y`, `n`, `yes`, `no`, `on` or `off` as a name became `true` or `false`.** `checkYAMLKeys` in `config/config.go` reads every key twice with the YAML library in use, as text and as YAML reads it, and refuses one whose reading is another name, with an error that says to quote it. `010` (8), `0x10` (16) and `1.10` (1.1) are refused the same way. A name read as written, `10` or `true`, loads. Keeping the name as written was not reliable: the conversion to JSON is the library's, and has no hook for keys. `listenerOrder` in `config/share.go` needs no change, as it never sees such a key in a file that loads; its comment says so. Files: `config/config.go`, `config/share.go`, `docs/configuration.md`. Test: `TestNamesThatYAMLReadsAsSomethingElse` in `config/config_test.go`, which covers the listeners' order too.
- **A push `lifetime` had no floor.** It now has the 1s of the other types. Files: `config/source.go`, `config/schema.json`. Test: the case "a push lifetime under 1s" of `TestInvalidSources` in `config/source_test.go`.
- **ACME's directory and files were not checked.** `acme.directory` must be an http:// or https:// URL, and under ACME `certificate` and `key` can't be one file, nor either the account key's file. Files: `config/certificate.go`. Tests: the new cases of `TestCertificateACME` in `config/resolver_test.go`.
- **Two blocklists whose names differ by case shared a file** on a file system that doesn't tell case apart. Refused. Files: `config/blocklist.go`. Test: the last case of `TestBlockErrors` in `config/blocklist_test.go`.
- **Texts said "the configuration's folder" where the code uses the state folder.** Fixed in the schema (`sources.<name>.state_file`, `homeassistant.key_provisioning_state_file`, `certificates.<name>.certificate` and `key`), the struct comments (`config/source.go`, `config/certificate.go`, `config/homeassistant.go`), the test comment in `source/push_test.go`, and the pages: `docs/sources.md`, `docs/home-assistant-integration.md` (the state file's sentence), `docs/resolver.md` (the certificate's passage), `docs/installation.md` (the `acme` line), `docs/configuration.md` (State now names `key_provisioning_state_file` too). `docs/reference/configuration.md` is regenerated.
- **"or a number of seconds" was not exact.** Checked: `"300"` in quotes, or `${VAR}` holding 300, is text, and is refused for its missing unit. The code stays, and the schema's `duration` now says so. Files: `config/schema.json`, the reference. Test: `TestDurationNumberOfSeconds` in `config/config_test.go`.

#### What a user can notice

Each of these refuses, or answers differently, something that loaded or worked before.

- **A source with a key of another type** is an error: `urls` outside http, `command` and `args` outside command, `addresses` outside static, `entity` and `attribute` outside homeassistant. Before, only `urls` of a dns source, `family`, `password` and `state_file` were. Message: `source s: addresses is only for static sources, and this one's type is http, which doesn't read it: leave it out, or make the type static`.
- **A static source with `interval` or `lifetime`** is an error. Before, both were replaced with 1h and 3h without a word. Message: `source s: a static source has no interval nor lifetime: its addresses are always those written. Leave both out`.
- **A push source's `lifetime` under 1s** is an error: `source s: lifetime 1ns is too short: the least is 1s. ...`.
- **A push source's name** with a comma, `/`, `\`, a space around it, or that is `.` or `..`, is an error: `sources: the name "a,b" of a push source is the hostname its router sends, and in the name of its file: use one without a comma, a slash or a space around it, as wan`. Sources of other types keep any name.
- **Two push sources of one file** are an error, also when their names, or their files, differ by case alone: `sources.b.state_file: push.json is the file of the push source a too, and each would read the other's addresses at a restart: give one of them a file of its own, as state_file: push-b-2.json`.
- **A web server whose listeners have no http:// or https:// entry** is an error: `webservers.main.listeners: lan has no http:// nor https:// entry, so the web server would serve nowhere: add one to its listen, as http://8053, or name a listener that has one`.
- **A web server's socket on the address and port of another's, or of a resolver's plain DNS or DNS over TLS entry**, is an error at the reading, where it was "address already in use" at the start: `listeners.b.listen: http://127.0.0.1:8053 is on the address and port of listeners.a's http://127.0.0.1:8053, two sockets that can't both listen: give one of them another port, or leave one out`.
- **An unquoted name that YAML reads as another** is an error, anywhere in the file: `y`, `n`, `yes`, `no`, `on`, `off` in any case, and numbers not written as YAML writes them back, as `010`, `0x10`, `1_000`, `1.10`. Before, the source `y` loaded as the source `true`. Message: `sources.y: YAML reads the name y, written without quotes, as the boolean true, and it would be named true: write it in quotes, as "y"`. An unquoted `true`, `false`, `10` or `1.5` still loads, as that name.
- **`certificates.<name>.acme.directory` that is not an http:// or https:// URL** is an error: `certificates.home.acme.directory: "not a url" is not a URL of http:// or https://: give the authority's directory, as https://acme-v02.api.letsencrypt.org/directory, or leave it out for Let's Encrypt's`.
- **Under ACME, `certificate` and `key` as one file**, or either as `acme-account.key` beside the certificate, is an error: `certificates.home: certificate and key are one file, ...`. Without ACME one file for both is still read, as before.
- **Two blocklists whose names differ by case alone** are an error: `blocklists: the names Pro and pro differ by their case alone, ...`.
- **A push without `myip` from an address that is not public** gets 400 and `911` where it got `good`: from 100.64.0.0/10, 198.18.0.0/15, 192.0.0.0/24, 0.0.0.0/8, 240.0.0.0/4, the documentation ranges, 64:ff9b:1::/48, 100::/64, 2001:db8::/32 and 3fff::/20. With `myip` nothing changes.
- **A POST to `/nic/update` with a body over 64 KiB** gets 413 and `911`. The limit was 10 MB.
- **A web request** is ended when its headers and body take more than 30s to come, when its answer takes more than a minute, and a connection with no request is closed after 2 minutes. When stopping, requests still in progress after 5s are cut off; they had up to 30s.
- **The report's hidden view** shows an ACME directory, and a credential's `endpoint`, as scheme and host alone. Anything that read the path from `/status.txt` or the page no longer finds it.

### The other packages: `pkg/esphome`, `acme`, `blocklist`, `listen`, `filter`, `certfile`, `duration`

#### Checked and fine

- **The key paragraph of docs/home-assistant-integration.md**: "from then on only accepts connections that use it. Only a client that has the key can change it" is accurate now that a key's change closes every other connection. Not edited.
- **Esphome, Home Assistant's library tolerates the giver being closed after its answer**: `TestHomeAssistantConnects` and `TestHomeAssistantGivesTheKey` pass against aioesphomeapi 46.31.0 run here once from a throwaway environment (CI pins 46.30.1; `TestHomeAssistantDiscovers` skipped, no interfaces).
- **Esphome, frame lengths trusted to allocate**: capped before `make`. `TestReadFrame`, `TestPlainRead`, `FuzzReadFrame`, `FuzzPlainRead`.
- **Esphome, a message's inner length**: held to its frame. Comment at `pkg/esphome/transport.go`:`secureConn.ReadMessage`.
- **Esphome, protobuf `parse`**: every negative length is an error. `FuzzParse`.
- **Esphome, plaintext or the zero key accepted when a key is set**: refused. `TestTrust`.
- **Esphome, the prologue and the set-key field read as base64 text**: ESPHome's. `TestHomeAssistantConnects`, `TestHomeAssistantGivesTheKey`; comment at `pkg/esphome/device.go`:`handle` (set-key case).
- **Esphome, nonce reuse and concurrent writers**: one writer goroutine, separate cipher states. Comment at `secureConn.WriteMessage`; `TestClientThatStopsReading`, `TestStatesFollowed` under `-race`.
- **Esphome, messages served before Hello or Authenticate**: intended, the key authenticates. Comment at `handle` (authentication case).
- **Esphome, silent, slow and idle clients; a handler blocked on a full queue; `update` under the mutex**: timeouts and non-blocking sends. `TestConnectionLimits`, `TestClientThatStopsReading`, the live tests; comments at `connection.write` and `Device.update`.
- **Esphome, the goroutine of `Serve` that waits for ctx outlives a `Serve` ended by a closed listener**: only until ctx is done. Comment at `pkg/esphome/device.go`:`Serve`.
- **Esphome, a key given during a handshake, or by two at once**: `TestKeyGivenWhileConnecting`, `TestKeyGivenDuringHandshake`, `TestOneKeyTaken`.
- **Acme, wildcard and upper-case names in `due`**: a wildcard of `Names` matches the certificate's own wildcard, in any case, and not the apex. `TestDueNames` in `pkg/acme/acme_test.go` (new, the report's table and one more); comment at `Manager.due`.
- **Acme, a name and its wildcard share one challenge record**: written together. `TestLiveCertificate`; comment at `pkg/acme/acme.go`:`obtain`.
- **Acme, challenge records left after a failure**: the removal is deferred before any is written. Comment at `obtain`.
- **Acme, polling, Retry-After, badNonce**: inside `golang.org/x/crypto/acme`, within the 10 minutes of `obtain`.
- **Acme, the key and the certificate are not written as a pair**: each whole; a reader between them keeps the pair it had, and a start there orders again. Comment at `pkg/acme/acme.go`:`write`; `TestReload`, and the case "the key of another" of `TestDue`.
- **Acme, file permissions**: `TestAccountKey`.
- **Blocklist, over-long lines**: `ReadSlice`, counted and skipped. `TestParse`.
- **Blocklist, CRLF, tabs, zones, a comment glued to a name, rules with options, `*.*`, `*`, NUL, dnsmasq's `address=/`**: as the docs say. New cases of `TestParseLine`.
- **Blocklist, a single label is a name and blocks its TLD**: by design. Comment at `ValidName`.
- **Blocklist, sort and search order, uint32 offsets, the swap under lookups**: bytewise both, 64 MiB at most, a set never changes. Comment at `pkg/blocklist/set.go`:`Set`.
- **Blocklist, decompression bombs**: the limit is on what is read after decompression. `TestRefreshTooLarge`; comment at `download`.
- **Blocklist, redirects; a failed download keeps the list**: `TestRedirectToPlainText`, `TestRefresh`, `TestLoad`.
- **Blocklist, two downloads writing `.json.tmp`**: one goroutine per list. Comment at `writeMeta`.
- **Listen, families of `0.0.0.0` and `[::]`, a port alone, the sockets closed on failure, zones and odd ports, `fe80::/64`**: `TestListenFamilies`, `TestLiveListenFamilies`, `TestListenClosesOnFailure`, `TestParse`, `TestParseRefuses`, `FuzzParse`, and the comments at `Addresses` and `network`.
- **Filter, `CheckPrefix` with zones and mapped addresses; a bad mask matches nothing; `global`**: `TestCheckPrefix`, `TestCheckMask`, `TestCheckMACMask`, `TestCheckIPType`, `TestCheckIPTypeIPv4`.
- **Filter, unknown type names**: match nothing, left to the configuration. Comment at `CheckIPType`.
- **Certfile, reload on change, half a renewal, a truncated file**: the pair of before stays, the error is logged once, and it is read again at every look. `TestReload` in `pkg/certfile/certfile_test.go` (new; it sets the files' times itself instead of sleeping).
- **Certfile, `Status` dereferences `Leaf`; `Get` holds the mutex across file reads**: `Leaf` is always set by `tls.LoadX509KeyPair`; once per `CheckInterval`. Comments at `Status` and `Get`.
- **Duration, overflow, `null`**: `TestUnmarshalJSON`, `FuzzUnmarshalJSON`.
- **Duration, negative durations are accepted**: each key checks its range. Comment at `pkg/duration/duration.go`:`Duration`.

#### Open questions

- **After a forget.** A connection of the old key, in the instant before it is closed, is as any client of a device without a key: over Noise, it may give one. That is no more than anyone can do by connecting with the zero key then, so it is left. `key_provisioning` without a key is open by design.
- **How the others are told.** ESPHome sends a `DisconnectRequest` to each client before it drops it; here the connections are closed. Home Assistant reconnects either way; a live run with a real Home Assistant (the HAOS VM) changing a key would show its log is clean.
- **The one-word answer.** A body of `Forbidden` alone is one name and no unreadable line, so it still replaces the list. Refusing any download whose names fall to a small part of the copy's, whatever its lines, would settle it, but refuses a real change of a list too, so it is the owner's call.
- **A page at the first download.** With no copy to hold it to, a page that has a line that reads as a name is taken as a list of that name, as before the change; one with no name is refused, as before. The list then blocks next to nothing until a good download, 24 hours later by default, and the report shows its few names and its unreadable lines. Refusing a first download by its unreadable lines alone would refuse a browser's list, so it is left.
- **A browser's list that shrinks.** A list with more unreadable lines than names, whose update has fewer than half the copy's names, is refused as a page would be, and tried again 10 minutes later for as long as it stays so. Removing its copy from `state_dir/blocklists` takes it.
- **Live test.** The change is parsing only, shown by unit tests, but the host that reaches `net.Listen` for an IPv4-mapped entry is now `192.0.2.1`, not `::ffff:192.0.2.1` (the same `tcp4` socket). `tools/live-test.sh` should be run, for `TestLiveListenFamilies` in `pkg/listen` and the resolver's listening tests.
- **The callers.** `pkg/resolver` (`shared.go`, `collide.go`, `server.go`) and `config/share.go` compare `listen.Addresses` strings, which are now one spelling per address, so two listeners that name one address in two spellings are seen as sharing or colliding. Their tests pass unchanged; a case of their own for two spellings (`[::1]:853` and `[0:0::1]:853`), and a line in docs/resolver.md "The same address and port, written two ways", belong to their owners.
- **A mapped address written in IPv6.** `::ffff:192.168.1.5/::ffff:ffff:ffff` is now an IPv6 pair, and matches no IPv4 address; before it was the IPv4 pair `192.168.1.5/255.255.255.255`. Nobody is known to write it; the docs give IPv4 masks in dots.
- **Acme: the 10 minutes of `obtain` cover `Propagation` and the provider's `SetTXT`, which takes no context.** Latent: `Propagation` is 15 s and not configurable. Giving `TXT.SetTXT` a context is a change of the interface the ddns providers implement, outside this area.
- **Esphome: 32 places per listener, first come first served**, with no limit per source and no priority for a client past its handshake. A known limit, recorded as intended by `TestConnectionLimits` and `TestLiveSilentClients`.
- **Esphome: a state too large for a frame would close the connection at every reconnect.** Not reachable: the text states are bounded by `addressesState` in `homeassistant.go`. A cap in `TextSensor.Set` would settle it if longer states are ever added.
- **Blocklist names that differ only in case** (`pro` and `Pro`) would share their files on macOS and Windows. `config/blocklist.go` refuses them now, tested in `config/blocklist_test.go`.
- **Listen: `::1:80` is the address `::1:80` on the default port**, and a 20-digit number a host name; both fail at bind or lookup, not at parse. The syntax is ambiguous, so left.
- **Docs/resolver.md and the reference: where ACME's files go with `state_dir`.** Fixed with the configuration's texts: `docs/resolver.md` and the certificate's descriptions in `config/schema.json` say the state folder.
- **Docs/reference/configuration.md line 5** said "A duration is `90s`, `1m30s`, `1h`, or a number of seconds", beside "Every string takes `${NAME}`", though a number of seconds in quotes or from `${INTERVAL}` is refused, "missing unit in duration". Fixed: the sentence, in `internal/docgen/docgen.go`, says it is a number written as one, as the schema's `duration` does. The `discoveryDuration` keeps ipv6disc's text, which `TestSchemaHasTheDiscoveryOfIPv6disc` holds.
- **`internal/docgen` `TestPagesUpToDate`** failed while the schema was being changed, as the reference was behind `config/schema.json`. It was regenerated with `go test ./internal/docgen -update` and passes.

#### Fixed

- **Esphome (security): a connection that proved the old key stayed trusted after the key changed or was forgotten**, so it could press buttons, give states and change the key again. Now `setKey` ends the trust of every connection with the change itself (under the device's mutex, `connection.trusted` is an `atomic.Bool`), `closeOthers` (was `closeUntrusted`) closes every other connection, trusted or not, and the giver ends after its answer in every case, as ESPHome's devices do. Files: `pkg/esphome/device.go`. Tests in `pkg/esphome/device_test.go`: `TestOldKeyConnectionAfterKeyChange` (changed and forgotten), `TestOldKeyConnectionBeforeItIsClosed` (a message read between the change and the close is not taken), `TestKeyGiverNotClosedWithTheOthers` (renamed from `TestKeyGiverNotClosedWithTheUntrusted`; it now wants the connection of the old key closed), and `TestTrust`, which now wants the changer closed and reconnects with the new key to forget it.
- **The handshake window: a handshake begun under one key and finished after it changed or was forgotten was registered as trusted.** `accept` now returns the key the client proved, and `serveConn` compares it with the device's key under the mutex before the connection is registered. Files: `pkg/esphome/transport.go`, `pkg/esphome/device.go`. Test: `TestKeyChangedDuringHandshake` in `pkg/esphome/device_test.go` (`TestKeyGivenDuringHandshake` still covers no key to a key).
- **Esphome: `Serve` read `d.Key` without the mutex**, a data race with a key given over another listener. It reads through `d.key()`. File: `pkg/esphome/device.go`. Test: `TestServeWhileKeyGiven` in `pkg/esphome/device_test.go`, which the race detector fails with the unlocked read.
- **Blocklist: a copy with no names was loaded as a valid list, and a 304 then kept it empty for ever.** `Load` returns `<folder>/<name>.txt: it has no name it could read`, stores neither set nor meta, so the download is at once and unconditional. File: `pkg/blocklist/list.go`. Test: `TestLoadEmptyCopy` in `pkg/blocklist/list_test.go`.
- **Blocklist: the line logged after a download told the URL whole, with its user, password and query.** It is redacted as the errors are. File: `pkg/blocklist/list.go`. Test: `TestInfoHidesToken` in `pkg/blocklist/list_test.go`.
- **Blocklist: a UTF-8 byte order mark made the first line unreadable**, so the first name was not blocked. `parse` takes it off the start of the file. File: `pkg/blocklist/set.go`. Tests: `TestParseByteOrderMark` in `pkg/blocklist/set_test.go`, and a case of `TestRealListsTaken`.
- **Blocklist: a 200 answer that is a page, not a list, replaced the list.** A download is refused, and the copy kept, when both hold: it has more unreadable lines than names, and fewer than half the names of the current copy (`Parsed.check`, given the copy's names). The error is `it has 8 lines unreadable and 1 names, where the copy has 3: it looks like a page the server sent in the list's place, not the list`. A first download, with no copy, and an update of about the copy's size are taken whatever their unreadable lines, so a browser's list such as EasyList loads as it always did. Files: `pkg/blocklist/list.go`, `docs/resolver.md` (Downloads). Tests in `pkg/blocklist/list_test.go`: `TestRefreshPageInTheListsPlace`; `TestRefreshBrowserList` (an EasyList-shaped list, 20 names and 200 unreadable lines, at its first download, at updates larger and smaller, and read from its copy); and `TestRealListsTaken`, which runs the parser over samples of hagezi's two wildcard formats, a StevenBlack hosts file with its header, and an AdGuard DNS adblock list, none refused with any copy, and over pages and JSON, refused in the place of a list.
- **Blocklist: a `LastSuccess` in the future postponed the next download by as much.** `schedule` never returns later than now plus the interval. File: `pkg/blocklist/list.go`. Test: `TestScheduleAfterClockSetBack` in `pkg/blocklist/list_test.go`.
- **Filter: an IPv6 value or mask of the form `::ffff:X:Y` was taken for IPv4**, so `::1234:dead:beef/::ffff:ffff:ffff` was refused and `::ffff:dead:beef/::ffff:ffff:ffff` silently matched nothing. A pair's family is now the one it is written in; `ParseIPMask` no longer unmaps. The address checked is still unmapped, so an IPv4-mapped address is IPv4 as before. Files: `pkg/filter/filter.go`, `docs/filtering.md` (D2: the family rule, and a row for the last 48 bits). Tests in `pkg/filter/filter_test.go`: the new cases of `TestCheckMask`, and `TestParseIPMask`.
- **Listen: one address in two spellings was two entries, and the second failed to bind.** A literal address is put in one spelling (`spelled`) in `parseEntry`, with a port or without, and again in `Addresses`, which also covers a host name's addresses and entries made without `Parse`. An IPv4-mapped address becomes the IPv4 one it holds, which is the socket `network()` already opened for it. File: `pkg/listen/listen.go` (the package's "it drops the repeated", D6, is now true). Tests in `pkg/listen/listen_test.go`: `TestSpellings`, `TestListenSpellings`, new cases of `TestParse`, and a check in `FuzzParse` that every address comes out in its one spelling.
- **Acme: a `RenewBefore` at or beyond the certificate's lifetime made a certificate just got due at once**, so one was ordered every minute. `due` uses it only when it is shorter than the lifetime, and two thirds otherwise. File: `pkg/acme/acme.go`. Tests in `pkg/acme/acme_test.go`: `TestDueAfterObtain`, and three cases of `TestDue`. Against Pebble, `TestLiveCertificate` checks a certificate just got under a `RenewBefore` of 365 days, and wants it kept. That test made its renewal with that `RenewBefore`, which the clamp leaves aside, so it failed in CI's `providers` job, which `tools/live-test.sh` doesn't run: it now looks at the certificate two thirds of its lifetime later, through `SetNow` (`pkg/acme/export_test.go`), which tests the renewal by default against a real authority too. `RenewBefore` is not set by the app today.
- **Acme: the two-thirds arithmetic overflowed for a lifetime over 146 years.** It divides first (`lifetime / 3 * 2`). File: `pkg/acme/acme.go`. Test: the case "200 years" of `TestDue`.
- **Rewrite, acme: the account kept its directory.** The account file held instant-acme's `AccountCredentials`, the directory's URL with them, so a changed `acme.directory` was not used once the file was there, nor a changed `email`. The file holds the key alone now, in PEM as Go's did, and the account is that key's at the directory configured, found or made by `create_from_key`, its contact set to `email` at each attempt. A file of the older shape gives its key, and is written again in PEM. The directory a certificate was got from is written beside it, `<certificate>.directory`, after the certificate: one of another directory, or without that file, is got again at the start. A file and not the issuer, as an issuer's name doesn't say its directory: an authority of one's own, or Pebble, has whatever name. Files: `crates/ipv6ddns/src/acme.rs`, `docs/resolver.md`, `docs/migration.md`. Tests: `the_accounts_key_is_kept_alone_and_read_of_the_older_file_too`, `a_certificate_of_another_directory_is_asked_for_at_the_start`; against Pebble, `live_acme.rs` gets one again after its directory file says another, with the same account's key.
- **Rewrite, acme: its challenges were the whole of the name's TXT records**, and removed as none, so another writer's values went. Each value is added to what the provider has, and removed alone, by `updates::change_texts`, one change of TXT records at a time in the process. `live_acme.rs` writes another value first, and wants it there after, and failed so against the code before.
- **Docs: the comments a list may have.** `docs/resolver.md` (The lists) now says what the parser does: a line that starts with `#` or `!`, what follows a `#` after a name and a space, a line that starts with `[`, a blank line; that `ads.example.com#ads` and `ads.example.com ! ads` are unreadable; and that Windows' line ends and byte order mark are no part of the names. Recorded by the new cases of `TestParseLine` in `pkg/blocklist/set_test.go`. The package comment of `pkg/blocklist/set.go` says the same.

### The packages, the release, CI and the tools

#### Checked and fine

**systemd unit (`packaging/ipv6ddns.service`)**
- **No `ExecReload`.** The program handles only SIGINT/SIGTERM (`cmd/ipv6ddns/ipv6ddns.go:153`); the docs and the comment in `packaging/config.yaml:4` say "restart". Adding `ExecReload=kill -HUP` would kill it.
- **No `AmbientCapabilities`.** It runs as root, so the bounding set suffices. `package-test.sh:55` asserts `CapEff` is exactly `0x2400`, and `nix/test.nix:40-41` asserts the same set.
- **`RestrictAddressFamilies` (`:42`).** `AF_PACKET` and `AF_NETLINK` are present; `package-test.sh:131-150` proves NDP, ping, IPv4, mDNS and DHCP discovery under the unit and greps the journal for refusals. CONTRIBUTING:84 makes this the rule.
- **`ProtectKernelTunables`.** ipv6disc only reads `/proc/sys/net/ipv4/neigh/*` (`pkg/arp/settle_linux.go`) and `/proc/net/if_inet6` (`temporary_linux.go`). Do not add `ProcSubset=pid`; it would hide `/proc/net`. No file records this.
- **`PrivateDevices=yes`.** It does not drop `CAP_NET_RAW`; the `CapEff` assertion proves it.
- **`MemoryDenyWriteExecute`, `SystemCallArchitectures=native`, `LockPersonality`.** Fine for a static `CGO_ENABLED=0` Go binary. No `SystemCallFilter` is set, so nothing there can be too tight. Covered by `systemd-analyze verify` at `package-test.sh:53`.
- **`ReadWritePaths=/etc/ipv6ddns` when the directory is missing** would be a 226/NAMESPACE failure, but nfpm ships it (`.goreleaser.yaml:210-213`, and it is in the `dist/` deb). The Nix module resets the path for this reason, with a comment at `module.nix:110-112`.
- **State files world-readable?** No: every writer uses 0600/0700 (`homeassistant.go:184`, `updates.go:541`, `source/push.go:160`, `pkg/acme`, `pkg/blocklist`), even though `/etc/ipv6ddns` is 0755.
- **`DynamicUser` / ownership across upgrades.** Not used; root-owned throughout.
- **`TimeoutStopSec=40s`** is above the program's 30 s grace, as is OpenRC's `retry="TERM/40/KILL/5"`.
- **`After=network-online.target`** is needed: listeners resolve networks and names at start (`docs/installation.md:206-210`).
- **Unit under `/usr/lib/systemd/system` on Debian** is read on merged-usr and non-merged systems, and tested there.
- **No `MemoryMax`, `TasksMax` or `LimitNOFILE`** is set, so none is too tight.

**Maintainer scripts**
- **POSIX sh.** `shellcheck` is clean for all of `packaging/*.sh`; `sh -n` passes. The Arch scripts have no shebang on purpose: they are function bodies for pacman's `.INSTALL` (comments in each, and at `.goreleaser.yaml:224-225`).
- **`set -e` with `[ -d /run/systemd/system ] || exit 0`** is safe; containers and chroots exit 0.
- **Deb arguments.** `postinst configure` with an empty `$2` means install; `prerm upgrade` exits 0 so the old service keeps running until the new `postinst` does `try-restart`; `abort-*`/`deconfigure` fall through harmlessly. Reinstall after `remove` counts as an upgrade, and `try-restart` on a stopped unit is a no-op.
- **Rpm counts.** `%post` 1/2 and `%preun` 0/1 are handled. `2)` alone is enough for a normal upgrade.
- **Install starts and enables nothing; upgrade keeps the config and restarts; removal stops, disables and keeps the config.** All asserted by `package-test.sh:101-102,152-165` on Debian, Fedora, Arch and Alpine.
- **The apk also carries `.post-deinstall`** (the generic `postremove.sh`, visible in the `dist/` apk) because overrides merge rather than replace. On Alpine it exits 0 at the `/run/systemd/system` check.
- **Config mode.** 0600 root with `config|noreplace`, in the `dist/` deb, apk and Arch package; asserted at `package-test.sh:99`.

**goreleaser / Docker**
- **Prerelease tags.** `.goreleaser.yaml:89-91,121` gate `vX`, `vX.Y` and `latest` on `{{ if not .Prerelease }}`; an empty tag is skipped (comment at :87-88). `release.prerelease: auto` and `release.yaml:69` (`!contains(github.ref_name, '-')`) cover GitHub and the add-on repository. Checked by template logic only, not against ghcr.
- **Version stamping.** No `ldflags` in the file, but goreleaser's defaults set `main.version`, `main.commit` and `main.date`, which exist at `cmd/ipv6ddns/ipv6ddns.go:462-464`. `package-test.sh:98` checks `--version`.
- **Before-hook writing `packaging/ipv6ddns.1.gz`** doesn't dirty the tree; it is in `.gitignore`.
- **`goarch: 386` unquoted** is accepted; `dist/` has the 386 builds.
- **One armhf deb, built for ARMv6.** Deliberate (comments at `.goreleaser.yaml:49-51`); asserted and run on emulated arm1176 at `package-test.sh:255-293`.
- **Arch package architectures.** nfpm produces amd64, arm64 and armv7 only (verified in `dist/`), matching `docs/installation.md:19`.
- **Two build ids producing the same linux binaries** don't collide: archives and images use `ids: [ipv6ddns]`, packages use their own.
- **No signing, SBOM, attestation, `-trimpath` or fixed `mod_timestamp`.** Absent, and nothing in the docs promises them; `checksums.txt` only.
- **`Dockerfile.goreleaser`.** `COPY $TARGETPLATFORM/ipv6ddns` matches the `dockers_v2` context layout. Root user and no `HEALTHCHECK` are intended (raw sockets; the compose example has the health check).

**Workflows**
- **Third-party actions** are all pinned to a full SHA. There is no `pull_request_target`, and no secret reaches PR code. Top-level `permissions: contents: read` everywhere except `release.yaml`; its `addon-repository` job has `permissions: {}` and the token only in `env`.
- **`ci.yaml` nix job** (`contents: write`, `actions: write`). It pushes only when `GITHUB_EVENT_NAME == push && GITHUB_REF == refs/heads/dev` (:289); forks get a read-only token anyway. No loop: a GITHUB_TOKEN push triggers nothing, and the explicit dispatch finds the hash current and exits at :288. `persist-credentials: false`; the token is in one step's env. A Dependabot gomod PR shows a red `nix` check until merged, as intended (CONTRIBUTING:92).
- **`rerun.yaml`.** `workflow_run` checks out the default branch only, never PR code. It is bounded by `run_attempt < 4`. A user cancel has no "was not acquired by Runner" annotation, so it counts as "failed" and is not rerun.
- **`release.yaml`.** No concurrency group, so nothing cancels a release. A `workflow_dispatch` on a branch fails fast (:20-24). `[skip ci]` handling is documented at CONTRIBUTING:223.
- **`soak.yaml`.** The input goes through `env:`, correctly.
- **`|| true`.** The only uses are `systemctl disable avahi ... || true` (`ci.yaml:87`) and `rc-update ... del ... || true` (`apk-preremove.sh:9`), both legitimate. No `continue-on-error`.
- **`dependabot.yml`** targets dev, consistent with the release flow.

**tools**
- **`shellcheck`.** Only SC2086 for `$kvm`/`$publish` (deliberate word-splitting of fixed strings), SC2155 on exports, and SC2016 for script text meant for the container. `ipv6ddns.openrc` SC2034 warnings are openrc-run variables.
- **MacOS vs GNU.** `sed -i.bak` then `rm` (`nix-test.sh:31-39`) is portable; `dd bs=1m || bs=1M` (`unifi-os-vm.sh:49`); `mktemp -d` with no template; `date +%s` only; `sleep 0.5` works on both; no `readlink -f`.
- **`rm -rf "$work"`** only ever follows `work=$(mktemp -d)` under `set -e`, so it is never empty.
- **`[ -f x ] && cmd` under `set -e`** (`unifi-os-server.sh:81`, `unifi-os-vm.sh:41,101`) doesn't exit when the test is false.
- **`unifi-os-server.sh`** verifies the installer's sha256 (:19-24,70); its `json()` evals only fixed expressions.
- **`live-test.sh`** mounts the source read-only and takes the aioesphomeapi pin from `ci.yaml`, so the two can't drift.

**Home Assistant add-on**
- **No `options`/`schema`** is intentional and guarded by `internal/docgen/examples_test.go` (`TestAddonStarterConfig`), which also checks `ingress_port` 8053 against the starter listener, the `run.sh` exec line, and that the starter config and its commented example load.
- **`run.sh`.** POSIX, `set -eu`, mode 100755 (checked at `ci.yaml:392-395`). `/config` is `addon_config:rw`. `init: false` with `exec` makes ipv6ddns PID 1, which gets SIGTERM directly.
- **`privileged: [NET_RAW]` with `host_network: true`** is enough: Docker's defaults include `NET_BIND_SERVICE` for port 53.
- **Image without `{arch}`** is fine: the add-on image is a multi-arch manifest (amd64 and arm64, `.goreleaser.yaml:123-125`), tagged with the bare version the Supervisor pulls.
- **The report at `172.30.32.1:8053`** is reachable by other add-ons on the hassio bridge, unauthenticated, but not from the LAN; it is documented as "to Home Assistant only".

**Docs**
- `--help` and `--version` match the Flags table (`installation.md:164-170`) and the man page; `cmd/ipv6ddns/man_test.go` generates and checks the latter.
- Unit name, paths, install and start commands, Docker platforms and tags all match the files.
- `packaging/config.yaml` loads and serves on 127.0.0.1:8053 (run with the built binary).

#### Open questions

- **Root without `CAP_DAC_OVERRIDE`.** Under the unit, root has two capabilities, so a `${file:...}` secret or a certificate's key that is another user's, with mode 0600, is "permission denied" though the service runs as root. Not checked under the unit. A sentence in `docs/installation.md` would settle it; `CAP_DAC_READ_SEARCH` should not be added for it.
- **DNS over QUIC under the unit.** quic-go tries `SO_RCVBUFFORCE`, which needs `CAP_NET_ADMIN`, and falls back. If the line it logs says "not permitted", `tools/package-test.sh`'s check of the log would fail once it tests a `quic://` listener. To settle it: add one to the package test's configuration.
- **A purge leaves the state.** `apt purge` removes the configuration file alone: `tls/` (the ACME account's key and the certificates'), `homeassistant.state`, `push-*.json` and `blocklists/` stay in `/etc/ipv6ddns`. Debian's convention is a `postrm purge` that removes them; `packaging/postremove.sh` has none. Left, since it deletes keys: the owner's call.
- **The release's systems.** `js/wasm` was built and can't run: it is no longer. Solaris and Windows stay, as ipv6disc's discovery page says what works there, and CI lints both; `README.md` names them now. MIPS and ARM are built for routers without a floating point unit now: see Fixed.

#### Fixed

- **A configuration with an error restarted every 5 seconds, for ever.** Every failure ended with 1, and `RestartSec=5s` never reaches systemd's start limit. A configuration that can't be used, or none found, ends with 78 now, EX_CONFIG (`exitConfig`, through zap's fatal hook), and the unit has `RestartPreventExitStatus=78`, which the NixOS module's unit takes too; any other failure, as a port another program holds, is still 1, and tried again. OpenRC's `supervise-daemon` has no such setting, and restarts it either way. `docs/installation.md` and the manual page's EXIT STATUS say so. Test: `TestConfigErrorExitCode` in `cmd/ipv6ddns/start_e2e_test.go`, seen failing against the old code: exit 1.
- **Test inputs that were not pinned.** `tools/live-providers.sh` downloaded RouterOS with nothing checked, and seven images were pinned by tag alone. Each has its digest now, of the tag's index, OpenWrt's of each target; the zip of RouterOS must be of the SHA-256 written there, the one MikroTik publishes at `chr-<version>.img.zip.sha256`, and another `ROUTEROS_VERSION` needs its `ROUTEROS_SHA256`. Checked: each reference resolves, and the check passes the zip and refuses another hash. The `latest` and `stable` tags are of `tools/package-test.sh` and `tools/nix-test.sh`, and stay: a package is installed on what is released, and the flake pins nixpkgs itself. Their comments say so.
- **`actionlint` had not been run.** actionlint 1.7.12, with its shellcheck of the `run:` scripts, passes all five workflows.
- **Router builds.** MIPS was hardfloat alone: OpenWrt's MIPS kernels don't emulate a floating point unit, and the binary stopped on `Illegal instruction`. `gomips: softfloat` now, which also covers GOMIPS64 and runs on a MIPS that has one. ARM had no GOARM=5, and ARMv6 and ARMv7 stop at the start without VFP, as on the Broadcom routers of Asuswrt-Merlin: `goarm` has 5 now, and CI builds `linux/arm/5`. Checked with qemu-user in Debian: mips, mipsle on `-cpu 24Kc` and mips64 on `5KEc` softfloat run, mipsle hardfloat dies; ARMv5 runs on `arm926` and `cortex-a7`, ARMv7 dies on `arm926`. The archives' names don't say softfloat, as there is no hardfloat one to tell it from. The binary is about 25 MB, 8 MB gzipped: a router of 16 MB of flash can't hold it without USB storage, which `docs/installation.md` says. Not router targets, kept as they cost nothing to build: ppc64, ppc64le, s390x, loong64, riscv64. MikroTik's containers are arm, arm64 and amd64 alone, so MIPS is no help there.

- **The NixOS module wrote its state beside the configuration, which is in the store.** A push source's addresses, ACME's certificates, the blocklists' copies and the dynamic updates' files all failed to be written. `settings` now has `state_dir: /var/lib/ipv6ddns` by default, and the option's text says a `configFile` must set it. Files: `nix/module.nix`, `nix/test.nix`, `docs/installation.md`. Test: the `state_dir` line of `nix/test.nix`.
- **The systemd unit refused the `state_dir` the documentation gives.** `/var/lib/ipv6ddns` was read-only under `ProtectSystem=strict`, so the service failed at start, every 5 seconds. The unit has `StateDirectory=ipv6ddns` now. Files: `packaging/ipv6ddns.service`, `docs/installation.md`. Test: `tools/package-test.sh` starts the service with that `state_dir`; seen failing without `StateDirectory=`, in Debian, with `state_dir: mkdir /var/lib/ipv6ddns: read-only file system` at every restart.
- **OpenRC's supervisor could give up after ten crashes.** `respawn_max=0` in `packaging/ipv6ddns.openrc`, as systemd's `Restart=on-failure` never gives up.
- **`tools/unifi-os-vm.sh` took a failed setup for a passed one**, by a pipe's status, replaced the variables with an empty file, and then sent that to the machine, where it took the admin's password. It also waited for ever for a machine that never booted.
- **`tools/nix-test.sh --update` left `nix/package.nix` with the fake hash** when the build told none.
- **`tools/package-test.sh` and `tools/unifi-os-server.sh` ran no cleanup when interrupted under dash**, which runs no `EXIT` trap of a signal: a privileged container stayed.
- **`tools/ci-rerun.sh` read a failed request to GitHub as "every job passed"**, by a pipe's status.
- **`fuzz.yaml` wrote the inputs of a run by hand into its script.** They go through the environment now.
- **`build-all` ran, a quarter of an hour, on the run the `nix` job asks for** after committing a hash. It is left out there, as the other long jobs are.
- **The packaged `config.yaml` told systemd's commands alone**, and is the Alpine package's too.
