use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::model::{Advertisement, Listing, Network, Reporter, Teller};

const HOUR: Duration = Duration::from_secs(3600);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn mac(last: u8) -> Mac {
    Mac::new([0x00, 0x11, 0x22, 0x33, 0x44, last])
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn eth(n: u8) -> Interface {
    Interface::new(&format!("eth{n}"))
}

fn ndp(on: u8) -> Origin {
    Origin::Protocol {
        protocol: Protocol::Ndp,
        way: Way::Answered,
        on: eth(on),
    }
}

fn neighbors(by: &str) -> Origin {
    Origin::Reported {
        by: Reporter::plugin(by, "mikrotik"),
        from: Listing::Neighbors,
        on: None,
    }
}

fn lease(by: &str) -> Origin {
    Origin::Reported {
        by: Reporter::plugin(by, "mikrotik"),
        from: Listing::Leases,
        on: None,
    }
}

fn addresses(by: &str) -> Origin {
    Origin::Reported {
        by: Reporter::plugin(by, "mikrotik"),
        from: Listing::Addresses,
        on: None,
    }
}

fn unlisted(m: Mac, address: &str, by: &str) -> Event {
    Event::Unlisted {
        mac: m,
        ip: ip(address),
        by: Reporter::plugin(by, "mikrotik"),
    }
}

fn seen(m: Mac, address: &str, origin: Origin) -> Event {
    Event::Seen(Sighting::now(m, ip(address), origin))
}

fn seen_ago(m: Mac, address: &str, origin: Origin, age: Duration) -> Event {
    Event::Seen(Sighting {
        mac: m,
        ip: ip(address),
        origin,
        age,
    })
}

fn both() -> Config {
    Config {
        ipv6: Some(HOUR),
        ipv4: Some(HOUR),
        names: Some(HOUR),
    }
}

/// A table, and a time long enough after the clock's start to allow sightings in the past.
fn table() -> (Table, Instant) {
    (Table::new(both()), Instant::now() + HOUR * 24)
}

/// Advances time until `until`, doing whatever falls due at its own time.
fn run(table: &mut Table, until: Instant) -> Effects {
    let mut all = Effects::default();
    while let Some(at) = table.next_deadline().filter(|at| *at <= until) {
        all.merge(table.expire(at));
    }
    all
}

fn probes(effects: &Effects) -> usize {
    effects
        .requests
        .iter()
        .filter(|r| matches!(r, Request::Probe { .. }))
        .count()
}

fn origins(table: &mut Table, m: Mac, address: &str) -> Vec<String> {
    table
        .snapshot()
        .hosts
        .get(&m)
        .and_then(|h| h.addresses.get(&ip(address)))
        .map(|a| a.records.iter().map(|r| r.origin.to_string()).collect())
        .unwrap_or_default()
}

fn has(table: &mut Table, m: Mac, address: &str) -> bool {
    table
        .snapshot()
        .hosts
        .get(&m)
        .is_some_and(|h| h.addresses.contains_key(&ip(address)))
}

#[test]
fn an_address_seen_is_a_host_until_its_lifetime_passes() {
    let (mut t, now) = table();
    let effects = t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    assert!(effects.changed);
    assert_eq!(
        effects.notices,
        [Notice::Identified {
            mac: mac(1),
            ip: ip("2001:db8::1"),
            origin: ndp(0)
        }]
    );
    let snapshot = t.snapshot();
    let address = &snapshot.hosts[&mac(1)].addresses[&ip("2001:db8::1")];
    assert_eq!(address.expires, Some(now + HOUR));
    assert!(!address.own);

    let effects = run(&mut t, now + HOUR - secs(1));
    assert!(!effects.changed);
    assert!(has(&mut t, mac(1), "2001:db8::1"));

    let effects = run(&mut t, now + HOUR);
    assert!(effects.changed);
    assert_eq!(
        effects.notices,
        [Notice::Expired {
            mac: mac(1),
            ip: ip("2001:db8::1")
        }]
    );
    assert!(t.snapshot().hosts.is_empty());
    assert_eq!(t.next_deadline(), None);
}

#[test]
fn an_address_is_asked_for_three_times_before_it_expires() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    assert_eq!(probes(&run(&mut t, now + secs(2399))), 0);
    let effects = run(&mut t, now + secs(2400));
    assert_eq!(
        effects.requests,
        [Request::Probe {
            mac: mac(1),
            ip: ip("2001:db8::1"),
            on: vec![eth(0)]
        }]
    );
    assert_eq!(probes(&run(&mut t, now + secs(2699))), 0);
    assert_eq!(probes(&run(&mut t, now + secs(2700))), 1);
    assert_eq!(probes(&run(&mut t, now + secs(2880))), 1);
    assert_eq!(probes(&run(&mut t, now + secs(3599))), 0);
}

#[test]
fn an_address_seen_again_stays_and_is_not_asked_for() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    let again = t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(2000));
    assert!(!again.changed, "the same record seen again is no change");
    assert!(again.notices.is_empty());
    // Past the first sighting's probes and end: nothing, since the second moved them.
    let effects = run(&mut t, now + secs(4399));
    assert_eq!(probes(&effects), 0);
    assert!(!effects.changed);
    assert_eq!(probes(&run(&mut t, now + secs(4400))), 1);
    assert_eq!(
        t.snapshot().hosts[&mac(1)].addresses[&ip("2001:db8::1")].expires,
        Some(now + secs(5600))
    );
}

#[test]
fn one_probe_for_a_machine_that_slept_through_several() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    let effects = t.expire(now + secs(3000));
    assert_eq!(probes(&effects), 1);
    assert_eq!(probes(&run(&mut t, now + secs(3599))), 0);
}

#[test]
fn a_record_that_ends_leaves_the_others() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(
        seen(mac(1), "2001:db8::1", neighbors("router")),
        now + secs(1800),
    );
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        ["ndp:answered on eth0", "reported by router from neighbors"]
    );
    let effects = run(&mut t, now + HOUR);
    assert!(effects.changed);
    assert!(effects.notices.is_empty());
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        ["reported by router from neighbors"]
    );
    let effects = run(&mut t, now + secs(5400));
    assert_eq!(
        effects.notices,
        [Notice::Expired {
            mac: mac(1),
            ip: ip("2001:db8::1")
        }]
    );
}

#[test]
fn a_family_the_table_does_not_take_is_left_out() {
    let mut t = Table::new(Config {
        ipv4: None,
        ..both()
    });
    let now = Instant::now() + HOUR;
    assert!(!t.apply(seen(mac(1), "192.168.1.10", ndp(0)), now).changed);
    assert!(t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now).changed);
    assert_eq!(t.snapshot().address_count(), 1);
}

#[test]
fn an_ipv4_address_told_is_kept_by_default() {
    // Whether or not the discovery looks for IPv4 hosts itself, what other sources report is kept:
    // a router's neighbors, and a DHCP server's names.
    let mut t = Table::new(Config::default());
    let now = Instant::now() + HOUR;
    assert!(
        t.apply(seen(mac(1), "192.168.1.10", neighbors("router")), now)
            .changed
    );
    let dhcp = NameOrigin::Reported {
        by: Reporter::plugin("kea", "update"),
        from: None,
    };
    t.apply(named("nas", dhcp, Whose::Address(ip("192.168.1.10"))), now);
    assert_eq!(names(&mut t, mac(1)), ["nas"]);
}

#[test]
fn an_ipv4_address_written_as_ipv6_is_the_ipv4_one() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "::ffff:192.168.1.10", ndp(0)), now);
    assert!(has(&mut t, mac(1), "192.168.1.10"));
}

#[test]
fn what_no_host_has_is_left_out() {
    let (mut t, now) = table();
    for address in [
        "::",
        "ff02::1",
        "::1",
        "0.0.0.0",
        "224.0.0.251",
        "127.0.0.1",
    ] {
        assert!(
            !t.apply(seen(mac(1), address, ndp(0)), now).changed,
            "{address}"
        );
    }
    assert!(
        !t.apply(seen(Mac::new([0; 6]), "2001:db8::1", ndp(0)), now)
            .changed
    );
    assert!(
        !t.apply(
            seen(Mac::new([0x33, 0x33, 0, 0, 0, 1]), "2001:db8::1", ndp(0)),
            now
        )
        .changed
    );
    assert!(
        !t.apply(seen(mac(1), "2001:db8::1", Origin::Own { on: eth(0) }), now)
            .changed
    );
}

#[test]
fn a_lease_finds_nobody_and_keeps_nothing() {
    let (mut t, now) = table();
    assert!(
        !t.apply(seen(mac(1), "192.168.1.10", lease("router")), now)
            .changed
    );
    assert!(t.snapshot().hosts.is_empty());

    t.apply(seen(mac(1), "192.168.1.10", ndp(0)), now);
    assert!(
        t.apply(
            seen(mac(1), "192.168.1.10", lease("router")),
            now + secs(10)
        )
        .changed
    );
    assert_eq!(
        origins(&mut t, mac(1), "192.168.1.10"),
        ["ndp:answered on eth0", "reported by router from leases"]
    );
    // The lease is reported again and again, and the address goes anyway.
    t.apply(
        seen(mac(1), "192.168.1.10", lease("router")),
        now + secs(3500),
    );
    assert_eq!(
        t.snapshot().hosts[&mac(1)].addresses[&ip("192.168.1.10")].expires,
        Some(now + HOUR)
    );
    let effects = run(&mut t, now + HOUR);
    assert_eq!(
        effects.notices,
        [Notice::Expired {
            mac: mac(1),
            ip: ip("192.168.1.10")
        }]
    );
    assert!(t.snapshot().hosts.is_empty());
}

#[test]
fn an_address_seen_in_the_past_stays_from_then() {
    let (mut t, now) = table();
    t.apply(
        seen_ago(mac(1), "2001:db8::1", neighbors("router"), secs(600)),
        now,
    );
    assert_eq!(
        t.snapshot().hosts[&mac(1)].addresses[&ip("2001:db8::1")].expires,
        Some(now + secs(3000))
    );
    assert!(
        !t.apply(
            seen_ago(mac(2), "2001:db8::2", neighbors("router"), HOUR),
            now
        )
        .changed,
        "seen too long ago to be there"
    );
    // An older sighting of one seen since shortens nothing.
    t.apply(seen(mac(1), "2001:db8::1", neighbors("router")), now);
    t.apply(
        seen_ago(mac(1), "2001:db8::1", neighbors("router"), secs(900)),
        now,
    );
    assert_eq!(
        t.snapshot().hosts[&mac(1)].addresses[&ip("2001:db8::1")].expires,
        Some(now + HOUR)
    );
}

#[test]
fn this_machines_own_address_stays_until_its_interface_loses_it() {
    let (mut t, now) = table();
    let own = |on: u8, temporary| Event::Own {
        mac: mac(9),
        ip: ip("2001:db8::9"),
        on: eth(on),
        temporary,
        prefix_len: 64,
    };
    assert!(t.apply(own(0, true), now).changed);
    t.apply(own(1, true), now);
    t.apply(seen(mac(9), "2001:db8::9", ndp(0)), now);
    let snapshot = t.snapshot();
    let address = &snapshot.hosts[&mac(9)].addresses[&ip("2001:db8::9")];
    assert!(address.own && address.temporary);
    assert_eq!(address.expires, None);

    let effects = run(&mut t, now + HOUR * 5);
    assert_eq!(probes(&effects), 0);
    assert_eq!(
        origins(&mut t, mac(9), "2001:db8::9"),
        ["own on eth0", "own on eth1"]
    );

    let effects = t.apply(
        Event::OwnGone {
            ip: ip("2001:db8::9"),
            on: eth(0),
        },
        now + HOUR * 5,
    );
    assert!(effects.changed && effects.notices.is_empty());
    assert!(
        has(&mut t, mac(9), "2001:db8::9"),
        "another interface has it too"
    );
    let effects = t.apply(
        Event::OwnGone {
            ip: ip("2001:db8::9"),
            on: eth(1),
        },
        now + HOUR * 5,
    );
    assert_eq!(
        effects.notices,
        [Notice::Removed {
            mac: mac(9),
            ip: ip("2001:db8::9")
        }]
    );
    assert!(t.snapshot().hosts.is_empty());
    assert!(
        !t.apply(
            Event::OwnGone {
                ip: ip("2001:db8::9"),
                on: eth(1)
            },
            now + HOUR * 5
        )
        .changed
    );
}

#[test]
fn an_own_address_goes_with_its_interface_whatever_else_saw_it() {
    let (mut t, now) = table();
    t.apply(
        Event::Own {
            mac: mac(9),
            ip: ip("2001:db8::9"),
            on: eth(0),
            temporary: false,
            prefix_len: 64,
        },
        now,
    );
    t.apply(seen(mac(9), "2001:db8::9", ndp(0)), now);
    t.apply(
        Event::OwnGone {
            ip: ip("2001:db8::9"),
            on: eth(0),
        },
        now + secs(5),
    );
    assert!(t.snapshot().hosts.is_empty());
}

#[test]
fn an_address_a_router_no_longer_lists_goes_at_once_whatever_else_saw_it() {
    let (mut t, now) = table();
    t.apply(seen(mac(9), "2001:db8::9", addresses("router")), now);
    t.apply(seen(mac(9), "2001:db8::9", ndp(0)), now);
    assert_eq!(
        origins(&mut t, mac(9), "2001:db8::9"),
        ["reported by router from addresses", "ndp:answered on eth0"]
    );
    // Another router's report, or a listing for another MAC, changes nothing.
    assert!(
        !t.apply(unlisted(mac(9), "2001:db8::9", "other"), now)
            .changed
    );
    assert!(
        !t.apply(unlisted(mac(8), "2001:db8::9", "router"), now)
            .changed
    );
    let effects = t.apply(unlisted(mac(9), "2001:db8::9", "router"), now + secs(5));
    assert_eq!(
        effects.notices,
        [Notice::Removed {
            mac: mac(9),
            ip: ip("2001:db8::9")
        }]
    );
    assert!(t.snapshot().hosts.is_empty());
}

#[test]
fn an_address_another_router_lists_at_the_same_mac_stays() {
    // A VRRP virtual MAC: the old master no longer lists the address, the new one does.
    let (mut t, now) = table();
    t.apply(seen(mac(11), "2001:db8::1", addresses("old")), now);
    t.apply(
        seen(mac(11), "2001:db8::1", addresses("new")),
        now + secs(1),
    );
    let effects = t.apply(unlisted(mac(11), "2001:db8::1", "old"), now + secs(2));
    assert!(effects.changed && effects.notices.is_empty());
    assert_eq!(
        origins(&mut t, mac(11), "2001:db8::1"),
        ["reported by new from addresses"]
    );
}

#[test]
fn a_router_lists_an_address_at_one_interface() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", addresses("router")), now);
    t.apply(seen(mac(1), "2001:db8::1", neighbors("other")), now);
    t.apply(
        seen(mac(2), "2001:db8::1", addresses("router")),
        now + secs(1),
    );
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        ["reported by other from neighbors"],
        "what others saw stays where they saw it"
    );
    assert_eq!(
        origins(&mut t, mac(2), "2001:db8::1"),
        ["reported by router from addresses"]
    );
}

#[test]
fn an_address_moves_to_the_mac_that_showed_it_last_on_a_link() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(1), "2001:db8::2", ndp(0)), now);
    t.apply(
        Event::Name(Claim {
            name: "old".into(),
            origin: NameOrigin::Protocol {
                protocol: Protocol::Mdns,
                on: Some(eth(0)),
                reverse: false,
            },
            whose: Whose::Mac(mac(1)),
            lifetime: None,
        }),
        now,
    );

    let effects = t.apply(seen(mac(2), "2001:db8::1", ndp(0)), now + secs(60));
    assert!(effects.notices.contains(&Notice::Moved {
        ip: ip("2001:db8::1"),
        from: mac(1),
        to: mac(2),
        scope: Scope::Link(eth(0)),
        back_and_forth: false
    }));
    assert!(!has(&mut t, mac(1), "2001:db8::1"));
    assert!(
        has(&mut t, mac(1), "2001:db8::2"),
        "its other address stays"
    );
    assert!(has(&mut t, mac(2), "2001:db8::1"));

    // Its last address moves too: the host is gone, and its MAC's name waits for it.
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now + secs(61));
    assert!(!t.snapshot().hosts.contains_key(&mac(1)));
    assert!(names(&mut t, mac(2)).is_empty(), "the name is of the MAC");
    t.apply(seen(mac(1), "2001:db8::3", ndp(0)), now + secs(120));
    assert_eq!(names(&mut t, mac(1)), ["old"]);
}

#[test]
fn an_address_moves_only_where_it_was_seen() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(1), "2001:db8::1", neighbors("router")), now);
    // Another link says nothing about this one, nor about the router's table.
    let effects = t.apply(seen(mac(2), "2001:db8::1", ndp(1)), now + secs(60));
    assert!(
        !effects
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Moved { .. }))
    );
    assert_eq!(origins(&mut t, mac(1), "2001:db8::1").len(), 2);
    // The router's table has it at one MAC: only that record goes.
    let effects = t.apply(
        seen(mac(2), "2001:db8::1", neighbors("router")),
        now + secs(61),
    );
    assert!(effects.notices.iter().any(
        |n| matches!(n, Notice::Moved { scope: Scope::Neighbors(by), .. } if &**by == "router")
    ));
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        ["ndp:answered on eth0"]
    );
    // Another router's table is another scope.
    let effects = t.apply(
        seen(mac(3), "2001:db8::1", neighbors("other")),
        now + secs(62),
    );
    assert!(
        !effects
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Moved { .. }))
    );
}

#[test]
fn a_lease_moves_nothing() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "192.168.1.10", ndp(0)), now);
    t.apply(seen(mac(2), "192.168.1.10", ndp(1)), now);
    t.apply(seen(mac(1), "192.168.1.10", lease("router")), now);
    let effects = t.apply(
        seen(mac(2), "192.168.1.10", lease("router")),
        now + secs(60),
    );
    assert!(
        !effects
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Moved { .. }))
    );
    assert_eq!(origins(&mut t, mac(1), "192.168.1.10").len(), 2);
}

#[test]
fn this_machines_own_address_never_moves() {
    let (mut t, now) = table();
    t.apply(
        Event::Own {
            mac: mac(9),
            ip: ip("2001:db8::9"),
            on: eth(0),
            temporary: false,
            prefix_len: 64,
        },
        now,
    );
    t.apply(seen(mac(9), "2001:db8::9", ndp(0)), now);
    t.apply(seen(mac(2), "2001:db8::9", ndp(0)), now + secs(60));
    assert_eq!(
        origins(&mut t, mac(9), "2001:db8::9"),
        ["own on eth0", "ndp:answered on eth0"]
    );
}

#[test]
fn a_sighting_older_than_the_move_is_left_out() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", neighbors("router")), now);
    t.apply(
        seen(mac(2), "2001:db8::1", neighbors("router")),
        now + secs(100),
    );
    assert!(!has(&mut t, mac(1), "2001:db8::1"));
    // The table, read again, lists the MAC the address left, as seen before it moved.
    let effects = t.apply(
        seen_ago(mac(1), "2001:db8::1", neighbors("router"), secs(50)),
        now + secs(120),
    );
    assert!(!effects.changed);
    assert!(has(&mut t, mac(2), "2001:db8::1") && !has(&mut t, mac(1), "2001:db8::1"));
}

#[test]
fn a_host_that_showed_the_address_as_late_keeps_it_too() {
    let (mut t, now) = table();
    t.apply(
        seen(mac(1), "2001:db8::1", neighbors("router")),
        now + secs(100),
    );
    let effects = t.apply(
        seen_ago(mac(2), "2001:db8::1", neighbors("router"), secs(0)),
        now + secs(100),
    );
    assert!(
        !effects
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Moved { .. }))
    );
    assert!(has(&mut t, mac(1), "2001:db8::1") && has(&mut t, mac(2), "2001:db8::1"));
    assert!(
        t.snapshot().host_of(ip("2001:db8::1")).is_none(),
        "it is nobody's until one shows it again"
    );
}

#[test]
fn an_address_that_goes_back_and_forth_is_told_once_in_a_while() {
    let (mut t, now) = table();
    let mut warned = Vec::new();
    for i in 0..8u64 {
        let m = if i % 2 == 0 { mac(1) } else { mac(2) };
        let effects = t.apply(seen(m, "192.168.1.10", ndp(0)), now + secs(i * 30));
        warned.extend(effects.notices.into_iter().filter_map(|n| match n {
            Notice::Moved { back_and_forth, .. } => Some(back_and_forth),
            _ => None,
        }));
    }
    assert_eq!(warned, [false, true, false, false, false, false, false]);
    // And again once that time has passed.
    let effects = t.apply(seen(mac(1), "192.168.1.10", ndp(0)), now + secs(700));
    assert!(effects.notices.iter().any(|n| matches!(
        n,
        Notice::Moved {
            back_and_forth: true,
            ..
        }
    )));
}

fn hint(on: u8, address: &str, protocol: Protocol, way: Way, of: Option<Mac>) -> Event {
    Event::Hint(Hint {
        on: eth(on),
        ip: ip(address),
        protocol,
        way,
        mac: of,
    })
}

#[test]
fn a_hint_of_a_known_address_is_a_record_at_once() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    let effects = t.apply(
        hint(0, "2001:db8::1", Protocol::Mdns, Way::Announced, None),
        now + secs(5),
    );
    assert!(effects.changed && effects.requests.is_empty());
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        ["ndp:answered on eth0", "mdns:announced on eth0"]
    );
    // From a MAC other than the one that has it: nothing.
    let effects = t.apply(
        hint(0, "2001:db8::1", Protocol::Dhcp, Way::Heard, Some(mac(2))),
        now + secs(6),
    );
    assert!(!effects.changed);
    // It keeps the address, like any protocol record.
    assert_eq!(
        t.snapshot().hosts[&mac(1)].addresses[&ip("2001:db8::1")].expires,
        Some(now + secs(5) + HOUR)
    );
}

#[test]
fn hints_that_keep_coming_ask_for_the_mac_again_once_in_a_while() {
    let (mut t, now) = table();
    let asked: Vec<u64> = (0..=6)
        .map(|i| i * 5)
        .filter(|&at| {
            let hint = hint(0, "2001:db8::1", Protocol::Mdns, Way::Announced, None);
            !t.apply(hint, now + secs(at)).requests.is_empty()
        })
        .collect();
    assert_eq!(asked, [0, 15, 30]);
}

#[test]
fn a_lifetime_meant_as_never_is_kept_for_long_without_overflow() {
    let forever = Some(Duration::MAX);
    let mut t = Table::new(Config {
        ipv6: forever,
        ipv4: forever,
        names: forever,
    });
    let now = Instant::now();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(
        hint(0, "2001:db8::2", Protocol::Mdns, Way::Announced, None),
        now,
    );
    run(&mut t, now + HOUR * 24 * 365);
    assert_eq!(t.snapshot().address_count(), 1);
}

#[test]
fn a_hint_waits_for_the_mac_and_asks_for_it_once() {
    let (mut t, now) = table();
    let effects = t.apply(
        hint(0, "2001:db8::1", Protocol::Mdns, Way::Announced, None),
        now,
    );
    assert!(!effects.changed);
    assert_eq!(
        effects.requests,
        [Request::Resolve {
            ip: ip("2001:db8::1"),
            on: eth(0)
        }]
    );
    let effects = t.apply(
        hint(0, "2001:db8::1", Protocol::Ssdp, Way::Answered, None),
        now + secs(1),
    );
    assert!(effects.requests.is_empty(), "asked already");
    t.apply(
        hint(0, "2001:db8::1", Protocol::Dhcp, Way::Heard, Some(mac(2))),
        now + secs(1),
    );
    t.apply(
        hint(1, "2001:db8::1", Protocol::Llmnr, Way::Answered, None),
        now + secs(1),
    );

    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(2));
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        [
            "ndp:answered on eth0",
            "mdns:announced on eth0",
            "ssdp:answered on eth0"
        ]
    );
    // The one for another MAC kept waiting, for that MAC.
    t.apply(seen(mac(2), "2001:db8::1", ndp(0)), now + secs(3));
    assert_eq!(
        origins(&mut t, mac(2), "2001:db8::1"),
        ["ndp:answered on eth0", "dhcp:heard on eth0"]
    );
}

#[test]
fn a_hint_that_waited_too_long_is_forgotten() {
    let (mut t, now) = table();
    t.apply(
        hint(0, "2001:db8::1", Protocol::Mdns, Way::Announced, None),
        now,
    );
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(11));
    assert_eq!(
        origins(&mut t, mac(1), "2001:db8::1"),
        ["ndp:answered on eth0"]
    );
}

#[test]
fn hints_made_up_fill_no_more_than_their_share() {
    let (mut t, now) = table();
    for i in 0..2000u32 {
        t.apply(
            hint(
                0,
                &format!("2001:db8::{i:x}"),
                Protocol::Mdns,
                Way::Announced,
                None,
            ),
            now,
        );
    }
    assert_eq!(t.hints.len(), HINTS_MOST);
    for i in 0..100u8 {
        t.apply(
            hint(0, "2001:db8::1", Protocol::Dhcp, Way::Heard, Some(mac(i))),
            now,
        );
    }
    assert_eq!(t.hints[&(eth(0), ip("2001:db8::1"))].len(), HINTS_EACH);
    // Once they have waited too long, others take their place.
    let effects = t.apply(
        hint(0, "2001:db8:1::1", Protocol::Mdns, Way::Announced, None),
        now + secs(11),
    );
    assert_eq!(effects.requests.len(), 1);
    assert_eq!(t.hints.len(), 1);
}

fn mdns(on: u8) -> NameOrigin {
    NameOrigin::Protocol {
        protocol: Protocol::Mdns,
        on: Some(eth(on)),
        reverse: false,
    }
}

fn named(name: &str, origin: NameOrigin, whose: Whose) -> Event {
    Event::Name(Claim {
        name: name.into(),
        origin,
        whose,
        lifetime: None,
    })
}

fn names(table: &mut Table, m: Mac) -> Vec<String> {
    table
        .snapshot()
        .hosts
        .get(&m)
        .map(|h| h.names.keys().map(ToString::to_string).collect())
        .unwrap_or_default()
}

#[test]
fn a_name_is_its_hosts_until_its_lifetime_passes() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    let effects = t.apply(named("NAS.local.", mdns(0), Whose::Mac(mac(1))), now);
    assert!(effects.changed);
    assert!(matches!(&effects.notices[..], [Notice::Named { name, .. }] if name.as_str() == "nas"));
    assert!(
        !t.apply(named("nas", mdns(0), Whose::Mac(mac(1))), now + secs(10))
            .changed,
        "said again by the same"
    );
    let lease = NameOrigin::Reported {
        by: Reporter::plugin("router", "mikrotik"),
        from: Some(Listing::Leases),
    };
    assert!(
        t.apply(named("nas", lease, Whose::Mac(mac(1))), now + secs(1800))
            .changed,
        "said by another"
    );
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(3000));

    let effects = run(&mut t, now + secs(3610));
    assert!(effects.changed && effects.notices.is_empty());
    assert_eq!(
        t.snapshot().hosts[&mac(1)]
            .names
            .values()
            .next()
            .unwrap()
            .said
            .len(),
        1
    );
    let effects = run(&mut t, now + secs(5400));
    assert!(
        matches!(&effects.notices[..], [Notice::NameExpired { name, .. }] if name.as_str() == "nas")
    );
    assert!(names(&mut t, mac(1)).is_empty());
}

fn router_lease() -> NameOrigin {
    NameOrigin::Reported {
        by: Reporter::plugin("router", "mikrotik"),
        from: Some(Listing::Leases),
    }
}

fn sender(address: &str) -> Whose {
    Whose::Sender {
        on: eth(0),
        from: ip(address),
        about: ip(address),
        via: None,
    }
}

#[test]
fn a_name_said_from_an_address_waits_for_its_mac() {
    let (mut t, now) = table();
    assert!(
        !t.apply(named("printer", mdns(0), sender("2001:db8::2")), now)
            .changed
    );
    assert_eq!(t.claims.len(), 1);
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now + secs(6));
    assert_eq!(names(&mut t, mac(2)), ["printer"]);
}

#[test]
fn a_name_withdrawn_goes_at_once_unless_another_says_it() {
    let (mut t, now) = table();
    let dhcp = NameOrigin::Reported {
        by: Reporter::plugin("kea", "update"),
        from: None,
    };
    let unnamed = |name: &str| Event::Unnamed {
        name: name.into(),
        origin: dhcp.clone(),
    };
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(
        named("laptop", dhcp.clone(), Whose::Address(ip("2001:db8::1"))),
        now,
    );
    t.apply(named("nas", dhcp.clone(), Whose::Mac(mac(1))), now);
    t.apply(named("nas", mdns(0), Whose::Mac(mac(1))), now);
    assert_eq!(names(&mut t, mac(1)), ["laptop", "nas"]);

    let effects = t.apply(unnamed("Laptop"), now + secs(1));
    assert!(effects.changed);
    assert!(
        matches!(&effects.notices[..], [Notice::NameWithdrawn { name, .. }] if name.as_str() == "laptop")
    );
    let effects = t.apply(unnamed("nas"), now + secs(1));
    assert!(effects.changed && effects.notices.is_empty());
    assert_eq!(names(&mut t, mac(1)), ["nas"], "mDNS still says it");
    assert!(!t.apply(unnamed("nas"), now + secs(2)).changed);

    // A name kept for an address no host has yet is withdrawn too, and so is one said from an
    // address still waiting for its MAC.
    t.apply(
        named("phone", dhcp.clone(), Whose::Address(ip("2001:db8::2"))),
        now + secs(3),
    );
    t.apply(
        named("tablet", dhcp.clone(), sender("2001:db8::2")),
        now + secs(3),
    );
    assert_eq!(t.claims.len(), 1);
    let effects = t.apply(unnamed("phone"), now + secs(4));
    assert!(!effects.changed, "no host showed it");
    assert!(matches!(
        &effects.notices[..],
        [Notice::NameWithdrawn {
            of: Holder::Address(_),
            ..
        }]
    ));
    t.apply(unnamed("tablet"), now + secs(4));
    assert!(t.claims.is_empty());
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now + secs(5));
    assert!(names(&mut t, mac(2)).is_empty());
    assert!(
        t.names.len() == 1 && t.said.len() == 1,
        "the name mDNS says alone"
    );
}

fn lasting(name: &str, whose: Whose, lifetime: Duration) -> Event {
    Event::Name(Claim {
        name: name.into(),
        origin: mdns(0),
        whose,
        lifetime: Some(lifetime),
    })
}

#[test]
fn a_goodbye_takes_the_name_from_its_host_alone() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    // Two devices with one name, such as two of the same model with the same default.
    t.apply(named("printer", mdns(0), sender("2001:db8::1")), now);
    t.apply(named("printer", mdns(0), sender("2001:db8::2")), now);
    t.apply(named("printer", router_lease(), Whose::Mac(mac(2))), now);
    assert_eq!(names(&mut t, mac(1)), ["printer"]);

    let goodbye = |from| lasting("printer", sender(from), Duration::ZERO);
    let effects = t.apply(goodbye("2001:db8::1"), now + secs(1));
    assert!(effects.changed);
    assert_eq!(
        effects.notices,
        [Notice::NameWithdrawn {
            of: Holder::Mac(mac(1)),
            name: HostName::clean("printer").unwrap(),
            origin: mdns(0),
        }]
    );
    assert!(names(&mut t, mac(1)).is_empty());
    assert_eq!(names(&mut t, mac(2)), ["printer"], "the other device's");

    let effects = t.apply(goodbye("2001:db8::2"), now + secs(2));
    assert!(effects.changed && effects.notices.is_empty());
    assert_eq!(
        names(&mut t, mac(2)),
        ["printer"],
        "the router still says it"
    );
    assert!(
        !t.apply(goodbye("2001:db8::2"), now + secs(3)).changed,
        "said already"
    );
}

fn of(from: &str, about: &str) -> Whose {
    Whose::Sender {
        on: eth(0),
        from: ip(from),
        about: ip(about),
        via: None,
    }
}

#[test]
fn a_goodbye_of_one_address_keeps_the_name_of_the_others() {
    // A phone with a link-local and a ULA address, both named iphone.local in one message: it drops
    // its ULA, saying goodbye to that record, and keeps its name.
    let (mut t, now) = table();
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now);
    t.apply(seen(mac(1), "fd00::1", ndp(0)), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fe80::1")), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fd00::1")), now);

    let effects = t.apply(
        lasting("iphone", sender("fd00::1"), Duration::ZERO),
        now + secs(750),
    );
    assert!(!effects.changed && effects.notices.is_empty());
    assert_eq!(names(&mut t, mac(1)), ["iphone"], "no flap");

    // The last address it named says goodbye: the name goes at once.
    let effects = t.apply(
        lasting("iphone", sender("fe80::1"), Duration::ZERO),
        now + secs(751),
    );
    assert!(effects.changed);
    assert!(
        matches!(&effects.notices[..], [Notice::NameWithdrawn { name, .. }] if name.as_str() == "iphone")
    );
    assert!(names(&mut t, mac(1)).is_empty());
}

#[test]
fn a_host_that_leaves_says_goodbye_to_every_address_and_its_name_goes() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now);
    t.apply(seen(mac(1), "fd00::1", ndp(0)), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fe80::1")), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fd00::1")), now);
    // One message, from its link-local address, with both records at zero.
    let first = t.apply(
        lasting("iphone", of("fe80::1", "fe80::1"), Duration::ZERO),
        now + secs(1),
    );
    let second = t.apply(
        lasting("iphone", of("fe80::1", "fd00::1"), Duration::ZERO),
        now + secs(1),
    );
    assert!(first.notices.is_empty());
    assert!(
        matches!(&second.notices[..], [Notice::NameWithdrawn { name, .. }] if name.as_str() == "iphone")
    );
    assert!(names(&mut t, mac(1)).is_empty());

    // An address the host no longer has keeps nothing: a goodbye for the remaining one removes it.
    t.apply(
        named("nas", mdns(0), of("fe80::1", "fe80::1")),
        now + secs(2),
    );
    t.apply(
        named("nas", mdns(0), of("fe80::1", "fd00::9")),
        now + secs(2),
    );
    let effects = t.apply(
        lasting("nas", sender("fe80::1"), Duration::ZERO),
        now + secs(3),
    );
    assert!(effects.changed, "fd00::9 is no address of the host");
    assert!(names(&mut t, mac(1)).is_empty());
}

#[test]
fn a_host_that_renames_itself_has_its_new_name_at_once() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now);
    t.apply(seen(mac(1), "fd00::1", ndp(0)), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fe80::1")), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fd00::1")), now);
    // Renamed: goodbye to the old name's records, and the new name announced.
    for about in ["fe80::1", "fd00::1"] {
        t.apply(
            lasting("iphone", of("fe80::1", about), Duration::ZERO),
            now + secs(5),
        );
    }
    let effects = t.apply(
        named("kitchen-iphone", mdns(0), of("fe80::1", "fe80::1")),
        now + secs(5),
    );
    assert!(
        matches!(&effects.notices[..], [Notice::Named { name, .. }] if name.as_str() == "kitchen-iphone")
    );
    assert_eq!(names(&mut t, mac(1)), ["kitchen-iphone"]);
}

#[test]
fn a_name_lasts_as_long_as_its_claim_says() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    t.apply(lasting("nas", Whose::Mac(mac(1)), secs(120)), now);
    // A zero TTL from a DNS server isn't a goodbye: it counts as one second, which is kept for a
    // minute.
    t.apply(lasting("tv", Whose::Mac(mac(2)), secs(1)), now);
    let expires = |t: &mut Table, m: Mac| {
        t.snapshot().hosts[&m]
            .names
            .values()
            .next()
            .map(|n| n.expires)
    };
    assert_eq!(expires(&mut t, mac(1)), Some(now + secs(120)));
    assert_eq!(expires(&mut t, mac(2)), Some(now + secs(60)));
    let effects = run(&mut t, now + secs(121));
    assert_eq!(effects.notices.len(), 2, "{:?}", effects.notices);
    assert!(names(&mut t, mac(1)).is_empty() && names(&mut t, mac(2)).is_empty());

    // One without its own lifetime lasts the table's, and the latest claim decides.
    t.apply(named("nas", mdns(0), Whose::Mac(mac(1))), now + secs(200));
    assert_eq!(expires(&mut t, mac(1)), Some(now + secs(200) + HOUR));
    t.apply(
        lasting("nas", Whose::Mac(mac(1)), secs(4500)),
        now + secs(300),
    );
    assert_eq!(expires(&mut t, mac(1)), Some(now + secs(4800)));
}

#[test]
fn a_name_said_from_an_address_that_waited_too_long_is_forgotten() {
    let (mut t, now) = table();
    t.apply(named("nas", mdns(0), sender("2001:db8::1")), now);
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(31));
    assert!(names(&mut t, mac(1)).is_empty());
    for i in 0..1000 {
        t.apply(
            named(&format!("host{i}"), mdns(0), sender("2001:db8::3")),
            now,
        );
    }
    assert_eq!(t.claims.len(), CLAIMS_MOST);
}

#[test]
fn a_lease_name_of_a_mac_not_seen_yet_is_its_hosts_when_it_comes() {
    let (mut t, now) = table();
    let effects = t.apply(named("nas", router_lease(), Whose::Mac(mac(1))), now);
    assert!(!effects.changed, "no host shows it yet");
    assert!(t.claims.is_empty(), "it waits for nothing: it is kept");
    let effects = t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(600));
    assert!(effects.changed);
    let snapshot = t.snapshot();
    let name = &snapshot.hosts[&mac(1)].names[&HostName::clean("nas").unwrap()];
    assert_eq!(
        name.expires,
        now + HOUR,
        "its own lifetime, from when it was said"
    );
    assert_eq!(name.said[0].origin, router_lease());
}

#[test]
fn a_name_of_a_mac_expires_after_its_lifetime_unless_it_is_said_again() {
    let (mut t, now) = table();
    t.apply(named("nas", router_lease(), Whose::Mac(mac(1))), now);
    t.apply(named("tv", router_lease(), Whose::Mac(mac(2))), now);
    // Said again by the same source: its lifetime restarts.
    t.apply(
        named("tv", router_lease(), Whose::Mac(mac(2))),
        now + secs(3000),
    );
    let effects = run(&mut t, now + HOUR);
    assert_eq!(
        effects.notices,
        [Notice::NameExpired {
            of: Holder::Mac(mac(1)),
            name: HostName::clean("nas").unwrap()
        }]
    );
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + HOUR);
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now + HOUR);
    assert!(names(&mut t, mac(1)).is_empty());
    assert_eq!(names(&mut t, mac(2)), ["tv"]);
    // A host there sees it go.
    let effects = run(&mut t, now + secs(6600));
    assert!(effects.changed);
    assert!(names(&mut t, mac(2)).is_empty());
    assert!(t.names.is_empty() && t.said.is_empty());
}

#[test]
fn the_names_kept_are_no_more_than_their_most() {
    let (mut t, now) = table();
    let of = |n: usize| {
        let [_, _, _, _, _, a, b, c] = (n as u64).to_be_bytes();
        Mac::new([0x02, 0, 0, a, b, c])
    };
    t.apply(seen(of(1), "2001:db8::1", ndp(0)), now);
    for n in 0..NAMES_MOST + 100 {
        let at = now + Duration::from_millis(n as u64);
        t.apply(
            named(&format!("h{n}"), router_lease(), Whose::Mac(of(n))),
            at,
        );
        if n == 200 {
            // The host's name is said again: it isn't among the oldest.
            t.apply(named("h1", router_lease(), Whose::Mac(of(1))), at);
        }
    }
    assert_eq!(t.said.len(), NAMES_MOST);
    assert!(
        !t.names.contains_key(&Holder::Mac(of(0))),
        "the oldest went"
    );
    assert!(!t.names.contains_key(&Holder::Mac(of(100))));
    assert!(t.names.contains_key(&Holder::Mac(of(101))));
    assert!(t.names.contains_key(&Holder::Mac(of(NAMES_MOST + 99))));
    assert_eq!(names(&mut t, of(1)), ["h1"]);
}

#[test]
fn a_name_of_an_address_is_of_the_host_that_has_it_alone() {
    let (mut t, now) = table();
    let dns = NameOrigin::Protocol {
        protocol: Protocol::Dns,
        on: None,
        reverse: true,
    };
    t.apply(
        named("nas.lan", dns, Whose::Address(ip("2001:db8::1"))),
        now,
    );
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(60));
    assert_eq!(names(&mut t, mac(1)), ["nas"]);
    // Another host has it too, on another link: neither gets the name from it.
    t.apply(seen(mac(2), "2001:db8::1", ndp(1)), now + secs(61));
    assert!(names(&mut t, mac(1)).is_empty() && names(&mut t, mac(2)).is_empty());
    // It moves to the other host on this link: it is the other's now.
    t.apply(seen(mac(2), "2001:db8::1", ndp(0)), now + secs(62));
    assert!(!has(&mut t, mac(1), "2001:db8::1"));
    assert_eq!(names(&mut t, mac(2)), ["nas"]);
}

#[test]
fn a_name_said_of_anothers_address_names_nobody() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now);
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    let sender = |from: &str, about: &str, via| Whose::Sender {
        on: eth(0),
        from: ip(from),
        about: ip(about),
        via,
    };
    // A proxy's record for another host.
    t.apply(
        named("other", mdns(0), sender("2001:db8::1", "2001:db8::2", None)),
        now,
    );
    // Sent from a MAC other than the one that has the address.
    t.apply(
        named(
            "forged",
            mdns(0),
            sender("2001:db8::1", "2001:db8::1", Some(mac(2))),
        ),
        now,
    );
    assert!(names(&mut t, mac(1)).is_empty() && names(&mut t, mac(2)).is_empty());
    assert!(
        t.claims.is_empty(),
        "neither waits: the table told whose they are"
    );
    // Its own, sent from its link-local address about its global one.
    t.apply(
        named(
            "mine",
            mdns(0),
            sender("fe80::1", "2001:db8::1", Some(mac(1))),
        ),
        now,
    );
    assert_eq!(names(&mut t, mac(1)), ["mine"]);
}

#[test]
fn what_is_no_name_is_left_out() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    for claimed in ["", "*", "_services._dns-sd._udp.local", "192.168.1.1"] {
        assert!(
            !t.apply(named(claimed, mdns(0), Whose::Mac(mac(1))), now)
                .changed,
            "{claimed}"
        );
    }
    assert!(t.claims.is_empty());
    let mut unnamed = Table::new(Config {
        names: None,
        ..both()
    });
    unnamed.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    assert!(
        !unnamed
            .apply(named("nas", mdns(0), Whose::Mac(mac(1))), now)
            .changed
    );
}

#[test]
fn a_snapshot_tells_what_changed_by_its_number() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    let first = t.snapshot();
    // Seen again: the same hosts, with a newer time.
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(10));
    let second = t.snapshot();
    assert_eq!(first.generation, second.generation);
    assert_ne!(first.hosts[&mac(1)], second.hosts[&mac(1)]);
    assert!(
        Arc::ptr_eq(&first.hosts[&mac(2)], &second.hosts[&mac(2)]),
        "a host nothing was seen of is the same one"
    );
    t.apply(seen(mac(1), "2001:db8::3", ndp(0)), now + secs(20));
    assert_ne!(t.snapshot().generation, second.generation);
}

#[test]
fn many_sightings_leave_one_entry_in_the_queue() {
    let (mut t, now) = table();
    for i in 0..10_000u64 {
        t.apply(
            seen(mac(1), "2001:db8::1", ndp(0)),
            now + Duration::from_millis(i),
        );
    }
    assert_eq!(t.deadlines.len(), 1);
}

#[test]
fn a_name_said_of_an_address_is_its_only_hosts() {
    let (mut t, now) = table();
    let dns = NameOrigin::Protocol {
        protocol: Protocol::Dns,
        on: None,
        reverse: true,
    };
    t.apply(
        named("nas.lan", dns.clone(), Whose::Address(ip("2001:db8::1"))),
        now,
    );
    assert!(t.claims.is_empty(), "it is kept for the address");
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    assert_eq!(names(&mut t, mac(1)), ["nas"]);
}

fn offer(from: &str, instance: &str, port: u16, lifetime: Option<Duration>) -> Event {
    Event::Service(crate::model::Offer {
        on: eth(0),
        from: ip(from),
        service: crate::model::Announced {
            kind: "_esphomelib._tcp".into(),
            instance: instance.into(),
            port,
            target: "kitchen.local".into(),
            txt: vec![("version".into(), Some("2026.11".into()))],
        },
        lifetime,
    })
}

fn services(table: &mut Table, m: Mac) -> Vec<String> {
    table
        .snapshot()
        .hosts
        .get(&m)
        .map(|h| {
            h.services
                .iter()
                .map(|s| {
                    format!(
                        "{} {}:{}",
                        s.service.kind, s.service.instance, s.service.port
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_service_is_its_senders_and_waits_for_its_mac() {
    let (mut t, now) = table();
    assert!(
        !t.apply(offer("2001:db8::2", "Kitchen", 6053, None), now)
            .changed
    );
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now + secs(1));
    assert_eq!(services(&mut t, mac(2)), ["_esphomelib._tcp Kitchen:6053"]);
    // Said again with another port: the same service, as now announced.
    assert!(
        t.apply(offer("2001:db8::2", "kitchen", 6054, None), now + secs(2))
            .changed
    );
    assert_eq!(services(&mut t, mac(2)), ["_esphomelib._tcp kitchen:6054"]);
    let shown = t.snapshot().hosts[&mac(2)].services[0].clone();
    assert_eq!(shown.on, [eth(0)]);
    assert_eq!(shown.service.target, "kitchen.local");
}

#[test]
fn a_service_that_says_goodbye_goes_at_once() {
    let (mut t, now) = table();
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    t.apply(offer("2001:db8::2", "Kitchen", 6053, Some(secs(4500))), now);
    assert!(
        t.apply(
            offer("2001:db8::2", "kitchen", 0, Some(Duration::ZERO)),
            now + secs(1)
        )
        .changed
    );
    assert!(services(&mut t, mac(2)).is_empty());
}

#[test]
fn a_pointers_goodbye_takes_a_service_named_beyond_ascii() {
    let (mut t, now) = table();
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    t.apply(offer("2001:db8::2", "Salón", 6053, Some(secs(4500))), now);
    // A pointer alone gives the instance as name text: `?` for each non-ASCII byte.
    assert!(
        t.apply(
            offer("2001:db8::2", "sal??n", 0, Some(Duration::ZERO)),
            now + secs(1)
        )
        .changed
    );
    assert!(services(&mut t, mac(2)).is_empty());
}

#[test]
fn a_service_expires_after_its_lifetime_a_round_at_least() {
    let (mut t, now) = table();
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    t.apply(offer("2001:db8::2", "Kitchen", 6053, Some(secs(120))), now);
    run(&mut t, now + secs(120));
    assert_eq!(services(&mut t, mac(2)).len(), 1, "kept for a round");
    let effects = run(&mut t, now + SHORTEST_SERVICE);
    assert!(effects.changed);
    assert!(services(&mut t, mac(2)).is_empty());
}

#[test]
fn a_service_goes_with_its_host() {
    let (mut t, now) = table();
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    t.apply(offer("2001:db8::2", "Kitchen", 6053, None), now);
    run(&mut t, now + HOUR + secs(1));
    assert!(t.snapshot().hosts.is_empty());
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now + HOUR + secs(2));
    assert!(
        services(&mut t, mac(2)).is_empty(),
        "the host back has said none"
    );
}

#[test]
fn the_services_of_a_host_are_no_more_than_their_most() {
    let (mut t, now) = table();
    t.apply(seen(mac(2), "2001:db8::2", ndp(0)), now);
    for n in 0..SERVICES_EACH + 5 {
        t.apply(
            offer(
                "2001:db8::2",
                &format!("n{n}"),
                1,
                Some(secs(3600 + n as u64)),
            ),
            now,
        );
    }
    let kept = services(&mut t, mac(2));
    assert_eq!(kept.len(), SERVICES_EACH);
    assert!(
        !kept.contains(&"_esphomelib._tcp n0:1".to_string()),
        "the one that ends first went"
    );
}

#[test]
fn the_snapshot_tells_how_many_probes_were_asked_and_seeing_it_again_resets_them() {
    let (mut t, now) = table();
    let a = ip("2001:db8::1");
    let probes_shown = |t: &mut Table| t.snapshot().hosts[&mac(1)].addresses[&a].probes;
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    assert_eq!(probes_shown(&mut t), 0);
    run(&mut t, now + secs(2400));
    assert_eq!(probes_shown(&mut t), 1);
    run(&mut t, now + secs(2880));
    assert_eq!(probes_shown(&mut t), crate::model::PROBES);
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(3000));
    assert_eq!(probes_shown(&mut t), 0);
}

#[test]
fn how_an_address_was_found_is_said_in_a_few_words_each_once() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    t.apply(seen(mac(1), "2001:db8::1", ndp(1)), now);
    t.apply(seen(mac(1), "2001:db8::1", neighbors("router")), now);
    t.apply(seen(mac(1), "2001:db8::1", lease("router")), now);
    t.apply(
        seen(
            mac(1),
            "2001:db8::1",
            Origin::Reported {
                by: Reporter::kernel(),
                from: Listing::Neighbors,
                on: Some(eth(0)),
            },
        ),
        now,
    );
    let found = t.snapshot().hosts[&mac(1)].addresses[&ip("2001:db8::1")].found_by();
    assert_eq!(found, ["ndp", "router", "dhcp", "kernel"]);
}

#[test]
fn a_name_said_again_is_of_the_addresses_its_host_still_has() {
    // A phone that cycles through temporary addresses, naming itself on each.
    let (mut t, now) = table();
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fe80::1")), now);
    for i in 0..100u16 {
        let temporary = format!("2001:db8::{:x}", 0x100 + i);
        t.apply(seen(mac(1), &temporary, ndp(0)), now);
        t.apply(named("iphone", mdns(0), of("fe80::1", &temporary)), now);
    }
    // The temporary addresses go; the link-local one and the name are said again meanwhile.
    let later = now + HOUR - secs(60);
    t.apply(seen(mac(1), "fe80::1", ndp(0)), later);
    t.apply(named("iphone", mdns(0), of("fe80::1", "fe80::1")), later);
    run(&mut t, now + HOUR + secs(60));
    assert!(!has(&mut t, mac(1), "2001:db8::100"));
    t.apply(
        named("iphone", mdns(0), of("fe80::1", "fe80::1")),
        now + HOUR + secs(60),
    );
    let of = &t.names[&Holder::Mac(mac(1))].names[&HostName::clean("iphone").unwrap()].of;
    assert_eq!(of.len(), 1, "fe80::1 alone");
}

#[test]
fn addresses_made_up_fill_no_more_than_their_share() {
    let (mut t, now) = table();
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now);
    // One host that claims address after address.
    for i in 0..ADDRESSES_EACH as u32 + 10 {
        let address = format!("2001:db8:1::{:x}:{:x}", i >> 16, i & 0xffff);
        t.apply(seen(mac(2), &address, ndp(0)), now);
    }
    assert_eq!(t.hosts[&mac(2)].addresses.len(), ADDRESSES_EACH);
    // Hosts made up by the thousand, each with its own address.
    for i in 0..ADDRESSES_MOST as u32 {
        let m = Mac::new([0x02, 0, (i >> 16) as u8, (i >> 8) as u8, i as u8, 1]);
        let address = format!("2001:db8:2::{:x}:{:x}", i >> 16, i & 0xffff);
        t.apply(seen(m, &address, ndp(0)), now);
    }
    assert_eq!(t.by_ip.len(), ADDRESSES_MOST);
    // What was there stays, and is refreshed; a new one isn't taken.
    t.apply(seen(mac(1), "2001:db8::1", ndp(0)), now + secs(1));
    assert!(has(&mut t, mac(1), "2001:db8::1"));
    t.apply(seen(mac(3), "2001:db8::3", ndp(0)), now + secs(1));
    assert!(!has(&mut t, mac(3), "2001:db8::3"));
    // This machine's own address is always taken.
    t.apply(
        Event::Own {
            mac: mac(9),
            ip: ip("2001:db8::9"),
            on: eth(0),
            temporary: false,
            prefix_len: 64,
        },
        now + secs(1),
    );
    assert!(has(&mut t, mac(9), "2001:db8::9"));
}

#[test]
fn an_address_that_goes_between_two_macs_leaves_few_entries_in_the_queue() {
    let (mut t, now) = table();
    for i in 0..10_000u64 {
        let m = mac(1 + (i % 2) as u8);
        t.apply(
            seen(m, "2001:db8::1", ndp(0)),
            now + Duration::from_millis(i),
        );
    }
    assert!(t.deadlines.len() < 2048, "{}", t.deadlines.len());
    // What is left still falls due: the address goes after its lifetime.
    run(&mut t, now + HOUR * 2);
    assert!(t.hosts.is_empty() && t.deadlines.is_empty());
}

fn network(text: &str) -> Network {
    let (address, length) = text.split_once('/').unwrap();
    Network::new(address.parse().unwrap(), length.parse().unwrap()).unwrap()
}

/// An advertisement on eth0 from `from`, of prefixes with their valid and preferred seconds.
fn advertised(from: &str, m: Option<Mac>, networks: &[(&str, Option<u64>, u64)]) -> Event {
    Event::Advertised(Advertisement {
        on: eth(0),
        from: from.parse().unwrap(),
        mac: m,
        router: true,
        managed: false,
        prefixes: networks
            .iter()
            .map(|(of, valid, preferred)| crate::model::Advertised {
                network: network(of),
                on_link: true,
                autonomous: true,
                valid: valid.map(secs),
                preferred: Some(secs(*preferred)),
            })
            .collect(),
    })
}

/// The networks, each with who reports it.
fn prefixes(table: &mut Table) -> Vec<String> {
    table
        .snapshot()
        .prefixes
        .values()
        .map(|prefix| {
            let told: Vec<String> = prefix.told.iter().map(|t| t.by.to_string()).collect();
            format!("{}: {}", prefix.network, told.join("; "))
        })
        .collect()
}

#[test]
fn a_router_advertisement_tells_a_network_and_its_router_is_a_host() {
    let (mut t, now) = table();
    let effects = t.apply(
        advertised(
            "fe80::1",
            Some(mac(1)),
            &[("2001:db8:1::/64", Some(86400), 14400)],
        ),
        now,
    );
    assert!(effects.changed);
    assert!(
        effects
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Prefix { .. }))
    );
    assert_eq!(
        prefixes(&mut t),
        ["2001:db8:1::/64: advertised by fe80::1 on eth0"]
    );
    assert_eq!(origins(&mut t, mac(1), "fe80::1"), ["ndp:heard on eth0"]);
    let snapshot = t.snapshot();
    let prefix = snapshot.prefix_of(ip("2001:db8:1::9")).unwrap();
    assert_eq!(snapshot.router(&prefix.told[0]), Some(mac(1)));
    assert!(snapshot.prefix_of(ip("2001:db8:2::9")).is_none());
    assert!(snapshot.prefix_of(ip("192.168.1.9")).is_none());

    // Said again, nothing comes or goes; and it stays two hours after it was last heard, whatever
    // its lifetime.
    let before = snapshot.generation;
    let again = t.apply(
        advertised(
            "fe80::1",
            Some(mac(1)),
            &[("2001:db8:1::/64", Some(86400), 14400)],
        ),
        now + secs(600),
    );
    assert!(!again.changed);
    assert_eq!(t.snapshot().generation, before);
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now + secs(7000));
    run(&mut t, now + secs(600 + 7199));
    assert_eq!(prefixes(&mut t).len(), 1);
    let effects = run(&mut t, now + secs(600 + 7200));
    assert!(effects.changed);
    assert!(
        effects
            .notices
            .iter()
            .any(|n| matches!(n, Notice::PrefixGone { .. }))
    );
    assert!(prefixes(&mut t).is_empty());
}

#[test]
fn a_router_that_tells_no_mac_is_the_host_that_has_its_address_on_that_link() {
    let (mut t, now) = table();
    let effects = t.apply(
        advertised("fe80::1", None, &[("2001:db8:1::/64", None, 600)]),
        now,
    );
    assert_eq!(
        effects.requests,
        [Request::Resolve {
            ip: ip("fe80::1"),
            on: eth(0)
        }]
    );
    let snapshot = t.snapshot();
    let told = &snapshot.prefixes[&network("2001:db8:1::/64")].told[0];
    assert_eq!(snapshot.router(told), None);
    t.apply(seen(mac(1), "fe80::1", ndp(0)), now);
    // The same address on another link is another router.
    t.apply(seen(mac(2), "fe80::1", ndp(1)), now);
    let snapshot = t.snapshot();
    assert_eq!(snapshot.router(told), Some(mac(1)));
}

#[test]
fn a_network_is_on_its_way_out_when_no_longer_preferred_or_taken_back() {
    let (mut t, now) = table();
    let both = [
        ("2001:db8:1::/64", Some(3600), 600),
        ("fd00:1::/64", Some(3600), 600),
    ];
    t.apply(advertised("fe80::1", Some(mac(1)), &both), now);
    t.apply(advertised("fe80::2", Some(mac(2)), &both[..1]), now);
    assert_eq!(
        prefixes(&mut t),
        [
            "2001:db8:1::/64: advertised by fe80::1 on eth0; advertised by fe80::2 on eth0",
            "fd00:1::/64: advertised by fe80::1 on eth0",
        ]
    );
    // No longer preferred: something about it changed.
    let effects = t.apply(
        advertised("fe80::1", Some(mac(1)), &[("fd00:1::/64", Some(3600), 0)]),
        now + secs(1),
    );
    assert!(effects.changed);
    let snapshot = t.snapshot();
    let Teller::Advertised { preferred, .. } =
        &snapshot.prefixes[&network("fd00:1::/64")].told[0].by
    else {
        panic!("not advertised");
    };
    assert_eq!(*preferred, Some(now + secs(1)));
    // Withdrawn by one router, whatever preferred time it gives: it is kept, as hosts keep their
    // addresses in it, and is no longer preferred. The other router still prefers the first
    // network, so that one isn't on its way out.
    t.apply(seen(mac(5), "2001:db8:1::5", ndp(0)), now + secs(2));
    t.apply(seen(mac(5), "fd00:1::5", ndp(0)), now + secs(2));
    t.apply(
        advertised("fe80::1", Some(mac(1)), &[("fd00:1::/64", Some(3600), 600)]),
        now + secs(2),
    );
    let taken_back = now + secs(3);
    let effects = t.apply(
        advertised(
            "fe80::1",
            Some(mac(1)),
            &[
                ("2001:db8:1::/64", Some(0), 600),
                ("fd00:1::/64", Some(0), 600),
            ],
        ),
        taken_back,
    );
    assert!(effects.changed);
    assert_eq!(
        prefixes(&mut t),
        [
            "2001:db8:1::/64: advertised by fe80::1 on eth0; advertised by fe80::2 on eth0",
            "fd00:1::/64: advertised by fe80::1 on eth0",
        ]
    );
    let snapshot = t.snapshot();
    let told = &snapshot.prefixes[&network("fd00:1::/64")].told[0];
    let Teller::Advertised {
        preferred, valid, ..
    } = &told.by
    else {
        panic!("not advertised");
    };
    assert_eq!((*preferred, *valid), (Some(taken_back), Some(taken_back)));
    assert_eq!(told.expires, Some(taken_back + secs(7200)));
    let addresses = &snapshot.hosts[&mac(5)].addresses;
    assert!(addresses[&ip("fd00:1::5")].deprecated);
    assert!(!addresses[&ip("2001:db8:1::5")].deprecated);
    // Two hours after it was last withdrawn, with nothing more heard, it goes: an address a host
    // still has in it then belongs to no network, and isn't on its way out.
    run(&mut t, taken_back + secs(7199));
    assert!(
        prefixes(&mut t)
            .iter()
            .any(|p| p.starts_with("fd00:1::/64"))
    );
    run(&mut t, taken_back + secs(7200));
    assert!(
        prefixes(&mut t).is_empty(),
        "the other router's ended before"
    );
    // Advertised again as before, it is preferred again at once.
    let again = taken_back + secs(7300);
    t.apply(seen(mac(5), "fd00:1::5", ndp(0)), again);
    t.apply(
        advertised("fe80::1", Some(mac(1)), &[("fd00:1::/64", Some(0), 0)]),
        again,
    );
    assert!(t.snapshot().hosts[&mac(5)].addresses[&ip("fd00:1::5")].deprecated);
    t.apply(
        advertised("fe80::1", Some(mac(1)), &[("fd00:1::/64", Some(3600), 600)]),
        again + secs(1),
    );
    assert!(!t.snapshot().hosts[&mac(5)].addresses[&ip("fd00:1::5")].deprecated);
}

#[test]
fn made_up_advertisements_fill_no_more_than_their_share() {
    let (mut t, now) = table();
    for n in 0..40u16 {
        let from = format!("fe80::{:x}", n + 1);
        t.apply(
            advertised(&from, None, &[("2001:db8:1::/64", Some(600), 600)]),
            now,
        );
    }
    assert_eq!(
        t.snapshot().prefixes[&network("2001:db8:1::/64")]
            .told
            .len(),
        16
    );
    for n in 0..2000u32 {
        let of = format!("2001:db8:{:x}:{:x}::/64", n >> 16, n & 0xffff);
        t.apply(advertised("fe80::1", None, &[(&of, Some(600), 600)]), now);
    }
    assert_eq!(t.snapshot().prefixes.len(), 1024);
    // This machine's own is always taken.
    t.apply(
        Event::Own {
            mac: mac(9),
            ip: ip("fd00:9::9"),
            on: eth(0),
            temporary: false,
            prefix_len: 64,
        },
        now,
    );
    assert!(t.snapshot().prefixes.contains_key(&network("fd00:9::/64")));
}

#[test]
fn this_machines_addresses_tell_their_networks_until_the_last_in_one_goes() {
    let (mut t, now) = table();
    let own = |address: &str, prefix_len| Event::Own {
        mac: mac(9),
        ip: ip(address),
        on: eth(0),
        temporary: false,
        prefix_len,
    };
    let gone = |address: &str| Event::OwnGone {
        ip: ip(address),
        on: eth(0),
    };
    for (address, prefix_len) in [
        ("2001:db8:1::9", 64),
        ("2001:db8:1::a", 64),
        // No network: link-local, a full-length address, and IPv4.
        ("fe80::9", 64),
        ("2001:db8:2::9", 128),
        ("192.168.1.9", 24),
    ] {
        t.apply(own(address, prefix_len), now);
    }
    assert_eq!(prefixes(&mut t), ["2001:db8:1::/64: own on eth0"]);
    assert_eq!(t.next_deadline(), None, "its own never expire");
    t.apply(gone("2001:db8:1::9"), now);
    assert_eq!(prefixes(&mut t).len(), 1);
    // With another length it is in another network.
    t.apply(own("2001:db8:1::a", 56), now);
    assert_eq!(prefixes(&mut t), ["2001:db8:1::/56: own on eth0"]);
    assert!(t.apply(gone("2001:db8:1::a"), now).changed);
    assert!(prefixes(&mut t).is_empty());
}

#[test]
fn a_router_lists_its_networks_and_one_it_no_longer_lists_goes_at_once() {
    let (mut t, now) = table();
    let listed = |of: &str, interface: &str| crate::model::Listed {
        network: network(of),
        interface: interface.into(),
        mac: Some(mac(1)),
        advertised: Some(true),
    };
    let by = |name: &str| Reporter::plugin(name, "mikrotik");
    let networks = |by: Reporter, networks| Event::Networks { by, networks };
    t.apply(
        networks(
            by("router"),
            vec![
                listed("2001:db8:1::/64", "lan"),
                listed("2001:db8:2::/64", "guest"),
            ],
        ),
        now,
    );
    t.apply(
        networks(by("other"), vec![listed("2001:db8:2::/64", "lan")]),
        now,
    );
    assert_eq!(
        prefixes(&mut t),
        [
            "2001:db8:1::/64: reported by router on its lan",
            "2001:db8:2::/64: reported by router on its guest; reported by other on its lan",
        ]
    );
    let snapshot = t.snapshot();
    let told = &snapshot.prefixes[&network("2001:db8:1::/64")].told[0];
    assert_eq!(snapshot.router(told), Some(mac(1)));
    let effects = t.apply(
        networks(by("router"), vec![listed("2001:db8:1::/64", "lan")]),
        now + secs(60),
    );
    assert!(effects.changed);
    assert_eq!(
        prefixes(&mut t),
        [
            "2001:db8:1::/64: reported by router on its lan",
            "2001:db8:2::/64: reported by other on its lan",
        ]
    );
    // Not listed again, as while its router can't be read: each stays for its lifetime.
    run(&mut t, now + HOUR);
    assert_eq!(
        prefixes(&mut t),
        ["2001:db8:1::/64: reported by router on its lan"]
    );
    run(&mut t, now + HOUR + secs(60));
    assert!(prefixes(&mut t).is_empty());
}

#[test]
fn without_ipv6_no_network_is_kept() {
    let mut t = Table::new(Config {
        ipv6: None,
        ..both()
    });
    let now = Instant::now();
    t.apply(
        advertised("fe80::1", Some(mac(1)), &[("2001:db8:1::/64", None, 600)]),
        now,
    );
    assert!(t.snapshot().prefixes.is_empty());
    assert!(t.snapshot().hosts.is_empty());
}

#[test]
fn an_address_is_deprecated_while_no_router_prefers_its_network() {
    let (mut t, now) = table();
    let deprecated = |t: &mut Table, address: &str| {
        t.snapshot().hosts[&mac(5)].addresses[&ip(address)].deprecated
    };
    t.apply(seen(mac(5), "2001:db8:1::5", ndp(0)), now);
    t.apply(seen(mac(5), "2001:db8:2::5", ndp(0)), now);
    t.apply(seen(mac(5), "192.168.1.5", ndp(0)), now);
    // No network is known: nothing says so.
    assert!(!deprecated(&mut t, "2001:db8:1::5"));
    let said = |preferred| [("2001:db8:1::/64", Some(7200), preferred)];
    t.apply(advertised("fe80::1", Some(mac(1)), &said(60)), now);
    assert!(!deprecated(&mut t, "2001:db8:1::5"));
    // The time the router gave passes with nothing heard: the hosts are shown again.
    let before = t.snapshot().generation;
    run(&mut t, now + secs(61));
    assert!(t.snapshot().generation > before);
    assert!(deprecated(&mut t, "2001:db8:1::5"));
    assert!(!deprecated(&mut t, "2001:db8:2::5"));
    assert!(!deprecated(&mut t, "192.168.1.5"));
    // Another router still prefers it: it isn't on its way out.
    t.apply(
        advertised("fe80::2", Some(mac(2)), &said(600)),
        now + secs(62),
    );
    assert!(!deprecated(&mut t, "2001:db8:1::5"));
    t.apply(
        advertised("fe80::2", Some(mac(2)), &said(0)),
        now + secs(63),
    );
    assert!(deprecated(&mut t, "2001:db8:1::5"));
    // The router prefers it again.
    t.apply(
        advertised("fe80::1", Some(mac(1)), &said(600)),
        now + secs(64),
    );
    t.apply(
        advertised("fe80::2", Some(mac(2)), &said(600)),
        now + secs(64),
    );
    assert!(!deprecated(&mut t, "2001:db8:1::5"));
}
