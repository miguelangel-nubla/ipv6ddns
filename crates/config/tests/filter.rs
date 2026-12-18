//! What a filter takes from hosts as discovery reports them.
// Test helpers may unwrap too: clippy.toml allows it only inside test functions.
#![allow(clippy::unwrap_used)]

use std::net::IpAddr;

use config::Filter;
use config::filter::{Kind, MacType, MaskedAddress};
use discovery::{
    Announced, Claim, Config, Event, Interface, Listing, Mac, NameOrigin, Offer, Origin, Protocol,
    Reporter, Sighting, Snapshot, Table, Way, Whose,
};
use tokio::time::Instant;

const NAS: &str = "00:11:22:33:44:55";
const PHONE: &str = "02:aa:bb:cc:dd:ee";
const SELF: &str = "00:11:22:00:00:01";

fn mac(text: &str) -> Mac {
    text.parse().unwrap()
}

fn ndp(on: &str) -> Origin {
    Origin::Protocol {
        protocol: Protocol::Ndp,
        way: Way::Answered,
        on: Interface::new(on),
    }
}

/// A network with a NAS, a phone with a random MAC, and the machine itself.
///
/// The phone also has an IPv4 link-local address, which no filter takes unless it asks.
fn hosts() -> Snapshot {
    let hour = std::time::Duration::from_secs(3600);
    let mut table = Table::new(Config {
        ipv6: Some(hour),
        ipv4: Some(hour),
        names: Some(hour),
    });
    let now = Instant::now();
    let seen = |m: &str, ip: &str, origin: Origin| {
        Event::Seen(Sighting::now(mac(m), ip.parse().unwrap(), origin))
    };
    let router = Origin::Reported {
        by: Reporter::plugin("router", "mikrotik"),
        from: Listing::Neighbors,
        on: None,
    };
    let lease = Origin::Reported {
        by: Reporter::plugin("router", "mikrotik"),
        from: Listing::Leases,
        on: None,
    };
    for event in [
        // One made from its MAC, and one that isn't.
        seen(NAS, "2001:db8:1:0:211:22ff:fe33:4455", ndp("eth0")),
        seen(NAS, "2001:db8:1::5", ndp("eth0")),
        seen(NAS, "fd00::5", ndp("eth1")),
        seen(NAS, "fe80::211:22ff:fe33:4455", ndp("eth0")),
        seen(NAS, "192.168.1.5", router.clone()),
        seen(NAS, "192.168.1.5", lease),
        seen(PHONE, "2001:db8:1::abcd", router),
        seen(PHONE, "100.64.0.9", ndp("eth0")),
        seen(PHONE, "93.184.216.9", ndp("eth0")),
        seen(PHONE, "169.254.1.1", ndp("eth0")),
        Event::Own {
            mac: mac(SELF),
            ip: "2001:db8:1::1".parse().unwrap(),
            on: Interface::new("eth0"),
            temporary: false,
            prefix_len: 64,
        },
        Event::Own {
            mac: mac(SELF),
            ip: "2001:db8:1::7e57".parse().unwrap(),
            on: Interface::new("eth0"),
            temporary: true,
            prefix_len: 64,
        },
        // A router marks 2001:db8:9::/64 as no longer preferred; the NAS still has an
        // address there.
        seen(NAS, "2001:db8:9::5", ndp("eth0")),
        Event::Advertised(discovery::Advertisement {
            on: Interface::new("eth0"),
            from: "fe80::1".parse().unwrap(),
            mac: None,
            router: true,
            managed: false,
            prefixes: vec![discovery::Advertised {
                network: discovery::Network::new("2001:db8:9::".parse().unwrap(), 64).unwrap(),
                on_link: true,
                autonomous: true,
                valid: Some(std::time::Duration::from_secs(7200)),
                preferred: Some(std::time::Duration::ZERO),
            }],
        }),
    ] {
        table.apply(event, now);
    }
    // The services each announces over mDNS: the NAS an ESPHome node, the phone AirPlay.
    let offer = |from: &str, kind: &str, instance: &str, txt: &[(&str, &str)]| {
        Event::Service(Offer {
            on: Interface::new("eth0"),
            from: from.parse().unwrap(),
            service: Announced {
                kind: kind.into(),
                instance: instance.into(),
                port: 1,
                target: String::new(),
                txt: txt
                    .iter()
                    .map(|(key, value)| ((*key).to_string(), Some((*value).to_string())))
                    .collect(),
            },
            lifetime: None,
        })
    };
    for event in [
        offer("2001:db8:1::5", "_esphomelib._tcp", "Kitchen", &[]),
        offer(
            "100.64.0.9",
            "_airplay._tcp",
            "Living Room",
            &[("model", "AppleTV5,3")],
        ),
        offer("100.64.0.9", "_raop._tcp", "AABBCC@Living Room", &[]),
    ] {
        table.apply(event, now);
    }
    // The names they claim: the NAS as ESPHome writes it, the phone as Apple does.
    for (whose, name) in [(NAS, "ESP_1A2B3C"), (PHONE, "Ana's iPhone")] {
        table.apply(
            Event::Name(Claim {
                name: name.to_string(),
                origin: NameOrigin::Protocol {
                    protocol: Protocol::Mdns,
                    on: Some(Interface::new("eth0")),
                    reverse: false,
                },
                whose: Whose::Mac(mac(whose)),
                lifetime: None,
            }),
            now,
        );
    }
    table.snapshot()
}

/// The addresses taken by the filter written in `yaml`.
fn taken(yaml: &str) -> Vec<String> {
    let filter: Filter = serde_json::from_value(config::yaml::tree(yaml).unwrap())
        .unwrap_or_else(|error| panic!("{yaml}: {error}"));
    let snapshot = hosts();
    let mut taken: Vec<IpAddr> = snapshot
        .hosts
        .values()
        .flat_map(|host| {
            host.addresses
                .values()
                .filter(|a| filter.matches(host, a))
                .map(|a| a.ip)
        })
        .collect();
    taken.sort();
    taken.iter().map(ToString::to_string).collect()
}

#[test]
fn a_filter_that_says_nothing_takes_the_addresses_of_both_families_that_work_past_their_link() {
    assert_eq!(
        taken("{}"),
        [
            "93.184.216.9",
            "100.64.0.9",
            "192.168.1.5",
            "2001:db8:1::1",
            "2001:db8:1::5",
            "2001:db8:1::7e57",
            "2001:db8:1::abcd",
            "2001:db8:1:0:211:22ff:fe33:4455",
            "fd00::5"
        ]
    );
}

#[test]
fn a_host_is_told_by_its_mac() {
    assert_eq!(
        taken(&format!("mac: {NAS}")),
        [
            "192.168.1.5",
            "2001:db8:1::5",
            "2001:db8:1:0:211:22ff:fe33:4455",
            "fd00::5"
        ]
    );
    assert_eq!(taken(&format!("mac: [{PHONE}, {SELF}]")).len(), 5);
    // Every MAC of one maker, by its first three bytes: the NAS and the machine itself.
    assert_eq!(taken("mac: 00:11:22:00:00:00/ff:ff:ff:00:00:00").len(), 6);
    assert_eq!(
        taken("mac_type: [local]"),
        ["93.184.216.9", "100.64.0.9", "2001:db8:1::abcd"]
    );
    assert_eq!(taken("mac_type: [global]").len(), 6);
    assert_eq!(taken("mac_type: [\"!global\"]").len(), 3);
    assert_eq!(taken("mac_type: [unicast, \"!local\"]").len(), 6);
    assert!(taken("mac_type: [multicast]").is_empty());
    // A MAC and mask in capitals or with hyphens are the same.
    assert_eq!(taken("mac: 00:11:22:33:44:55").len(), 4);
    assert_eq!(
        taken("mac: 02:AA:BB:CC:DD:EE"),
        taken(&format!("mac: {PHONE}"))
    );
    assert_eq!(
        taken("mac: 00:11:22:33:44:55"),
        taken("mac: 00-11-22-33-44-55")
    );
    assert_eq!(
        taken("mac: 00-11-22-00-00-00/ff-ff-ff-00-00-00"),
        taken("mac: 00:11:22:00:00:00/ff:ff:ff:00:00:00")
    );
    // A group MAC is multicast, not unicast.
    let group = mac("01:00:5e:00:00:01");
    assert!(MacType::Multicast.of(group));
    assert!(!MacType::Unicast.of(group));
    assert!(!MacType::Multicast.of(mac(NAS)));
}

#[test]
fn a_link_local_address_is_taken_only_when_asked_for() {
    assert_eq!(
        taken("address:\n  type: [link_local]"),
        ["169.254.1.1", "fe80::211:22ff:fe33:4455"]
    );
    assert_eq!(
        taken("address:\n  family: [4]\n  type: [link_local]"),
        ["169.254.1.1"]
    );
    assert!(
        !taken("address:\n  family: [4]\n  type: [global]").contains(&"169.254.1.1".to_string()),
        "an IPv4 link-local address is no global one"
    );
    assert!(!taken("address:\n  family: [4]").contains(&"169.254.1.1".to_string()));
    assert!(
        !taken("address:\n  type: [eui64]")
            .iter()
            .any(|a| a.starts_with("fe80")),
        "of its MAC too, and not asked for"
    );
    assert!(
        taken("address:\n  type: ['!link_local']")
            .iter()
            .all(|a| !a.starts_with("fe80"))
    );
}

#[test]
fn an_address_is_told_by_its_family_and_its_kinds() {
    assert_eq!(
        taken("address:\n  family: [4]"),
        ["93.184.216.9", "100.64.0.9", "192.168.1.5"]
    );
    assert_eq!(taken("address:\n  family: [4, 6]").len(), 9);
    assert_eq!(
        taken("address:\n  family: [4]\n  type: [private]"),
        ["192.168.1.5"]
    );
    // IPv4 only: IPv6 unique local addresses are `ula`.
    assert_eq!(
        taken("address:\n  family: [4, 6]\n  type: [private]"),
        ["192.168.1.5"]
    );
    assert_eq!(
        taken("address:\n  family: [4, 6]\n  type: [ula]"),
        ["fd00::5"]
    );
    assert_eq!(
        taken("address:\n  family: [4]\n  type: [cgnat]"),
        ["100.64.0.9"]
    );
    assert_eq!(
        taken("address:\n  family: [4]\n  type: [global]"),
        ["93.184.216.9"]
    );
    assert_eq!(taken("address:\n  type: [ula]"), ["fd00::5"]);
    // Every RFC 1918 range, not just 192.168/16.
    let private = |ip: &str| {
        let address = discovery::Address {
            ip: ip.parse().unwrap(),
            records: Vec::new(),
            expires: None,
            own: false,
            temporary: false,
            deprecated: false,
            probes: 0,
        };
        config::filter::is_kind(Kind::Private, mac(NAS), &address)
    };
    assert!(private("10.1.2.3"));
    assert!(private("172.16.0.1"));
    assert!(private("172.31.255.1"));
    assert!(!private("172.32.0.1"));
    // Interface ID kinds are IPv6 only: no IPv4 address is random or made from its MAC.
    assert!(taken("address:\n  family: [4]\n  type: [random]").is_empty());
    assert!(taken("address:\n  family: [4]\n  type: [eui64]").is_empty());
    // For a public zone: both families, only what the internet reaches, so no private IPv4,
    // CGNAT, ULA or link-local address.
    assert_eq!(
        taken("address:\n  type: [global]"),
        [
            "93.184.216.9",
            "2001:db8:1::1",
            "2001:db8:1::5",
            "2001:db8:1::7e57",
            "2001:db8:1::abcd",
            "2001:db8:1:0:211:22ff:fe33:4455"
        ]
    );
    assert_eq!(
        taken("address:\n  family: [6]"),
        [
            "2001:db8:1::1",
            "2001:db8:1::5",
            "2001:db8:1::7e57",
            "2001:db8:1::abcd",
            "2001:db8:1:0:211:22ff:fe33:4455",
            "fd00::5"
        ],
        "as it was by default"
    );
    assert_eq!(
        taken("address:\n  type: [global, eui64]"),
        ["2001:db8:1:0:211:22ff:fe33:4455"]
    );
    assert_eq!(
        taken(&format!("mac: {NAS}\naddress:\n  type: [global, random]")),
        ["2001:db8:1::5"]
    );
    assert_eq!(taken("address:\n  type: [temporary]"), ["2001:db8:1::7e57"]);
    // An address in a network its router advertises as no longer preferred. Like a link-local
    // one, it is left out unless asked for: nothing reaches it from outside.
    assert_eq!(taken("address:\n  type: [deprecated]"), ["2001:db8:9::5"]);
    assert_eq!(
        taken("address:\n  type: [global, deprecated]"),
        ["2001:db8:9::5"]
    );
    assert!(!taken("address:\n  type: [global]").contains(&"2001:db8:9::5".to_string()));
    assert!(!taken("address:\n  type: ['!deprecated']").contains(&"2001:db8:9::5".to_string()));
    assert!(!taken("mac: 00:11:22:33:44:55").contains(&"2001:db8:9::5".to_string()));
    assert_eq!(
        taken("self: true\naddress:\n  type: ['!temporary']"),
        ["2001:db8:1::1"]
    );
}

#[test]
fn this_machine_is_taken_or_left_out() {
    assert_eq!(taken("self: true"), ["2001:db8:1::1", "2001:db8:1::7e57"]);
    assert_eq!(taken("self: false").len(), 7);
}

#[test]
fn an_address_is_told_by_its_network_and_its_bits() {
    assert_eq!(taken("address:\n  prefix: fd00::/8"), ["fd00::5"]);
    assert_eq!(
        taken("address:\n  family: [4]\n  prefix: 192.168.0.0/16"),
        ["192.168.1.5"]
    );
    // Addresses ending in 5, in any network.
    assert_eq!(
        taken("address:\n  mask: ['::5/::ffff:ffff:ffff:ffff']"),
        ["2001:db8:1::5", "fd00::5"]
    );
    // Every mask must match: of these two, an address ending in 5, in 192/8.
    assert_eq!(
        taken("address:\n  family: [4]\n  mask: ['0.0.0.5/0.0.0.255', '192.0.0.0/255.0.0.0']"),
        ["192.168.1.5"]
    );
    assert_eq!(
        taken("address:\n  family: [4]\n  mask: ['0.0.0.5/0.0.0.255', '0.0.0.9/0.0.0.255']"),
        Vec::<String>::new(),
        "no address ends in both"
    );
    // A mask compares bits, not text.
    let masked = |text: &str| serde_json::from_value::<MaskedAddress>(text.into()).unwrap();
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    let host = ip("2001:db8:1:1:2:0:0:5");
    assert!(!masked("::5/::ffff:ffff:ffff:ffff").matches(host));
    assert!(masked("::5/::ffff:ffff").matches(host));
    assert!(!masked("::5/::ffff").matches(ip("::15")));
    assert!(masked("::5/::ffff").matches(ip("::5")));
    // Written in IPv6 form, with or without an IPv4 tail, a pair is IPv6.
    for pair in [
        "::ffff:192.168.1.5/::ffff:ffff:ffff",
        "::ffff:c0a8:105/::ffff:ffff:ffff",
    ] {
        assert!(
            masked(pair).matches(ip("2001:db8::ffff:c0a8:105")),
            "{pair}"
        );
        assert!(!masked(pair).matches(ip("192.168.1.5")), "{pair}");
    }
}

#[test]
fn an_address_is_told_by_how_it_was_seen() {
    assert_eq!(
        taken("address:\n  seen:\n    - protocol: ndp\n      on: eth1"),
        ["fd00::5"]
    );
    assert_eq!(
        taken("address:\n  seen:\n    - reported:\n        by: router"),
        ["192.168.1.5", "2001:db8:1::abcd"]
    );
    assert_eq!(
        taken("address:\n  family: [4]\n  seen:\n    - reported:\n        from: leases"),
        ["192.168.1.5"]
    );
    assert_eq!(
        taken("address:\n  family: [4]\n  not_seen:\n    - reported: {}"),
        ["93.184.216.9", "100.64.0.9"]
    );
    assert_eq!(
        taken("address:\n  seen:\n    - way: heard"),
        Vec::<String>::new()
    );
    // Each rule matches by its own record: both the lease and the router's table reported it.
    assert_eq!(
        taken(
            "address:\n  family: [4]\n  seen:\n    - reported:\n        from: leases\n    - reported:\n        by: router"
        ),
        ["192.168.1.5"]
    );
    assert_eq!(
        taken(
            "address:\n  family: [4]\n  seen:\n    - reported:\n        from: leases\n    - protocol: ndp"
        ),
        Vec::<String>::new(),
        "no address of a lease was seen by NDP too"
    );
    // A protocol and a report are different ways: one entry with both matches neither.
    assert_eq!(
        taken("address:\n  seen:\n    - protocol: ndp\n      reported: {}"),
        Vec::<String>::new()
    );
    // This machine's own addresses aren't seen: `self` covers them.
    assert!(
        !taken("address:\n  seen:\n    - protocol: ndp").contains(&"2001:db8:1::1".to_string())
    );
}

#[test]
fn a_report_is_taken_by_its_plugin_s_name_or_by_its_type() {
    let hour = std::time::Duration::from_secs(3600);
    let mut table = Table::new(Config {
        ipv6: Some(hour),
        ipv4: None,
        names: None,
    });
    let now = Instant::now();
    for (ip, by) in [
        ("2001:db8:1::a", Reporter::plugin("router", "mikrotik")),
        ("2001:db8:1::b", Reporter::plugin("ap", "mikrotik")),
        ("2001:db8:1::c", Reporter::plugin("firewall", "freebsd")),
        ("2001:db8:1::d", Reporter::kernel()),
    ] {
        let origin = Origin::Reported {
            by,
            from: Listing::Neighbors,
            on: None,
        };
        table.apply(
            Event::Seen(Sighting::now(mac(NAS), ip.parse().unwrap(), origin)),
            now,
        );
    }
    let snapshot = table.snapshot();
    let taken = |by: &str| {
        let yaml = format!("address:\n  seen:\n    - reported:\n        by: {by}");
        let filter: Filter = serde_json::from_value(config::yaml::tree(&yaml).unwrap()).unwrap();
        let mut taken: Vec<String> = snapshot
            .hosts
            .values()
            .flat_map(|host| {
                host.addresses
                    .values()
                    .filter(|a| filter.matches(host, a))
                    .map(|a| a.ip.to_string())
            })
            .collect();
        taken.sort();
        taken
    };
    // A name means that plugin only; a type, every plugin of that type.
    assert_eq!(taken("router"), ["2001:db8:1::a"]);
    assert_eq!(taken("mikrotik"), ["2001:db8:1::a", "2001:db8:1::b"]);
    assert_eq!(taken("freebsd"), ["2001:db8:1::c"]);
    assert_eq!(taken("kernel"), ["2001:db8:1::d"]);
    assert_eq!(taken("[ap, firewall]"), ["2001:db8:1::b", "2001:db8:1::c"]);
    assert_eq!(taken("unifi"), Vec::<String>::new());
}

#[test]
fn a_host_is_told_by_its_names() {
    let nas = [
        "192.168.1.5",
        "2001:db8:1::5",
        "2001:db8:1:0:211:22ff:fe33:4455",
        "fd00::5",
    ];
    let phone = ["93.184.216.9", "100.64.0.9", "2001:db8:1::abcd"];
    assert_eq!(taken("hostname: esp-*"), nas, "as DNS has the name");
    assert_eq!(taken("hostname: ESP-1A2B3C"), nas, "in any case");
    assert_eq!(taken("hostname:\n  - nas\n  - '*iphone'"), phone);
    assert!(taken("hostname: esp").is_empty());
    assert!(taken(&format!("hostname: esp-*\nmac: {PHONE}")).is_empty());
    // Only names from the sources listed count: both names were announced in mDNS address
    // records.
    assert_eq!(
        taken("hostname:\n  pattern: esp-*\n  sources: [mdns_address]"),
        nas
    );
    assert_eq!(
        taken("hostname:\n  pattern: [nas, '*iphone']\n  sources: [mdns_address, dhcp]"),
        phone
    );
    assert!(taken("hostname:\n  pattern: esp-*\n  sources: [mdns_reverse, dhcp]").is_empty());
}

#[test]
fn a_hostname_filter_names_its_sources_each_once() {
    let wrong = |yaml: &str| {
        serde_json::from_value::<Filter>(config::yaml::tree(yaml).unwrap())
            .unwrap_err()
            .to_string()
    };
    assert!(
        wrong("hostname:\n  pattern: esp-*\n  sources: [mdns]")
            .contains("\"mdns\" is not a source of names: write one of mdns_reverse, llmnr_reverse, netbios, lease, ddns, dhcp, lldp, ssdp, wsd, mdns_address, dns_reverse")
    );
    assert!(
        wrong("hostname:\n  pattern: esp-*\n  sources: [dhcp, dhcp]")
            .contains("dhcp is in sources twice")
    );
    assert!(wrong("hostname:\n  pattern: esp-*\n  sources: []").contains("sources is empty"));
    assert!(wrong("hostname:\n  pattern: esp-*").contains("sources"));
    // With no pattern the sources would limit nothing.
    assert!(wrong("hostname:\n  pattern: []\n  sources: [dhcp]").contains("pattern is empty"));
}

#[test]
fn a_host_is_told_by_the_services_it_offers() {
    let nas = [
        "192.168.1.5",
        "2001:db8:1::5",
        "2001:db8:1:0:211:22ff:fe33:4455",
        "fd00::5",
    ];
    let phone = ["93.184.216.9", "100.64.0.9", "2001:db8:1::abcd"];
    assert_eq!(taken("service: _esphomelib._tcp"), nas);
    assert_eq!(
        taken("service: _ESPHomeLib._tcp.local."),
        nas,
        "as written in full"
    );
    assert_eq!(
        taken("service:\n  - _airplay._tcp\n  - _ipp._tcp"),
        phone,
        "of one type or another"
    );
    assert!(taken("service: _ipp._tcp").is_empty());
    assert_eq!(
        taken("service:\n  type: _airplay._tcp\n  instance: living*"),
        phone
    );
    assert_eq!(
        taken("service:\n  type:\n    - _raop._tcp\n  instance: '*@living ?oom'"),
        phone
    );
    assert!(
        taken("service:\n  type: _airplay._tcp\n  instance: Kitchen").is_empty(),
        "the instance is of a service of the type"
    );
    assert!(taken("service:\n  type: _esphomelib._tcp\n  instance: Living*").is_empty());
    assert_eq!(
        taken("service:\n  type: _airplay._tcp\n  txt:\n    MODEL: appletv*"),
        phone,
        "a TXT key's value, in any case"
    );
    assert!(
        taken("service:\n  type: _airplay._tcp\n  txt:\n    model: AudioAccessory*").is_empty()
    );
    assert!(
        taken("service:\n  type: _raop._tcp\n  txt:\n    model: \"*\"").is_empty(),
        "the key is of a service of the type"
    );
    assert_eq!(
        taken("service:\n  type: _airplay._tcp\n  port:\n    - 1\n    - 7000"),
        phone,
        "a service on one of the ports"
    );
    assert!(
        taken("service:\n  type: _airplay._tcp\n  port: 7000").is_empty(),
        "the port is of a service of the type"
    );
    // Combined with the other keys, every one must hold.
    assert_eq!(
        taken("service: _airplay._tcp\naddress:\n  family:\n    - 6"),
        ["2001:db8:1::abcd"]
    );
    assert!(taken(&format!("service: _airplay._tcp\nmac: {NAS}")).is_empty());
}

#[test]
fn a_filter_says_what_is_wrong_in_its_own_words() {
    let read = |yaml: &str| {
        serde_json::from_value::<Filter>(config::yaml::tree(yaml).unwrap())
            .unwrap_err()
            .to_string()
    };
    assert!(read("address:\n  family: [5]").contains("5 is not an address family: write 4 or 6"));
    assert!(read("address:\n  mask: ['::1']").contains("is not an address and a mask"));
    assert!(read("address:\n  mask: ['::1/255.0.0.0']").contains("in the same family"));
    assert!(read("mac: [zz]").contains("is not a MAC address"));
    for kind in [
        "esphomelib",
        "_esphomelib",
        "_esphomelib._sctp",
        "esphomelib._tcp",
        "_a_b._tcp",
        "_a-name-too-long1._tcp",
    ] {
        assert!(
            read(&format!("service: {kind}")).contains(&format!(
                "{kind:?} is not a service type: write it as DNS-SD does"
            )),
            "{kind}"
        );
    }
    assert!(read("service:\n  - _ipp._tcp\n  - ipp").contains("\"ipp\" is not a service type"));
    assert!(read("service: []").contains("a service filter has no type"));
    assert!(read("service:\n  instance: tv").contains("missing field `type`"));
    assert!(read("service:\n  type: _ipp._tcp\n  instance: ''").contains("is not a pattern"));
    assert!(read("service:\n  type: _ipp._tcp\n  name: tv").contains("unknown field `name`"));
    assert!(
        read("service:\n  type: _ipp._tcp\n  txt:\n    FN: a*\n    fn: b*")
            .contains("the TXT key fn is written twice, as FN and fn")
    );
    for key in ["a=b", "a b", "''", "caf\u{e9}"] {
        assert!(
            read(&format!(
                "service:\n  type: _ipp._tcp\n  txt:\n    {key}: x"
            ))
            .contains("is not a TXT key"),
            "{key}"
        );
    }
    assert!(read("ip:\n  type: [global]").contains("unknown field `ip`"));
    for mac in [
        "00:11:22:00:00:00/ff:ff:ff",
        "00:11:22:00:00:00/ff:ff:ff:00:00:00/ff:ff:ff:00:00:00",
        "nope/ff:ff:ff:00:00:00",
        "00:11:22:33:44:55:66:77",
        "00:11-22:33-44:55",
        "001122334455",
    ] {
        assert!(
            read(&format!("mac: ['{mac}']")).contains("is not a MAC address"),
            "{mac}"
        );
    }
    for mask in [
        "::1/64",
        "::1/128",
        "::1/::ffff/::1",
        "one/::ffff",
        "fe80::1%eth0/::ffff",
        "::ffff:192.168.1.5/255.255.255.255",
    ] {
        assert!(
            read(&format!("address:\n  mask: ['{mask}']")).contains("is not an address and a mask"),
            "{mask}"
        );
    }
    assert!(
        read("address:\n  seen:\n    - protocol: bonjour").contains("unknown variant `bonjour`")
    );
    assert!(read("address:\n  seen:\n    - way: shouted").contains("unknown variant `shouted`"));
    assert!(
        read("address:\n  seen:\n    - reported:\n        from: arp")
            .contains("unknown variant `arp`")
    );
}

#[test]
fn the_kinds_an_address_is_shown_of_are_those_a_filter_takes_it_by() {
    let snapshot = hosts();
    let mut shown: Vec<(IpAddr, String)> = snapshot
        .hosts
        .values()
        .flat_map(|host| {
            host.addresses
                .values()
                .map(|a| (a.ip, config::filter::kinds_of(host.mac, a).join(" ")))
        })
        .collect();
    shown.sort();
    let shown: Vec<(String, String)> = shown
        .into_iter()
        .map(|(ip, kinds)| (ip.to_string(), kinds))
        .collect();
    let expected = [
        ("93.184.216.9", "global"),
        ("100.64.0.9", "cgnat"),
        ("169.254.1.1", "link_local"),
        ("192.168.1.5", "private"),
        ("2001:db8:1::1", "global random"),
        ("2001:db8:1::5", "global random"),
        ("2001:db8:1::7e57", "global random temporary"),
        ("2001:db8:1::abcd", "global random"),
        ("2001:db8:1:0:211:22ff:fe33:4455", "global eui64"),
        ("2001:db8:9::5", "global random deprecated"),
        ("fd00::5", "ula random"),
        ("fe80::211:22ff:fe33:4455", "link_local eui64"),
    ];
    let expected: Vec<(String, String)> = expected
        .iter()
        .map(|(ip, kinds)| (ip.to_string(), kinds.to_string()))
        .collect();
    assert_eq!(shown, expected);
    // A filter for each kind takes exactly the addresses shown with it. It also asks for
    // link_local, without which no link-local address is taken, and deprecated, without which
    // no address in a deprecated network is.
    for kind in [
        "global",
        "private",
        "ula",
        "cgnat",
        "link_local",
        "eui64",
        "random",
        "temporary",
        "deprecated",
    ] {
        let mut of_kind = taken(&format!("address:\n  type: [{kind}]"));
        of_kind.extend(taken(&format!("address:\n  type: [{kind}, link_local]")));
        of_kind.extend(taken(&format!("address:\n  type: [{kind}, deprecated]")));
        of_kind.sort();
        of_kind.dedup();
        let mut said: Vec<String> = expected
            .iter()
            .filter(|(_, kinds)| kinds.split(' ').any(|k| k == kind))
            .map(|(ip, _)| ip.clone())
            .collect();
        said.sort();
        assert_eq!(of_kind, said, "{kind}");
    }
}

/// For each address, what the filter written in `yaml` does: `taken`, or why it leaves it.
fn reasons(yaml: &str) -> Vec<(String, String)> {
    let filter: Filter = serde_json::from_value(config::yaml::tree(yaml).unwrap())
        .unwrap_or_else(|error| panic!("{yaml}: {error}"));
    let snapshot = hosts();
    let mut said: Vec<(IpAddr, String)> = Vec::new();
    for host in snapshot.hosts.values() {
        for a in host.addresses.values() {
            let refusal = filter.refusal(host, a);
            // The reason and the match come from one test: every address the filter leaves has a
            // reason, and no address it takes has one.
            assert_eq!(
                refusal.is_none(),
                filter.matches(host, a),
                "{yaml}: {}",
                a.ip
            );
            said.push((a.ip, refusal.map_or("taken".to_string(), |r| r.to_string())));
        }
    }
    said.sort();
    said.into_iter()
        .map(|(ip, why)| (ip.to_string(), why))
        .collect()
}

#[test]
fn a_filter_says_why_it_leaves_each_address_it_leaves_and_of_none_it_takes() {
    // For filters using every rule, the reason agrees with the match.
    for yaml in [
        "{}",
        "mac: 00:11:22:33:44:55",
        "mac: 00:11:22:00:00:00/ff:ff:ff:00:00:00",
        "mac_type: [local]",
        "mac_type: ['!local', unicast]",
        "self: true",
        "self: false",
        "service: _esphomelib._tcp",
        "service:\n  type: _raop._tcp\n  instance: '*@Living*'",
        "address:\n  family: [4]",
        "address:\n  family: [6]\n  type: [global, '!temporary']",
        "address:\n  type: [link_local]",
        "address:\n  type: [eui64]",
        "address:\n  type: [global, deprecated]",
        "address:\n  prefix: 2001:db8:1::/64",
        "address:\n  mask: ['::5/::ffff']",
        "address:\n  seen:\n    - protocol: ndp\n      on: eth0",
        "address:\n  not_seen:\n    - reported:\n        from: leases",
        "address:\n  seen:\n    - reported:\n        by: mikrotik",
    ] {
        reasons(yaml);
    }
    let of = |yaml: &str, ip: &str| {
        reasons(yaml)
            .into_iter()
            .find(|(at, _)| at == ip)
            .map(|(_, why)| why)
            .unwrap()
    };
    let nas = "2001:db8:1:0:211:22ff:fe33:4455";
    assert_eq!(of("mac: 02:aa:bb:cc:dd:ee", nas), "its MAC is none of mac");
    assert_eq!(
        of("mac_type: [local]", nas),
        "its MAC is not local: mac_type local"
    );
    assert_eq!(
        of("mac_type: ['!global']", nas),
        "its MAC is global: mac_type !global"
    );
    assert_eq!(of("self: true", nas), "it is not this machine's: self true");
    assert_eq!(
        of("self: false", "2001:db8:1::1"),
        "it is this machine's: self false"
    );
    assert_eq!(
        of("service: _airplay._tcp", nas),
        "it offers none of the services in service"
    );
    assert_eq!(
        of("address:\n  family: [4]", nas),
        "it is IPv6: family leaves 6"
    );
    assert_eq!(
        of("{}", "fe80::211:22ff:fe33:4455"),
        "it is link_local, which type doesn't ask for"
    );
    assert_eq!(
        of("address:\n  type: [ula]", nas),
        "it is not ula: type ula"
    );
    assert_eq!(
        of("address:\n  type: ['!eui64']", nas),
        "it is eui64: type !eui64"
    );
    assert_eq!(
        of("address:\n  prefix: 2001:db8:2::/64", nas),
        "it is not in prefix 2001:db8:2::/64"
    );
    assert_eq!(
        of("address:\n  mask: ['::5/::ffff']", nas),
        "it doesn't match mask ::5/::ffff"
    );
    assert_eq!(
        of(
            "address:\n  seen:\n    - protocol: ndp\n      on: eth1",
            nas
        ),
        "it was never seen by ndp, on eth1: seen"
    );
    assert_eq!(
        of(
            "address:\n  not_seen:\n    - reported:\n        from: leases",
            "192.168.1.5"
        ),
        "it was seen reported from leases: not_seen"
    );
    assert_eq!(of("{}", nas), "taken");
}
