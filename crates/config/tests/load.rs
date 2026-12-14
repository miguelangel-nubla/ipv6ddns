//! A configuration read whole: what a good one becomes, and what is said of a wrong one.

use std::time::Duration;

use config::{Config, LogLevel, Sources, load};

const GOOD: &str = r#"
log:
  level: debug
discovery:
  interfaces:
    - eth0
  lifetime: 30m
plugins:
  router:
    type: linux
    address: 192.168.1.1
    username: root
    password: ${TECHNITIUM_TOKEN}
    host_key: SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8
zones:
  lan:
    provider: technitium
    url: http://192.168.1.2:5380
    token: ${TECHNITIUM_TOKEN}
    zone: lan.example.com
    ttl: 5m
    debounce: 2s
  public:
    provider: cloudflare
    token: abc
    zone: example.com
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
            - "!temporary"
          prefix: 2000::/3
      - mac:
          - 00:11:22:00:00:00/ff:ff:ff:00:00:00
        self: false
        address:
          family:
            - 4
          seen:
            - protocol: arp
              on: eth0
            - reported:
                by: router
                from: neighbors
    names:
      lan:
        - nas
        - "*.nas"
      public:
        - nas.example.com
        - "@"
  everything:
    hosts:
      - address:
          type:
            - ula
    names:
      lan:
        - "{hostname}"
listeners:
  web:
    listen:
      - http://8053
      - http://[::1]:9000
web:
  listeners:
    - web
"#;

fn sources() -> Sources {
    Sources {
        variable: Box::new(|name| (name == "TECHNITIUM_TOKEN").then(|| "t0ken".to_string())),
        folder: std::env::temp_dir(),
    }
}

/// A path written from the root, as the loader makes it: itself, and on Windows on the drive
/// of the configuration's folder, as C:/var/lib/ipv6ddns.
fn absolute(path: &str) -> std::path::PathBuf {
    sources().folder.join(path)
}

fn problems(text: &str) -> Vec<String> {
    match load(text, &sources()) {
        Ok(config) => panic!("it loads: {config:#?}"),
        Err(problems) => problems.iter().map(ToString::to_string).collect(),
    }
}

fn good() -> Config {
    load(GOOD, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"))
}

#[test]
fn a_configuration_is_read_into_its_types() {
    let config = good();
    assert_eq!(config.log.level, LogLevel::Debug);
    assert_eq!(config.discovery.interfaces.only, ["eth0"]);
    assert_eq!(config.discovery.table.ipv6, Some(Duration::from_secs(1800)));
    assert_eq!(
        config.discovery.rediscover,
        Duration::from_secs(600),
        "a third of the lifetime"
    );
    assert!(!config.discovery.ipv4, "not looked for unless it is asked");
    assert_eq!(
        config.discovery.table.ipv4,
        Some(Duration::from_secs(1800)),
        "kept whatever tells them, as long as IPv6 ones"
    );
    let with_ipv4 = load("discovery:\n  ipv4: true\n  lifetime: 10m\n", &sources())
        .unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert!(with_ipv4.discovery.ipv4);
    assert_eq!(
        with_ipv4.discovery.table.ipv4,
        Some(Duration::from_secs(600))
    );

    let text = "discovery:\n  name_servers:\n    - 192.168.1.1\n    - \"[fd00::1]:5353\"\n";
    let servers = load(text, &sources())
        .unwrap_or_else(|problems| panic!("{problems:#?}"))
        .discovery
        .name_servers;
    assert_eq!(
        servers,
        [
            "192.168.1.1:53".parse().unwrap(),
            "[fd00::1]:5353".parse().unwrap()
        ]
    );
    let problems = load(
        "discovery:\n  name_servers:\n    - router.lan\n",
        &sources(),
    )
    .unwrap_err();
    assert_eq!(
        problems[0].to_string(),
        "discovery.name_servers[0]: router.lan is not the address of a server: write an IP address, with a port or without, as 192.168.1.1 or [fd00::1]:5353"
    );

    let interfaces = load(
        "discovery:\n  interfaces:\n    - eth[01]\n    - \"wlan?\"\n  exclude_interfaces:\n    - \"*[!0-9]\"\n",
        &sources(),
    )
    .unwrap_or_else(|problems| panic!("{problems:#?}"))
    .discovery
    .interfaces;
    assert_eq!(
        (interfaces.only, interfaces.except),
        (
            vec!["eth[01]".into(), "wlan?".into()],
            vec!["*[!0-9]".into()]
        )
    );
    let problems = load(
        "discovery:\n  interfaces:\n    - eth0\n  exclude_interfaces:\n    - docker*\n    - veth[0-\n",
        &sources(),
    )
    .unwrap_err();
    assert_eq!(
        problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [
            "discovery.exclude_interfaces[1]: veth[0- is not a name or a pattern of names: a [ is not closed by a ]: close it, as eth[01], or write \\[ for the [ itself"
        ]
    );

    assert_eq!(config.zones.keys().collect::<Vec<_>>(), ["lan", "public"]);
    let lan = &config.zones["lan"];
    assert_eq!(
        (lan.debounce, lan.retry),
        (Duration::from_secs(2), Duration::from_secs(60))
    );
    assert_eq!(lan.settings.provider(), "technitium");
    assert_eq!(lan.settings.zone().unwrap().as_str(), "lan.example.com");
    let providers::Settings::Technitium(technitium) = &lan.settings else {
        panic!()
    };
    assert_eq!(technitium.token.expose(), "t0ken", "from the environment");

    let nas = &config.tasks["nas"];
    assert_eq!(nas.hosts.len(), 2);
    assert_eq!(
        nas.names["lan"]
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>(),
        ["nas", "*.nas"]
    );
    assert!(config.tasks["everything"].names["lan"][0].is_template());

    assert_eq!(config.web.unwrap().listeners, ["web"]);
    let listen: Vec<String> = config.listeners["web"]
        .listen
        .iter()
        .map(|entry| format!("{:?} {}", entry.at, entry.port))
        .collect();
    assert_eq!(listen, ["Every 8053", "Address(::1) 9000"]);
}

#[test]
fn a_secret_is_in_no_dump_of_the_configuration() {
    let dump = format!("{:?}", good());
    assert!(!dump.contains("t0ken") && !dump.contains("abc"), "{dump}");
    // A key's TSIG secret and the key of Home Assistant's device, whose bytes are no text.
    let text = r#"
listeners:
  home:
    listen: dns://192.168.1.2
  device:
    listen: esphome://192.168.1.0/24
resolvers:
  home:
    listeners:
      - home
    upstream: 1.1.1.1
    updates:
      keys:
        nas:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - names:
                zone: lan.example.com
homeassistant:
  listeners:
    - device
  key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert_eq!(
        config.homeassistant.as_ref().unwrap().key,
        Some([1; 32]),
        "it is read"
    );
    let dump = format!("{config:?} {config:#?}");
    for secret in [
        format!("{:?}", b"0123456789abcdef0123456789abcdef".to_vec()),
        format!("{:#?}", b"0123456789abcdef0123456789abcdef".to_vec()),
        format!("{:?}", [1u8; 32]),
        format!("{:#?}", [1u8; 32]),
        "48, 49, 50".to_string(),
    ] {
        assert!(!dump.contains(&secret), "{dump}");
    }
}

#[test]
fn an_empty_file_is_the_discovery_alone() {
    for text in ["", "# nothing\n", "tasks:\nzones:\n"] {
        let config = load(text, &sources()).unwrap();
        assert!(config.zones.is_empty() && config.tasks.is_empty() && config.web.is_none());
    }
}

#[test]
fn what_is_not_yaml_is_said_with_its_line() {
    let said = problems("zones:\n  lan:\n    provider: [technitium\n  x: 1\n");
    assert_eq!(said.len(), 1);
    assert!(
        said[0].starts_with("line ") && said[0].contains("the file is not YAML"),
        "{said:?}"
    );
    let twice =
        problems("zones:\n  lan:\n    provider: technitium\n  lan:\n    provider: cloudflare\n");
    assert!(
        twice[0].starts_with("line 4: the file is not YAML"),
        "{twice:?}"
    );
    assert_eq!(
        problems("- a\n- b\n"),
        ["the file is not a configuration: it has keys at its start, as zones: and tasks:"]
    );
}

#[test]
fn every_problem_is_said_at_once_each_at_its_key() {
    let said = problems(
        r#"
zone: {}
log:
  level: loud
discovery:
  lifetime: 5s
  interfaces: [eth0]
  exclude_interfaces: [eth0]
zones:
  a:
    provider: technitium
    url: http://192.168.1.2:5380
    token: ${MISSING}
    zone: lan
    adress: x
  b:
    provider: route66
  c:
    url: http://192.168.1.2
  d:
    provider: cloudflare
    token: t
    zone: example.com
    ttl: 10s
    retry: 0
  e:
    provider: cloudflare
    token: t
    zone: bad name
    debounce: soon
tasks:
  one:
    hosts: []
    names:
      nowhere:
        - nas
      d:
        - nas.example.org.
        - fine
  two:
    hosts:
      - mac: 00:11:22:33:44
    names:
      d: [x]
  four:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      d:
        - "{host}"
  three:
    hosts:
      - address:
          type: [public]
    name:
      d: [x]
  five:
    hosts:
      - address:
          seen:
            - reported:
                by: cisco
    names:
      d:
        - five
web:
  listeners:
    - nowhere
"#,
    );
    let expected = [
        "zones.a.token: the environment has no variable MISSING: set it where ipv6ddns is started, or write the value here",
        "zone: there is no such key: the keys of a configuration are log, discovery, plugins, sources, zones, listeners, resolvers, blocklists, certificates, tasks, web, homeassistant, alerts, state_dir",
        "log.level: \"loud\" is none of: debug, info, warn, error",
        "zones.a.adress: there is no such key here: the keys are url, token, zone, ttl, tls_fingerprint",
        "zones.d.retry: less than a second asks a provider that fails again and again without a pause: write a second at the least, as retry: 1m",
        "zones.e.zone: the character ' ' can't be in a DNS name: a name has letters, digits, hyphens and underscores, with dots between its parts",
        "zones.d.ttl: 10s is a TTL Cloudflare refuses: write a minute at the least, as ttl: 5m, or leave it out for Cloudflare's automatic one",
        "tasks.one.hosts: it is empty, and so is sources, so the task takes no address: write a filter, as - mac: 00:11:22:33:44:55, or a source of sources:",
        "tasks.one.names.nowhere: there is no zone nowhere: the zones are d",
        "tasks.one.names.d[0]: nas.example.org. is not of the zone example.com: write a name of the zone, as nas or nas.example.com",
        "tasks.two.hosts[0].mac: \"00:11:22:33:44\" is not a MAC address: write six pairs of hexadecimal digits, as 00:11:22:33:44:55, or a MAC and a mask, as 00:11:22:00:00:00/ff:ff:ff:00:00:00",
        "tasks.three.hosts[0].address.type[0]: \"public\" is no kind of address: write one of global, private, ula, cgnat, link_local, eui64, random, temporary, deprecated, with a ! before it for all but that kind",
        "web.listeners[0]: there is no listener nowhere: there are no listeners: write one under listeners:",
        "tasks.five.hosts[0].address.seen[0].reported.by: \"cisco\" is no plugin: write a type of plugin, one of linux, freebsd, mikrotik, unifi, for every plugin of it, or kernel for this machine's own",
        "discovery.lifetime: less than 30 seconds is too short a time to ask a host again in before it expires: write 30s at the least, as lifetime: 1h",
        "discovery.exclude_interfaces: eth0 is in interfaces too: write it in one of the two",
    ];
    // Each says the providers there are, whichever they are.
    let providers = providers::PROVIDERS.join(", ");
    let of_a_provider = [
        format!(
            "zones.b.provider: \"route66\" is no provider: write one of {providers}, or resolver"
        ),
        format!(
            "zones.c.provider: it is missing: write the zone's provider, one of {providers}, or resolver"
        ),
    ];
    for wanted in expected
        .iter()
        .copied()
        .chain(of_a_provider.iter().map(String::as_str))
    {
        assert!(
            said.iter().any(|problem| problem == wanted),
            "missing: {wanted}\nsaid: {said:#?}"
        );
    }
    // The name of a template that isn't one is said too, in the task's own words.
    assert!(
        said.iter().any(|p| p.starts_with("tasks.four.names.d[0]: ")
            && p.contains("write {hostname}, {mac} or {n}")),
        "{said:#?}"
    );
}

#[test]
fn a_plugin_is_read_by_its_type() {
    let text = r#"
plugins:
  router:
    type: linux
    address: 192.168.1.1
    username: root
    password: ${TECHNITIUM_TOKEN}
    host_key: SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8
    every: 30s
  firewall:
    type: freebsd
    address: fw.lan
    username: admin
    identity_file: /etc/ipv6ddns/id_ed25519
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert_eq!(
        config.plugins.keys().collect::<Vec<_>>(),
        ["router", "firewall"]
    );
    assert_eq!(config.plugins["router"].every, Duration::from_secs(30));
    assert_eq!(config.plugins["firewall"].every, Duration::from_secs(60));
    assert_eq!(config.plugins["firewall"].settings.kind(), "freebsd");
}

#[test]
fn what_is_wrong_in_a_plugin_is_said_at_its_key() {
    let text = r#"
plugins:
  a:
    address: 192.168.1.1
  b:
    type: cisco
  c:
    type: linux
    address: 192.168.1.1
    username: root
  d:
    type: linux
    address: 192.168.1.1
    username: root
    password: x
    host_key: aa:bb
    every: 1s
  e:
    type: linux
    address: 192.168.1.1
    username: root
    password: x
    port: 22
  kernel:
    type: linux
    address: 192.168.1.1
    username: root
    password: x
  mikrotik:
    type: linux
    address: 192.168.1.1
    username: root
    password: x
  linux:
    type: linux
    address: 192.168.1.1
    username: root
    password: x
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "plugins.a.type: it is missing: write the plugin's type, one of linux, freebsd, mikrotik, unifi",
            "plugins.b.type: \"cisco\" is no type of plugin: write one of linux, freebsd, mikrotik, unifi",
            "plugins.c.password: it is missing, and so is identity_file: write one of the two, or both",
            "plugins.d.host_key: \"aa:bb\" is not the fingerprint of a key: write it as ssh-keygen -lf prints it, as SHA256:...",
            "plugins.e.port: there is no such key here: the keys are address, username, password, identity_file, host_key, own_addresses",
            "plugins.kernel: kernel is the name, in reported.by, of this machine's own neighbors: name the plugin otherwise, as router",
            "plugins.mikrotik: mikrotik is the name, in reported.by, of every plugin of type mikrotik: name the plugin otherwise, as router",
        ]
    );
}

#[test]
fn a_plugin_reads_its_routers_own_addresses_with_virtual_macs_of_its_own() {
    let text = r#"
plugins:
  router:
    type: mikrotik
    address: 192.168.1.1
    username: api
    password: x
    own_addresses:
      enabled: true
      virtual_macs:
        wireguard1: 02:00:00:00:00:01
  nixos:
    type: linux
    address: 192.168.1.2
    username: root
    password: x
    own_addresses:
      enabled: true
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert_eq!(
        config.plugins["router"].settings.virtual_macs(),
        [discovery::Mac::new([2, 0, 0, 0, 0, 1])]
    );
    let text = r#"
plugins:
  a:
    type: mikrotik
    address: 192.168.1.1
    username: api
    password: x
    own_addresses:
      enabled: true
      virtual_macs:
        wireguard1: 02:00:00:00:00:01
  b:
    type: linux
    address: 192.168.1.2
    username: root
    password: x
    own_addresses:
      enabled: true
      virtual_macs:
        wg0: 02:00:00:00:00:01
  c:
    type: linux
    address: 192.168.1.3
    username: root
    password: x
    own_addresses:
      virtual_macs:
        wg0: 02:00:00:00:00:03
  d:
    type: freebsd
    address: 192.168.1.4
    username: root
    password: x
    own_addresses:
      enabled: true
      virtual_macs:
        wg0: 00:11:22:33:44:55
  e:
    type: unifi
    url: https://unifi.lan
    username: admin
    password: x
    own_addresses:
      enabled: true
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "plugins.b.own_addresses.virtual_macs: 02:00:00:00:00:01 is a virtual MAC of plugin a too: the addresses of two routers would be one host's. Give each its own",
            "plugins.c.own_addresses.enabled: it is missing",
            "plugins.d.own_addresses.virtual_macs.wg0: 00:11:22:33:44:55 is a MAC a maker gives, which a device may have: write a locally administered one, whose first byte has the bit 0x02, as 02:00:00:00:00:01",
            "plugins.e.own_addresses: a plugin of type unifi can't read its router's own addresses: it reads a controller, not its gateway. Those of type linux, freebsd, mikrotik can",
        ]
    );
}

#[test]
fn a_filter_names_a_reporter_by_its_plugin_s_name_or_type() {
    let text = r#"
plugins:
  router:
    type: linux
    address: 192.168.1.1
    username: root
    password: x
  ap:
    type: linux
    address: 192.168.1.2
    username: root
    password: x
  firewall:
    type: freebsd
    address: 192.168.1.3
    username: root
    password: x
  broken:
    type: linux
zones:
  lan:
    provider: cloudflare
    token: t
    zone: example.com
tasks:
  nas:
    hosts:
      - address:
          seen:
            - reported:
                by: router
            - reported:
                by: kernel
            - reported:
                by: freebsd
      - address:
          seen:
            - reported:
                by:
                  - ap
                  - linux
                  - broken
                  - unifi
                  - nowhere
          not_seen:
            - reported:
                by: switch
                from: leases
    names:
      lan:
        - nas
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    // A plugin's name, a type of plugin, configured or not, and kernel are each a reporter. The
    // plugin whose settings are wrong is said once, at its own key.
    let choices = "write a plugin's name, one of router, ap, firewall, broken; a type of plugin, one of linux, freebsd, mikrotik, unifi, for every plugin of it; or kernel for this machine's own";
    assert_eq!(
        problems,
        [
            "plugins.broken.address: it is missing".to_string(),
            format!(
                "tasks.nas.hosts[1].address.seen[0].reported.by[4]: \"nowhere\" is no plugin: {choices}"
            ),
            format!(
                "tasks.nas.hosts[1].address.not_seen[0].reported.by: \"switch\" is no plugin: {choices}"
            ),
        ]
    );
}

#[test]
fn a_source_is_read_by_its_type_and_a_task_names_it() {
    let text = r#"
sources:
  wan:
    type: dns
  both:
    type: http
    family:
      - 4
      - 6
    every: 1m
  fixed:
    type: static
    addresses:
      - 203.0.113.5
  router:
    type: push
    password: ${TECHNITIUM_TOKEN}
    lifetime: 30d
zones:
  public:
    provider: cloudflare
    token: abc
    zone: example.com
tasks:
  web:
    hosts:
      - address:
          prefix:
            source: router
    sources:
      - wan
      - fixed
    names:
      public:
        - www
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let kinds: Vec<&str> = config.sources.values().map(|s| s.settings.kind()).collect();
    assert_eq!(kinds, ["dns", "http", "static", "push"]);
    let times = |name: &str| {
        let settings = &config.sources[name].settings;
        settings.every().as_secs()
    };
    assert_eq!(times("wan"), 300);
    assert_eq!(times("both"), 60);
    assert_eq!(config.tasks["web"].sources, ["wan", "fixed"]);
    assert_eq!(
        config.tasks["web"].hosts[0]
            .address
            .prefix
            .as_ref()
            .and_then(|prefix| prefix.source.as_deref()),
        Some("router")
    );
}

#[test]
fn what_is_wrong_in_a_source_is_said_at_its_key() {
    let text = r#"
sources:
  a:
    family:
      - 4
  b:
    type: ping
  "g,h":
    type: push
    password: x
  i:
    type: push
  c:
    type: http
    addresses:
      - 203.0.113.5
  d:
    type: dns
    family:
      - 5
  e:
    type: static
    addresses:
      - home
  f:
    type: dns
    every: 10m
    lifetime: 1h
  j:
    type: dns
  k:
    type: command
    command: ./wan.sh
zones:
  public:
    provider: cloudflare
    token: abc
    zone: example.com
tasks:
  none:
    names:
      public:
        - www
  other:
    sources:
      - wan
    names:
      public:
        - www
  rule:
    hosts:
      - address:
          prefix:
            source: j
      - address:
          prefix:
            source: lan
            plugin: router
    names:
      public:
        - www
  old:
    hosts:
      - address:
          prefix_source: i
    names:
      public:
        - www
  empty:
    hosts:
      - address:
          prefix: {}
    names:
      public:
        - www
  template:
    hosts:
      - mac: 00:11:22:33:44:55
    sources:
      - f
    names:
      public:
        - "{hostname}"
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "sources.a.type: it is missing: write the source's type, one of static, http, dns, push, homeassistant",
            "sources.b.type: \"ping\" is no type of source: write one of static, http, dns, push, homeassistant",
            "sources.g,h: the name of a push source is the hostname its router sends: it has no comma, no slash, no backslash and no space around it",
            "sources.c.addresses: there is no such key here: the keys are family, urls, every, remember",
            "sources.d.family: 5 is no family of addresses: write 4 or 6",
            "sources.e.addresses: \"home\" is not an address: write it as 203.0.113.5 or 2001:db8::1",
            "sources.f.lifetime: there is no such key here: the keys are family, every, remember",
            "sources.k.type: command sources are gone: ipv6ddns runs no program. Make the source type: push, and send what the script prints to its /push/<source>, from cron or a timer, as docs/migration.md says under \"Upgrading to 0.35\"",
            "sources.i.password: it is missing, and no key's permission of addresses names the source: write the password its router sends, or such a permission",
            "tasks.none.hosts: it is empty, and so is sources, so the task takes no address: write a filter, as - mac: 00:11:22:33:44:55, or a source of sources:",
            "tasks.other.sources[0]: there is no source wan: the sources are a, b, g,h, i, c, d, e, f, j, k",
            "tasks.rule.hosts[0].address.prefix.source: the source j is of type dns, which has no prefix: only a push source has one, sent by its router",
            "tasks.rule.hosts[1].address.prefix.plugin: there is no plugin router: there are no plugins: write one under plugins:",
            "tasks.rule.hosts[1].address.prefix.source: there is no source lan: write the name of a push source of sources:",
            "tasks.old.hosts[0].address.prefix_source: prefix_source is now source under prefix: write prefix: and, under it, source: with the source's name. No address is in it until the router sends its prefix, and no IPv4 address",
            "tasks.empty.hosts[0].address.prefix: a prefix has nothing in it: write a network, as 2001:db8::/32, or address, source or plugin",
            "tasks.template.sources: the task's names are all templates, which a host fills in, and a source has no host: so its addresses would go to no name. Write a name as it is, as - www",
        ]
    );
}

#[test]
fn a_resolver_is_read_with_its_listeners_and_its_zones() {
    let text = r#"
listeners:
  lan:
    listen:
      - dns://192.168.1.0/24
      - http://8053
    allow:
      - 192.168.1.0/24
      - fd00::1
resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - dns.example.net
      - 192.168.1.1
    bootstrap: 9.9.9.9
    records:
      - www.example.com. CNAME nas.lan.example.com.
    private_reverse: forward
zones:
  home:
    provider: resolver
    zone: lan.example.com
    ttl: 5m
    records:
      - printer A 192.168.1.20
      - files CNAME nas
  public:
    provider: cloudflare
    token: abc
    zone: example.com
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      home:
        - nas
      public:
        - nas
web:
  listeners:
    - lan
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let resolver = &config.resolvers["lan"];
    assert_eq!(resolver.upstream.len(), 2);
    assert_eq!(resolver.bootstrap, ["9.9.9.9:53".parse().unwrap()]);
    assert_eq!((resolver.cache.size, resolver.records.len()), (10000, 1));
    assert_eq!(resolver.private_reverse, resolver::PrivateReverse::Forward);
    let allow = &config.listeners["lan"].allow;
    assert_eq!(allow.dns.as_ref().unwrap().networks.len(), 2);
    assert!(!allow.apart);
    assert_eq!((&allow.web, &allow.homeassistant), (&allow.dns, &allow.dns));
    let home = &config.local_zones["home"];
    assert_eq!(
        (home.zone.as_str(), home.ttl, home.records.len()),
        ("lan.example.com", Duration::from_secs(300), 2)
    );
    assert_eq!(home.resolvers, ["lan"], "every resolver, without resolvers");
    assert_eq!(config.zones.keys().collect::<Vec<_>>(), ["public"]);
}

#[test]
fn what_is_wrong_in_a_resolver_is_said_at_its_key() {
    let text = r#"
listeners:
  a:
    listen:
      - 192.168.1.2
      - tls://192.168.1.2
    allow: []
  unused:
    listen:
      - dns://5353
  b:
    listen:
      - http://8053
  c:
    listen:
      - dns://192.168.1.3
resolvers:
  one:
    listeners:
      - b
      - nowhere
    upstream:
      - dns.example.net
      - tls://1.1.1.1
    records:
      - www.example.com CNAME nas.lan.example.com.
  two: {}
  three:
    listeners:
      - c
    upstream: 192.168.1.1
    bootstrap: 9.9.9.9
    records:
      - tv.lan.example.com. A 192.168.1.30
  four:
    listeners:
      - c
    upstream: 192.168.1.1
zones:
  home:
    provider: resolver
    zone: lan.example.com
    debounce: 1s
    resolvers:
      - three
      - five
    records:
      - printer.example.com. A 192.168.1.20
  again:
    provider: resolver
    zone: lan.example.com
    resolvers:
      - three
    records:
      - nas TXT x
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      again:
        - nas
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    let expected = [
        "listeners.a.listen[0]: \"192.168.1.2\" has no scheme: write it as dns://, tls://, quic://, https:// or http://, as dns://192.168.1.2",
        "listeners.a.allow: it is empty: write the clients, as - 192.168.1.0/24, or leave allow out for the default",
        "resolvers.one.listeners[1]: there is no listener nowhere: the listeners are a, unused, b, c",
        "resolvers.one.upstream: \"dns.example.net\" is a host name, and there is no bootstrap to look it up: write bootstrap, the servers asked for that alone, as bootstrap: 9.9.9.9. The system's resolver is not asked, as it may be this one",
        "resolvers.one.records: \"www.example.com CNAME nas.lan.example.com.\": the name www.example.com must be in full, with a dot at its end, as www.example.com.: these records are of no zone",
        "resolvers.two.listeners: it is missing: write the listeners where the resolver answers, each one of listeners:, whose entries are as dns://192.168.1.2",
        "resolvers.two.upstream: it is missing: write one or more servers to ask about the names that are not the resolver's own, as - 192.168.1.1 or - 1.1.1.1:53. Without them it answers no other name",
        "resolvers.three.bootstrap: it only looks up the upstream servers given by host name, and every one here is an address: leave it out",
        "resolvers.four.listeners: the listener c is the resolver three's already: a listener has one resolver, so give this one a listener of its own",
        "zones.home.debounce: a zone of a resolver has none: a change is answered at once, and nothing can fail. Leave it out",
        "zones.home.resolvers[1]: there is no resolver five: the resolvers are one, two, three, four",
        "zones.home.records: \"printer.example.com. A 192.168.1.20\": printer.example.com. is not of the zone lan.example.com.: a zone's records are of its names, relative to it or in full within it",
        "resolvers.three.records: tv.lan.example.com. is of the zone lan.example.com, of zones.home: write it in that zone's records",
        "zones.again: it is the zone lan.example.com of the resolver three, as zones.home is: a zone of a resolver is written once",
        "listeners.a: no server uses it: name it in a resolver's listeners, in web.listeners or in homeassistant.listeners, or leave it out",
        "listeners.unused: no server uses it: name it in a resolver's listeners, in web.listeners or in homeassistant.listeners, or leave it out",
        "listeners.b.listen[0]: http://8053 is HTTP, which only the web server serves, and it doesn't use b: name it in web.listeners, or leave the entry out",
        "listeners.b.listen: a resolver uses the listener, and it has no entry of DNS: write one, as - dns://192.168.1.2",
        "zones.again.records: nas.lan.example.com is a name of the task nas, which gives its addresses: records are of other names",
    ];
    assert_eq!(problems, expected, "{problems:#?}");
}

#[test]
fn cnames_in_a_loop_are_said_once() {
    let text = r#"
listeners:
  lan:
    listen: dns://192.168.1.2
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
    records:
      - www.example.com. CNAME b.home.arpa.
zones:
  home:
    provider: resolver
    zone: home.arpa
    records:
      - a CNAME b
      - b CNAME C
      - c CNAME a
      - fine CNAME printer
      - printer A 192.168.1.20
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "resolvers.lan: the CNAMEs a.home.arpa. -> b.home.arpa. -> c.home.arpa. -> a.home.arpa. are a loop: a name of it has no answer"
        ]
    );
}

#[test]
fn a_resolver_forwards_domains_and_blocks_lists() {
    let text = r#"
listeners:
  lan:
    listen: dns://192.168.1.2
blocklists:
  pro:
    url: https://lists.example/pro.txt
  tif:
    url: https://lists.example/tif.txt
    every: 12h
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
    bootstrap: 9.9.9.9
    forward:
      - domain: Lan.example.com
        upstream: maas.example.net
      - domain: 3.2.10.in-addr.arpa
        upstream:
          - 10.2.3.204
          - 10.2.3.205:5353
    block:
      lists:
        - pro
        - tif
      allow:
        - school.example.com
      answer: "null"
      ttl: 5m
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let resolver = &config.resolvers["lan"];
    let domains: Vec<String> = resolver
        .forward
        .iter()
        .map(|f| format!("{} {}", f.domain, f.upstream.len()))
        .collect();
    assert_eq!(domains, ["lan.example.com. 1", "3.2.10.in-addr.arpa. 2"]);
    let block = resolver.block.as_ref().unwrap();
    assert_eq!(
        (block.lists.len(), block.allow.len(), block.ttl),
        (2, 1, Duration::from_secs(300))
    );
    assert_eq!(block.answer, resolver::BlockedAnswer::Null);
    assert_eq!(config.blocklists["pro"].every, Duration::from_secs(86400));
    assert_eq!(config.blocklists["tif"].every, Duration::from_secs(43200));

    let wrong = r#"
listeners:
  lan:
    listen: dns://192.168.1.2
blocklists:
  pro:
    url: ftp://lists.example/pro.txt
    every: 10m
  unused:
    url: https://lists.example/unused.txt
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
    forward:
      - domain: dns://lan.example.com
        upstream: 10.2.3.204
      - domain: lan.example.com
      - domain: lan.example.com.
        upstream: maas.example.net
    block:
      lists:
        - pr
      allow:
        - school example
      ttl: 2d
  other:
    listeners:
      - lan
    upstream: 192.168.1.1
    block: {}
"#;
    let problems: Vec<String> = load(wrong, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    let expected = [
        "blocklists.pro.url: \"ftp://lists.example/pro.txt\" is not a URL of http:// or https://: write it as https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
        "blocklists.pro.every: less than an hour is more often than a list's server takes, and lists change daily: write an hour at the least, as every: 24h",
        "resolvers.lan.forward[0].domain: \"dns://lan.example.com\" is not a domain: write the name alone, as lan.example.com or 3.2.10.in-addr.arpa, with no scheme, port, path or wildcard",
        "resolvers.lan.forward[1].upstream: it is missing: write one or more servers to ask about the names of lan.example.com, as - 10.2.3.204. Without them, leave the domain out: its names are asked of the resolver's upstream",
        "resolvers.lan.forward[2].domain: lan.example.com. is forwarded already, by resolvers.lan.forward[0]: write each domain once, with all of its servers in its upstream",
        "resolvers.lan.block.lists[0]: there is no blocklist pr: the blocklists are pro, unused",
        "resolvers.lan.block.allow[0]: \"school example\" is not a name, as school.example.com, which is answered with every name below it. A name of other letters is written in punycode, as xn--bcher-kva.example",
        "resolvers.lan.block.ttl: the TTL of a blocked answer is from a second to a day: write it as ttl: 1m",
        "resolvers.other.block.lists: it is missing: write the blocklists whose names the resolver answers as blocked, each one of blocklists:",
        "resolvers.other.listeners: the listener lan is the resolver lan's already: a listener has one resolver, so give this one a listener of its own",
        "blocklists.pro: no resolver uses it: name it in a resolver's block.lists, or leave it out",
        "blocklists.unused: no resolver uses it: name it in a resolver's block.lists, or leave it out",
    ];
    assert_eq!(problems, expected, "{problems:#?}");
}

#[test]
fn the_encrypted_entries_show_a_certificate_of_files() {
    let text = r#"
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - tls://192.168.1.2
      - https://192.168.1.2
      - quic://192.168.1.2
    tls: home
    server_name: dns.lan.example.com
resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - https://dns.quad9.net/dns-query
      - tls://1.1.1.1
    bootstrap: 9.9.9.9
certificates:
  home:
    certificate: tls/fullchain.pem
    key: /etc/ssl/privkey.pem
web:
  listeners:
    - lan
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let home = &config.certificates["home"];
    assert!(
        home.certificate.ends_with("tls/fullchain.pem")
            && home.key == absolute("/etc/ssl/privkey.pem")
    );
    let listener = &config.listeners["lan"];
    assert_eq!(listener.tls.as_deref(), Some("home"));
    assert_eq!(
        listener.server_name.as_ref().map(|name| name.as_str()),
        Some("dns.lan.example.com")
    );
    let ports: Vec<u16> = listener.listen.iter().map(|entry| entry.port).collect();
    assert_eq!(ports, [53, 853, 443, 853]);
    let transports: Vec<String> = config.resolvers["lan"]
        .upstream
        .iter()
        .map(|u| format!("{:?}", u.transport))
        .collect();
    assert_eq!(transports, ["Https(\"/dns-query\")", "Tls"]);

    let wrong = r#"
listeners:
  a:
    listen:
      - tls://192.168.1.2
  b:
    listen:
      - dns://192.168.1.3
    tls: home
    server_name: dns.example.com
  c:
    listen:
      - https://192.168.1.4
    tls: hom
  d:
    listen:
      - quic://192.168.1.5
    tls: home
    server_name: dns.example.com
  e:
    listen:
      - tls://192.168.1.6
    tls: home
    server_name: dns.example.com
resolvers:
  one:
    listeners:
      - a
    upstream: 192.168.1.1
  two:
    listeners:
      - b
    upstream: 192.168.1.1
  three:
    listeners:
      - e
    upstream: 192.168.1.1
certificates:
  home:
    certificate: fullchain.pem
    key: privkey.pem
  again:
    certificate: other.pem
    key: privkey.pem
  none: {}
  one:
    certificate: one.pem
    key: one.pem
  later:
    acme:
      names:
        - dns
  spare:
    certificate: spare.pem
    key: spare.key
web:
  listeners:
    - c
    - d
"#;
    let problems: Vec<String> = load(wrong, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    let expected = [
        "certificates.again: it has a file of certificates.home: two certificates can't share a file, so name the one certificate in both listeners",
        "certificates.none: it has no files: write certificate, the file of the certificate with its chain, and key, that of its private key, as certificate: fullchain.pem and key: privkey.pem, or acme, for ipv6ddns to get one",
        "certificates.one: its certificate and its key are one file: write the two files",
        "certificates.later.acme.zone: it is missing",
        "listeners.a.tls: it is missing: an entry of listen is encrypted, tls://, quic:// or https://, and its clients must be shown a certificate: write the name of one of certificates:, as tls: home",
        "listeners.b.tls: it is of the encrypted entries of listen, and there is none: write one, as - https://192.168.1.2, or leave tls out",
        "listeners.b.server_name: it is the name the clients of the encrypted entries ask, and there is none: leave it out",
        "listeners.c.tls: there is no certificate hom: the certificates are home, again, none, one, later, spare",
        "listeners.d.listen[0]: quic://192.168.1.5 is DNS, which only a resolver serves, and none uses d: name it in a resolver's listeners, or leave the entry out",
        "listeners.d.listen: the web server uses the listener, and it has no entry of HTTP: write one, as - http://8053",
        "certificates.spare: no listener shows it: name it in a listener's tls, or leave it out",
        "listeners.d.server_name: dns.example.com is the listener b's already: each listener has a name of its own",
        "listeners.e.server_name: dns.example.com is the listener b's already: each listener has a name of its own",
    ];
    assert_eq!(problems, expected, "{problems:#?}");
}

/// The names a key keeps of a zone are in one file of the key's name and the zone: a key of
/// that name in another resolver, with the names of that zone, would rewrite it with its own.
#[test]
fn a_key_s_names_of_a_zone_are_of_one_resolver() {
    let text = r#"
listeners:
  home:
    listen: dns://192.168.1.2
  guest:
    listen: dns://192.168.2.2
resolvers:
  home:
    listeners:
      - home
    upstream: 1.1.1.1
    updates:
      keys:
        kea:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - names:
                zone: lan.example.com
            - names:
                zone: LAN.example.com.
  guest:
    listeners:
      - guest
    upstream: 1.1.1.1
    updates:
      keys:
        kea:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - names:
                zone: Lan.Example.com
"#;
    assert_eq!(
        problems(text),
        [
            "resolvers.guest.updates.keys.kea.permissions[0].names.zone: the key kea of the resolver home keeps the names of lan.example.com already: give this key another name"
        ]
    );
}

#[test]
fn a_key_of_updates_may_change_what_its_permissions_say() {
    let text = r#"
sources:
  vps:
    type: push
listeners:
  home:
    listen: dns://192.168.1.2
resolvers:
  home:
    listeners:
      - home
    upstream: 1.1.1.1
    updates:
      allow:
        - 192.168.1.0/24
      keys:
        nas:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - challenges:
                zone: public
                names:
                  - nas.lan
        vps:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          allow: 198.51.100.0/24
          permissions:
            - addresses:
                source: vps
                zone: example.com
            - names:
                zone: lan.example.com
zones:
  public:
    provider: cloudflare
    token: abc
    zone: example.com
tasks:
  vps:
    sources:
      - vps
    names:
      public:
        - vps
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let updates = &config.resolvers["home"].updates;
    assert_eq!(updates.keys.keys().collect::<Vec<_>>(), ["nas", "vps"]);
    assert_eq!(
        updates.keys["nas"].secret,
        b"0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        (
            updates.allow.as_ref().unwrap().networks.len(),
            updates.keys["vps"].allow.as_ref().unwrap().networks.len()
        ),
        (1, 1)
    );
    assert_eq!(updates.keys["vps"].permissions.len(), 2);

    let wrong = r#"
sources:
  vps:
    type: push
    password: x
  wan:
    type: dns
listeners:
  home:
    listen: dns://192.168.1.2
resolvers:
  home:
    listeners:
      - home
    upstream: 1.1.1.1
    updates:
      keys:
        "a key":
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
        short:
          secret: c2hvcnQ=
        text:
          secret: not base64!
        none:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
        one:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - challenges:
                zone: nowhere
                names:
                  - nas
            - challenges:
                zone: duck
                names:
                  - nas
            - challenges:
                zone: public
                names:
                  - nas.example.org.
                  - nas
            - addresses:
                source: wan
                zone: example.com
        two:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - challenges:
                zone: public
                names:
                  - NAS
zones:
  public:
    provider: cloudflare
    token: abc
    zone: example.com
  duck:
    provider: gravity
    url: http://192.168.1.2:8008
    token: abc
    zone: lan
"#;
    let problems: Vec<String> = load(wrong, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    let expected = [
        "resolvers.home.updates.keys.a key: the name of a key is the name its client signs with, a name of DNS: write it with letters, digits, hyphens and dots, as nas",
        "resolvers.home.updates.keys.short.secret: it is shorter than 16 bytes, which is no secret: write the one tsig-keygen -a hmac-sha256 makes",
        "resolvers.home.updates.keys.text.secret: it is not base64: write the secret as tsig-keygen -a hmac-sha256 prints it, after secret",
        "resolvers.home.updates.keys.none.permissions: it is empty, so the key may change nothing: write what it may, as - challenges:, - addresses: or - names:",
        "resolvers.home.updates.keys.one.permissions[0].challenges.zone: there is no zone nowhere of a provider: the zones are public, duck",
        "resolvers.home.updates.keys.one.permissions[1].challenges.zone: the provider of the zone duck writes no TXT records, which a challenge is: write a zone of a provider that does",
        "resolvers.home.updates.keys.one.permissions[2].challenges.names[0]: nas.example.org. is not of the zone example.com: write a name of the zone, as nas or nas.example.com",
        "resolvers.home.updates.keys.one.permissions[3].addresses.source: there is no push source wan: the push sources are vps",
        "resolvers.home.updates.keys.two.permissions[0]: _acme-challenge.nas.example.com is what resolvers.home.updates.keys.one.permissions[2] may change already: a name is changed by one key alone",
    ];
    assert_eq!(problems, expected, "{problems:#?}");
}

#[test]
fn two_keys_whose_names_differ_in_case_alone_are_one() {
    let text = r#"
listeners:
  home:
    listen: dns://192.168.1.2
resolvers:
  home:
    listeners:
      - home
    upstream: 1.1.1.1
    updates:
      keys:
        nas:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - names:
                zone: lan.example.com
        NAS:
          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
          permissions:
            - names:
                zone: lan2.example.com
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "resolvers.home.updates.keys.NAS: it is the key nas already, as the name of a key has no case: write each key once"
        ],
        "{problems:#?}"
    );
}

#[test]
fn a_certificate_is_got_by_acme_for_names_of_a_zone_that_writes_text() {
    let text = r#"
state_dir: /var/lib/ipv6ddns
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - tls://192.168.1.2
    tls: home
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
certificates:
  home:
    acme:
      names:
        - dns.lan
        - "*.lan"
      zone: public
      email: me@example.com
zones:
  public:
    provider: cloudflare
    token: abc
    zone: example.com
"#;
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let home = &config.certificates["home"];
    assert_eq!(
        home.certificate,
        absolute("/var/lib/ipv6ddns").join("tls/home/fullchain.pem")
    );
    assert_eq!(
        home.key,
        absolute("/var/lib/ipv6ddns").join("tls/home/privkey.pem")
    );
    let acme = home.acme.as_ref().unwrap();
    assert_eq!(
        (
            acme.names.len(),
            acme.zone.as_str(),
            acme.directory.as_str()
        ),
        (
            2,
            "public",
            "https://acme-v02.api.letsencrypt.org/directory"
        )
    );

    let wrong =
        text.replace(
            "      zone: public\n",
            "      zone: lan\n      directory: http://ca.lan/dir\n",
        )
        .replace(
            "      names:\n        - dns.lan\n        - \"*.lan\"\n",
            "      names: []\n",
        ) + r#"  lan:
    provider: gravity
    url: http://192.168.1.2:8008
    token: abc
    zone: lan
"#;
    let problems: Vec<String> = load(&wrong, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "certificates.home.acme.names: it is empty: write the names the certificate is for, relative to the zone, as - dns.lan",
            "certificates.home.acme.directory: \"http://ca.lan/dir\" is not the URL of an authority's directory, of https://: write it as https://acme-staging-v02.api.letsencrypt.org/directory, or leave it out for Let's Encrypt",
            "certificates.home.acme.zone: the provider of the zone lan writes no TXT records, which a challenge is: write a zone of a provider that does",
        ]
    );

    // A key may not change the challenge of a certificate of ipv6ddns's own.
    let both = text.replace(
        "    upstream: 192.168.1.1\n",
        "    upstream: 192.168.1.1\n    updates:\n      keys:\n        nas:\n          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n          permissions:\n            - challenges:\n                zone: public\n                names:\n                  - lan\n",
    );
    let problems: Vec<String> = load(&both, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        problems,
        [
            "resolvers.lan.updates.keys.nas.permissions[0]: _acme-challenge.lan.example.com is what certificates.home.acme may change already: a name is changed by one key alone"
        ]
    );
}

#[test]
fn the_discovery_is_kept_in_the_state_folder_when_it_is_asked() {
    let kept = load(
        "discovery:\n  remember: true\nstate_dir: /var/lib/ipv6ddns\n",
        &sources(),
    )
    .unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert_eq!(
        kept.discovery.remember,
        Some(absolute("/var/lib/ipv6ddns").join("discovery.json"))
    );
    let beside = load("discovery:\n  remember: true\n", &sources())
        .unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert_eq!(
        beside.discovery.remember,
        Some(sources().folder.join("state").join("discovery.json"))
    );
    assert_eq!(
        good().discovery.remember,
        None,
        "nothing is written unless asked"
    );
}

#[test]
fn a_zone_removes_orphans_when_it_is_asked_and_a_resolver_s_never() {
    let config = good();
    assert!(
        config.zones.values().all(|zone| !zone.remove_orphans),
        "off by default"
    );
    let text = "zones:\n  home:\n    provider: cloudflare\n    zone: example.com\n    token: t\n    remove_orphans: true\n";
    let config = load(text, &sources()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    assert!(config.zones["home"].remove_orphans);

    let text = "zones:\n  home:\n    provider: resolver\n    zone: lan.example.com\n    remove_orphans: true\nresolvers:\n  lan:\n    listeners: [lan]\n    upstream: 192.168.1.1\nlisteners:\n  lan:\n    listen: dns://127.0.0.1:5300\n";
    assert!(
        problems(text)
            .iter()
            .any(|p| p.starts_with("zones.home.remove_orphans: a zone of a resolver has none")),
        "{:?}",
        problems(text)
    );
}

#[test]
fn solicitation_asks_for_the_stable_addresses_the_filters_name() {
    let text = "discovery:\n  solicit:\n    ipv6: true\nzones:\n  home:\n    provider: resolver\n    zone: lan.example.com\nresolvers:\n  lan:\n    listeners: [lan]\n    upstream: 192.168.1.1\nlisteners:\n  lan:\n    listen: dns://127.0.0.1:5300\ntasks:\n  nas:\n    hosts:\n      - mac: [00:11:22:33:44:55, 00:11:22:00:00:00/ff:ff:ff:00:00:00]\n        address:\n          type: [eui64]\n      - mac: 00:11:22:33:44:66\n    names:\n      home: [nas]\n";
    let config = load(text, &sources()).unwrap();
    let asked: Vec<String> = config
        .discovery
        .solicit
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        asked,
        ["00:11:22:33:44:55"],
        "a MAC named one by one, of a filter that asks for eui64: not one of a mask, nor of another filter"
    );
    let without = text.replace("          type: [eui64]\n", "          type: [global]\n");
    assert!(
        problems(&without)
            .iter()
            .any(|p| p.starts_with("discovery.solicit.ipv6: no filter asks for a stable address")),
        "{:?}",
        problems(&without)
    );
    assert!(
        load(
            &text.replace("    ipv6: true\n", "    ipv6: false\n"),
            &sources()
        )
        .unwrap()
        .discovery
        .solicit
        .is_empty()
    );
}

#[test]
fn the_root_is_forwarded_by_no_one_and_a_block_answers_as_written() {
    let text = r#"
listeners:
  lan:
    listen: dns://192.168.1.2
blocklists:
  pro:
    url: https://lists.example/pro.txt
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
    forward:
      - domain: "."
        upstream: 10.2.3.204
    block:
      lists:
        - pro
      answer: refused
"#;
    let problems = |text: &str| -> Vec<String> {
        load(text, &sources())
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let refused = problems(text);
    assert_eq!(
        refused[0],
        "resolvers.lan.block.answer: \"refused\" is none of: nxdomain, null"
    );
    let root = problems(&text.replace("      answer: refused\n", ""));
    assert_eq!(root.len(), 1, "{root:#?}");
    assert!(
        root[0].starts_with("resolvers.lan.forward[0].domain: \".\" is not a domain"),
        "{root:#?}"
    );
}

#[test]
fn a_cname_to_itself_or_across_zones_or_beside_data_is_wrong() {
    let text = r#"
listeners:
  lan:
    listen: dns://192.168.1.2
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
    records:
      - x.example.com. CNAME a.one.arpa.
zones:
  one:
    provider: resolver
    zone: one.arpa
    records:
      - self CNAME SELF
      - a CNAME b.two.arpa.
  two:
    provider: resolver
    zone: two.arpa
    records:
      - b CNAME x.example.com.
"#;
    let problems: Vec<String> = load(text, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(problems.len(), 2, "{problems:#?}");
    assert!(
        problems
            .iter()
            .any(|p| p.contains("self.one.arpa. -> self.one.arpa.")),
        "{problems:#?}"
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("a.one.arpa. -> b.two.arpa.")),
        "{problems:#?}"
    );

    let beside = r#"
listeners:
  lan:
    listen: dns://192.168.1.2
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
    records:
      - www.example.com. CNAME nas.example.com.
      - www.example.com. A 192.0.2.1
"#;
    let problems: Vec<String> = load(beside, &sources())
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        problems
            .iter()
            .any(|p| p.contains("has a CNAME and other records")),
        "{problems:#?}"
    );
}

/// Whether a problem is said at `key`, of the configuration written in `text`.
fn said_at(text: &str, key: &str) -> bool {
    let said = problems(text);
    let found = said.iter().any(|p| p.starts_with(&format!("{key}: ")));
    assert!(found, "nothing at {key}: {said:#?}");
    found
}

/// A resolver of the listener lan, which asks 192.168.1.1, and then `more` of its keys.
fn resolver(more: &str) -> String {
    format!(
        "listeners:\n  lan:\n    listen: dns://192.168.1.2\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstream: 192.168.1.1\n{more}"
    )
}

fn loads(text: &str) -> Config {
    load(text, &sources()).unwrap_or_else(|problems| panic!("{text}\n{problems:#?}"))
}

#[test]
fn a_device_of_home_assistant_has_its_key_one_way() {
    let device = "listeners:\n  device:\n    listen: esphome://192.168.1.0/24\nhomeassistant:\n  listeners:\n    - device\n";
    let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let config = loads(&format!("{device}  key: {key}\n"));
    let home = config.homeassistant.unwrap();
    assert_eq!(
        (
            home.name.as_str(),
            home.friendly_name.as_str(),
            home.announce
        ),
        ("ipv6ddns", "ipv6ddns", true)
    );
    assert_eq!(home.key, Some([1; 32]));
    let provisioned = loads(&format!("{device}  key_provisioning: true\n"));
    assert_eq!(provisioned.homeassistant.unwrap().key, None);

    // Read from a file, with the end of its line.
    let name = format!("ipv6ddns-homeassistant-key-{}", std::process::id());
    let file = std::env::temp_dir().join(&name);
    std::fs::write(&file, format!("{key}\n")).unwrap();
    let from_file = load(&format!("{device}  key: ${{file:{name}}}\n"), &sources());
    let _ = std::fs::remove_file(&file);
    assert_eq!(from_file.unwrap().homeassistant.unwrap().key, Some([1; 32]));

    for (more, key) in [
        (
            format!("  key: {key}\n  key_provisioning: true\n"),
            "homeassistant.key",
        ),
        (String::new(), "homeassistant.key"),
        ("  key: c2hvcnQ=\n".to_string(), "homeassistant.key"),
        (
            "  key_provisioning: true\n  name: IPv6DDNS\n".to_string(),
            "homeassistant.name",
        ),
    ] {
        said_at(&format!("{device}{more}"), key);
    }
    said_at(
        "listeners:\n  device:\n    listen: esphome://192.168.1.0/24\nhomeassistant:\n  listeners: []\n  key_provisioning: true\n",
        "homeassistant.listeners",
    );
    said_at(
        "homeassistant:\n  listeners:\n    - device\n  key_provisioning: true\n",
        "homeassistant.listeners[0]",
    );
}

#[test]
fn a_source_of_home_assistant_needs_its_device() {
    said_at(
        "sources:\n  wan:\n    type: homeassistant\n    entity: sensor.router_wan_ip\n",
        "sources.wan",
    );
}

#[test]
fn an_entry_of_home_assistant_is_in_a_listener_of_the_device_alone() {
    // The device's listener without an entry of its own.
    said_at(
        "listeners:\n  device:\n    listen: http://8053\nweb:\n  listeners:\n    - device\nhomeassistant:\n  listeners:\n    - device\n  key_provisioning: true\n",
        "listeners.device.listen",
    );
    // An entry of the device's in a listener it doesn't use.
    said_at(
        "listeners:\n  web:\n    listen:\n      - http://8053\n      - esphome://192.168.1.0/24\nweb:\n  listeners:\n    - web\n",
        "listeners.web.listen[1]",
    );
    // An entry of HTTPS in a listener of the device alone, which nobody serves.
    said_at(
        "certificates:\n  c:\n    certificate: c.pem\n    key: c.key\nlisteners:\n  device:\n    listen:\n      - esphome://127.0.0.1\n      - https://127.0.0.1:8443\n    tls: c\nhomeassistant:\n  listeners:\n    - device\n  key_provisioning: true\n",
        "listeners.device.listen[1]",
    );
}

#[test]
fn an_empty_allow_is_refused_wherever_it_is_written() {
    let empty = Sources {
        variable: Box::new(|name| (name == "EMPTY").then(String::new)),
        folder: std::env::temp_dir(),
    };
    let key = "    updates:\n      keys:\n        nas:\n          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n          permissions:\n            - names:\n                zone: lan.example.com\n";
    // Nothing after the colon, `~` and `null` are YAML's null: a list whose every entry is
    // commented out is given and empty, not left out.
    for value in ["[]", "\"\"", "\"  \"", "${EMPTY}", "", "~", "null"] {
        for (text, at) in [
            (
                resolver("").replace(
                    "    listen: dns://192.168.1.2\n",
                    &format!("    listen: dns://192.168.1.2\n    allow: {value}\n"),
                ),
                "listeners.lan.allow",
            ),
            (
                resolver(&format!("    allow: {value}\n")),
                "resolvers.lan.allow",
            ),
            (
                resolver(&format!("{key}      allow: {value}\n")),
                "resolvers.lan.updates.allow",
            ),
            (
                resolver(&format!("{key}          allow: {value}\n")),
                "resolvers.lan.updates.keys.nas.allow",
            ),
        ] {
            let said: Vec<String> = match load(&text, &empty) {
                Ok(_) => panic!("{value} loads at {at}"),
                Err(problems) => problems.iter().map(ToString::to_string).collect(),
            };
            assert!(
                said.iter().any(|p| p.starts_with(&format!("{at}: "))),
                "{value} at {at}: {said:#?}"
            );
        }
    }
}

#[test]
fn an_address_of_allow_is_that_address_alone() {
    let key = "    updates:\n      keys:\n        nas:\n          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n          permissions:\n            - names:\n                zone: lan.example.com\n";
    let config = loads(&resolver(&format!(
        "    allow:\n      - 10.0.0.7\n      - fd00::7\n{key}          allow:\n            - 192.168.1.1\n"
    )));
    let resolver_ = &config.resolvers["lan"];
    assert_eq!(
        format!("{:?}", resolver_.allow.as_ref().unwrap().networks),
        "[10.0.0.7/32, fd00::7/128]"
    );
    assert_eq!(
        format!(
            "{:?}",
            resolver_.updates.keys["nas"]
                .allow
                .as_ref()
                .unwrap()
                .networks
        ),
        "[192.168.1.1/32]"
    );
    said_at(
        &resolver("    allow:\n      - 10.0.0.0/8\n      - lan\n"),
        "resolvers.lan.allow[1]",
    );
    said_at(
        &resolver(&format!("{key}          allow:\n            - lan\n")),
        "resolvers.lan.updates.keys.nas.allow[0]",
    );
}

#[test]
fn a_cache_is_of_its_size_prefetched_and_keeps_stale_answers_a_day_by_default() {
    let cache =
        |more: &str| loads(&resolver(&format!("    cache:\n{more}"))).resolvers["lan"].cache;
    assert_eq!(
        loads(&resolver("")).resolvers["lan"].cache,
        resolver::Policy {
            size: 10000,
            prefetch: true,
            keep: Duration::from_secs(86400),
            answer: resolver::StaleAnswer::OnFailure,
            stale_ttl: 30,
        }
    );
    assert_eq!(cache("      size: 0\n").size, 0);
    assert_eq!(
        cache("      size: 500\n"),
        resolver::Policy {
            size: 500,
            ..resolver::Policy::default()
        }
    );
    assert!(!cache("      prefetch: false\n").prefetch);
    let stale = cache("      stale:\n        keep: 3d\n        answer: at_once\n");
    assert_eq!(
        (stale.keep, stale.answer, stale.prefetch),
        (
            Duration::from_secs(3 * 86400),
            resolver::StaleAnswer::AtOnce,
            true
        )
    );
    assert_eq!(
        cache("      stale:\n        keep: 0\n").keep,
        Duration::ZERO
    );

    assert_eq!(cache("      stale:\n        ttl: 5s\n").stale_ttl, 5);
    assert_eq!(cache("      stale:\n        ttl: 5m\n").stale_ttl, 300);
    for wrong in ["0s", "6m", "1500ms"] {
        said_at(
            &resolver(&format!("    cache:\n      stale:\n        ttl: {wrong}\n")),
            "resolvers.lan.cache.stale.ttl",
        );
    }
    said_at(
        &resolver("    cache:\n      stale:\n        keep: 8d\n"),
        "resolvers.lan.cache.stale.keep",
    );
    said_at(
        &resolver("    cache:\n      stale:\n        keep: 0\n        answer: at_once\n"),
        "resolvers.lan.cache.stale.answer",
    );
    said_at(
        &resolver("    cache:\n      stale:\n        answer: always\n"),
        "resolvers.lan.cache.stale.answer",
    );
    said_at(
        &resolver("    cache:\n      ttl: 5\n"),
        "resolvers.lan.cache.ttl",
    );
    said_at(
        &resolver("    cache_size: 500\n"),
        "resolvers.lan.cache_size",
    );
}

#[test]
fn a_zone_of_resolvers_is_answered_by_those_it_names() {
    let two = "listeners:\n  a:\n    listen: dns://192.168.1.2\n  b:\n    listen: dns://192.168.1.3\nresolvers:\n  a:\n    listeners:\n      - a\n    upstream: 192.168.1.1\n  b:\n    listeners:\n      - b\n    upstream: 192.168.1.1\nzones:\n  home:\n    provider: resolver\n    zone: lan.example.com\n";
    let config = loads(&format!("{two}    resolvers:\n      - a\n      - b\n"));
    let home = &config.local_zones["home"];
    assert_eq!(home.resolvers, ["a", "b"]);
    assert_eq!(home.ttl, Duration::from_secs(60), "a minute, without ttl");

    said_at(
        "zones:\n  home:\n    provider: resolver\n    zone: lan.example.com\n",
        "zones.home",
    );
    assert!(
        problems(&format!(
            "{two}    resolvers:\n      - a\n      - A\n      - a\n"
        ))
        .iter()
        .any(|p| p.starts_with("zones.home.resolvers")),
    );
    said_at(&format!("{two}    resolvers: []\n"), "zones.home.resolvers");
    // Every resolver named commented out is none, not all of them.
    said_at(
        &format!("{two}    resolvers:\n    #  - a\n"),
        "zones.home.resolvers",
    );
}

#[test]
fn a_bootstrap_and_the_upstream_servers_it_looks_up() {
    let named = |upstream: &str, more: &str| {
        format!(
            "listeners:\n  lan:\n    listen: dns://192.168.1.2\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstream: {upstream}\n{more}"
        )
    };
    said_at(
        &named("dns.example.net", "    bootstrap:\n      - dns.quad9.net\n"),
        "resolvers.lan.bootstrap[0]",
    );
    // Encrypted or not, a host name is looked up.
    said_at(
        &named("tls://dns.example.net", ""),
        "resolvers.lan.upstream",
    );
    said_at(
        &named("https://dns.example.net/dns-query", ""),
        "resolvers.lan.upstream",
    );
    let at_addresses = "\n      - tls://1.1.1.1\n      - https://1.1.1.1/dns-query";
    said_at(
        &named(at_addresses, "    bootstrap: 9.9.9.9\n"),
        "resolvers.lan.bootstrap",
    );
    loads(&named(at_addresses, ""));

    let config = loads(&named(
        "DNS.Example.NET.",
        "    bootstrap:\n      - 9.9.9.9\n      - \"[2620:fe::fe]:53\"\n",
    ));
    assert_eq!(
        config.resolvers["lan"].bootstrap,
        [
            "9.9.9.9:53".parse().unwrap(),
            "[2620:fe::fe]:53".parse().unwrap()
        ]
    );
}

#[test]
fn what_is_no_domain_to_forward_is_said_at_its_key() {
    let forward = |entries: &str| resolver(&format!("    forward:\n{entries}"));
    said_at(
        &forward("      - domain: \".\"\n        upstream: 10.0.0.1\n"),
        "resolvers.lan.forward[0].domain",
    );
    said_at(
        &forward("      - domain: lan..example.com\n        upstream: 10.0.0.1\n"),
        "resolvers.lan.forward[0].domain",
    );
    said_at(
        &forward(
            "      - domain: lan.example.com\n        upstream: 10.0.0.1\n      - domain: LAN.example.com.\n        upstream: 10.0.0.2\n",
        ),
        "resolvers.lan.forward[1].domain",
    );
    said_at(
        &forward("      - domain: lan.example.com\n        upstream: []\n"),
        "resolvers.lan.forward[0].upstream",
    );
    said_at(
        &forward(
            "      - domain: lan.example.com\n        upstream:\n          - 10.0.0.1\n          - maas dns\n",
        ),
        "resolvers.lan.forward[0].upstream[1]",
    );
    // A server given by host name is looked up by the bootstrap, which it makes of use.
    let by_name = forward("      - domain: lan.example.com\n        upstream: maas.example.net\n");
    assert!(
        problems(&by_name)
            .iter()
            .any(|p| p.starts_with("resolvers.lan.") && p.contains("bootstrap")),
        "{:#?}",
        problems(&by_name)
    );
    loads(&format!("{by_name}    bootstrap: 9.9.9.9\n"));
}

#[test]
fn a_blocked_answer_is_nxdomain_for_a_minute_without_more() {
    let lists = "blocklists:\n  pro:\n    url: https://lists.example/pro.txt\n";
    let block = |more: &str| {
        format!(
            "{lists}{}",
            resolver(&format!("    block:\n      lists:\n        - pro\n{more}"))
        )
    };
    let config = loads(&block("      allow:\n        - School.Example.com.\n"));
    let blocked = config.resolvers["lan"].block.as_ref().unwrap();
    assert_eq!(blocked.answer, resolver::BlockedAnswer::NxDomain);
    assert_eq!(blocked.ttl, Duration::from_secs(60));
    assert_eq!(blocked.allow[0].to_string(), "school.example.com.");
    for ttl in ["0s", "500ms"] {
        said_at(
            &block(&format!("      ttl: {ttl}\n")),
            "resolvers.lan.block.ttl",
        );
    }
    // `null` unquoted is YAML's null, and the answer the pages write that way.
    for null in ["null", "\"null\"", "~"] {
        let config = loads(&block(&format!("      answer: {null}\n")));
        let blocked = config.resolvers["lan"].block.as_ref().unwrap();
        assert_eq!(blocked.answer, resolver::BlockedAnswer::Null, "{null}");
    }
    said_at(
        &block("      allow:\n        - bücher.example\n"),
        "resolvers.lan.block.allow[0]",
    );
}

#[test]
fn a_loop_of_cnames_is_found_through_the_resolver_and_a_wildcard() {
    let zone = |records: &str| {
        resolver(&format!(
            "    records:\n      - www.example.com. CNAME a.home.arpa.\nzones:\n  home:\n    provider: resolver\n    zone: home.arpa\n    records:\n{records}"
        ))
    };
    assert!(
        problems(&zone("      - a CNAME www.example.com.\n"))
            .iter()
            .any(|p| p.contains("are a loop")),
        "through a record of the resolver's and one of the zone's"
    );
    assert!(
        problems(&zone("      - \"*.lab CNAME x.lab\"\n"))
            .iter()
            .any(|p| p.contains("are a loop")),
        "through a wildcard"
    );
}

#[test]
fn a_certificate_of_acme_with_its_files_and_one_without() {
    let text = r#"
state_dir: /var/lib/ipv6ddns
listeners:
  lan:
    listen:
      - dns://192.168.1.2
      - tls://192.168.1.2
    tls: home
resolvers:
  lan:
    listeners:
      - lan
    upstream: 192.168.1.1
certificates:
  home:
    certificate: home.pem
    key: home.key
    acme:
      names:
        - dns.lan
      zone: public
zones:
  public:
    provider: cloudflare
    token: abc
    zone: example.com
  near:
    provider: resolver
    zone: lan.example.com
"#;
    let config = loads(text);
    let home = &config.certificates["home"];
    assert_eq!(
        (home.certificate.clone(), home.key.clone()),
        (
            absolute("/var/lib/ipv6ddns").join("home.pem"),
            absolute("/var/lib/ipv6ddns").join("home.key")
        ),
        "where what is got is written"
    );
    said_at(
        &text.replace("    key: home.key\n", ""),
        "certificates.home",
    );
    said_at(
        &text.replace("      zone: public\n", "      zone: near\n"),
        "certificates.home.acme.zone",
    );
    // The account's key is kept beside the certificate, in a file of its own.
    said_at(
        &text.replace("    key: home.key\n", "    key: acme-account.key\n"),
        "certificates.home",
    );
    said_at(
        &text.replace(
            "    certificate: home.pem\n",
            "    certificate: acme-account.key\n",
        ),
        "certificates.home",
    );
}

/// A resolver of keys of updates, for the zone public of example.com and the push source vps.
fn updates(keys: &str) -> String {
    format!(
        "sources:\n  vps:\n    type: push\n    password: x\nzones:\n  public:\n    provider: cloudflare\n    token: abc\n    zone: example.com\n{}",
        resolver(&format!("    updates:\n      keys:\n{keys}"))
    )
}

const SECRET: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

#[test]
fn what_keys_of_updates_may_change_is_one_key_s() {
    // A name, its wildcard and its full spelling are one challenge of one permission.
    loads(&updates(&format!(
        "        nas:\n          secret: {SECRET}\n          permissions:\n            - challenges:\n                zone: public\n                names:\n                  - apps\n                  - \"*.apps\"\n                  - apps.example.com\n"
    )));
    let addresses = "          permissions:\n            - addresses:\n                source: vps\n                zone: example.com\n";
    said_at(
        &updates(&format!(
            "        a:\n          secret: {SECRET}\n{addresses}        b:\n          secret: {SECRET}\n{addresses}"
        )),
        "resolvers.lan.updates.keys.b.permissions[0]",
    );
    // Of two resolvers.
    let challenge = |name: &str| {
        format!(
            "    updates:\n      keys:\n        {name}:\n          secret: {SECRET}\n          permissions:\n            - challenges:\n                zone: public\n                names:\n                  - nas\n"
        )
    };
    let two = format!(
        "zones:\n  public:\n    provider: cloudflare\n    token: abc\n    zone: example.com\nlisteners:\n  a:\n    listen: dns://192.168.1.2\n  b:\n    listen: dns://192.168.1.3\nresolvers:\n  a:\n    listeners:\n      - a\n    upstream: 192.168.1.1\n{}  b:\n    listeners:\n      - b\n    upstream: 192.168.1.1\n{}",
        challenge("one"),
        challenge("two")
    );
    said_at(&two, "resolvers.b.updates.keys.two.permissions[0]");

    said_at(
        &resolver("    updates:\n      keys: {}\n"),
        "resolvers.lan.updates.keys",
    );
    said_at(
        &updates(&format!(
            "        a:\n          secret: {SECRET}\n          permissions:\n            - addresses:\n                source: vps\n                zone: example.com\n                name: nas.example.org.\n"
        )),
        "resolvers.lan.updates.keys.a.permissions[0].addresses.name",
    );
    said_at(
        &updates(&format!(
            "        a:\n          secret: {SECRET}\n          permissions:\n            - challenges:\n                zone: public\n                names: []\n"
        )),
        "resolvers.lan.updates.keys.a.permissions[0].challenges.names",
    );
}

#[test]
fn the_times_of_a_zone_and_of_the_discovery() {
    let zone = |more: &str| {
        format!(
            "zones:\n  public:\n    provider: cloudflare\n    token: abc\n    zone: example.com\n{more}"
        )
    };
    let public = &loads(&zone("")).zones["public"];
    assert_eq!(
        (public.debounce, public.retry),
        (Duration::from_secs(10), Duration::from_secs(60))
    );
    assert_eq!(
        loads(&zone("    debounce: 0\n")).zones["public"].debounce,
        Duration::ZERO
    );
    assert_eq!(
        loads(&zone("    retry: 1s\n")).zones["public"].retry,
        Duration::from_secs(1)
    );
    said_at(&zone("    retry: 500ms\n"), "zones.public.retry");

    let discovery = loads("discovery:\n  lifetime: 30m\n  rediscover: 5m\n").discovery;
    assert_eq!(
        discovery.rediscover,
        Duration::from_secs(300),
        "not a third of the lifetime"
    );
    said_at("discovery:\n  rediscover: 500ms\n", "discovery.rediscover");
}

#[test]
fn a_plugin_is_asked_every_5_seconds_at_the_most() {
    let plugin = |every: &str| {
        format!(
            "plugins:\n  router:\n    type: linux\n    address: 192.168.1.1\n    username: root\n    password: x\n    every: {every}\n"
        )
    };
    for every in ["4s", "0"] {
        said_at(&plugin(every), "plugins.router.every");
    }
    assert_eq!(
        loads(&plugin("5s")).plugins["router"].every,
        Duration::from_secs(5)
    );
}

#[test]
fn a_section_or_an_entry_that_is_no_mapping_is_said_at_its_key() {
    said_at("discovery: all\n", "discovery");
    said_at("discovery:\n  solicit: true\n", "discovery.solicit");
    for (section, what) in [
        ("plugins", "plugin"),
        ("sources", "source"),
        ("zones", "zone"),
    ] {
        let said = problems(&format!("{section}:\n  r: true\n"));
        assert!(
            said.iter().any(|p| p.starts_with(&format!("{section}.r: "))
                && p.contains(&format!("not the settings of a {what}"))),
            "{said:#?}"
        );
    }
    // A section, or an entry of one, with nothing under it yet is told in the words of the file.
    for text in [
        "listeners:\n  lan:\n",
        "tasks:\n  t:\n",
        "resolvers:\n  r:\n",
        "log: 3\n",
    ] {
        let said = problems(text);
        assert!(
            said.iter()
                .any(|p| p.contains("where its keys are expected"))
                && said
                    .iter()
                    .all(|p| !p.contains("struct ") && !p.contains("Section")),
            "{text}: {said:#?}"
        );
    }
}

#[test]
fn a_push_source_is_named_as_its_router_sends_it() {
    let push = |name: &str| format!("sources:\n  \"{name}\":\n    type: push\n    password: x\n");
    for name in ["a/b", " wan", "wan ", "a\\\\b", "..", "."] {
        let key = name.replace("\\\\", "\\");
        said_at(&push(name), &format!("sources.{key}"));
    }
    // Their files, push-<name>.json, would be one where case is not told apart.
    said_at(
        "sources:\n  Wan:\n    type: push\n    password: x\n  wan:\n    type: push\n    password: x\n",
        "sources.wan",
    );
    for name in ["home router", "wan.example.com", "casa-ñ"] {
        assert!(loads(&push(name)).sources.contains_key(name), "{name}");
    }
    let other =
        loads("sources:\n  \"a,b\":\n    type: static\n    addresses:\n      - 203.0.113.5\n");
    assert!(other.sources.contains_key("a,b"));
}

#[test]
fn two_listeners_have_two_server_names_whatever_their_spelling() {
    let text = r#"
listeners:
  adults:
    listen:
      - tls://192.168.1.2
    tls: home
    server_name: kids.dns.local.example.com
  kids:
    listen:
      - tls://192.168.1.2
    tls: home
    server_name: KIDS.dns.local.example.com.
resolvers:
  adults:
    listeners:
      - adults
    upstream: 192.168.1.1
  kids:
    listeners:
      - kids
    upstream: 192.168.1.1
certificates:
  home:
    certificate: fullchain.pem
    key: privkey.pem
"#;
    said_at(text, "listeners.kids.server_name");
}

#[test]
fn a_web_server_without_listeners_is_refused() {
    said_at("web:\n  listeners: []\n", "web.listeners");
}

#[test]
fn the_defaults_the_reference_states_are_the_loader_s() {
    let schema = config::schema::schema().to_string();
    for stated in [
        "How long a change waits for others, to send them to the provider together. Default: 10s.",
        "How long after an update that failed it is tried again. Default: 1m.",
        "How long a client keeps a blocked answer, from a second to a day. Default: 1m.",
        "The TTL of its records. Default: 1m.",
        "How often it is downloaded again, an hour at the least. Default: 24h.",
        "How many answers it keeps, the stale with the rest: 0 for none. Default: 10000.",
        "How long an answer is kept after it ends, up to 7d: 0 for not at all. Default: 1d.",
    ] {
        assert!(
            schema.contains(stated),
            "the schema no longer says {stated:?}"
        );
    }
    let public = &loads(
        "zones:\n  public:\n    provider: cloudflare\n    token: abc\n    zone: example.com\n",
    )
    .zones["public"];
    assert_eq!(
        (public.debounce, public.retry),
        (Duration::from_secs(10), Duration::from_secs(60))
    );
    let config = loads(&format!(
        "blocklists:\n  pro:\n    url: https://lists.example/pro.txt\n{}zones:\n  home:\n    provider: resolver\n    zone: lan.example.com\n",
        resolver("    block:\n      lists:\n        - pro\n")
    ));
    let lan = &config.resolvers["lan"];
    assert_eq!(lan.block.as_ref().unwrap().ttl, Duration::from_secs(60));
    assert_eq!(lan.cache, resolver::Policy::default());
    assert_eq!(config.local_zones["home"].ttl, Duration::from_secs(60));
    assert_eq!(config.blocklists["pro"].every, Duration::from_secs(86400));
}

#[test]
fn a_section_whose_settings_are_wrong_still_uses_what_it_names() {
    // The key is all that is wrong: the listener and the list are in use.
    assert_eq!(
        problems(
            "listeners:\n  lan:\n    listen: dns://192.168.1.2\nblocklists:\n  pro:\n    url: https://lists.example/pro.txt\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstreams: 1.1.1.1\n    block:\n      lists:\n        - pro\n"
        )
        .iter()
        .map(|problem| problem.split(':').next().unwrap_or_default())
        .collect::<Vec<_>>(),
        ["resolvers.lan.upstreams"]
    );
    assert_eq!(
        problems(
            "listeners:\n  web:\n    listen: http://8053\nweb:\n  listeners:\n    - web\n  colour: red\n"
        )
        .iter()
        .map(|problem| problem.split(':').next().unwrap_or_default())
        .collect::<Vec<_>>(),
        ["web.colour"]
    );
    assert_eq!(
        problems(
            "listeners:\n  device:\n    listen: esphome://192.168.1.0/24\nhomeassistant:\n  listeners:\n    - device\n  colour: red\nsources:\n  wan:\n    type: homeassistant\n    entity: sensor.router_wan_ip\n"
        )
        .iter()
        .map(|problem| problem.split(':').next().unwrap_or_default())
        .collect::<Vec<_>>(),
        ["homeassistant.colour"]
    );
}

#[test]
fn records_at_a_provider_say_that_a_static_source_gives_them() {
    let text = r#"
zones:
  lan:
    provider: technitium
    url: http://192.168.1.2:5380
    token: ${TECHNITIUM_TOKEN}
    zone: lan.example.com
    records:
      - printer A 192.168.1.20
"#;
    assert_eq!(
        problems(text),
        [
            "zones.lan.records: a zone at a provider has no records of its own, as a zone of the resolver has: a name with fixed addresses there is a task's, whose source is of type static, with the addresses"
        ]
    );
}

/// A listener of a resolver and the web server, with `allow`, and the task laptop, whose
/// addresses go to no name; the resolver with `more` of its keys.
fn served(allow: &str, more: &str) -> String {
    format!(
        "listeners:\n  lan:\n    listen:\n      - dns://192.168.1.2\n      - http://192.168.1.2\n{allow}resolvers:\n  lan:\n    listeners: [lan]\n    upstream: 192.168.1.1\n{more}web:\n  listeners: [lan]\ntasks:\n  laptop:\n    hosts:\n      - mac: 00:11:22:33:44:55\n"
    )
}

#[test]
fn an_allow_admits_a_tasks_addresses_by_its_name() {
    let config = loads(&served(
        "    allow:\n      - 10.0.0.0/8\n      - task: laptop\n",
        "    updates:\n      allow:\n        task: laptop\n      keys:\n        nas:\n          secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n          allow:\n            - task: laptop\n          permissions:\n            - names:\n                zone: lan.example.com\n",
    ));
    let allow = &config.listeners["lan"].allow;
    let dns = allow.dns.as_ref().unwrap();
    assert_eq!(
        (dns.networks.len(), dns.tasks.as_slice()),
        (1, ["laptop".to_string()].as_slice())
    );
    assert_eq!((&allow.web, allow.apart), (&allow.dns, false));
    let updates = &config.resolvers["lan"].updates;
    assert_eq!(updates.allow.as_ref().unwrap().tasks, ["laptop"]);
    assert_eq!(
        updates.keys["nas"].allow.as_ref().unwrap().tasks,
        ["laptop"]
    );
    // A task that an allow names needs no names: it says whose addresses those are.
    assert!(config.tasks["laptop"].names.is_empty());
}

#[test]
fn an_allow_names_a_task_there_is() {
    let said = problems(&served("    allow:\n      - task: phone\n", ""));
    // The task meant, laptop, has no second problem for it: of its names, say.
    assert_eq!(
        said,
        ["listeners.lan.allow[0].task: there is no task phone: the tasks are laptop"]
    );
    said_at(
        &served("", "    allow:\n      - task: phone\n"),
        "resolvers.lan.allow[0].task",
    );
    // A task is written alone, and by a name.
    said_at(
        &served(
            "    allow:\n      - task: laptop\n        mac: 00:11:22:33:44:55\n",
            "",
        ),
        "listeners.lan.allow[0]",
    );
    said_at(
        &served("    allow:\n      - task: [laptop]\n", ""),
        "listeners.lan.allow[0].task",
    );
    said_at(
        &served("    allow:\n      - true\n", ""),
        "listeners.lan.allow[0]",
    );
    // A task no allow names still writes a name.
    said_at(&served("", ""), "tasks.laptop.names");
}

#[test]
fn a_listeners_allow_may_be_of_each_server_apart() {
    let config = loads(&served(
        "    allow:\n      dns: [10.0.0.0/8, task: laptop]\n      web: 10.2.3.0/24\n",
        "",
    ));
    let allow = &config.listeners["lan"].allow;
    assert!(allow.apart);
    assert_eq!(allow.dns.as_ref().unwrap().tasks, ["laptop"]);
    assert_eq!(
        allow.web.as_ref().unwrap().networks,
        ["10.2.3.0/24".parse().unwrap()]
    );
    assert_eq!(allow.homeassistant, None);
}

#[test]
fn a_listeners_allow_of_each_server_has_each_that_uses_it_and_no_other() {
    // A server left out would answer everyone, which is not what writing allow says.
    let said = problems(&served("    allow:\n      dns: 10.0.0.0/8\n", ""));
    assert!(
        said.iter().any(|p| p.starts_with(
            "listeners.lan.allow: the web server uses the listener, and allow has no web"
        )),
        "{said:#?}"
    );
    said_at(
        &served("    allow:\n      web: 10.0.0.0/8\n", ""),
        "listeners.lan.allow",
    );
    said_at(
        &served(
            "    allow:\n      dns: 10.0.0.0/8\n      web: 10.0.0.0/8\n      homeassistant: 10.0.0.0/8\n",
            "",
        ),
        "listeners.lan.allow.homeassistant",
    );
    said_at(
        &served(
            "    allow:\n      dns: 10.0.0.0/8\n      web: 10.0.0.0/8\n      mqtt: 10.0.0.0/8\n",
            "",
        ),
        "listeners.lan.allow.mqtt",
    );
    said_at(
        &served("    allow:\n      dns: 10.0.0.0/8\n      web: []\n", ""),
        "listeners.lan.allow.web",
    );
    // The resolver's own allow replaces dns: one of the two, and then web alone.
    said_at(
        &served(
            "    allow:\n      dns: 10.0.0.0/8\n      web: 10.0.0.0/8\n",
            "    allow: 10.0.0.0/8\n",
        ),
        "listeners.lan.allow.dns",
    );
    let config = loads(&served(
        "    allow:\n      web: 10.0.0.0/8\n",
        "    allow: [10.2.3.0/24, task: laptop]\n",
    ));
    assert_eq!(config.listeners["lan"].allow.dns, None);
}

/// A listener of a resolver, with an encrypted entry and `announce` as written.
fn announcing(listen: &str, announce: &str, of_resolver: bool) -> String {
    let resolvers = if of_resolver {
        "resolvers:\n  lan:\n    listeners:\n      - lan\n    upstream: 192.168.1.1\n"
    } else {
        "web:\n  listeners:\n    - lan\n"
    };
    format!(
        "listeners:\n  lan:\n    listen:\n      - {listen}\n    tls: home\n    announce: {announce}\n{resolvers}certificates:\n  home:\n    certificate: fullchain.pem\n    key: privkey.pem\n"
    )
}

#[test]
fn announce_is_true_or_where_and_says_what_it_can_t_be() {
    // Where the discovery sends no router advertisements, announce is refused as such.
    if !cfg!(any(target_os = "linux", target_vendor = "apple")) {
        let said = problems(&announcing("tls://fd00::53", "true", true));
        assert!(
            said.iter()
                .any(|p| p.contains("sends no router advertisements")),
            "{said:#?}"
        );
        return;
    }
    let listener = |config: config::Config| config.listeners["lan"].announce.clone();
    let every = listener(loads(&announcing("tls://fd00::53", "true", true)));
    assert_eq!(every, Some(config::Announce::default()));
    assert_eq!(
        listener(loads(&announcing("tls://fd00::53", "false", true))),
        None
    );
    let written = listener(loads(&announcing(
        "tls://192.168.1.2",
        "{interfaces: eth0, addresses: [fd00::53, 2001:db8::53]}",
        true,
    )))
    .unwrap();
    assert_eq!(written.interfaces, ["eth0"]);
    assert_eq!(written.addresses.len(), 2);

    said_at(
        &announcing("tls://fd00::53", "{addresses: [fe80::1]}", true),
        "listeners.lan.announce.addresses[0]",
    );
    said_at(
        &announcing("tls://fd00::53", "{addresses: [192.168.1.2]}", true),
        "listeners.lan.announce.addresses[0]",
    );
    said_at(
        &announcing("tls://fd00::53", "{interface: eth0}", true),
        "listeners.lan.announce.interface",
    );
    said_at(
        &announcing("tls://fd00::53", "yes please", true),
        "listeners.lan.announce",
    );
    // Router advertisements tell IPv6 addresses, of a resolver's encrypted entries.
    said_at(
        &announcing("tls://192.168.1.2", "true", true),
        "listeners.lan.announce",
    );
    // Of IPv4 alone, the addresses written say nothing of where: the interfaces are written too.
    said_at(
        &announcing("tls://192.168.1.2", "{addresses: [fd00::53]}", true),
        "listeners.lan.announce",
    );
    said_at(
        &announcing("https://fd00::53", "true", false),
        "listeners.lan.announce",
    );
    let plain = "listeners:\n  lan:\n    listen:\n      - dns://fd00::53\n    announce: true\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstream: 192.168.1.1\n";
    said_at(plain, "listeners.lan.announce");
}

#[test]
fn the_guard_runs_by_default_and_alerts_says_what_it_allows_and_where_its_alarms_go() {
    let guard = loads("").discovery.guard;
    assert!(guard.enabled);
    assert!(guard.routers.is_empty());

    let config = loads(
        "alerts:\n  notify:\n    - apprises://apprise.example.com/${TECHNITIUM_TOKEN}?tags=security\n    - https://hooks.example.com/ipv6ddns\n  routers:\n    - fe80::1\n    - 00:00:5e:00:02:01\n  dhcp_servers:\n    - 192.168.1.1\n  protected:\n    - 192.168.1.53 02:11:22:33:44:55\n  quiet: 15m\n",
    );
    let guard = &config.discovery.guard;
    assert_eq!(
        guard.routers,
        [
            discovery::guard::Allowed::Address("fe80::1".parse().unwrap()),
            discovery::guard::Allowed::Mac("00:00:5e:00:02:01".parse().unwrap()),
        ]
    );
    assert_eq!(guard.dhcp_servers.len(), 1);
    assert_eq!(guard.protected[0].macs.len(), 1);
    assert_eq!(guard.quiet, std::time::Duration::from_secs(15 * 60));
    let told: Vec<&str> = config
        .alerts
        .notify
        .iter()
        .map(|n| n.told.as_str())
        .collect();
    assert_eq!(
        told,
        [
            "apprises://apprise.example.com",
            "https://hooks.example.com"
        ]
    );
    assert_eq!(
        config.alerts.notify[0].url.expose(),
        "https://apprise.example.com/notify/t0ken"
    );
    // The key is in no dump of the configuration.
    assert!(!format!("{config:?}").contains("t0ken"));

    assert!(!loads("alerts:\n  enabled: false\n").discovery.guard.enabled);
    said_at(
        "alerts:\n  notify:\n    - gotify://x/y\n",
        "alerts.notify[0]",
    );
    said_at(
        "alerts:\n  routers:\n    - the router\n",
        "alerts.routers[0]",
    );
    said_at(
        "alerts:\n  enabled: false\n  notify:\n    - https://example.com\n",
        "alerts.notify",
    );
}

#[test]
fn a_sources_name_names_a_file_and_has_no_slash() {
    let found = problems(
        r#"
sources:
  office/wan:
    type: static
    addresses:
      - 203.0.113.5
"#,
    );
    assert!(
        found
            .iter()
            .any(|p| p.contains("sources.office/wan") && p.contains("no / or")),
        "{found:#?}"
    );
}
