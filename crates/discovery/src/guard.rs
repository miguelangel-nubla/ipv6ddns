//! What the discovery sees that something on a link pretends: a router no one knows advertising
//! itself, a DHCP server no one knows answering, a host answering for an address it doesn't
//! have. Each is an alarm, which lasts while it goes on, and ends once it has been quiet a while.
//!
//! It is told what the table is told, and what the table makes of it:
//!
//! - **A router**, by its advertisements: those of the routers written, or, with none written,
//!   of the routers heard in its first minutes, which it asks for at once. Any other is an alarm,
//!   unless it is this machine's own.
//! - **A DHCP server**, by its offers and answers: the same, of the servers.
//! - **An address that went to another MAC.** Of an address that is protected, as each router's
//!   and the ones written, a MAC that isn't its own is an alarm: a host that answers for the
//!   router, as ARP and NDP spoofing do, to have the others' traffic. The virtual MACs of VRRP
//!   may have it, as a group's address goes between its routers. Of any other address, one that
//!   goes back and forth between two MACs is: two hosts that claim it.
//! - **This machine's own addresses**, claimed by another MAC.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
#[cfg(test)]
use std::net::Ipv6Addr;
use std::time::{Duration, Instant, SystemTime};

use crate::Mac;
use crate::model::{Event, Interface, Notice, Origin, Protocol, Scope};

/// How long it learns the routers and the DHCP servers, of none written: a router answers its
/// solicitation at once, and advertises itself every 10 minutes at the most.
pub const LEARN: Duration = Duration::from_secs(10 * 60);
/// How long an alarm lasts without another of it, by default.
pub const QUIET: Duration = Duration::from_secs(60 * 60);
/// How long an alarm that ended is still listed.
const RECENT: Duration = Duration::from_secs(24 * 60 * 60);
/// How many alarms are kept at the most, the newest: a flood of them can't fill the memory.
const KEPT: usize = 200;
/// How many routers, and how many DHCP servers, are kept at the most: a flood of advertisements
/// from made-up addresses can't fill the memory.
const SOURCES: usize = 64;
/// How often what it has is published at the most: a flood can't have it copied at each packet.
const PUBLISH: Duration = Duration::from_secs(1);

/// What the guard is told to allow, of the configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Guarding {
    /// Whether it runs at all.
    pub enabled: bool,
    /// The routers that may advertise, by MAC or by address: none, those heard while it learns.
    pub routers: Vec<Allowed>,
    /// The DHCP servers that may answer: none, those heard while it learns.
    pub dhcp_servers: Vec<Allowed>,
    /// The addresses whose MAC may not change, besides the routers'.
    pub protected: Vec<Protected>,
    /// How long an alarm lasts without another of it.
    pub quiet: Duration,
}

impl Guarding {
    /// It runs, with nothing written.
    pub fn on() -> Self {
        Self {
            enabled: true,
            quiet: QUIET,
            ..Self::default()
        }
    }
}

/// A router or a DHCP server allowed: by its MAC, or by the address it sends from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Allowed {
    Mac(Mac),
    Address(IpAddr),
}

impl Allowed {
    fn allows(&self, mac: Option<Mac>, from: IpAddr) -> bool {
        match self {
            Self::Mac(allowed) => mac == Some(*allowed),
            Self::Address(allowed) => *allowed == from,
        }
    }
}

/// An address whose MAC may not change, with the MACs that may have it: none written, the first
/// it is seen at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protected {
    pub ip: IpAddr,
    pub macs: Vec<Mac>,
}

/// What an alarm is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A router that isn't one of those allowed advertised itself.
    RogueRouter,
    /// A DHCP server that isn't one of those allowed answered.
    RogueDhcp,
    /// A protected address, or this machine's own, was answered for from another MAC.
    Spoofed,
    /// An address went back and forth between two MACs.
    Conflict,
}

impl Kind {
    pub const ALL: [Self; 4] = [
        Self::RogueRouter,
        Self::RogueDhcp,
        Self::Spoofed,
        Self::Conflict,
    ];

    /// As the configuration, the status and Home Assistant's entities name it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RogueRouter => "rogue_router",
            Self::RogueDhcp => "rogue_dhcp",
            Self::Spoofed => "spoofed_address",
            Self::Conflict => "address_conflict",
        }
    }

    /// As a person reads it.
    pub const fn title(self) -> &'static str {
        match self {
            Self::RogueRouter => "Rogue router advertisement",
            Self::RogueDhcp => "Rogue DHCP server",
            Self::Spoofed => "Spoofed address",
            Self::Conflict => "Address conflict",
        }
    }
}

/// One alarm: something that went on, and may go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alarm {
    pub kind: Kind,
    /// What it is of, which tells it from the other alarms of its kind: the router's address,
    /// the server's, the address spoofed.
    pub subject: String,
    /// The interface it was seen on, if one.
    pub on: Option<String>,
    /// What was seen, the last time.
    pub text: String,
    pub first: SystemTime,
    pub last: SystemTime,
    /// How many times it was seen.
    pub count: u64,
    /// Whether it goes on: it ends after a quiet while.
    pub active: bool,
    /// How many times it began: once more each time it begins again after it ended, so a
    /// reader tells a new one from one it knew.
    pub raised: u64,
    /// When it was seen last, of the clock that tells when it ends.
    seen: Instant,
}

impl Alarm {
    /// An alarm as the guard makes it: for the tests of what reads them.
    #[doc(hidden)]
    pub fn example(
        kind: Kind,
        subject: &str,
        on: Option<&str>,
        text: &str,
        at: SystemTime,
        raised: u64,
        active: bool,
    ) -> Self {
        Self {
            kind,
            subject: subject.to_string(),
            on: on.map(str::to_string),
            text: text.to_string(),
            first: at,
            last: at,
            count: 1,
            active,
            raised,
            seen: Instant::now(),
        }
    }
}

/// A router heard, for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub on: String,
    pub from: IpAddr,
    pub mac: Option<Mac>,
    /// Whether it may advertise: written, or heard while it learned.
    pub allowed: bool,
    pub last: SystemTime,
}

/// What the guard has now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Guarded {
    /// Whether it runs.
    pub enabled: bool,
    /// Whether it still learns the routers and the DHCP servers.
    pub learning: bool,
    /// The alarms that go on, then those that ended in the last day, the newest first.
    pub alarms: Vec<Alarm>,
    pub routers: Vec<Heard>,
    pub dhcp_servers: Vec<Heard>,
}

/// A DHCP server's message heard, as the listener reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHeard {
    pub on: Interface,
    pub mac: Mac,
    /// The address it sent from, or the identifier it says is its own.
    pub from: IpAddr,
    /// What it said, as `offer of 192.168.1.50`.
    pub said: String,
}

#[derive(Clone, Debug)]
struct Source {
    mac: Option<Mac>,
    allowed: bool,
    last: SystemTime,
}

/// The guard, as the table's task keeps it.
pub struct Guard {
    settings: Guarding,
    /// When it stops learning on each interface: 10 minutes after the interface was first
    /// seen, so that one that comes later learns too.
    learn_until: BTreeMap<Interface, Instant>,
    /// When the next interface stops learning: none, of none that still does.
    learning_ends: Option<Instant>,
    /// The MACs of this machine's addresses.
    own_macs: HashSet<Mac>,
    /// The MACs of every interface of this machine, those the discovery doesn't run on too: one
    /// may answer for an address of another, as Linux does by default.
    local_macs: BTreeSet<Mac>,
    own_ips: HashSet<IpAddr>,
    routers: BTreeMap<(Interface, IpAddr), Source>,
    servers: BTreeMap<(Interface, IpAddr), Source>,
    /// The MACs each protected address may be at: of a router's, the one it advertised from.
    owners: BTreeMap<IpAddr, BTreeSet<Mac>>,
    alarms: BTreeMap<(Kind, String), Alarm>,
    changed: bool,
    /// When it was last published.
    published: Option<Instant>,
}

/// Whether the MAC is a virtual one of VRRP, of the address's family: 00:00:5e:00:01:xx of
/// IPv4, 00:00:5e:00:02:xx of IPv6.
fn vrrp(mac: Mac, ip: IpAddr) -> bool {
    let b = mac.bytes();
    b[..4] == [0, 0, 0x5e, 0] && b[4] == if ip.is_ipv4() { 1 } else { 2 }
}

impl Guard {
    pub fn new(settings: Guarding, now: Instant) -> Self {
        let mut owners: BTreeMap<IpAddr, BTreeSet<Mac>> = BTreeMap::new();
        for protected in &settings.protected {
            owners
                .entry(protected.ip)
                .or_default()
                .extend(&protected.macs);
        }
        let _ = now;
        Self {
            learn_until: BTreeMap::new(),
            learning_ends: None,
            settings,
            own_macs: HashSet::new(),
            local_macs: BTreeSet::new(),
            own_ips: HashSet::new(),
            routers: BTreeMap::new(),
            servers: BTreeMap::new(),
            owners,
            alarms: BTreeMap::new(),
            changed: true,
            published: None,
        }
    }

    /// Whether it learns on the interface: one it hasn't seen yet starts now.
    fn learning(&mut self, on: &Interface, now: Instant) -> bool {
        self.seen_interface(on, now);
        self.learn_until.get(on).is_some_and(|until| now < *until)
    }

    /// Starts the learning of an interface seen for the first time.
    fn seen_interface(&mut self, on: &Interface, now: Instant) {
        if self.learn_until.contains_key(on) {
            return;
        }
        let until = now + LEARN;
        self.learn_until.insert(on.clone(), until);
        self.learning_ends = Some(self.learning_ends.map_or(until, |ends| ends.min(until)));
        self.changed = true;
    }

    /// Whether it still learns on any interface.
    fn learning_any(&self, now: Instant) -> bool {
        self.learn_until.is_empty() || self.learn_until.values().any(|until| now < *until)
    }

    /// Whether the MAC is one of this machine's.
    fn mine(&self, mac: Mac) -> bool {
        self.own_macs.contains(&mac) || self.local_macs.contains(&mac)
    }

    /// Whether what it publishes changed since it was last published, and is to be now: at
    /// most every [`PUBLISH`].
    pub fn take_changed(&mut self, now: Instant) -> bool {
        if !self.changed
            || self
                .published
                .is_some_and(|at| now.saturating_duration_since(at) < PUBLISH)
        {
            return false;
        }
        self.changed = false;
        self.published = Some(now);
        true
    }

    /// Looks at an event before the table takes it.
    pub fn event(&mut self, event: &Event, now: Instant) {
        if !self.settings.enabled {
            return;
        }
        match event {
            Event::Own { mac, ip, on, .. } => {
                self.own_macs.insert(*mac);
                self.own_ips.insert(*ip);
                self.seen_interface(on, now);
            }
            Event::LocalMacs(macs) => {
                self.local_macs.clone_from(macs);
            }
            Event::OwnGone { ip, .. } => {
                self.own_ips.remove(ip);
            }
            Event::Advertised(advertisement) => {
                let what = if advertisement.router {
                    "a default router"
                } else {
                    "no default router"
                };
                let networks: Vec<String> = advertisement
                    .prefixes
                    .iter()
                    .map(|p| p.network.to_string())
                    .collect();
                let said = if networks.is_empty() {
                    format!("advertised itself as {what}")
                } else {
                    format!("advertised itself as {what}, of {}", networks.join(", "))
                };
                self.source(
                    Kind::RogueRouter,
                    &advertisement.on,
                    IpAddr::V6(advertisement.from),
                    advertisement.mac,
                    &said,
                    now,
                );
                // An allowed router's address of the link is protected, at the MAC it
                // advertises from: of a few routers, so a flood of made-up ones fills nothing.
                let from = IpAddr::V6(advertisement.from);
                let allowed = self
                    .routers
                    .get(&(advertisement.on.clone(), from))
                    .is_some_and(|router| router.allowed);
                let room = self.owners.len() < self.settings.protected.len() + SOURCES;
                if let Some(mac) = advertisement.mac
                    && allowed
                    && !self.mine(mac)
                    && (room || self.owners.contains_key(&from))
                {
                    let owners = self.owners.entry(from).or_default();
                    if owners.is_empty() {
                        owners.insert(mac);
                    }
                }
            }
            Event::Seen(sighting) | Event::OwnClaimed(sighting) => {
                // A protected address no MAC was given yet takes the first it is seen at.
                if let Some(owners) = self.owners.get_mut(&sighting.ip)
                    && owners.is_empty()
                    && matches!(sighting.origin, Origin::Protocol { .. })
                {
                    owners.insert(sighting.mac);
                }
                let Origin::Protocol {
                    on,
                    protocol: Protocol::Arp | Protocol::Ndp,
                    ..
                } = &sighting.origin
                else {
                    return;
                };
                // A host that sent from it, or answered for it, over ARP or NDP: not one that
                // asked a DHCP server for it, or named it over mDNS.
                if self.own_ips.contains(&sighting.ip)
                    && !self.mine(sighting.mac)
                    && !vrrp(sighting.mac, sighting.ip)
                {
                    self.raise(
                        Kind::Spoofed,
                        sighting.ip.to_string(),
                        Some(on),
                        format!(
                            "{} answered for {}, this machine's own address, on {on}",
                            sighting.mac, sighting.ip
                        ),
                        now,
                    );
                }
            }
            _ => {}
        }
    }

    /// Looks at a DHCP server's message heard.
    pub fn server(&mut self, heard: &ServerHeard, now: Instant) {
        if !self.settings.enabled {
            return;
        }
        self.source(
            Kind::RogueDhcp,
            &heard.on,
            heard.from,
            Some(heard.mac),
            &heard.said,
            now,
        );
    }

    /// A router's advertisement or a DHCP server's answer: allowed, or an alarm.
    fn source(
        &mut self,
        kind: Kind,
        on: &Interface,
        from: IpAddr,
        mac: Option<Mac>,
        said: &str,
        now: Instant,
    ) {
        // This machine's own, as its advertisements of its encrypted DNS heard on another of
        // its interfaces of the link. An advertisement's MAC is the one it writes in itself,
        // which anyone can: it is this machine's only from one of its addresses.
        if mac.is_some_and(|mac| self.mine(mac))
            && (kind != Kind::RogueRouter || self.own_ips.contains(&from))
        {
            return;
        }
        let learning = self.learning(on, now);
        // A DHCP server names itself, in its identifier: one that names itself as an allowed
        // one, from another MAC, pretends to be it.
        if kind == Kind::RogueDhcp
            && let Some(mac) = mac
            && let Some(known) = self
                .servers
                .get(&(on.clone(), from))
                .filter(|source| source.allowed)
                .and_then(|source| source.mac)
            && known != mac
            && !vrrp(mac, from)
        {
            self.raise(
                kind,
                format!("{from} at {mac} on {on}"),
                Some(on),
                format!("{mac} {said} as the DHCP server {from}, which is at {known}, on {on}"),
                now,
            );
            return;
        }
        let written = match kind {
            Kind::RogueRouter => &self.settings.routers,
            _ => &self.settings.dhcp_servers,
        };
        let by_writing = written.iter().any(|allowed| allowed.allows(mac, from));
        let sources = match kind {
            Kind::RogueRouter => &mut self.routers,
            _ => &mut self.servers,
        };
        let key = (on.clone(), from);
        let known = sources.get(&key).is_some_and(|source| source.allowed);
        let allowed = by_writing || known || (written.is_empty() && learning);
        let before = sources.get(&key).map(|source| source.mac);
        let new = before.is_none();
        if new && sources.len() >= SOURCES {
            // The one heard longest ago goes, of those not allowed first.
            let oldest = sources
                .iter()
                .min_by_key(|(_, source)| (source.allowed, source.last))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                sources.remove(&oldest);
            }
        }
        sources.insert(
            key,
            Source {
                mac: mac.or(before.flatten()),
                allowed,
                last: SystemTime::now(),
            },
        );
        if new {
            self.changed = true;
        }
        if !allowed {
            let at = mac.map_or_else(String::new, |mac| format!(" at {mac}"));
            self.raise(
                kind,
                format!("{from} on {on}"),
                Some(on),
                format!("{from}{at} {said} on {on}"),
                now,
            );
        }
    }

    /// Looks at what the table made of the events.
    pub fn notice(&mut self, notice: &Notice, now: Instant) {
        if !self.settings.enabled {
            return;
        }
        let Notice::Moved {
            ip,
            from,
            to,
            scope,
            back_and_forth,
        } = notice
        else {
            return;
        };
        let on = match scope {
            Scope::Link(on) => Some(on),
            _ => None,
        };
        let mine = self.mine(*to);
        if let Some(owners) = self.owners.get_mut(ip) {
            if owners.is_empty() {
                owners.insert(*from);
            }
            let to = *to;
            if owners.contains(&to) || vrrp(to, *ip) || mine {
                return;
            }
            let owners: Vec<String> = owners.iter().map(ToString::to_string).collect();
            self.raise(
                Kind::Spoofed,
                ip.to_string(),
                on,
                format!(
                    "{to} answered for {ip}, which is at {} ({scope}): a host that pretends to be it, as ARP or NDP spoofing does",
                    owners.join(", ")
                ),
                now,
            );
        } else if *back_and_forth
            && ![*from, *to]
                .iter()
                .any(|mac| vrrp(*mac, *ip) || self.mine(*mac))
        {
            let (a, b) = if from < to { (from, to) } else { (to, from) };
            self.raise(
                Kind::Conflict,
                ip.to_string(),
                on,
                format!(
                    "{ip} goes back and forth between {a} and {b} ({scope}): two hosts claim it"
                ),
                now,
            );
        }
    }

    fn raise(
        &mut self,
        kind: Kind,
        subject: String,
        on: Option<&Interface>,
        text: String,
        now: Instant,
    ) {
        let wall = SystemTime::now();
        let on = on.map(|on| on.name().to_string());
        let raised = (kind, subject.clone());
        let alarm = self.alarms.entry(raised.clone()).or_insert_with(|| Alarm {
            kind,
            subject,
            on: on.clone(),
            text: String::new(),
            first: wall,
            last: wall,
            count: 0,
            active: false,
            raised: 0,
            seen: now,
        });
        if !alarm.active {
            alarm.active = true;
            alarm.raised += 1;
            alarm.first = wall;
            alarm.count = 0;
        }
        alarm.count += 1;
        alarm.last = wall;
        alarm.seen = now;
        alarm.text = text;
        alarm.on = on;
        self.changed = true;
        // The oldest that ended go first, then the oldest of this kind, and then of any. A
        // flood of one kind, as of made-up routers, never ends an alarm of another that goes
        // on: its end would be sent.
        while self.alarms.len() > KEPT {
            let oldest = self
                .alarms
                .iter()
                .filter(|(key, _)| **key != raised)
                .min_by_key(|(key, alarm)| (alarm.active, key.0 != kind, alarm.seen))
                .map(|(key, _)| key.clone());
            if let Some(key) = oldest {
                self.alarms.remove(&key);
            }
        }
    }

    /// Ends the alarms quiet long enough, forgets those that ended long ago, and ends the
    /// learning when its time is over.
    pub fn expire(&mut self, now: Instant) {
        let quiet = self.settings.quiet;
        for alarm in self.alarms.values_mut() {
            if alarm.active && now.saturating_duration_since(alarm.seen) >= quiet {
                alarm.active = false;
                self.changed = true;
            }
        }
        let before = self.alarms.len();
        self.alarms.retain(|_, alarm| {
            alarm.active || now.saturating_duration_since(alarm.seen) < quiet + RECENT
        });
        if self.alarms.len() != before {
            self.changed = true;
        }
        if self.learning_ends.is_some_and(|ends| now >= ends) {
            self.learning_ends = self
                .learn_until
                .values()
                .filter(|until| now < **until)
                .min()
                .copied();
            self.changed = true;
        }
    }

    /// When an alarm ends next, or the learning does, or what changed is to be published.
    pub fn next_deadline(&self) -> Option<Instant> {
        if !self.settings.enabled {
            return None;
        }
        let publish = self
            .published
            .filter(|_| self.changed)
            .map(|at| at + PUBLISH);
        let quiet = self.settings.quiet;
        let ends = self
            .alarms
            .values()
            .map(|alarm| {
                if alarm.active {
                    alarm.seen + quiet
                } else {
                    alarm.seen + quiet + RECENT
                }
            })
            .min();
        ends.into_iter()
            .chain(self.learning_ends)
            .chain(publish)
            .min()
    }

    /// What it has now.
    pub fn guarded(&self, now: Instant) -> Guarded {
        let mut alarms: Vec<Alarm> = self.alarms.values().cloned().collect();
        alarms.sort_by(|a, b| b.active.cmp(&a.active).then(b.last.cmp(&a.last)));
        let heard = |sources: &BTreeMap<(Interface, IpAddr), Source>| {
            sources
                .iter()
                .map(|((on, from), source)| Heard {
                    on: on.name().to_string(),
                    from: *from,
                    mac: source.mac,
                    allowed: source.allowed,
                    last: source.last,
                })
                .collect()
        };
        Guarded {
            enabled: self.settings.enabled,
            learning: self.settings.enabled
                && self.learning_any(now)
                && (self.settings.routers.is_empty() || self.settings.dhcp_servers.is_empty()),
            alarms,
            routers: heard(&self.routers),
            dhcp_servers: heard(&self.servers),
        }
    }
}

/// The address of a router's link, as an advertisement is sent from: for a test.
#[cfg(test)]
fn link_local(last: u8) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(last))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Advertisement, Protocol, Sighting, Way};

    fn mac(last: u8) -> Mac {
        Mac::new([2, 0, 0, 0, 0, last])
    }

    fn eth0() -> Interface {
        Interface::new("eth0")
    }

    fn advertisement(from: u8, mac_last: u8) -> Event {
        Event::Advertised(Advertisement {
            on: eth0(),
            from: link_local(from),
            mac: Some(mac(mac_last)),
            router: true,
            managed: false,
            prefixes: Vec::new(),
        })
    }

    fn moved(ip: &str, from: Mac, to: Mac, back_and_forth: bool) -> Notice {
        Notice::Moved {
            ip: ip.parse().unwrap(),
            from,
            to,
            scope: Scope::Link(eth0()),
            back_and_forth,
        }
    }

    fn active(guard: &Guard, now: Instant) -> Vec<(Kind, String)> {
        guard
            .guarded(now)
            .alarms
            .into_iter()
            .filter(|alarm| alarm.active)
            .map(|alarm| (alarm.kind, alarm.subject))
            .collect()
    }

    #[test]
    fn a_router_heard_while_it_learns_may_advertise_and_a_later_one_is_an_alarm() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&advertisement(1, 1), start);
        let later = start + LEARN + Duration::from_secs(1);
        guard.expire(later);
        guard.event(&advertisement(1, 1), later);
        assert!(active(&guard, later).is_empty());
        guard.event(&advertisement(66, 66), later);
        assert_eq!(
            active(&guard, later),
            [(Kind::RogueRouter, "fe80::42 on eth0".to_string())]
        );
        let alarm = &guard.guarded(later).alarms[0];
        assert_eq!(
            alarm.text,
            "fe80::42 at 02:00:00:00:00:42 advertised itself as a default router on eth0"
        );
        assert_eq!((alarm.raised, alarm.count), (1, 1));
        let routers = guard.guarded(later).routers;
        assert_eq!(routers.iter().filter(|r| r.allowed).count(), 1);
    }

    #[test]
    fn with_routers_written_only_those_may_advertise_from_the_start() {
        let start = Instant::now();
        let mut guard = Guard::new(
            Guarding {
                routers: vec![
                    Allowed::Mac(mac(1)),
                    Allowed::Address(IpAddr::V6(link_local(2))),
                ],
                ..Guarding::on()
            },
            start,
        );
        guard.event(&advertisement(1, 1), start);
        guard.event(&advertisement(2, 9), start);
        assert!(active(&guard, start).is_empty());
        guard.event(&advertisement(3, 3), start);
        assert_eq!(active(&guard, start).len(), 1);
    }

    #[test]
    fn this_machines_own_advertisements_are_no_alarm() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(
            &Event::Own {
                mac: mac(7),
                ip: IpAddr::V6(link_local(7)),
                on: eth0(),
                temporary: false,
                prefix_len: 64,
            },
            start,
        );
        let later = start + LEARN * 2;
        guard.expire(later);
        guard.event(&advertisement(7, 7), later);
        assert!(active(&guard, later).is_empty());
    }

    #[test]
    fn a_routers_address_answered_from_another_mac_is_spoofed_and_vrrp_may_have_it() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&advertisement(1, 1), start);
        // The router's own MAC again, and a VRRP group's: no alarm.
        guard.notice(&moved("fe80::1", mac(9), mac(1), false), start);
        let virtual_mac = Mac::new([0, 0, 0x5e, 0, 2, 1]);
        guard.notice(&moved("fe80::1", mac(1), virtual_mac, false), start);
        assert!(active(&guard, start).is_empty());
        // Another host's MAC.
        guard.notice(&moved("fe80::1", mac(1), mac(66), false), start);
        assert_eq!(
            active(&guard, start),
            [(Kind::Spoofed, "fe80::1".to_string())]
        );
        assert!(
            guard.guarded(start).alarms[0]
                .text
                .contains("ARP or NDP spoofing")
        );
    }

    #[test]
    fn a_protected_address_written_takes_its_first_mac_and_keeps_it() {
        let start = Instant::now();
        let mut guard = Guard::new(
            Guarding {
                protected: vec![Protected {
                    ip: "192.168.1.1".parse().unwrap(),
                    macs: Vec::new(),
                }],
                ..Guarding::on()
            },
            start,
        );
        let sighting = Event::Seen(Sighting::now(
            mac(1),
            "192.168.1.1".parse().unwrap(),
            Origin::Protocol {
                protocol: Protocol::Arp,
                way: Way::Answered,
                on: eth0(),
            },
        ));
        guard.event(&sighting, start);
        guard.notice(&moved("192.168.1.1", mac(1), mac(66), false), start);
        assert_eq!(
            active(&guard, start),
            [(Kind::Spoofed, "192.168.1.1".to_string())]
        );
        // A VRRP MAC of IPv6 is no group's of an IPv4 address.
        let v6_group = Mac::new([0, 0, 0x5e, 0, 2, 1]);
        assert!(!vrrp(v6_group, "192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn another_address_that_moves_is_no_alarm_until_it_goes_back_and_forth() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.notice(&moved("192.168.1.50", mac(1), mac(2), false), start);
        assert!(active(&guard, start).is_empty());
        guard.notice(&moved("192.168.1.50", mac(2), mac(1), true), start);
        assert_eq!(
            active(&guard, start),
            [(Kind::Conflict, "192.168.1.50".to_string())]
        );
    }

    #[test]
    fn this_machines_address_answered_from_another_mac_is_spoofed() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        let ip: IpAddr = "192.168.1.2".parse().unwrap();
        guard.event(
            &Event::Own {
                mac: mac(7),
                ip,
                on: eth0(),
                temporary: false,
                prefix_len: 24,
            },
            start,
        );
        let origin = Origin::Protocol {
            protocol: Protocol::Arp,
            way: Way::Announced,
            on: eth0(),
        };
        guard.event(
            &Event::Seen(Sighting::now(mac(7), ip, origin.clone())),
            start,
        );
        assert!(active(&guard, start).is_empty());
        // Asked of a DHCP server, or a VRRP group's: no alarm.
        let dhcp = Origin::Protocol {
            protocol: Protocol::Dhcp,
            way: Way::Announced,
            on: eth0(),
        };
        guard.event(&Event::Seen(Sighting::now(mac(66), ip, dhcp)), start);
        let group = Mac::new([0, 0, 0x5e, 0, 1, 9]);
        guard.event(
            &Event::Seen(Sighting::now(group, ip, origin.clone())),
            start,
        );
        assert!(active(&guard, start).is_empty());
        guard.event(&Event::Seen(Sighting::now(mac(66), ip, origin)), start);
        assert_eq!(
            active(&guard, start),
            [(Kind::Spoofed, "192.168.1.2".to_string())]
        );
    }

    #[test]
    fn a_flood_of_routers_keeps_the_allowed_ones_and_is_published_once_a_second() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&advertisement(1, 1), start);
        assert!(guard.take_changed(start));
        let later = start + LEARN;
        guard.expire(later);
        for i in 0..=255u8 {
            guard.event(&advertisement(i.wrapping_add(2), i), later);
        }
        let routers = guard.guarded(later).routers;
        assert_eq!(routers.len(), SOURCES);
        assert!(routers.iter().any(|router| router.allowed));
        // Published at once, then not again within a second: then at its deadline.
        assert!(guard.take_changed(later));
        guard.event(&advertisement(200, 200), later);
        assert!(!guard.take_changed(later + Duration::from_millis(500)));
        assert_eq!(guard.next_deadline(), Some(later + PUBLISH));
        assert!(guard.take_changed(later + PUBLISH));
    }

    #[test]
    fn a_flood_of_made_up_routers_ends_no_alarm_of_another_kind() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&advertisement(1, 1), start);
        let later = start + LEARN;
        guard.expire(later);
        guard.notice(&moved("fe80::1", mac(1), mac(66), false), later);
        for i in 2..=255u8 {
            guard.event(
                &advertisement(i, i),
                later + Duration::from_millis(u64::from(i)),
            );
        }
        let now = later + Duration::from_secs(1);
        let alarms = active(&guard, now);
        assert!(alarms.len() > 100, "the flood is seen: {}", alarms.len());
        assert!(
            alarms.contains(&(Kind::Spoofed, "fe80::1".to_string())),
            "the spoofing goes on, and its alarm with it"
        );
    }

    #[test]
    fn an_alarm_ends_after_a_quiet_while_begins_again_and_is_forgotten_a_day_later() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.notice(&moved("192.168.1.50", mac(2), mac(1), true), start);
        // It learns on an interface for less than an alarm lasts: that ends first.
        guard.event(&advertisement(1, 1), start);
        assert_eq!(guard.next_deadline(), Some(start + LEARN));
        guard.expire(start + LEARN);
        assert_eq!(guard.next_deadline(), Some(start + QUIET));
        let quiet = start + QUIET;
        guard.expire(quiet);
        assert!(active(&guard, quiet).is_empty());
        assert_eq!(guard.guarded(quiet).alarms.len(), 1);
        guard.notice(&moved("192.168.1.50", mac(1), mac(2), true), quiet);
        let alarm = guard.guarded(quiet).alarms[0].clone();
        assert!(alarm.active);
        assert_eq!((alarm.raised, alarm.count), (2, 1));
        let gone = quiet + QUIET + RECENT;
        guard.expire(gone);
        assert!(guard.guarded(gone).alarms.is_empty());
    }

    #[test]
    fn a_dhcp_server_not_allowed_is_an_alarm() {
        let start = Instant::now();
        let mut guard = Guard::new(
            Guarding {
                dhcp_servers: vec![Allowed::Address("192.168.1.1".parse().unwrap())],
                ..Guarding::on()
            },
            start,
        );
        let heard = |from: &str, last: u8| ServerHeard {
            on: eth0(),
            mac: mac(last),
            from: from.parse().unwrap(),
            said: "offered 192.168.1.50".to_string(),
        };
        guard.server(&heard("192.168.1.1", 1), start);
        assert!(active(&guard, start).is_empty());
        guard.server(&heard("192.168.1.66", 66), start);
        assert_eq!(
            active(&guard, start),
            [(Kind::RogueDhcp, "192.168.1.66 on eth0".to_string())]
        );
    }

    #[test]
    fn a_server_that_names_itself_as_an_allowed_one_from_another_mac_is_an_alarm() {
        let start = Instant::now();
        let mut guard = Guard::new(
            Guarding {
                dhcp_servers: vec![Allowed::Address("192.168.1.1".parse().unwrap())],
                ..Guarding::on()
            },
            start,
        );
        let heard = |last: u8| ServerHeard {
            on: eth0(),
            mac: mac(last),
            from: "192.168.1.1".parse().unwrap(),
            said: "offered 192.168.1.50".to_string(),
        };
        guard.server(&heard(1), start);
        guard.server(&heard(66), start);
        assert_eq!(
            active(&guard, start),
            [(
                Kind::RogueDhcp,
                "192.168.1.1 at 02:00:00:00:00:42 on eth0".to_string()
            )]
        );
        // The allowed one stays allowed, at its own MAC.
        let servers = guard.guarded(start).dhcp_servers;
        assert_eq!((servers[0].allowed, servers[0].mac), (true, Some(mac(1))));
    }

    #[test]
    fn this_machines_mac_in_an_advertisement_from_another_address_is_an_alarm() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        let own: IpAddr = IpAddr::V6(link_local(7));
        guard.event(
            &Event::Own {
                mac: mac(7),
                ip: own,
                on: eth0(),
                temporary: false,
                prefix_len: 64,
            },
            start,
        );
        let later = start + LEARN;
        guard.expire(later);
        // Its own, from its own address: nothing.
        guard.event(&advertisement(7, 7), later);
        assert!(active(&guard, later).is_empty());
        // Its MAC, written by another.
        guard.event(&advertisement(66, 7), later);
        assert_eq!(
            active(&guard, later),
            [(Kind::RogueRouter, "fe80::42 on eth0".to_string())]
        );
    }

    #[test]
    fn a_flood_of_routers_protects_none_of_their_addresses() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&advertisement(1, 1), start);
        let later = start + LEARN;
        guard.expire(later);
        for i in 0..=255u8 {
            guard.event(&advertisement(i.wrapping_add(2), i), later);
        }
        assert_eq!(guard.owners.len(), 1, "the allowed router's alone");
    }

    #[test]
    fn an_interface_that_comes_later_learns_its_own_routers() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&advertisement(1, 1), start);
        let later = start + LEARN + Duration::from_secs(60);
        guard.expire(later);
        assert!(!guard.guarded(later).learning);
        let eth1 = Interface::new("eth1");
        guard.event(
            &Event::Advertised(Advertisement {
                on: eth1.clone(),
                from: link_local(9),
                mac: Some(mac(9)),
                router: true,
                managed: false,
                prefixes: Vec::new(),
            }),
            later,
        );
        assert!(active(&guard, later).is_empty());
        assert!(guard.guarded(later).learning);
        assert_eq!(guard.next_deadline(), Some(later + LEARN));
    }

    #[test]
    fn an_address_that_goes_between_a_vrrp_mac_or_this_machines_is_no_conflict() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::on(), start);
        guard.event(&Event::LocalMacs([mac(7)].into()), start);
        let group = Mac::new([0, 0, 0x5e, 0, 1, 1]);
        guard.notice(&moved("192.168.1.50", group, mac(1), true), start);
        guard.notice(&moved("192.168.1.51", mac(7), mac(1), true), start);
        assert!(active(&guard, start).is_empty());
    }

    #[test]
    fn a_guard_turned_off_sees_nothing() {
        let start = Instant::now();
        let mut guard = Guard::new(Guarding::default(), start);
        guard.notice(&moved("192.168.1.50", mac(2), mac(1), true), start);
        guard.event(&advertisement(66, 66), start + LEARN * 2);
        assert!(guard.guarded(start).alarms.is_empty());
        assert_eq!(guard.next_deadline(), None);
    }
}
