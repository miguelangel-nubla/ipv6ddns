//! The host table: what was seen, how long it stays, and which host each address belongs to. Also
//! the names reported for MACs and addresses, each kept for its own lifetime, whether or not a host
//! is present.
//!
//! It is a state machine with no I/O and no clock of its own: every call is given the time. One
//! task owns it (see [`crate::run`]), and nothing else touches it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::model::{
    Address, Advertisement, Claim, Config, Effects, Event, Hint, Holder, Host, Interface, Listing,
    Name, NameOrigin, Network, Notice, Offer, Origin, Protocol, Record, Reporter, Request, Said,
    Scope, Service, Sighting, Snapshot, Way, Whose,
};
use crate::prefixes::Prefixes;
use crate::{HostName, Mac};

/// How long a hint waits for its address's MAC. The solicitation it triggers is answered within a
/// second; a hint that never is goes.
const HINT_WAIT: Duration = Duration::from_secs(10);
/// How many addresses can have hints waiting at once, and how many hints one address can have, so
/// that made-up messages, each for another address or MAC, fill no more than that.
const HINTS_MOST: usize = 1024;
const HINTS_EACH: usize = 32;

/// How long a name reported from an address waits for the address's MAC, which may be on its way to
/// the table.
const CLAIM_WAIT: Duration = Duration::from_secs(30);
/// The most claims, and the most offers, waiting for a MAC: past that, the oldest goes. Those older
/// than CLAIM_WAIT go when the queue is retried.
const CLAIMS_MOST: usize = 256;

/// The most names the table keeps. Names reported over the network can be made up by the thousand:
/// past this, the oldest goes.
const NAMES_MOST: usize = 65_536;

/// The most addresses the table keeps, and the most one host has. Any host on a link can fake
/// neighbor advertisements or ARP messages by the thousand, each for another address or MAC. Past
/// these limits a new address is refused, rather than an existing one dropped, so fake ones can't
/// push real hosts out. An address already present is still refreshed, and this machine's own are
/// always taken.
const ADDRESSES_MOST: usize = 65_536;
const ADDRESSES_EACH: usize = 1024;

/// The shortest time a name is kept when its claim gives a lifetime. A DNS server can say zero
/// (don't cache), which would lose the name before it is asked again.
const SHORTEST_NAME: Duration = Duration::from_secs(60);

/// The shortest time a service is kept: longer than a round of the discovery's browse, which renews
/// it, so that a service whose records live two minutes doesn't come and go each round.
const SHORTEST_SERVICE: Duration = Duration::from_secs(25 * 60);
/// How long a service is kept when its records give no lifetime and there is no name lifetime.
const SERVICE_DEFAULT: Duration = Duration::from_secs(3600);
/// The most services a host keeps: past that, the one that ends first goes. They live in the host's
/// state, so they go with the host.
const SERVICES_EACH: usize = 64;

/// How soon after a move a move back counts as the address flapping, and how often the log is told:
/// once per that time, per address.
const FLAPPING: Duration = Duration::from_secs(600);

/// When an address is probed before it expires: after these fractions of its lifetime pass without
/// it being seen.
const PROBES: [(u32, u32); crate::model::PROBES] = [(2, 3), (3, 4), (4, 5)];

pub struct Table {
    config: Config,
    hosts: BTreeMap<Mac, HostState>,
    /// The hosts that have each address: almost always one.
    by_ip: HashMap<IpAddr, Vec<Mac>>,
    /// What to check, and when. An entry may be stale: what it names is checked again when it comes
    /// up, and carries its own time.
    deadlines: BinaryHeap<Reverse<(Instant, Deadline)>>,
    /// How many entries the queue had when it was last rebuilt from what is live.
    deadlines_live: usize,
    hints: HashMap<(Interface, IpAddr), Vec<Waiting>>,
    /// Names reported from an address whose MAC the table doesn't have yet.
    claims: VecDeque<(Instant, Claim)>,
    /// Services reported from an address whose MAC the table doesn't have yet.
    offers: VecDeque<(Instant, Offer)>,
    /// The names of each MAC and each address, whether or not a host has them.
    names: HashMap<Holder, Names>,
    /// Every name, by when it was last reported: the first is the one to drop when there are too
    /// many.
    said: BTreeSet<(Instant, Holder, HostName)>,
    moves: HashMap<(Scope, IpAddr), Move>,
    /// The networks, and who reported each.
    prefixes: Prefixes,
    /// The time of the queue entry that checks the networks next.
    prefixes_queued: Option<Instant>,
    /// Each network, with whether it is on its way out, as shown on the hosts' addresses.
    standing: Vec<(Network, bool)>,
    generation: u64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Deadline {
    Address(Mac, IpAddr),
    Names(Holder),
    Services(Mac),
    Prefixes,
}

#[derive(Default)]
struct HostState {
    addresses: BTreeMap<IpAddr, AddressState>,
    /// Its services, by type and instance in lower case. They go with the host.
    services: BTreeMap<(String, String), Service>,
    /// The time of the queue entry that checks the services next.
    services_queued: Option<Instant>,
    /// The host as the last snapshot showed it, while nothing about it has changed since.
    view: Option<Arc<Host>>,
}

#[derive(Default)]
struct Names {
    names: BTreeMap<HostName, NameState>,
    /// The time of the queue entry that checks the names next.
    queued: Option<Instant>,
}

struct AddressState {
    records: Vec<Record>,
    temporary: bool,
    /// The probes sent for the record that keeps the address, identified by when that record ends,
    /// and how many.
    probed: (Option<Instant>, usize),
    queued: Option<Instant>,
}

struct NameState {
    said: Vec<Said>,
    first_seen: Instant,
    /// When it was last reported, by any source: its key in [`Table::said`].
    last: Instant,
    /// The addresses each origin said it names. mDNS names each address in a separate record, so a
    /// goodbye for one of them removes only that address.
    of: BTreeSet<(NameOrigin, IpAddr)>,
}

struct Waiting {
    protocol: Protocol,
    way: Way,
    mac: Option<Mac>,
    at: Instant,
    /// When its MAC was last asked for: a question or its answer can be lost, and hints that keep
    /// coming would otherwise keep the list from ever being fresh.
    asked: Instant,
}

struct Move {
    from: Mac,
    to: Mac,
    at: Instant,
    warned: Option<Instant>,
}

impl AddressState {
    fn own(&self) -> bool {
        self.records
            .iter()
            .any(|r| matches!(r.origin, Origin::Own { .. }))
    }

    /// When the address leaves the table: when the last record that keeps it ends. None for one of
    /// this machine's.
    fn expires(&self) -> Option<Instant> {
        if self.own() {
            return None;
        }
        self.records
            .iter()
            .filter(|r| r.origin.keeps())
            .filter_map(|r| r.expires)
            .max()
    }

    /// Whether something still keeps it.
    fn kept(&self) -> bool {
        self.records.iter().any(|r| r.origin.keeps())
    }

    /// The record that keeps the address longest, for one that expires.
    fn keeper(&self) -> Option<&Record> {
        if self.own() {
            return None;
        }
        self.records
            .iter()
            .filter(|r| r.origin.keeps() && r.expires.is_some())
            .max_by_key(|r| r.expires)
    }

    /// How many probes were sent for the record that keeps the address now.
    fn asked(&self) -> usize {
        match self.keeper() {
            Some(keeper) if self.probed.0 == keeper.expires => self.probed.1,
            _ => 0,
        }
    }

    /// When the next unsent probe is due.
    fn next_probe(&self) -> Option<Instant> {
        let keeper = self.keeper()?;
        let expires = keeper.expires?;
        let asked = if self.probed.0 == Some(expires) {
            self.probed.1
        } else {
            0
        };
        let (part, of) = *PROBES.get(asked)?;
        let lifetime = expires.saturating_duration_since(keeper.last_seen);
        Some(keeper.last_seen + lifetime * part / of)
    }

    /// When to check the address next: when one of its records ends, or a probe is due.
    fn deadline(&self) -> Option<Instant> {
        let ends = self.records.iter().filter_map(|r| r.expires).min();
        match (ends, self.next_probe()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn interfaces(&self) -> Vec<Interface> {
        let mut interfaces = Vec::new();
        for on in self.records.iter().filter_map(|r| r.origin.on()) {
            if !interfaces.contains(on) {
                interfaces.push(on.clone());
            }
        }
        interfaces
    }
}

/// The longest lifetime accepted. One meant as "never" is added to the clock, and a long enough one
/// would overflow it.
const LONGEST_LIFETIME: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

impl Table {
    pub fn new(config: Config) -> Self {
        let bounded = |lifetime: Option<Duration>| lifetime.map(|l| l.min(LONGEST_LIFETIME));
        let config = Config {
            ipv6: bounded(config.ipv6),
            ipv4: bounded(config.ipv4),
            names: bounded(config.names),
        };
        Self {
            config,
            hosts: BTreeMap::new(),
            by_ip: HashMap::new(),
            deadlines: BinaryHeap::new(),
            deadlines_live: 0,
            hints: HashMap::new(),
            claims: VecDeque::new(),
            offers: VecDeque::new(),
            names: HashMap::new(),
            said: BTreeSet::new(),
            moves: HashMap::new(),
            prefixes: Prefixes::default(),
            prefixes_queued: None,
            standing: Vec::new(),
            generation: 0,
        }
    }

    /// Applies what the discovery saw, at `now`.
    pub fn apply(&mut self, event: Event, now: Instant) -> Effects {
        let mut effects = Effects::default();
        match event {
            Event::Seen(sighting) => self.seen(sighting, now, &mut effects),
            Event::Own {
                mac,
                ip,
                on,
                temporary,
                prefix_len,
            } => {
                if self.config.ipv6.is_some() {
                    self.prefixes
                        .own(canonical(ip), &on, prefix_len, now, &mut effects);
                    self.prefixes_touched(now, &mut effects);
                }
                self.own(mac, ip, on, temporary, now, &mut effects);
            }
            Event::OwnGone { ip, on } => {
                self.prefixes.own_gone(canonical(ip), &on, &mut effects);
                self.prefixes_touched(now, &mut effects);
                self.own_gone(ip, &on, &mut effects);
            }
            Event::Advertised(advertisement) => self.advertised(advertisement, now, &mut effects),
            Event::Networks { by, networks } => {
                if let Some(lifetime) = self.config.ipv6 {
                    self.prefixes
                        .listed(&by, networks, lifetime, now, &mut effects);
                    self.prefixes_touched(now, &mut effects);
                }
            }
            Event::Unlisted { mac, ip, by } => self.unlisted(mac, ip, &by, &mut effects),
            Event::DhcpServer(_) | Event::OwnClaimed(_) | Event::LocalMacs(_) => {}
            Event::Hint(hint) => self.hint(hint, now, &mut effects),
            Event::Name(claim) => self.claim(claim, now, &mut effects),
            Event::Unnamed { name, origin } => self.unname(&name, &origin, &mut effects),
            Event::Service(offer) => {
                if let Some(offer) = self.offer(offer, now, &mut effects) {
                    if self.offers.len() >= CLAIMS_MOST {
                        self.offers.pop_front();
                    }
                    self.offers.push_back((now, offer));
                }
            }
        }
        if effects.changed {
            self.generation += 1;
        }
        effects
    }

    /// When [`Table::expire`] next has something to do.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.deadlines.peek().map(|Reverse((at, _))| *at)
    }

    /// Does what is due at `now`: drops what has ended, and probes the addresses about to.
    pub fn expire(&mut self, now: Instant) -> Effects {
        let mut effects = Effects::default();
        // This terminates: each due function keeps only what ends after `now`, and counts every
        // probe already due, so whatever it queues again is later than `now`.
        while let Some(Reverse((at, _))) = self.deadlines.peek() {
            if *at > now {
                break;
            }
            let Some(Reverse((at, deadline))) = self.deadlines.pop() else {
                break;
            };
            match deadline {
                Deadline::Address(mac, ip) => self.address_due(mac, ip, at, now, &mut effects),
                Deadline::Names(holder) => self.names_due(holder, at, now, &mut effects),
                Deadline::Services(mac) => self.services_due(mac, at, now, &mut effects),
                Deadline::Prefixes => {
                    if self.prefixes_queued == Some(at) {
                        self.prefixes_queued = None;
                        self.prefixes.expire(now, &mut effects);
                        self.prefixes_touched(now, &mut effects);
                    }
                }
            }
        }
        if effects.changed {
            self.generation += 1;
        }
        effects
    }

    /// Queues a check at `at`. An address that moves between two MACs is requeued each time, and
    /// names come and go, each leaving an entry that waits for its time. When there are far more
    /// entries than when the queue was last built, it is rebuilt from what is live, as told by the
    /// deadline stored in each state. That happens after as many pushes as there were entries, so
    /// each push costs little.
    fn queue(&mut self, at: Instant, deadline: Deadline) {
        self.deadlines.push(Reverse((at, deadline)));
        if self.deadlines.len() <= 2 * self.deadlines_live + 1024 {
            return;
        }
        let mut live = Vec::new();
        for (mac, host) in &self.hosts {
            for (ip, address) in &host.addresses {
                if let Some(at) = address.queued {
                    live.push(Reverse((at, Deadline::Address(*mac, *ip))));
                }
            }
            if let Some(at) = host.services_queued {
                live.push(Reverse((at, Deadline::Services(*mac))));
            }
        }
        for (holder, names) in &self.names {
            if let Some(at) = names.queued {
                live.push(Reverse((at, Deadline::Names(*holder))));
            }
        }
        if let Some(at) = self.prefixes_queued {
            live.push(Reverse((at, Deadline::Prefixes)));
        }
        self.deadlines = BinaryHeap::from(live);
        self.deadlines_live = self.deadlines.len();
    }

    /// The hosts as they are now.
    pub fn snapshot(&mut self) -> Snapshot {
        let mut made = Vec::new();
        let hosts = self
            .hosts
            .iter()
            .map(|(mac, state)| {
                let shown = match &state.view {
                    Some(shown) => Arc::clone(shown),
                    None => {
                        let shown = Arc::new(self.view(*mac, state));
                        made.push((*mac, Arc::clone(&shown)));
                        shown
                    }
                };
                (*mac, shown)
            })
            .collect();
        for (mac, shown) in made {
            if let Some(state) = self.hosts.get_mut(&mac) {
                state.view = Some(shown);
            }
        }
        Snapshot {
            generation: self.generation,
            hosts,
            prefixes: self.prefixes.view(),
        }
    }

    /// What the table has that the next start can take back: each way each address was seen, with
    /// when it last was, and each name with its source and expiry. This machine's own addresses are
    /// left out: the system reports them again at once.
    pub(crate) fn memory(&self) -> crate::remember::Memory {
        let mut memory = crate::remember::Memory::default();
        for (mac, host) in &self.hosts {
            for (ip, address) in &host.addresses {
                if address.own() {
                    continue;
                }
                // The records that keep the address first: a lease only adds to an address already
                // present.
                let mut records: Vec<&Record> = address.records.iter().collect();
                records.sort_by_key(|record| !record.origin.keeps());
                for record in records {
                    memory.addresses.push(crate::remember::Seen {
                        mac: *mac,
                        ip: *ip,
                        origin: record.origin.clone(),
                        last_seen: record.last_seen,
                    });
                }
            }
        }
        for (holder, names) in &self.names {
            for (name, state) in &names.names {
                for said in &state.said {
                    memory.names.push(crate::remember::Named {
                        holder: *holder,
                        name: name.clone(),
                        origin: said.origin.clone(),
                        expires: said.expires,
                    });
                }
            }
        }
        memory
    }

    /// How long an address of that family stays after it was last seen: none for a family the table
    /// leaves out.
    pub(crate) fn lifetime_of(&self, ip: IpAddr) -> Option<Duration> {
        self.lifetime(canonical(ip))
    }

    /// Whether the table knows a network the address is in: one a router advertises, a plugin
    /// reads, or this machine has.
    pub(crate) fn knows_network_of(&self, ip: IpAddr) -> bool {
        let IpAddr::V6(ip) = canonical(ip) else {
            return false;
        };
        self.standing
            .iter()
            .any(|(network, _)| network.contains(ip))
    }

    /// Queues the next time the networks change on their own, if sooner than the one queued. When a
    /// network came, went, or started or stopped being on its way out, every host is shown again,
    /// since its addresses show whether their network is on its way out.
    fn prefixes_touched(&mut self, now: Instant, effects: &mut Effects) {
        if let Some(next) = self.prefixes.next(now)
            && self.prefixes_queued.is_none_or(|queued| next < queued)
        {
            self.prefixes_queued = Some(next);
            self.queue(next, Deadline::Prefixes);
        }
        let standing = self.prefixes.standing(now);
        if standing != self.standing {
            self.standing = standing;
            effects.changed = true;
            for host in self.hosts.values_mut() {
                host.view = None;
            }
        }
    }

    /// Whether the longest network containing the address is on its way out.
    fn deprecated(&self, ip: IpAddr) -> bool {
        let IpAddr::V6(ip) = canonical(ip) else {
            return false;
        };
        self.standing
            .iter()
            .filter(|(network, _)| network.contains(ip))
            .max_by_key(|(network, _)| network.length())
            .is_some_and(|(_, out)| *out)
    }

    /// A router advertisement: its sender is a host on the link, at the MAC it gives, or one whose
    /// MAC is to be asked for, as for a solicitation; and its networks are the link's.
    fn advertised(&mut self, advertisement: Advertisement, now: Instant, effects: &mut Effects) {
        if self.config.ipv6.is_none() {
            return;
        }
        let ip = IpAddr::V6(advertisement.from);
        let on = advertisement.on.clone();
        match advertisement.mac {
            Some(mac) => {
                let origin = Origin::Protocol {
                    protocol: Protocol::Ndp,
                    way: Way::Heard,
                    on,
                };
                self.seen(Sighting::now(mac, ip, origin), now, effects);
            }
            None => self.hint(
                Hint {
                    on,
                    ip,
                    protocol: Protocol::Ndp,
                    way: Way::Heard,
                    mac: None,
                },
                now,
                effects,
            ),
        }
        self.prefixes.advertised(&advertisement, now, effects);
        self.prefixes_touched(now, effects);
    }

    /// The lifetime of an address of `ip`'s family, if the table takes that family.
    fn lifetime(&self, ip: IpAddr) -> Option<Duration> {
        match ip {
            IpAddr::V6(_) => self.config.ipv6,
            IpAddr::V4(_) => self.config.ipv4,
        }
    }

    fn seen(&mut self, sighting: Sighting, now: Instant, effects: &mut Effects) {
        let Sighting {
            mac,
            ip,
            origin,
            age,
        } = sighting;
        let ip = canonical(ip);
        let Some(lifetime) = self.lifetime(ip) else {
            return;
        };
        if !host_address(ip)
            || mac.is_zero()
            || mac.is_multicast()
            || matches!(origin, Origin::Own { .. })
        {
            return;
        }
        // Only the kernel's neighbor table gives an age, bounded by the uptime, so `now` minus it
        // is valid; the others give zero.
        let at = now.checked_sub(age).unwrap_or(now);
        let expires = at + lifetime;
        if expires <= now {
            // Seen too long ago to still be there.
            return;
        }
        if !origin.keeps() {
            // A lease only adds to an address already present, and finds none.
            if let Some(address) = self
                .hosts
                .get_mut(&mac)
                .and_then(|h| h.addresses.get_mut(&ip))
            {
                effects.changed |= record(address, origin, at, Some(expires));
                self.touched(mac, ip);
            }
            return;
        }
        let scope = origin.scope();
        if let Some(scope) = &scope
            && !age.is_zero()
            && self.outdated(mac, ip, scope, at, now)
        {
            // Another MAC has shown the address there since: a neighbor table read after it
            // changed, whose entry still has the MAC the address left.
            return;
        }

        if !self.room(mac, ip) {
            return;
        }
        let on = origin.on().cloned();
        let new = self.put(mac, ip, origin, at, Some(expires), effects);
        if let Some(scope) = scope {
            self.move_off(mac, ip, &scope, at, effects);
        }
        if let Some(on) = on {
            for waiting in self.take_hints(&on, ip, mac, now) {
                let origin = Origin::Protocol {
                    protocol: waiting.protocol,
                    way: waiting.way,
                    on: on.clone(),
                };
                self.put(mac, ip, origin, now, Some(now + lifetime), effects);
            }
        }
        if new {
            self.settle_claims(now, effects);
        }
    }

    /// Whether the host may have the address: it already has it, or neither the table nor the host
    /// is full.
    fn room(&self, mac: Mac, ip: IpAddr) -> bool {
        let host = self.hosts.get(&mac);
        if host.is_some_and(|host| host.addresses.contains_key(&ip)) {
            return true;
        }
        (self.by_ip.contains_key(&ip) || self.by_ip.len() < ADDRESSES_MOST)
            && host.is_none_or(|host| host.addresses.len() < ADDRESSES_EACH)
    }

    /// Adds the record to the host's address, creating either if missing, and returns whether the
    /// address is new.
    fn put(
        &mut self,
        mac: Mac,
        ip: IpAddr,
        origin: Origin,
        at: Instant,
        expires: Option<Instant>,
        effects: &mut Effects,
    ) -> bool {
        let host = self.hosts.entry(mac).or_default();
        let new = !host.addresses.contains_key(&ip);
        let address = host.addresses.entry(ip).or_insert_with(|| AddressState {
            records: Vec::new(),
            temporary: false,
            probed: (None, 0),
            queued: None,
        });
        if new {
            effects.notices.push(Notice::Identified {
                mac,
                ip,
                origin: origin.clone(),
            });
            self.by_ip.entry(ip).or_default().push(mac);
        }
        effects.changed |= record(address, origin, at, expires);
        if new {
            // The address's names belong to its host, or no longer belong to a host that had it
            // alone.
            self.reshow(Holder::Address(ip));
        }
        self.touched(mac, ip);
        new
    }

    /// After an address changed: its host is shown again, and the queue gets its next time.
    fn touched(&mut self, mac: Mac, ip: IpAddr) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        host.view = None;
        let Some(address) = host.addresses.get_mut(&ip) else {
            return;
        };
        if let Some(deadline) = address.deadline()
            && address.queued.is_none_or(|queued| deadline < queued)
        {
            address.queued = Some(deadline);
            self.queue(deadline, Deadline::Address(mac, ip));
        }
    }

    fn own(
        &mut self,
        mac: Mac,
        ip: IpAddr,
        on: Interface,
        temporary: bool,
        now: Instant,
        effects: &mut Effects,
    ) {
        let ip = canonical(ip);
        if self.lifetime(ip).is_none() || !host_address(ip) || mac.is_zero() || mac.is_multicast() {
            return;
        }
        let new = self.put(mac, ip, Origin::Own { on }, now, None, effects);
        if let Some(address) = self
            .hosts
            .get_mut(&mac)
            .and_then(|h| h.addresses.get_mut(&ip))
            && address.temporary != temporary
        {
            address.temporary = temporary;
            effects.changed = true;
        }
        if new {
            self.settle_claims(now, effects);
        }
    }

    fn own_gone(&mut self, ip: IpAddr, on: &Interface, effects: &mut Effects) {
        let ip = canonical(ip);
        let is = |r: &Record| matches!(&r.origin, Origin::Own { on: of } if of == on);
        let Some(mac) = self.by_ip.get(&ip).and_then(|macs| {
            macs.iter().copied().find(|mac| {
                self.hosts
                    .get(mac)
                    .and_then(|h| h.addresses.get(&ip))
                    .is_some_and(|a| a.records.iter().any(is))
            })
        }) else {
            return;
        };
        let Some(address) = self
            .hosts
            .get_mut(&mac)
            .and_then(|h| h.addresses.get_mut(&ip))
        else {
            return;
        };
        address.records.retain(|r| !is(r));
        effects.changed = true;
        if address.own() {
            // Another interface has it too.
            self.touched(mac, ip);
            return;
        }
        // The machine knows the address is gone, which is never certain for a neighbor's address:
        // whatever else saw it, saw it while it was there.
        self.remove(mac, ip, effects);
        effects.notices.push(Notice::Removed { mac, ip });
    }

    fn unlisted(&mut self, mac: Mac, ip: IpAddr, by: &Reporter, effects: &mut Effects) {
        let ip = canonical(ip);
        let Some(address) = self
            .hosts
            .get_mut(&mac)
            .and_then(|h| h.addresses.get_mut(&ip))
        else {
            return;
        };
        let listed = |r: &Record| {
            matches!(
                &r.origin,
                Origin::Reported {
                    from: Listing::Addresses,
                    ..
                }
            )
        };
        let before = address.records.len();
        address.records.retain(|r| {
            !matches!(&r.origin, Origin::Reported { by: of, from: Listing::Addresses, .. } if of == by)
        });
        if address.records.len() == before {
            return;
        }
        effects.changed = true;
        if address.own() || address.records.iter().any(listed) {
            // This machine, or another router, still has it there: such as a VRRP virtual MAC taken
            // over by the next master.
            self.touched(mac, ip);
            return;
        }
        // The router knows it is gone, as this machine knows its own: whatever else saw it, saw it
        // while it was there.
        self.remove(mac, ip, effects);
        effects.notices.push(Notice::Removed { mac, ip });
    }

    /// Removes the address from its host, and the host once it has no addresses left. Their names
    /// stay, for whichever host has them next.
    fn remove(&mut self, mac: Mac, ip: IpAddr, effects: &mut Effects) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        if host.addresses.remove(&ip).is_none() {
            return;
        }
        host.view = None;
        effects.changed = true;
        if host.addresses.is_empty() {
            // A host is its addresses: without any, it is gone.
            self.hosts.remove(&mac);
        }
        if let Some(macs) = self.by_ip.get_mut(&ip) {
            macs.retain(|m| *m != mac);
            if macs.is_empty() {
                self.by_ip.remove(&ip);
            }
        }
        // A host left with only this address has its names.
        self.reshow(Holder::Address(ip));
    }

    fn address_due(
        &mut self,
        mac: Mac,
        ip: IpAddr,
        at: Instant,
        now: Instant,
        effects: &mut Effects,
    ) {
        let Some(address) = self
            .hosts
            .get_mut(&mac)
            .and_then(|h| h.addresses.get_mut(&ip))
        else {
            return;
        };
        if address.queued != Some(at) {
            // An entry from before the address was last queued: the later entry handles it.
            return;
        }
        address.queued = None;
        let before = address.records.len();
        address
            .records
            .retain(|r| r.expires.is_none_or(|e| e > now));
        if address.records.len() != before {
            effects.changed = true;
        }
        if !address.kept() {
            self.remove(mac, ip, effects);
            effects.notices.push(Notice::Expired { mac, ip });
            return;
        }
        if address.next_probe().is_some_and(|due| due <= now) {
            // One probe, even when several probe times have passed, as on a machine that slept.
            let ends = address.keeper().and_then(|r| r.expires);
            let mut asked = if address.probed.0 == ends {
                address.probed.1
            } else {
                0
            };
            address.probed = (ends, asked);
            while address.next_probe().is_some_and(|due| due <= now) {
                asked += 1;
                address.probed = (ends, asked);
            }
            effects.requests.push(Request::Probe {
                mac,
                ip,
                on: address.interfaces(),
            });
        }
        self.touched(mac, ip);
    }

    /// Whether a MAC other than `mac` was seen with the address in the scope after `at`: if so, a
    /// sighting of `mac` at `at` is of an address that has since moved.
    fn outdated(&self, mac: Mac, ip: IpAddr, scope: &Scope, at: Instant, now: Instant) -> bool {
        self.others(mac, ip).any(|address| {
            !address.own()
                && address.records.iter().any(|r| {
                    r.origin.scope().as_ref() == Some(scope)
                        && r.expires.is_some_and(|e| e > now)
                        && r.last_seen > at
                })
        })
    }

    /// The address as hosts other than `mac` have it.
    fn others(&self, mac: Mac, ip: IpAddr) -> impl Iterator<Item = &AddressState> {
        self.by_ip
            .get(&ip)
            .into_iter()
            .flatten()
            .filter(move |other| **other != mac)
            .filter_map(move |other| self.hosts.get(other)?.addresses.get(&ip))
    }

    /// Removes the address, in the scope, from every other MAC last seen with it there before `at`:
    /// `mac` has shown it since, and an address is at one MAC at a time on a link or in a neighbor
    /// table. So the host it left loses it at once, not a lifetime later, and that host's names no
    /// longer point at another device's address: for example when a device replaces another, a
    /// container is recreated with a new MAC, or a virtual address moves to the other machine of a
    /// pair. A host that showed it just as recently keeps it too: it belongs to nobody until one of
    /// them shows it again.
    fn move_off(
        &mut self,
        mac: Mac,
        ip: IpAddr,
        scope: &Scope,
        at: Instant,
        effects: &mut Effects,
    ) {
        let others: Vec<Mac> = self
            .by_ip
            .get(&ip)
            .into_iter()
            .flatten()
            .copied()
            .filter(|other| *other != mac)
            .collect();
        for other in others {
            let Some(address) = self
                .hosts
                .get_mut(&other)
                .and_then(|h| h.addresses.get_mut(&ip))
            else {
                continue;
            };
            if address.own() {
                // This machine's own addresses never move: it knows what it has.
                continue;
            }
            let before = address.records.len();
            address
                .records
                .retain(|r| r.origin.scope().as_ref() != Some(scope) || r.last_seen >= at);
            if address.records.len() == before {
                continue;
            }
            effects.changed = true;
            if address.kept() {
                self.touched(other, ip);
            } else {
                self.remove(other, ip, effects);
            }
            let back_and_forth = self.note_move((scope.clone(), ip), other, mac, at);
            effects.notices.push(Notice::Moved {
                ip,
                from: other,
                to: mac,
                scope: scope.clone(),
                back_and_forth,
            });
        }
    }

    /// Records the move, and returns whether the log should warn: the address went back to where it
    /// came from soon after the previous move, and the log wasn't told about it recently.
    fn note_move(&mut self, key: (Scope, IpAddr), from: Mac, to: Mac, at: Instant) -> bool {
        // Only moves within the last FLAPPING are kept, so there are never more of them than the
        // table has addresses.
        let recent = |then: Instant| at.saturating_duration_since(then) <= FLAPPING;
        self.moves
            .retain(|_, m| recent(m.at) || m.warned.is_some_and(recent));
        let last = self.moves.get(&key);
        let warned = last.and_then(|m| m.warned);
        let back = last.is_some_and(|m| m.from == to && m.to == from && recent(m.at))
            && !warned.is_some_and(recent);
        self.moves.insert(
            key,
            Move {
                from,
                to,
                at,
                warned: if back { Some(at) } else { warned },
            },
        );
        back
    }

    /// The MAC that has the address, as seen on the interface if any host was seen with it there;
    /// none when two could have it.
    fn mac_at(&self, ip: IpAddr, on: &Interface) -> Option<Mac> {
        let mut local = Vec::new();
        let mut any = Vec::new();
        for mac in self.by_ip.get(&ip)? {
            let Some(address) = self.hosts.get(mac).and_then(|h| h.addresses.get(&ip)) else {
                continue;
            };
            any.push(*mac);
            if address.records.iter().any(|r| r.origin.on() == Some(on)) {
                local.push(*mac);
            }
        }
        match (local.as_slice(), any.as_slice()) {
            ([one], _) | ([], [one]) => Some(*one),
            _ => None,
        }
    }

    fn hint(&mut self, hint: Hint, now: Instant, effects: &mut Effects) {
        let ip = canonical(hint.ip);
        let Some(lifetime) = self.lifetime(ip) else {
            return;
        };
        if !host_address(ip) {
            return;
        }
        if let Some(known) = self.mac_at(ip, &hint.on) {
            if hint.mac.is_none_or(|said| said == known) {
                let origin = Origin::Protocol {
                    protocol: hint.protocol,
                    way: hint.way,
                    on: hint.on,
                };
                self.put(known, ip, origin, now, Some(now + lifetime), effects);
            }
            return;
        }
        let key = (hint.on.clone(), ip);
        let fresh = |w: &Waiting| now.saturating_duration_since(w.at) <= HINT_WAIT;
        let mut list = self.hints.remove(&key).unwrap_or_default();
        // Expired hints go first: for an address whose MAC never arrives, nothing else removes
        // them.
        list.retain(fresh);
        let first = list.is_empty();
        let ask_again = list
            .iter()
            .map(|w| w.asked)
            .max()
            .is_some_and(|asked| now.saturating_duration_since(asked) > HINT_WAIT);
        if let Some(waiting) = list
            .iter_mut()
            .find(|w| w.protocol == hint.protocol && w.way == hint.way && w.mac == hint.mac)
        {
            waiting.at = now;
            if ask_again {
                waiting.asked = now;
                effects.requests.push(Request::Resolve { ip, on: hint.on });
            }
        } else if list.len() < HINTS_EACH {
            if first && self.hints.len() >= HINTS_MOST {
                self.hints.retain(|_, list| {
                    list.retain(fresh);
                    !list.is_empty()
                });
                if self.hints.len() >= HINTS_MOST {
                    return;
                }
            }
            list.push(Waiting {
                protocol: hint.protocol,
                way: hint.way,
                mac: hint.mac,
                at: now,
                asked: now,
            });
            if first || ask_again {
                effects.requests.push(Request::Resolve { ip, on: hint.on });
            }
        }
        if !list.is_empty() {
            self.hints.insert(key, list);
        }
    }

    /// The address's hints on the interface that are for `mac` and still waiting: they become
    /// records now. Those for another MAC keep waiting.
    fn take_hints(&mut self, on: &Interface, ip: IpAddr, mac: Mac, now: Instant) -> Vec<Waiting> {
        let key = (on.clone(), ip);
        let Some(list) = self.hints.remove(&key) else {
            return Vec::new();
        };
        let (taken, kept): (Vec<_>, Vec<_>) = list
            .into_iter()
            .filter(|w| now.saturating_duration_since(w.at) <= HINT_WAIT)
            .partition(|w| w.mac.is_none_or(|said| said == mac));
        if !kept.is_empty() {
            self.hints.insert(key, kept);
        }
        taken
    }

    fn claim(&mut self, claim: Claim, now: Instant, effects: &mut Effects) {
        if self.config.names.is_none() || HostName::clean(&claim.name).is_none() {
            return;
        }
        if let Some(claim) = self.settle(claim, now, effects) {
            if self.claims.len() >= CLAIMS_MOST {
                self.claims.pop_front();
            }
            self.claims.push_back((now, claim));
        }
    }

    /// Removes the name from every MAC and address the origin gave it to, and from its waiting
    /// claims. Other sources that said it keep it.
    fn unname(&mut self, name: &str, origin: &NameOrigin, effects: &mut Effects) {
        let Some(name) = HostName::clean(name) else {
            return;
        };
        self.claims.retain(|(_, claim)| {
            claim.origin != *origin || HostName::clean(&claim.name).as_ref() != Some(&name)
        });
        let holders: Vec<Holder> = self
            .names
            .iter()
            .filter(|(_, names)| {
                names
                    .names
                    .get(&name)
                    .is_some_and(|state| state.said.iter().any(|said| said.origin == *origin))
            })
            .map(|(holder, _)| *holder)
            .collect();
        for holder in holders {
            self.withdraw(holder, &name, origin, effects);
        }
    }

    /// Removes what the origin said about the name from this holder only: the name goes once
    /// nothing else says it.
    fn withdraw(
        &mut self,
        holder: Holder,
        name: &HostName,
        origin: &NameOrigin,
        effects: &mut Effects,
    ) {
        let shown = self.shows(holder);
        let Some(names) = self.names.get_mut(&holder) else {
            return;
        };
        let Some(state) = names.names.get_mut(name) else {
            return;
        };
        let before = state.said.len();
        state.said.retain(|said| said.origin != *origin);
        state.of.retain(|(said, _)| said != origin);
        if state.said.len() == before {
            return;
        }
        effects.changed |= shown;
        let gone = state.said.is_empty().then_some(state.last);
        self.reshow(holder);
        let Some(last) = gone else {
            return;
        };
        if let Some(names) = self.names.get_mut(&holder) {
            names.names.remove(name);
            if names.names.is_empty() {
                self.names.remove(&holder);
            }
        }
        self.said.remove(&(last, holder, name.clone()));
        effects.notices.push(Notice::NameWithdrawn {
            of: holder,
            name: name.clone(),
            origin: origin.clone(),
        });
    }

    /// Removes the address from those the origin said the name refers to: the name leaves the
    /// holder once the origin claims it for none of the host's remaining addresses. A host that
    /// drops one of its addresses, as a phone drops a temporary one, says goodbye to that address's
    /// record only, and keeps its name on the others.
    fn goodbye(
        &mut self,
        holder: Holder,
        name: &HostName,
        origin: &NameOrigin,
        about: IpAddr,
        effects: &mut Effects,
    ) {
        let Holder::Mac(mac) = holder else {
            return self.withdraw(holder, name, origin, effects);
        };
        let Some(state) = self
            .names
            .get_mut(&holder)
            .and_then(|names| names.names.get_mut(name))
        else {
            return;
        };
        let has = |ip: &IpAddr| {
            self.hosts
                .get(&mac)
                .is_some_and(|host| host.addresses.contains_key(ip))
        };
        state
            .of
            .retain(|(said, ip)| said != origin || (*ip != about && has(ip)));
        if state.of.iter().any(|(said, _)| said == origin) {
            return;
        }
        self.withdraw(holder, name, origin, effects);
    }

    /// Retries the waiting claims: an address arrived, which may tell whose they are.
    fn settle_claims(&mut self, now: Instant, effects: &mut Effects) {
        let offers = std::mem::take(&mut self.offers);
        for (at, offer) in offers {
            if now.saturating_duration_since(at) > CLAIM_WAIT {
                continue;
            }
            if let Some(offer) = self.offer(offer, now, effects) {
                self.offers.push_back((at, offer));
            }
        }
        let waiting = std::mem::take(&mut self.claims);
        for (at, claim) in waiting {
            if now.saturating_duration_since(at) > CLAIM_WAIT {
                continue;
            }
            if let Some(claim) = self.settle(claim, now, effects) {
                self.claims.push_back((at, claim));
            }
        }
    }

    /// Keeps the name for the MAC or address the claim is for. Returns the claim when the table
    /// can't tell yet whose it is: for a sender whose MAC it doesn't have.
    fn settle(&mut self, claim: Claim, now: Instant, effects: &mut Effects) -> Option<Claim> {
        let about = match &claim.whose {
            Whose::Sender { about, .. } => Some(canonical(*about)),
            Whose::Mac(_) | Whose::Address(_) => None,
        };
        let holder = match &claim.whose {
            Whose::Mac(mac) => {
                if mac.is_zero() || mac.is_multicast() {
                    return None;
                }
                Holder::Mac(*mac)
            }
            Whose::Sender {
                on,
                from,
                about,
                via,
            } => {
                let (from, about) = (canonical(*from), canonical(*about));
                let Some(sender) = self.mac_at(from, on) else {
                    return Some(claim);
                };
                if via.is_some_and(|via| via != sender) {
                    // Sent from a MAC other than the one that has the address: it names nobody.
                    return None;
                }
                if about != from {
                    let Some(owner) = self.mac_at(about, on) else {
                        return Some(claim);
                    };
                    if owner != sender {
                        // A record about another host: it names nobody.
                        return None;
                    }
                }
                Holder::Mac(sender)
            }
            Whose::Address(ip) => {
                let ip = canonical(*ip);
                if !host_address(ip) {
                    return None;
                }
                Holder::Address(ip)
            }
        };
        // No name: nothing to keep or wait for.
        let name = HostName::clean(&claim.name)?;
        match claim.lifetime {
            Some(Duration::ZERO) => match about {
                Some(about) => self.goodbye(holder, &name, &claim.origin, about, effects),
                None => self.withdraw(holder, &name, &claim.origin, effects),
            },
            _ => self.name(holder, name, claim, about, now, effects),
        }
        None
    }

    /// Keeps the service for the host with the address it was announced from, or removes it on a
    /// goodbye. Returns the offer when the table can't tell yet whose it is.
    fn offer(&mut self, offer: Offer, now: Instant, effects: &mut Effects) -> Option<Offer> {
        let from = canonical(offer.from);
        let Some(mac) = self.mac_at(from, &offer.on) else {
            // A goodbye from a host the table doesn't have removes nothing.
            return (offer.lifetime != Some(Duration::ZERO)).then_some(offer);
        };
        let host = self.hosts.get_mut(&mac)?;
        let key = (
            offer.service.kind.clone(),
            offer.service.instance.to_lowercase(),
        );
        let lifetime = match offer.lifetime {
            Some(Duration::ZERO) => {
                // A pointer's goodbye carries the instance only as DNS name text, with `?` for each
                // non-ASCII byte: it removes the service whose name folds to it.
                let folded = fold(&key.1);
                let before = host.services.len();
                host.services
                    .retain(|(kind, instance), _| *kind != key.0 || fold(instance) != folded);
                if host.services.len() != before {
                    host.view = None;
                    effects.changed = true;
                }
                return None;
            }
            Some(lifetime) => lifetime.max(SHORTEST_SERVICE),
            None => self.config.names.unwrap_or(SERVICE_DEFAULT),
        };
        // A lifetime from the network is a u32 TTL in seconds, at most about 136 years, which the
        // clock's i64 seconds can hold. Even kept that long, a service still goes with its host.
        let expires = now + lifetime;
        match host.services.get_mut(&key) {
            Some(service) => {
                if service.service != offer.service || !service.on.contains(&offer.on) {
                    effects.changed = true;
                    host.view = None;
                }
                service.service = offer.service;
                if !service.on.contains(&offer.on) {
                    service.on.push(offer.on);
                }
                service.last_seen = now;
                service.expires = service.expires.max(expires);
            }
            None => {
                if host.services.len() >= SERVICES_EACH {
                    let first = host
                        .services
                        .iter()
                        .min_by_key(|(_, s)| s.expires)
                        .map(|(key, _)| key.clone());
                    if let Some(first) = first {
                        host.services.remove(&first);
                    }
                }
                host.services.insert(
                    key,
                    Service {
                        service: offer.service,
                        on: vec![offer.on],
                        first_seen: now,
                        last_seen: now,
                        expires,
                    },
                );
                host.view = None;
                effects.changed = true;
            }
        }
        // A snapshot that shows the service shows when it ends.
        host.view = None;
        let next = host.services.values().map(|s| s.expires).min();
        if let Some(next) = next
            && host.services_queued.is_none_or(|queued| next < queued)
        {
            host.services_queued = Some(next);
            self.queue(next, Deadline::Services(mac));
        }
        None
    }

    fn services_due(&mut self, mac: Mac, at: Instant, now: Instant, effects: &mut Effects) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        if host.services_queued != Some(at) {
            return;
        }
        host.services_queued = None;
        let before = host.services.len();
        host.services.retain(|_, s| s.expires > now);
        if host.services.len() != before {
            host.view = None;
            effects.changed = true;
        }
        if let Some(next) = host.services.values().map(|s| s.expires).min() {
            host.services_queued = Some(next);
            self.queue(next, Deadline::Services(mac));
        }
    }

    /// Whether a host currently shows the holder's names.
    fn shows(&self, holder: Holder) -> bool {
        match holder {
            Holder::Mac(mac) => self.hosts.contains_key(&mac),
            Holder::Address(ip) => self.by_ip.get(&ip).is_some_and(|macs| macs.len() == 1),
        }
    }

    /// After the holder's names changed, or whether a host has them: the hosts that may show them
    /// are shown again.
    fn reshow(&mut self, holder: Holder) {
        match holder {
            Holder::Mac(mac) => {
                if let Some(host) = self.hosts.get_mut(&mac) {
                    host.view = None;
                }
            }
            Holder::Address(ip) => {
                if !self.names.contains_key(&holder) {
                    return;
                }
                for mac in self.by_ip.get(&ip).into_iter().flatten() {
                    if let Some(host) = self.hosts.get_mut(mac) {
                        host.view = None;
                    }
                }
            }
        }
    }

    fn name(
        &mut self,
        holder: Holder,
        name: HostName,
        claim: Claim,
        about: Option<IpAddr>,
        now: Instant,
        effects: &mut Effects,
    ) {
        let Claim {
            origin, lifetime, ..
        } = claim;
        let Some(default) = self.config.names else {
            return;
        };
        // A lifetime from the network is a TTL or a lease's u32 seconds, at most about 136 years,
        // which the clock's i64 seconds can hold; the configured one is bounded in `new`.
        let expires = now + lifetime.map_or(default, |lifetime| lifetime.max(SHORTEST_NAME));
        let shown = self.shows(holder);
        let names = self.names.entry(holder).or_default();
        let new = !names.names.contains_key(&name);
        if new {
            effects.notices.push(Notice::Named {
                of: holder,
                name: name.clone(),
                origin: origin.clone(),
            });
        }
        let state = names.names.entry(name.clone()).or_insert(NameState {
            said: Vec::new(),
            first_seen: now,
            last: now,
            of: BTreeSet::new(),
        });
        if let Some(about) = about {
            state.of.insert((origin.clone(), about));
        }
        if let Holder::Mac(mac) = holder {
            // Addresses the host no longer has are dropped when the name is said again; otherwise a
            // host that cycles through temporary addresses while keeping its name would keep them
            // all.
            let host = self.hosts.get(&mac);
            state
                .of
                .retain(|(_, ip)| host.is_some_and(|host| host.addresses.contains_key(ip)));
        }
        self.said.remove(&(state.last, holder, name.clone()));
        state.last = state.last.max(now);
        self.said.insert((state.last, holder, name));
        match state.said.iter_mut().find(|s| s.origin == origin) {
            Some(said) => {
                said.last_seen = now;
                said.expires = expires;
            }
            None => {
                state.said.push(Said {
                    origin,
                    first_seen: now,
                    last_seen: now,
                    expires,
                });
                effects.changed |= shown;
            }
        }
        self.reshow(holder);
        self.names_touched(holder);
        self.crowded(effects);
    }

    /// Drops the oldest names while there are too many. Every change to `names` updates `said` too:
    /// the old (last, holder, name) key is removed before the new one is added.
    fn crowded(&mut self, effects: &mut Effects) {
        while self.said.len() > NAMES_MOST {
            let Some((_, holder, name)) = self.said.pop_first() else {
                break;
            };
            effects.changed |= self.shows(holder);
            self.reshow(holder);
            if let Some(names) = self.names.get_mut(&holder) {
                names.names.remove(&name);
                if names.names.is_empty() {
                    self.names.remove(&holder);
                }
            }
            effects
                .notices
                .push(Notice::NameDropped { of: holder, name });
        }
    }

    fn names_touched(&mut self, holder: Holder) {
        let Some(names) = self.names.get_mut(&holder) else {
            return;
        };
        let next = names
            .names
            .values()
            .flat_map(|n| &n.said)
            .map(|s| s.expires)
            .min();
        if let Some(next) = next
            && names.queued.is_none_or(|queued| next < queued)
        {
            names.queued = Some(next);
            self.queue(next, Deadline::Names(holder));
        }
    }

    fn names_due(&mut self, holder: Holder, at: Instant, now: Instant, effects: &mut Effects) {
        let shown = self.shows(holder);
        let Some(names) = self.names.get_mut(&holder) else {
            return;
        };
        if names.queued != Some(at) {
            return;
        }
        names.queued = None;
        let mut gone = Vec::new();
        let mut changed = false;
        for (name, state) in &mut names.names {
            let before = state.said.len();
            state.said.retain(|s| s.expires > now);
            changed |= state.said.len() != before;
            let said = &state.said;
            state
                .of
                .retain(|(origin, _)| said.iter().any(|s| s.origin == *origin));
            if state.said.is_empty() {
                gone.push((state.last, name.clone()));
            }
        }
        for (last, name) in gone {
            names.names.remove(&name);
            self.said.remove(&(last, holder, name.clone()));
            effects
                .notices
                .push(Notice::NameExpired { of: holder, name });
        }
        if names.names.is_empty() {
            // Nothing is left to check: the entry goes, and its deadline with it.
            effects.changed |= changed && shown;
            self.reshow(holder);
            self.names.remove(&holder);
            return;
        }
        if changed {
            effects.changed |= shown;
            self.reshow(holder);
        }
        self.names_touched(holder);
    }

    /// The host as a snapshot shows it: its addresses, and the names of its MAC and of each address
    /// only it has.
    fn view(&self, mac: Mac, state: &HostState) -> Host {
        let mut names: BTreeMap<HostName, Name> = BTreeMap::new();
        let holders = std::iter::once(Holder::Mac(mac)).chain(
            state
                .addresses
                .keys()
                .map(|ip| Holder::Address(*ip))
                .filter(|holder| self.shows(*holder)),
        );
        for holder in holders {
            let Some(held) = self.names.get(&holder) else {
                continue;
            };
            for (name, state) in &held.names {
                let Some(expires) = state.said.iter().map(|s| s.expires).max() else {
                    continue;
                };
                let shown = names.entry(name.clone()).or_insert_with(|| Name {
                    name: name.clone(),
                    said: Vec::new(),
                    first_seen: state.first_seen,
                    expires,
                });
                shown.first_seen = shown.first_seen.min(state.first_seen);
                shown.expires = shown.expires.max(expires);
                for said in &state.said {
                    match shown.said.iter_mut().find(|s| s.origin == said.origin) {
                        // Said for both the MAC and an address: the latest is shown.
                        Some(other) if other.expires < said.expires => *other = said.clone(),
                        Some(_) => {}
                        None => shown.said.push(said.clone()),
                    }
                }
            }
        }
        Host {
            mac,
            addresses: state
                .addresses
                .iter()
                .map(|(ip, a)| {
                    (
                        *ip,
                        Address {
                            ip: *ip,
                            records: a.records.clone(),
                            expires: a.expires(),
                            own: a.own(),
                            temporary: a.temporary,
                            deprecated: self.deprecated(*ip),
                            probes: a.asked(),
                        },
                    )
                })
                .collect(),
            names,
            services: state.services.values().cloned().collect(),
        }
    }
}

/// Adds the record to the address, or refreshes the existing one, and returns whether it is new. An
/// existing record is refreshed to `at` if that is later, and ends when the latest sighting says:
/// an older sighting never shortens it.
fn record(
    address: &mut AddressState,
    origin: Origin,
    at: Instant,
    expires: Option<Instant>,
) -> bool {
    match address.records.iter_mut().find(|r| r.origin == origin) {
        Some(record) => {
            if at >= record.last_seen {
                record.last_seen = at;
                record.expires = expires;
            }
            false
        }
        None => {
            address.records.push(Record {
                origin,
                first_seen: at,
                last_seen: at,
                expires,
            });
            true
        }
    }
}

/// The address as the table keeps it: an IPv4-mapped IPv6 address becomes the IPv4 one.
fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Whether a host can have the address: not the unspecified address, a multicast one, or loopback.
fn host_address(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;

/// An instance name as DNS name text: in lower case, with `?` for each byte that is a dot, or
/// neither printable ASCII nor a space.
fn fold(instance: &str) -> String {
    instance
        .bytes()
        .map(|byte| {
            if (byte.is_ascii_graphic() || byte == b' ') && byte != b'.' {
                char::from(byte.to_ascii_lowercase())
            } else {
                '?'
            }
        })
        .collect()
}
