//! The table of hosts: what was seen, until when it stays, and whose each address is.
//!
//! It is a state machine with no I/O and no clock of its own: every call is given the time. One
//! task owns it, see [`crate::run`], and nothing else touches it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::model::{
    Address, Claim, Config, Effects, Event, Hint, Host, Interface, Name, NameOrigin, Notice,
    Origin, Protocol, Record, Request, Said, Scope, Sighting, Snapshot, Way, Whose,
};
use crate::{HostName, Mac};

/// How long a hint waits for its address's MAC. The solicitation it leads to is answered in a
/// second, and what never is goes.
const HINT_WAIT: Duration = Duration::from_secs(10);
/// How many addresses have hints waiting at once, and how many wait for one address: messages
/// made up, each of another address or another MAC, fill no more than that.
const HINTS_MOST: usize = 1024;
const HINTS_EACH: usize = 32;

/// How long a name waits for its host: the addresses may be on their way to the table.
const CLAIM_WAIT: Duration = Duration::from_secs(30);
const CLAIMS_MOST: usize = 256;

/// How soon after a move one back counts as the address going back and forth, and how often
/// the log is told of it: once in that time, of each address.
const FLAPPING: Duration = Duration::from_secs(600);

/// When an address is asked for before it expires: after these parts of its lifetime with
/// nothing seen of it.
const PROBES: [(u32, u32); 3] = [(2, 3), (3, 4), (4, 5)];

pub struct Table {
    config: Config,
    hosts: BTreeMap<Mac, HostState>,
    /// The hosts that have each address: almost always one.
    by_ip: HashMap<IpAddr, Vec<Mac>>,
    /// What is to be looked at, and when. An entry may be out of date: what it names is looked
    /// at again when it comes up, and tells its own time.
    deadlines: BinaryHeap<Reverse<(Instant, Deadline)>>,
    hints: HashMap<(Interface, IpAddr), Vec<Waiting>>,
    claims: VecDeque<(Instant, Claim)>,
    moves: HashMap<(Scope, IpAddr), Move>,
    generation: u64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Deadline {
    Address(Mac, IpAddr),
    Names(Mac),
}

#[derive(Default)]
struct HostState {
    addresses: BTreeMap<IpAddr, AddressState>,
    names: BTreeMap<HostName, NameState>,
    /// The time of the entry of the queue that looks at the names next.
    names_queued: Option<Instant>,
    /// The host as the last snapshot showed it, while nothing of it changed since.
    view: Option<Arc<Host>>,
}

struct AddressState {
    records: Vec<Record>,
    temporary: bool,
    /// The probes asked of the record that keeps the address, told by when that record ends,
    /// and how many.
    probed: (Option<Instant>, usize),
    queued: Option<Instant>,
}

struct NameState {
    said: Vec<Said>,
    first_seen: Instant,
}

struct Waiting {
    protocol: Protocol,
    way: Way,
    mac: Option<Mac>,
    at: Instant,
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

    /// When the address leaves the table: when the last record that keeps it ends. None, of one
    /// of this machine's.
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

    /// The record that keeps the address longest, of one that expires.
    fn keeper(&self) -> Option<&Record> {
        if self.own() {
            return None;
        }
        self.records
            .iter()
            .filter(|r| r.origin.keeps() && r.expires.is_some())
            .max_by_key(|r| r.expires)
    }

    /// When the next probe is due, of those not asked yet.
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

    /// When the address is to be looked at next: a record of it ends, or a probe is due.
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

impl Table {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            hosts: BTreeMap::new(),
            by_ip: HashMap::new(),
            deadlines: BinaryHeap::new(),
            hints: HashMap::new(),
            claims: VecDeque::new(),
            moves: HashMap::new(),
            generation: 0,
        }
    }

    /// Takes in what the discovery saw, at `now`.
    pub fn apply(&mut self, event: Event, now: Instant) -> Effects {
        let mut effects = Effects::default();
        match event {
            Event::Seen(sighting) => self.seen(sighting, now, &mut effects),
            Event::Own {
                mac,
                ip,
                on,
                temporary,
            } => self.own(mac, ip, on, temporary, now, &mut effects),
            Event::OwnGone { ip, on } => self.own_gone(ip, &on, &mut effects),
            Event::Hint(hint) => self.hint(hint, now, &mut effects),
            Event::Name(claim) => self.claim(claim, now, &mut effects),
            Event::Unnamed { name, origin } => self.unname(&name, &origin, &mut effects),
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

    /// Does what is due at `now`: drops what ended, and asks for the addresses about to.
    pub fn expire(&mut self, now: Instant) -> Effects {
        let mut effects = Effects::default();
        while let Some(Reverse((at, _))) = self.deadlines.peek() {
            if *at > now {
                break;
            }
            let Some(Reverse((at, deadline))) = self.deadlines.pop() else {
                break;
            };
            match deadline {
                Deadline::Address(mac, ip) => self.address_due(mac, ip, at, now, &mut effects),
                Deadline::Names(mac) => self.names_due(mac, at, now, &mut effects),
            }
        }
        if effects.changed {
            self.generation += 1;
        }
        effects
    }

    /// The hosts as they are now.
    pub fn snapshot(&mut self) -> Snapshot {
        let hosts = self
            .hosts
            .iter_mut()
            .map(|(mac, state)| {
                let shown = match &state.view {
                    Some(shown) => Arc::clone(shown),
                    None => Arc::new(view(*mac, state)),
                };
                state.view = Some(Arc::clone(&shown));
                (*mac, shown)
            })
            .collect();
        Snapshot {
            generation: self.generation,
            hosts,
        }
    }

    /// The lifetime of an address of the family of `ip`, if the table takes the family.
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
        let at = now.checked_sub(age).unwrap_or(now);
        let expires = at + lifetime;
        if expires <= now {
            // Seen too long ago to be there.
            return;
        }
        if !origin.keeps() {
            // A lease says more of an address that is there, and finds none.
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
            // Another MAC showed the address there since: a neighbor table read later than it
            // changed, whose entry still has the MAC the address left.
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

    /// Adds the record to the address of the host, making either if it isn't there, and tells
    /// whether the address is new.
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
        self.touched(mac, ip);
        new
    }

    /// After an address changed: its host is shown again, and the queue has its next time.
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
            self.deadlines
                .push(Reverse((deadline, Deadline::Address(mac, ip))));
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
        // The machine knows it gone, which no neighbor's address ever is: whatever else saw it,
        // saw it while it was there.
        self.remove(mac, ip, effects);
        effects.notices.push(Notice::Removed { mac, ip });
    }

    /// Takes the address out of its host, and the host with its names once it has none.
    fn remove(&mut self, mac: Mac, ip: IpAddr, effects: &mut Effects) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        if host.addresses.remove(&ip).is_none() {
            return;
        }
        host.view = None;
        effects.changed = true;
        if let Some(macs) = self.by_ip.get_mut(&ip) {
            macs.retain(|m| *m != mac);
            if macs.is_empty() {
                self.by_ip.remove(&ip);
            }
        }
        if host.addresses.is_empty() {
            // A host is its addresses: without any, it is gone, and its names with it.
            if let Some(host) = self.hosts.remove(&mac) {
                effects.notices.extend(
                    host.names
                        .into_keys()
                        .map(|name| Notice::NameRemoved { mac, name }),
                );
            }
        }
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
            // An entry of before the address was last queued: the later one looks at it.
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
            // One probe, also when the times of several passed: of a machine that slept.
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

    /// Whether a MAC other than `mac` was seen with the address in the scope later than `at`: a
    /// sighting of `mac` then is of an address that moved since.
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

    /// The address as the hosts other than `mac` have it.
    fn others(&self, mac: Mac, ip: IpAddr) -> impl Iterator<Item = &AddressState> {
        self.by_ip
            .get(&ip)
            .into_iter()
            .flatten()
            .filter(move |other| **other != mac)
            .filter_map(move |other| self.hosts.get(other)?.addresses.get(&ip))
    }

    /// Takes the address, in the scope, off every other MAC that was last seen with it there
    /// before `at`: `mac` showed it since, and an address is at one MAC of a link, and of a
    /// neighbor table, at a time. So the host it left loses it at once, not a lifetime later,
    /// and its names no longer give the address of another: as when a device takes the place of
    /// another, a container is made again with a new MAC, or a virtual address goes to the other
    /// machine of a pair. A host that showed it as late keeps it too: it is nobody's, until one
    /// of them shows it again.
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
                // This machine's own never moves: it knows what it has.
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

    /// Keeps the move, and tells whether the log is to warn of it: the address went back to
    /// where it came from, soon after the move before, and the log wasn't told of it lately.
    fn note_move(&mut self, key: (Scope, IpAddr), from: Mac, to: Mac, at: Instant) -> bool {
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

    /// The MAC that has the address, as seen on the interface if any host was seen with it
    /// there, and none when two could be it.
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
        // Those that waited too long go first: of an address whose MAC never comes, nothing
        // else takes them out.
        list.retain(fresh);
        let first = list.is_empty();
        if let Some(waiting) = list
            .iter_mut()
            .find(|w| w.protocol == hint.protocol && w.way == hint.way && w.mac == hint.mac)
        {
            waiting.at = now;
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
            });
            if first {
                effects.requests.push(Request::Resolve { ip, on: hint.on });
            }
        }
        if !list.is_empty() {
            self.hints.insert(key, list);
        }
    }

    /// The hints of the address on the interface that are of `mac`, and still wait: they are
    /// records of it now. Those of another MAC wait on.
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

    /// Takes the name from every host that origin gave it to, and from its claims that wait.
    fn unname(&mut self, name: &str, origin: &NameOrigin, effects: &mut Effects) {
        let Some(name) = HostName::clean(name) else {
            return;
        };
        self.claims.retain(|(_, claim)| {
            claim.origin != *origin || HostName::clean(&claim.name).as_ref() != Some(&name)
        });
        for (mac, host) in &mut self.hosts {
            let Some(state) = host.names.get_mut(&name) else {
                continue;
            };
            let before = state.said.len();
            state.said.retain(|said| said.origin != *origin);
            if state.said.len() == before {
                continue;
            }
            effects.changed = true;
            host.view = None;
            if state.said.is_empty() {
                host.names.remove(&name);
                effects.notices.push(Notice::NameWithdrawn {
                    mac: *mac,
                    name: name.clone(),
                    origin: origin.clone(),
                });
            }
        }
    }

    /// Tries the claims that wait again: an address came, which may tell whose they are.
    fn settle_claims(&mut self, now: Instant, effects: &mut Effects) {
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

    /// Gives the name to the host the claim is of, if the table tells whose it is. It gives the
    /// claim back when the table can't tell yet.
    fn settle(&mut self, claim: Claim, now: Instant, effects: &mut Effects) -> Option<Claim> {
        let mac = match &claim.whose {
            Whose::Mac(mac) => {
                if !self.hosts.contains_key(mac) {
                    return Some(claim);
                }
                *mac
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
                    // Said from another MAC than the one that has the address: it names nobody.
                    return None;
                }
                if about != from {
                    let Some(owner) = self.mac_at(about, on) else {
                        return Some(claim);
                    };
                    if owner != sender {
                        // Another host's record: it names nobody.
                        return None;
                    }
                }
                sender
            }
            Whose::Address(ip) => {
                let owners = self.by_ip.get(&canonical(*ip)).map(|macs| {
                    macs.iter()
                        .filter(|mac| self.hosts.contains_key(mac))
                        .collect::<Vec<_>>()
                });
                match owners.as_deref() {
                    Some([one]) => **one,
                    _ => return Some(claim),
                }
            }
        };
        let (Some(name), Some(lifetime)) = (HostName::clean(&claim.name), self.config.names) else {
            return None;
        };
        self.name(mac, name, claim.origin, now, now + lifetime, effects);
        None
    }

    fn name(
        &mut self,
        mac: Mac,
        name: HostName,
        origin: NameOrigin,
        now: Instant,
        expires: Instant,
        effects: &mut Effects,
    ) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        host.view = None;
        let new = !host.names.contains_key(&name);
        let state = host.names.entry(name.clone()).or_insert_with(|| NameState {
            said: Vec::new(),
            first_seen: now,
        });
        if new {
            effects.notices.push(Notice::Named {
                mac,
                name,
                origin: origin.clone(),
            });
        }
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
                effects.changed = true;
            }
        }
        self.names_touched(mac);
    }

    fn names_touched(&mut self, mac: Mac) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        let next = host
            .names
            .values()
            .flat_map(|n| &n.said)
            .map(|s| s.expires)
            .min();
        if let Some(next) = next
            && host.names_queued.is_none_or(|queued| next < queued)
        {
            host.names_queued = Some(next);
            self.deadlines.push(Reverse((next, Deadline::Names(mac))));
        }
    }

    fn names_due(&mut self, mac: Mac, at: Instant, now: Instant, effects: &mut Effects) {
        let Some(host) = self.hosts.get_mut(&mac) else {
            return;
        };
        if host.names_queued != Some(at) {
            return;
        }
        host.names_queued = None;
        let mut gone = Vec::new();
        for (name, state) in &mut host.names {
            let before = state.said.len();
            state.said.retain(|s| s.expires > now);
            if state.said.len() != before {
                effects.changed = true;
                host.view = None;
            }
            if state.said.is_empty() {
                gone.push(name.clone());
            }
        }
        for name in gone {
            host.names.remove(&name);
            effects.notices.push(Notice::NameExpired { mac, name });
        }
        self.names_touched(mac);
    }
}

/// Adds the record to the address, or sees the one there again, and tells whether it is new. A
/// record seen before is seen again at `at` if that is later, and ends when the latest sighting
/// says: an older one never shortens it.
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

fn view(mac: Mac, state: &HostState) -> Host {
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
                    },
                )
            })
            .collect(),
        names: state
            .names
            .iter()
            .filter_map(|(name, n)| {
                let expires = n.said.iter().map(|s| s.expires).max()?;
                Some((
                    name.clone(),
                    Name {
                        name: name.clone(),
                        said: n.said.clone(),
                        first_seen: n.first_seen,
                        expires,
                    },
                ))
            })
            .collect(),
    }
}

/// The address as the table keeps it: an IPv4 one written as IPv6 is the IPv4 one.
fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Whether a host can have the address: not the unspecified one, nor a group's, nor loopback.
fn host_address(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;
