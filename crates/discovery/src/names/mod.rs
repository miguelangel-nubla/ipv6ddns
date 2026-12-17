//! Host names: which host to ask for its name, with which protocol and when, and what each
//! protocol's answer means. The host table decides whose a name is: see [`Whose`].
//!
//! [`Whose`]: crate::Whose

pub mod ask;
pub mod fetch;
pub mod mdns;
pub mod netbios;
pub mod pointer;
pub mod upnp;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) mod worker;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use tokio::time::Instant;

use crate::Mac;
use crate::model::{Host, Interface, Name, NameOrigin, Protocol, Snapshot};

/// The protocols a host is asked for its name with, in the order tried. LLMNR is last: every host
/// on the link hears its question, and any of them can answer it.
const ORDER: [Protocol; 4] = [
    Protocol::Mdns,
    Protocol::Dns,
    Protocol::Netbios,
    Protocol::Llmnr,
];
/// How long a protocol has to answer before the next is tried.
const STEP: Duration = Duration::from_secs(2);
/// The most questions per second, across all hosts, including description documents fetched again.
pub const EACH_SECOND: u32 = 10;
/// How many times longer a host waits before a protocol asks it again, for each unanswered round
/// past the first.
const BACKOFF: u32 = 4;
/// The longest a host waits before a protocol asks it again, or `rediscover` if that is longer.
const LONGEST: Duration = Duration::from_secs(6 * 3600);
/// How many rounds a protocol is tried on a link where nobody has ever answered it, before it is
/// tried there only every `LONGEST`.
const SILENT_ROUNDS: u32 = 3;
/// How many name-giving description documents are kept, to fetch again.
const DOCUMENTS_MOST: usize = 1024;

/// A question for the name of the host with an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub protocol: Protocol,
    pub ip: IpAddr,
    /// The interface the host was seen on with it: none for reverse DNS, which asks a server.
    pub on: Option<Interface>,
}

/// A host's progress through the questions.
#[derive(Debug)]
struct Round {
    /// The protocol tried next, in [`ORDER`].
    step: usize,
    /// How many rounds were asked: each round asks about another of the host's addresses.
    turn: usize,
    next: Instant,
}

/// How a host answered a protocol: kept as long as the host is, whether or not it gave a name.
#[derive(Debug, Default, Clone, Copy)]
struct Try {
    /// When the protocol last asked it.
    asked: Option<Instant>,
    /// How many times in a row it was asked and didn't answer.
    misses: u32,
}

/// How a host answered each protocol, given the addresses it had.
#[derive(Debug)]
struct Tries {
    /// The host's addresses. When they change, a host that never answered is asked as if new.
    addresses: Vec<IpAddr>,
    protocols: [Try; ORDER.len()],
}

/// A device's description document that gave its name, fetched again before that name expires: a
/// device that answers a search once is not searched for again.
#[derive(Debug)]
struct Document {
    fetch: upnp::Fetch,
    /// When it may be fetched next.
    next: Instant,
}

/// Which host is asked for its name, and when.
///
/// A host is asked while it has no name that will last a while yet: by each protocol in turn, until
/// one answers, and again a `rediscover` later. A name lasts while more than half its lifetime is
/// left, or more than three `rediscover`s if that is shorter, and a host with a name is asked again
/// at most a third of its lifetime later. So a host that only keeps its name by being asked is
/// asked twice before it expires, and one lost answer doesn't lose it. This machine is never asked.
///
/// A host that doesn't answer a protocol is asked by it less often: after an unanswered round, it
/// waits `BACKOFF` times longer for each further round, up to `LONGEST`, until it answers or
/// its addresses change. A protocol nobody on a link has ever answered is, after `SILENT_ROUNDS`
/// rounds, asked of each host there once every `LONGEST`.
///
/// The document that gave a device's name is fetched again on the same schedule.
#[derive(Debug)]
pub struct Plan {
    rediscover: Duration,
    /// How long a name stays after it was last said.
    lifetime: Duration,
    /// Whether there are DNS servers to ask.
    dns: bool,
    /// Whether to ask about IPv4 addresses.
    ipv4: bool,
    rounds: HashMap<Mac, Round>,
    tries: HashMap<Mac, Tries>,
    /// The protocols anyone has ever answered on each link, or, for reverse DNS, the servers.
    answered: HashSet<(Protocol, Option<Interface>)>,
    /// When each protocol was first asked on each link, or of the servers.
    first_asked: HashMap<(Protocol, Option<Interface>), Instant>,
    /// The generation of the snapshot the answers were last read from.
    read: Option<u64>,
    documents: HashMap<(Protocol, u32, Ipv6Addr), Document>,
    allowance: u32,
    refilled: Instant,
}

impl Plan {
    pub fn new(
        rediscover: Duration,
        lifetime: Duration,
        dns: bool,
        ipv4: bool,
        now: Instant,
    ) -> Self {
        Self {
            rediscover,
            lifetime,
            dns,
            ipv4,
            rounds: HashMap::new(),
            tries: HashMap::new(),
            answered: HashSet::new(),
            first_asked: HashMap::new(),
            read: None,
            documents: HashMap::new(),
            allowance: EACH_SECOND,
            refilled: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        if now.saturating_duration_since(self.refilled) >= Duration::from_secs(1) {
            self.allowance = EACH_SECOND;
            self.refilled = now;
        }
    }

    /// How long the name lasts after it was said: as long as the longest-lived claim that names the
    /// address says, or the name lifetime.
    fn lasts(&self, name: &Name) -> Duration {
        names_the_address(name).map_or(self.lifetime, |said| {
            said.expires.saturating_duration_since(said.last_seen)
        })
    }

    /// Whether the name will last a while yet, so it isn't asked for: by a claim that names the
    /// address. An mDNS address record that goes on being announced doesn't keep the host from
    /// being asked again before the host's own answer expires.
    fn stays(&self, name: &Name, now: Instant) -> bool {
        names_the_address(name).is_some_and(|said| {
            said.expires
                .min(name.expires)
                .saturating_duration_since(now)
                > (self.rediscover * 3).min(self.lasts(name) / 2)
        })
    }

    /// How long after being asked a host is asked again: sooner for one with a name that lasts
    /// `lasts`, so it is asked twice before the name expires.
    fn again(&self, lasts: Option<Duration>) -> Duration {
        match lasts {
            Some(lasts) => self.rediscover.min(lasts / 3),
            None => self.rediscover,
        }
    }

    /// Reads which protocols were answered on which links, from a snapshot not read yet.
    fn read_answers(&mut self, snapshot: &Snapshot) {
        if self.read == Some(snapshot.generation) {
            return;
        }
        self.read = Some(snapshot.generation);
        for host in snapshot.hosts.values() {
            for said in host.names.values().flat_map(|name| &name.said) {
                if let NameOrigin::Protocol { protocol, on, .. } = &said.origin {
                    let on = if *protocol == Protocol::Dns {
                        None
                    } else {
                        on.clone()
                    };
                    self.answered.insert((*protocol, on));
                }
            }
        }
    }

    /// The questions to ask now.
    pub fn questions(&mut self, snapshot: &Snapshot, now: Instant) -> Vec<Question> {
        self.refill(now);
        self.read_answers(snapshot);
        self.rounds
            .retain(|mac, _| snapshot.hosts.contains_key(mac));
        self.tries.retain(|mac, _| snapshot.hosts.contains_key(mac));
        let mut due = Vec::new();
        for (mac, host) in &snapshot.hosts {
            // A name only announced in an mDNS address record doesn't count: any program on the
            // host may announce one, so the host is still asked the name of its address.
            let named = host.names.values().any(|name| self.stays(name, now));
            if named || host.addresses.values().any(|a| a.own) {
                self.rounds.remove(mac);
                continue;
            }
            let round = self.rounds.entry(*mac).or_insert(Round {
                step: 0,
                turn: 0,
                next: now,
            });
            if round.next <= now {
                due.push((round.next, *mac));
            }
        }
        // Longest-waiting first: a host never asked comes before one asked again.
        due.sort();
        let mut questions = Vec::new();
        for (_, mac) in due {
            if self.allowance == 0 {
                break;
            }
            let Some(host) = snapshot.hosts.get(&mac) else {
                continue;
            };
            let lasts = host
                .names
                .values()
                .filter(|name| name.expires > now && names_the_address(name).is_some())
                .map(|name| self.lasts(name))
                .min();
            let again = self.again(lasts);
            let addresses: Vec<IpAddr> = host
                .addresses
                .values()
                .filter(|address| !address.temporary)
                .map(|address| address.ip)
                .collect();
            let tries = self.tries.entry(mac).or_insert_with(|| Tries {
                addresses: addresses.clone(),
                protocols: Default::default(),
            });
            if tries.addresses != addresses {
                *tries = Tries {
                    addresses,
                    protocols: Default::default(),
                };
            }
            let Some(round) = self.rounds.get_mut(&mac) else {
                continue;
            };
            // The next protocol that has an address of the host to ask about, and isn't backing
            // off.
            let mut question = None;
            while question.is_none() && round.step < ORDER.len() {
                let step = round.step;
                round.step += 1;
                let Some(asked) = ask(host, ORDER[step], round.turn, self.dns, self.ipv4) else {
                    continue;
                };
                let link = (asked.protocol, asked.on.clone());
                let silent = !self.answered.contains(&link)
                    && self.first_asked.get(&link).is_some_and(|first| {
                        now.saturating_duration_since(*first) >= self.rediscover * SILENT_ROUNDS
                    });
                let wait = waits(
                    &mut tries.protocols[step],
                    host,
                    asked.protocol,
                    silent,
                    self.rediscover,
                    now,
                );
                if !wait {
                    self.first_asked.entry(link).or_insert(now);
                    question = Some(asked);
                }
            }
            if round.step >= ORDER.len() {
                round.step = 0;
                round.turn += 1;
                round.next = now + again;
            } else {
                round.next = now + STEP;
            }
            if let Some(question) = question {
                self.allowance -= 1;
                questions.push(question);
            }
        }
        questions
    }

    /// When there is something to ask next, if the hosts stay as they are.
    pub fn next(&self) -> Option<Instant> {
        let next = self.rounds.values().map(|round| round.next).min()?;
        Some(if self.allowance == 0 {
            next.max(self.refilled + Duration::from_secs(1))
        } else {
            next
        })
    }

    /// Keeps the document that gave its device's name, to fetch it again before the name expires:
    /// not before a third of its lifetime, since it lasts longer.
    pub fn told(&mut self, fetch: upnp::Fetch, now: Instant) {
        let key = (fetch.protocol, fetch.index, fetch.from);
        if self.documents.len() >= DOCUMENTS_MOST && !self.documents.contains_key(&key) {
            return;
        }
        let next = now + self.again(Some(self.lifetime));
        self.documents.insert(key, Document { fetch, next });
    }

    /// The documents to fetch again now, at most `most`: each for a device whose name, as its
    /// document gave it, is no longer fresh. One whose name or device is gone is forgotten: a
    /// search finds it again.
    pub fn documents(
        &mut self,
        snapshot: &Snapshot,
        now: Instant,
        most: usize,
    ) -> Vec<upnp::Fetch> {
        self.refill(now);
        let ahead = (self.rediscover * 3).min(self.lifetime / 2);
        let mut due = Vec::new();
        self.documents.retain(|key, document| {
            if document.next > now {
                return true;
            }
            let fetch = &document.fetch;
            let Some(host) = snapshot.host_of(IpAddr::V6(fetch.from)) else {
                return false;
            };
            let origin = NameOrigin::Protocol {
                protocol: fetch.protocol,
                on: Some(fetch.on.clone()),
                reverse: false,
            };
            let Some(expires) = host
                .names
                .values()
                .flat_map(|name| &name.said)
                .filter(|said| said.origin == origin)
                .map(|said| said.expires)
                .max()
            else {
                return false;
            };
            if expires.saturating_duration_since(now) <= ahead {
                due.push((document.next, *key));
            }
            true
        });
        due.sort();
        let again = self.again(Some(self.lifetime));
        let mut fetches = Vec::new();
        for (_, key) in due {
            if self.allowance == 0 || fetches.len() >= most {
                break;
            }
            let Some(document) = self.documents.get_mut(&key) else {
                continue;
            };
            self.allowance -= 1;
            document.next = now + again;
            fetches.push(document.fetch.clone());
        }
        fetches
    }
}

/// The longest-lived claim of the name by a source that names the address, if any.
fn names_the_address(name: &Name) -> Option<&crate::model::Said> {
    name.said
        .iter()
        .filter(|said| said.origin.source().names_the_address())
        .max_by_key(|said| said.expires)
}

/// Whether the host should still wait before the protocol asks it, or be asked now. Counts whether
/// it answered last time, by whether it said a name over that protocol since.
fn waits(
    tried: &mut Try,
    host: &Host,
    protocol: Protocol,
    silent: bool,
    rediscover: Duration,
    now: Instant,
) -> bool {
    let Some(asked) = tried.asked else {
        tried.asked = Some(now);
        return false;
    };
    let answered = host.names.values().flat_map(|name| &name.said).any(|said| {
        said.last_seen >= asked
            && matches!(&said.origin, NameOrigin::Protocol { protocol: p, .. } if *p == protocol)
            && said.origin.source().names_the_address()
    });
    let misses = if answered {
        0
    } else {
        tried.misses.saturating_add(1)
    };
    let longest = LONGEST.max(rediscover);
    let wait = if silent && !answered {
        longest
    } else if misses <= 1 {
        Duration::ZERO
    } else {
        // Saturating, then capped: the miss count never overflows.
        rediscover
            .saturating_mul(BACKOFF.saturating_pow(misses - 1))
            .min(longest)
    };
    // A round comes a little after the previous one, as its protocols are asked in turn.
    let early = STEP * ORDER.len() as u32;
    if now.saturating_duration_since(asked) + early < wait {
        return true;
    }
    tried.misses = misses;
    tried.asked = Some(now);
    false
}

/// A protocol's question for a host, if the host has an address the protocol asks about.
fn ask(host: &Host, protocol: Protocol, turn: usize, dns: bool, ipv4: bool) -> Option<Question> {
    {
        if protocol == Protocol::Dns && !dns {
            return None;
        }
        // IPv4 first, link-local last: a host may answer for none of those.
        let mut addresses: Vec<(u8, IpAddr, Option<Interface>)> = host
            .addresses
            .values()
            .filter_map(|address| {
                let on = address.interfaces().into_iter().next();
                let rank = match address.ip {
                    // A server can be asked about any address; without IPv4 discovery, the link
                    // can't.
                    IpAddr::V4(_) if !ipv4 && protocol != Protocol::Dns => return None,
                    IpAddr::V4(_) => 0,
                    IpAddr::V6(v6) if v6.is_unicast_link_local() => 2,
                    IpAddr::V6(_) => 1,
                };
                let asked = match protocol {
                    Protocol::Dns => rank != 2 && !is_link_local_v4(address.ip),
                    Protocol::Netbios => rank == 0 && on.is_some(),
                    _ => on.is_some(),
                };
                asked.then_some((rank, address.ip, on))
            })
            .collect();
        addresses.sort();
        if addresses.is_empty() {
            return None;
        }
        let (_, ip, on) = addresses.swap_remove(turn % addresses.len());
        Some(Question {
            protocol,
            ip,
            on: if protocol == Protocol::Dns { None } else { on },
        })
    }
}

fn is_link_local_v4(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_link_local())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;

    use super::*;
    use crate::HostName;
    use crate::model::{Address, Name, Origin, Record, Way};

    fn mac(last: u8) -> Mac {
        Mac::new([2, 0, 0, 0, 0, last])
    }

    fn host(last: u8, addresses: &[&str], own: bool, named_until: Option<Instant>) -> Arc<Host> {
        let dhcp = NameOrigin::Protocol {
            protocol: Protocol::Dhcp,
            on: Some(Interface::new("eth0")),
            reverse: false,
        };
        host_named_by(last, addresses, own, named_until, dhcp)
    }

    fn host_named_by(
        last: u8,
        addresses: &[&str],
        own: bool,
        named_until: Option<Instant>,
        origin: NameOrigin,
    ) -> Arc<Host> {
        let now = Instant::now();
        let name_origin = origin;
        let addresses = addresses
            .iter()
            .map(|text| {
                let ip: IpAddr = text.parse().unwrap();
                let origin = Origin::Protocol {
                    protocol: Protocol::Ndp,
                    way: Way::Answered,
                    on: Interface::new("eth0"),
                };
                let record = Record {
                    origin,
                    first_seen: now,
                    last_seen: now,
                    expires: None,
                };
                let address = Address {
                    ip,
                    records: vec![record],
                    expires: None,
                    own,
                    temporary: false,
                    deprecated: false,
                    probes: 0,
                };
                (ip, address)
            })
            .collect();
        let mut names = BTreeMap::new();
        if let Some(expires) = named_until {
            let name = HostName::clean("nas").unwrap();
            names.insert(
                name.clone(),
                Name {
                    name,
                    said: vec![crate::model::Said {
                        origin: name_origin,
                        first_seen: now,
                        last_seen: now,
                        // Said for the discovery's lifetime: how long the name lasts is the
                        // host's own expiry.
                        expires: now + LIFETIME,
                    }],
                    first_seen: now,
                    expires,
                },
            );
        }
        Arc::new(Host {
            mac: mac(last),
            addresses,
            names,
            services: Vec::new(),
        })
    }

    /// A host without a name, one of thousands.
    fn host_of(n: u16, addresses: &[&str]) -> Arc<Host> {
        let [high, low] = n.to_be_bytes();
        let mut one = Host::clone(&host(0, addresses, false, None));
        one.mac = Mac::new([2, 0, 0, 0, high, low]);
        Arc::new(one)
    }

    fn snapshot(hosts: Vec<Arc<Host>>) -> Snapshot {
        Snapshot {
            generation: 1,
            hosts: hosts.into_iter().map(|h| (h.mac, h)).collect(),
            ..Snapshot::default()
        }
    }

    fn asked(plan: &mut Plan, snapshot: &Snapshot) -> Vec<String> {
        plan.questions(snapshot, Instant::now())
            .into_iter()
            .map(|q| format!("{} {}", q.protocol, q.ip))
            .collect()
    }

    const REDISCOVER: Duration = Duration::from_secs(1200);
    const LIFETIME: Duration = Duration::from_secs(3600);

    /// The host with a name the origin last said at `said`, for the name lifetime.
    fn named_by(addresses: &[&str], origin: NameOrigin, said: Instant) -> Arc<Host> {
        named_for(addresses, origin, said, LIFETIME)
    }

    /// The same, lasting `lasts`.
    fn named_for(
        addresses: &[&str],
        origin: NameOrigin,
        said: Instant,
        lasts: Duration,
    ) -> Arc<Host> {
        let mut one = Host::clone(&host(9, addresses, false, None));
        let name = HostName::clean("nas").unwrap();
        one.names.insert(
            name.clone(),
            Name {
                name,
                said: vec![crate::model::Said {
                    origin,
                    first_seen: said,
                    last_seen: said,
                    expires: said + lasts,
                }],
                first_seen: said,
                expires: said + lasts,
            },
        );
        Arc::new(one)
    }

    /// Advances time a second at a time until `until`, and returns when each question was asked,
    /// relative to `began`, and what `answer` returned: the host's name is said again when it does.
    async fn ask_until(
        plan: &mut Plan,
        hosts: &mut Snapshot,
        began: Instant,
        until: Duration,
        answer: impl Fn(usize) -> bool,
    ) -> Vec<(u64, String)> {
        let mut asked = Vec::new();
        while began.elapsed() < until {
            for question in plan.questions(hosts, Instant::now()) {
                asked.push((began.elapsed().as_secs(), question.protocol.to_string()));
                if answer(asked.len()) {
                    let origin = NameOrigin::Protocol {
                        protocol: question.protocol,
                        on: question.on,
                        reverse: question.protocol != Protocol::Netbios,
                    };
                    *hosts = snapshot(vec![named_by(&["2001:db8::9"], origin, Instant::now())]);
                }
            }
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        asked
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_is_asked_twice_before_its_name_expires() {
        let began = Instant::now();
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: true,
        };
        let mut hosts = snapshot(vec![named_by(&["2001:db8::9"], mdns, began)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        // It never answers: two rounds before the name expires, at half and at five sixths of its
        // lifetime.
        let asked = ask_until(&mut plan, &mut hosts, began, LIFETIME, |_| false).await;
        assert_eq!(
            asked,
            [
                (1800, "mdns".into()),
                (1802, "llmnr".into()),
                (3002, "mdns".into()),
                (3004, "llmnr".into())
            ]
        );
        // The same with a rediscover as long as the lifetime: the second round comes a third of the
        // lifetime after the first, still in time.
        let began = Instant::now();
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: true,
        };
        let mut hosts = snapshot(vec![named_by(&["2001:db8::9"], mdns, began)]);
        let mut plan = Plan::new(LIFETIME, LIFETIME, false, true, began);
        let asked = ask_until(&mut plan, &mut hosts, began, LIFETIME, |_| false).await;
        let mdns_at: Vec<u64> = asked
            .iter()
            .filter(|(_, protocol)| protocol == "mdns")
            .map(|(at, _)| *at)
            .collect();
        assert_eq!(mdns_at, [1800, 3002]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_said_for_less_than_the_lifetime_is_asked_for_before_it_expires() {
        // Like an mDNS record's own lifetime, two minutes.
        let began = Instant::now();
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: true,
        };
        let lasts = Duration::from_secs(120);
        let mut hosts = snapshot(vec![named_for(&["2001:db8::9"], mdns, began, lasts)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        let asked = ask_until(&mut plan, &mut hosts, began, lasts, |_| false).await;
        assert_eq!(
            asked,
            [
                (60, "mdns".into()),
                (62, "llmnr".into()),
                (102, "mdns".into()),
                (104, "llmnr".into())
            ],
            "at a half and at five sixths of its own"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_answer_lost_does_not_expire_the_name() {
        let began = Instant::now();
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: true,
        };
        let mut hosts = snapshot(vec![named_by(&["2001:db8::9"], mdns, began)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        // The first round goes unanswered, and the first question of the second is answered.
        let asked = ask_until(&mut plan, &mut hosts, began, LIFETIME * 2, |n| n == 3).await;
        assert_eq!(asked[2], (3002, "mdns".into()));
        let name = hosts.hosts[&mac(9)].names.values().next().unwrap();
        assert!(
            name.said[0].last_seen < began + LIFETIME,
            "said again before it expired"
        );
        // Then the next rounds come a lifetime later, like the first.
        assert_eq!(asked[3].0, 3002 + 1800);
    }

    fn document(protocol: Protocol) -> upnp::Fetch {
        upnp::Fetch {
            protocol,
            on: Interface::new("eth0"),
            index: 2,
            from: "2001:db8::9".parse().unwrap(),
            target: upnp::Target {
                port: 80,
                path: "/desc.xml".into(),
            },
            post: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_document_is_asked_for_again_twice_before_its_name_expires() {
        let began = Instant::now();
        let ssdp = NameOrigin::Protocol {
            protocol: Protocol::Ssdp,
            on: Some(Interface::new("eth0")),
            reverse: false,
        };
        let mut hosts = snapshot(vec![named_by(&["2001:db8::9"], ssdp.clone(), began)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        plan.told(document(Protocol::Ssdp), began);
        let mut asked = Vec::new();
        while began.elapsed() < LIFETIME {
            for fetch in plan.documents(&hosts, Instant::now(), fetch::AT_ONCE) {
                assert_eq!(fetch, document(Protocol::Ssdp));
                asked.push(began.elapsed().as_secs());
            }
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        // Never answered: at half its lifetime, and a third later.
        assert_eq!(asked, [1800, 3000]);

        // Answered: it is said again, and the document fetched again half a lifetime later.
        hosts = snapshot(vec![named_by(&["2001:db8::9"], ssdp, Instant::now())]);
        plan.told(document(Protocol::Ssdp), Instant::now());
        let again = Instant::now();
        let mut next = None;
        while next.is_none() {
            tokio::time::advance(Duration::from_secs(1)).await;
            if !plan
                .documents(&hosts, Instant::now(), fetch::AT_ONCE)
                .is_empty()
            {
                next = Some(again.elapsed().as_secs());
            }
        }
        assert_eq!(next, Some(1800));

        // A name from another protocol doesn't keep it: once its own name is gone, it is forgotten.
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: true,
        };
        hosts = snapshot(vec![named_by(&["2001:db8::9"], mdns, Instant::now())]);
        tokio::time::advance(LIFETIME).await;
        assert!(
            plan.documents(&hosts, Instant::now(), fetch::AT_ONCE)
                .is_empty()
        );
        assert!(plan.documents.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_documents_asked_for_again_count_with_the_questions() {
        let began = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        let mut hosts = Vec::new();
        for n in 1..=25u8 {
            let address = format!("2001:db8::{n:x}");
            let ssdp = NameOrigin::Protocol {
                protocol: Protocol::Ssdp,
                on: Some(Interface::new("eth0")),
                reverse: false,
            };
            let mut one = Host::clone(&named_by(&[&address], ssdp, began));
            one.mac = mac(n);
            hosts.push(Arc::new(one));
            let mut fetch = document(Protocol::Ssdp);
            fetch.from = address.parse().unwrap();
            plan.told(fetch, began);
        }
        let hosts = snapshot(hosts);
        tokio::time::advance(LIFETIME / 2).await;
        assert_eq!(plan.documents(&hosts, Instant::now(), 100).len(), 10);
        assert!(plan.documents(&hosts, Instant::now(), 100).is_empty());
        assert!(
            asked(&mut plan, &hosts).is_empty(),
            "nothing is left this second"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            plan.documents(&hosts, Instant::now(), 3).len(),
            3,
            "no more than may be asked at once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_is_asked_by_each_protocol_in_turn_and_again_later() {
        let hosts = snapshot(vec![host(
            9,
            &["fe80::9", "2001:db8::9", "192.168.1.9"],
            false,
            None,
        )]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, true, true, Instant::now());
        let mut all = Vec::new();
        for _ in 0..4 {
            all.extend(asked(&mut plan, &hosts));
            assert!(asked(&mut plan, &hosts).is_empty(), "one at a time");
            tokio::time::advance(STEP).await;
        }
        assert_eq!(
            all,
            [
                "mdns 192.168.1.9",
                "dns 192.168.1.9",
                "netbios 192.168.1.9",
                "llmnr 192.168.1.9"
            ]
        );
        assert!(asked(&mut plan, &hosts).is_empty(), "the round is over");
        tokio::time::advance(REDISCOVER).await;
        assert_eq!(
            asked(&mut plan, &hosts),
            ["mdns 2001:db8::9"],
            "another address the next time"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_protocol_without_an_address_to_ask_about_is_passed_over() {
        let hosts = snapshot(vec![host(9, &["fe80::9"], false, None)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, true, true, Instant::now());
        assert_eq!(asked(&mut plan, &hosts), ["mdns fe80::9"]);
        tokio::time::advance(STEP).await;
        assert_eq!(
            asked(&mut plan, &hosts),
            ["llmnr fe80::9"],
            "no server knows a link-local address, and NetBIOS is of IPv4"
        );

        // Without IPv4 discovery, its address isn't asked about on the link, only of a server.
        let hosts = snapshot(vec![host(9, &["192.168.1.9"], false, None)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, false, Instant::now());
        assert!(asked(&mut plan, &hosts).is_empty());
        let mut plan = Plan::new(REDISCOVER, LIFETIME, true, false, Instant::now());
        tokio::time::advance(STEP).await;
        assert_eq!(asked(&mut plan, &hosts), ["dns 192.168.1.9"]);
        tokio::time::advance(STEP).await;
        assert!(asked(&mut plan, &hosts).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_named_only_by_an_mdns_address_record_is_still_asked() {
        // Any program on the host can announce an address record, such as a dashboard's own
        // name: the host is still asked the name of its address.
        let now = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, now);
        let announced = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: false,
        };
        let hosts = snapshot(vec![host_named_by(
            9,
            &["2001:db8::9"],
            false,
            Some(now + REDISCOVER * 2),
            announced,
        )]);
        assert_eq!(asked(&mut plan, &hosts), ["mdns 2001:db8::9"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_is_asked_again_before_its_answer_expires_while_an_address_record_goes_on() {
        // The host answered for its address, for ten minutes, and a program on it goes on
        // announcing an address record of the same name for an hour: the host is asked again
        // before its answer expires, or the name it gave would lapse.
        let now = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, now);
        let mut one = Host::clone(&named_for(
            &["2001:db8::9"],
            NameOrigin::Protocol {
                protocol: Protocol::Mdns,
                on: Some(Interface::new("eth0")),
                reverse: true,
            },
            now,
            Duration::from_secs(600),
        ));
        let name = one.names.values_mut().next().unwrap();
        name.said.push(crate::model::Said {
            origin: NameOrigin::Protocol {
                protocol: Protocol::Mdns,
                on: Some(Interface::new("eth0")),
                reverse: false,
            },
            first_seen: now,
            last_seen: now,
            expires: now + LIFETIME,
        });
        name.expires = now + LIFETIME;
        let hosts = snapshot(vec![Arc::new(one)]);
        assert!(plan.questions(&hosts, now).is_empty());
        let later = now + Duration::from_secs(400);
        let asked: Vec<String> = plan
            .questions(&hosts, later)
            .into_iter()
            .map(|q| format!("{} {}", q.protocol, q.ip))
            .collect();
        assert_eq!(asked, ["mdns 2001:db8::9"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_with_a_name_that_stays_is_not_asked() {
        let now = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, now);
        let stays = snapshot(vec![host(
            9,
            &["2001:db8::9"],
            false,
            Some(now + REDISCOVER * 2),
        )]);
        assert!(asked(&mut plan, &stays).is_empty());
        assert_eq!(plan.next(), None);
        let leaves = snapshot(vec![host(
            9,
            &["2001:db8::9"],
            false,
            Some(now + REDISCOVER / 2),
        )]);
        assert_eq!(
            asked(&mut plan, &leaves),
            ["mdns 2001:db8::9"],
            "asked again before its name expires"
        );
        // The name arrived: the round ends, and the next one starts from the first protocol.
        assert!(asked(&mut plan, &stays).is_empty());
        tokio::time::advance(STEP).await;
        assert_eq!(asked(&mut plan, &leaves), ["mdns 2001:db8::9"]);
    }

    #[tokio::test(start_paused = true)]
    async fn this_machine_is_not_asked() {
        let mut plan = Plan::new(REDISCOVER, LIFETIME, true, true, Instant::now());
        let hosts = snapshot(vec![host(1, &["2001:db8::1"], true, None)]);
        assert!(asked(&mut plan, &hosts).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_than_ten_questions_are_asked_in_a_second() {
        let hosts: Vec<_> = (1..=25)
            .map(|n| host(n, &[&format!("2001:db8::{n:x}")], false, None))
            .collect();
        let hosts = snapshot(hosts);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, Instant::now());
        assert_eq!(asked(&mut plan, &hosts).len(), 10);
        assert!(asked(&mut plan, &hosts).is_empty());
        assert_eq!(plan.next(), Some(Instant::now() + Duration::from_secs(1)));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(asked(&mut plan, &hosts).len(), 10);
        tokio::time::advance(Duration::from_secs(1)).await;
        let third = asked(&mut plan, &hosts);
        assert_eq!(third.len(), 10);
        assert!(
            third[..5].iter().all(|q| q.starts_with("mdns")),
            "those not asked yet before those asked again: {third:?}"
        );
    }

    /// The worst load the name lookups put on a network of a thousand hosts: none ever answers, so
    /// each is asked by every protocol, every round, for two hours.
    #[tokio::test(start_paused = true)]
    async fn a_thousand_hosts_that_never_answer_are_asked_within_the_budget() {
        let hosts: Vec<_> = (0..1000u16)
            .map(|n| {
                let addresses = [
                    format!("fe80::{n:x}"),
                    format!("2001:db8::{n:x}"),
                    format!("10.0.{}.{}", n / 250, n % 250 + 1),
                ];
                let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
                host_of(n, &addresses)
            })
            .collect();
        let hosts = snapshot(hosts);
        let began = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, true, true, began);
        let mut each_second: HashMap<u64, usize> = HashMap::new();
        let mut each_host: HashMap<IpAddr, usize> = HashMap::new();
        let end = began + Duration::from_secs(2 * 3600);
        while Instant::now() < end {
            for question in plan.questions(&hosts, Instant::now()) {
                *each_second.entry(began.elapsed().as_secs()).or_default() += 1;
                *each_host.entry(question.ip).or_default() += 1;
            }
            let Some(next) = plan.next() else { break };
            tokio::time::sleep_until(next.max(Instant::now() + Duration::from_millis(1))).await;
        }
        assert_eq!(
            each_second.values().max(),
            Some(&EACH_SECOND.try_into().unwrap())
        );
        // Four protocols per round, and a round per REDISCOVER: seven rounds in two hours.
        let asked: usize = each_host.values().sum();
        assert!(asked <= 1000 * 4 * 7, "{asked} questions");
        // Every host was asked: none was starved behind the others.
        let hosts_asked: std::collections::HashSet<u16> = each_host
            .keys()
            .map(|ip| match ip {
                IpAddr::V4(v4) => {
                    let [_, _, high, low] = v4.octets();
                    u16::from(high) * 250 + u16::from(low) - 1
                }
                IpAddr::V6(v6) => v6.segments()[7],
            })
            .collect();
        assert_eq!(hosts_asked.len(), 1000);
    }

    /// Asks until `until`, from `began`, and returns when each protocol asked; `hosts` gives the
    /// hosts at each moment.
    async fn asked_over(
        plan: &mut Plan,
        hosts: impl Fn(u64) -> Snapshot,
        began: Instant,
        until: Duration,
    ) -> Vec<(u64, String)> {
        let mut asked = Vec::new();
        while began.elapsed() < until {
            let snapshot = hosts(began.elapsed().as_secs());
            for question in plan.questions(&snapshot, Instant::now()) {
                asked.push((began.elapsed().as_secs(), question.protocol.to_string()));
            }
            let next = plan
                .next()
                .unwrap_or(began + until)
                .min(Instant::now() + Duration::from_secs(1));
            tokio::time::sleep_until(next.max(Instant::now() + Duration::from_millis(1))).await;
        }
        asked
    }

    fn times(asked: &[(u64, String)], protocol: &str) -> Vec<u64> {
        asked
            .iter()
            .filter(|(_, p)| p == protocol)
            .map(|(at, _)| *at)
            .collect()
    }

    fn answered_on_eth0(plan: &mut Plan) {
        for protocol in ORDER {
            plan.answered
                .insert((protocol, Some(Interface::new("eth0"))));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_that_never_answers_is_asked_less_and_less_often() {
        let began = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        answered_on_eth0(&mut plan);
        let hosts = snapshot(vec![host(9, &["fe80::9"], false, None)]);
        let day = Duration::from_secs(24 * 3600);
        let asked = asked_over(&mut plan, |_| hosts.clone(), began, day).await;
        // A rediscover, four, sixteen, then six hours.
        assert_eq!(times(&asked, "mdns"), [0, 1202, 6004, 25206, 46808, 68410]);
        assert_eq!(times(&asked, "llmnr"), [2, 1204, 6006, 25208, 46810, 68412]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_whose_addresses_change_is_asked_as_a_new_one() {
        let began = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        answered_on_eth0(&mut plan);
        let before = snapshot(vec![host(9, &["fe80::9"], false, None)]);
        let after = snapshot(vec![host(9, &["fe80::9", "2001:db8::9"], false, None)]);
        let asked = asked_over(
            &mut plan,
            |at| {
                if at < 10_000 {
                    before.clone()
                } else {
                    after.clone()
                }
            },
            began,
            Duration::from_secs(14_000),
        )
        .await;
        // Backed off to sixteen rediscovers after 6004; a new address at 10000 makes the next
        // round, every rediscover, ask again, and the one after.
        assert_eq!(times(&asked, "mdns"), [0, 1202, 6004, 10_806, 12_008]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_protocol_a_host_answers_again_is_asked_again_as_ever() {
        let began = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        answered_on_eth0(&mut plan);
        let unnamed = snapshot(vec![host(9, &["fe80::9"], false, None)]);
        // Backed off after 6004, it announces its name over mDNS at 7000.
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
            reverse: true,
        };
        let named = snapshot(vec![named_by(
            &["fe80::9"],
            mdns,
            began + Duration::from_secs(7000),
        )]);
        let asked = asked_over(
            &mut plan,
            |at| {
                if at < 7000 {
                    unnamed.clone()
                } else {
                    named.clone()
                }
            },
            began,
            Duration::from_secs(10_000),
        )
        .await;
        // Asked over mDNS as soon as the name is no longer fresh, half its lifetime later; LLMNR,
        // which it never answered, keeps waiting.
        assert_eq!(times(&asked, "mdns"), [0, 1202, 6004, 8800]);
        assert_eq!(times(&asked, "llmnr"), [2, 1204, 6006]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_protocol_nobody_on_the_link_answers_is_asked_rarely() {
        let began = Instant::now();
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        // mDNS is answered on the link, by another host; LLMNR never is.
        plan.answered
            .insert((Protocol::Mdns, Some(Interface::new("eth0"))));
        let hosts: Vec<_> = (1..=3)
            .map(|n| host(n, &[&format!("fe80::{n:x}")], false, None))
            .collect();
        let hosts = snapshot(hosts);
        let day = Duration::from_secs(24 * 3600);
        let asked = asked_over(&mut plan, |_| hosts.clone(), began, day).await;
        let llmnr = times(&asked, "llmnr");
        // Two rounds of the three hosts; the third waits, as each host would alone; and after three
        // unanswered rounds on the link, each is asked every six hours.
        assert_eq!(
            llmnr,
            [
                2, 2, 2, 1204, 1204, 1204, 22_806, 22_806, 22_806, 44_408, 44_408, 44_408, 66_010,
                66_010, 66_010
            ]
        );
        // What the link answers is asked as it would be of a single host.
        let mdns = times(&asked, "mdns");
        assert_eq!(
            mdns,
            [
                0, 0, 0, 1202, 1202, 1202, 6004, 6004, 6004, 25_206, 25_206, 25_206, 46_808,
                46_808, 46_808, 68_410, 68_410, 68_410
            ]
        );
    }
}
