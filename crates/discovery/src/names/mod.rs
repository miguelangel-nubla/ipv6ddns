//! The names of the hosts: whom to ask for its name, by which protocol and when, and what
//! each protocol's answer says. The table of hosts decides whose a name is: see [`Whose`].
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

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use tokio::time::Instant;

use crate::Mac;
use crate::model::{Host, Interface, Name, NameOrigin, Protocol, Snapshot};

/// The protocols a host is asked its name by, in the order they are tried. LLMNR is the last:
/// every host of the link hears its question, and any of them can answer it.
const ORDER: [Protocol; 4] = [
    Protocol::Mdns,
    Protocol::Dns,
    Protocol::Netbios,
    Protocol::Llmnr,
];
/// The time a protocol has to answer before the next is tried.
const STEP: Duration = Duration::from_secs(2);
/// How many questions are asked in a second, at most, of all hosts together: the documents
/// asked for again count among them.
pub const EACH_SECOND: u32 = 10;
/// How many documents that told a device's name are kept, to ask for again.
const DOCUMENTS_MOST: usize = 1024;

/// A question for the name of the host that has an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub protocol: Protocol,
    pub ip: IpAddr,
    /// The interface the host was seen on with it: none for reverse DNS, which asks a server.
    pub on: Option<Interface>,
}

/// Where a host is in being asked.
#[derive(Debug)]
struct Round {
    /// The protocol tried next, in [`ORDER`].
    step: usize,
    /// How many rounds were asked: each asks another address of the host.
    turn: usize,
    next: Instant,
}

/// A device's document that told its name, asked for again before that name expires: a device
/// that answers a search once is not searched for its name again.
#[derive(Debug)]
struct Document {
    fetch: upnp::Fetch,
    /// When it may be asked for next.
    next: Instant,
}

/// Which host is asked for its name, and when.
///
/// A host is asked while it has no name that stays for a while yet: by each protocol in turn,
/// until one tells, and again a `rediscover` later. A name stays while more than half its
/// lifetime is left, or more than three `rediscover`s when that is shorter, and a host with a
/// name is asked again at most a third of its lifetime later: so a host that keeps its name only
/// by being asked is asked twice before it expires, and one answer lost doesn't lose it. This
/// machine itself is never asked.
///
/// The document that told a device's name is asked for again so too.
#[derive(Debug)]
pub struct Plan {
    rediscover: Duration,
    /// How long a name stays after it was last said.
    lifetime: Duration,
    /// Whether there are DNS servers to ask.
    dns: bool,
    /// Whether IPv4 addresses are asked about.
    ipv4: bool,
    rounds: HashMap<Mac, Round>,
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

    /// How long the name lasts after it was said: as the claim that keeps it longest told, or
    /// the lifetime of names.
    fn lasts(&self, name: &Name) -> Duration {
        name.said
            .iter()
            .max_by_key(|said| said.expires)
            .map_or(self.lifetime, |said| {
                said.expires.saturating_duration_since(said.last_seen)
            })
    }

    /// Whether the name stays for a while yet, and is not asked for.
    fn stays(&self, name: &Name, now: Instant) -> bool {
        name.expires.saturating_duration_since(now)
            > (self.rediscover * 3).min(self.lasts(name) / 2)
    }

    /// How long after it was asked a host is asked again: sooner, of one with a name that
    /// lasts `lasts`, so that it is asked twice before it expires.
    fn again(&self, lasts: Option<Duration>) -> Duration {
        match lasts {
            Some(lasts) => self.rediscover.min(lasts / 3),
            None => self.rediscover,
        }
    }

    /// The questions to ask now.
    pub fn questions(&mut self, snapshot: &Snapshot, now: Instant) -> Vec<Question> {
        self.refill(now);
        self.rounds
            .retain(|mac, _| snapshot.hosts.contains_key(mac));
        let mut due = Vec::new();
        for (mac, host) in &snapshot.hosts {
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
        // Who waited the longest first: a host never asked is before one asked again.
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
                .filter(|name| name.expires > now)
                .map(|name| self.lasts(name))
                .min();
            let again = self.again(lasts);
            let Some(round) = self.rounds.get_mut(&mac) else {
                continue;
            };
            // The next protocol that has an address of the host to ask about.
            let mut question = None;
            while question.is_none() && round.step < ORDER.len() {
                question = ask(host, ORDER[round.step], round.turn, self.dns, self.ipv4);
                round.step += 1;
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

    /// When there is something to ask next, as far as the hosts stay as they are.
    pub fn next(&self) -> Option<Instant> {
        let next = self.rounds.values().map(|round| round.next).min()?;
        Some(if self.allowance == 0 {
            next.max(self.refilled + Duration::from_secs(1))
        } else {
            next
        })
    }

    /// Keeps the document that told its device's name, to ask for it again before the name
    /// expires: not before a third of its lifetime, as it stays longer.
    pub fn told(&mut self, fetch: upnp::Fetch, now: Instant) {
        let key = (fetch.protocol, fetch.index, fetch.from);
        if self.documents.len() >= DOCUMENTS_MOST && !self.documents.contains_key(&key) {
            return;
        }
        let next = now + self.again(Some(self.lifetime));
        self.documents.insert(key, Document { fetch, next });
    }

    /// The documents to ask for again now, `most` at most: each of a device whose name, as its
    /// document told it, no longer stays. One whose name is gone, or whose device is, is
    /// forgotten: a search finds it again.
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

/// The question of a protocol for a host, if it has an address the protocol asks about.
fn ask(host: &Host, protocol: Protocol, turn: usize, dns: bool, ipv4: bool) -> Option<Question> {
    {
        if protocol == Protocol::Dns && !dns {
            return None;
        }
        // IPv4 first, and the link-local ones last: a host may answer for those of none.
        let mut addresses: Vec<(u8, IpAddr, Option<Interface>)> = host
            .addresses
            .values()
            .filter_map(|address| {
                let on = address.interfaces().into_iter().next();
                let rank = match address.ip {
                    // A server is asked of any address: without IPv4 discovery, the link is not.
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
        let now = Instant::now();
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
                    said: Vec::new(),
                    first_seen: now,
                    expires,
                },
            );
        }
        Arc::new(Host {
            mac: mac(last),
            addresses,
            names,
        })
    }

    /// A host without a name, of one of thousands.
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

    /// The host with a name that the origin said last at `said`, for the lifetime.
    fn named_by(addresses: &[&str], origin: NameOrigin, said: Instant) -> Arc<Host> {
        named_for(addresses, origin, said, LIFETIME)
    }

    /// The same, for as long as `lasts`.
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

    /// Lets the time pass a second at a time until `until`, and returns when each question was
    /// asked, from `began`, and what `answer` said of it: the host is said again when it does.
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
        };
        let mut hosts = snapshot(vec![named_by(&["2001:db8::9"], mdns, began)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        // It never answers: two rounds before the name expires, at a half and at five sixths of
        // its lifetime.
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
        // The same with a rediscover as long as the lifetime: the second round comes a third of
        // the lifetime after the first, still in time.
        let began = Instant::now();
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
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
        // As an mDNS record's own lifetime, of two minutes.
        let began = Instant::now();
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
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
        };
        let mut hosts = snapshot(vec![named_by(&["2001:db8::9"], mdns, began)]);
        let mut plan = Plan::new(REDISCOVER, LIFETIME, false, true, began);
        // The first round goes unanswered, and the second's first question is answered.
        let asked = ask_until(&mut plan, &mut hosts, began, LIFETIME * 2, |n| n == 3).await;
        assert_eq!(asked[2], (3002, "mdns".into()));
        let name = hosts.hosts[&mac(9)].names.values().next().unwrap();
        assert!(
            name.said[0].last_seen < began + LIFETIME,
            "said again before it expired"
        );
        // Then the next rounds come a lifetime later, as the first did.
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
        // Never answered: at half its lifetime, and a third after.
        assert_eq!(asked, [1800, 3000]);

        // Answered: it is said again, and the document asked for again a half lifetime later.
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

        // A name another protocol said keeps nothing of it: once its own is gone, it is
        // forgotten.
        let mdns = NameOrigin::Protocol {
            protocol: Protocol::Mdns,
            on: Some(Interface::new("eth0")),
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

        // Without IPv4 discovery, its address is not asked about on the link: of a server alone.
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
        // The name came: the round ends, and the next starts from the first protocol.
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

    /// The worst a network of a thousand hosts makes the names ask: none of them ever answers,
    /// so that each is asked by every protocol, every round, for two hours.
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
        // Four protocols a round, and a round each REDISCOVER: seven rounds in two hours.
        let asked: usize = each_host.values().sum();
        assert!(asked <= 1000 * 4 * 7, "{asked} questions");
        // Every host was asked: none waited behind the others for ever.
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
}
