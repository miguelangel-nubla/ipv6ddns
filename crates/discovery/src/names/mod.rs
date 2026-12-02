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
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use crate::Mac;
use crate::model::{Host, Interface, Protocol, Snapshot};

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
/// How many questions are asked in a second, at most, of all hosts together.
pub const EACH_SECOND: u32 = 10;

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

/// Which host is asked for its name, and when.
///
/// A host is asked while it has no name that stays past the next time it would be asked: by
/// each protocol in turn, until one tells, and again a `rediscover` later. This machine itself
/// is never asked.
#[derive(Debug)]
pub struct Plan {
    rediscover: Duration,
    /// Whether there are DNS servers to ask.
    dns: bool,
    /// Whether IPv4 addresses are asked about.
    ipv4: bool,
    rounds: HashMap<Mac, Round>,
    allowance: u32,
    refilled: Instant,
}

impl Plan {
    pub fn new(rediscover: Duration, dns: bool, ipv4: bool, now: Instant) -> Self {
        Self {
            rediscover,
            dns,
            ipv4,
            rounds: HashMap::new(),
            allowance: EACH_SECOND,
            refilled: now,
        }
    }

    /// The questions to ask now.
    pub fn questions(&mut self, snapshot: &Snapshot, now: Instant) -> Vec<Question> {
        if now.saturating_duration_since(self.refilled) >= Duration::from_secs(1) {
            self.allowance = EACH_SECOND;
            self.refilled = now;
        }
        self.rounds
            .retain(|mac, _| snapshot.hosts.contains_key(mac));
        let mut due = Vec::new();
        for (mac, host) in &snapshot.hosts {
            let named = host
                .names
                .values()
                .any(|name| name.expires > now + self.rediscover);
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
            let (Some(host), Some(round)) = (snapshot.hosts.get(&mac), self.rounds.get_mut(&mac))
            else {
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
                round.next = now + self.rediscover;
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
                    IpAddr::V4(_) if !ipv4 => return None,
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

    #[tokio::test(start_paused = true)]
    async fn a_host_is_asked_by_each_protocol_in_turn_and_again_later() {
        let hosts = snapshot(vec![host(
            9,
            &["fe80::9", "2001:db8::9", "192.168.1.9"],
            false,
            None,
        )]);
        let mut plan = Plan::new(REDISCOVER, true, true, Instant::now());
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
        let mut plan = Plan::new(REDISCOVER, true, true, Instant::now());
        assert_eq!(asked(&mut plan, &hosts), ["mdns fe80::9"]);
        tokio::time::advance(STEP).await;
        assert_eq!(
            asked(&mut plan, &hosts),
            ["llmnr fe80::9"],
            "no server knows a link-local address, and NetBIOS is of IPv4"
        );

        // IPv4 left out: its address is not asked about.
        let hosts = snapshot(vec![host(9, &["192.168.1.9"], false, None)]);
        let mut plan = Plan::new(REDISCOVER, false, false, Instant::now());
        assert!(asked(&mut plan, &hosts).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_with_a_name_that_stays_is_not_asked() {
        let now = Instant::now();
        let mut plan = Plan::new(REDISCOVER, false, true, now);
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
        let mut plan = Plan::new(REDISCOVER, true, true, Instant::now());
        let hosts = snapshot(vec![host(1, &["2001:db8::1"], true, None)]);
        assert!(asked(&mut plan, &hosts).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_than_ten_questions_are_asked_in_a_second() {
        let hosts: Vec<_> = (1..=25)
            .map(|n| host(n, &[&format!("2001:db8::{n:x}")], false, None))
            .collect();
        let hosts = snapshot(hosts);
        let mut plan = Plan::new(REDISCOVER, false, true, Instant::now());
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
        let mut plan = Plan::new(REDISCOVER, true, true, began);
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
