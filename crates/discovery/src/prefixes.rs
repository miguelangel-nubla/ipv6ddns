//! The links' IPv6 networks, and who reported each: the routers that advertise it, the plugins that
//! read it, and this machine's own interfaces.
//!
//! Part of the host table, with no I/O and no clock of its own, like the table: it says when it
//! next has something to drop, and the table calls it then.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::model::{
    Advertisement, Effects, Interface, Listed, Network, Notice, Prefix, Reporter, Teller, Told,
};

/// The most networks kept, and the most reporters per network. Any host on a link can fake router
/// advertisements, each for other networks or from another address: past these limits a new one is
/// refused, so fake ones can't push the real ones out. This machine's own are always taken.
const NETWORKS_MOST: usize = 1024;
const TOLD_EACH: usize = 16;

/// The longest a network stays after its router last advertised it, whatever lifetime the
/// advertisement gives, which is often a month: a router repeats it at least every half hour, and
/// is solicited every discovery round, so one not heard for this long is gone.
const ADVERTISED_MOST: Duration = Duration::from_secs(2 * 3600);

#[derive(Default)]
pub(crate) struct Prefixes {
    networks: BTreeMap<Network, Vec<Told>>,
    /// The network of each of this machine's addresses, by interface.
    own: HashMap<(Interface, IpAddr), Network>,
    /// The networks as the last snapshot showed them, while nothing about them has changed since.
    view: Option<Arc<BTreeMap<Network, Prefix>>>,
}

/// Whether two reports of a network are the same reporter: a router by its address on an interface,
/// a plugin by the router's interface, this machine by its own.
fn same(a: &Teller, b: &Teller) -> bool {
    match (a, b) {
        (
            Teller::Advertised { on, from, .. },
            Teller::Advertised {
                on: other_on,
                from: other_from,
                ..
            },
        ) => on == other_on && from == other_from,
        (
            Teller::Reported { by, interface, .. },
            Teller::Reported {
                by: other_by,
                interface: other_interface,
                ..
            },
        ) => by == other_by && interface == other_interface,
        (Teller::Own { on }, Teller::Own { on: other }) => on == other,
        _ => false,
    }
}

/// Which changes to a reporter bump a snapshot's number: everything except its times, of which only
/// whether the network is on its way out.
fn shown(by: &Teller, now: Instant) -> (Teller, bool) {
    match by {
        Teller::Advertised { preferred, .. } => {
            let mut plain = by.clone();
            if let Teller::Advertised {
                preferred, valid, ..
            } = &mut plain
            {
                *preferred = None;
                *valid = None;
            }
            (plain, preferred.is_some_and(|until| until <= now))
        }
        other => (other.clone(), false),
    }
}

/// Whether the router is withdrawing the network: it says it is valid for no time at all.
fn withdrawn(said: &crate::model::Advertised) -> bool {
    said.valid == Some(Duration::ZERO)
}

impl Prefixes {
    /// The networks as they are now.
    pub(crate) fn view(&mut self) -> Arc<BTreeMap<Network, Prefix>> {
        let networks = &self.networks;
        Arc::clone(self.view.get_or_insert_with(|| {
            Arc::new(
                networks
                    .iter()
                    .map(|(network, told)| {
                        let prefix = Prefix {
                            network: *network,
                            told: told.clone(),
                        };
                        (*network, prefix)
                    })
                    .collect(),
            )
        }))
    }

    /// When the networks next change on their own: a report ends, or a network stops being
    /// preferred.
    pub(crate) fn next(&self, now: Instant) -> Option<Instant> {
        self.networks
            .values()
            .flatten()
            .flat_map(|told| {
                let preferred = match &told.by {
                    Teller::Advertised { preferred, .. } => preferred.filter(|at| *at > now),
                    _ => None,
                };
                [told.expires, preferred]
            })
            .flatten()
            .min()
    }

    /// Each network, with whether it is on its way out: a router advertises it as no longer
    /// preferred, and none still as preferred.
    pub(crate) fn standing(&self, now: Instant) -> Vec<(Network, bool)> {
        self.networks
            .iter()
            .map(|(network, told)| {
                let mut said = told.iter().filter_map(|told| match &told.by {
                    Teller::Advertised { preferred, .. } => {
                        Some(preferred.is_some_and(|until| until <= now))
                    }
                    _ => None,
                });
                let out = said
                    .next()
                    .is_some_and(|first| first && said.all(|out| out));
                (*network, out)
            })
            .collect()
    }

    /// Drops what has ended by `now`.
    pub(crate) fn expire(&mut self, now: Instant, effects: &mut Effects) {
        self.drop_where(|_, told| told.expires.is_some_and(|at| at <= now), effects);
    }

    /// Drops each report of a network that is `gone`, and the networks left with none.
    fn drop_where(&mut self, gone: impl Fn(&Network, &Told) -> bool, effects: &mut Effects) {
        let mut any = false;
        self.networks.retain(|network, told| {
            told.retain(|one| {
                let goes = gone(network, one);
                if goes {
                    any = true;
                    if !matches!(one.by, Teller::Own { .. }) {
                        effects.notices.push(Notice::PrefixGone {
                            network: *network,
                            by: one.by.clone(),
                        });
                    }
                }
                !goes
            });
            !told.is_empty()
        });
        if any {
            self.view = None;
            effects.changed = true;
        }
    }

    /// Records that `by` reports the network, until `expires`.
    fn tell(
        &mut self,
        network: Network,
        by: Teller,
        expires: Option<Instant>,
        now: Instant,
        effects: &mut Effects,
    ) {
        let own = matches!(by, Teller::Own { .. });
        if !own && !self.networks.contains_key(&network) && self.networks.len() >= NETWORKS_MOST {
            return;
        }
        let told = self.networks.entry(network).or_default();
        // The times change, whatever else does.
        self.view = None;
        let room = own || told.len() < TOLD_EACH;
        match told.iter_mut().find(|one| same(&one.by, &by)) {
            Some(one) => {
                let mut by = by;
                // A router that gave its MAC and now omits it still has it.
                if let (Teller::Advertised { mac: before, .. }, Teller::Advertised { mac: now, .. }) =
                    (&one.by, &mut by)
                    && now.is_none()
                {
                    *now = *before;
                }
                if shown(&one.by, now) != shown(&by, now) {
                    effects.changed = true;
                }
                one.by = by;
                one.last_seen = now;
                one.expires = expires;
            }
            None if room => {
                effects.changed = true;
                if !own {
                    effects.notices.push(Notice::Prefix {
                        network,
                        by: by.clone(),
                    });
                }
                told.push(Told {
                    by,
                    first_seen: now,
                    last_seen: now,
                    expires,
                });
            }
            None => {}
        }
    }

    /// A router advertised its link's networks. One with a lifetime of zero is withdrawn: no longer
    /// preferred from now, and kept as long as a host keeps an address in it, which is not
    /// immediately but up to two hours (RFC 4862, 5.5.3). Its addresses are still found meanwhile,
    /// and are on their way out: if the network were forgotten, none of them would say so.
    pub(crate) fn advertised(
        &mut self,
        advertisement: &Advertisement,
        now: Instant,
        effects: &mut Effects,
    ) {
        for said in &advertisement.prefixes {
            let by = Teller::Advertised {
                on: advertisement.on.clone(),
                from: advertisement.from,
                mac: advertisement.mac,
                on_link: said.on_link,
                autonomous: said.autonomous,
                managed: advertisement.managed,
                router: advertisement.router,
                preferred: match withdrawn(said) {
                    true => Some(now),
                    false => said.preferred.map(|left| now + left.min(ADVERTISED_MOST)),
                },
                valid: said.valid.and_then(|left| now.checked_add(left)),
            };
            let left = match withdrawn(said) {
                true => ADVERTISED_MOST,
                false => said
                    .valid
                    .map_or(ADVERTISED_MOST, |v| v.min(ADVERTISED_MOST)),
            };
            self.tell(said.network, by, Some(now + left), now, effects);
        }
    }

    /// A router lists these networks on its own interfaces, and no others: each stays for
    /// `lifetime` unless listed again.
    pub(crate) fn listed(
        &mut self,
        by: &Reporter,
        networks: Vec<Listed>,
        lifetime: Duration,
        now: Instant,
        effects: &mut Effects,
    ) {
        self.drop_where(
            |network, told| match &told.by {
                Teller::Reported {
                    by: of, interface, ..
                } => {
                    of == by
                        && !networks
                            .iter()
                            .any(|l| l.network == *network && l.interface == *interface)
                }
                _ => false,
            },
            effects,
        );
        for listed in networks {
            let teller = Teller::Reported {
                by: by.clone(),
                interface: listed.interface,
                mac: listed.mac,
                advertised: listed.advertised,
            };
            self.tell(listed.network, teller, Some(now + lifetime), now, effects);
        }
    }

    /// This machine has the address on the interface, with this prefix length.
    pub(crate) fn own(
        &mut self,
        ip: IpAddr,
        on: &Interface,
        prefix_len: u8,
        now: Instant,
        effects: &mut Effects,
    ) {
        // With another length it is in another network.
        self.own_gone(ip, on, effects);
        let Some(network) = Network::of_address(ip, prefix_len) else {
            return;
        };
        self.own.insert((on.clone(), ip), network);
        self.tell(network, Teller::Own { on: on.clone() }, None, now, effects);
    }

    /// The interface no longer has the address: its network goes with the last address in it.
    pub(crate) fn own_gone(&mut self, ip: IpAddr, on: &Interface, effects: &mut Effects) {
        let Some(network) = self.own.remove(&(on.clone(), ip)) else {
            return;
        };
        if self
            .own
            .iter()
            .any(|((other, _), of)| other == on && *of == network)
        {
            return;
        }
        self.drop_where(
            |of, told| *of == network && matches!(&told.by, Teller::Own { on: at } if at == on),
            effects,
        );
    }
}
