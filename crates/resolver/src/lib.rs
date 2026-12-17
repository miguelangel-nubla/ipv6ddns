//! The DNS server's answers, without sockets: a query and a view of what the resolver knows give an
//! answer, or a question to ask upstream.
//!
//! A [`View`] is built whole from the names the tasks publish, the written records and the rest of
//! a resolver's settings, and replaced whole when any of them changes: a query reads one view from
//! start to end.

mod answer;
mod blocklist;
mod cache;
pub mod ddr;
mod records;
mod reverse;
pub mod update;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

pub use answer::{Kind, Pending, Reply, Route, Step, UDP_SIZE, udp_limit, wire};
pub use blocklist::Blocklist;
pub use cache::{Cache, Hit, Policy, STALE_TTL, StaleAnswer};
pub use hickory_proto::op::Message;
pub use hickory_proto::rr::{Name, RData, Record};
pub use records::parse as parse_records;

/// The SOA the resolver makes for a zone.
pub fn soa_of(origin: &Name) -> Record {
    answer::soa(origin, answer::NO_DATA)
}

/// An address of a name a task publishes, with when it expires: `None` for never.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub expires: Option<Instant>,
    /// Where the name stands for the reverse lookup of the address, lowest first; none when it
    /// doesn't answer it.
    pub ptr: Option<Rank>,
}

/// Where a task's name stands for the reverse lookup of an address, lowest first: its task's
/// position, its own among the task's names, then that of the source of the host name it was made
/// from.
pub type Rank = (usize, usize, usize);

/// Which of the names an address has answer its reverse lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reverse {
    /// One name: of the zones that answer this way, and the resolver's own records, the written
    /// records' first, then the tasks' name of lowest rank, then the first in alphabetical order.
    #[default]
    First,
    /// Every name the zone has for the address.
    All,
}

/// A zone the resolver answers.
#[derive(Clone, Debug)]
pub struct Zone {
    pub origin: Name,
    /// The TTL of a name's addresses: an answer never outlasts its addresses.
    pub ttl: u32,
    /// The names the tasks publish, in lower case, each with its current addresses. A name with no
    /// address is still here: it has no data, and is not asked upstream.
    pub hosts: BTreeMap<Name, Vec<Address>>,
    /// The written records, by their name in lower case.
    pub records: BTreeMap<Name, Vec<Record>>,
    pub reverse: Reverse,
}

/// What to do with the reverse name of a private address that has no name here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateReverse {
    /// Answer "no such name", as RFC 6303 asks: the question doesn't leave the network.
    #[default]
    Answer,
    /// Ask upstream, like any other name: for upstream servers on the network itself.
    Forward,
}

/// What a resolver knows at one moment.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub zones: Vec<Zone>,
    /// The resolver's own records, for names outside its zones.
    pub own: BTreeMap<Name, Vec<Record>>,
    pub private_reverse: PrivateReverse,
    /// The domains whose names are asked of their own servers instead of the upstream ones: a name
    /// goes to the deepest domain that holds it.
    pub forward: Vec<Name>,
    pub block: Option<Block>,
}

/// How a blocked name is answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockedAnswer {
    /// No such name, for any type: the client gives up at once.
    #[default]
    NxDomain,
    /// `0.0.0.0` and `::`, and no data for any other type: for apps that keep retrying a name that
    /// doesn't exist.
    Null,
}

/// The names a resolver answers as blocked.
#[derive(Clone, Debug, Default)]
pub struct Block {
    /// The lists whose names are blocked, each with every name below it.
    pub lists: Vec<Arc<Blocklist>>,
    /// The names never blocked, each with every name below it.
    pub allow: Vec<Name>,
    pub answer: BlockedAnswer,
    /// How long a client caches a blocked answer.
    pub ttl: u32,
}
