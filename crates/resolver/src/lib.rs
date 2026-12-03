//! The DNS server's answers, with no socket: a query and a view of what the resolver knows
//! give an answer, or a question to ask upstream.
//!
//! A [`View`] is made whole from the names the tasks publish, the records written and the
//! rest of a resolver's settings, and swapped whole when one of them changes: a query reads
//! one view from its start to its end.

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
    answer::soa(origin, 10)
}

/// An address of a name a task publishes, with when it expires: never, of none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub expires: Option<Instant>,
}

/// A zone the resolver answers.
#[derive(Clone, Debug)]
pub struct Zone {
    pub origin: Name,
    /// The TTL of a name's addresses: an answer never outlasts its addresses.
    pub ttl: u32,
    /// The names the tasks publish, in lower case, each with its addresses now. One with no
    /// address is there: it has no data, and is not asked upstream.
    pub hosts: BTreeMap<Name, Vec<Address>>,
    /// The records written, by their name in lower case.
    pub records: BTreeMap<Name, Vec<Record>>,
}

/// What is done with the reverse name of a private network's address that has no name here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateReverse {
    /// Answered as no such name, as RFC 6303 asks: the question doesn't leave the network.
    #[default]
    Answer,
    /// Asked upstream, as any other name: for upstream servers of the network itself.
    Forward,
}

/// What a resolver knows, at one moment.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub zones: Vec<Zone>,
    /// The resolver's own records, of names outside its zones.
    pub own: BTreeMap<Name, Vec<Record>>,
    pub private_reverse: PrivateReverse,
    /// The domains whose names are asked of servers of their own, and not of the upstream
    /// ones: a name is of the deepest that holds it.
    pub forward: Vec<Name>,
    pub block: Option<Block>,
}

/// What a blocked name is answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockedAnswer {
    /// No such name, for any type: the client gives up at once.
    #[default]
    NxDomain,
    /// `0.0.0.0` and `::`, and no data of any other type: for the apps that ask again of a
    /// name that doesn't exist.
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
    /// How long a client keeps a blocked answer.
    pub ttl: u32,
}
