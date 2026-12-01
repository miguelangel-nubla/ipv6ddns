//! The DNS server's answers, with no socket: a query and a view of what the resolver knows
//! give an answer, or a question to ask upstream.
//!
//! A [`View`] is made whole from the names the tasks publish, the records written and the
//! rest of a resolver's settings, and swapped whole when one of them changes: a query reads
//! one view from its start to its end.

mod answer;
mod cache;
mod records;
mod reverse;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;

pub use answer::{Kind, Pending, Reply, Step, UDP_SIZE, udp_limit, wire};
pub use cache::Cache;
pub use hickory_proto::op::Message;
pub use hickory_proto::rr::{Name, RData, Record};
pub use records::parse as parse_records;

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
}
