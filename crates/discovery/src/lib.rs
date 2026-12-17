//! The hosts on the network: their addresses, their names, and how each was seen.
//!
//! The protocols and plugins report what they see as [`Event`]s. One task owns the host [`Table`],
//! applies the events, and publishes a [`Snapshot`] after each change: see `run`. Nothing else
//! reads or writes the table.

pub mod advertise;
pub mod arp;
mod discover;
pub mod guard;
mod hostname;
pub mod links;
pub mod listen;
mod mac;
mod model;
pub mod names;
pub mod ndp;
pub mod pace;
mod prefixes;
mod remember;
mod run;
pub mod solicit;
pub mod sys;
mod table;
pub mod tables;
pub mod traffic;
pub mod vendor;
pub mod wire;

pub use advertise::{Advertising, Announcement, Instance, Place};
pub use discover::{Discovery, Settings};
pub use hostname::HostName;
pub use mac::{Mac, ParseMacError};
pub use model::{
    Address, Advertised, Advertisement, Announced, Claim, Config, Effects, Event, Hint, Holder,
    Host, Interface, Listed, Listing, Name, NameOrigin, NameSource, Network, Notice, Offer, Origin,
    PROBES, Prefix, Protocol, Record, Reporter, Request, Said, Scope, Service, Sighting, Snapshot,
    Teller, Told, Way, Whose,
};
pub use run::{Hosts, Reports, start};
pub use table::Table;
pub use traffic::Traffic;
pub use wire::icmp6::Dnr;
