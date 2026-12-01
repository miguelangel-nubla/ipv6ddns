//! The hosts of the network: their addresses, their names, and how each was seen.
//!
//! The protocols and the plugins tell what they see as [`Event`]s. One task owns the [`Table`]
//! of hosts, takes the events in, and publishes a [`Snapshot`] after each change: see [`run`].
//! Nothing else reads or writes the table.

mod hostname;
mod mac;
mod model;
mod run;
mod table;

pub use hostname::HostName;
pub use mac::{Mac, ParseMacError};
pub use model::{
    Address, Claim, Config, Effects, Event, Hint, Host, Interface, Listing, Name, NameOrigin,
    Notice, Origin, Protocol, Record, Reporter, Request, Said, Scope, Sighting, Snapshot, Way,
    Whose,
};
pub use run::{Hosts, Reports, start};
pub use table::Table;
