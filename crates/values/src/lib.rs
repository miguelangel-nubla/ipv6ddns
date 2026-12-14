//! The values every part of ipv6ddns reads and writes: a name in full, a duration, a network,
//! a secret. Each is a type that only a valid text makes, so what has one needs no check.

mod duration;
mod fqdn;
mod natural;
mod prefix;
mod schema;
mod secret;

pub use duration::{Span, parse_duration};
pub use fqdn::{Fqdn, ParseFqdnError, order as name_order};
pub use natural::natural;
pub use prefix::{ParsePrefixError, Prefix};
pub use secret::{KeyFile, Secret};
