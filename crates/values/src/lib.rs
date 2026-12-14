//! The values every part of ipv6ddns shares: a full DNS name, a duration, a network, a secret.
//! Each type can only be built from valid text, so code that holds one needs no further check.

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
