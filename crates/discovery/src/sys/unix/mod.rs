//! The sockets that Linux and macOS have alike.

mod icmp6;
mod udp;

pub use icmp6::{Icmp6Socket, Packet};
pub use udp::{Datagram, LinkUdp};
