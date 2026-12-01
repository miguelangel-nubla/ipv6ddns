//! What each system gives the discovery: its sockets, and its own tables. Everything that
//! differs by system is here, and nothing above it asks which system it runs on.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{Frame, Icmp6Socket, Packet, PacketSocket, watch_links};
