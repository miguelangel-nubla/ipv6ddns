//! What each operating system provides to the discovery: its sockets, and its own tables.
//! Everything system-specific is here, and nothing above this asks which system it runs on.

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod unix;

#[cfg(target_vendor = "apple")]
pub use apple::{Frame, PacketSocket, neighbors, watch_links};
#[cfg(target_os = "linux")]
pub use linux::{Frame, PacketSocket, watch_links};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub use unix::{Datagram, Icmp6Socket, LinkUdp, Packet};
