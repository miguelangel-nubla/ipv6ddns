//! macOS: its interfaces, polled every few seconds since it has no cheap change notifications, and
//! its neighbor table, as its own commands print it.

mod bpf;
mod links;
mod neighbors;

pub use bpf::{Frame, PacketSocket};
pub use links::watch_links;
pub use neighbors::neighbors;
