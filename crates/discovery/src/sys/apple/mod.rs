//! macOS: its interfaces, asked every few seconds, as it tells no changes cheaply, and its
//! neighbor table, as its own commands print it.

mod bpf;
mod links;
mod neighbors;

pub use bpf::{Frame, PacketSocket};
pub use links::watch_links;
pub use neighbors::neighbors;
