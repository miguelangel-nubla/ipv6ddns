//! macOS: its interfaces, asked every few seconds, as it tells no changes cheaply, and its
//! neighbor table, read from the kernel.

mod links;
mod neighbors;

pub use links::watch_links;
pub use neighbors::neighbors;
