//! What the routers print, read: each function takes the text of a command or a file, and
//! passes over every line it can't read, as a router's output has lines of other things.

pub mod freebsd;
pub mod leases;
pub mod linux;
