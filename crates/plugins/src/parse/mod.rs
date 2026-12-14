//! Parsers for what routers print: each takes the text of a command or file, and skips every line
//! it can't parse, since a router's output contains other lines too.

pub mod freebsd;
pub mod leases;
pub mod linux;
