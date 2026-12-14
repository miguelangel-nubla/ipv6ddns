//! ipv6ddns: DNS names for every device on your network, wherever its addresses move.

pub mod acme;
pub mod alerts;
pub mod announce;
pub mod app;
pub mod blocklists;
pub mod certs;
pub mod desired;
pub mod device;
pub mod dns;
pub mod encrypted;
pub mod events;
pub mod explain;
mod files;
pub mod flags;
pub mod forward;
pub mod insight;
pub mod listen;
pub mod live;
pub mod metrics;
pub mod privilege;
pub mod push;
pub mod reconcile;
pub mod report;
pub mod updates;
pub mod web;
pub mod zone;
