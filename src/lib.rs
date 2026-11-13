//! rift: secure, fast peer-to-peer file transfer.
//!
//! See `DESIGN.md` for the protocol and threat model.

pub mod code;
pub mod crypto;
pub mod fsutil;
pub mod net;
pub mod proto;
pub mod receive;
pub mod record;
pub mod send;
pub mod ui;

/// ALPN and protocol label. Bump on any wire-incompatible change.
pub const PROTOCOL: &[u8] = b"rift/1";
