//! iroh endpoint setup and connection helpers.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use iroh::{
    Endpoint, EndpointId, RelayMode, SecretKey,
    endpoint::{Builder, Connection, QuicTransportConfig, VarInt, presets},
};

use crate::{PROTOCOL, crypto::Binding};

/// Replaces the default relay and address-lookup configuration, e.g. to
/// point at self-hosted infrastructure. Receives a builder that has only the
/// TLS crypto provider set.
pub type Customize = Arc<dyn Fn(Builder) -> Builder + Send + Sync>;

#[derive(Clone, Default)]
pub struct NetOptions {
    /// No relays and no address lookup: only explicitly given addresses are
    /// used. For LANs and air-gapped networks.
    pub offline: bool,
    /// Local UDP address to bind instead of an OS-chosen port on all interfaces.
    pub bind: Option<SocketAddr>,
    /// Custom relay / lookup setup instead of the public iroh defaults.
    pub customize: Option<Customize>,
}

impl fmt::Debug for NetOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetOptions")
            .field("offline", &self.offline)
            .field("bind", &self.bind)
            .field("customize", &self.customize.is_some())
            .finish()
    }
}

/// Per-stream receive window.
///
/// Deliberately small. iroh's QUIC stack (noq 1.4) aborts a connection when a
/// single stream accumulates more than 1024 out-of-order gaps, which a burst
/// of packet loss can cause once the window holds more than ~2000 packets. At
/// 2 MiB that limit cannot be reached. Throughput on high-latency links comes
/// from striping large files over several streams instead (see `proto::SEGMENT`):
/// each stream can carry about 2 MiB per round trip.
const STREAM_WINDOW: u32 = 2 << 20;
/// How many file streams the receiver lets the sender have open at once.
pub const MAX_FILE_STREAMS: u32 = 64;
/// Connection-level window: bounds receiver memory if the disk cannot keep up.
const CONNECTION_WINDOW: u32 = MAX_FILE_STREAMS * STREAM_WINDOW;

pub async fn bind(secret: Option<&[u8; 32]>, opts: &NetOptions) -> Result<Endpoint> {
    let transport = QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONNECTION_WINDOW))
        .send_window(u64::from(CONNECTION_WINDOW))
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_FILE_STREAMS))
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        // Keeps the connection alive while a human reads the accept prompt.
        .keep_alive_interval(Duration::from_secs(5))
        .build();

    let mut builder = match (&opts.customize, opts.offline) {
        (Some(customize), _) => customize(Endpoint::builder(presets::Minimal)),
        (None, true) => Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled),
        // Public iroh relays plus DNS-based address lookup by endpoint id.
        (None, false) => Endpoint::builder(presets::N0),
    };
    builder = builder.transport_config(transport).alpns(vec![PROTOCOL.to_vec()]);
    if let Some(secret) = secret {
        builder = builder.secret_key(SecretKey::from_bytes(secret));
    }
    if let Some(addr) = opts.bind {
        builder = builder.bind_addr(addr).map_err(|e| anyhow!("invalid bind address: {e}"))?;
    }
    builder.bind().await.context("could not open a network endpoint")
}

/// The endpoint id that a pairing secret's sender will use.
pub fn endpoint_id(secret: &[u8; 32]) -> EndpointId {
    SecretKey::from_bytes(secret).public()
}

/// Collects the values that tie the PAKE to this QUIC connection.
pub fn binding(conn: &Connection, receiver: EndpointId, sender: EndpointId) -> Result<Binding> {
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, b"EXPORTER-rift/1 channel binding", b"")
        .map_err(|_| anyhow!("could not derive a TLS channel binding"))?;
    Ok(Binding { receiver_id: *receiver.as_bytes(), sender_id: *sender.as_bytes(), exporter })
}

/// "direct" or "relayed", for display.
pub fn path_kind(conn: &Connection) -> &'static str {
    match conn.paths().iter().find(|p| p.is_selected()) {
        Some(p) if p.is_relay() => "relayed",
        Some(p) if p.is_ip() => "direct",
        _ => "connecting",
    }
}
