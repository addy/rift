//! iroh endpoint setup and connection helpers.

use std::{fmt, net::SocketAddr, str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, Watcher,
    endpoint::{Builder, Connection, QuicTransportConfig, VarInt, presets},
};
use zeroize::Zeroizing;

use crate::{PROTOCOL, crypto::Binding};

/// Default UDP port of a relay's QUIC address discovery (QAD) endpoint.
pub const DEFAULT_RELAY_QUIC_PORT: u16 = 7842;

/// Environment variable configuring custom relay URL(s) (comma-separated).
pub const RELAY_ENV: &str = "RIFT_RELAY";

/// Environment variable holding the bearer token for a token-gated relay.
///
/// The CLI reads the token only from this variable (never from argv, which is
/// visible in `ps` and shell history).
pub const RELAY_TOKEN_ENV: &str = "RIFT_RELAY_TOKEN";

/// Replaces the default relay and address-lookup configuration, e.g. to
/// point at self-hosted infrastructure. Receives a builder that has only the
/// TLS crypto provider set.
pub type Customize = Arc<dyn Fn(Builder) -> Builder + Send + Sync>;

/// Which relay servers to use when [`NetOptions::offline`] is false.
///
/// Address lookup (mapping a short code's endpoint id to its relay) still uses
/// n0's DNS/pkarr servers unless overridden via [`NetOptions::customize`].
#[derive(Clone, Default, PartialEq, Eq)]
pub enum RelayOptions {
    /// Use n0's public iroh relays (default).
    #[default]
    N0,
    /// Use one or more self-hosted / custom relay URLs.
    Custom {
        /// Relay server URLs (at least one; invalid URLs fail fast).
        urls: Vec<String>,
        /// Optional bearer token sent to the relay(s). Zeroized on drop and
        /// redacted from `Debug`.
        auth_token: Option<Zeroizing<String>>,
        /// UDP port of the relays' QUIC address discovery endpoint
        /// (defaults to [`DEFAULT_RELAY_QUIC_PORT`]).
        quic_port: Option<u16>,
    },
}

impl fmt::Debug for RelayOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::N0 => f.write_str("N0"),
            Self::Custom { urls, auth_token, quic_port } => f
                .debug_struct("Custom")
                .field("urls", urls)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("quic_port", quic_port)
                .finish(),
        }
    }
}

impl RelayOptions {
    /// Whether a non-blank authentication token is configured.
    pub fn has_auth_token(&self) -> bool {
        match self {
            Self::N0 => false,
            Self::Custom { auth_token, .. } => auth_token.as_deref().and_then(|s| non_blank(s)).is_some(),
        }
    }

    /// Validates the settings and builds the iroh [`RelayMode`].
    ///
    /// Invalid or missing relay URLs always return an error rather than
    /// silently falling back to n0's relays.
    pub fn to_relay_mode(&self) -> Result<RelayMode> {
        match self {
            Self::N0 => Ok(RelayMode::Default),
            Self::Custom { urls, auth_token, quic_port } => {
                if urls.is_empty() {
                    bail!("no relay URLs configured");
                }
                let port = quic_port.unwrap_or(DEFAULT_RELAY_QUIC_PORT);
                let mut configs = Vec::with_capacity(urls.len());
                for raw in urls {
                    let trimmed = raw.trim();
                    let url =
                        RelayUrl::from_str(trimmed).with_context(|| format!("invalid relay URL {raw:?}"))?;
                    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
                        bail!("invalid relay URL {raw:?}: must be an http:// or https:// URL with a host");
                    }
                    let mut config = RelayConfig::from(url);
                    if let Some(quic) = config.quic.as_mut() {
                        quic.port = port;
                    }
                    configs.push(config);
                }
                let map: RelayMap = configs.into_iter().collect();
                let token = auth_token.as_deref().and_then(|s| non_blank(s));
                Ok(RelayMode::Custom(match token {
                    Some(token) => map.with_auth_token(token),
                    None => map,
                }))
            }
        }
    }
}

/// Parses a comma-separated `RIFT_RELAY` environment variable value.
/// Returns `None` if blank/whitespace-only.
pub fn parse_relay_env_urls(raw: &str) -> Result<Option<Vec<String>>> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let urls: Vec<String> = raw.split(',').map(|s| s.trim().to_string()).collect();
    if urls.iter().any(|u| u.is_empty()) {
        bail!("{RELAY_ENV} contains an empty entry: {raw:?}");
    }
    Ok(Some(urls))
}

/// Reads the relay auth token from [`RELAY_TOKEN_ENV`], trimming whitespace.
/// Blank values count as unset.
pub fn relay_token_from_env() -> Option<Zeroizing<String>> {
    let raw = Zeroizing::new(std::env::var(RELAY_TOKEN_ENV).ok()?);
    non_blank(&raw).map(|s| Zeroizing::new(s.to_owned()))
}

/// `t` trimmed, or `None` if blank.
pub(crate) fn non_blank(t: &str) -> Option<&str> {
    let trimmed = t.trim();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

#[derive(Clone, Default)]
pub struct NetOptions {
    /// No relays and no address lookup: only explicitly given addresses are
    /// used. For LANs and air-gapped networks.
    pub offline: bool,
    /// Local UDP address to bind instead of an OS-chosen port on all interfaces.
    pub bind: Option<SocketAddr>,
    /// Relay configuration used when `offline` is false and `customize` is None.
    pub relay: RelayOptions,
    /// Custom relay / lookup setup instead of the defaults.
    pub customize: Option<Customize>,
}

impl fmt::Debug for NetOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetOptions")
            .field("offline", &self.offline)
            .field("bind", &self.bind)
            .field("relay", &self.relay)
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
        // n0 DNS/pkarr address lookup by endpoint id, paired with the chosen relay(s).
        (None, false) => {
            let relay_mode = opts.relay.to_relay_mode()?;
            Endpoint::builder(presets::N0).relay_mode(relay_mode)
        }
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

/// Result of waiting for an endpoint to establish a home relay connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayWait {
    /// Connected to a home relay.
    Connected(RelayUrl),
    /// The relay rejected our credentials; retrying will not help.
    AuthDenied { url: RelayUrl, reason: String },
    /// Timed out before a relay connected or reported an auth denial.
    TimedOut { last_error: Option<(RelayUrl, String)> },
}

/// Waits up to `limit` for `endpoint` to connect to a home relay, returning
/// early if the relay denies authentication.
pub async fn wait_online(endpoint: &Endpoint, limit: Duration) -> RelayWait {
    let mut watcher = endpoint.home_relay_status();
    let mut last_error: Option<(RelayUrl, String)> = None;
    let check = async {
        let mut statuses = watcher.get();
        loop {
            if let Some(connected) = statuses.iter().find(|s| s.is_connected()) {
                return RelayWait::Connected(connected.url().clone());
            }
            if let Some((url, reason)) = all_auth_denied(&statuses) {
                return RelayWait::AuthDenied { url, reason };
            }
            if let Some(failed) = statuses.iter().find(|s| s.last_error().is_some())
                && let Some(err) = failed.last_error()
            {
                last_error = Some((failed.url().clone(), format!("{err:#}")));
            }
            match watcher.updated().await {
                Ok(next) => statuses = next,
                Err(_) => std::future::pending::<()>().await,
            }
        }
    };
    match tokio::time::timeout(limit, check).await {
        Ok(outcome) => outcome,
        Err(_) => RelayWait::TimedOut { last_error },
    }
}

/// Resolves if the endpoint's home relay(s) all deny authentication while none
/// is connected. Otherwise stays pending until the endpoint is dropped.
pub async fn wait_auth_denied(endpoint: &Endpoint) -> (RelayUrl, String) {
    let mut watcher = endpoint.home_relay_status();
    let mut statuses = watcher.get();
    loop {
        if let Some(denied) = all_auth_denied(&statuses) {
            return denied;
        }
        match watcher.updated().await {
            Ok(next) => statuses = next,
            Err(_) => std::future::pending::<()>().await,
        }
    }
}

fn all_auth_denied(statuses: &[iroh::endpoint::RelayStatus]) -> Option<(RelayUrl, String)> {
    if statuses.is_empty() || statuses.iter().any(|s| s.is_connected()) {
        return None;
    }
    if statuses.iter().all(|s| s.auth_denied_reason().is_some()) {
        let first = &statuses[0];
        let reason = first.auth_denied_reason().unwrap_or("access denied").to_owned();
        return Some((first.url().clone(), reason));
    }
    None
}

/// Formats an actionable error when a relay rejects authentication.
pub(crate) fn auth_denied_error(url: &RelayUrl, reason: &str, has_token: bool) -> anyhow::Error {
    if has_token {
        anyhow!("relay {url} denied authentication ({reason}); check {RELAY_TOKEN_ENV}")
    } else {
        anyhow!("relay {url} denied authentication ({reason}); set {RELAY_TOKEN_ENV} or pass --n0-relays")
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_relay_uses_n0_public_relays() {
        let opts = RelayOptions::default();
        assert_eq!(opts, RelayOptions::N0);
        assert_eq!(opts.to_relay_mode().unwrap(), RelayMode::Default);
        assert!(!opts.has_auth_token());
    }

    #[test]
    fn custom_relay_builds_map_with_default_qad_port() {
        let opts = RelayOptions::Custom {
            urls: vec!["https://relay.example.com".into()],
            auth_token: None,
            quic_port: None,
        };
        let RelayMode::Custom(map) = opts.to_relay_mode().unwrap() else {
            panic!("expected custom relay mode")
        };
        let relays: Vec<_> = map.relays();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].url, RelayUrl::from_str("https://relay.example.com/").unwrap());
        assert_eq!(relays[0].quic.as_ref().map(|q| q.port), Some(DEFAULT_RELAY_QUIC_PORT));
        assert_eq!(relays[0].auth_token, None);
    }

    #[test]
    fn relay_url_trailing_slash_is_normalized() {
        let a = RelayOptions::Custom {
            urls: vec!["https://relay.example.com".into()],
            auth_token: None,
            quic_port: None,
        };
        let b = RelayOptions::Custom {
            urls: vec!["https://relay.example.com/".into()],
            auth_token: None,
            quic_port: None,
        };
        assert_eq!(a.to_relay_mode().unwrap(), b.to_relay_mode().unwrap());
    }

    #[test]
    fn relay_token_is_trimmed_and_blank_is_unset() {
        let with_token = RelayOptions::Custom {
            urls: vec!["https://relay.example.com".into()],
            auth_token: Some(Zeroizing::new("  secret-token\n".into())),
            quic_port: Some(7999),
        };
        assert!(with_token.has_auth_token());
        let RelayMode::Custom(map) = with_token.to_relay_mode().unwrap() else { panic!() };
        let relays: Vec<_> = map.relays();
        assert_eq!(relays[0].auth_token.as_deref(), Some("secret-token"));
        assert_eq!(relays[0].quic.as_ref().map(|q| q.port), Some(7999));

        let blank_token = RelayOptions::Custom {
            urls: vec!["https://relay.example.com".into()],
            auth_token: Some(Zeroizing::new("   \t\n".into())),
            quic_port: None,
        };
        assert!(!blank_token.has_auth_token());
        let RelayMode::Custom(map) = blank_token.to_relay_mode().unwrap() else { panic!() };
        let relays: Vec<_> = map.relays();
        assert_eq!(relays[0].auth_token, None);
    }

    #[test]
    fn relay_options_debug_redacts_token() {
        let opts = NetOptions {
            relay: RelayOptions::Custom {
                urls: vec!["https://relay.example.com".into()],
                auth_token: Some(Zeroizing::new("super-secret-value".into())),
                quic_port: None,
            },
            ..Default::default()
        };
        let dbg = format!("{opts:?} {opts:#?}");
        assert!(!dbg.contains("super-secret-value"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[test]
    fn invalid_and_empty_relay_urls_are_rejected() {
        let empty = RelayOptions::Custom { urls: vec![], auth_token: None, quic_port: None };
        assert!(empty.to_relay_mode().is_err());

        for bad in
            ["", "not a url", "relay.example.com", "ftp://relay.example.com", "https://", "mailto:a@b.com"]
        {
            let opts = RelayOptions::Custom { urls: vec![bad.into()], auth_token: None, quic_port: None };
            assert!(opts.to_relay_mode().is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn parse_relay_env_handles_blank_multiple_and_empty_entries() {
        assert_eq!(parse_relay_env_urls("").unwrap(), None);
        assert_eq!(parse_relay_env_urls("   ").unwrap(), None);
        assert_eq!(
            parse_relay_env_urls("https://a.example, https://b.example").unwrap(),
            Some(vec!["https://a.example".into(), "https://b.example".into()])
        );
        assert!(parse_relay_env_urls("https://a.example,").is_err());
        assert!(parse_relay_env_urls(",https://a.example").is_err());
    }
}
