//! The internet path, reproduced locally: the receiver knows nothing but the
//! code. It derives the sender's endpoint id from the code's nameplate, finds
//! the sender through address lookup (a local DNS/pkarr server standing in
//! for the public one), connects via a relay server, and transfers.

use std::{
    fs,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use iroh::{
    EndpointId, RelayMode,
    test_utils::{DnsPkarrServer, run_relay_server, run_relay_server_with_access},
    tls::CaTlsConfig,
};
use iroh_relay::server::{Access, AccessControl, ClientRequest};
use rift::{
    net::{Customize, NetOptions, RelayOptions},
    receive::{Confirm, ReceiveOptions, receive},
    send::{SendOptions, Sender},
};
use zeroize::Zeroizing;

const TOKEN: &str = "test-shared-token";
const DENIAL_REASON: &str = "invalid relay token";

type Attempts = Arc<Mutex<Vec<(EndpointId, Option<String>)>>>;

#[derive(Debug)]
struct TokenAccess(&'static str, Attempts);

impl AccessControl for TokenAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let token = request.auth_token().map(|t| t.to_string());
        self.1.lock().unwrap().push((request.endpoint_id(), token));
        if request.auth_token().as_deref() == Some(self.0) {
            Access::Allow
        } else {
            Access::Deny { reason: Some(DENIAL_REASON.to_string()) }
        }
    }
}

fn net_for_local_relay(dns: Arc<DnsPkarrServer>, relay: RelayOptions, relay_only: bool) -> NetOptions {
    let mode = relay.to_relay_mode().expect("valid relay options");
    let customize: Customize = Arc::new(move |builder| {
        let mut builder = builder
            .relay_mode(mode.clone())
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .preset(dns.preset());
        if relay_only {
            builder = builder.clear_ip_transports();
        }
        builder
    });
    NetOptions { offline: false, relay, customize: Some(customize), ..NetOptions::default() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_finds_sender_from_the_code_alone() {
    let dns = Arc::new(DnsPkarrServer::run().await.unwrap());
    let (relay_map, relay_url, _relay) = run_relay_server().await.unwrap();
    let customize: Customize = Arc::new(move |builder| {
        builder
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .preset(dns.preset())
    });
    let net = NetOptions { offline: false, customize: Some(customize), ..NetOptions::default() };

    let dir = std::env::temp_dir().join(format!("rift-rendezvous-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    fs::write(dir.join("f.bin"), &data).unwrap();

    for ticket in [false, true] {
        let out = dir.join(if ticket { "out-ticket" } else { "out-code" });
        let sender = Sender::bind(SendOptions {
            paths: vec![dir.join("f.bin")],
            ticket,
            words: 3,
            max_attempts: 3,
            parallel: 4,
            net: net.clone(),
            quiet: true,
        })
        .await
        .unwrap();
        assert_eq!(sender.home_relay(), Some(&relay_url));
        let code = sender.code().to_string();
        let send = tokio::spawn(sender.run());

        receive(ReceiveOptions {
            code,
            out: out.clone(),
            confirm: Confirm::Yes,
            overwrite: false,
            peer_addrs: vec![], // no address hints at all
            net: net.clone(),
            connect_timeout: Duration::from_secs(30),
            quiet: true,
        })
        .await
        .unwrap();
        send.await.unwrap().unwrap();
        assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_gated_relay_transfers_relayed_only_with_valid_token() {
    let dns = Arc::new(DnsPkarrServer::run().await.unwrap());
    let attempts = Attempts::default();
    let access = Arc::new(TokenAccess(TOKEN, attempts.clone()));
    let (relay_map, relay_url, _relay) = run_relay_server_with_access(true, access).await.unwrap();
    let quic_port = relay_map.relays::<Vec<_>>().first().and_then(|r| r.quic.as_ref().map(|q| q.port));

    let relay_opts = RelayOptions::Custom {
        urls: vec![relay_url.to_string()],
        auth_token: Some(Zeroizing::new(format!("  {TOKEN}\n"))),
        quic_port,
    };
    // Both endpoints drop IP transports, forcing 100% of traffic through the gated relay.
    let net = net_for_local_relay(dns, relay_opts, true);

    let dir = std::env::temp_dir().join(format!("rift-gated-relay-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(dir.join("payload.bin"), &data).unwrap();

    for ticket in [false, true] {
        let out = dir.join(if ticket { "out-ticket" } else { "out-code" });
        let sender = Sender::bind(SendOptions {
            paths: vec![dir.join("payload.bin")],
            ticket,
            words: 3,
            max_attempts: 3,
            parallel: 4,
            net: net.clone(),
            quiet: true,
        })
        .await
        .unwrap();
        assert_eq!(sender.home_relay(), Some(&relay_url));
        let code = sender.code().to_string();
        let send = tokio::spawn(sender.run());

        let recv_summary = receive(ReceiveOptions {
            code,
            out: out.clone(),
            confirm: Confirm::Yes,
            overwrite: false,
            peer_addrs: vec![],
            net: net.clone(),
            connect_timeout: Duration::from_secs(30),
            quiet: true,
        })
        .await
        .unwrap();
        let send_summary = send.await.unwrap().unwrap();
        assert_eq!(send_summary.path, "relayed");
        assert_eq!(recv_summary.path, "relayed");
        assert_eq!(fs::read(out.join("payload.bin")).unwrap(), data);
    }

    let seen = attempts.lock().unwrap();
    assert!(seen.len() >= 4, "expected auth attempts for sender and receiver, saw {seen:?}");
    assert!(seen.iter().all(|(_, tok)| tok.as_deref() == Some(TOKEN)));
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_gated_relay_rejects_missing_and_wrong_token_fast() {
    let dns = Arc::new(DnsPkarrServer::run().await.unwrap());
    let attempts = Attempts::default();
    let access = Arc::new(TokenAccess(TOKEN, attempts.clone()));
    let (relay_map, relay_url, _relay) = run_relay_server_with_access(true, access).await.unwrap();
    let quic_port = relay_map.relays::<Vec<_>>().first().and_then(|r| r.quic.as_ref().map(|q| q.port));

    let dir = std::env::temp_dir().join(format!("rift-gated-deny-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("secret.txt"), b"top secret").unwrap();

    // 1. Sender with no token fails fast with a clear RIFT_RELAY_TOKEN error.
    let no_token_net = net_for_local_relay(
        dns.clone(),
        RelayOptions::Custom { urls: vec![relay_url.to_string()], auth_token: None, quic_port },
        true,
    );
    let started = Instant::now();
    let err = match Sender::bind(SendOptions {
        paths: vec![dir.join("secret.txt")],
        ticket: false,
        words: 3,
        max_attempts: 3,
        parallel: 2,
        net: no_token_net.clone(),
        quiet: true,
    })
    .await
    {
        Ok(_) => panic!("sender without token should be rejected"),
        Err(e) => e,
    };
    assert!(started.elapsed() < Duration::from_secs(5), "took too long: {:?}", started.elapsed());
    let msg = format!("{err:#}");
    assert!(msg.contains("denied authentication"), "{msg}");
    assert!(msg.contains("RIFT_RELAY_TOKEN"), "{msg}");

    // 2. Sender with wrong token fails fast.
    let wrong_token_net = net_for_local_relay(
        dns.clone(),
        RelayOptions::Custom {
            urls: vec![relay_url.to_string()],
            auth_token: Some(Zeroizing::new("wrong-token".into())),
            quic_port,
        },
        true,
    );
    let started = Instant::now();
    let err = match Sender::bind(SendOptions {
        paths: vec![dir.join("secret.txt")],
        ticket: false,
        words: 3,
        max_attempts: 3,
        parallel: 2,
        net: wrong_token_net.clone(),
        quiet: true,
    })
    .await
    {
        Ok(_) => panic!("sender with wrong token should be rejected"),
        Err(e) => e,
    };
    assert!(started.elapsed() < Duration::from_secs(5), "took too long: {:?}", started.elapsed());
    let msg = format!("{err:#}");
    assert!(msg.contains("denied authentication"), "{msg}");
    assert!(msg.contains("RIFT_RELAY_TOKEN"), "{msg}");

    // 3. Sender with valid token binds, then receivers without / with wrong token fail fast
    //    rather than waiting out the 30s connect_timeout.
    let good_net = net_for_local_relay(
        dns,
        RelayOptions::Custom {
            urls: vec![relay_url.to_string()],
            auth_token: Some(Zeroizing::new(TOKEN.into())),
            quic_port,
        },
        true,
    );
    let sender = Sender::bind(SendOptions {
        paths: vec![dir.join("secret.txt")],
        ticket: false,
        words: 3,
        max_attempts: 3,
        parallel: 2,
        net: good_net,
        quiet: true,
    })
    .await
    .unwrap();
    let code = sender.code().to_string();
    let send_task = tokio::spawn(sender.run());

    for (label, bad_net) in [("missing", no_token_net), ("wrong", wrong_token_net)] {
        let started = Instant::now();
        let err = receive(ReceiveOptions {
            code: code.clone(),
            out: dir.join(format!("out-{label}")),
            confirm: Confirm::Yes,
            overwrite: false,
            peer_addrs: vec![],
            net: bad_net,
            connect_timeout: Duration::from_secs(30),
            quiet: true,
        })
        .await
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "receiver ({label}) took too long: {:?}",
            started.elapsed()
        );
        let msg = format!("{err:#}");
        assert!(msg.contains("denied authentication"), "{label}: {msg}");
        assert!(msg.contains("RIFT_RELAY_TOKEN"), "{label}: {msg}");
    }

    send_task.abort();
    fs::remove_dir_all(&dir).unwrap();
}
