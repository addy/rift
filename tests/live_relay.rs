//! Opt-in live verification tests against public n0 relays or a self-hosted
//! relay server (configured via `RIFT_RELAY` and optional `RIFT_RELAY_TOKEN`).
//! Skipped in normal `cargo test` runs.
//!
//! Run against n0's public relays:
//!   cargo test --test live_relay live_n0 -- --ignored --nocapture
//!
//! Run against a self-hosted token-gated relay:
//!   RIFT_RELAY=https://relay.example.com RIFT_RELAY_TOKEN=... \
//!     cargo test --test live_relay live_custom_relay -- --ignored --nocapture

use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::{RelayMode, RelayUrl, endpoint::presets};
use rift::{
    net::{Customize, NetOptions, RELAY_ENV, RELAY_TOKEN_ENV, RelayOptions},
    receive::{Confirm, ReceiveOptions, receive},
    send::{SendOptions, Sender},
};
use zeroize::Zeroizing;

fn required_custom_relay() -> String {
    std::env::var(RELAY_ENV)
        .ok()
        .and_then(|s| rift::net::parse_relay_env_urls(&s).ok().flatten())
        .and_then(|mut v| v.drain(..).next())
        .unwrap_or_else(|| panic!("set {RELAY_ENV} (e.g. https://relay.example.com) to run this test"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires internet access to n0 relays and DNS"]
async fn live_n0_forced_relayed_transfer_with_code_and_ticket() {
    let customize: Customize =
        Arc::new(|builder| builder.preset(presets::N0).relay_mode(RelayMode::Default).clear_ip_transports());
    let net = NetOptions {
        offline: false,
        relay: RelayOptions::N0,
        customize: Some(customize),
        ..NetOptions::default()
    };

    let dir = std::env::temp_dir().join(format!("rift-live-n0-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i.wrapping_mul(29) % 251) as u8).collect();
    fs::write(dir.join("n0.bin"), &data).unwrap();

    for ticket in [false, true] {
        let out = dir.join(if ticket { "out-ticket" } else { "out-code" });
        let sender = Sender::bind(SendOptions {
            paths: vec![dir.join("n0.bin")],
            ticket,
            words: 3,
            max_attempts: 3,
            parallel: 4,
            net: net.clone(),
            quiet: true,
        })
        .await
        .unwrap();
        let home = sender.home_relay().expect("expected n0 home relay").clone();
        let code = sender.code().to_string();
        eprintln!("[live n0 relayed, ticket={ticket}] home={home} code={code}");
        let send = tokio::spawn(sender.run());

        let recv_summary = receive(ReceiveOptions {
            code,
            out: out.clone(),
            confirm: Confirm::Yes,
            overwrite: false,
            peer_addrs: vec![],
            net: net.clone(),
            connect_timeout: Duration::from_secs(45),
            quiet: true,
        })
        .await
        .unwrap();
        let send_summary = send.await.unwrap().unwrap();
        eprintln!("[live n0 relayed, ticket={ticket}] sent: {send_summary} | recv: {recv_summary}");
        assert_eq!(send_summary.path, "relayed");
        assert_eq!(recv_summary.path, "relayed");
        assert_eq!(fs::read(out.join("n0.bin")).unwrap(), data);
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires internet access and RIFT_RELAY pointing at a token-gated relay"]
async fn live_custom_relay_rejects_unauthenticated_and_wrong_token() {
    let url = required_custom_relay();
    let dir = std::env::temp_dir().join(format!("rift-live-deny-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("probe.txt"), b"probe").unwrap();

    for (label, token) in
        [("missing", None), ("wrong", Some(Zeroizing::new("definitely-wrong-token".into())))]
    {
        let net = NetOptions {
            offline: false,
            relay: RelayOptions::Custom { urls: vec![url.clone()], auth_token: token, quic_port: None },
            ..NetOptions::default()
        };
        let started = Instant::now();
        let err = match Sender::bind(SendOptions {
            paths: vec![dir.join("probe.txt")],
            ticket: false,
            words: 3,
            max_attempts: 3,
            parallel: 2,
            net,
            quiet: true,
        })
        .await
        {
            Ok(_) => panic!("expected {url} to reject {label} token"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        eprintln!("[{label}] rejected in {:?}: {msg}", started.elapsed());
        assert!(started.elapsed() < Duration::from_secs(8), "took too long: {:?}", started.elapsed());
        assert!(msg.contains("denied authentication"), "{msg}");
        assert!(msg.contains(RELAY_TOKEN_ENV), "{msg}");
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires internet access, RIFT_RELAY, and (if gated) RIFT_RELAY_TOKEN"]
async fn live_custom_relay_forced_relayed_transfer_with_code_and_ticket() {
    let url = required_custom_relay();
    let expected_url: RelayUrl = url.parse().expect("valid relay URL");
    let token = rift::net::relay_token_from_env();

    let relay_opts = RelayOptions::Custom { urls: vec![url], auth_token: token, quic_port: None };
    let mode = relay_opts.to_relay_mode().unwrap();
    // Use n0 address lookup + the custom relay, with IP transports cleared so
    // 100% of bytes are guaranteed to traverse the custom relay.
    let customize: Customize =
        Arc::new(move |builder| builder.preset(presets::N0).relay_mode(mode.clone()).clear_ip_transports());
    let net =
        NetOptions { offline: false, relay: relay_opts, customize: Some(customize), ..NetOptions::default() };

    let dir = std::env::temp_dir().join(format!("rift-live-relayed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..2_000_000u32).map(|i| (i.wrapping_mul(31) % 251) as u8).collect();
    fs::write(dir.join("relayed.bin"), &data).unwrap();

    for ticket in [false, true] {
        let out = dir.join(if ticket { "out-ticket" } else { "out-code" });
        let sender = Sender::bind(SendOptions {
            paths: vec![dir.join("relayed.bin")],
            ticket,
            words: 3,
            max_attempts: 3,
            parallel: 4,
            net: net.clone(),
            quiet: true,
        })
        .await
        .unwrap();
        assert_eq!(sender.home_relay(), Some(&expected_url));
        let code = sender.code().to_string();
        eprintln!(
            "[live custom relayed, ticket={ticket}] connected to {} with code {code}",
            sender.home_relay().unwrap()
        );
        let send = tokio::spawn(sender.run());

        let recv_summary = receive(ReceiveOptions {
            code,
            out: out.clone(),
            confirm: Confirm::Yes,
            overwrite: false,
            peer_addrs: vec![],
            net: net.clone(),
            connect_timeout: Duration::from_secs(45),
            quiet: true,
        })
        .await
        .unwrap();
        let send_summary = send.await.unwrap().unwrap();
        eprintln!("[live custom relayed, ticket={ticket}] sent: {send_summary} | recv: {recv_summary}");
        assert_eq!(send_summary.path, "relayed");
        assert_eq!(recv_summary.path, "relayed");
        assert_eq!(fs::read(out.join("relayed.bin")).unwrap(), data);
    }

    fs::remove_dir_all(&dir).unwrap();
}
