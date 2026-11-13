//! The internet path, reproduced locally: the receiver knows nothing but the
//! code. It derives the sender's endpoint id from the code's nameplate, finds
//! the sender through address lookup (a local DNS/pkarr server standing in
//! for the public one), connects via a relay server, and transfers.

use std::{fs, sync::Arc, time::Duration};

use iroh::{
    RelayMode,
    test_utils::{DnsPkarrServer, run_relay_server},
    tls::CaTlsConfig,
};
use rift::{
    net::{Customize, NetOptions},
    receive::{Confirm, ReceiveOptions, receive},
    send::{SendOptions, Sender},
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_finds_sender_from_the_code_alone() {
    let dns = Arc::new(DnsPkarrServer::run().await.unwrap());
    let (relay_map, _relay_url, _relay) = run_relay_server().await.unwrap();
    let customize: Customize = Arc::new(move |builder| {
        builder
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .preset(dns.preset())
    });
    let net = NetOptions { offline: false, bind: None, customize: Some(customize) };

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
