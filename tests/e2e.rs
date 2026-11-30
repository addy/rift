//! End-to-end transfers over real QUIC connections on loopback, in offline
//! mode (no relay or lookup servers involved).

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use rift::{
    net::NetOptions,
    receive::{Confirm, ReceiveOptions, receive},
    send::{SendOptions, Sender},
    ui::Summary,
};

const SEG: usize = rift::proto::SEGMENT as usize;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rift-e2e-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[1] ^ seed).collect()
}

fn net() -> NetOptions {
    NetOptions { offline: true, bind: Some("127.0.0.1:0".parse().unwrap()), ..NetOptions::default() }
}

async fn sender(paths: Vec<PathBuf>, ticket: bool, max_attempts: u32) -> (Sender, SocketAddr) {
    let s = Sender::bind(SendOptions {
        paths,
        ticket,
        words: 3,
        max_attempts,
        parallel: 4,
        net: net(),
        quiet: true,
    })
    .await
    .unwrap();
    let addr = s.bound_sockets()[0];
    (s, addr)
}

fn recv_opts(code: &str, out: &Path, addr: SocketAddr, overwrite: bool) -> ReceiveOptions {
    ReceiveOptions {
        code: code.to_string(),
        out: out.to_path_buf(),
        confirm: Confirm::Yes,
        overwrite,
        peer_addrs: vec![addr],
        net: net(),
        connect_timeout: Duration::from_secs(20),
        quiet: true,
    }
}

/// Runs one complete transfer and returns both sides' summaries.
async fn transfer(
    paths: Vec<PathBuf>,
    out: &Path,
    ticket: bool,
    overwrite: bool,
) -> (anyhow::Result<Summary>, anyhow::Result<Summary>) {
    let (s, addr) = sender(paths, ticket, 3).await;
    let code = s.code().to_string();
    let send = tokio::spawn(s.run());
    let recv = receive(recv_opts(&code, out, addr, overwrite)).await;
    (send.await.unwrap(), recv)
}

fn make_tree(root: &Path) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let top = root.join("album");
    fs::create_dir_all(top.join("deep/er")).unwrap();
    fs::create_dir_all(top.join("empty-dir")).unwrap();
    let files = vec![
        ("big.bin".to_string(), pattern(2 * SEG + 5_000_000, 1)),
        ("exact.bin".to_string(), pattern(256 * 1024 * 2, 2)), // exactly two records
        ("empty".to_string(), Vec::new()),
        ("deep/er/note with spaces.txt".to_string(), b"hello".to_vec()),
        ("deep/one-byte".to_string(), vec![42]),
    ];
    for (rel, data) in &files {
        fs::write(top.join(rel), data).unwrap();
    }
    (top, files)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_roundtrip_with_short_code() {
    let d = tmp("dir");
    let (top, files) = make_tree(&d);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(top.join("deep/one-byte"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(d.join("solo.txt"), b"solo").unwrap();
    let out = d.join("out");

    let (s, r) = transfer(vec![top.clone(), d.join("solo.txt")], &out, false, false).await;
    let (s, r) = (s.unwrap(), r.unwrap());
    assert_eq!(s.files, 6);
    assert_eq!(r.files, 6);
    assert_eq!(s.total_bytes, r.total_bytes);
    assert_eq!(r.transferred_bytes, r.total_bytes);

    for (rel, data) in &files {
        assert_eq!(&fs::read(out.join("album").join(rel)).unwrap(), data, "{rel}");
    }
    assert_eq!(fs::read(out.join("solo.txt")).unwrap(), b"solo");
    assert!(out.join("album/empty-dir").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(fs::metadata(out.join("album/deep/one-byte")).unwrap().permissions().mode() & 0o100, 0);
        assert_eq!(fs::metadata(out.join("album/big.bin")).unwrap().permissions().mode() & 0o111, 0);
    }
    let (a, b) =
        (fs::metadata(top.join("big.bin")).unwrap(), fs::metadata(out.join("album/big.bin")).unwrap());
    let secs =
        |m: &fs::Metadata| m.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert_eq!(secs(&a), secs(&b));
    // No partial files left behind.
    assert!(!walk(&out).iter().any(|p| p.to_string_lossy().ends_with(".rift-part")));
    fs::remove_dir_all(&d).unwrap();
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        }
        out.push(p);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ticket_mode_roundtrip() {
    let d = tmp("ticket");
    let data = pattern(1_234_567, 9);
    fs::write(d.join("f.bin"), &data).unwrap();
    let out = d.join("out");
    let (s, r) = transfer(vec![d.join("f.bin")], &out, true, false).await;
    s.unwrap();
    r.unwrap();
    assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    fs::remove_dir_all(&d).unwrap();
}

/// Same nameplate (so the same endpoint) but a different secret word.
fn wrong_code(code: &str) -> String {
    let mut parts: Vec<&str> = code.split('-').collect();
    let last = parts.pop().unwrap();
    parts.push(if last == "zoo" { "abandon" } else { "zoo" });
    parts.join("-")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_code_gets_nothing_and_burns_the_code() {
    let d = tmp("wrong");
    fs::write(d.join("secret.txt"), b"do not leak").unwrap();
    let out = d.join("out");

    let (s, addr) = sender(vec![d.join("secret.txt")], false, 2).await;
    let good = s.code().to_string();
    let bad = wrong_code(&good);
    let send = tokio::spawn(s.run());

    for _ in 0..2 {
        let err = receive(recv_opts(&bad, &out, addr, false)).await.unwrap_err();
        assert!(err.to_string().contains("pairing failed"), "{err:#}");
    }
    // Two wrong guesses were the limit: the sender gives up...
    let err = send.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("cancelled"), "{err:#}");
    // ...and nothing was written on the attacker's side.
    assert!(walk(&out).is_empty());
    fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn right_code_still_works_after_one_wrong_attempt() {
    let d = tmp("retry");
    fs::write(d.join("f.txt"), b"payload").unwrap();
    let out = d.join("out");

    let (s, addr) = sender(vec![d.join("f.txt")], false, 3).await;
    let good = s.code().to_string();
    let send = tokio::spawn(s.run());

    assert!(receive(recv_opts(&wrong_code(&good), &out, addr, false)).await.is_err());
    receive(recv_opts(&good, &out, addr, false)).await.unwrap();
    send.await.unwrap().unwrap();
    assert_eq!(fs::read(out.join("f.txt")).unwrap(), b"payload");
    fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resumes_whole_segments_of_a_partial_file() {
    let d = tmp("resume");
    let size = 2 * SEG + 3_000_000;
    let data = pattern(size, 5);
    fs::write(d.join("f.bin"), &data).unwrap();
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();

    // An interrupted run left one whole segment plus a bit of the next.
    fs::write(out.join("f.bin.rift-part"), &data[..SEG + 1_100_001]).unwrap();
    let (s, r) = transfer(vec![d.join("f.bin")], &out, false, false).await;
    let (s, r) = (s.unwrap(), r.unwrap());
    assert_eq!(r.transferred_bytes as usize, size - SEG);
    assert_eq!(s.transferred_bytes, r.transferred_bytes);
    assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    assert!(!out.join("f.bin.rift-part").exists());
    fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_or_missing_segments_are_resent() {
    let d = tmp("corrupt");
    let size = 3 * SEG + 777;
    let data = pattern(size, 6);
    fs::write(d.join("f.bin"), &data).unwrap();
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();

    // What a killed parallel transfer can leave: segment 0 never written
    // (zeros), segment 1 good, segment 2 with a flipped byte, and stale junk
    // past the real end of the file.
    let mut partial = data.clone();
    partial[..SEG].fill(0);
    partial[2 * SEG + 123_456] ^= 0xff;
    partial.truncate(3 * SEG);
    partial.extend_from_slice(&[0xEE; 5000]);
    fs::write(out.join("f.bin.rift-part"), &partial).unwrap();

    let (s, r) = transfer(vec![d.join("f.bin")], &out, false, false).await;
    s.unwrap();
    assert_eq!(r.unwrap().transferred_bytes as usize, size - SEG);
    assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_longer_partial_file_is_cut_to_size() {
    let d = tmp("stale");
    let data = pattern(10_000, 3);
    fs::write(d.join("f.bin"), &data).unwrap();
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("f.bin.rift-part"), pattern(50_000, 4)).unwrap();

    let (s, r) = transfer(vec![d.join("f.bin")], &out, false, false).await;
    s.unwrap();
    assert_eq!(r.unwrap().transferred_bytes, 10_000);
    assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rerun_skips_finished_files_and_completes_the_rest() {
    let d = tmp("rerun");
    let (top, files) = make_tree(&d);
    let out = d.join("out");

    // First run completes. Then simulate an interruption state: one file
    // missing, one only partially there, one complete partial not yet renamed.
    let (s, r) = transfer(vec![top.clone()], &out, false, false).await;
    s.unwrap();
    let total = r.unwrap().total_bytes;
    fs::remove_file(out.join("album/deep/one-byte")).unwrap();
    fs::remove_file(out.join("album/big.bin")).unwrap();
    fs::write(out.join("album/big.bin.rift-part"), &files[0].1[..2 * SEG + 4_000_000]).unwrap();
    fs::rename(out.join("album/exact.bin"), out.join("album/exact.bin.rift-part")).unwrap();

    let (s, r) = transfer(vec![top], &out, false, false).await;
    s.unwrap();
    let r = r.unwrap();
    assert_eq!(r.total_bytes, total);
    // The last (partial) segment of big.bin plus the deleted one-byte file.
    assert_eq!(r.transferred_bytes, 5_000_000 + 1);
    for (rel, data) in &files {
        assert_eq!(&fs::read(out.join("album").join(rel)).unwrap(), data, "{rel}");
    }
    assert!(!walk(&out).iter().any(|p| p.to_string_lossy().ends_with(".rift-part")));
    fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn existing_different_file_needs_overwrite() {
    let d = tmp("conflict");
    let data = pattern(100_000, 7);
    fs::write(d.join("f.bin"), &data).unwrap();
    fs::write(d.join("g.bin"), b"new").unwrap();
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();
    // Same size but different content, and a different size.
    fs::write(out.join("f.bin"), pattern(100_000, 8)).unwrap();
    fs::write(out.join("g.bin"), b"old contents").unwrap();
    let inputs = vec![d.join("f.bin"), d.join("g.bin")];

    let (s, r) = transfer(inputs.clone(), &out, false, false).await;
    assert!(s.is_err());
    assert!(r.unwrap_err().to_string().contains("--overwrite"));
    assert_eq!(fs::read(out.join("g.bin")).unwrap(), b"old contents");

    // Only the same-size conflict left: detected via the content hash.
    fs::remove_file(out.join("g.bin")).unwrap();
    let (s, r) = transfer(inputs.clone(), &out, false, false).await;
    assert!(s.is_err());
    assert!(r.unwrap_err().to_string().contains("--overwrite"));
    assert_eq!(fs::read(out.join("f.bin")).unwrap(), pattern(100_000, 8));
    assert!(!out.join("g.bin").exists());

    let (s, r) = transfer(inputs, &out, false, true).await;
    s.unwrap();
    r.unwrap();
    assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    assert_eq!(fs::read(out.join("g.bin")).unwrap(), b"new");
    fs::remove_dir_all(&d).unwrap();
}
