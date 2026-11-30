# rift — Fact Sheet & Press Copy

Reference sheet for journalists, newsletter editors, podcast hosts, conference organizers, and technical reviewers covering **rift**.

---

## Quick Facts

| Field | Detail |
| :--- | :--- |
| **Project name** | `rift` (stylized lowercase) |
| **Tagline** | Send files directly to another computer, end-to-end encrypted. |
| **Category** | Open-source CLI · Peer-to-peer file transfer · Applied cryptography |
| **Current version** | `0.1.0` |
| **Security status** | Early release (`v0.1`). Uses established cryptographic building blocks, but **the protocol composition has not yet undergone an independent security audit**. |
| **Language** | Rust (Edition 2024, MSRV 1.91+) |
| **License** | Dual-licensed: `MIT OR Apache-2.0` |
| **Prebuilt targets** | macOS (`aarch64-apple-darwin`), Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) via GitHub Releases, plus source builds via `cargo` |
| **Relays** | n0's public iroh relays by default (zero setup); self-hosted `--relay <URL>` / `RIFT_RELAY` (open or token-gated via `RIFT_RELAY_TOKEN`), `--n0-relays` override, or zero-server `--offline` mode |
| **Author** | `addy` ([github.com/addy](https://github.com/addy) · [addy@addy.sh](mailto:addy@addy.sh)) |
| **Repository** | [https://github.com/addy/rift](https://github.com/addy/rift) |
| **Design & threat model** | [DESIGN.md](../DESIGN.md) |

---

## Boilerplate Descriptions

### One-Liner (21 words)
> **rift** sends files and folders directly to another computer over QUIC, end-to-end encrypted with hybrid post-quantum crypto and a short spoken code.

### Short Description (55 words — newsletters, directories, show notes)
> **rift** is an open-source Rust CLI for direct, end-to-end encrypted peer-to-peer file transfer. Share a short one-time spoken code (`4821-ocean-tiger-maple`) or a 256-bit ticket—no accounts, no cloud storage. Peers punch straight through NAT over QUIC using a hybrid CPace + ML-KEM-1024 handshake, AES-256-GCM record encryption, parallel 8 MiB streams, and stateless BLAKE3 resume.

### Full Boilerplate (135 words — articles, release roundups, blog posts)
> **rift** is a fast, open-source command-line tool for sending files and directories directly from one computer to another without uploading them to a cloud server. Built in Rust on top of `iroh`'s QUIC transport and NAT hole-punching, rift pairs sender and receiver with either a short human-readable BIP-39 code (`4821-ocean-tiger-maple`) or a 256-bit one-time ticket.
>
> Security comes first: every session runs a hybrid CPace (PAKE) and ML-KEM-1024 handshake bound to the QUIC TLS 1.3 exporter, then seals every stream inside an AES-256-GCM record layer so recorded traffic stays confidential against future quantum computers. Online password guesses are strictly attempt-limited (default 3). Large transfers stripe 8 MiB segments across parallel QUIC streams and resume cleanly after crashes or disconnects via stateless BLAKE3 hashing—even across LANs or air-gapped networks in `--offline` mode.

---

## Key Capabilities

- **Two-command peer-to-peer transfers:** Run `rift send <paths>...` on one machine and `rift receive <code>` on the other. No accounts, no file-hosting server, no upload-then-download wait.
- **Spoken codes or high-entropy tickets:** Default codes combine a 4-digit nameplate with three 11-bit BIP-39 words (`4821-ocean-tiger-maple`, 33 bits, max 3 wrong guesses ≈ 1 in 2.9 billion chance of guessing). Pass `--ticket` for a 256-bit copy-pasteable one-time secret.
- **Hybrid post-quantum confidentiality:** Combines `pake-cpace` (ristretto255, SHA-512) with Cryspen's formally verified `libcrux-ml-kem` (ML-KEM-1024), bound to the TLS 1.3 session exporter, followed by a dedicated AES-256-GCM record layer (`ring`).
- **Flexible networking:** Connects directly via QUIC NAT hole-punching when possible, falling back cleanly to a relay. Uses n0's public iroh relays by default for zero-setup transfers, supports self-hosted `iroh-relay` servers via `--relay <URL>` / `RIFT_RELAY` (including token-gated relays via env-only `RIFT_RELAY_TOKEN`, plus `--n0-relays` to override ambient shell env), or completely infrastructure-free LAN/air-gapped transfers via `--offline`.
- **High-throughput parallel streaming:** Stripes 8 MiB segments across parallel QUIC streams (`--parallel`, default 8, max 64) with zero per-file round trips for directories of thousands of small files.
- **Crash-proof, stateless resume:** Writes atomically to `*.rift-part` files and verifies existing 8 MiB segments using multithreaded BLAKE3 on retry—surviving `kill -9` and power loss without any state file.
- **Hostile-sender defense on receive:** Validates every path component, refuses symlinks and directory traversal, never overwrites differing files without `--overwrite`, strips setuid/setgid bits, neutralizes Unicode direction overrides in prompts, and asks for confirmation before writing.

---

## Cryptographic & Transport Specifications

| Layer | Mechanism | Library / Implementation |
| :--- | :--- | :--- |
| **Transport & NAT traversal** | QUIC + TLS 1.3, hole-punched direct path, relay fallback | `iroh` 1.4 |
| **Password-authenticated pairing** | CPace PAKE (ristretto255, SHA-512), bound to TLS exporter | `pake-cpace` (1Password, pinned commit `7e2e42c7`) |
| **Post-quantum KEM** | ML-KEM-1024 (per-session ephemeral key pair) | `libcrux-ml-kem` 0.0.11 (Cryspen) |
| **Key schedule & confirmation** | HKDF-SHA512 + HMAC-SHA512 over full handshake transcript | `ring` 0.17 |
| **Record encryption** | AES-256-GCM inside every QUIC stream (≤256 KiB records, per-stream nonces) | `ring` 0.17 |
| **Resume verification** | Multithreaded BLAKE3 over 8 MiB file segments | `blake3` (with `rayon`) |
| **Wordlist** | 2048-word BIP-39 English list (11 bits/word) | `bip39` 2 |
| **Secret hygiene** | Ephemeral codes, passwords, KEM seeds, session keys, and `RIFT_RELAY_TOKEN` zeroized on drop (token read from env only, redacted from debug output) | `zeroize` 1 |

---

## Measured Performance

Measured in release mode on a single 2-vCPU Linux VM over loopback (including disk I/O; real-world WAN transfers are bounded by the network link and RTT):

| Scenario | Observed Result |
| :--- | :--- |
| 1 GiB single file | **260–320 MiB/s** |
| 10,000 small files (47 MiB total) | **0.8–1.0 seconds** |
| Hard kill (`kill -9`) at ~45% then resumed | **384–408 MiB preserved**, remainder re-sent, byte-identical output |
| AES-256-GCM record layer overhead | ~7 GiB/s per core on test hardware |

*Default 8 parallel streams with 2 MiB per-stream windows deliver up to ~16 MiB/RTT (~1.3 Gbit/s at 100 ms RTT, ~2.7 Gbit/s at 50 ms RTT); `--parallel` scales up to 64 streams for high-BDP long-haul links.*

---

## How rift Fits In

- **Versus cloud links (WeTransfer, Drive, Dropbox, S3):** Files never sit on a third-party storage server, there are no file-size caps or accounts, and data flows directly peer-to-peer as soon as both sides are ready.
- **Versus `scp` / `rsync`:** Neither machine needs an exposed SSH port, static IP, or shared SSH keys—NAT hole-punching handles home routers and corporate firewalls automatically.
- **Versus `magic-wormhole` / `croc`:** Uses `iroh`'s QUIC transport instead of a dedicated mailbox/TCP protocol, derives the rendezvous endpoint directly from the short nameplate, pairs classical PAKE (CPace) with post-quantum ML-KEM-1024 in a double-sealed AES-256-GCM record layer, and stripes 8 MiB segments across parallel QUIC streams for multi-hundred-MiB/s throughput.

---

## FAQ for Writers & Reviewers

**Does the relay see my files or filenames?**
No. Even when NAT traversal cannot establish a direct connection and traffic falls back through an iroh relay (n0's public relays or your own self-hosted relay), the relay only forwards end-to-end encrypted QUIC packets containing double-sealed AES-256-GCM records. It can observe endpoint IDs, IP addresses, timing, and approximate total bytes—never filenames, manifests, or file contents.

**Can I run my own relay or transfer completely offline?**
Yes. By default `rift` uses n0's public iroh relays with zero setup, while `--relay https://your-relay.example` (or `RIFT_RELAY`) routes traffic through your own `iroh-relay` server. For token-gated relays, set `RIFT_RELAY_TOKEN` in the environment (it is never accepted as a CLI argument so it stays out of `ps` and shell history). If you keep `RIFT_RELAY` exported in your shell, pass `--n0-relays` for one-off transfers to peers outside your relay—or pass `--offline --bind` / `--peer-addr` to transfer directly over a LAN or air-gapped network with zero external servers.

**What does "post-quantum" cover here—and what doesn't it cover?**
`rift` is explicit about its threat model: confidentiality against *"harvest now, decrypt later"* adversaries is hybrid post-quantum (an attacker who records ciphertext today must break *both* CPace and ML-KEM-1024). Live session authentication still relies on classical CPace, so an active quantum attacker present during the transfer itself is out of scope. See [DESIGN.md §6](../DESIGN.md#6-threat-model).

**Has rift been independently security audited?**
Not yet. As stated openly in [DESIGN.md](../DESIGN.md), `rift` v0.1 composes well-established libraries (`ring`, `libcrux-ml-kem`, `pake-cpace`, `iroh`), but the custom protocol composition has not received independent cryptographic review. Users with high-stakes threat models should treat it accordingly until audited.

**How does resuming work if a transfer drops halfway through?**
Run `rift send` again (generating a fresh one-time code) and run `rift receive` in the same destination directory. Complete files are skipped, and partial `*.rift-part` files are verified in 8 MiB chunks with BLAKE3 against the sender so only missing or unverified segments are retransferred.

---

## Official Links & Contact

- **GitHub:** [https://github.com/addy/rift](https://github.com/addy/rift)
- **Releases:** [https://github.com/addy/rift/releases](https://github.com/addy/rift/releases)
- **Design & Threat Model:** [https://github.com/addy/rift/blob/main/DESIGN.md](https://github.com/addy/rift/blob/main/DESIGN.md)
- **Press Kit Hub:** [press-kit/README.md](README.md)
- **Press & maintainer inquiries:** [addy@addy.sh](mailto:addy@addy.sh)
