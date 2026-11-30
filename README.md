<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="press-kit/banners/rift-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="press-kit/banners/rift-hero-light.png">
    <img alt="rift — Send files directly to another computer, end-to-end encrypted" src="press-kit/banners/rift-hero-dark.png" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/addy/rift/actions/workflows/ci.yml"><img src="https://github.com/addy/rift/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-22D3EE?style=flat" alt="License: MIT OR Apache-2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.91%2B-6366F1?style=flat" alt="Rust 1.91+"></a>
  <a href="press-kit/README.md"><img src="https://img.shields.io/badge/press%20kit-brand%20%26%20assets-0F172A?style=flat" alt="Press Kit"></a>
</p>

<p align="center">
  <a href="#build">Build</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#self-hosted-relays">Self-hosted Relays</a> ·
  <a href="#resuming">Resuming</a> ·
  <a href="DESIGN.md">Design &amp; Threat Model</a> ·
  <a href="press-kit/README.md">Press Kit</a>
</p>

# rift

Send files and folders directly to another computer. End-to-end encrypted,
peer-to-peer over QUIC, paired with a short code you can read out loud.

<p align="center">
  <img src="press-kit/screenshots/rift-terminal-demo.png" alt="Split-pane terminal demo showing rift send and rift receive over direct QUIC" width="100%">
</p>

```
$ rift send holiday-photos/
Sending 412 files (3.81 GiB)
Relay: https://use1-1.relay.n0.iroh.link./

On the other computer, run:

    rift receive 4821-ocean-tiger-maple
```

```
$ rift receive 4821-ocean-tiger-maple
Incoming: 412 files in 9 folders, 3.81 GiB total
Save into /home/sam/Downloads? [y/N] y
```

## Build

```
cargo build --release        # binary at target/release/rift
cargo test                   # unit tests, loopback transfers, local relay/DNS rendezvous
```

Needs Rust 1.91 or newer and a C compiler (for `ring`).

## Usage

| | |
|---|---|
| `rift send <paths>...` | Send files and/or folders. Prints a one-time code. |
| `rift send --ticket <paths>...` | Pair with a long 256-bit ticket instead (paste it, don't read it out). |
| `rift receive <code>` | Receive into the current folder. Omit the code to be prompted for it. |
| `rift receive <code> -o DIR -y` | Choose the folder, skip the confirmation. |

Useful options:

- `--words N` (send): words in the code. Each word is 11 bits; default 3.
- `--attempts N` (send): wrong codes tolerated before the code is cancelled; default 3.
- `--parallel N` (send): streams in flight; default 8. Large files are split across them.
- `--overwrite` (receive): replace existing files that differ.
- `--relay URL` (send/receive, repeatable): use your own `iroh-relay` server(s) instead of
  n0's public relays. Also configurable via `RIFT_RELAY` (comma-separated).
- `--relay-quic-port PORT`: UDP port for the custom relay's QUIC address discovery (default 7842).
- `--n0-relays`: use n0's public relays even if `RIFT_RELAY` is set in the environment.
- `--offline` with `--bind` / `--peer-addr`: no relay or lookup servers at all,
  for a LAN or an air-gapped network:

  ```
  rift send --offline --bind 0.0.0.0:4433 big.iso
  rift receive --offline --peer-addr 192.168.1.20:4433 <code>
  ```

## Self-hosted relays

By default, `rift` uses iroh's public relays (run by n0) so transfers work with zero setup.
To route through your own `iroh-relay` server instead (while still using n0's DNS/pkarr for
short-code lookup):

```sh
# Open self-hosted relay
rift send --relay https://relay.example.com big.iso
rift receive --relay https://relay.example.com 4821-ocean-tiger-maple

# Token-gated relay (token is read from the environment only, never a CLI flag)
export RIFT_RELAY=https://relay.example.com
export RIFT_RELAY_TOKEN='your-shared-token'
rift send big.iso
```

For a **token-gated** relay, both sender and receiver must configure the same relay URL and
`RIFT_RELAY_TOKEN`. If you keep `RIFT_RELAY` exported in your shell for your own machines,
pass `--n0-relays` for one-off transfers to someone who hasn't configured your relay.

Minimal `iroh-relay` server config (`iroh-relay --config-path relay.toml`):

```toml
enable_relay = true
http_bind_addr = "[::]:80"
enable_quic_addr_discovery = true      # UDP 7842 by default
access.shared_token = ["change-me"]    # omit for an open relay; or env IROH_RELAY_ACCESS_TOKEN

[tls]
cert_mode = "LetsEncrypt"
hostname = "relay.example.com"
contact = "admin@example.com"
```

Open TCP 80/443 and UDP 7842 on the relay host.

## Resuming

If a transfer is interrupted, run `send` again (you get a new code) and
`receive` in the same folder. Finished files are skipped and partial files
(`*.rift-part`) continue from the 8 MiB segments that verify against the
sender's copy.

## How it works, and what it protects against

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="press-kit/diagrams/rift-architecture-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="press-kit/diagrams/rift-architecture-light.png">
    <img alt="rift cryptographic and transport architecture diagram" src="press-kit/diagrams/rift-architecture-dark.png" width="100%">
  </picture>
</p>

See [DESIGN.md](DESIGN.md).

## Press kit & brand assets

Logos, wordmarks, dark/light hero banners, a `1280×640` GitHub social preview card,
editorial key art, screenshots, architecture diagrams, boilerplate copy, and brand
guidelines live in [`press-kit/`](press-kit/README.md):

- **[Press Kit Hub](press-kit/README.md)** — visual gallery and complete SVG/PNG download index
- **[Fact Sheet & Copy](press-kit/FACT-SHEET.md)** — one-liners, boilerplate descriptions, crypto specs, benchmarks, and press FAQ
- **[Brand Guidelines](press-kit/BRAND.md)** — naming, color palette, clear space, typography, and usage permissions
