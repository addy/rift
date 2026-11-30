# rift: design and threat model

rift moves files between two computers whose owners can exchange a short
secret out of band (in person, on a call, over a messenger). Priorities, in
order: security, then transfer speed.

Status: v0.1, written in one sitting. The cryptographic building blocks are
established ones, but **the way they are composed here has not been reviewed
by anyone else**. Treat it accordingly until it has been.

## 1. Overview

```
            pairing secret, shared out of band
   sender  <---------------------------------->  receiver
     |                                               |
     |  1. find each other      iroh: endpoint id -> address lookup, relay
     |  2. QUIC connection      iroh: hole-punched direct path, relay fallback
     |  3. pairing handshake    CPace + ML-KEM-1024, bound to the TLS session
     |  4. encrypted records    AES-256-GCM inside every QUIC stream
     |  5. files                8 MiB segments striped over parallel streams
```

| Layer | What | Provided by |
|---|---|---|
| Connectivity | NAT traversal, relay fallback, address lookup, QUIC + TLS 1.3 | `iroh` 1.4 |
| Pairing | Password-authenticated key exchange | `pake-cpace` (1Password) |
| Post-quantum | ML-KEM-1024 key encapsulation | `libcrux-ml-kem` |
| Symmetric crypto | AES-256-GCM, HKDF-SHA512, HMAC-SHA512, CSPRNG | `ring` |
| Resume hashing | BLAKE3 | `blake3` |

There is no rift server. By default the only third-party infrastructure is
iroh's public relay and DNS servers (run by n0). `--relay URL` / `RIFT_RELAY`
(with `RIFT_RELAY_TOKEN` for token-gated relays) switches relaying to your own
`iroh-relay` while keeping n0's DNS/pkarr for code lookup, and `--offline`
removes all servers.

## 2. Pairing secrets

**Short code**, e.g. `4821-ocean-tiger-maple`

- `4821` is the *nameplate*. It is not secret. The sender's iroh endpoint key
  is derived from it (`HKDF-SHA512(salt="rift/1 code", ikm=nameplate)`), so
  the receiver can compute which endpoint to dial and find it through iroh's
  normal address lookup. This replaces magic-wormhole's mailbox server.
- The whole code is the PAKE password. Words come from the 2048-word BIP-39
  English list (11 bits each); three words = 33 bits.
- Because anyone can derive the nameplate's endpoint key, **the TLS identity
  proves nothing in this mode.** All authentication comes from the PAKE.

**Ticket**, e.g. `rift17zjm...` (`rift send --ticket`)

- 256 random bits plus a 2-byte copy/paste checksum, base32.
- Endpoint key and PAKE password are derived from it with separate HKDF
  labels. The same handshake runs; guessing is not a meaningful attack.

Both are single-use: a fresh one is generated for every `send`.

## 3. Handshake

Three fixed-size messages on the first bidirectional stream. The receiver
dials, so it is the CPace initiator.

```
R -> S  ClientHello   "RIFT\x01" | cpace_msg_a (sid, Ya) | mlkem1024_pk
S -> R  ServerHello   cpace_msg_b (Yb) | cpace_tag_b | mlkem1024_ct | confirm_s
R -> S  ClientFinish  cpace_tag_a | confirm_r
```

- **CPace** (ristretto255, SHA-512) with channel identifier
  `(receiver endpoint id, sender endpoint id, "rift/1", TLS exporter)`.
  The TLS exporter value differs on the two legs of any connection that is
  terminated and re-originated in the middle, so a relayed handshake fails
  even if the attacker holds the (public) nameplate key.
- **ML-KEM-1024**: receiver generates a key pair per session, sender
  encapsulates. The public key is validated before use.
- **Key schedule**:

  ```
  transcript = SHA-512(len-prefixed: label, ClientHello, Yb, mlkem_ct,
                       receiver id, sender id, TLS exporter)
  prk        = HKDF-Extract(salt = transcript, ikm = cpace_isk || mlkem_ss)
  k_s2r, k_r2s, k_confirm_s, k_confirm_r = HKDF-Expand(prk, distinct labels)
  confirm_x  = HMAC-SHA512(k_confirm_x, transcript)
  ```

- Both sides verify the CPace tag *and* the confirmation MAC over the full
  transcript before using any key. The sender sends nothing under the session
  keys until `ClientFinish` checks out.

**Guess limiting.** A `ServerHello` lets the peer test exactly one password
guess. The sender counts them atomically across parallel connections and
never issues more than `--attempts` (default 3) for a short code; after that
many failures the code is cancelled. With three words and three attempts an
attacker succeeds with probability 3/2^33, about 1 in 2.9 billion. The
receiver gives an impostor one guess per run and then stops.

## 4. Record layer

Everything after the handshake, on every stream, is sealed again:

```
u32 BE: bit 31 = last record of this unit, bits 0-30 = ciphertext length
AES-256-GCM(key = direction key,
            nonce = stream number (u32) || record counter (u64),
            aad = the 4 header bytes)
```

- Records carry at most 256 KiB.
- Stream 0 is the control stream; file streams are numbered from 1 by the
  sender. The receiver rejects a repeated stream number.
- Reordering, replay, bit flips, cross-stream splicing and truncation are all
  rejected; there are tests for each.

Why encrypt twice, given QUIC already does? The TLS key exchange is classical
X25519, so the record layer is what makes recorded traffic safe against a
later quantum computer, and it means a flaw in the TLS binding alone would
not expose file contents. The cost is small: AES-256-GCM ran at about
7 GiB/s per core on the test machine.

## 5. Transfer protocol

Control stream, each message sealed as above:

```
S -> R  Manifest      files (path components, size, mtime, executable bit), dirs
R -> S  Reply         Accept { resume claims } | Decline
S -> R  Verdict       per claimed segment: matches / does not match
R -> S  Go            Start | Abort
        ... file data ...
S -> R  Done
R -> S  Finished      sent only when every file is complete on disk
```

**Segments.** Every file is cut into 8 MiB segments. Each segment travels on
its own unidirectional stream: clear 4-byte stream number, then a sealed
header `(file index, segment index)`, then sealed data ending with the
"last" flag. Up to `--parallel` (default 8) streams are in flight.

**Resume.** There is no state file. On the receiving side, data is written to
`name.rift-part` and renamed when complete. When a transfer starts, the
receiver hashes (BLAKE3) every whole segment it already has, in partial or
finished files, and sends the hashes. The sender hashes its own copy of those
segments and answers which ones match; only the rest are sent. This survives
`kill -9` and power loss: holes or garbage in a partial file just fail the
comparison and are re-sent. Granularity is one segment, so up to 8 MiB per
in-flight stream is repeated after an interruption.

**Receiver-side safety.** The manifest comes from the peer and is treated as
hostile:

- Path components may not be empty, `.`, `..`, contain `/`, `\`, NUL or
  control characters, or end in `.rift-part`. Depth and length are bounded.
- Directories are created one component at a time and anything that is not a
  real directory (e.g. a symlink) on the way is refused, so writes cannot be
  redirected outside the output folder. The same check runs before any file
  is hashed for resume.
- Existing files are never replaced unless they are byte-identical or
  `--overwrite` is given.
- Symlinks and special files are never sent or created. Only the executable
  bit and mtime are carried over; never setuid/setgid.
- The user is shown the file list and total size and must confirm (unless `-y`).

## 6. Threat model

**Protected against**

| Attacker | Result |
|---|---|
| Passive network observer, relay operator | Sees ciphertext, both IP addresses, timing and approximate total size. Not file names or contents. |
| Active network attacker without the code | Cannot read or alter anything. Gets at most `--attempts` online guesses per code, then the transfer is cancelled. No offline guessing: the transcript does not let a guess be checked later. |
| Someone who records the session and later has a quantum computer | Contents stay confidential as long as ML-KEM-1024 holds (hybrid: both CPace and ML-KEM must fail). |
| Malicious sender who has the code | Can only offer files; cannot write outside the chosen folder, overwrite differing files, or plant symlinks/setuid files. |
| Malicious receiver who has the code | Gets the files (that is what the code grants). Cannot make the sender read anything other than the files it chose to send. |

**Not protected against**

- **Denial of service.** In short-code mode anyone who learns or guesses the
  4-digit nameplate can burn the attempts or impersonate the endpoint so the
  receiver's handshake fails. They learn nothing, but the transfer has to be
  restarted. Tickets do not have this problem.
- **Metadata.** The relay and the DNS lookup service see endpoint ids and IP
  addresses; with short codes, an observer can tell that *some* transfer on a
  nameplate is active. Traffic volume reveals roughly how much was sent.
- **Leaked codes.** Whoever has the code before the intended receiver uses
  it gets the files. The sender is told when wrong codes are tried, not when
  a correct one is used by the wrong person.
- **An active quantum attacker at transfer time.** Authentication rests on
  CPace, which is classical. Only confidentiality against recorded traffic is
  post-quantum.
- **Compromised endpoints**, malware on either machine, or other local users
  racing on the output folder. Passing the code as a command-line argument
  exposes it to other users on the receiving machine (`ps`) and to shell
  history; run `rift receive` without an argument to be prompted instead.
- **A small resume oracle.** A sender with the code learns whether a
  same-named, same-sized file in the receiver's output folder is identical to
  its own, segment by segment.

## 7. Speed

- QUIC over a direct, hole-punched path whenever iroh can establish one; it
  falls back to (rate-limited, slower) relays otherwise. The progress line
  shows `direct` or `relayed`.
- Large files are striped over parallel streams, small files are sent
  concurrently with no per-file round trip.
- One reused 256 KiB buffer per stream, encryption in place, AES-256-GCM with
  hardware acceleration, BLAKE3 on all cores for resume checks.
- No compression (it would cap fast links; most large files are already compressed).

**Why 8 streams with a 2 MiB window each, rather than one stream with a big
window.** iroh's QUIC implementation (noq 1.4) aborts the connection with
`too many gaps in stream buffer` once a single stream has more than 1024
out-of-order holes. With a 4 MiB or larger stream window this happened
reliably on loopback within a fraction of a second. A 2 MiB window holds
fewer than about 1,800 full-size packets, too few to form 1,024 separate
holes, and the abort never occurred at that size in testing (unusually small
frames could in principle still get there). The consequence is that one stream carries
about 2 MiB per round trip, so the default 8 streams top out near
16 MiB / RTT: roughly 1.3 Gbit/s at 100 ms, 2.7 Gbit/s at 50 ms. Raise
`--parallel` (max 64) on fast long-haul links.

**Measured** (release build, both ends on one 2-vCPU VM over loopback,
including disk I/O; real networks will be limited by the link):

| Case | Result |
|---|---|
| 1 GiB file | 260-320 MiB/s |
| 10,000 files, 47 MiB | 0.8-1.0 s |
| Receiver or sender killed (`kill -9`) at ~45 %, then resumed | 384-408 MiB kept, rest re-sent, output identical |

## 8. What has and has not been tested

Tested (`cargo test`, 56 tests, plus live CLI runs on macOS):

- Handshake: agreement, wrong code, mismatched TLS binding or identities,
  tampered KEM values, malformed and identity-point inputs.
- Record layer: every single-bit flip, reorder, replay, truncation, wrong
  stream, wrong key, oversized lengths.
- Path validation and symlink refusal.
- Whole transfers over real QUIC on loopback: directories, empty files and
  folders, tickets, attempt limiting, resume from partial / corrupt / stale
  data, conflicts and `--overwrite`.
- Rendezvous from the code alone through a **local** relay and DNS server,
  including token-gated relays, forced relay-only transfers, and fast
  auth-denial reporting on both sender and receiver.
- **Public internet path (n0 relays + DNS/pkarr)**: forced relay-only transfers
  and full CLI short-code / ticket transfers on macOS (verifying initial relay
  rendezvous, direct path upgrade, and SHA-256 integrity).

Not tested:

- Windows, and diverse cross-NAT / double-NAT topologies across two separate
  networks.
- Lossy or high-latency links, very large trees, files over a few GiB.

## 9. Dependencies and assurance

- `pake-cpace` is pulled from `github.com/1Password/cpace`, pinned to commit
  `7e2e42c7`. Its README states it was audited by Cure53 in 2022 (report in
  the repository). It is not on crates.io, and the public repository is a
  single commit dated June 2026, so pin it and review updates by hand. It does
  not zeroize its ephemeral scalar on drop.
- `libcrux-ml-kem` 0.0.11 is Cryspen's formally verified ML-KEM. Pre-1.0
  version number.
- `ring` 0.17 supplies all symmetric primitives.
- `iroh` 1.4 is a large dependency (QUIC, relay client, DNS). rift treats it
  as an untrusted transport as far as it can, but a memory-safety bug there
  is still a bug in rift.

Secrets held by rift itself (code, password, session keys, KEM seeds, and
`RIFT_RELAY_TOKEN`) are zeroized on drop and redacted from debug output; the
relay token is read from the environment only, never from command-line
arguments. Nothing is written to disk except received files.

## 10. Known limitations and next steps

1. Independent review of sections 3-4 before relying on this for anything
   sensitive.
2. Exercise across more real-world NAT/firewall topologies and Windows.
3. No automatic reconnect inside one session: an interrupted transfer needs
   `send` and `receive` to be run again.
4. No `fsync` before reporting success; a power cut right after completion
   could lose the tail of a file.
5. LAN discovery without internet needs `--offline --peer-addr`; mDNS
   (`iroh-mdns-address-lookup`) would remove that.
6. Windows reserved names (`CON`, `NUL`, ...) are not filtered.
7. Tab completion of code words; QR code for tickets.
