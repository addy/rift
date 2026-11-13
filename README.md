# rift

Send files and folders directly to another computer. End-to-end encrypted,
peer-to-peer over QUIC, paired with a short code you can read out loud.

```
$ rift send holiday-photos/
Sending 412 files (3.81 GiB)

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
- `--offline` with `--bind` / `--peer-addr`: no relay or lookup servers at all,
  for a LAN or an air-gapped network:

  ```
  rift send --offline --bind 0.0.0.0:4433 big.iso
  rift receive --offline --peer-addr 192.168.1.20:4433 <code>
  ```

## Resuming

If a transfer is interrupted, run `send` again (you get a new code) and
`receive` in the same folder. Finished files are skipped and partial files
(`*.rift-part`) continue from the 8 MiB segments that verify against the
sender's copy.

## How it works, and what it protects against

See [DESIGN.md](DESIGN.md).
