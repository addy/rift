<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="banners/rift-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="banners/rift-hero-light.png">
    <img alt="rift — Send files directly to another computer" src="banners/rift-hero-dark.png" width="100%">
  </picture>
</p>

# rift Press Kit

Official brand assets, screenshots, architecture diagrams, fact sheet, and copy for **rift** — an open-source, post-quantum encrypted peer-to-peer file transfer CLI written in Rust.

Everything in this folder may be used freely for articles, newsletters, videos, podcasts, conference slides, benchmarks, and community guides referencing **rift**. See [BRAND.md](BRAND.md) for visual guidelines and [FACT-SHEET.md](FACT-SHEET.md) for the full technical fact sheet and Q&A.

- **Repository:** [github.com/addy/rift](https://github.com/addy/rift)
- **Relays:** n0's public iroh relays by default (zero setup); self-hostable via `--relay` / `RIFT_RELAY` (open or token-gated via `RIFT_RELAY_TOKEN`), or zero-server `--offline`
- **Contact:** [addy@addy.sh](mailto:addy@addy.sh) · [@addy](https://github.com/addy)
- **License:** Dual-licensed under `MIT OR Apache-2.0`

---

## Quick Copy

**One-liner**
> **rift** sends files and folders directly between two computers over QUIC, end-to-end encrypted with hybrid post-quantum crypto and paired with a short code you can read out loud.

**Short description (~50 words)**
> **rift** is a fast, open-source peer-to-peer file transfer CLI written in Rust. Paired with a one-time spoken code (`4821-ocean-tiger-maple`) or a 256-bit ticket, peers connect directly over hole-punched QUIC using a hybrid CPace + ML-KEM-1024 handshake, double-sealed AES-256-GCM records, parallel 8 MiB streams, and stateless BLAKE3 resume.

For the full boilerplate, technical spec table, comparison notes, and writer FAQ, see **[FACT-SHEET.md](FACT-SHEET.md)**.

---

## Logos & Icons

All logos are provided as scalable vector SVGs (pure geometric paths, zero external font dependencies) and high-resolution transparent PNGs.

<p align="center">
  <img src="banners/rift-logo-sheet.png" alt="rift logo specimen sheet showing dark, light, monochrome, and square app icon variants" width="840">
</p>

| Variant | Vector | Raster | Best For |
| :--- | :---: | :---: | :--- |
| **Horizontal wordmark (dark)** | [SVG](logos/rift-wordmark-dark.svg) | [PNG (2080×720)](logos/rift-wordmark-dark.png) | Dark headers, slides, footers |
| **Horizontal wordmark (light)** | [SVG](logos/rift-wordmark-light.svg) | [PNG (2080×720)](logos/rift-wordmark-light.png) | Light articles, docs, press mentions |
| **App / avatar tile** | [SVG](logos/rift-icon-square.svg) | [PNG (1024×1024)](logos/rift-icon-square.png) | GitHub/social avatars, favicons, badges |
| **Standalone mark (dark)** | [SVG](logos/rift-mark-dark.svg) | [PNG (1024×1024)](logos/rift-mark-dark.png) | Dark surfaces |
| **Standalone mark (light)** | [SVG](logos/rift-mark-light.svg) | [PNG (1024×1024)](logos/rift-mark-light.png) | Light surfaces |
| **Monochrome mark (white)** | [SVG](logos/rift-mark-mono-white.svg) | [PNG (1024×1024)](logos/rift-mark-mono-white.png) | Single-color dark print, stickers |
| **Monochrome mark (black)** | [SVG](logos/rift-mark-mono-black.svg) | [PNG (1024×1024)](logos/rift-mark-mono-black.png) | Single-color light print, watermarks |

---

## Banners & Editorial Key Art

### GitHub Social Preview / Open Graph Card (`1280×640`)

Sized to GitHub's exact social preview specification (*Repository Settings → General → Social preview*) and Open Graph cards for Twitter/X, Bluesky, Mastodon, Hacker News embeds, and newsletters.

<p align="center">
  <img src="banners/rift-social-preview.png" alt="rift GitHub social preview and Open Graph card" width="760">
</p>

- Download: [PNG (1280×640)](banners/rift-social-preview.png) · [SVG](banners/rift-social-preview.svg)

### Editorial Key Art (`1376×768`, text-free)

Text-free 16:9 cover artwork designed for blog headers, podcast covers, video thumbnails, and presentation title slides.

<p align="center">
  <img src="banners/rift-key-art.jpg" alt="rift editorial key artwork showing two beveled monoliths parted by a luminous cyan-violet rift" width="760">
</p>

- Download: [JPG (1376×768)](banners/rift-key-art.jpg)

### Adaptive README Hero Banners (`2560×720`)

- Dark mode: [PNG (2560×720)](banners/rift-hero-dark.png) · [SVG](banners/rift-hero-dark.svg)
- Light mode: [PNG (2560×720)](banners/rift-hero-light.png) · [SVG](banners/rift-hero-light.svg)

---

## Screenshots & Architecture Diagrams

### Split-Pane Terminal Transfer Showcase (`1600×800`)

Illustrative sender/receiver transfer showing real `rift` CLI output, default iroh relay rendezvous, one-time spoken code pairing, and direct QUIC transfer summary.

<p align="center">
  <img src="screenshots/rift-terminal-demo.png" alt="Split-pane terminal demo of rift send and rift receive" width="840">
</p>

- Download: [PNG (1600×800)](screenshots/rift-terminal-demo.png) · [SVG](screenshots/rift-terminal-demo.svg)

### Cryptographic & Transport Architecture (`2880×1320`)

Five-layer protocol overview from out-of-band pairing through `iroh` QUIC traversal, hybrid CPace + ML-KEM-1024 handshake, AES-256-GCM record layer, and parallel BLAKE3-resumable streams.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="diagrams/rift-architecture-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="diagrams/rift-architecture-light.png">
    <img alt="rift cryptographic and transport architecture diagram" src="diagrams/rift-architecture-dark.png" width="840">
  </picture>
</p>

- Dark mode: [PNG (2880×1320)](diagrams/rift-architecture-dark.png) · [SVG](diagrams/rift-architecture-dark.svg)
- Light mode: [PNG (2880×1320)](diagrams/rift-architecture-light.png) · [SVG](diagrams/rift-architecture-light.svg)

---

## Color Palette

<p align="center">
  <img src="banners/rift-palette.png" alt="rift brand color palette" width="840">
</p>

See **[BRAND.md](BRAND.md)** for full hex/RGB values, contrast notes, clear-space rules, and typography pairing.

---

## Complete Asset Index

| File | Format | Resolution | Recommended Use |
| :--- | :--- | :--- | :--- |
| `logos/rift-icon-square.{svg,png}` | SVG / PNG | 1024×1024 | Avatars, app icons, favicons, badges |
| `logos/rift-mark-dark.{svg,png}` | SVG / PNG | 1024×1024 | Standalone mark on dark surfaces |
| `logos/rift-mark-light.{svg,png}` | SVG / PNG | 1024×1024 | Standalone mark on light surfaces |
| `logos/rift-mark-mono-white.{svg,png}` | SVG / PNG | 1024×1024 | Single-color dark backgrounds, stickers, print |
| `logos/rift-mark-mono-black.{svg,png}` | SVG / PNG | 1024×1024 | Single-color light backgrounds, monochrome print |
| `logos/rift-wordmark-dark.{svg,png}` | SVG / PNG | 2080×720 | Headers, slides, footers on dark backgrounds |
| `logos/rift-wordmark-light.{svg,png}` | SVG / PNG | 2080×720 | Headers, articles, press mentions on light backgrounds |
| `banners/rift-social-preview.{svg,png}` | SVG / PNG | 1280×640 | GitHub Social Preview, Open Graph / social cards |
| `banners/rift-hero-dark.{svg,png}` | SVG / PNG | 2560×720 | Dark-mode README & web hero headers |
| `banners/rift-hero-light.{svg,png}` | SVG / PNG | 2560×720 | Light-mode README & web hero headers |
| `banners/rift-key-art.jpg` | JPG | 1376×768 | Text-free blog headers, YouTube/podcast covers, slides |
| `banners/rift-palette.{svg,png}` | SVG / PNG | 2400×520 | Design system reference & color swatches |
| `banners/rift-logo-sheet.{svg,png}` | SVG / PNG | 2400×1140 | Full logo specimen sheet (dark & light) |
| `screenshots/rift-terminal-demo.{svg,png}` | SVG / PNG | 1600×800 | Feature articles, documentation, release posts |
| `diagrams/rift-architecture-dark.{svg,png}` | SVG / PNG | 2880×1320 | Security reviews, technical explainers (dark) |
| `diagrams/rift-architecture-light.{svg,png}` | SVG / PNG | 2880×1320 | Security reviews, technical explainers, print (light) |
| `FACT-SHEET.md` | Markdown | — | Copy, specs, benchmarks, comparison, press FAQ |
| `BRAND.md` | Markdown | — | Naming, spacing, colors, typography, usage rules |
