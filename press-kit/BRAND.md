# rift — Brand & Visual Identity Guidelines

Concise guidelines for using the **rift** name, logo, colors, and visuals in articles, videos, talks, documentation, and integrations.

---

## 1. Name & Writing Style

- Always write **rift** in lowercase (`rift`), including in headings and the wordmark.
- If a publication's strict house style requires capitalizing the first word of a sentence, prefer rephrasing so `rift` appears mid-sentence—or write `Rift` only when unavoidable. Never style it as `RIFT`.
- In monospace/CLI references, write `` `rift` ``, `` `rift send` ``, and `` `rift receive` ``.

---

## 2. The Mark

The **rift** mark depicts two sheared geometric monoliths (sender and receiver) parted by an **18.5°** diagonal rift—a luminous seam representing a direct, encrypted peer-to-peer channel across two endpoints.

### Choosing the Right Variant

| Surface | Recommended File |
| :--- | :--- |
| Dark UI, dark slides, dark websites | `logos/rift-wordmark-dark.{svg,png}` or `logos/rift-mark-dark.{svg,png}` |
| Light pages, white paper, print articles | `logos/rift-wordmark-light.{svg,png}` or `logos/rift-mark-light.{svg,png}` |
| Avatars, app icons, favicons, badges | `logos/rift-icon-square.{svg,png}` |
| Single-color dark print / merch / footers | `logos/rift-mark-mono-white.{svg,png}` |
| Single-color light print / watermarks | `logos/rift-mark-mono-black.{svg,png}` |

### Clear Space & Minimum Sizes

- **Clear space:** Maintain a minimum margin of **25% of the mark's height** around all four sides of the mark or wordmark, free of text, borders, and other logos.
- **Minimum size (mark):** `20 px` height on screens (`6 mm` in print).
- **Minimum size (wordmark):** `88 px` width on screens (`24 mm` in print).
- **Vector first:** Prefer `.svg` files on the web and in print; all SVGs use pure vector paths for the mark and wordmark and do not require local fonts.

---

## 3. Color Palette

<p align="center">
  <img src="banners/rift-palette.png" alt="rift color palette swatches" width="840">
</p>

| Swatch | Hex | RGB | Role |
| :--- | :--- | :--- | :--- |
| **Obsidian Void** | `#090B10` | `9, 11, 16` | Primary dark background |
| **Slate Surface** | `#111622` | `17, 22, 34` | Cards, elevated containers, terminal frames |
| **Rift Cyan** | `#22D3EE` | `34, 211, 238` | Primary accent on dark backgrounds (use `#0891B2` on light for WCAG AA contrast) |
| **Quantum Violet** | `#6366F1` | `99, 102, 241` | Secondary gradient stop (`#818CF8` for subtle dark-mode text highlights) |
| **Signal Mint** | `#34D399` | `52, 211, 153` | Active direct-path & completion states (`#059669` on light) |
| **Paper Light** | `#F8FAFC` | `248, 250, 252` | Light-mode canvas (paired with `#0B1120` primary ink and `#475569` secondary ink) |

**Signature gradient:** Linear gradient from **Rift Cyan** (`#22D3EE`) to **Quantum Violet** (`#6366F1`), angled to echo the 18.5° diagonal rift.

---

## 4. Typography

- **Wordmark:** Custom geometric lowercase vector letterforms (baked as `<path>`s in every logo SVG; do not re-typeset the logo using a standard font).
- **Headings & UI copy:** Clean geometric sans-serif (`Avenir Next`, `Inter`, `SF Pro`, or system UI sans).
- **CLI examples, pairing codes & technical metadata:** Crisp monospace (`MonoLisa`, `JetBrains Mono`, `SF Mono`, `Menlo`, or system monospace).

---

## 5. Usage Guidelines

### Do
- Use the provided dark, light, or monochrome files matched to your background for high contrast.
- Scale proportionally and preserve the built-in aspect ratio.
- Crop `banners/rift-key-art.jpg` cleanly to fit 16:9, 2:1, or 4:3 editorial headers while keeping the central rift unobstructed.

### Don't
- Don't stretch, skew, rotate, or recolor the mark outside the monochrome variants.
- Don't add drop shadows, heavy outlines, or busy backgrounds directly behind the transparent marks.
- Don't recreate the wordmark in another font or alter the spacing between the mark and the wordmark.
- Don't imply official endorsement of third-party services or forks using the **rift** identity.

---

## 6. Permissions

All press-kit assets in `press-kit/` are provided for editorial, educational, and community use in connection with **rift**. No prior permission is needed to reproduce the logos, screenshots, key art, or diagrams when reporting on, reviewing, or documenting the project. For questions or custom asset requests, reach out to [addy@addy.sh](mailto:addy@addy.sh).
