# StegoVault Pro — Multi-Format Steganography & Forensics Suite

🔗 **Live Demo:** https://bharadwaj-cyber-web.github.io/steganography-vault/

A 100% client-side cybersecurity web application built with HTML5, CSS3, Vanilla JavaScript, Canvas API, and the native Web Crypto API. Nothing is ever uploaded to a server.

## Features
1. **Image Steganography (Text & File Hiding):**
   - Embed confidential text OR any binary file (`.pdf`, `.zip`, `.txt`, ...) inside an image (output is lossless PNG).
   - **AES-256-GCM** encryption with **PBKDF2-SHA256** key derivation (120,000 iterations).
   - **Password-seeded PRNG pixel scattering** (Mulberry32 + Fisher-Yates) spreads bits across the image instead of writing them sequentially.
2. **Audio Steganography (`.WAV`):** hides AES-256 encrypted text in the least significant bit of uncompressed PCM samples (8/16/24/32-bit).
3. **Zero-Width Unicode Text Steganography:** hides encrypted text inside normal text using invisible characters (`U+200B`, `U+200C`, `U+200D`).
4. **Forensics & Metadata:**
   - LSB bit-plane visualizer (R / G / B / combined).
   - Pairs-of-values (chi-square) LSB analysis over several image windows.
   - Real EXIF / XMP / IPTC / PNG-text-chunk parser (shows camera, software, date, **GPS coordinates**, trailing appended data) and a one-click metadata scrubber (exports a clean PNG).

## How to Run
Open the `stegovault-pro` folder in VS Code, install **Live Server**, open `index.html` and click **Go Live**
(or run `python3 -m http.server` inside the folder and visit http://localhost:8000).

## Important usage notes
- **Keep stego images as PNG.** JPEG conversion, resizing, screenshots, and most chat/social apps destroy hidden bits.
- **Keep stego audio as WAV.** MP3/AAC conversion destroys the data.
- Encode and decode settings must match (password and the PRNG checkbox).
- Transparent covers are flattened onto white (alpha channel can't carry hidden data reliably).
- Some apps strip zero-width characters when you paste/send text.
- Firefox "resist fingerprinting" / some privacy extensions add noise to canvas pixels, which corrupts LSB data — disable them for this page.
- The steganalysis verdict is a **heuristic**, not proof. It is weak against small or PRNG-scattered payloads, and noisy/synthetic images can look "equalised" even when clean.

## Changelog (bugs fixed in this version)
**Image**
- Transparent PNG/WebP covers silently lost the hidden data (canvas premultiplied alpha) while still reporting "Success" — now flattened onto white and the user is told.
- Failed decodes left the *previous* result/download on screen — now cleared on every attempt.
- Capacity meter used wrong overhead numbers (45/50 bytes vs the real ≥59) and subtracted a pointless 64 bytes — now exact.
- Payload parser trusted length fields — added bounds checks (no crashes on corrupt data); minimum-size checks corrected (encrypted blob is ≥ 44 bytes).
- Non-image uploads produced a silent failure — now a clear error. Export failures (`toBlob` → `null`) are handled.
- Buttons are disabled while PBKDF2/shuffle runs; selecting the same file twice now works; downloads work in Safari/old Firefox.
- Extracted filenames are sanitised.

**Audio**
- WAV files with odd-sized chunks (e.g. `LIST`/`INFO`, very common) failed with "data chunk not found" — RIFF word-alignment now honoured.
- Format wasn't validated (compressed / float WAVs were corrupted silently) — now PCM-only with a clear message; 8/24/32-bit PCM now supported properly.
- Streamed/incorrect data-chunk sizes are clamped to the real file length.

**Zero-width text**
- Cover text was cut mid-character for emoji / non-BMP characters (corrupting the visible message) — now split on a grapheme boundary.
- Decoder used first/last `U+200D` in the text, which breaks when the cover itself contains emoji ZWJ sequences — now matches a delimiter-framed zero/one run.
- No success/error feedback on encode or copy; used `alert()` — now inline status with clipboard fallback.

**Forensics**
- Verdict used a fixed `< 1.35` threshold on only the top 25% of pixels, which flags ordinary noisy photos as "HIGH SUSPICION" — now multi-window χ²/df with recalibrated thresholds and an honest caveat.
- Metadata inspector string-grepped the first 64 KB (false positives like "GPS" in random bytes; missed PNG text chunks and anything later in the file) — replaced with real JPEG/PNG/WebP/TIFF-EXIF parsing, GPS coordinate decoding, and detection of data appended after the image end marker.
- `index.html` title now escapes `&`.

## Known limitations (by design)
- The PRNG scatter uses a 32-bit seed. It is obfuscation against casual analysis only; the real security comes from AES-256-GCM (a wrong password never reveals plaintext).
- LSB steganography is not robust against image processing and is detectable by strong steganalysis tools when payloads are large.
