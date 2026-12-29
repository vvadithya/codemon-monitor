# `.cdmn` File Format Specification (v2 — Ed25519 Signed)

The `.cdmn` format is an append-only, encrypted, hash-chained, **digitally signed** binary log designed for offline contest proctoring where tampering is cryptographically impossible — even by an admin with `codemon-admin.exe` and `.contest-key`.

---

## 1. Binary Layout

Every file begins with a 5-byte magic header:

```text
Offset 0..4:  "CDMN\x02"   (ASCII "CDMN" + version byte 0x02, Ed25519 signed)
```

*(Legacy unsigned `CDMN\x01` files are rejected automatically with `UNSIGNED_DOWNGRADE` when an admin supplies a `.contest-key` containing an Ed25519 verify public key.)*

Immediately following offset 5 is a stream of length-prefixed encrypted and signed frames:

```text
[4 bytes]  payload_len   uint32 big-endian (length of nonce + ciphertext + tag)
[12 bytes] nonce         cryptographically random AES-GCM nonce
[N bytes]  ciphertext    AES-256-GCM encrypted JSON record
[16 bytes] auth_tag      AES-256-GCM authentication tag
[64 bytes] signature     Ed25519 signature over [payload_len || nonce || ciphertext || auth_tag]
```

- **Encryption:** AES-256-GCM using a 32-byte contest key injected at compile time into participant binaries via `-ldflags`.
- **Asymmetric Signing (Tamper-Proof Even Against Admins):**
  - **`.contest-sign.key` (Ed25519 PRIVATE key, 128 hex chars):** embedded **only** inside participant binaries (`codemon-*`). Never given to admins and never committed to git.
  - **`.contest-key` (`<64-hex AES-256>:<64-hex Ed25519 PUBLIC verify key>`):** entered at runtime into the keyless, strictly read-only **`codemon-admin.exe`**. Allows decrypting and verifying frames — **cannot** alter, forge, or re-sign any frame.
- **Durability & Read-Only Seal:** Every frame is flushed immediately with `file.Sync()`. When the recording seals (`SESSION_END`), the file permissions are set to read-only (`0444`).

---

## 2. Hash Chain Integrity

Every JSON record carries:

- `seq` (`uint64`): strictly increasing starting at `0`.
- `prev_hash` (`string`): hex-encoded SHA-256 of the **entire preceding raw wire frame** (`4B length + 12B nonce + ciphertext + 16B tag + 64B Ed25519 signature`). Record `0` uses `"GENESIS"`.

Because each frame is encrypted, hash-chained, and Ed25519-signed:

- Modifying **any single bit** fails Ed25519 signature verification and AES-GCM authentication.
- Even a rogue admin possessing `.contest-key` (`AES-256 + Ed25519 public key`) **cannot** decrypt, edit, re-encrypt, and re-sign a frame — it immediately fails with `SIGNATURE_INVALID`.
- Stripping signatures and downgrading to `CDMN\x01` immediately fails with `UNSIGNED_DOWNGRADE`.
- Deleting, reordering, or duplicating frames breaks `seq` continuity and `prev_hash`.
- Splicing frames from two different participants' sessions breaks `prev_hash`.

---

## 3. Dual Timestamping & Clock-Skew Detection

Every record includes:

- `wall_utc_ms` (`int64`): system UTC wall clock in milliseconds.
- `mono_ms` (`int64`): monotonic elapsed milliseconds since app start (or resume).

Within any continuous run (`mono_ms >= prev_mono_ms`), `codemon-review` compares `Δwall` vs `Δmono`. If the divergence exceeds **15 seconds**, the file is flagged with `CLOCK_SKEW`.

---

## 4. Record Types

| Type | Frequency | Contents |
|---|---|---|
| `HEADER` | Once (`seq = 0`) | `session_id`, `name`, `roll_number`, `cf_handle`, `target_duration_sec` (`8400`), `os`, `arch`, `hostname`, `initial_displays` |
| `SCREENSHOT` | Every `5s` | Downscaled JPEG (max width `1280px`, quality `55`) of all monitors stitched together, `unchanged` flag (when visually idle; forced full keyframe every `60s`), `blank` flag, `width`, `height`, `display_count`, `active_window`, `active_process` |
| `CLIPBOARD` | Polled every `1.5s` (logged on change) | `clipboard_len`, `clipboard_lines`, `clipboard_hash` (SHA-256), `active_window`, `active_process`, and `clipboard_text` (privacy rule below) |
| `METADATA` | Every `20s` | `active_window`, `active_process`, deduplicated `processes[]`, `displays[]` |
| `SESSION_RESUMED` | On crash/power-loss resume | `downtime_sec` since last intact frame, `truncated_bytes` trimmed from incomplete tail |
| `SESSION_END` | On 140m auto-stop or early stop | `total_frames`, `reason` (`auto_stop_140m`, `manual_stop`) |

### Clipboard Privacy Safeguard

- Full clipboard text (`clipboard_text`, capped at `64 KiB`) is stored **only** if the copied content is **multi-line** or **longer than 40 characters** (typical code snippets, prompts, or problem statements).
- Short single-line copies (e.g., passwords, OTPs, short strings) store **only** their character length, line count, and SHA-256 hash.

---

## 5. Crash & Power-Loss Recovery

If power cuts out mid-write:

1. All frames written before the cut are already `fsync`'d and cryptographically intact.
2. At most the single trailing in-progress frame at EOF is incomplete.
3. On restart, `OpenForResume`:
   - Verifies every intact frame from offset `5` forward.
   - Calls `Truncate(validOffset)` + `Sync()` to drop only the incomplete trailing bytes.
   - Appends a `SESSION_RESUMED` record noting `downtime_sec` and `truncated_bytes`.
   - Continues the exact same SHA-256 hash chain inside the same `.cdmn` file until the original `start_wall_utc + 140m` deadline.

---

## 6. Storage Size Budget

- `140 minutes × 12 frames/min = 1,680` screenshot ticks.
- Downscaled `1280px` JPEG quality `55` of code editors/browsers ≈ `25–55 KB/frame`.
- With static-frame deduplication (and a forced keyframe every `60s`), total `.cdmn` size is typically **40–90 MB** per participant (well within Google Form upload limits).
