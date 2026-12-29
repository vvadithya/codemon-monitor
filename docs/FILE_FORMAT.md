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
| `SCREENSHOT` | Every `5s` | Downscaled JPEG (max width `1280px`, quality `55`) of all monitors stitched together, `unchanged` flag (forced full keyframe every `60s`), `blank` flag, `width`, `height`, `display_count`, `active_window`, `active_process`, **plus live clipboard snapshot** (`clipboard_len`, `clipboard_lines`, `clipboard_hash`, and deduplicated `clipboard_text` capped at `64 KiB` whenever changed or on 60s keyframes) |
| `CLIPBOARD` | Polled every `1.5s` (logged on change) | `clipboard_len`, `clipboard_lines`, `clipboard_hash` (SHA-256), `active_window`, `active_process`, and `clipboard_text` (capped at `64 KiB`) |
| `METADATA` | Every `20s` | `active_window`, `active_process`, deduplicated `processes[]`, `displays[]` |
| `SESSION_RESUMED` | On crash/power-loss resume | `downtime_sec` since last intact frame, `truncated_bytes` trimmed from incomplete tail |
| `TAMPER_ALERT` | On mid-recording deletion attempt | `alert_reason` (`OUTPUT_FILE_DELETED_AND_RESTORED` or `EXECUTABLE_DELETED_MID_RECORDING`) |
| `SESSION_END` | On 140m auto-stop or early stop | `total_frames`, `reason` (`auto_stop_140m`, `manual_stop`) |

### Live Clipboard Capture & Deduplication

- **Every 5-second `SCREENSHOT` frame** records the live clipboard state (`clipboard_len`, `clipboard_lines`, `clipboard_hash`, and `clipboard_text` capped at `64 KiB`). When the clipboard contents are unchanged from the previous 5s frame (and not a 60s keyframe), only the hash/length/line counts are stored to prevent bloating `.cdmn` file size. `codemon-admin.exe` resolves the full text for every frame automatically using `clipboard_hash`.
- **Rapid changes between 5-second ticks** are additionally captured by the `1.5s` clipboard change poller as `CLIPBOARD` event records.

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

## 6. Mid-Recording Deletion & Tamper Watchdog

- **Windows:** The OS strictly locks both the running `.exe` and the open `.cdmn` file — deleting or renaming either mid-recording fails with *"File in use"*.
- **macOS / Linux:** POSIX filesystems allow unlinking an open file, so every 5-second tick runs a watchdog:
  - If the active `.cdmn` file is deleted/moved, `EnsureFilePresent()` immediately restores the entire archive from the still-open file descriptor back to its original path and logs a signed **`TAMPER_ALERT` (`OUTPUT_FILE_DELETED_AND_RESTORED`)**.
  - If the running executable itself is deleted, recording keeps running normally in memory until the 140-minute auto-stop and logs a signed **`TAMPER_ALERT` (`EXECUTABLE_DELETED_MID_RECORDING`)**.

## 7. Storage Size Budget

- `140 minutes × 12 frames/min = 1,680` screenshot ticks.
- Downscaled `1280px` JPEG quality `55` of code editors/browsers ≈ `25–55 KB/frame`.
- With static-frame deduplication (and a forced keyframe every `60s`), total `.cdmn` size is typically **40–90 MB** per participant (well within Google Form upload limits).
