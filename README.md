# CodeMon Monitor (`codemon-monitor`)

An offline, cross-platform proctoring and post-contest review suite built for 140-minute competitive programming contests on Codeforces (10 min pre-contest + 2 hr contest + 10 min post-contest).

- **100% Offline:** No server, database, or live internet connection required during the contest.
- **Zero Participant Dependencies:** Compiles to a single standalone static Go executable for **Windows**, **macOS (Apple Silicon & Intel)**, and **Linux** (on Linux, uses **zero external CLI utilities** — built-in pure-Go Wayland/X11 clipboard clients, X11 active-window/screenshot fallback, kernel `/proc` process tracking, and browser `Entire Screen` capture across all kernels, Wayland, and Xorg).
- **Tamper-Proof Custom Format (`CDMN\x02` `.cdmn`):** Append-only, `fsync`'d every frame, encrypted with **AES-256-GCM**, chained with **SHA-256**, and **signed per-frame with Ed25519** (sealed files are also locked read-only `0444`). Even an admin with `codemon-admin.exe` + `.contest-key` can **only view** — never modify or re-sign — any recording.
- **Crash & Power-Loss Resilient:** If the console window is closed, the app crashes, or a laptop loses power, restarting automatically forces resuming the unfinished `.cdmn` file inside the **same file** until the original 140-minute deadline (no early-stop button, and two `.cdmn` files cannot be combined).
- **Lightweight Storage:** Downscaled JPEG (`1280px` max width, quality `55`) of all monitors with idle-frame deduplication — typically **40–90 MB** for 140 minutes, saved directly to the participant's **`Downloads`** folder.
- **Minimal Local Web GUI + Built-In `--cli` Terminal Mode:** Simple browser-based UI with **Name**, **Roll Number (confirmed)**, **Codeforces Handle**, a mandatory **live screenshot preview test**, a `02:20:00` countdown timer, and strict **140-minute auto-stop**. If a participant has **no browser installed**, CodeMon automatically switches to interactive Terminal Mode (`--cli`).

---

## Downloads / Prebuilt Binaries

Download ready-to-run binaries from the [v1.0.0 GitHub Release](https://github.com/vvadithya/codemon-monitor/releases/tag/v1.0.0) or directly from [`dist/`](dist/):

| Platform | File | Audience |
|---|---|---|
| Windows 10/11 (`amd64`) | `dist/codemon-windows-amd64.exe` | Participants |
| macOS Apple Silicon (M1–M4) | `dist/codemon-darwin-arm64.zip` | Participants |
| macOS Intel (`amd64`) | `dist/codemon-darwin-amd64.zip` | Participants |
| Linux (`amd64`) | `dist/codemon-linux-amd64.tar.gz` | Participants |
| Windows Audit & Viewer | `dist/codemon-admin.exe` | Organizers only |

---

## Architecture

```mermaid
flowchart LR
    subgraph Participant["Participant Machine (Win / Mac / Linux)"]
        UI["Local Web UI<br/>(127.0.0.1:port)"] --> REC["Recorder Engine<br/>(140m Auto-Stop + Resume)"]
        CAP["OS Capture Layer<br/>(All Monitors, Window, Procs, Clipboard)"] --> REC
        REC -->|"AES-256-GCM + SHA-256 Chain<br/>Append + fsync every 5s"| FILE["ROLL_NAME_HANDLE.cdmn<br/>(~40-90 MB)"]
    end

    subgraph Organizer["Organizer Review (codemon-admin)"]
        ORG["Organizer PC"] --> AUDIT["Batch Audit<br/>(audit_report.csv)"]
        ORG --> VIEW["Local HTML Timeline Viewer<br/>(Scrubber + Clipboard + Events)"]
    end

    FILE -->|"Upload to Google Form"| ORG
```

---

## Documentation Guides

| Guide | Audience |
|---|---|
| [Participant Guide — Windows](docs/PARTICIPANT_WINDOWS.md) | Students running Windows 10/11 |
| [Participant Guide — macOS](docs/PARTICIPANT_MACOS.md) | Students running macOS (M1–M4 & Intel) |
| [Participant Guide — Linux](docs/PARTICIPANT_LINUX.md) | Students running Linux (X11 & Wayland) |
| [Organizer Guide](docs/ORGANIZER_GUIDE.md) | Contest organizers (building, Defender, Google Form, auditing, viewing) |
| [`.cdmn` File Format Specification](docs/FILE_FORMAT.md) | Technical details on encryption, hash chain, clock skew, privacy, and crash resume |

---

## Quick Start (Organizers)

### 1. Run Unit Tests

```powershell
go test -v ./...
```

### 2. Build All Cross-Platform Binaries

```powershell
.\scripts\build.ps1
```

This generates a private AES-256 key in `.contest-key` (gitignored — **do not share or commit it**) and outputs:

- `dist/codemon-windows-amd64.exe`
- `dist/codemon-darwin-arm64.zip` (Apple Silicon M1/M2/M3/M4, `+x` preserved)
- `dist/codemon-darwin-amd64.zip` (Intel Mac, `+x` preserved)
- `dist/codemon-linux-amd64.tar.gz` (Linux, `+x` preserved)
- `dist/codemon-admin.exe` (Organizer single-page Admin Web UI — contest key entry, folder picker, batch audit & timeline inspector)

### 3. Review Contest Submissions

Double-click **`dist/codemon-admin.exe`** to open the single-page Admin Console in your browser:

1. Enter the full view-only **Contest Key** (`<aes>:<pub>`) from `.contest-key` *(required — `codemon-admin.exe` has no key baked in and is strictly read-only)*.
2. Click **Browse…** to select the folder containing `.cdmn` files (any non-`.cdmn` files are ignored automatically).
3. Click **Scan & Analyze Folder**, filter/sort flagged submissions, export CSV, click **Make All Logs (.zip)** / **Log** / **Make Log File** for compact text-only `.log` files optimized for AI review (zero screenshots), and click **Inspect →** on any row to open the interactive timeline player on the same page.

*(Optional CLI shortcuts also work: `.\dist\codemon-admin.exe audit C:\path\to\submissions` or `.\dist\codemon-admin.exe view C:\path\to\file.cdmn`.)*

---

## Repository Layout

```text
cmd/
  codemon/          Participant recorder binary + embedded local web UI + Windows PE metadata
  codemon-review/   Organizer single-page Admin Web UI (`codemon-admin.exe`)
dist/               Prebuilt release binaries (Windows, macOS arm64/amd64, Linux, organizer tool)
docs/               Participant, organizer, and technical format documentation
internal/
  capture/          Pure-Go zero-CGO capture for Windows (Win32), macOS, and Linux
  format/           AES-256-GCM + SHA-256 hash-chained .cdmn reader/writer/auditor + tests
  lock/             Single-instance lock (prevents accidental double-launch)
  recorder/         Capture loops, dedup, clipboard privacy rules, resume, 140m auto-stop
scripts/
  build.ps1         Cross-platform build script (embeds .contest-key & Windows PE metadata)
  pack.go           Archive packager preserving Unix 0755 executable permissions
```
