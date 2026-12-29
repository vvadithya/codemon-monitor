# Organizer Guide — CodeMon Monitor

This document covers everything organizers need to do **before, during, and after** the contest.

---

## 1. Building the Release Binaries

Make sure Go is installed, then from the repository root run:

```powershell
.\scripts\build.ps1
```

What this script does:

1. Generates a paired key set via `scripts/keygen.go` *(if missing or legacy unsigned format)*:
   - **`.contest-key`** (`<64-hex AES-256>:<64-hex Ed25519 PUBLIC verify key>`): **view-only admin key** to paste into `codemon-admin.exe`. Admins can decrypt and verify everything, **never modify or re-sign** any `.cdmn` file.
   - **`.contest-sign.key`** (`<128-hex Ed25519 PRIVATE signing key>`): embedded **only** inside participant binaries (`codemon-*`). **CRITICAL:** Never commit either file to GitHub, and **never share `.contest-sign.key` with admins**.
   - To rotate to a brand-new keypair for a future contest, run `.\scripts\build.ps1 -NewKey`.
2. Embeds clean Windows PE metadata (`cmd/codemon/winres/winres.json`) using `go-winres` to reduce Microsoft Defender false-positive heuristics.
3. Cross-compiles pure-Go (`CGO_ENABLED=0`) standalone binaries into `dist/`:
   - `dist/codemon-windows-amd64.exe`
   - `dist/codemon-darwin-arm64.zip` *(Unix `0755` executable bit preserved)*
   - `dist/codemon-darwin-amd64.zip` *(Unix `0755` executable bit preserved)*
   - `dist/codemon-linux-amd64.tar.gz` *(Unix `0755` executable bit preserved)*
   - `dist/codemon-admin.exe` *(organizer-only single-page Admin Web UI — do NOT distribute)*

### Quick Local Test (60 seconds)

To test the entire recording and auto-stop flow without waiting 140 minutes:

```powershell
$env:CODEMON_DURATION_SEC = "60"
.\dist\codemon-windows-amd64.exe
```

After the 60-second recording finishes (saved to your `Downloads` folder), double-click **`dist\codemon-admin.exe`**, paste your `.contest-key`, pick your `Downloads` folder, and click **Scan & Analyze Folder**.

---

## 2. Antivirus & Pre-Contest Testing (Do This Early!)

1. **Test on Windows Defender + VirusTotal:** Scan `dist/codemon-windows-amd64.exe` on your PC and optionally upload to VirusTotal before sharing.
2. **If Microsoft Defender flags it:** Submit the `.exe` immediately as a false positive to [Microsoft Security Intelligence](https://www.microsoft.com/en-us/wdsi/filesubmission) and select **"Software developer"**. Clean Go binaries are often cleared within 2–6 hours.
3. **Recruit 1 macOS tester and 1 Linux tester:** Pure Go cross-compiles cleanly from Windows, **but compiled ≠ tested**. Have one teammate on a Mac (especially M1–M4 / Sequoia) and one on Linux (Ubuntu/Wayland) run a 2-minute dry run before the contest.
4. **Mandatory participant dry run:** Ask all ~80 participants to run the app **1–2 hours (or the day) before the contest**, click **Step 1: Test Screen Capture**, and confirm their preview image is not blank.

---

## 3. Setting Up File Collection (Google Form)

> [!WARNING]
> **Do NOT use a shared editable Google Drive folder.** Participants could accidentally or intentionally delete/overwrite another student's submission or download a winner's file.

Create a **Google Form** with:

1. **Roll Number** (Short answer, required)
2. **Full Name** (Short answer, required)
3. **Codeforces Handle** (Short answer, required)
4. **Recording File (`.cdmn`)** (File upload, required):
   - Max number of files: **1**
   - Max file size: **1 GB** (typical file is 40–90 MB)
   - Maximum total size of all files accepted by the form: **100 GB** (80 × 100 MB ≈ 8 GB)
   - Confirm the organizer Google account has **at least 15 GB of free Google Drive storage**.
5. Do **not** restrict file types strictly to PDF/images (Google Forms rejects unknown custom extensions like `.cdmn` if type restriction is enabled).

Also send participants the matching guide:

- [PARTICIPANT_WINDOWS.md](PARTICIPANT_WINDOWS.md)
- [PARTICIPANT_MACOS.md](PARTICIPANT_MACOS.md)
- [PARTICIPANT_LINUX.md](PARTICIPANT_LINUX.md)

---

## 4. Contest-Day Checklist & Rules to Announce

- Announce **privacy policy**: ask participants to close personal tabs/chats/passwords before starting, and state clearly when all `.cdmn` recordings will be deleted (e.g., 7 days after final results).
- Announce **start time**: launch and click Start **10 minutes before the Codeforces round begins** (auto-stop triggers after 140 minutes = 10 min pre + 120 min contest + 10 min post).
- Announce **upload deadline**: upload the `.cdmn` file promptly after the timer completes.
- Announce **non-software checks**: screen recording cannot see phones or second laptops. State upfront that top winners may be asked for a **brief 2-minute code walkthrough** explaining their solution, alongside Codeforces plagiarism checks.
- **Accidental close / no early stop:** There is no "Stop Early" button — recordings strictly auto-stop and seal after 140 minutes. If a participant accidentally closes the terminal/console window, reopening the app locks out starting a new session and forces them to **Resume** the exact same `.cdmn` file. Because each `.cdmn` file is hash-chained with a unique `session_id` and AES-256-GCM + Ed25519 signatures, two separate `.cdmn` files cannot be spliced/combined without breaking verification in `codemon-admin.exe`.
- **Mid-recording deletion attempts:** On Windows, both the running `.exe` and active `.cdmn` file are locked by the OS. On macOS/Linux, unlinking the `.cdmn` file triggers automatic restoration from the open file descriptor plus a signed `TAMPER_ALERT` flag (`TAMPER_ALERT_xN`) visible in `codemon-admin.exe` and `audit_report.csv`. Deleting the running executable on macOS/Linux also logs `EXECUTABLE_DELETED_MID_RECORDING` while recording continues in RAM until the 140-minute auto-stop.
- **Wrong roll number typos:** If a student accidentally enters a typo in their roll number, they do **not** need to restart — match them via their **Name + Codeforces Handle** embedded inside the file header and their Google Form submission.

---

## 5. Post-Contest Review (`codemon-admin.exe`)

Download all uploaded `.cdmn` files into one folder (e.g., `C:\contest\submissions\`). Non-`.cdmn` files (such as `.txt`, `.jpg`, or `.csv`) are automatically ignored.

### Unified Single-Page Web UI (Recommended)

Double-click **`dist\codemon-admin.exe`** — your browser will open the **CodeMon Admin** console automatically:

1. **Enter Contest Key:** Paste the full view-only key (`<aes>:<pub>`) from your contest's `.contest-key` file *(required — `codemon-admin.exe` has **no** keys baked in, opens `.cdmn` files strictly read-only, and cannot modify or re-sign anything)*.
2. **Choose Submissions Folder:** Click **Browse…** to pick the folder containing `.cdmn` files (or paste the folder path directly).
3. **Scan & Analyze Folder:** View KPI cards (`Submissions`, `Chain Valid`, `Flagged`, `Large Pastes`), search by roll/name/handle, filter by chip (`All`, `Flagged`, `Broken Chain`, `Resumed`, `Large Pastes`), sort columns, click **Export CSV** to download `audit_report.csv`, or click **Make All Logs (.zip)** to download text-only AI-ready `.log` files (no screenshots) for every participant plus `00_CONTEST_OVERVIEW.log`.
4. **Inspect Any Submission Inline:** Click **Log** on any row (or **Make Log File** inside the inspector) to download that single participant's compact text-only `.log` file (identity & integrity summary, active window time breakdown, baseline vs mid-session launched processes, window switches, live clipboard diffs, gaps, resumes, and tamper alerts — ideal for pasting into any AI model). Click **Inspect →** on any row to open the interactive timeline player on the **same page** (with **← Back** and **‹ Prev / Next ›** buttons):
   - Scrubbable timeline slider with colored event tick markers along the track
   - Play/Pause (`Space`) + `1x` / `5x` / `10x` / `20x` speed pills + `←` / `→` frame stepping (Play restarts from the beginning automatically when finished!)
   - **Jump to time (`HH:MM:SS`)** — match directly against Codeforces submission timestamps
   - **Events panel** — click any `LARGE_CLIPBOARD`, `CLIPBOARD`, `GAP`, or `RESUMED` event to jump to that exact frame and expand full copied/pasted text
   - **Processes & Audit panels** — inspect running processes and full cryptographic metadata

### Admin Console Security

`codemon-admin.exe` enforces local security hardening by default:

- **Strict read-only & asymmetric tamper-proofing:** `codemon-admin.exe` opens `.cdmn` files strictly read-only (`os.Open`), exposes zero edit/delete endpoints, and verifies per-frame **Ed25519 digital signatures** using only the public key in `.contest-key` (anti-downgrade rejects unsigned v1 files with `UNSIGNED_DOWNGRADE`). Even an admin cannot alter or re-sign a single frame.
- **One-time launch token + `HttpOnly; SameSite=Strict` session cookie:** only the browser launched via the console URL can access the UI/API (token is stripped from the URL bar after login).
- **Anti-DNS-rebinding & CSRF protection:** strict `Host` header check, `Origin` check, and per-session `X-CSRF-Token` required on every `POST` request.
- **OWASP response headers:** strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (decrypted frames are never cached to disk).
- **Brute-force rate limiting:** 5 consecutive wrong contest keys trigger a 30-second cooldown (`HTTP 429`).
- **Idle auto-lock & memory wipe:** automatically wipes the in-memory contest key and cached frames after **15 minutes** of inactivity (or immediately via the **Lock & Wipe** button or `Ctrl+C`).
- **CSV formula injection protection:** neutralizes exported cells starting with `=`, `+`, `-`, `@`, tab, or CR.

### Optional CLI Shortcuts

```powershell
# Headless batch audit (writes audit_report.csv)
.\dist\codemon-admin.exe audit C:\contest\submissions

# Launch Admin UI pre-targeted at one file's folder
.\dist\codemon-admin.exe view C:\contest\submissions\25CSAOA56_Alice_alicecp.cdmn
```

---

## 6. Post-Contest Cleanup

Once results are finalized and any dispute window closes:

1. Delete all participant `.cdmn` files from Google Drive and local disks.
2. Delete `.contest-key` if you will generate a fresh key for the next contest.
