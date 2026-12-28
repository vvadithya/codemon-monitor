# Organizer Guide — CodeMon Monitor

This document covers everything organizers need to do **before, during, and after** the contest.

---

## 1. Building the Release Binaries

Make sure Go is installed, then from the repository root run:

```powershell
.\scripts\build.ps1
```

What this script does:

1. Generates a fresh 32-byte (AES-256) contest encryption key in **`.contest-key`** *(if it does not already exist)*.
   - **CRITICAL:** Never commit `.contest-key` to GitHub and never share it with participants.
   - Keep a backup of `.contest-key` until contest judging is complete — **`codemon-review.exe` must be built with the exact same `.contest-key`** to decrypt participant submissions.
   - To rotate to a brand-new key for a future contest, run `.\scripts\build.ps1 -NewKey`.
2. Embeds clean Windows PE metadata (`cmd/codemon/winres/winres.json`) using `go-winres` to reduce Microsoft Defender false-positive heuristics.
3. Cross-compiles pure-Go (`CGO_ENABLED=0`) standalone binaries into `dist/`:
   - `dist/codemon-windows-amd64.exe`
   - `dist/codemon-darwin-arm64.zip` *(Unix `0755` executable bit preserved)*
   - `dist/codemon-darwin-amd64.zip` *(Unix `0755` executable bit preserved)*
   - `dist/codemon-linux-amd64.tar.gz` *(Unix `0755` executable bit preserved)*
   - `dist/codemon-review.exe` *(organizer-only audit & viewer tool — do NOT distribute)*

### Quick Local Test (60 seconds)

To test the entire recording and auto-stop flow without waiting 140 minutes:

```powershell
$env:CODEMON_DURATION_SEC = "60"
.\dist\codemon-windows-amd64.exe
```

After the 60-second recording finishes (saved to your `Downloads` folder), audit and inspect it:

```powershell
.\dist\codemon-review.exe audit $env:USERPROFILE\Downloads
.\dist\codemon-review.exe view $env:USERPROFILE\Downloads\<your_file>.cdmn
```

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
- **Accidental close / no early stop:** There is no "Stop Early" button — recordings strictly auto-stop and seal after 140 minutes. If a participant accidentally closes the terminal/console window, reopening the app locks out starting a new session and forces them to **Resume** the exact same `.cdmn` file. Because each `.cdmn` file is hash-chained with a unique `session_id` and AES-256-GCM authentication, two separate `.cdmn` files cannot be spliced/combined without breaking verification in `codemon-review`.
- **Wrong roll number typos:** If a student accidentally enters a typo in their roll number, they do **not** need to restart — match them via their **Name + Codeforces Handle** embedded inside the file header and their Google Form submission.

---

## 5. Post-Contest Review (`codemon-review.exe`)

Download all uploaded `.cdmn` files into one folder (e.g., `C:\contest\submissions\`).

### Step A: Batch Audit All 80 Submissions

```powershell
.\dist\codemon-review.exe audit C:\contest\submissions
```

This checks every file in seconds, prints a summary table to the terminal, and saves **`C:\contest\submissions\audit_report.csv`** with:

- Identity fields (`roll_number`, `name`, `cf_handle`) and `filename_match`
- `chain_valid` (detects any byte tampering, deleted frames, or spliced files)
- `sealed` & `unclean_shutdown` (distinguishes clean stop from sudden crash)
- `duration_min`, `max_gap_sec`, `clock_skew` (detects system clock manipulation)
- `resume_count` (tracks crash/power-loss recoveries)
- `screenshots` & `blank_pct` (flags broken permissions / black screens)
- `large_pastes` (`> 200 chars` or `> 10 lines`) & `total_clipboard_events`
- `top_active_windows` & summary `flags`

### Step B: Inspect Winners & Flagged Participants

```powershell
.\dist\codemon-review.exe view C:\contest\submissions\22CS001_Alice_alicecp.cdmn
```

This opens an interactive local browser viewer streaming directly from the `.cdmn` file (no disk extraction):

- Scrubbable timeline slider + `1x` / `5x` / `10x` / `20x` playback
- **Jump to time (`HH:MM:SS`)** — match directly against Codeforces submission timestamps (e.g., jump to 2 minutes before an AC submission)
- **Events panel** — click any `LARGE_CLIPBOARD`, `CLIPBOARD`, `GAP`, or `RESUMED` event to jump to that exact frame and inspect full copied/pasted text
- **Processes panel** — inspect running processes recorded at that moment

---

## 6. Post-Contest Cleanup

Once results are finalized and any dispute window closes:

1. Delete all participant `.cdmn` files from Google Drive and local disks.
2. Delete `.contest-key` if you will generate a fresh key for the next contest.
