# Participant Guide — macOS

Follow these steps **at least 30 minutes before the contest** to grant macOS Screen Recording permission and test the app.

> [!NOTE]
> **Privacy Reminder:** Before starting the recording, please close personal tabs, messages, passwords, and notifications. Recordings are used strictly for contest integrity verification and deleted after final results are announced.

---

## 1. Download the Right Version

Check your Mac's chip via **Apple Menu → About This Mac**:

- **M1 / M2 / M3 / M4 (Apple Silicon):** download **`codemon-darwin-arm64.zip`**
- **Intel Mac:** download **`codemon-darwin-amd64.zip`**

Unzip the archive inside a dedicated folder (e.g., `~/codemon`). You will get a binary named `codemon-darwin-arm64` (or `codemon-darwin-amd64`).

---

## 2. Bypass Gatekeeper (Unsigned App Warning)

Because the binary is unsigned, macOS blocks it by default. Open **Terminal**, `cd` into the folder containing the extracted file, and run:

### Apple Silicon (M1 / M2 / M3 / M4)

```bash
cd ~/Downloads   # adjust if you moved the file elsewhere
xattr -cr ./codemon-darwin-arm64
chmod +x ./codemon-darwin-arm64
./codemon-darwin-arm64
```

### Intel Mac

```bash
cd ~/Downloads   # adjust if you moved the file elsewhere
xattr -cr ./codemon-darwin-amd64
chmod +x ./codemon-darwin-amd64
./codemon-darwin-amd64
```

*(GUI fallback if you prefer: try opening the file once → open **System Settings → Privacy & Security** → scroll down → click **"Open Anyway"**.)*

*(No browser? Pass `--cli` when launching — e.g., `./codemon-darwin-arm64 --cli` — to run entirely in Terminal.)*

---

## 3. Grant Screen Recording Permission (Required!)

> [!IMPORTANT]
> **Important Trap on macOS:** If Screen Recording permission is NOT enabled, macOS **does not show an error** — it silently captures **only your desktop wallpaper and menu bar**, hiding Chrome, VS Code, and all other apps.

1. Open **System Settings → Privacy & Security → Screen & System Audio Recording**.
2. Enable the toggle for **Terminal** (or **iTerm**, whichever terminal you used to run the command).
3. **Completely QUIT Terminal** (`Cmd + Q`) and reopen it. *(macOS does not apply the permission until you restart Terminal.)*
4. Run `./codemon-darwin-arm64` (or `amd64`) again.
5. **macOS Sequoia (15+):** If a popup says *"…is requesting to bypass the private window picker and directly access your screen"*, click **"Allow"**.

> [!NOTE]
> **Only 1 Permission Needed:** This app uses `lsappinfo`, `ps`, and `pbpaste` for metadata and clipboard, so you do **not** need to grant Accessibility or Automation permissions.

---

## 4. Fill In Your Details & Verify the Preview

When the browser opens the **CodeMon Contest Monitor** page:

1. Enter your **Full Name**, **Roll Number** *(e.g., `25CSAOA56`)*, **Confirm Roll Number**, and **Codeforces Handle**.
2. Click **"Step 1: Test Screen Capture"**.
3. **Look closely at the preview thumbnail:**
   - You **MUST** see the **rainbow color bar** and the **CodeMon browser window** inside the preview!
   - If you only see your desktop wallpaper, Screen Recording permission is **not** active yet — repeat Step 3 above and fully quit (`Cmd + Q`) Terminal before trying again.
4. Once the preview clearly shows your screen and apps, **"Step 2: Start 140-Minute Recording"** will unlock.

---

## 5. During & After the Contest

- Click **"Step 2: Start 140-Minute Recording"** **10 minutes before the contest starts**.
- Keep the Terminal window open (you may minimize it or close the browser tab).
- Keep your Mac plugged in and prevent it from sleeping.
- **If Terminal is closed, it crashes, or your Mac loses power:** There is no early-stop button. Restart the binary in Terminal and it will force-open **"Unfinished recording detected!"** — click **"Resume Previous Session"** to continue the **same `.cdmn` file** until the original 140-minute deadline.
- **After 140 minutes:** The app automatically stops and seals the file directly inside `~/Downloads/<ROLL>_<NAME>_<CF_HANDLE>.cdmn` (~40–90 MB).
- Upload that single `.cdmn` file to the **official contest Google Form**. Do **not** rename, zip, or edit it.
