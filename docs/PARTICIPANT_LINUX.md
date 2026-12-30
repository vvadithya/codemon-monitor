# Participant Guide — Linux (Zero Dependencies)

CodeMon Monitor works out of the box on **every Linux kernel, distro, Wayland compositor (GNOME, KDE, Sway, Hyprland), and Xorg/X11 desktop** — **no `apt`, `dnf`, or `pacman` installs required** for screen recording.

It uses your browser's built-in screen capture (`Entire Screen`) over `127.0.0.1`, while the standalone binary reads processes directly from the Linux kernel (`/proc`) and saves everything into a single tamper-proof `.cdmn` file.

> [!NOTE]
> **Privacy Reminder:** Before starting the recording, please close personal tabs, chats, passwords, and notifications. Recordings are used strictly for contest integrity verification and deleted after final results are announced.

---

## 1. Download, Extract & Run

Download **`codemon-linux-amd64.tar.gz`**, extract it, and run:

```bash
tar -xzf codemon-linux-amd64.tar.gz
chmod +x ./codemon-linux-amd64
./codemon-linux-amd64
```

Your browser will open automatically to the **CodeMon Contest Monitor** page. *(If it doesn't, open the `http://127.0.0.1:...` URL printed in your terminal using Chrome, Chromium, Brave, or Firefox.)*

**Keep the terminal window open** during the entire contest.

---

## 2. Fill In Your Details & Share Your Entire Screen

1. Enter your **Full Name**, **Roll Number** *(e.g., `25CSAOA56`)*, **Confirm Roll Number**, and **Codeforces Handle**.
2. Click **"Step 1: Share Entire Screen & Test"**.
3. In the browser's Share dialog, select **Entire Screen** *(do NOT choose a single browser tab or single app window)*.
4. Confirm the preview thumbnail shows your actual desktop and the colored bar at the top of the CodeMon card.
5. Once the preview passes, **"Step 2: Start 140-Minute Recording"** will unlock.

---

## 3. During & After the Contest

- Click **"Step 2: Start 140-Minute Recording"** **10 minutes before the contest begins**.
- **Keep the CodeMon browser tab open in the background** (you can minimize it or switch to other tabs/apps) so screen capture keeps sending frames every 5 seconds.
  - If you accidentally stop sharing, a yellow warning banner with **Re-Share Entire Screen** appears immediately (and a `SCREEN_SHARE_STOPPED` alert is logged).
- Keep your laptop connected to power (with at least **300 MB free disk space**).
- **If the terminal is closed, it crashes, or your laptop loses power:** There is no early-stop button. Restart `./codemon-linux-amd64` and click **"Resume Previous Session"** to continue the **same `.cdmn` file** until the original 140-minute deadline, then click **Re-Share Entire Screen**.
- **After 140 minutes:** The app automatically stops and seals the file directly inside `~/Downloads/<ROLL>_<NAME>_<CF_HANDLE>.cdmn` (~40–90 MB).
- Upload that single `.cdmn` file to the **official contest Google Form**. Do **not** rename, zip, or edit it.

> [!TIP]
> **No Browser? Terminal Mode (`--cli`):** If no web browser is installed, CodeMon **automatically falls back to interactive Terminal Mode** (or launch directly with `./codemon-linux-amd64 --cli`). Pure-Go capture works browserlessly on **wlroots Wayland** (`zwlr_screencopy_manager_v1`: Sway, Hyprland, River, Wayfire), **Xorg/X11** (`xgb` `GetImage`), and the Linux kernel framebuffer (`/dev/fb0`). *(Note: GNOME Mutter requires a browser for Wayland screen sharing.)*

> [!TIP]
> **100% Zero External CLI Utilities:** Everything is built directly into the single static binary — native pure-Go Wayland (`ext_data_control_manager_v1` / `zwlr_data_control_manager_v1`) and X11 (`xgb`) clipboard clients, native X11 active window/process tracking (`/proc`), and built-in browser `Entire Screen` capture. No `apt`, `dnf`, `pacman`, `xclip`, `wl-paste`, `grim`, or `scrot` installs are needed.
