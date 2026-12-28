# Participant Guide — Linux

Follow these steps **at least 30 minutes before the contest** to confirm screenshot and clipboard capture work on your desktop environment (X11 or Wayland).

> [!NOTE]
> **Privacy Reminder:** Before starting the recording, please close personal tabs, chats, passwords, and notifications. Recordings are used strictly for contest integrity verification and deleted after final results are announced.

---

## 1. Install Screenshot & Clipboard Utilities (If Missing)

The recorder is a standalone pure-Go binary, and relies on standard Linux desktop tools to capture the screen and clipboard.

### Ubuntu / Debian

- **X11 session:**

  ```bash
  sudo apt update && sudo apt install -y scrot xclip xdotool
  ```

- **Wayland session (Ubuntu 22.04+ / 24.04 default):**

  ```bash
  sudo apt update && sudo apt install -y gnome-screenshot wl-clipboard
  ```

  *(On Sway/Hyprland/wlroots compositors, install `grim` and `wl-clipboard` instead.)*

### Fedora

```bash
sudo dnf install -y gnome-screenshot wl-clipboard scrot xclip xdotool
```

### Arch Linux

```bash
# Wayland (wlroots):
sudo pacman -S grim wl-clipboard
# GNOME / X11:
sudo pacman -S gnome-screenshot scrot xclip xdotool
```

*(Note: Check which session you are running with `echo $XDG_SESSION_TYPE`.)*

---

## 2. Download, Extract & Run

Download **`codemon-linux-amd64.tar.gz`** and extract it:

```bash
tar -xzf codemon-linux-amd64.tar.gz
chmod +x ./codemon-linux-amd64
./codemon-linux-amd64
```

Your default browser should automatically open the **CodeMon Contest Monitor** page. **Keep the terminal open** during the entire contest.

---

## 3. Fill In Your Details & Verify the Preview

1. Enter your **Full Name**, **Roll Number** *(e.g., `25CSAOA56`)*, **Confirm Roll Number**, and **Codeforces Handle**.
2. Click **"Step 1: Test Screen Capture"**.
3. Verify the preview thumbnail shows **your actual desktop and the CodeMon rainbow bar** (not a black/blank screen).
   - If Wayland shows a permission dialog or fails to capture, ensure `gnome-screenshot` (GNOME), `spectacle` (KDE), or `grim` (wlroots) is installed.
   - If capture still fails on Wayland, logging out and selecting **"Ubuntu on Xorg" / "X11"** on the login screen is the fastest fallback.
4. Once the preview passes, **"Step 2: Start 140-Minute Recording"** will unlock.

---

## 4. During & After the Contest

- Click **"Step 2: Start 140-Minute Recording"** **10 minutes before the contest begins**.
- Keep the terminal window open and your laptop connected to power (with at least **300 MB free disk space**).
- **If the terminal is closed, it crashes, or your laptop loses power:** There is no early-stop button. Restart `./codemon-linux-amd64` and it will force-open **"Unfinished recording detected!"** — click **"Resume Previous Session"** to continue the **same `.cdmn` file** until the original 140-minute deadline.
- **After 140 minutes:** The app automatically stops and seals the file directly inside `~/Downloads/<ROLL>_<NAME>_<CF_HANDLE>.cdmn` (~40–90 MB).
- Upload that single `.cdmn` file to the **official contest Google Form**. Do **not** rename, zip, or edit it.
