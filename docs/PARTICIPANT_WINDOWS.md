# Participant Guide — Windows

Follow these steps **at least 30 minutes before the contest** to make sure everything works smoothly on your Windows PC.

> [!NOTE]
> **Privacy Reminder:** Before starting the recording, please close personal tabs, chats, passwords, and notifications. Recordings are used strictly for contest integrity verification and deleted after final results are announced.

---

## 1. Download

Download **`codemon-windows-amd64.exe`** from the link shared by the organizers and place it in its own empty folder (for example, `Desktop\codemon\`).

Your recording will be saved automatically directly inside your **`Downloads`** folder.

---

## 2. Running the App (Windows SmartScreen)

Because the tool is newly compiled for this contest and does not have a paid commercial certificate, Windows may show a blue popup:

> **"Windows protected your PC"**

1. Click **"More info"**.
2. Click **"Run anyway"**.

### If Microsoft Defender or Antivirus blocks/quarantines it

1. Open **Windows Security → Virus & threat protection → Protection history**.
2. Click the blocked `codemon-windows-amd64.exe` entry.
3. Choose **Actions → Allow on device** (or **Restore**).
4. If you use a third-party antivirus (McAfee, Avast, Kaspersky, etc.), temporarily allow the `codemon\` folder.

A small console window will open and your default web browser will automatically open the **CodeMon Contest Monitor** page. **Do NOT close the console window during the contest.**

*(No browser? Run `.\codemon-windows-amd64.exe --cli` from PowerShell/CMD to enter your details directly in the terminal — everything records identically.)*

---

## 3. Fill In Your Details & Test Your Screen

1. Enter your:
   - **Full Name**
   - **Roll Number** *(e.g., `25CSAOA56`)*
   - **Confirm Roll Number** *(must match exactly — double-check for typos!)*
   - **Codeforces Handle**
2. Click **"Step 1: Test Screen Capture"**.
3. Check the preview image that appears:
   - Make sure it shows **your actual screen** (not a black box) including the **rainbow color bar** at the top of the CodeMon page.
   - If you use **multiple monitors**, verify all monitors appear side-by-side in the preview.
   - Windows DPI scaling (`125%` / `150%`) is handled automatically — the full screen should be visible, not cropped.
4. Once the preview passes, **"Step 2: Start 140-Minute Recording"** will unlock.

---

## 4. During the Contest

- Click **"Step 2: Start 140-Minute Recording"** **10 minutes before the contest begins**.
- You may close the browser tab — recording continues in the background as long as the console window remains open.
- **Do NOT double-click the `.exe` again** to open a second copy (if you do, it will simply reopen your existing session tab).
- Keep your laptop **plugged into power** and make sure you have at least **300 MB of free disk space**.
- Avoid putting your PC to Sleep or Hibernate during the contest.

### What if the console window is closed, the app crashes, or my laptop loses power?

Every 5-second frame is saved immediately to disk — **you will not lose earlier data**. There is no early-stop button, and the app enforces resuming your existing file so you cannot accidentally create a second recording.

1. Turn your laptop back on (if needed) and launch **`codemon-windows-amd64.exe`** again.
2. You will automatically see the **"Unfinished recording detected!"** screen (new-session setup is locked).
3. Click **"Resume Previous Session"**.
4. It continues recording into the **same `.cdmn` file** and auto-stops at your original 140-minute deadline.

---

## 5. After the Contest (Uploading Your File)

- The app **automatically stops and seals your file after 140 minutes** (2 hr 20 min).
- You will see **"Recording Complete — Ready to Upload"** along with the exact filename and folder path:

  ```text
  Downloads\<ROLL>_<NAME>_<CF_HANDLE>.cdmn
  ```

- Expected file size: roughly **40–90 MB**.
- Upload that single `.cdmn` file to the **official contest Google Form** promptly. Do **not** rename, zip, or edit the file.
