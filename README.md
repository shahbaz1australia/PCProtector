# 🛡️ PCProtector

**A lightweight watchdog for Windows that keeps your PC fast and tells you who is doing what on it.**

PCProtector runs quietly in the background, written in plain PowerShell with no installers, services or cloud. Once a minute it checks RAM, CPU, disk, network and security. It fixes what is safe to fix, alerts you about the rest, and shows everything in a live dashboard.

Built for machines that run heavy workloads (AI, rendering, video) alongside a browser, and useful on any Windows 10/11 PC.

> In the code and on screen the tool is called **PCKeeper** (`pckeeper.ps1`, *PCKeeper Dashboard*). PCProtector is the project name.

---

## ✨ Features

### 🧠 Performance
- **RAM watchdog**: warns when memory runs low, trims memory hogs and, if you allow it, closes chosen apps when RAM is critical.
- **Frozen app recovery**: closes a window that stays *Not Responding* for 3 checks in a row (3 minutes).
- **CPU hogs**: lowers the priority of background programs that eat CPU.
- **Heavy browser alerts**: tells you when Edge, Chrome, Firefox or Brave grows past a size you set.
- **Disk**: warns about low free space and cleans temp files and browser caches every day. It **never** deletes cookies, history or passwords.
- **Protected programs**: anything you list is never closed, trimmed or slowed down.

### ⚙️ Optimiser
- Checks your system and browser settings every hour and recommends improvements, such as Edge sleeping tabs, startup boost, background apps, power settings and heavy start-up programs.
- **Every recommendation has Apply and Undo buttons.**
- You can mark safe, reversible items to apply automatically. If you press Undo, they are never re-applied.

### 🔐 Security
- **Password and cookie theft watch**: Windows logs every read of your browser's saved-password, cookie and key files. If any program other than the browser itself reads them, you get a **CRITICAL** alert and a one-click **Block**. Info-stealers work exactly this way.
- **Process watch**: lists every running program with its publisher signature, parent program, internet connections and camera or microphone use.
- **Suspicious behaviour flags**:
  - unsigned or tampered programs
  - programs running for the first time
  - programs running from Temp or Downloads
  - fake Windows system names
  - hidden or encoded download scripts
  - Office files or browsers starting command shells
- **Auto-start watch**: alerts when something new adds itself to Run keys, Startup folders, scheduled tasks or services.
- **Remote access watch**:
  - Remote Desktop, Remote Assistance, WinRM, SSH server, Remote Registry and shared folders
  - remote-control tools (AnyDesk, TeamViewer, RustDesk, VNC, ngrok and more)
  - risky open ports
  - failed logins and remote logins
  - network file sessions
  - Defender or the firewall being turned off
- **The power to stop it** (one click, and every action is reversible):
  - Block an IP address, or cut a program off the network.
  - Close network file sessions, or turn off remote-access features.
  - Block risky browser extensions, or clear a browser's cookies after a suspected theft.
  - **LOCKDOWN**: refuse every inbound connection, end remote sessions and stop remote tools.

  Every firewall rule PCProtector creates goes into the group `PCKeeper` and is listed in the dashboard with an **Unblock** button.

### ✍️ Tamper protection (optional)
`seal.ps1` signs every script with a code-signing certificate created **on your own PC**, locks the folder so only administrators can change it, and pins that certificate in the background task. If anyone modifies a script, PCProtector refuses to run it and raises a CRITICAL alert.

### 📊 Dashboard
A popup window, updated every 5 seconds, that shows:
- health
- alerts
- top processes
- security status
- recommendations

It also has an **All processes** window for the full process list. The dashboard uses nothing while it is closed. Alerts also appear as Windows notifications.

---

## 🔒 Privacy

- **100% local.** There is no cloud service, account or telemetry, and nothing is sent anywhere.
- Logs and state stay in the `logs\` and `bridge\` folders next to the scripts.

---

## 📋 Requirements

- Windows 10 or 11
- Windows PowerShell 5.1 (built in)
- Administrator rights are **recommended**. Without them PCProtector still works, but it skips the checks that need admin:
  - network file sessions
  - Security-log logins
  - password and cookie theft auditing
  - firewall blocks

---

## 🚀 Installation

1. **Download** the repository (*Code → Download ZIP*), extract it to a permanent folder such as `C:\Tools\PCProtector`, and unblock the files:
   ```powershell
   Get-ChildItem C:\Tools\PCProtector -Recurse | Unblock-File
   ```
2. **Review `config.json`** (see [Configuration](#️-configuration)). At minimum, check `never_kill` and `runner.extra_protect` so your important programs are protected.
3. **Try it once without changing anything**, from an **Administrator** PowerShell:
   ```powershell
   cd C:\Tools\PCProtector
   powershell -ExecutionPolicy Bypass -File .\pckeeper.ps1 -Once -DryRun
   ```
4. **Install** it as a hidden background task. The task starts at logon and has a 15-minute keep-alive. Installing also adds a *PCKeeper Dashboard* shortcut to the Start menu.
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```
5. **Optional: seal it** against tampering:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\seal.ps1
   ```
   To edit the scripts or config later, run `seal.ps1 -Unseal`, make your changes, then run `seal.ps1` again.

### Uninstall
```powershell
powershell -ExecutionPolicy Bypass -File .\seal.ps1 -Unseal      # only if you sealed it
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```
Then delete the folder. Firewall rules created by PCProtector are in the Windows Firewall group `PCKeeper`.

---

## 🖥️ Usage

| Command | What it does |
|---|---|
| Start menu → **PCKeeper Dashboard** | Opens the live dashboard |
| `pckeeper.ps1 -Status` | Prints the current summary and the latest alerts |
| `pckeeper.ps1 -Once` | Runs one check cycle and prints the log |
| `pckeeper.ps1 -DryRun` | Logs what it *would* do without changing anything |
| `pckeeper.ps1 -CleanNow` | Runs the disk cleanup now |
| `dashboard.ps1` | Opens the dashboard manually |
| `processes.ps1` | Opens the *All processes* window |

---

## ⚙️ Configuration

Everything is set in `config.json`. The monitor re-reads it every 10 minutes, so you don't need to restart it.

| Section | Controls |
|---|---|
| `interval_seconds`, `toast_enabled`, `alert_cooldown_minutes` | How often it checks, and how it alerts |
| `never_kill` | Processes that are never closed |
| `runner.extra_protect` | Extra programs to protect (never closed, trimmed or slowed down) |
| `hung` | Auto-close of frozen windows, and after how many checks |
| `cpu`, `memory`, `browser`, `network`, `disk` | Warning thresholds; `memory.kill_on_ram_critical` (empty by default = alert only); daily cleanup |
| `optimizer.auto_apply` | Which safe recommendations are applied automatically |
| `watch` | Process watch, trusted developer tools, and which alerts are on |
| `security` | Sensitive ports, known remote-access tools, failed-login threshold |

The `runner` and `comfy_free` sections are an optional integration with a local AI pipeline runner and ComfyUI. If you don't use them, set `comfy_free.enabled` to `false` and just list your important programs in `runner.extra_protect`. A log warning that the runner schedule cannot be read is then expected and harmless.

---

## 📁 Files

| File | Purpose |
|---|---|
| `pckeeper.ps1` | The background monitor (main loop) |
| `watch.ps1` | Process inventory, signatures, auto-start and remote-access watch |
| `guard.ps1` | Blocking, lockdown, password and cookie theft watch, extension control |
| `optimizer.ps1` | Recommendations with Apply and Undo |
| `dashboard.ps1` | Live dashboard window |
| `processes.ps1` | *All processes* window |
| `install.ps1` | Registers or removes the background task |
| `seal.ps1` | Code-signs and locks the installation |
| `config.json` | Settings |
| `PC-Optimisation-Settings.md` | A manual checklist of Windows 11 optimisation settings, each with an Undo |

---

## ⚠️ Disclaimer

PCProtector watches your PC and alerts you. It is **not** a replacement for antivirus: keep Microsoft Defender (or your antivirus) turned on. Automatic actions are kept conservative and reversible, but review `config.json` before installing and use `-DryRun` to see what it would do. Use it at your own risk.

## 🤝 Contributing

Issues, ideas and pull requests are welcome. If you find a bug or a false alarm, please open an issue and **remove any personal details** (usernames, IP addresses, file paths) from the logs you paste.
