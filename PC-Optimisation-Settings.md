# Windows 11 PC Optimisation: Standard Settings

A checklist for keeping a Windows 11 PC fast, low on RAM use, and safe, built for machines that run heavy workloads (AI, rendering, video) alongside a browser. Every setting can be undone.

**How to read this list**
- **Level:** *Safe* means anyone can apply it. *Workstation* means it suits a desktop that stays on, and is not for laptops on battery. *Admin* means it needs an Administrator PowerShell.
- Every change has an **Undo** line.

---

## 1. Browser

Browsers are usually the biggest RAM user after your main workload, because every tab and extension runs as its own process.

### Microsoft Edge

| # | Setting | Where | Why | Level |
|---|---------|-------|-----|-------|
| B1 | **Sleeping tabs on, after 5 min** | `edge://settings/system` → *Save resources with sleeping tabs* → on, *Put inactive tabs to sleep* = 5 minutes | Idle tabs free their RAM and CPU, and reload when you click them | Safe |
| B2 | **Startup boost off** | `edge://settings/system` → *Startup boost* → off | Stops Edge preloading at logon and holding RAM while you aren't browsing | Safe |
| B3 | **Don't keep running after Edge is closed** | `edge://settings/system` → *Continue running background extensions and apps when Microsoft Edge is closed* → off | Edge fully exits when you close it | Safe |
| B4 | **Efficiency mode** | `edge://settings/system` → *Efficiency mode* → on (*Maximum savings*) | Lowers CPU and RAM used by background tabs | Safe |
| B5 | **Remove unused extensions** | `edge://extensions` | Each extension is a separate process that is always running | Safe |
| B6 | **Find heavy tabs** | Press **Shift+Esc** in Edge and sort by *Memory* | Video, dashboards, and web apps (YouTube, Gmail, chat apps) are usually the heaviest | Safe |

**Optional: enforce B1–B3 for every user (Admin).** Edge will then show *"Managed by your organization"*. That message only means these policies are set.

```powershell
$k = 'HKCU:\Software\Policies\Microsoft\Edge'
New-Item $k -Force | Out-Null
Set-ItemProperty $k SleepingTabsEnabled   1   -Type DWord
Set-ItemProperty $k SleepingTabsTimeout   300 -Type DWord   # seconds
Set-ItemProperty $k StartupBoostEnabled   0   -Type DWord
Set-ItemProperty $k BackgroundModeEnabled 0   -Type DWord
```
Undo: `Remove-ItemProperty $k SleepingTabsEnabled,SleepingTabsTimeout,StartupBoostEnabled,BackgroundModeEnabled`, then restart Edge.

### Google Chrome / Brave / other Chromium browsers

| # | Setting | Where | Level |
|---|---------|-------|-------|
| B7 | **Memory Saver on** | `chrome://settings/performance` → *Memory Saver* | Safe |
| B8 | **Background apps off** | `chrome://settings/system` → *Continue running background apps when Chrome is closed* → off | Safe |
| B9 | **Trim extensions and check heavy tabs** | `chrome://extensions`, then **Shift+Esc** | Safe |

> **Tip:** Use **one** main browser. Each extra Chromium browser (Edge plus Chrome plus Comet, and so on) holds its own 0.5–2 GB.

---

## 2. Startup apps

**Where:** Task Manager → *Startup apps*, or Settings → Apps → Startup. Disabling an app here **only stops it starting at logon**. The app still works when you open it yourself. Undo by setting it back to *Enabled*.

Common apps worth disabling at logon if you don't use them every day:

| App type | Examples | Why |
|----------|----------|-----|
| Voice changers and audio tools | Voicemod | Can hold 3–4 GB in the background through its embedded web UI |
| Browser auto-launch and updaters | `MicrosoftEdgeAutoLaunch_*`, Comet and its updater | Preload a whole browser at logon |
| Screen recorders | ScreenRec and similar | Stay resident in the tray |
| Headset and RGB software | JBL QuantumENGINE, iCUE, Armoury Crate | Only needed for EQ, surround, or lighting changes |
| Photo indexers and NAS helpers | Synology Image Assistant | Background CPU and disk work |
| Sync and companion apps | Microsoft Lists, "buddy" or assistant apps | Rarely needed from the moment you log on |

**Keep enabled:** security software, GPU drivers, audio drivers, cloud sync you rely on, and anything your main workload needs (for example Ollama or a local AI server).

---

## 3. Power and system

| # | Setting | How | Undo | Why | Level |
|---|---------|-----|------|-----|-------|
| S1 | **Power mode: Best performance** | Settings → System → Power → *Power mode* | Set back to *Balanced* | Keeps the CPU boosting for heavy tasks | Safe |
| S2 | **PCIe power saving (ASPM) off on AC power** | `powercfg /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0` then `powercfg /setactive SCHEME_CURRENT` | Same commands with `1` instead of `0` | Stops GPU and NVMe links dropping into low power between jobs, which avoids small stalls | Workstation |
| S3 | **Never sleep on AC power** | `powercfg /change standby-timeout-ac 0` | `powercfg /change standby-timeout-ac 30` | Sleep would stop overnight jobs (renders, downloads, training) | Workstation |
| S4 | **Hibernation off** | `powercfg /h off` | `powercfg /h on` | Frees `hiberfil.sys` (often 20–25 GB on C:) and disables Fast Startup, which avoids stale-driver problems | Admin, Workstation |
| S5 | **Delivery Optimization: LAN only** | Settings → Windows Update → Advanced options → Delivery Optimization → *Allow downloads from other PCs* → off (or local network only) | Turn it back on | Stops Windows uploading update files to unknown PCs over the internet | Safe (GUI) |
| S6 | **Exclude output folders from Windows Search** | Settings → Privacy & security → Searching Windows → *Excluded folders* → add your render, output, and temp folders | Remove them from the list | Stops the indexer working through thousands of new files | Safe |
| S7 | **Restart weekly** | Restart at a quiet time, between jobs | — | Long uptime fragments driver and kernel memory; one reboot clears it | Safe |

Policy version of S5 (Admin):
```powershell
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
New-Item $k -Force | Out-Null; Set-ItemProperty $k DODownloadMode 1 -Type DWord   # 1 = LAN only
```
Undo: `Remove-ItemProperty $k DODownloadMode`.

---

## 4. Disk cleanup (safe to delete)

Turn on **Storage Sense** (Settings → System → Storage) or clean these folders by hand. Only delete files older than 24 hours.

| Location | What it is |
|----------|-----------|
| `%TEMP%` and `C:\Windows\Temp` | App and installer temp files |
| `%LOCALAPPDATA%\CrashDumps` | Crash dumps |
| `%LOCALAPPDATA%\Microsoft\Windows\INetCache` | Legacy web cache |
| `%LOCALAPPDATA%\Microsoft\Windows\WER` | Error reports |
| Browser **Cache / Code Cache / GPUCache** folders | Browser image and script cache. Never delete the *profile* folder, which holds logins and bookmarks |
| Firefox `cache2` | Firefox cache |

**Never delete** project folders, model folders, or AI tool output and temp folders while jobs are running.

---

## 5. Recommended alert thresholds

Use these thresholds if you run a monitor script or just check Task Manager.

| What | Warn | Act / critical |
|------|------|----------------|
| Available RAM | below 12 % | below 8 % → trim background apps; below 4 % → critical |
| Committed memory (Task Manager → Memory → *Committed*) | above 88 % of the limit | sustained → add RAM or close apps |
| A single background app | above 2 GB private memory | — |
| Browser total | above 4 GB | above 8 GB |
| Total CPU | above 85 % sustained | a single non-essential app above 15 % → lower its priority |
| "Not responding" window | — | about 3 minutes → end task (never system processes) |
| Disk free | below 15 GB or 10 % | — |
| Network | above 15 MB/s total from unknown apps | a single app above 40 MB/s |

---

## 6. Security checks

| Check | Healthy state |
|-------|---------------|
| Microsoft Defender | Real-time protection **on**, signatures up to date |
| Windows Firewall | **On** for Domain, Private, and Public |
| Remote Desktop (port 3389) | **Off** unless you need it |
| Remote-access tools (AnyDesk, TeamViewer, RustDesk, VNC, ngrok, cloudflared, and similar) | Only running if **you** started them |
| Inbound connections on 22, 135, 139, 445, 3389, 5900, 5985/5986 | None from unknown addresses |
| File shares (SMB) | No unexpected open sessions (`Get-SmbSession`, Admin) |
| Failed logons (Event Viewer → Security → event 4625) | Fewer than 5 in a short period |

---

## 7. Hardware: when to add RAM

Open Task Manager → Performance → Memory. If **Committed** is regularly close to or above your physical RAM, the PC is swapping to disk, and settings alone won't fix it.

- Check what your motherboard supports before buying. **DDR4 and DDR5 are not interchangeable.**
- Buy matched kits from the board's QVL list. Four sticks often run slower than two (for example DDR5-6000 → around 5200). Two larger sticks keep full speed.
- After the upgrade, enable the memory profile (XMP/EXPO) in the BIOS, then let the first boot finish memory training. It can take a few minutes.

---

*Undo any change with the line given next to it. Admin items need PowerShell opened with* **Run as administrator**.
