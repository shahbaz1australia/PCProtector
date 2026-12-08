#Requires -Version 5.1
<#
.SYNOPSIS
    PCKeeper - lightweight PC watchdog that keeps Production House Runner fed.

.DESCRIPTION
    Runs as a hidden background loop (one check every 60 s, below-normal priority).
      * Talks to producthouserunner: reads state\status.json, CLAIM.json, drain.json and
        config\schedule.json, and queries every ComfyUI server's /queue. Everything in the
        runner's process tree is PROTECTED - never killed, trimmed or deprioritised, and
        boosted to AboveNormal priority.
      * Frees RAM held by IDLE ComfyUI servers (POST /free) when memory runs low. A server
        with a job running or queued is never touched.
      * Kills windows that stay "Not Responding" for 3 checks (unless protected).
      * Alerts on background programs using lots of RAM / disk / network, heavy browsers,
        low disk, remote access to this PC (RDP/SMB/inbound connections, remote-control
        tools, failed logons, Defender/firewall off).
      * Daily cleanup of temp files and browser caches (never cookies, history or passwords).
      * Publishes everything to bridge\pckeeper.json (read by dashboard.ps1 and available
        to the runner), and accepts commands from bridge\commands\*.json.

.PARAMETER Once      Run one cycle, print the log, exit.
.PARAMETER DryRun    Log what would be done but change nothing (no kill/free/trim/clean).
.PARAMETER CleanNow  Run the disk cleanup now, then exit.
.PARAMETER Status    Print the current bridge summary and the last alerts.
#>
[CmdletBinding()]
param([switch]$Once, [switch]$DryRun, [switch]$CleanNow, [switch]$Status)

$ErrorActionPreference = 'Continue'
$Root       = $PSScriptRoot
$LogDir     = Join-Path $Root 'logs'
$BridgeDir  = Join-Path $Root 'bridge'
$CmdDir     = Join-Path $BridgeDir 'commands'
$ToRunnerDir   = Join-Path $BridgeDir 'to_runner'
$FromRunnerDir = Join-Path $BridgeDir 'from_runner'
foreach ($d in $LogDir, $BridgeDir, $CmdDir, $ToRunnerDir, $FromRunnerDir) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d | Out-Null } }
$LogFile    = Join-Path $LogDir 'pckeeper.log'
$AlertFile  = Join-Path $LogDir 'alerts.log'
$BridgeFile = Join-Path $BridgeDir 'pckeeper.json'
$StateFile  = Join-Path $LogDir 'state.json'
$Interactive = [bool]($Once -or $DryRun -or $CleanNow)

if ($Status) {
    if (Test-Path $BridgeFile) {
        $b = Get-Content $BridgeFile -Raw | ConvertFrom-Json
        "Updated  : $($b.updated)   health: $($b.health)"
        "RAM      : $($b.ram.available_gb) GB free of $($b.ram.total_gb) GB ($($b.ram.available_pct)%), commit $($b.ram.commit_pct)%"
        "Runner   : $($b.runner.today) - $($b.runner.state) / $($b.runner.severity)"
        foreach ($c in $b.comfy) { "ComfyUI  : :$($c.port) running=$($c.running) pending=$($c.pending) idle=$($c.idle_min)m RAM=$($c.private_gb) GB" }
        ''; 'Advice:'; foreach ($a in $b.advice) { "  [$($a.level)] $($a.message)" }
    } else { 'No bridge file yet - is PCKeeper running?' }
    ''; 'Last 15 alerts:'
    if (Test-Path $AlertFile) { Get-Content $AlertFile -Tail 15 }
    return
}

# --------------------------------------------------------------------------- native helpers
if (-not ('PKNative' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PKNative {
    [StructLayout(LayoutKind.Sequential)]
    public class MEMSTAT {
        public uint dwLength; public uint dwMemoryLoad;
        public ulong ullTotalPhys; public ulong ullAvailPhys; public ulong ullTotalPageFile; public ulong ullAvailPageFile;
        public ulong ullTotalVirtual; public ulong ullAvailVirtual; public ulong ullAvailExtendedVirtual;
        public MEMSTAT() { dwLength = (uint)Marshal.SizeOf(typeof(MEMSTAT)); }
    }
    [StructLayout(LayoutKind.Sequential)]
    struct IO_COUNTERS { public ulong ro, wo, oo, rb, wb, ob; }
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GlobalMemoryStatusEx([In, Out] MEMSTAT m);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool GetProcessIoCounters(IntPtr h, out IO_COUNTERS c);
    [DllImport("psapi.dll")] static extern bool EmptyWorkingSet(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    public static MEMSTAT Mem() { MEMSTAT m = new MEMSTAT(); GlobalMemoryStatusEx(m); return m; }
    public static long Io(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return -1;
        IO_COUNTERS c; bool ok = GetProcessIoCounters(h, out c); CloseHandle(h);
        return ok ? (long)(c.rb + c.wb + c.ob) : -1;
    }
    public static bool Trim(int pid) {
        IntPtr h = OpenProcess(0x1100, false, pid); if (h == IntPtr.Zero) return false;
        bool ok = EmptyWorkingSet(h); CloseHandle(h); return ok;
    }
    public static int ForegroundPid() { uint p; GetWindowThreadProcessId(GetForegroundWindow(), out p); return (int)p; }
}
'@
}

# --------------------------------------------------------------------------- logging / alerts
function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Msg
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 5MB) { Move-Item $LogFile "$LogFile.1" -Force }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch {}
    if ($Interactive) { Write-Host $line }
}

$script:AlertLast    = @{}
$script:ToastQueue   = New-Object System.Collections.ArrayList
$script:RecentAlerts = New-Object System.Collections.ArrayList
$script:RecentActs   = New-Object System.Collections.ArrayList
$script:CriticalThisCycle = $false

function Add-Recent($list, $item, [int]$max = 20) { [void]$list.Insert(0, $item); while ($list.Count -gt $max) { $list.RemoveAt($list.Count - 1) } }

function Send-Alert {
    param([string]$Key, [string]$Title, [string]$Msg, [string]$Level = 'WARN', [int]$CooldownMin = -1)
    if ($CooldownMin -lt 0) { $CooldownMin = [int]$Cfg.alert_cooldown_minutes }
    $now = Get-Date
    if ($script:AlertLast.ContainsKey($Key) -and ($now - $script:AlertLast[$Key]).TotalMinutes -lt $CooldownMin) { return }
    $script:AlertLast[$Key] = $now
    $script:State.alert_last = @{}; foreach ($k in $script:AlertLast.Keys) { $script:State.alert_last[$k] = $script:AlertLast[$k].ToString('o') }; Save-State
    Write-Log "$Title :: $Msg" $Level
    try { Add-Content -Path $AlertFile -Value ('{0} [{1}] {2} :: {3}' -f $now.ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Title, $Msg) -Encoding UTF8 } catch {}
    Add-Recent $script:RecentAlerts ([ordered]@{ time = $now.ToString('HH:mm:ss'); level = $Level; title = $Title; msg = $Msg })
    [void]$script:ToastQueue.Add(@($Title, $Msg, $Level))
    if ($Level -eq 'CRITICAL') { $script:CriticalThisCycle = $true }
}

function Write-Action([string]$Text) {
    Write-Log "ACTION: $Text" 'ACT'
    Add-Recent $script:RecentActs ([ordered]@{ time = (Get-Date).ToString('HH:mm:ss'); text = $Text })
}

$script:ToastOK = $false
try {
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $script:ToastOK = $true
} catch {}
$ToastAppId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'

function Show-Toast([string]$Title, [string]$Msg, [string]$Level) {
    if (-not $script:ToastOK -or -not $Cfg.toast_enabled -or $DryRun) { return }
    if ($Msg.Length -gt 240) { $Msg = $Msg.Substring(0, 237) + '...' }
    $t = [Security.SecurityElement]::Escape("PCKeeper $Level - $Title"); $m = [Security.SecurityElement]::Escape($Msg)
    if ($Level -eq 'CRITICAL') {
        $xml = "<toast scenario=`"reminder`"><visual><binding template=`"ToastGeneric`"><text>$t</text><text>$m</text></binding></visual><actions><action content=`"Dismiss`" arguments=`"dismiss`" activationType=`"system`"/></actions></toast>"
    } else {
        $xml = "<toast><visual><binding template=`"ToastGeneric`"><text>$t</text><text>$m</text></binding></visual></toast>"
    }
    try {
        $doc = New-Object Windows.Data.Xml.Dom.XmlDocument; $doc.LoadXml($xml)
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($ToastAppId).Show([Windows.UI.Notifications.ToastNotification]::new($doc))
    } catch { Write-Log "toast failed: $($_.Exception.Message)" 'WARN' }
}

function Publish-Toasts {
    $q = @($script:ToastQueue | Sort-Object { if ($_[2] -eq 'CRITICAL') { 0 } elseif ($_[2] -eq 'WARN') { 1 } else { 2 } })
    $script:ToastQueue.Clear()
    $shown = 0
    foreach ($a in $q) { if ($shown -ge 3) { break }; Show-Toast $a[0] $a[1] $a[2]; $shown++ }
    if ($q.Count -gt 3) { Show-Toast 'More alerts' "$($q.Count - 3) more - open the PCKeeper dashboard or logs\alerts.log" 'INFO' }
}

# --------------------------------------------------------------------------- config + runner knowledge
function Get-JsonStrings($o) {
    if ($null -eq $o) { return }
    if ($o -is [string]) { $o; return }
    if ($o -is [System.Collections.IEnumerable] -and -not ($o -is [string])) { foreach ($i in $o) { Get-JsonStrings $i }; return }
    if ($o -is [psobject]) { foreach ($p in $o.PSObject.Properties) { if ($p.Name -notlike '_*') { Get-JsonStrings $p.Value } } }
}
function Get-JsonPorts($o) {
    if ($null -eq $o -or $o -is [string]) { return }
    if ($o -is [System.Collections.IEnumerable]) { foreach ($i in $o) { Get-JsonPorts $i }; return }
    if ($o -is [psobject]) { foreach ($p in $o.PSObject.Properties) { if ($p.Name -eq 'port' -and $p.Value -is [int]) { [int]$p.Value } else { Get-JsonPorts $p.Value } } }
}

function Import-Config {
    $script:Cfg = Get-Content (Join-Path $Root 'config.json') -Raw | ConvertFrom-Json
    $pats = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Cfg.runner.extra_protect) { $pats.Add([string]$p) }
    $ports = New-Object System.Collections.Generic.List[int]
    $sched = Join-Path $Cfg.runner.root 'config\schedule.json'
    try {
        $s = Get-Content $sched -Raw | ConvertFrom-Json
        foreach ($str in (@(Get-JsonStrings $s.programs) + @(Get-JsonStrings $s.comfy) + @(Get-JsonStrings $s.ollama))) {
            $x = [Environment]::ExpandEnvironmentVariables($str)
            if ($x -match '^[A-Za-z]:\\' -and $x.Length -ge 8) {
                if ($x -match '\.(py|exe|ps1|bat|yaml|yml|json|log)$') { $x = Split-Path $x -Parent }
                if ($x.Length -ge 8 -and -not $pats.Contains($x)) { $pats.Add($x) }
            }
        }
        foreach ($pt in (Get-JsonPorts $s.programs)) { if (-not $ports.Contains($pt)) { $ports.Add($pt) } }
        $script:ScheduleOK = $true
    } catch { $script:ScheduleOK = $false; Write-Log "cannot read runner schedule ${sched}: $($_.Exception.Message)" 'WARN' }
    $script:ProtectPatterns = $pats
    $script:SchedulePorts   = $ports
    $script:NeverKill = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $Cfg.never_kill) { [void]$script:NeverKill.Add($n) }
    $script:Interpreters = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in 'python', 'pythonw', 'py', 'powershell', 'pwsh', 'cmd', 'node', 'uv', 'conhost', 'wscript', 'cscript') { [void]$script:Interpreters.Add($n) }
    $script:BrowserNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $Cfg.browser.names) { [void]$script:BrowserNames.Add($n) }
}

# --------------------------------------------------------------------------- state
$script:State = @{ last_daily_cleanup = ''; last_low_cleanup = '' }
if (Test-Path $StateFile) { try { $j = Get-Content $StateFile -Raw | ConvertFrom-Json; foreach ($p in $j.PSObject.Properties) { $script:State[$p.Name] = $p.Value } } catch {} }
function Save-State { try { $script:State | ConvertTo-Json -Depth 4 | Set-Content $StateFile -Encoding UTF8 } catch {} }
if ($script:State.alert_last) { foreach ($p in $script:State.alert_last.PSObject.Properties) { try { $script:AlertLast[$p.Name] = [datetime]$p.Value } catch {} } }

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:Cores = [Environment]::ProcessorCount
$script:PrevCpu = @{}; $script:PrevIo = @{}; $script:HungCount = @{}; $script:IoHot = @{}
$script:SeenPids = $null; $script:ListenBaseline = $null
$script:ComfyIdleSince = @{}; $script:ComfyLastFree = @{}
$script:RunnerReplies = New-Object System.Collections.ArrayList; $script:RunnerReport = $null; $script:LastComfy = @(); $script:LastAvailPct = 100
$script:LastCycle = $null; $script:PrevNet = $null
$script:LastTrim = [datetime]::MinValue; $script:LastEventCheck = (Get-Date).AddMinutes(-5)
$script:Cycle = 0
$script:Slow = [ordered]@{}
$script:OwnIPs = @()

# --------------------------------------------------------------------------- runner bridge
function Read-JsonFile($path) { try { if (Test-Path $path) { return (Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json) } } catch {}; return $null }

function Get-RunnerInfo {
    $st = Join-Path $Cfg.runner.root 'state'
    $s = Read-JsonFile (Join-Path $st 'status.json')
    $claim = Read-JsonFile (Join-Path $st 'CLAIM.json')
    $drain = Read-JsonFile (Join-Path $st 'drain.json')
    $r = [ordered]@{ reachable = [bool]$s; status_age_min = $null; severity = $null; state = $null; today = $null; today_pid = $null
                     current = $null; incident = $null; claim_owner = $null; draining = $false; stale = $false; comfy = @() }
    if ($s) {
        $age = ((Get-Date) - [datetime]$s.updated).TotalMinutes
        $r.status_age_min = [math]::Round($age, 1); $r.severity = $s.severity; $r.state = $s.state
        if ($s.today) { $r.today = $s.today.label; $r.today_pid = $s.today.pid }
        $r.current = $s.detail; $r.incident = $s.incident; $r.comfy = @($s.comfy)
        $r.stale = $age -gt [double]$Cfg.runner.status_stale_minutes
    }
    if ($claim) { $r.claim_owner = $claim.owner }
    if ($drain -and $drain.mode) { $r.draining = $true }
    return $r
}

function Get-ComfyPorts($runner) {
    $ports = New-Object System.Collections.Generic.List[int]
    foreach ($c in $runner.comfy) { if ($c.port -and -not $ports.Contains([int]$c.port)) { $ports.Add([int]$c.port) } }
    foreach ($p in $script:SchedulePorts) { if (-not $ports.Contains($p)) { $ports.Add($p) } }
    return $ports
}

function Invoke-ComfyCheck($runner, $info, $availPct) {
    $out = @()
    foreach ($port in (Get-ComfyPorts $runner)) {
        $row = [ordered]@{ port = $port; up = $false; running = 0; pending = 0; idle_min = 0; private_gb = 0; ws_gb = 0; pids = @(); device = $null; last_request = $null }
        $dev = $runner.comfy | Where-Object { $_.port -eq $port } | Select-Object -First 1
        if ($dev) { $row.device = ($dev.device -replace '^cuda:\d+\s+', '' -replace '\s*:\s*cudaMallocAsync', '') }
        $procs = @($info | Where-Object { $_.Cmd -match "--port\s+$port(\s|$)" })
        $row.pids = @($procs | ForEach-Object { $_.Id })
        $row.private_gb = [math]::Round((($procs | Measure-Object Private -Sum).Sum) / 1GB, 1)
        $row.ws_gb = [math]::Round((($procs | Measure-Object WS -Sum).Sum) / 1GB, 1)
        try {
            $q = Invoke-RestMethod -Uri "http://127.0.0.1:$port/queue" -TimeoutSec 3
            $row.up = $true; $row.running = @($q.queue_running).Count; $row.pending = @($q.queue_pending).Count
        } catch { $row.up = $false }
        if ($row.up -and $row.running -eq 0 -and $row.pending -eq 0) {
            if (-not $script:ComfyIdleSince.ContainsKey($port)) { $script:ComfyIdleSince[$port] = Get-Date }
            $row.idle_min = [math]::Round(((Get-Date) - $script:ComfyIdleSince[$port]).TotalMinutes, 0)
        } else { $script:ComfyIdleSince.Remove($port) }
        if ($script:ComfyLastFree.ContainsKey($port)) { $row.last_request = $script:ComfyLastFree[$port].ToString('HH:mm') }

        $cf = $Cfg.comfy_free
        $cool = (-not $script:ComfyLastFree.ContainsKey($port)) -or (((Get-Date) - $script:ComfyLastFree[$port]).TotalMinutes -ge [double]$cf.cooldown_minutes)
        if ($cf.enabled -and $row.up -and $row.idle_min -ge [double]$cf.idle_minutes -and $row.private_gb -ge [double]$cf.min_private_gb -and $cool -and
            $availPct -lt [double]$cf.free_when_available_below_percent) {
            $script:LastComfy = @($out + $row); $script:LastAvailPct = $availPct
            Invoke-ComfyFree $port "RAM low ($availPct% free) and :$port idle $($row.idle_min) min holding $($row.private_gb) GB" | Out-Null
            $row.last_request = (Get-Date).ToString('HH:mm')
        }
        $out += $row
    }
    return ,$out
}

# PCKeeper never acts on the runner's ComfyUI servers itself. It posts a request into
# bridge\to_runner\ and producthouserunner (lib\PCKeeperInbox.ps1, run every tick)
# decides, acts or declines, and answers in bridge\from_runner\.
function Request-Runner {
    param([string]$Type, [hashtable]$Data = @{}, [string]$Reason = '')
    foreach ($f in (Get-ChildItem -LiteralPath $ToRunnerDir -Filter *.json -File -ErrorAction SilentlyContinue)) {
        $o = Read-JsonFile $f.FullName
        if ($o -and $o.type -eq $Type -and ([string]$o.port) -eq ([string]$Data['port'])) { return $false }   # already queued
    }
    $id = '{0}-{1}-{2}' -f (Get-Date -Format 'yyyyMMddHHmmss'), $Type, ([guid]::NewGuid().ToString('N').Substring(0, 6))
    $req = [ordered]@{ id = $id; type = $Type; from = 'pckeeper'; created = (Get-Date).ToString('o'); expires = (Get-Date).AddMinutes(60).ToString('o'); reason = $Reason }
    foreach ($k in $Data.Keys) { $req[$k] = $Data[$k] }
    if ($DryRun) { Write-Log "DRYRUN would queue runner request $Type $($req | ConvertTo-Json -Compress)"; return $true }
    $tmp = Join-Path $ToRunnerDir "$id.tmp"
    $req | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination (Join-Path $ToRunnerDir "$id.json") -Force
    if ($Type -ne 'report') { Write-Action "Asked runner: $Type $($Data['port']) - $Reason" }
    return $true
}

function Invoke-ComfyFree([int]$Port, [string]$Why) {
    $script:ComfyLastFree[$Port] = Get-Date
    $c = $script:LastComfy | Where-Object { $_.port -eq $Port } | Select-Object -First 1
    $ev = @{ port = $Port }
    if ($c) { $ev.idle_min = $c.idle_min; $ev.private_gb = $c.private_gb }
    $ev.available_pct = $script:LastAvailPct
    return (Request-Runner 'free_comfy' $ev $Why)
}

function Read-RunnerReplies {
    foreach ($f in (Get-ChildItem -LiteralPath $FromRunnerDir -Filter *.json -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)) {
        $r = Read-JsonFile $f.FullName
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        if (-not $r) { continue }
        if ($r.type -eq 'report') { $script:RunnerReport = $r; continue }
        $txt = "Runner $($r.status) $($r.type) :$($r.port) - $($r.note)"
        Add-Recent $script:RunnerReplies ([ordered]@{ time = (Get-Date).ToString('HH:mm:ss'); id = $r.id; type = $r.type; port = $r.port; status = $r.status; note = $r.note; freed_gb = $r.freed_gb }) 15
        Write-Action $txt
        if ($r.status -eq 'done' -and $r.freed_gb) { Send-Alert "reply-$($r.id)" 'Runner freed memory' "ComfyUI :$($r.port) released $($r.freed_gb) GB. $($r.note)" 'INFO' 1 }
    }
    # Requests nobody answered: the runner ticks every 15 min, so 40 min means it is not listening.
    foreach ($f in (Get-ChildItem -LiteralPath $ToRunnerDir -Filter *.json -File -ErrorAction SilentlyContinue)) {
        if (((Get-Date) - $f.LastWriteTime).TotalMinutes -gt 40) {
            Send-Alert 'runner-deaf' 'Runner is not answering PCKeeper' "Request $($f.BaseName) has waited 40+ min. Is the ProductionHouse-Tick task running, with lib\PCKeeperInbox.ps1 hooked in?" 'WARN' 120
            if (((Get-Date) - $f.LastWriteTime).TotalMinutes -gt 120) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Get-QueueView {
    $pend = @(Get-ChildItem -LiteralPath $ToRunnerDir -Filter *.json -File -ErrorAction SilentlyContinue | ForEach-Object {
        $o = Read-JsonFile $_.FullName; if ($o) { [ordered]@{ id = $o.id; type = $o.type; port = $o.port; age_min = [math]::Round(((Get-Date) - $_.LastWriteTime).TotalMinutes, 0); reason = $o.reason } } })
    return [ordered]@{ pending = $pend; replies = @($script:RunnerReplies); runner_report = $script:RunnerReport }
}

# --------------------------------------------------------------------------- process snapshot
function Get-ProcessInfo {
    $cim = Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath, CreationDate
    $kids = @{}; $byPid = @{}
    foreach ($c in $cim) {
        $id = [int]$c.ProcessId; $pp = [int]$c.ParentProcessId; $byPid[$id] = $c
        if (-not $kids.ContainsKey($pp)) { $kids[$pp] = New-Object System.Collections.Generic.List[int] }
        $kids[$pp].Add($id)
    }
    $prot = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    foreach ($c in $cim) {
        # Executables inside a runner path are protected; for interpreters (python, powershell...)
        # the command line counts too. Editors that merely OPEN a repo file (Notepad, Paint) do not.
        $hay = [string]$c.ExecutablePath
        if ($script:Interpreters.Contains([IO.Path]::GetFileNameWithoutExtension([string]$c.Name))) { $hay = "$hay $($c.CommandLine)" }
        foreach ($pat in $script:ProtectPatterns) {
            if ($hay.IndexOf($pat, [StringComparison]::OrdinalIgnoreCase) -ge 0) { if ($prot.Add([int]$c.ProcessId)) { $queue.Enqueue([int]$c.ProcessId) }; break }
        }
    }
    while ($queue.Count -gt 0) {
        $p = $queue.Dequeue()
        if ($p -ne 0 -and $kids.ContainsKey($p)) { foreach ($k in $kids[$p]) { if ($k -ne $p -and $prot.Add($k)) { $queue.Enqueue($k) } } }
    }

    $now = Get-Date
    $elapsed = 60.0; if ($script:LastCycle) { $elapsed = [math]::Max(1.0, ($now - $script:LastCycle).TotalSeconds) }
    $newCpu = @{}; $newIo = @{}; $list = New-Object System.Collections.Generic.List[object]; $cpuSum = 0.0
    foreach ($p in (Get-Process)) {
        $id = $p.Id; if ($id -eq 0) { continue }
        $cpuPct = 0.0; $ioRate = 0.0
        try { $t = $p.TotalProcessorTime.TotalSeconds; $newCpu[$id] = $t
              if ($script:PrevCpu.ContainsKey($id)) { $d = $t - $script:PrevCpu[$id]; if ($d -gt 0) { $cpuPct = $d / ($elapsed * $script:Cores) * 100; $cpuSum += $cpuPct } } } catch {}
        $io = [PKNative]::Io($id)
        if ($io -ge 0) { $newIo[$id] = $io; if ($script:PrevIo.ContainsKey($id)) { $d = $io - $script:PrevIo[$id]; if ($d -gt 0) { $ioRate = $d / $elapsed / 1MB } } }
        $c = $byPid[$id]
        $list.Add([pscustomobject]@{
            Id = $id; Name = $p.ProcessName; WS = $p.WorkingSet64; Private = $p.PrivateMemorySize64
            HasWindow = ($p.MainWindowHandle -ne [IntPtr]::Zero); Protected = $prot.Contains($id)
            NeverKill = $script:NeverKill.Contains($p.ProcessName); Browser = $script:BrowserNames.Contains($p.ProcessName)
            Cpu = [math]::Round($cpuPct, 1); IoMBs = [math]::Round($ioRate, 1)
            Path = $(if ($c) { $c.ExecutablePath } else { $null }); Cmd = $(if ($c) { [string]$c.CommandLine } else { '' })
            Ppid = $(if ($c) { [int]$c.ParentProcessId } else { 0 }); Created = $(if ($c) { $c.CreationDate } else { $null })
            Proc = $p
        })
    }
    $script:PrevCpu = $newCpu; $script:PrevIo = $newIo; $script:LastCycle = $now
    $script:TotalCpu = [math]::Min(100, [math]::Round($cpuSum, 0)); $script:Elapsed = $elapsed
    return $list
}

# --------------------------------------------------------------------------- checks
function Set-ProtectedPriority($info) {
    $target = [System.Diagnostics.ProcessPriorityClass]$Cfg.protect_priority
    foreach ($i in $info) {
        if (-not $i.Protected) { continue }
        try {
            $pc = $i.Proc.PriorityClass
            $rank = @{ Idle = 0; BelowNormal = 1; Normal = 2; AboveNormal = 3; High = 4; RealTime = 5 }
            if ($null -ne $pc -and $rank.ContainsKey([string]$pc) -and $rank[[string]$pc] -lt $rank[[string]$target]) {
                if (-not $DryRun) { $i.Proc.PriorityClass = $target }
                Write-Action "Priority $pc -> $target for runner process $($i.Name) ($($i.Id))"
            }
        } catch {}
    }
}

function Invoke-HungCheck($info) {
    $alive = @{}
    foreach ($i in $info) {
        if (-not $i.HasWindow) { continue }
        $p = $i.Proc
        $responding = $true; try { $responding = $p.Responding } catch {}
        if ($responding) { continue }
        # Suspended UWP apps report "not responding" - skip them.
        $susp = $true; try { foreach ($t in $p.Threads) { if ($t.ThreadState -ne 'Wait' -or $t.WaitReason -ne 'Suspended') { $susp = $false; break } } } catch { $susp = $false }
        if ($susp) { continue }
        $key = "$($i.Id)|$($i.Name)"; $alive[$key] = $true
        $n = 1; if ($script:HungCount.ContainsKey($key)) { $n = $script:HungCount[$key] + 1 }; $script:HungCount[$key] = $n
        $mins = [math]::Round($n * $script:Elapsed / 60, 0)
        if ($i.Protected -or $i.NeverKill) {
            Send-Alert "hung-prot-$key" 'Protected app not responding' "$($i.Name) (PID $($i.Id)) has not responded for ~$mins min. Not killed (protected)." 'WARN'
        } elseif ($n -ge [int]$Cfg.hung.cycles_before_kill) {
            if ($Cfg.hung.auto_kill) {
                if (-not $DryRun) { try { Stop-Process -Id $i.Id -Force -ErrorAction Stop } catch { Write-Log "kill $key failed: $($_.Exception.Message)" 'WARN'; continue } }
                Write-Action "Killed hung $($i.Name) (PID $($i.Id)) - not responding ~$mins min"
                Send-Alert "hung-kill-$key" 'Killed frozen program' "$($i.Name) was not responding for ~$mins min and was closed." 'WARN'
                $script:HungCount.Remove($key)
            } else {
                Send-Alert "hung-$key" 'Program frozen' "$($i.Name) (PID $($i.Id)) not responding ~$mins min." 'WARN'
            }
        }
    }
    foreach ($k in @($script:HungCount.Keys)) { if (-not $alive.ContainsKey($k)) { $script:HungCount.Remove($k) } }
}

function Invoke-CpuCheck($info) {
    if ($script:TotalCpu -lt [double]$Cfg.cpu.high_total_percent) { return }
    $fg = 0; try { $fg = [PKNative]::ForegroundPid() } catch {}
    foreach ($i in ($info | Where-Object { -not $_.Protected -and -not $_.NeverKill -and $_.Id -ne $fg -and $_.Id -ne $PID -and $_.Cpu -ge [double]$Cfg.cpu.hog_percent_of_machine })) {
        $pc = $null; try { $pc = $i.Proc.PriorityClass } catch {}
        if ($Cfg.cpu.auto_deprioritize -and ($pc -eq 'Normal' -or $pc -eq 'AboveNormal' -or $pc -eq 'High')) {
            if (-not $DryRun) { try { $i.Proc.PriorityClass = 'BelowNormal' } catch { continue } }
            Write-Action "Lowered priority of CPU hog $($i.Name) (PID $($i.Id), $($i.Cpu)% CPU) so the runner gets the CPU"
        }
        Send-Alert "cpu-$($i.Name)" 'High CPU program' "$($i.Name) is using $($i.Cpu)% of the CPU (total $($script:TotalCpu)%). Priority lowered." 'WARN'
    }
}

function Get-MemoryInfo {
    $m = [PKNative]::Mem()
    $r = [ordered]@{
        total_gb = [math]::Round($m.ullTotalPhys / 1GB, 1); available_gb = [math]::Round($m.ullAvailPhys / 1GB, 1)
        available_pct = [math]::Round($m.ullAvailPhys / $m.ullTotalPhys * 100, 1)
        commit_used_gb = [math]::Round(($m.ullTotalPageFile - $m.ullAvailPageFile) / 1GB, 1); commit_limit_gb = [math]::Round($m.ullTotalPageFile / 1GB, 1)
        commit_pct = [math]::Round(($m.ullTotalPageFile - $m.ullAvailPageFile) / $m.ullTotalPageFile * 100, 1)
        kernel_pools_gb = $null; standby_gb = $null; modified_gb = $null
    }
    try {
        $k = Get-CimInstance Win32_PerfRawData_PerfOS_Memory -Property PoolNonpagedBytes, PoolPagedBytes, StandbyCacheCoreBytes, StandbyCacheNormalPriorityBytes, StandbyCacheReserveBytes, ModifiedPageListBytes
        $r.kernel_pools_gb = [math]::Round(($k.PoolNonpagedBytes + $k.PoolPagedBytes) / 1GB, 1)
        $r.standby_gb = [math]::Round(($k.StandbyCacheCoreBytes + $k.StandbyCacheNormalPriorityBytes + $k.StandbyCacheReserveBytes) / 1GB, 1)
        $r.modified_gb = [math]::Round($k.ModifiedPageListBytes / 1GB, 1)
    } catch {}
    return $r
}

function Invoke-MemoryCheck($info, $mem) {
    $mc = $Cfg.memory
    $others = @($info | Where-Object { -not $_.Protected -and $_.Id -ne $PID } | Sort-Object Private -Descending)
    $top = ($others | Select-Object -First 4 | ForEach-Object { '{0} {1:N1}GB' -f $_.Name, ($_.Private / 1GB) }) -join ', '

    if ($mem.available_pct -lt [double]$mc.warn_available_percent) {
        $lvl = 'WARN'; if ($mem.available_pct -lt [double]$mc.critical_available_percent) { $lvl = 'CRITICAL' }
        Send-Alert 'ram-low' 'RAM running out' "Only $($mem.available_gb) GB free ($($mem.available_pct)%). Biggest non-runner users: $top" $lvl 60
    }
    if ($mem.commit_pct -ge [double]$mc.commit_warn_percent) {
        Send-Alert 'commit-high' 'Memory commit near limit' "Committed $($mem.commit_used_gb) of $($mem.commit_limit_gb) GB ($($mem.commit_pct)%). New allocations (ComfyUI model loads) may fail." 'CRITICAL' 15
    }
    # Trim working sets of non-runner programs (pages go to standby/pagefile, runner keeps its RAM).
    if ($mem.available_pct -lt [double]$mc.trim_available_percent -and ((Get-Date) - $script:LastTrim).TotalMinutes -ge 5) {
        $script:LastTrim = Get-Date; $n = 0; $freed = 0; $fg = 0; try { $fg = [PKNative]::ForegroundPid() } catch {}
        foreach ($i in ($others | Where-Object { -not $_.NeverKill -and $_.Id -ne $fg -and $_.WS -gt 300MB })) {
            if ($DryRun -or [PKNative]::Trim($i.Id)) { $n++; $freed += $i.WS }
        }
        if ($n) { Write-Action ("Trimmed working set of {0} non-runner programs (~{1:N1} GB pushed out of RAM)" -f $n, ($freed / 1GB)) }
    }
    if ($mem.available_pct -lt [double]$mc.critical_available_percent -and @($mc.kill_on_ram_critical).Count -gt 0) {
        foreach ($i in ($others | Where-Object { $mc.kill_on_ram_critical -contains $_.Name })) {
            if (-not $DryRun) { try { Stop-Process -Id $i.Id -Force } catch {} }
            Write-Action "RAM critical: closed $($i.Name) (PID $($i.Id), $([math]::Round($i.Private/1GB,1)) GB)"
        }
    }
    # Background programs (no window) quietly holding a lot of memory.
    foreach ($i in ($others | Where-Object { -not $_.HasWindow -and -not $_.NeverKill -and -not $_.Browser -and $_.Private -gt ([double]$mc.background_hog_mb * 1MB) })) {
        Send-Alert "bg-mem-$($i.Name)" 'Background program using lots of RAM' ("{0} (PID {1}) runs in the background with {2:N1} GB committed. Path: {3}" -f $i.Name, $i.Id, ($i.Private / 1GB), $i.Path) 'WARN' 120
    }
}

function Get-BrowserInfo($info) {
    $rows = @()
    foreach ($g in ($info | Where-Object { $_.Browser } | Group-Object Name)) {
        $ws = ($g.Group | Measure-Object WS -Sum).Sum / 1GB
        $lvl = 'ok'; if ($ws -ge [double]$Cfg.browser.critical_gb) { $lvl = 'critical' } elseif ($ws -ge [double]$Cfg.browser.warn_gb) { $lvl = 'warn' }
        $rows += [ordered]@{ name = $g.Name; processes = $g.Count; ram_gb = [math]::Round($ws, 1); level = $lvl }
        if ($lvl -ne 'ok') {
            $L = 'WARN'; if ($lvl -eq 'critical') { $L = 'CRITICAL' }
            Send-Alert "browser-$($g.Name)" 'Browser using too much RAM' ("{0} is using {1:N1} GB across {2} processes. Close unused tabs (Shift+Esc in Chrome/Edge shows which tab)." -f $g.Name, $ws, $g.Count) $L 30
        }
    }
    return ,$rows
}

function Invoke-NetIoCheck($info) {
    $mbs = 0.0
    try {
        $st = Get-NetAdapterStatistics -ErrorAction Stop
        $tot = [double](($st | Measure-Object ReceivedBytes -Sum).Sum + ($st | Measure-Object SentBytes -Sum).Sum)
        if ($null -ne $script:PrevNet -and $tot -ge $script:PrevNet) { $mbs = ($tot - $script:PrevNet) / $script:Elapsed / 1MB }
        $script:PrevNet = $tot
    } catch {}
    $script:NetMBs = [math]::Round($mbs, 1)
    $nonProt = @($info | Where-Object { -not $_.Protected -and $_.Id -ne $PID })
    if ($mbs -ge [double]$Cfg.network.high_mbytes_per_sec) {
        $top = ($nonProt | Sort-Object IoMBs -Descending | Select-Object -First 3 | ForEach-Object { '{0} {1} MB/s' -f $_.Name, $_.IoMBs }) -join ', '
        Send-Alert 'net-high' 'Heavy network traffic' ("Network at {0:N1} MB/s. Top non-runner I/O: {1}" -f $mbs, $top) 'WARN'
    }
    $hot = @{}
    foreach ($i in ($nonProt | Where-Object { $_.IoMBs -ge [double]$Cfg.network.process_io_high_mbytes_per_sec })) {
        $hot[$i.Id] = $true
        if ($script:IoHot.ContainsKey($i.Id)) {
            $bg = 'background'; if ($i.HasWindow) { $bg = 'windowed' }
            Send-Alert "io-$($i.Name)" 'Program doing heavy data transfer' ("{0} ({1}, PID {2}) is moving {3} MB/s of disk/network data. Path: {4}" -f $i.Name, $bg, $i.Id, $i.IoMBs, $i.Path) 'WARN'
        }
    }
    $script:IoHot = $hot
}

function Invoke-NewProcessCheck($info) {
    $ids = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($i in $info) { [void]$ids.Add($i.Id) }
    if ($null -ne $script:SeenPids) {
        foreach ($i in $info) {
            if ($script:SeenPids.Contains($i.Id) -or $i.Protected -or -not $i.Path) { continue }
            if ($i.Path -match '\\(Temp|Downloads)\\' -or $i.Path -match '\\Users\\Public\\') {
                Send-Alert "newproc-$($i.Path)" 'Program started from Temp/Downloads' "$($i.Name) (PID $($i.Id)) started from $($i.Path). Verify you launched it." 'WARN' 240
            }
        }
    }
    $script:SeenPids = $ids
}

function Test-LocalIP([string]$ip) {
    $ip = $ip -replace '^::ffff:', ''
    return ($ip -eq '127.0.0.1' -or $ip -eq '::1' -or $ip -eq '0.0.0.0' -or $ip -eq '::' -or $script:OwnIPs -contains $ip)
}
function Test-PrivateIP([string]$ip) {
    $ip = $ip -replace '^::ffff:', ''
    return ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|fe80:|f[cd][0-9a-f]{2}:)')
}

function Invoke-SecurityCheck($info) {
    $sec = [ordered]@{ admin = $script:IsAdmin; inbound = @(); smb_sessions = @(); remote_tools = @(); remote_logons = @(); failed_logons = 0 }
    $names = @{}; foreach ($i in $info) { $names[$i.Id] = $i.Name }
    try {
        $listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $lports = New-Object 'System.Collections.Generic.HashSet[int]'; foreach ($l in $listen) { [void]$lports.Add([int]$l.LocalPort) }
        foreach ($c in (Get-NetTCPConnection -State Established -ErrorAction Stop)) {
            if (-not $lports.Contains([int]$c.LocalPort) -or (Test-LocalIP $c.RemoteAddress)) { continue }
            $proc = $names[[int]$c.OwningProcess]; $port = [int]$c.LocalPort
            $sensitive = $Cfg.security.sensitive_ports -contains $port; $public = -not (Test-PrivateIP $c.RemoteAddress)
            $sec.inbound += [ordered]@{ remote = $c.RemoteAddress; port = $port; process = $proc; public = $public; sensitive = $sensitive }
            $lvl = 'WARN'; if ($sensitive -or $public) { $lvl = 'CRITICAL' }
            $where = 'your local network'; if ($public) { $where = 'the INTERNET' }
            Send-Alert "inbound-$($c.RemoteAddress)-$port" 'Remote connection INTO this PC' "$($c.RemoteAddress) (from $where) is connected to port $port ($proc)." $lvl 60
        }
        # New programs exposing a port to the network
        $exposed = @{}
        foreach ($l in $listen) {
            if ($l.LocalAddress -eq '127.0.0.1' -or $l.LocalAddress -eq '::1') { continue }
            $exposed["$($l.LocalPort)|$($names[[int]$l.OwningProcess])"] = [int]$l.OwningProcess
        }
        if ($null -ne $script:ListenBaseline) {
            foreach ($k in $exposed.Keys) {
                if ($script:ListenBaseline.ContainsKey($k)) { continue }
                $prot = $info | Where-Object { $_.Id -eq $exposed[$k] -and $_.Protected }
                if (-not $prot) { Send-Alert "listen-$k" 'New program open to the network' "Port/program $($k -replace '\|',' / ') started listening for outside connections." 'WARN' 240 }
            }
        }
        $script:ListenBaseline = $exposed
    } catch {}

    foreach ($i in $info) {
        foreach ($t in $Cfg.security.remote_tools) {
            if ($i.Name -like $t) { $sec.remote_tools += "$($i.Name) ($($i.Id))"; Send-Alert "rtool-$($i.Name)" 'Remote-control software running' "$($i.Name) (PID $($i.Id)) is running - it lets someone control this PC. Path: $($i.Path)" 'CRITICAL' 120 }
        }
    }

    if ($script:IsAdmin) {
        try {
            foreach ($s in (Get-SmbSession -ErrorAction Stop)) {
                if (Test-LocalIP $s.ClientComputerName) { continue }
                $files = @(Get-SmbOpenFile -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $s.SessionId } | Select-Object -First 3 -ExpandProperty Path)
                $sec.smb_sessions += [ordered]@{ client = $s.ClientComputerName; user = $s.ClientUserName; open_files = $s.NumOpens; sample = $files }
                Send-Alert "smb-$($s.ClientComputerName)-$($s.ClientUserName)" 'Someone is accessing your files over the network' "$($s.ClientUserName) from $($s.ClientComputerName) has an SMB session ($($s.NumOpens) open files) $($files -join '; ')" 'CRITICAL' 30
            }
        } catch {}
        try {
            $since = $script:LastEventCheck.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); $script:LastEventCheck = Get-Date
            $xp = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime>='$since']]]"
            $fails = 0
            foreach ($e in (Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 300 -ErrorAction Stop)) {
                $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                $ip = [string]$d['IpAddress']
                if ($e.Id -eq 4625) { $fails++; if ($ip -and $ip -ne '-' -and -not (Test-LocalIP $ip)) { Send-Alert "fail-$ip" 'Failed login from another computer' "Failed logon for '$($d['TargetUserName'])' from $ip." 'WARN' 60 } ; continue }
                if (($d['LogonType'] -eq '10' -or $d['LogonType'] -eq '3') -and $ip -and $ip -ne '-' -and -not (Test-LocalIP $ip)) {
                    $kind = 'network/file share'; if ($d['LogonType'] -eq '10') { $kind = 'REMOTE DESKTOP' }
                    $sec.remote_logons += "$($d['TargetUserName']) from $ip ($kind)"
                    Send-Alert "logon-$ip-$($d['TargetUserName'])" 'Remote login to this PC' "$($d['TargetUserName']) logged in from $ip via $kind." 'CRITICAL' 60
                }
            }
            $sec.failed_logons = $fails
            if ($fails -ge [int]$Cfg.security.failed_logons_critical) { Send-Alert 'bruteforce' 'Many failed logins' "$fails failed logon attempts in the last check - possible password guessing." 'CRITICAL' 30 }
        } catch {}
    }
    return $sec
}

# --------------------------------------------------------------------------- slow checks (every 10 cycles)
function Invoke-SlowChecks($runner) {
    Import-Config
    $broken = @(Test-Seal)
    if ($broken.Count) { Send-Alert 'seal-broken' 'PCKeeper has been TAMPERED with' "Changed since sealing: $($broken -join ', '). The running copy is the old, good code; the changed files will be refused at next start. If YOU changed them, run seal.ps1 as admin." 'CRITICAL' 60 }
    Request-Runner 'report' @{} 'periodic: send me your critical parameters' | Out-Null
    try { $script:OwnIPs = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { $_.IPAddress -replace '%.*$', '' }) } catch {}
    $disks = @()
    foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
        if (-not $d.Size) { continue }
        $freeGb = [math]::Round($d.FreeSpace / 1GB, 1); $pct = [math]::Round($d.FreeSpace / $d.Size * 100, 1)
        $low = ($pct -lt [double]$Cfg.disk.low_percent -or $freeGb -lt [double]$Cfg.disk.low_gb)
        $disks += [ordered]@{ drive = $d.DeviceID; free_gb = $freeGb; total_gb = [math]::Round($d.Size / 1GB, 0); free_pct = $pct; low = $low }
        if ($low) {
            $lvl = 'WARN'; if ($pct -lt 5) { $lvl = 'CRITICAL' }
            Send-Alert "disk-$($d.DeviceID)" 'Disk space low' "$($d.DeviceID) has only $freeGb GB free ($pct%)." $lvl 180
            if ($d.DeviceID -eq $env:SystemDrive) {
                $last = [datetime]::MinValue; if ($script:State.last_low_cleanup) { $last = [datetime]$script:State.last_low_cleanup }
                if (((Get-Date) - $last).TotalHours -ge 6) { Invoke-Cleanup 'system drive low'; $script:State.last_low_cleanup = (Get-Date).ToString('o'); Save-State }
            }
        }
    }
    $script:Slow.disks = $disks

    $sec = [ordered]@{ defender_realtime = $null; firewall_on = $null; threats = @() }
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop; $sec.defender_realtime = [bool]$mp.RealTimeProtectionEnabled
        if (-not $mp.RealTimeProtectionEnabled -or -not $mp.AntivirusEnabled) { Send-Alert 'defender-off' 'Antivirus protection is OFF' 'Windows Defender real-time protection is disabled.' 'CRITICAL' 120 }
        foreach ($t in (Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddHours(-24) })) {
            $sec.threats += "$($t.InitialDetectionTime): $($t.Resources -join ', ')"
            Send-Alert "threat-$($t.ThreatID)-$($t.InitialDetectionTime.Ticks)" 'Malware detected' "Defender detected a threat: $($t.Resources -join ', ')" 'CRITICAL' 1440
        }
    } catch {}
    try {
        $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
        $sec.firewall_on = ($off.Count -eq 0)
        if ($off.Count) { Send-Alert 'fw-off' 'Firewall is OFF' "Windows Firewall disabled for: $($off -join ', ')" 'CRITICAL' 120 }
    } catch {}
    $script:Slow.security = $sec

    # Runner scheduled tasks health
    $tasks = @()
    try {
        foreach ($t in (Get-ScheduledTask -TaskPath '\ProductionHouse\' -ErrorAction Stop)) {
            $ti = $t | Get-ScheduledTaskInfo
            $tasks += [ordered]@{ name = $t.TaskName; state = [string]$t.State; last_result = $ti.LastTaskResult; last_run = $ti.LastRunTime.ToString('dd/MM HH:mm') }
            if ($t.TaskName -match 'Tick|HUD' -and [string]$t.State -eq 'Disabled') { Send-Alert "task-$($t.TaskName)" 'Runner task disabled' "$($t.TaskName) is disabled - the runner cannot keep programs alive." 'CRITICAL' 120 }
            if ($t.TaskName -match 'Tick' -and @(0, 267009, 267011) -notcontains $ti.LastTaskResult) {
                Send-Alert "taskres-$($t.TaskName)" 'Runner tick failed' ("{0} last result 0x{1:X}" -f $t.TaskName, $ti.LastTaskResult) 'WARN' 60
            }
        }
    } catch {}
    $script:Slow.runner_tasks = $tasks

    # Daily cleanup
    $today = (Get-Date).ToString('yyyy-MM-dd')
    if ((Get-Date).Hour -eq [int]$Cfg.disk.cleanup_daily_hour -and $script:State.last_daily_cleanup -ne $today) {
        Invoke-Cleanup 'daily'; $script:State.last_daily_cleanup = $today; Save-State
    }
}

# --------------------------------------------------------------------------- cleanup
function Invoke-Cleanup([string]$Reason) {
    $ageH = [double]$Cfg.disk.cleanup_min_age_hours
    $targets = New-Object System.Collections.Generic.List[object]
    $add = { param($p, $a) if ($p -and $p.Length -gt 6 -and (Test-Path -LiteralPath $p)) { $targets.Add(@($p, $a)) } }
    & $add $env:TEMP $ageH
    & $add (Join-Path $env:WINDIR 'Temp') $ageH
    & $add (Join-Path $env:LOCALAPPDATA 'CrashDumps') $ageH
    & $add (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\INetCache') 0
    & $add (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportArchive') $ageH
    & $add (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportQueue') $ageH
    # Chromium browsers: only cache folders (never Cookies, History, Login Data, Local Storage, Extensions).
    foreach ($ud in @('Google\Chrome\User Data', 'Microsoft\Edge\User Data', 'BraveSoftware\Brave-Browser\User Data', 'Vivaldi\User Data')) {
        $base = Join-Path $env:LOCALAPPDATA $ud; if (-not (Test-Path -LiteralPath $base)) { continue }
        foreach ($g in 'ShaderCache', 'GrShaderCache', 'GraphiteDawnCache') { & $add (Join-Path $base $g) 0 }
        foreach ($prof in (Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' -or $_.Name -like 'Guest Profile' })) {
            foreach ($c in 'Cache', 'Code Cache', 'GPUCache', 'DawnGraphiteCache', 'DawnWebGPUCache') { & $add (Join-Path $prof.FullName $c) 0 }
        }
    }
    $ff = Join-Path $env:LOCALAPPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path -LiteralPath $ff) { foreach ($p in (Get-ChildItem -LiteralPath $ff -Directory)) { & $add (Join-Path $p.FullName 'cache2') 0; & $add (Join-Path $p.FullName 'thumbnails') 0 } }

    $freed = 0L; $files = 0
    foreach ($t in $targets) {
        $root = $t[0]; $cut = (Get-Date).AddHours(-[double]$t[1])
        foreach ($f in (Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.LastWriteTime -gt $cut) { continue }
            $skip = $false; foreach ($ex in $Cfg.disk.cleanup_exclude) { if ($f.FullName.IndexOf($ex, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $skip = $true; break } }
            if ($skip) { continue }
            $len = $f.Length
            if ($DryRun) { $freed += $len; $files++; continue }
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $freed += $len; $files++ } catch {}  # in-use files are skipped
        }
        if (-not $DryRun -and $t[1] -gt 0) {
            Get-ChildItem -LiteralPath $root -Recurse -Directory -Force -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending |
                Where-Object { $_.LastWriteTime -lt $cut -and -not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Select-Object -First 1) } |
                ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        }
    }
    $verb = 'Cleaned'; if ($DryRun) { $verb = 'DRYRUN would clean' }
    Write-Action ("{0} {1} temp/cache files, {2:N2} GB freed ({3})" -f $verb, $files, ($freed / 1GB), $Reason)
    [GC]::Collect()
}

# --------------------------------------------------------------------------- commands from dashboard / runner
function Invoke-Commands($lastInfo) {
    $ran = $false
    foreach ($f in (Get-ChildItem -LiteralPath $CmdDir -Filter *.json -File -ErrorAction SilentlyContinue)) {
        $c = Read-JsonFile $f.FullName; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        if (-not $c) { continue }
        $ran = $true
        switch ([string]$c.cmd) {
            'free_comfy' {
                $ports = @(); if ($c.port) { $ports = @([int]$c.port) } else { $ports = @(Get-ComfyPorts (Get-RunnerInfo)) }
                foreach ($p in $ports) { Invoke-ComfyFree $p "requested by $($c.from)" | Out-Null }
            }
            'cleanup' { Invoke-Cleanup "requested by $($c.from)" }
            'kill' {
                $t = $lastInfo | Where-Object { $_.Id -eq [int]$c.pid } | Select-Object -First 1
                if (-not $t) { Write-Log "kill $($c.pid): not found" 'WARN' }
                elseif ($t.Protected -or $t.NeverKill) { Write-Log "kill $($t.Name) refused - protected" 'WARN'; Send-Alert "refuse-$($t.Id)" 'Refused to close' "$($t.Name) belongs to the runner or Windows - not closed." 'INFO' 1 }
                else { if (-not $DryRun) { Stop-Process -Id $t.Id -Force -ErrorAction SilentlyContinue }; Write-Action "Closed $($t.Name) (PID $($t.Id)) on request from $($c.from)" }
            }
            'apply' { Invoke-Recommendation ([string]$c.id) 'apply' | Out-Null; $script:Recs = Get-Recommendations }
            'undo'  { Invoke-Recommendation ([string]$c.id) 'undo' | Out-Null; $script:Recs = Get-Recommendations }
            'restart' { $script:RestartRequested = $true; Write-Action "Restart requested by $($c.from)" }
            'trust'   { Set-ProgramTrust ([string]$c.path) $true }
            'untrust' { Set-ProgramTrust ([string]$c.path) $false }
            'scan' { }
            default { if (-not (Invoke-GuardCommand $c $lastInfo)) { Write-Log "unknown command: $($c.cmd)" 'WARN' } }
        }
    }
    return $ran
}

# --------------------------------------------------------------------------- advice + bridge
function Get-Advice($mem, $comfy, $browsers, $runner, $info) {
    $adv = @()
    $prot = ($info | Where-Object { $_.Protected } | Measure-Object Private -Sum).Sum / 1GB
    $brow = ($info | Where-Object { $_.Browser } | Measure-Object Private -Sum).Sum / 1GB
    $oth  = ($info | Where-Object { -not $_.Protected -and -not $_.Browser } | Measure-Object Private -Sum).Sum / 1GB
    $why = "RAM committed: runner+ComfyUI {0:N1} GB, browsers {1:N1} GB, everything else {2:N1} GB, Windows kernel {3} GB." -f $prot, $brow, $oth, $mem.kernel_pools_gb
    $lvlRam = 'info'; if ($mem.available_pct -lt [double]$Cfg.memory.warn_available_percent) { $lvlRam = 'warn' }; if ($mem.available_pct -lt [double]$Cfg.memory.critical_available_percent) { $lvlRam = 'critical' }
    $adv += [ordered]@{ level = $lvlRam; code = 'ram_breakdown'; message = $why; action = '' }
    foreach ($c in $comfy) {
        if ($c.up -and $c.idle_min -ge 5 -and $c.private_gb -ge [double]$Cfg.comfy_free.min_private_gb) {
            $adv += [ordered]@{ level = 'warn'; code = 'comfy_idle_cache'; port = $c.port
                message = "ComfyUI :$($c.port) has been idle $($c.idle_min) min but still holds $($c.private_gb) GB (models not offloaded)."
                action = "PCKeeper asks the runner to free it when RAM < $($Cfg.comfy_free.free_when_available_below_percent)% (or press 'Ask runner to free'). The runner decides; busy servers are never touched." }
        }
        if (-not $c.up -and $runner.state -eq 'running' -and @($runner.comfy | Where-Object { $_.port -eq $c.port -and $_.up }).Count -eq 0 -and @($runner.comfy | Where-Object { $_.port -eq $c.port }).Count -gt 0) { $adv += [ordered]@{ level = 'warn'; code = 'comfy_down'; port = $c.port; message = "ComfyUI :$($c.port) is not answering."; action = 'The runner tick restarts it if today''s program needs it.' } }
    }
    foreach ($b in $browsers) { if ($b.level -ne 'ok') { $adv += [ordered]@{ level = $(if ($b.level -eq 'critical') { 'critical' } else { 'warn' }); code = 'browser_heavy'; message = "$($b.name) is using $($b.ram_gb) GB."; action = 'Close unused tabs (Shift+Esc opens the browser task manager).' } } }
    if (-not $runner.reachable) { $adv += [ordered]@{ level = 'critical'; code = 'runner_unreachable'; message = 'Cannot read producthouserunner state\status.json.'; action = 'Check the ProductionHouse-Tick task.' } }
    elseif ($runner.stale) { $adv += [ordered]@{ level = 'warn'; code = 'runner_stale'; message = "Runner status is $($runner.status_age_min) min old."; action = 'Tick task may be stuck - run runner.ps1 -Status.' } }
    if ($runner.severity -and $runner.severity -ne 'green') { $adv += [ordered]@{ level = $(if ($runner.severity -eq 'red') { 'critical' } else { 'warn' }); code = 'runner_severity'; message = "Runner reports $($runner.severity): $($runner.incident)"; action = 'See the runner HUD.' } }
    return ,$adv
}

function Write-Bridge($mem, $comfy, $browsers, $runner, $sec, $info, $advice) {
    $top = @($info | Where-Object { $_.Id -ne $PID } | Sort-Object Private -Descending | Select-Object -First 12 | ForEach-Object {
        [ordered]@{ name = $_.Name; pid = $_.Id; private_gb = [math]::Round($_.Private / 1GB, 2); ws_gb = [math]::Round($_.WS / 1GB, 2); cpu = $_.Cpu; io_mbs = $_.IoMBs
                    protected = $_.Protected; browser = $_.Browser; window = $_.HasWindow } })
    $health = 'green'
    if (@($advice | Where-Object { $_.level -eq 'warn' }).Count) { $health = 'amber' }
    if (@($advice | Where-Object { $_.level -eq 'critical' }).Count -or @($script:RecentAlerts | Where-Object { $_.level -eq 'CRITICAL' -and $_.time -ge (Get-Date).AddMinutes(-10).ToString('HH:mm:ss') }).Count) { $health = 'red' }
    $o = [ordered]@{
        updated = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'); health = $health; pckeeper_pid = $PID; admin = $script:IsAdmin; dry_run = [bool]$DryRun
        ram = $mem; cpu_pct = $script:TotalCpu; net_mbs = $script:NetMBs; disks = $script:Slow.disks
        runner = $runner; comfy = $comfy; browsers = $browsers
        protected = [ordered]@{ processes = @($info | Where-Object { $_.Protected }).Count; private_gb = [math]::Round((($info | Where-Object { $_.Protected } | Measure-Object Private -Sum).Sum) / 1GB, 1) }
        top_memory = $top; advice = $advice; actions = @($script:RecentActs); alerts = @($script:RecentAlerts)
        security = $sec; security_slow = $script:Slow.security; runner_tasks = $script:Slow.runner_tasks
        recommendations = @($script:Recs | ForEach-Object { [ordered]@{ id = $_.id; area = $_.area; title = $_.title; detail = $_.detail; status = $_.status; can_apply = [bool]$_.can_apply } })
        insights = $script:Insights; watch = $script:Watch; guard = $script:Guard
        runner_queue = (Get-QueueView); commands_dir = $CmdDir; to_runner_dir = $ToRunnerDir; from_runner_dir = $FromRunnerDir
    }
    $tmp = "$BridgeFile.tmp"
    try { $o | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8; Move-Item -LiteralPath $tmp -Destination $BridgeFile -Force } catch {}
}

function Open-Dashboard {
    $m = $null
    if ([System.Threading.Mutex]::TryOpenExisting('Local\PCKeeperDashboard', [ref]$m)) { $m.Dispose(); return }
    $dash = Join-Path $Root 'dashboard.ps1'
    Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$dash`""
}

# --------------------------------------------------------------------------- seal (tamper protection, see seal.ps1)
$SealFile = Join-Path $Root 'seal.json'
function Test-Seal {
    # Returns a list of problems; empty = intact (or not sealed).
    if (-not (Test-Path $SealFile)) { return @() }
    $bad = @()
    try { $seal = Get-Content $SealFile -Raw | ConvertFrom-Json } catch { return @('seal.json unreadable') }
    foreach ($f in (Get-ChildItem -LiteralPath $Root -Filter *.ps1 -File)) {
        $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne $seal.thumbprint) { $bad += "$($f.Name) ($($s.Status))" }
    }
    foreach ($p in $seal.files.PSObject.Properties) {
        $fp = Join-Path $Root $p.Name
        if (-not (Test-Path $fp)) { $bad += "$($p.Name) (deleted)"; continue }
        if ((Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash -ne $p.Value) { $bad += "$($p.Name) (changed)" }
    }
    return $bad
}
$script:SealBroken = @(Test-Seal)
if ($script:SealBroken.Count) {
    $msg = "PCKeeper files were changed without being re-sealed: $($script:SealBroken -join ', '). PCKeeper refuses to run modified code. If YOU changed them, run seal.ps1 as admin; otherwise investigate."
    try { Import-Config } catch {}
    Send-Alert 'seal-broken' 'PCKeeper has been TAMPERED with' $msg 'CRITICAL' 0; Publish-Toasts
    if (-not $Interactive) { return }
}

# --------------------------------------------------------------------------- main
. (Join-Path $Root 'optimizer.ps1')
. (Join-Path $Root 'watch.ps1')
. (Join-Path $Root 'guard.ps1')
$script:RestartRequested = $false
$script:Recs = @(); $script:Insights = @()
Import-Config
if ($CleanNow) { Invoke-Cleanup 'manual -CleanNow'; return }

if (-not $Interactive) {
    $script:Mutex = New-Object System.Threading.Mutex($false, 'Local\PCKeeperMonitor')
    if (-not $script:Mutex.WaitOne(0)) { Write-Log 'another PCKeeper is already running - exiting'; return }
}
try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch {}
Write-Log ("PCKeeper started (pid {0}, admin={1}, dryrun={2}, protect patterns={3})" -f $PID, $script:IsAdmin, [bool]$DryRun, $script:ProtectPatterns.Count)
if (-not $script:IsAdmin) { Write-Log 'not elevated: SMB sessions, Security event log and killing elevated apps are unavailable' 'WARN' }

$lastInfo = @()
while ($true) {
    $script:CriticalThisCycle = $false
    try {
        $info    = Get-ProcessInfo
        $lastInfo = $info
        $runner  = Get-RunnerInfo
        if ($script:Cycle % 10 -eq 0) { Invoke-SlowChecks $runner; try { $script:Insights = Get-LogInsights } catch { Write-Log "insights: $_" 'WARN' } }
        if ($script:Cycle % 60 -eq 0) { try { $script:Recs = Get-Recommendations; Invoke-AutoOptimize $script:Recs } catch { Write-Log "optimizer: $_ @ $($_.InvocationInfo.ScriptLineNumber)" 'WARN' } }
        $mem     = Get-MemoryInfo
        $script:LastAvailPct = $mem.available_pct
        Read-RunnerReplies
        $comfy   = Invoke-ComfyCheck $runner $info $mem.available_pct
        $script:LastComfy = $comfy
        Set-ProtectedPriority $info
        Invoke-HungCheck $info
        Invoke-CpuCheck $info
        Invoke-MemoryCheck $info $mem
        $browsers = Get-BrowserInfo $info
        Invoke-NetIoCheck $info
        Invoke-NewProcessCheck $info
        $sec     = Invoke-SecurityCheck $info
        try { $script:Watch = Invoke-ProcessWatch $info (($script:Cycle % 10) -eq 0) } catch { Write-Log "process watch: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)" 'WARN' }
        try { Update-GuardState (($script:Cycle % 10) -eq 0); Invoke-CookieWatch $info } catch { Write-Log "guard: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)" 'WARN' }
        if ($runner.stale) { Send-Alert 'runner-stale' 'Runner status not updating' "producthouserunner status.json is $($runner.status_age_min) min old." 'WARN' 60 }
        $advice  = Get-Advice $mem $comfy $browsers $runner $info
        Write-Bridge $mem $comfy $browsers $runner $sec $info $advice
        Publish-Toasts
        if ($script:CriticalThisCycle -and $Cfg.auto_open_dashboard_on_critical -and -not $Interactive) { Open-Dashboard }
    } catch { Write-Log "cycle error: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)" 'ERROR' }
    $script:Cycle++
    if ($Once -or $DryRun) { break }
    foreach ($v in 'info', 'runner', 'mem', 'comfy', 'browsers', 'sec', 'advice') { Remove-Variable -Name $v -ErrorAction SilentlyContinue }
    [GC]::Collect(); [GC]::WaitForPendingFinalizers(); [void][PKNative]::Trim($PID)   # keep our own footprint small between cycles
    # Sleep in 2 s slices so dashboard buttons respond quickly.
    $wake = (Get-Date).AddSeconds([int]$Cfg.interval_seconds)
    while ((Get-Date) -lt $wake) {
        Start-Sleep -Seconds 2
        if (Get-ChildItem -LiteralPath $CmdDir -Filter *.json -File -ErrorAction SilentlyContinue) { if (Invoke-Commands $lastInfo) { break } }
    }
    if ($script:RestartRequested) { Write-Log 'restart requested - exiting; the dashboard (or the 15-min keep-alive) starts a fresh copy'; Save-State; break }
}
