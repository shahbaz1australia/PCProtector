# watch.ps1 - "who is doing what on this PC" for PCKeeper (dot-sourced by pckeeper.ps1).
#   * Inventory of EVERY process: publisher signature, parent, internet connections, camera/mic use.
#   * Remembers every program it has ever seen (logs\known_programs.json) -> flags first-time runs.
#   * Sneaky-behaviour flags: hidden/encoded download scripts, Office/browser spawning shells,
#     fake system names, unsigned background programs talking to the internet, tampered files.
#   * Auto-start watch (Run keys, Startup folders, scheduled tasks, services) -> alerts on new entries.
#   * Remote-access settings (RDP, Remote Assistance, WinRM, SSH server, Remote Registry, shares).
# Signature checks are cached per file (size+timestamp) and spread over cycles, so the cost stays tiny.

$KnownFile   = Join-Path $LogDir 'known_programs.json'
$AutoFile    = Join-Path $LogDir 'autostart_baseline.json'
$ProcFile    = Join-Path $BridgeDir 'processes.json'

$script:Known = @{}; $script:KnownSeeded = $false; $script:KnownDirty = $false
$script:SigQueue = New-Object 'System.Collections.Generic.Queue[string]'
if (Test-Path $KnownFile) {
    try {
        $j = Get-Content $KnownFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) { $script:Known[$p.Name] = $p.Value; if ($p.Value.sig -eq 'pending') { $script:SigQueue.Enqueue($p.Name) } }
        $script:KnownSeeded = $true
    } catch {}
}
$script:AutoBase = $null; $script:AutoNew = New-Object System.Collections.ArrayList
$script:RemoteSettings = $null; $script:Watch = $null

function New-NameSet([string[]]$names) { $h = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($n in $names) { [void]$h.Add($n) }; return ,$h }
$script:ShellSet  = New-NameSet @('powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin', 'schtasks', 'wmic', 'msbuild', 'installutil')
$script:LureSet   = New-NameSet @('winword', 'excel', 'powerpnt', 'outlook', 'olk', 'onenote', 'msaccess', 'mspub', 'acrord32', 'acrobat', 'foxitpdfreader', 'sumatrapdf',
                                  'msedge', 'chrome', 'firefox', 'brave', 'opera', 'vivaldi', 'iexplore', 'thunderbird')
$script:SysNameSet = New-NameSet @('svchost', 'lsass', 'csrss', 'smss', 'wininit', 'winlogon', 'services', 'dwm', 'spoolsv', 'taskhostw', 'sihost', 'dllhost',
                                   'conhost', 'rundll32', 'ctfmon', 'fontdrvhost', 'explorer', 'lsaiso', 'audiodg', 'searchindexer', 'wuauclt')
$CradleRx = '(?i)(\s-e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|downloadfile\(|net\.webclient|\|\s*iex\b|\biex\s*\(|invoke-expression|bitsadmin.*/transfer|certutil.*-urlcache|mshta(\.exe)?["\s]+(https?|javascript|vbscript):|regsvr32.*/i:\s*https?|rundll32.*javascript:)'

function Limit-Text([string]$s, [int]$n) { if (-not $s) { return '' }; if ($s.Length -le $n) { return $s }; return $s.Substring(0, $n - 3) + '...' }
function Get-FileStamp([string]$path) { try { $f = New-Object IO.FileInfo $path; if ($f.Exists) { return "$($f.Length)|$($f.LastWriteTimeUtc.Ticks)" } } catch {}; return '' }
function Get-SigInfo([string]$path) {
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        $signer = ''; if ($s.SignerCertificate -and $s.SignerCertificate.Subject -match 'CN="?([^",]+)') { $signer = $Matches[1].Trim() }
        # Store apps are signed per package (verified by Windows at install; folder is TrustedInstaller-only), not per exe.
        if ($s.Status -eq 'NotSigned' -and $path -match '\\Program Files\\WindowsApps\\([^_\\]+)_') { return @('Package', "Store app: $($Matches[1])") }
        return @([string]$s.Status, $signer)
    } catch { return @('Unknown', '') }
}
function Test-Unsigned($e) { return ($e -and @('NotSigned', 'NotTrusted', 'UnknownError', 'HashMismatch') -contains [string]$e.sig) }
function Save-Known { if (-not $script:KnownDirty) { return }; try { $script:Known | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $KnownFile -Encoding UTF8; $script:KnownDirty = $false } catch {} }

function Set-ProgramTrust([string]$Path, [bool]$Trust) {
    $k = $Path.ToLower(); $e = $script:Known[$k]
    if (-not $e) { Write-Log "trust: $Path not known" 'WARN'; return }
    $e.trusted = $Trust; $script:KnownDirty = $true; Save-Known
    if ($Trust) { Write-Action "Marked as trusted (no more alerts): $Path"; Send-Alert "trusted-$k" 'Program marked as trusted' "$Path will no longer raise alerts. If YOU did not do this, press 'Remove trust' in All processes." 'INFO' 1 }
    else { Write-Action "Removed trust: $Path" }
}

# Walk up the parent chain: started by a dev tool / the runner / PCKeeper itself?
function Test-TrustedAncestor($proc, $byId) {
    $cur = $proc; $n = 0
    while ($cur -and $n -lt 8) {
        $pp = [int]$cur.Ppid; if ($pp -le 4 -or -not $byId.ContainsKey($pp)) { break }
        $par = $byId[$pp]; if ($par.Created -and $cur.Created -and $par.Created -gt $cur.Created) { break }   # PID was reused
        if ($script:TrustedParents.Contains($par.Name) -or $par.Protected -or ($par.Cmd -and $par.Cmd.IndexOf($Root, [StringComparison]::OrdinalIgnoreCase) -ge 0)) { return $true }
        $cur = $par; $n++
    }
    return $false
}

# Camera / microphone in use right now (Windows records this per app; works without admin).
function Get-SensorUse($info) {
    $running = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in $info) { if ($i.Path) { [void]$running.Add($i.Path) } }
    $out = @()
    foreach ($cap in @(@('webcam', 'camera'), @('microphone', 'microphone'))) {
        $base = "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$($cap[0])"
        if (-not (Test-Path $base)) { continue }
        $keys = @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -ne 'NonPackaged' })
        $np = @(Get-ChildItem -LiteralPath "$base\NonPackaged" -ErrorAction SilentlyContinue)
        foreach ($k in ($keys + $np)) {
            $start = $k.GetValue('LastUsedTimeStart'); $stop = $k.GetValue('LastUsedTimeStop')
            if (-not $start -or [int64]$start -le 0 -or ($stop -and [int64]$stop -ne 0)) { continue }
            $isNp = ($k.PSParentPath -like '*NonPackaged')
            $path = ''; $app = $k.PSChildName
            if ($isNp) { $path = $app -replace '#', '\'; if (-not $running.Contains($path)) { continue }; $app = [IO.Path]::GetFileName($path) }
            $out += [ordered]@{ sensor = $cap[1]; app = $app; path = $path; since = ([datetime]::FromFileTime([int64]$start)).ToString('HH:mm') }
        }
    }
    return $out
}

function Get-AutostartSnapshot {
    $h = @{}
    $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if ($p) { foreach ($v in $p.PSObject.Properties) { if ($skip -notcontains $v.Name) { $h["run|$($k -replace '^HK(CU|LM):\\', 'HK$1\')\$($v.Name)"] = [string]$v.Value } } }
    }
    foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        foreach ($f in (Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue)) { if ($f.Name -ne 'desktop.ini') { $h["folder|$($f.FullName)"] = $f.Name } }
    }
    try { foreach ($t in (Get-ScheduledTask -ErrorAction Stop)) { $h["task|$($t.TaskPath)$($t.TaskName)"] = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ') } } catch {}
    try { foreach ($s in (Get-CimInstance Win32_Service -Property Name, PathName -ErrorAction Stop)) { $h["service|$($s.Name)"] = [string]$s.PathName } } catch {}
    return $h
}

function Invoke-AutostartCheck {
    $snap = Get-AutostartSnapshot
    if ($null -eq $script:AutoBase -and (Test-Path $AutoFile)) {
        try { $script:AutoBase = @{}; $j = Get-Content $AutoFile -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($p in $j.PSObject.Properties) { $script:AutoBase[$p.Name] = [string]$p.Value } } catch { $script:AutoBase = $null }
    }
    if ($null -ne $script:AutoBase -and $snap.Count -gt 20) {
        $labels = @{ run = 'startup entry (registry Run key)'; folder = 'Startup-folder item'; task = 'scheduled task'; service = 'Windows service' }
        foreach ($k in $snap.Keys) {
            if ($k -match '\\ProductionHouse\\|\\PCKeeper\\' -or $snap[$k] -match 'producthouserunner|\\PCKeeper\\') { continue }
            $kind, $name = $k.Split('|', 2)
            $isNew = -not $script:AutoBase.ContainsKey($k)
            $changed = (-not $isNew) -and $script:AutoBase[$k] -ne $snap[$k] -and $kind -ne 'task'
            if (-not $isNew -and -not $changed) { continue }
            # Windows' own tasks (Microsoft, SoftLanding tips) and COM-handler tasks with no program: log only.
            if ($kind -eq 'task' -and ($k -like 'task|\Microsoft\*' -or $k -like 'task|\SoftLanding\*' -or -not $snap[$k])) { Write-Log "new Windows scheduled task: $name -> $($snap[$k])"; continue }
            $what = if ($isNew) { 'New' } else { 'CHANGED' }
            Add-Recent $script:AutoNew ([ordered]@{ time = (Get-Date).ToString('dd/MM HH:mm'); kind = $labels[$kind]; name = $name; value = (Limit-Text $snap[$k] 200); change = $what.ToLower() }) 12
            if ($Cfg.watch.alert_new_autostart -ne $false) {
                Send-Alert "auto-$k" "$what program set to start automatically" ("{0} {1}: {2} -> {3}. If you did not just install or update something, check it in the dashboard." -f $what, $labels[$kind], $name, (Limit-Text $snap[$k] 160)) 'WARN' 1440
            }
        }
    }
    $script:AutoBase = $snap
    try { $snap | ConvertTo-Json -Depth 2 | Set-Content -LiteralPath $AutoFile -Encoding UTF8 } catch {}
}

function Get-RemoteAccessSettings {
    $r = [ordered]@{}
    $r.rdp_enabled = ((Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0)
    $r.remote_assistance = ((Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp') -eq 1)
    foreach ($svc in 'WinRM', 'sshd', 'RemoteRegistry') { $s = Get-Service $svc -ErrorAction SilentlyContinue; $r[$svc] = $(if ($s) { [string]$s.Status } else { 'absent' }) }
    $r.shares = @(); try { $r.shares = @(Get-CimInstance Win32_Share -ErrorAction Stop | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object { "$($_.Name) = $($_.Path)" }) } catch {}
    if ($Cfg.watch.alert_remote_settings -ne $false) {
        if ($r.rdp_enabled) { Send-Alert 'ra-rdp' 'Remote Desktop is turned ON' 'Anyone with your password can log in to this PC over the network. Turn off: Settings > System > Remote Desktop.' 'WARN' 1440 }
        if ($r.remote_assistance) { Send-Alert 'ra-assist' 'Remote Assistance is allowed' 'Turn off if unused: Win+R > SystemPropertiesRemote > untick "Allow Remote Assistance connections".' 'INFO' 4320 }
        foreach ($svc in 'WinRM', 'sshd', 'RemoteRegistry') { if ($r[$svc] -eq 'Running') { Send-Alert "ra-$svc" "Remote service $svc is running" "$svc lets other computers run commands or edit settings on this PC. Stop it in services.msc if you do not use it." 'WARN' 1440 } }
        if ($r.shares.Count) { Send-Alert 'ra-shares' 'Folders shared on the network' ("Shared: {0}" -f ($r.shares -join '; ')) 'INFO' 4320 }
    }
    return $r
}

function Invoke-ProcessWatch($info, [bool]$Slow) {
    $W = $Cfg.watch
    if ($W -and $W.enabled -eq $false) { return $null }
    $script:TrustedParents = New-NameSet @($W.trusted_parents)
    $now = Get-Date
    $byId = @{}; foreach ($i in $info) { $byId[$i.Id] = $i }

    # --- who talks to the internet
    $net = @{}
    try {
        foreach ($c in (Get-NetTCPConnection -State Established -ErrorAction Stop)) {
            if (Test-LocalIP $c.RemoteAddress) { continue }
            $op = [int]$c.OwningProcess
            if (-not $net.ContainsKey($op)) { $net[$op] = @{ pub = (New-Object 'System.Collections.Generic.HashSet[string]'); lan = 0 } }
            if (Test-PrivateIP $c.RemoteAddress) { $net[$op].lan++ } else { [void]$net[$op].pub.Add("$($c.RemoteAddress):$($c.RemotePort)") }
        }
    } catch {}

    # --- camera / mic
    $sensors = @(Get-SensorUse $info)
    $sensorByPath = @{}; foreach ($s in $sensors) { if ($s.path) { $sensorByPath[$s.path.ToLower()] += , $s.sensor } }
    foreach ($s in $sensors) {
        if ($W.alert_camera_mic -eq $false) { break }
        $lvl = 'INFO'; $bg = ''
        if ($s.path) { $pr = $info | Where-Object { $_.Path -eq $s.path } | Select-Object -First 1; if ($pr -and -not $pr.HasWindow) { $lvl = 'WARN'; $bg = ' in the BACKGROUND (no window)' } }
        Send-Alert "sensor-$($s.sensor)-$($s.app)" "Your $($s.sensor) is in use" ("{0} is using your {1}{2} since {3}." -f $s.app, $s.sensor, $bg, $s.since) $lvl 240
    }

    # --- remember every program; queue signature checks
    foreach ($i in $info) {
        if (-not $i.Path) { continue }
        $k = $i.Path.ToLower()
        if (-not $script:Known.ContainsKey($k)) {
            $script:Known[$k] = [pscustomobject]@{ path = $i.Path; first_seen = $now.ToString('s'); sig = 'pending'; signer = ''; stamp = ''; trusted = $false; is_new = $script:KnownSeeded }
            $script:SigQueue.Enqueue($k); $script:KnownDirty = $true
            if ($script:KnownSeeded) { Write-Log "first run of a program never seen before: $($i.Path) (parent $($byId[[int]$i.Ppid].Name))" }
        }
    }
    if ($Slow) {   # re-check files that changed on disk (updates - or tampering)
        $seen = @{}
        foreach ($i in $info) {
            if (-not $i.Path) { continue }; $k = $i.Path.ToLower(); if ($seen.ContainsKey($k)) { continue }; $seen[$k] = 1
            $e = $script:Known[$k]; if (-not $e -or $e.sig -eq 'pending' -or -not $e.stamp) { continue }
            $st = Get-FileStamp $e.path; if ($st -and $st -ne $e.stamp) { $e.sig = 'pending'; $script:SigQueue.Enqueue($k) }
        }
    }
    $max = 12; if (-not $script:KnownSeeded) { $max = 80 }
    $n = 0
    while ($script:SigQueue.Count -gt 0 -and $n -lt $max) {
        $k = $script:SigQueue.Dequeue(); $e = $script:Known[$k]; if (-not $e) { continue }; $n++
        $hadStamp = [bool]$e.stamp; $wasValid = ($e.signer -and $hadStamp)
        $si = Get-SigInfo $e.path; $e.sig = $si[0]; $e.signer = $si[1]; $e.stamp = Get-FileStamp $e.path; $script:KnownDirty = $true
        if ($hadStamp) { $e.trusted = $false }   # file changed: trust must be given again
        $nm = [IO.Path]::GetFileName($e.path)
        if ($e.sig -eq 'HashMismatch') { Send-Alert "tamper-$k" 'Program file has been TAMPERED with' "$nm has a digital signature that no longer matches its contents: $($e.path). Do not run it - scan it with Defender." 'CRITICAL' 1440 }
        elseif ($wasValid -and $e.sig -ne 'Valid' -and $e.sig -ne 'Unknown') { Send-Alert "unsigned-now-$k" 'Program lost its signature' "$nm was signed by '$($e.signer)' before, but after its file changed it is '$($e.sig)': $($e.path)" 'WARN' 1440 }
        elseif ($e.is_new -and (Test-Unsigned $e) -and $W.alert_new_unsigned -ne $false) { Send-Alert "newunsigned-$k" 'New unsigned program ran' "$nm ran for the first time and has no valid publisher signature: $($e.path). If you did not install it, close it from the dashboard (All processes)." 'WARN' 1440 }
    }

    # --- flag every process
    $rows = New-Object System.Collections.Generic.List[object]; $flagged = New-Object System.Collections.Generic.List[object]
    foreach ($i in $info) {
        if ($i.Id -eq $PID) { continue }
        $flags = New-Object System.Collections.Generic.List[string]; $sev = 0
        $e = $null; if ($i.Path) { $e = $script:Known[$i.Path.ToLower()] }
        $trusted = [bool]($e -and $e.trusted)
        $parent = $byId[[int]$i.Ppid]; if ($parent -and $parent.Created -and $i.Created -and $parent.Created -gt $i.Created) { $parent = $null }
        $pname = ''; if ($parent) { $pname = $parent.Name }
        $nt = $net[$i.Id]; $pub = 0; $lan = 0; $remotes = @(); if ($nt) { $pub = $nt.pub.Count; $lan = $nt.lan; $remotes = @($nt.pub | Select-Object -First 6) }
        $unsigned = Test-Unsigned $e

        if ($e -and $e.sig -eq 'HashMismatch') { $flags.Add('tampered'); $sev = 2 }
        elseif ($unsigned) { $flags.Add('unsigned') }
        if ($e -and $e.is_new -and ($now - [datetime]$e.first_seen).TotalHours -lt 24) { $flags.Add('new'); if ($unsigned) { $sev = [math]::Max($sev, 1) } }
        if ($i.Path -and $i.Path -match '\\(Temp|Downloads)\\|\\Users\\Public\\|\$Recycle\.Bin') { $flags.Add('temp-folder'); if ($unsigned) { $sev = [math]::Max($sev, 1) } }
        if ($i.Path -and $script:SysNameSet.Contains($i.Name) -and -not $i.Path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) {
            $flags.Add('fake-system-name'); $sev = 2
            Send-Alert "fake-$($i.Path)" 'Program pretending to be part of Windows' ("{0} (PID {1}) uses a Windows system name but runs from {2}. Real {0} only lives in {3}." -f $i.Name, $i.Id, $i.Path, $env:SystemRoot) 'CRITICAL' 240
        }
        foreach ($t in $Cfg.security.remote_tools) { if ($i.Name -like $t) { $flags.Add('remote-control'); $sev = 2; break } }
        $isShell = $script:ShellSet.Contains($i.Name)
        if ($isShell -and $i.Cmd -and $i.Cmd -match $CradleRx -and -not $i.Protected -and $i.Cmd.IndexOf($Root, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and -not (Test-TrustedAncestor $i $byId)) {
            $flags.Add('hidden-script'); $sev = 2
            Send-Alert "cradle-$($i.Id)" 'Script downloading or running hidden/encoded code' ("{0} (PID {1}, started by {2}) runs: {3}" -f $i.Name, $i.Id, $pname, (Limit-Text $i.Cmd 220)) 'CRITICAL' 240
        }
        if ($isShell -and $parent -and $script:LureSet.Contains($parent.Name) -and $i.Cmd -notmatch 'chrome-extension://|moz-extension://|edge-extension://' -and -not $trusted) {
            $flags.Add('odd-parent'); $sev = [math]::Max($sev, 1)
            Send-Alert "oddparent-$($parent.Name)-$($i.Name)" 'A document or browser started a command shell' ("{0} started {1} (PID {2}): {3}. Normal use rarely does this - it is how malicious attachments and web pages run code." -f $parent.Name, $i.Name, $i.Id, (Limit-Text $i.Cmd 160)) 'WARN' 240
        }
        if ($pub -gt 0) { $flags.Add('internet') }
        if ($pub -gt 0 -and -not $i.HasWindow -and $unsigned -and -not $i.Protected -and -not $trusted) {
            $sev = [math]::Max($sev, 1)
            if ($W.alert_unsigned_internet -ne $false) { Send-Alert "unsnet-$($i.Path)" 'Unknown background program talking to the internet' ("{0} (PID {1}) has no window and no valid publisher signature, and is connected to {2} internet address(es): {3}. Path: {4}" -f $i.Name, $i.Id, $pub, ($remotes -join ', '), $i.Path) 'WARN' 720 }
        }
        if ($i.Path) { foreach ($s in @($sensorByPath[$i.Path.ToLower()])) { if ($s) { $flags.Add($s) } } }
        if ($trusted -and $sev -lt 2) { $sev = 0 }
        if ($i.Protected) { $sev = 0 }

        $row = [ordered]@{
            pid = $i.Id; ppid = [int]$i.Ppid; name = $i.Name; parent = $pname; path = [string]$i.Path; cmd = (Limit-Text $i.Cmd 600)
            ram_mb = [int]($i.Private / 1MB); cpu = $i.Cpu; io = $i.IoMBs; window = $i.HasWindow; protected = $i.Protected; trusted = $trusted
            signer = $(if ($e) { [string]$e.signer } else { '' }); sig = $(if ($e) { [string]$e.sig } else { 'no access' }); first_seen = $(if ($e) { [string]$e.first_seen } else { '' })
            started = $(if ($i.Created) { $i.Created.ToString('dd/MM HH:mm') } else { '' }); internet = $pub; lan = $lan; remotes = $remotes; flags = @($flags); sev = $sev
        }
        $rows.Add($row)
        if ($sev -ge 1) { $flagged.Add($row) }
    }
    $script:KnownSeeded = $true
    Save-Known

    if ($Slow) {
        try { Invoke-AutostartCheck } catch { Write-Log "autostart check: $($_.Exception.Message)" 'WARN' }
        try { $script:RemoteSettings = Get-RemoteAccessSettings } catch {}
    }

    # Full list only when the "All processes" window is open (or every 10 cycles), to stay cheap.
    $m = $null; $winOpen = [System.Threading.Mutex]::TryOpenExisting('Local\PCKeeperProcesses', [ref]$m); if ($m) { $m.Dispose() }
    if ($winOpen -or $Slow) {
        $o = [ordered]@{ updated = $now.ToString('yyyy-MM-ddTHH:mm:ss'); admin = $script:IsAdmin; processes = $rows.ToArray() }
        try { $o | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath "$ProcFile.tmp" -Encoding UTF8; Move-Item -LiteralPath "$ProcFile.tmp" -Destination $ProcFile -Force } catch {}
    }

    $today = $now.ToString('yyyy-MM-dd')
    $newToday = @($script:Known.Values | Where-Object { $_.is_new -and ([string]$_.first_seen).StartsWith($today) } | Sort-Object first_seen -Descending | Select-Object -First 12 |
                  ForEach-Object { [ordered]@{ name = [IO.Path]::GetFileName($_.path); path = $_.path; time = ([string]$_.first_seen).Substring(11, 5); signer = $_.signer; sig = $_.sig } })
    return [ordered]@{
        total = $rows.Count; background = @($rows | Where-Object { -not $_.window }).Count; internet = @($rows | Where-Object { $_.internet -gt 0 }).Count
        unsigned = @($rows | Where-Object { $_.flags -contains 'unsigned' }).Count; sig_pending = $script:SigQueue.Count
        flagged = @($flagged | Sort-Object { - $_.sev } | Select-Object -First 15 | ForEach-Object { [ordered]@{ pid = $_.pid; name = $_.name; parent = $_.parent; path = $_.path; flags = $_.flags; sev = $_.sev; internet = $_.internet; signer = $_.signer } })
        sensors = $sensors; new_programs = $newToday; autostart_changes = @($script:AutoNew); remote_settings = $script:RemoteSettings
    }
}
