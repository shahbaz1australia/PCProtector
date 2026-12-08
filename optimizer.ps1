# optimizer.ps1 - system + browser recommendations for PCKeeper (dot-sourced by pckeeper.ps1).
# Every recommendation has: id, area, title, detail, and optionally check/apply/undo.
#   status: applied | recommended | needs_admin | tip | ok
# Safe, reversible items listed in config.optimizer.auto_apply are applied ONCE automatically;
# if you press Undo they are never re-applied. Nothing here touches producthouserunner.

$EdgePol   = 'HKCU:\Software\Policies\Microsoft\Edge'
$RunKey    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$ApprRun   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$ApprFold  = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'
$StartFold = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'

function Get-RegVal($path, $name) { try { return (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { return $null } }
function Set-EdgePolicy($name, [int]$value) {
    if (-not (Test-Path $EdgePol)) { New-Item -Path $EdgePol -Force -ErrorAction Stop | Out-Null }
    Set-ItemProperty -LiteralPath $EdgePol -Name $name -Value $value -Type DWord -ErrorAction Stop
    if ((Get-RegVal $EdgePol $name) -ne $value) { throw "could not write Edge policy $name (needs admin)" }
}
function Remove-EdgePolicy($name) { Remove-ItemProperty -LiteralPath $EdgePol -Name $name -ErrorAction SilentlyContinue }
function Get-EdgeStatus([bool]$isSet) { if ($isSet) { return 'applied' }; if ($script:IsAdmin) { return 'recommended' }; return 'needs_admin' }
# PowerShell unrolls a byte[] returned from a function into object[], so test the first byte, not the type.
# StartupApproved: first byte even (02/06) = enabled, odd (03/07) = disabled.
function Test-StartupDisabled($key, $name) { $v = @(Get-RegVal $key $name); return ($v.Count -ge 1 -and $null -ne $v[0] -and ([int]$v[0] -band 1) -eq 1) }
function Set-StartupState($key, $name, [bool]$enabled) {
    if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
    $b = [byte[]](3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0); if ($enabled) { $b[0] = 2 }
    Set-ItemProperty -LiteralPath $key -Name $name -Value $b -Type Binary -ErrorAction Stop
}
function Get-PowerAc([string]$sub, [string]$setting) {
    $o = powercfg /query SCHEME_CURRENT $sub $setting 2>$null | Select-String 'Current AC Power Setting Index: (0x[0-9a-f]+)'
    if ($o) { return [Convert]::ToInt32($o.Matches[0].Groups[1].Value, 16) }; return $null
}

# Startup entries worth a look (name in Run key or .lnk in Startup folder) -> why
$script:StartupNotes = @{
    'VoicemodV3'                = 'Voicemod keeps ~3.7 GB in the background (its QtWebEngine UI). Start it only when you record.'
    'MicrosoftEdgeAutoLaunch_*' = 'Pre-loads Edge at logon (Startup boost) - holds RAM even when you are not browsing.'
    'ScreenRec'                 = 'Screen recorder resident in the tray.'
    'CometUpdaterTaskUser*'     = 'Perplexity Comet browser updater waking at logon.'
    'Comet.lnk'                 = 'Starts the Comet browser at logon - a second Chromium browser using RAM.'
    'HeyClicky'                 = 'HeyClicky starts at logon.'
    'JBL QuantumENGINE'         = 'JBL headset software - only needed for headset EQ/surround.'
    'Synology Image Assistant'  = 'Synology photo indexer - CPU/disk work in the background.'
    'Microsoft.Lists'           = 'OneDrive Lists sync service.'
    'WorkBuddy*'                = 'WorkBuddy companion app starts at logon.'
}

function Get-Recommendations {
    $L = New-Object System.Collections.Generic.List[object]
    function Add-Rec([hashtable]$h) { if (-not $h.status) { $h.status = 'tip' }; $L.Add([pscustomobject]$h) }

    # ---------------- browser (Edge policies, per-user, reversible) ----------------
    $st = Get-RegVal $EdgePol 'SleepingTabsEnabled'; $to = Get-RegVal $EdgePol 'SleepingTabsTimeout'
    Add-Rec @{ id = 'edge_sleeping_tabs'; area = 'Browser'; title = 'Edge: put idle tabs to sleep after 5 min'
               detail = 'Admin needed (Edge reads these as policies; Edge will then say "managed by your organization" - that is just this setting). Or set it yourself: edge://settings/system. Sleeping tabs release their RAM/CPU; they reload when you click them. Takes effect after Edge restarts.'
               status = (Get-EdgeStatus ($st -eq 1 -and $to -eq 300)); can_apply = $script:IsAdmin }
    $sb = Get-RegVal $EdgePol 'StartupBoostEnabled'
    Add-Rec @{ id = 'edge_startup_boost_off'; area = 'Browser'; title = 'Edge: turn off Startup boost'
               detail = 'Stops Edge pre-loading at logon and staying resident.'
               status = (Get-EdgeStatus ($sb -eq 0)); can_apply = $script:IsAdmin }
    $bg = Get-RegVal $EdgePol 'BackgroundModeEnabled'
    Add-Rec @{ id = 'edge_background_off'; area = 'Browser'; title = 'Edge: do not keep running after you close it'
               detail = 'Turns off "Continue running background extensions and apps when Edge is closed".'
               status = (Get-EdgeStatus ($bg -eq 0)); can_apply = $script:IsAdmin }
    $edge = @(Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -Property ProcessId, CommandLine -ErrorAction SilentlyContinue)
    if ($edge.Count) {
        $ext = @($edge | Where-Object { $_.CommandLine -match '--extension-process' })
        $extMb = 0; foreach ($e in $ext) { $p = Get-Process -Id $e.ProcessId -ErrorAction SilentlyContinue; if ($p) { $extMb += $p.PrivateMemorySize64 / 1MB } }
        $rend = @(); foreach ($e in ($edge | Where-Object { $_.CommandLine -match '--type=renderer' -and $_.CommandLine -notmatch '--extension-process' })) { $p = Get-Process -Id $e.ProcessId -ErrorAction SilentlyContinue; if ($p) { $rend += [int]($p.PrivateMemorySize64 / 1MB) } }
        $big = @($rend | Sort-Object -Descending | Select-Object -First 3)
        Add-Rec @{ id = 'edge_heavy_tabs'; area = 'Browser'; title = "Edge: $($rend.Count) tab processes, biggest $($big -join ' / ') MB"
                   detail = 'Press Shift+Esc in Edge, sort by Memory, close or sleep the top tabs. Video, dashboards and web-apps (YouTube Studio, Gmail, ChatGPT) are the usual heavy ones.' }
        Add-Rec @{ id = 'edge_extensions'; area = 'Browser'; title = ("Edge: {0} extensions using {1:N0} MB" -f $ext.Count, $extMb)
                   detail = 'Open edge://extensions and remove or disable the ones you do not use daily (each runs as its own process).' }
        Add-Rec @{ id = 'edge_efficiency'; area = 'Browser'; title = 'Edge: Efficiency mode on'
                   detail = 'edge://settings/system -> "Efficiency mode" -> on (Maximum savings). Also lower "Put inactive tabs to sleep" there if you want it faster than 5 min.' }
    }

    # ---------------- startup apps ----------------
    $run = Get-ItemProperty -LiteralPath $RunKey -ErrorAction SilentlyContinue
    if ($run) {
        foreach ($p in $run.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            $note = $null; foreach ($k in $script:StartupNotes.Keys) { if ($p.Name -like $k) { $note = $script:StartupNotes[$k]; break } }
            if (-not $note) { continue }
            $dis = Test-StartupDisabled $ApprRun $p.Name
            Add-Rec @{ id = "startup_run|$($p.Name)"; area = 'Startup'; title = "Don't start '$($p.Name -replace '_[0-9A-F]{16,}$','')' at logon"
                       detail = "$note Same as Task Manager > Startup apps > Disable; the app still works when you open it."
                       status = $(if ($dis) { 'applied' } else { 'recommended' }); can_apply = $true }
        }
    }
    foreach ($f in (Get-ChildItem -LiteralPath $StartFold -Filter *.lnk -ErrorAction SilentlyContinue)) {
        if ($f.Name -like 'Ollama*') { continue }   # the runner needs Ollama
        $note = $null; foreach ($k in $script:StartupNotes.Keys) { if ($f.Name -like $k) { $note = $script:StartupNotes[$k]; break } }
        if (-not $note) { continue }
        $dis = Test-StartupDisabled $ApprFold $f.Name
        Add-Rec @{ id = "startup_folder|$($f.Name)"; area = 'Startup'; title = "Don't start '$($f.BaseName)' at logon"; detail = $note
                   status = $(if ($dis) { 'applied' } else { 'recommended' }); can_apply = $true }
    }

    # ---------------- system ----------------
    $aspm = Get-PowerAc 'SUB_PCIEXPRESS' 'ASPM'
    if ($null -ne $aspm) {
        Add-Rec @{ id = 'power_aspm_off'; area = 'System'; title = 'PCIe power saving (ASPM) off while plugged in'
                   detail = 'Stops the PCIe links to both GPUs dropping into low-power states between jobs - removes small wake-up stalls. No effect on sleep.'
                   status = $(if ($aspm -eq 0) { 'applied' } else { 'recommended' }); can_apply = $true }
    }
    $sleep = Get-PowerAc 'SUB_SLEEP' 'STANDBYIDLE'
    if ($sleep -and $sleep -gt 0) {
        Add-Rec @{ id = 'power_never_sleep'; area = 'System'; title = 'Never sleep while plugged in'; detail = "PC is set to sleep after $([int]($sleep/60)) min - would kill overnight renders."; status = 'recommended'; can_apply = $true }
    }
    $hib = Get-ChildItem -LiteralPath "$env:SystemDrive\" -Force -Filter 'hiberfil.sys' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($hib) {
        Add-Rec @{ id = 'hibernate_off'; area = 'System'; title = ("Turn off hibernation (frees {0:N1} GB on C:)" -f ($hib.Length / 1GB))
                   detail = 'You never hibernate (render box). Also disables Fast Startup, which avoids stale-driver issues after shutdown. Needs admin: powercfg /h off'
                   status = $(if ($script:IsAdmin) { 'recommended' } else { 'needs_admin' }); can_apply = $script:IsAdmin }
    }
    $up = (Get-Date) - (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime).LastBootUpTime
    if ($up.TotalDays -ge 7) {
        Add-Rec @{ id = 'reboot'; area = 'System'; title = ("Restart soon - up {0:N0} days" -f $up.TotalDays)
                   detail = 'Long uptime fragments the NVIDIA driver/kernel memory (your kernel pools are ~4 GB). Reboot right after a runner drain (after 23:55, before the 00:05 tick) - PCKeeper will not do this for you.' }
    }
    $doMode = Get-RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' 'DODownloadMode'
    if ($doMode -ne 0 -and $doMode -ne 1 -and $doMode -ne 99 -and $doMode -ne 100) {
        Add-Rec @{ id = 'delivery_opt_lan'; area = 'System'; title = 'Stop uploading Windows updates to strangers'
                   detail = 'Delivery Optimization can upload update files to other PCs on the internet. Settings > Windows Update > Advanced > Delivery Optimization > "Allow downloads from other PCs" OFF (or LAN only).'
                   status = $(if ($script:IsAdmin) { 'recommended' } else { 'needs_admin' }); can_apply = $script:IsAdmin }
    }
    Add-Rec @{ id = 'search_index'; area = 'System'; title = 'Keep Windows Search out of render folders'
               detail = 'Settings > Privacy & security > Searching Windows > Excluded folders: add D:\ComfyUI\output, D:\ComfyUI\temp and each pipeline''s output folder. Stops the indexer chewing through thousands of new frames.' }
    Add-Rec @{ id = 'power_mode'; area = 'System'; title = 'Power mode: Best performance'
               detail = 'Settings > System > Power > Power mode -> Best performance. Keeps the Ryzen 9 7900 boosting for CPU-side pipeline steps (TTS, ffmpeg).' }
    Add-Rec @{ id = 'ram_upgrade'; area = 'Hardware'; title = 'RAM: 64 GB is the real limit'
               detail = 'Commit peaked ~95 GB on 63 GB physical. MSI X670E Gaming Plus WiFi is DDR5-only; 2 slots free. 2x64 GB DDR5 (keeps speed) or 2 more Kingston KF560C36-32 (expect ~5200 with 4 sticks).' }
    # ---------------- privacy: tracking cookies ----------------
    $bc = Get-RegVal $EdgePol 'BlockThirdPartyCookies'
    Add-Rec @{ id = 'edge_block_3p_cookies'; area = 'Privacy'; title = 'Edge: block third-party (tracking) cookies'
               detail = 'Stops other sites embedded in a page (ads, trackers) from setting or reading cookies. Normal logins keep working; a few embedded sign-in widgets may need an exception.'
               status = (Get-EdgeStatus ($bc -eq 1)); can_apply = $script:IsAdmin }
    if (Test-Path "$env:LOCALAPPDATA\Google\Chrome\User Data") {
        $cc = Get-RegVal 'HKCU:\Software\Policies\Google\Chrome' 'BlockThirdPartyCookies'
        Add-Rec @{ id = 'chrome_block_3p_cookies'; area = 'Privacy'; title = 'Chrome: block third-party (tracking) cookies'; detail = 'Same as above for Chrome.'
                   status = (Get-EdgeStatus ($cc -eq 1)); can_apply = $script:IsAdmin }
    }
    return $L
}

function Invoke-Recommendation([string]$Id, [string]$Mode) {
    $apply = ($Mode -eq 'apply')
    try {
        switch -wildcard ($Id) {
            'edge_sleeping_tabs'     { if ($apply) { Set-EdgePolicy 'SleepingTabsEnabled' 1; Set-EdgePolicy 'SleepingTabsTimeout' 300 } else { Remove-EdgePolicy 'SleepingTabsEnabled'; Remove-EdgePolicy 'SleepingTabsTimeout' } }
            'edge_startup_boost_off' { if ($apply) { Set-EdgePolicy 'StartupBoostEnabled' 0 } else { Remove-EdgePolicy 'StartupBoostEnabled' } }
            'edge_background_off'    { if ($apply) { Set-EdgePolicy 'BackgroundModeEnabled' 0 } else { Remove-EdgePolicy 'BackgroundModeEnabled' } }
            'edge_block_3p_cookies'  { if ($apply) { Set-EdgePolicy 'BlockThirdPartyCookies' 1 } else { Remove-EdgePolicy 'BlockThirdPartyCookies' } }
            'chrome_block_3p_cookies' {
                $k = 'HKCU:\Software\Policies\Google\Chrome'
                if ($apply) { if (-not (Test-Path $k)) { New-Item -Path $k -Force -ErrorAction Stop | Out-Null }; Set-ItemProperty -LiteralPath $k -Name BlockThirdPartyCookies -Value 1 -Type DWord -ErrorAction Stop }
                else { Remove-ItemProperty -LiteralPath $k -Name BlockThirdPartyCookies -ErrorAction SilentlyContinue }
            }
            'startup_run|*'          { Set-StartupState $ApprRun ($Id.Split('|', 2)[1]) (-not $apply) }
            'startup_folder|*'       { Set-StartupState $ApprFold ($Id.Split('|', 2)[1]) (-not $apply) }
            'power_aspm_off'         { $v = 0; if (-not $apply) { $v = 1 }; powercfg /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM $v; if ($LASTEXITCODE) { throw "powercfg exit $LASTEXITCODE (needs admin?)" }; powercfg /setactive SCHEME_CURRENT }
            'power_never_sleep'      { if ($apply) { powercfg /change standby-timeout-ac 0 } else { powercfg /change standby-timeout-ac 30 } }
            'hibernate_off'          { if ($apply) { powercfg /h off } else { powercfg /h on }; if ($LASTEXITCODE) { throw "powercfg exit $LASTEXITCODE (needs admin)" } }
            'delivery_opt_lan'       { $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'; if ($apply) { New-Item $k -Force | Out-Null; Set-ItemProperty $k DODownloadMode 1 -Type DWord } else { Remove-ItemProperty $k DODownloadMode -ErrorAction SilentlyContinue } }
            default { throw "no automatic action for '$Id' - follow the tip by hand" }
        }
        $verb = 'Applied'; if (-not $apply) { $verb = 'Undid' }
        Write-Action "$verb optimisation: $Id"
        if (-not $script:State.ContainsKey('opt_undone')) { $script:State.opt_undone = @() }
        if ($apply) { $script:State.opt_undone = @($script:State.opt_undone | Where-Object { $_ -ne $Id }) } else { $script:State.opt_undone = @(@($script:State.opt_undone) + $Id | Select-Object -Unique) }
        Save-State
        return $true
    } catch { Write-Log "optimisation $Mode $Id failed: $($_.Exception.Message)" 'WARN'; Send-Alert "opt-fail-$Id" 'Could not apply setting' "$Id : $($_.Exception.Message)" 'INFO' 1; return $false }
}

function Invoke-AutoOptimize($recs) {
    $undone = @(); if ($script:State.ContainsKey('opt_undone')) { $undone = @($script:State.opt_undone) }
    $done = @(); if ($script:State.ContainsKey('opt_auto_done')) { $done = @($script:State.opt_auto_done) }
    foreach ($r in $recs) {
        if ($r.status -ne 'recommended' -or -not $r.can_apply) { continue }
        $match = $false; foreach ($pat in $Cfg.optimizer.auto_apply) { if ($r.id -like $pat) { $match = $true; break } }
        if (-not $match -or $undone -contains $r.id -or $done -contains $r.id) { continue }
        if ($DryRun) { Write-Log "DRYRUN would auto-apply $($r.id)"; continue }
        if (Invoke-Recommendation $r.id 'apply') { $done += $r.id; $r.status = 'applied' }
    }
    $script:State.opt_auto_done = $done; Save-State
}

# ---------------- log insights ----------------
function Get-LogInsights {
    $out = New-Object System.Collections.Generic.List[object]
    $rl = Join-Path $Cfg.runner.root ("logs\runner-{0}.log" -f (Get-Date -Format 'yyyy-MM-dd'))
    if (Test-Path $rl) {
        $groups = @{}
        foreach ($line in (Get-Content $rl -Tail 3000 -ErrorAction SilentlyContinue)) {
            if ($line -notmatch '^(\S+ \S+)\s+\[(WARN|ERROR)\]\s+(.*)$') { continue }
            $t = $Matches[1]; $lvl = $Matches[2]; $msg = $Matches[3]
            if ($msg -match '^PCKeeper asked') { continue }
            $key = ($msg -replace '\d+', '#'); if ($key.Length -gt 90) { $key = $key.Substring(0, 90) }
            if (-not $groups.ContainsKey($key)) { $groups[$key] = @{ n = 0; last = ''; level = $lvl; sample = $msg } }
            $groups[$key].n++; $groups[$key].last = $t.Substring(11, 5); $groups[$key].sample = $msg
        }
        foreach ($k in ($groups.Keys | Sort-Object { $groups[$_].n } -Descending | Select-Object -First 6)) {
            $g = $groups[$k]; $hint = ''
            if ($g.sample -match 'ollama CPU-only') { $hint = 'Ollama could not fit on the 4060 Ti (Flux cache on :8189 was filling it), so vision-QC ran on the CPU and system RAM. The 4060 Ti is free again since :8189 was unloaded - if this keeps repeating, the runner should free :8189 before QC.' }
            elseif ($g.sample -match 'ComfyUI :\d+ down - starting') { $hint = 'Runner restarted ComfyUI (normal at program switch; frequent repeats = crashes).' }
            $out.Add([ordered]@{ source = 'runner'; level = $g.level.ToLower(); count = $g.n; last = $g.last; text = $g.sample; hint = $hint })
        }
    }
    if (Test-Path $AlertFile) {
        $today = (Get-Date).ToString('yyyy-MM-dd')
        $al = @(Get-Content $AlertFile -Tail 500 | Where-Object { $_ -like "$today*" })
        foreach ($g in ($al | ForEach-Object { if ($_ -match '\] (.+?) ::') { $Matches[1] } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 4)) {
            $out.Add([ordered]@{ source = 'pckeeper'; level = 'info'; count = $g.Count; last = ''; text = "$($g.Name) (alerted $($g.Count)x today)"; hint = '' })
        }
    }
    return ,$out.ToArray()
}
