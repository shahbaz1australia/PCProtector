# guard.ps1 - "power to stop it" for PCKeeper (dot-sourced by pckeeper.ps1; needs admin for most actions).
#   * One-click blocks: block an IP, cut a program off the network, close SMB file sessions,
#     turn off Remote Desktop / Remote Assistance / WinRM / SSH server / Remote Registry.
#   * LOCKDOWN: refuse every inbound connection, end remote sessions, stop remote tools. Reversible.
#   * Cookie/password theft watch: Windows audits every read of the browsers' cookie, password and
#     key files; any program that is not the browser itself -> CRITICAL alert + one-click Block.
#   * Browser extensions that can read your cookies / every site -> listed, one-click Block (policy).
#   * Clear a browser's cookies (logs you out everywhere) after a suspected theft.
# Every firewall rule PCKeeper makes is in group "PCKeeper" and listed in the dashboard with Unblock.

$FwGroup = 'PCKeeper'
$FsAuditGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'   # auditpol subcategory "File System"
$script:Guard = [ordered]@{ blocks = @(); lockdown = $false; cookie_events = @(); extensions = @(); cookie_audit = 'off'; last_action = '' }
$script:CookieSince = (Get-Date).AddMinutes(-2)
$script:CookieEvents = New-Object System.Collections.ArrayList

$script:BrowserDefs = @(
    @{ id = 'edge';    name = 'Edge';    proc = 'msedge';  data = "$env:LOCALAPPDATA\Microsoft\Edge\User Data";               policy = 'HKCU:\Software\Policies\Microsoft\Edge' }
    @{ id = 'chrome';  name = 'Chrome';  proc = 'chrome';  data = "$env:LOCALAPPDATA\Google\Chrome\User Data";                policy = 'HKCU:\Software\Policies\Google\Chrome' }
    @{ id = 'brave';   name = 'Brave';   proc = 'brave';   data = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data";  policy = 'HKCU:\Software\Policies\BraveSoftware\Brave' }
    @{ id = 'firefox'; name = 'Firefox'; proc = 'firefox'; data = "$env:APPDATA\Mozilla\Firefox\Profiles";                    policy = $null }
)
# Programs allowed to read browser secrets: the browsers themselves (incl. their helper services) and Defender.
$SecretReaderOk = '(?i)\\(Microsoft\\Edge|Microsoft\\EdgeWebView|Microsoft\\EdgeUpdate|Google\\Chrome|Google\\GoogleUpdater|BraveSoftware|Mozilla Firefox|Opera|Vivaldi)\\|\\Windows Defender\\|\\Microsoft\\Windows Defender\\|\\MsMpEng\.exe$|^System$'

function Get-SecretFiles {
    $files = @()
    foreach ($b in $script:BrowserDefs) {
        if (-not (Test-Path -LiteralPath $b.data)) { continue }
        if ($b.id -eq 'firefox') {
            foreach ($p in (Get-ChildItem -LiteralPath $b.data -Directory -ErrorAction SilentlyContinue)) {
                foreach ($n in 'cookies.sqlite', 'logins.json', 'key4.db') { $f = Join-Path $p.FullName $n; if (Test-Path -LiteralPath $f) { $files += [pscustomobject]@{ browser = $b.name; path = $f } } }
            }
            continue
        }
        $ls = Join-Path $b.data 'Local State'; if (Test-Path -LiteralPath $ls) { $files += [pscustomobject]@{ browser = $b.name; path = $ls } }
        foreach ($p in (Get-ChildItem -LiteralPath $b.data -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
            foreach ($rel in 'Network\Cookies', 'Login Data', 'Web Data') { $f = Join-Path $p.FullName $rel; if (Test-Path -LiteralPath $f) { $files += [pscustomobject]@{ browser = $b.name; path = $f } } }
        }
    }
    return $files
}

# Make Windows log every read of the browser secret files (SACL) - only those files, so the log stays small.
function Enable-CookieAudit {
    if (-not $script:IsAdmin) { $script:Guard.cookie_audit = 'needs admin'; return }
    try {
        $cur = (& auditpol /get /subcategory:$FsAuditGuid /r 2>$null | ConvertFrom-Csv | Select-Object -First 1).'Inclusion Setting'
        if ($cur -notmatch 'Success') { & auditpol /set /subcategory:$FsAuditGuid /success:enable /failure:enable | Out-Null; Write-Action 'Enabled Windows file auditing (only files PCKeeper marks are logged)' }
    } catch { $script:Guard.cookie_audit = "auditpol failed: $($_.Exception.Message)"; return }
    $n = 0; $everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
    $rights = [Security.AccessControl.FileSystemRights]'ReadData'
    foreach ($f in (Get-SecretFiles)) {
        try {
            $acl = Get-Acl -LiteralPath $f.path -Audit
            $has = $acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone -and ($_.FileSystemRights -band $rights) }
            if (-not $has) {
                $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($everyone, $rights, 'Success, Failure')))
                Set-Acl -LiteralPath $f.path -AclObject $acl; $n++
            }
        } catch { Write-Log "audit rule on $($f.path): $($_.Exception.Message)" 'WARN' }
    }
    if ($n) { Write-Action "Now watching $n browser cookie/password files for theft" }
    $script:Guard.cookie_audit = 'on'
    $script:Guard.secret_files = @(Get-SecretFiles).Count
}

function Invoke-CookieWatch($info) {
    if (-not $script:IsAdmin -or $script:Guard.cookie_audit -ne 'on') { return }
    $since = $script:CookieSince.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); $script:CookieSince = Get-Date
    $xp = "*[System[(EventID=4663 or EventID=4656) and TimeCreated[@SystemTime>='$since']]]"
    try { $evs = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 500 -ErrorAction Stop) } catch { return }
    foreach ($e in $evs) {
        $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        $obj = [string]$d['ObjectName']; $proc = [string]$d['ProcessName']
        if ($obj -notmatch '(?i)\\(Cookies|Login Data|Web Data|Local State|cookies\.sqlite|logins\.json|key4\.db)$') { continue }
        if ($proc -match $SecretReaderOk) { continue }
        $procId = 0; try { $procId = [Convert]::ToInt32(([string]$d['ProcessId']), 16) } catch {}
        $what = 'cookies (website logins)'; if ($obj -match 'Login Data|logins\.json|key4\.db') { $what = 'saved PASSWORDS' } elseif ($obj -match 'Local State') { $what = 'encryption KEY for passwords/cookies' } elseif ($obj -match 'Web Data') { $what = 'autofill/card data' }
        $failed = ($e.Id -eq 4656 -and $e.KeywordsDisplayNames -contains 'Audit Failure')
        $rec = [ordered]@{ time = $e.TimeCreated.ToString('dd/MM HH:mm:ss'); process = $proc; pid = $procId; file = $obj; what = $what; blocked_by_windows = $failed }
        Add-Recent $script:CookieEvents $rec 15
        Send-Alert "cookie-$proc-$what" 'Program tried to read your browser secrets' ("{0} (PID {1}) {2} your browser {3}: {4}. This is what password/cookie stealers do. Use 'Close + block' in the dashboard, then clear cookies and change passwords if you did not expect it." -f [IO.Path]::GetFileName($proc), $procId, $(if ($failed) { 'TRIED to read (was denied)' } else { 'READ' }), $what, $obj) 'CRITICAL' 60
    }
}

# Extensions that can read cookies or every website.
function Get-ExtensionRisk {
    $out = @()
    foreach ($b in $script:BrowserDefs) {
        if ($b.id -eq 'firefox' -or -not (Test-Path -LiteralPath $b.data)) { continue }
        $blocked = @(); if ($b.policy) { $blk = Get-ItemProperty -LiteralPath (Join-Path $b.policy 'ExtensionInstallBlocklist') -ErrorAction SilentlyContinue; if ($blk) { $blocked = @($blk.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [string]$_.Value }) } }
        $seen = @{}
        foreach ($m in (Get-ChildItem -Path (Join-Path $b.data '*\Extensions\*\*\manifest.json') -ErrorAction SilentlyContinue)) {
            $id = $m.Directory.Parent.Name; if ($seen.ContainsKey($id)) { continue }; $seen[$id] = 1
            try { $j = Get-Content -LiteralPath $m.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } catch { continue }
            $perms = @(@($j.permissions) + @($j.host_permissions) + @($j.optional_permissions) | Where-Object { $_ -is [string] })
            foreach ($cs in @($j.content_scripts)) { $perms += @($cs.matches) }
            $allSites = [bool]($perms | Where-Object { $_ -in '<all_urls>', '*://*/*', 'http://*/*', 'https://*/*' })
            $cookies = $perms -contains 'cookies'
            $risk = @(); if ($cookies) { $risk += 'reads cookies' }; if ($allSites) { $risk += 'sees every website' }
            foreach ($p in 'webRequest', 'debugger', 'nativeMessaging', 'proxy', 'clipboardRead') { if ($perms -contains $p) { $risk += $p } }
            if (-not $risk.Count) { continue }
            $name = [string]$j.name
            if ($name -match '^__MSG_(.+)__$') {
                $key = $Matches[1]; $loc = $j.default_locale; if (-not $loc) { $loc = 'en' }
                foreach ($l in @('en', 'en_US', $loc)) { $mf = Join-Path $m.DirectoryName "_locales\$l\messages.json"; if (Test-Path -LiteralPath $mf) { try { $msgs = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json; $hit = $msgs.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1; if ($hit) { $name = $hit.Value.message; break } } catch {} } }
            }
            $level = 'info'; if ($cookies -and $allSites) { $level = 'high' } elseif ($cookies -or $allSites) { $level = 'medium' }
            $out += [ordered]@{ browser = $b.name; browser_id = $b.id; id = $id; name = $name; version = [string]$j.version; risk = ($risk -join ', '); level = $level; blocked = ($blocked -contains $id) }
        }
    }
    return @($out | Sort-Object @{ e = { @{ high = 0; medium = 1; info = 2 }[$_.level] } }, browser, name)
}

function Get-GuardBlocks {
    try {
        return @(Get-NetFirewallRule -Group $FwGroup -ErrorAction Stop | ForEach-Object {
            [ordered]@{ name = $_.Name; title = $_.DisplayName; direction = [string]$_.Direction; created = [string]$_.Description }
        })
    } catch { return @() }
}

function Update-GuardState([bool]$Slow) {
    if ($Slow) {
        $script:Guard.blocks = @(Get-GuardBlocks)
        try { $script:Guard.lockdown = [bool](@(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { [string]$_.AllowInboundRules -eq 'False' }).Count) } catch {}
        Enable-CookieAudit
    }
    if ($Slow -or $null -eq $script:LastExtScan -or ((Get-Date) - $script:LastExtScan).TotalMinutes -ge 60) {
        try {
            $script:Guard.extensions = @(Get-ExtensionRisk); $script:LastExtScan = Get-Date
            foreach ($x in $script:Guard.extensions) { if ($x.level -eq 'high' -and -not $x.blocked) { Send-Alert "ext-$($x.id)" 'Browser extension can read your cookies on every site' ("{0} extension '{1}' ({2}). If you do not know it or use it daily, press Block in the dashboard." -f $x.browser, $x.name, $x.risk) 'WARN' 10080 } }
        } catch { Write-Log "extension scan: $($_.Exception.Message)" 'WARN' }
    }
    $script:Guard.cookie_events = @($script:CookieEvents)
}

function New-GuardRule([string]$Name, [string]$Title, [hashtable]$Extra) {
    foreach ($dir in 'Inbound', 'Outbound') {
        $p = @{ Name = "$Name-$dir"; DisplayName = "$Title ($dir)"; Group = $FwGroup; Direction = $dir; Action = 'Block'; Enabled = 'True'; Profile = 'Any'; Description = "PCKeeper $((Get-Date).ToString('yyyy-MM-dd HH:mm'))" }
        foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
        Remove-NetFirewallRule -Name "$Name-$dir" -ErrorAction SilentlyContinue
        New-NetFirewallRule @p -ErrorAction Stop | Out-Null
    }
}

# Returns $true when the command was a guard command.
function Invoke-GuardCommand($c, $lastInfo) {
    $cmd = [string]$c.cmd
    $known = 'block_ip', 'block_program', 'unblock', 'close_smb', 'remote_off', 'lockdown', 'end_lockdown', 'block_extension', 'unblock_extension', 'clear_cookies'
    if ($known -notcontains $cmd) { return $false }
    if (-not $script:IsAdmin) { Send-Alert "guard-noadmin-$cmd" 'Needs admin' "PCKeeper is not running as admin, so it cannot $cmd. Run seal.ps1 (or install.ps1) as admin." 'WARN' 1; return $true }
    if ($DryRun) { Write-Log "DRYRUN guard $cmd"; return $true }
    try {
        switch ($cmd) {
            'block_ip' {
                $ip = [string]$c.ip; if ($ip -notmatch '^[0-9a-fA-F:.]+$') { throw "bad IP '$ip'" }
                New-GuardRule ("PCKeeper-ip-" + ($ip -replace '[:.]', '_')) "PCKeeper: block $ip" @{ RemoteAddress = $ip }
                Write-Action "Blocked all traffic to/from $ip (firewall)"
            }
            'block_program' {
                $path = [string]$c.path; if (-not (Test-Path -LiteralPath $path)) { throw "program not found: $path" }
                $t = $lastInfo | Where-Object { $_.Path -eq $path } | Select-Object -First 1
                if ($t -and ($t.Protected -or $t.NeverKill)) { throw "$([IO.Path]::GetFileName($path)) belongs to the runner or Windows - not blocked" }
                $h = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($path.ToLower())))).Hash.Substring(0, 12)
                New-GuardRule "PCKeeper-prog-$h" "PCKeeper: block $([IO.Path]::GetFileName($path)) from the network" @{ Program = $path }
                Write-Action "Cut $path off the network (firewall)"
                if ($c.kill) { Get-Process | Where-Object { $_.Path -eq $path } | Stop-Process -Force -ErrorAction SilentlyContinue; Write-Action "Closed $([IO.Path]::GetFileName($path))" }
            }
            'unblock' {
                $n = [string]$c.name; if ($n -notlike 'PCKeeper-*') { throw 'only PCKeeper rules can be removed here' }
                $base = $n -replace '-(Inbound|Outbound)$', ''
                Remove-NetFirewallRule -Name "$base-Inbound", "$base-Outbound" -ErrorAction SilentlyContinue
                Write-Action "Removed block $base"
            }
            'close_smb' {
                $s = @(Get-SmbSession -ErrorAction Stop | Where-Object { -not $c.client -or $_.ClientComputerName -eq $c.client })
                $s | Close-SmbSession -Force -ErrorAction SilentlyContinue
                Write-Action "Disconnected $($s.Count) network file session(s) $($c.client)"
            }
            'remote_off' {
                switch ([string]$c.what) {
                    'rdp' {
                        Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 1 -Type DWord
                        Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
                        Write-Action 'Turned OFF Remote Desktop'
                    }
                    'assist' { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' fAllowToGetHelp 0 -Type DWord; Write-Action 'Turned OFF Remote Assistance' }
                    { $_ -in 'WinRM', 'sshd', 'RemoteRegistry' } { Stop-Service $_ -Force -ErrorAction Stop; Set-Service $_ -StartupType Disabled; Write-Action "Stopped and disabled $_" }
                    default { throw "unknown remote_off '$($c.what)'" }
                }
            }
            'lockdown' {
                $prev = @{}; foreach ($p in (Get-NetFirewallProfile)) { $prev[$p.Name] = @{ enabled = [string]$p.Enabled; inbound = [string]$p.DefaultInboundAction; allow = [string]$p.AllowInboundRules } }
                if (-not $script:State.ContainsKey('lockdown_prev') -or -not $script:State.lockdown_prev) { $script:State.lockdown_prev = $prev; Save-State }
                Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -AllowInboundRules False
                Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 1 -Type DWord
                Get-SmbSession -ErrorAction SilentlyContinue | Close-SmbSession -Force -ErrorAction SilentlyContinue
                foreach ($i in $lastInfo) { foreach ($t in $Cfg.security.remote_tools) { if ($i.Name -like $t -and -not $i.Protected) { Stop-Process -Id $i.Id -Force -ErrorAction SilentlyContinue; Write-Action "Lockdown: closed $($i.Name)" } } }
                Write-Action 'LOCKDOWN ON: all inbound connections refused, Remote Desktop off, file sessions closed, remote tools closed'
                Send-Alert 'lockdown' 'Lockdown is ON' 'Nobody outside can connect to this PC. Your own browsing and the runner (local) keep working. Press End lockdown in the dashboard when safe.' 'WARN' 1
            }
            'end_lockdown' {
                $prev = $script:State.lockdown_prev
                $pairs = @()
                if ($prev -is [hashtable]) { foreach ($k in $prev.Keys) { $pairs += , @($k, $prev[$k]) } } elseif ($prev) { foreach ($p in $prev.PSObject.Properties) { $pairs += , @($p.Name, $p.Value) } }
                if ($pairs.Count) { foreach ($pr in $pairs) { Set-NetFirewallProfile -Name $pr[0] -DefaultInboundAction ([string]$pr[1].inbound) -AllowInboundRules ([string]$pr[1].allow) } }
                else { Set-NetFirewallProfile -All -AllowInboundRules True }
                $script:State.lockdown_prev = $null; Save-State
                Write-Action 'Lockdown OFF: inbound firewall rules allowed again (Remote Desktop stays off)'
            }
            'block_extension' {
                $b = $script:BrowserDefs | Where-Object { $_.id -eq $c.browser } | Select-Object -First 1; if (-not $b -or -not $b.policy) { throw "cannot block extensions for $($c.browser)" }
                $id = [string]$c.id; if ($id -notmatch '^[a-p]{32}$') { throw "bad extension id $id" }
                $k = Join-Path $b.policy 'ExtensionInstallBlocklist'; if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
                $vals = Get-ItemProperty -LiteralPath $k; $nums = @($vals.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [int]$_.Name })
                if (-not ($vals.PSObject.Properties | Where-Object { $_.Value -eq $id })) { $next = 1; if ($nums.Count) { $next = ($nums | Measure-Object -Maximum).Maximum + 1 }; Set-ItemProperty -LiteralPath $k -Name "$next" -Value $id -Type String }
                Write-Action "Blocked $($b.name) extension $($c.name) ($id) - the browser disables it on next start"
                $script:LastExtScan = $null
            }
            'unblock_extension' {
                $b = $script:BrowserDefs | Where-Object { $_.id -eq $c.browser } | Select-Object -First 1
                $k = Join-Path $b.policy 'ExtensionInstallBlocklist'; $vals = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
                if ($vals) { foreach ($p in $vals.PSObject.Properties) { if ($p.Name -match '^\d+$' -and $p.Value -eq $c.id) { Remove-ItemProperty -LiteralPath $k -Name $p.Name } } }
                Write-Action "Unblocked $($b.name) extension $($c.id)"; $script:LastExtScan = $null
            }
            'clear_cookies' {
                $b = $script:BrowserDefs | Where-Object { $_.id -eq $c.browser } | Select-Object -First 1; if (-not $b) { throw "unknown browser $($c.browser)" }
                if (Get-Process -Name $b.proc -ErrorAction SilentlyContinue) { throw "close $($b.name) completely first (also from the tray), then press Clear cookies again" }
                $n = 0
                foreach ($f in (Get-SecretFiles | Where-Object { $_.browser -eq $b.name -and $_.path -match '(?i)\\(Cookies|cookies\.sqlite)$' })) {
                    foreach ($x in @($f.path, "$($f.path)-journal", "$($f.path)-wal", "$($f.path)-shm")) { if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Force; $n++ } }
                }
                Write-Action "Cleared $($b.name) cookies ($n files) - you are logged out of all websites in $($b.name)"
            }
        }
        $script:Guard.last_action = "$((Get-Date).ToString('HH:mm:ss')) OK: $cmd"
    } catch {
        $script:Guard.last_action = "$((Get-Date).ToString('HH:mm:ss')) FAILED: $cmd - $($_.Exception.Message)"
        Write-Log "guard $cmd failed: $($_.Exception.Message)" 'WARN'; Send-Alert "guard-fail-$cmd" 'Could not do that' "$cmd : $($_.Exception.Message)" 'INFO' 1
    }
    $script:Guard.blocks = @(Get-GuardBlocks)
    try { $script:Guard.lockdown = [bool](@(Get-NetFirewallProfile | Where-Object { [string]$_.AllowInboundRules -eq 'False' }).Count) } catch {}
    return $true
}
