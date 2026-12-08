#Requires -Version 5.1
<#
.SYNOPSIS
    PCKeeper popup dashboard. Reads bridge\pckeeper.json every 5 s; costs nothing when closed.
    Buttons never act on the runner directly - they drop commands for the monitor, and the
    monitor in turn only *asks* producthouserunner (bridge\to_runner) for anything ComfyUI.
#>
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$created = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\PCKeeperDashboard', [ref]$created)
if (-not $created) { return }   # already open

$Root = $PSScriptRoot
$BridgeFile = Join-Path $Root 'bridge\pckeeper.json'
$CmdDir = Join-Path $Root 'bridge\commands'
$conv = New-Object System.Windows.Media.BrushConverter
function B([string]$hex) { $conv.ConvertFromString($hex) }

$C = @{ bg = '#15171C'; card = '#1E2128'; text = '#E6E8EC'; dim = '#9AA1AD'; green = '#3DDC84'; amber = '#FFB454'; red = '#FF5C5C'; blue = '#5B8CFF'; purple = '#C77DFF' }
function LevelColor([string]$l) { switch -regex ($l) { 'crit|red' { return $C.red } 'warn|amber' { return $C.amber } 'green|ok|done' { return $C.green } default { return $C.dim } } }

$win = New-Object System.Windows.Window
$win.Title = 'PCKeeper'; $win.Width = 560; $win.Height = 860; $win.Background = B $C.bg; $win.Topmost = $true
$win.WindowStartupLocation = 'Manual'
$wa = [System.Windows.SystemParameters]::WorkArea; $win.Left = $wa.Right - 575; $win.Top = $wa.Top + 10

$dock = New-Object System.Windows.Controls.DockPanel
$bar = New-Object System.Windows.Controls.WrapPanel; $bar.Margin = '10,8,10,8'
[System.Windows.Controls.DockPanel]::SetDock($bar, 'Bottom')
$scroll = New-Object System.Windows.Controls.ScrollViewer; $scroll.VerticalScrollBarVisibility = 'Auto'
$panel = New-Object System.Windows.Controls.StackPanel; $panel.Margin = '12,8,12,8'
$scroll.Content = $panel
[void]$dock.Children.Add($bar); [void]$dock.Children.Add($scroll); $win.Content = $dock

function Send-Command([hashtable]$cmd) {
    $cmd.from = 'dashboard'
    $p = Join-Path $CmdDir ("{0}-{1}.json" -f (Get-Date -Format 'yyyyMMddHHmmssfff'), $cmd.cmd)
    $cmd | ConvertTo-Json -Compress | Set-Content -LiteralPath $p -Encoding UTF8
}
function New-Btn([string]$label, [scriptblock]$onClick, $tag = $null) {
    $b = New-Object System.Windows.Controls.Button
    $b.Content = $label; $b.Margin = '0,0,6,4'; $b.Padding = '8,3,8,3'; $b.Background = B $C.card; $b.Foreground = B $C.text; $b.BorderBrush = B '#3A3F4B'
    $b.Tag = $tag; $b.Add_Click($onClick); return $b
}
[void]$bar.Children.Add((New-Btn 'Ask runner to free idle ComfyUI' { Send-Command @{ cmd = 'free_comfy' }; $this.Content = 'Request queued for runner' }))
[void]$bar.Children.Add((New-Btn 'Clean temp + browser cache' { Send-Command @{ cmd = 'cleanup' }; $this.Content = 'Cleanup requested' }))
[void]$bar.Children.Add((New-Btn 'All processes...' { Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$(Join-Path $Root 'processes.ps1')`"" }))
[void]$bar.Children.Add((New-Btn 'Open logs' { Start-Process explorer.exe (Join-Path $Root 'logs') }))
function Ask([string]$msg) { return ([System.Windows.MessageBox]::Show($msg, 'PCKeeper', 'YesNo', 'Warning') -eq 'Yes') }
function SmallBtn([string]$label, [scriptblock]$onClick, $tag) { $b = New-Btn $label $onClick $tag; $b.Padding = '5,0,5,0'; $b.FontSize = 10; $b.Margin = '6,0,0,0'; return $b }
function LineWith([System.Windows.Controls.Panel]$parent, $text, [array]$buttons) {
    $sp = New-Object System.Windows.Controls.WrapPanel; $sp.Margin = '0,1,0,1'; $text.Margin = '0,0,0,0'; $text.MaxWidth = 380
    [void]$sp.Children.Add($text); foreach ($b in $buttons) { [void]$sp.Children.Add($b) }; [void]$parent.Children.Add($sp)
}

# Restart the monitor: ask it to exit, then start the scheduled task again once it has stopped.
$script:RestartTries = 0
$restartTimer = New-Object System.Windows.Threading.DispatcherTimer; $restartTimer.Interval = [TimeSpan]::FromSeconds(2)
$restartTimer.Add_Tick({
    $script:RestartTries++
    $t = Get-ScheduledTask -TaskPath '\PCKeeper\' -TaskName 'PCKeeper' -ErrorAction SilentlyContinue
    if ($t -and ([string]$t.State -ne 'Running' -or $script:RestartTries -ge 12)) {
        $restartTimer.Stop(); Start-ScheduledTask -TaskPath '\PCKeeper\' -TaskName 'PCKeeper' -ErrorAction SilentlyContinue
        $script:RestartBtn.Content = 'Restart PCKeeper'
    }
})
$script:RestartBtn = New-Btn 'Restart PCKeeper' { Send-Command @{ cmd = 'restart' }; $script:RestartTries = 0; $restartTimer.Start(); $this.Content = 'Restarting...' }
[void]$bar.Children.Add($script:RestartBtn)
$script:Relaunch = $false
[void]$bar.Children.Add((New-Btn 'Restart dashboard' { $script:Relaunch = $true; $win.Close() }))
$script:LockBtn = New-Btn 'LOCKDOWN' {
    if ($this.Tag -eq 'on') { if (Ask 'End lockdown? Inbound firewall rules will be allowed again (Remote Desktop stays off).') { Send-Command @{ cmd = 'end_lockdown' }; $this.Content = '...' } }
    elseif (Ask "LOCKDOWN this PC?`n`n- Every connection INTO this PC is refused (firewall)`n- Remote Desktop turned off`n- Network file sessions disconnected`n- Remote-control apps (AnyDesk, TeamViewer...) closed`n`nYour own internet, browsing and the runner (local) keep working.`nYou can end it with the same button.") { Send-Command @{ cmd = 'lockdown' }; $this.Content = '...' }
} 'off'
$script:LockBtn.Foreground = B $C.red; $script:LockBtn.FontWeight = 'Bold'
[void]$bar.Children.Add($script:LockBtn)
$pin = New-Object System.Windows.Controls.CheckBox; $pin.Content = 'Always on top'; $pin.IsChecked = $true; $pin.Foreground = B $C.dim; $pin.Margin = '4,4,0,0'
$pin.Add_Click({ $win.Topmost = [bool]$pin.IsChecked }); [void]$bar.Children.Add($pin)

function T([string]$text, [string]$color = $C.text, [double]$size = 12, [bool]$bold = $false, [string]$margin = '0,1,0,1') {
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = $text; $t.Foreground = B $color; $t.FontSize = $size; $t.TextWrapping = 'Wrap'; $t.Margin = $margin
    if ($bold) { $t.FontWeight = 'Bold' }; return $t
}
function Card([string]$title) {
    $bd = New-Object System.Windows.Controls.Border
    $bd.Background = B $C.card; $bd.CornerRadius = 6; $bd.Padding = '10,6,10,8'; $bd.Margin = '0,4,0,4'
    $sp = New-Object System.Windows.Controls.StackPanel; $bd.Child = $sp
    [void]$sp.Children.Add((T $title $C.blue 12 $true '0,0,0,4'))
    [void]$panel.Children.Add($bd); return $sp
}
function Bar([double]$pct, [string]$color) {
    $g = New-Object System.Windows.Controls.Grid; $g.Height = 10; $g.Margin = '0,2,0,4'; $g.Background = B '#2B2F38'
    $r = New-Object System.Windows.Shapes.Rectangle; $r.Fill = B $color; $r.HorizontalAlignment = 'Left'
    $r.Width = [math]::Max(0, [math]::Min(1, $pct / 100)) * 500
    [void]$g.Children.Add($r); return $g
}
function Row([System.Windows.Controls.Panel]$parent, [array]$cells) {
    $sp = New-Object System.Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'
    foreach ($c in $cells) { [void]$sp.Children.Add($c) }
    [void]$parent.Children.Add($sp)
}
function Cell([string]$text, [double]$w, [string]$color = $C.text, [bool]$bold = $false) { $t = T $text $color 12 $bold; $t.Width = $w; $t.TextWrapping = 'NoWrap'; return $t }

$script:lastWrite = [datetime]::MinValue
function Render {
    if (-not (Test-Path $BridgeFile)) { $panel.Children.Clear(); [void]$panel.Children.Add((T 'Waiting for PCKeeper monitor (bridge\pckeeper.json not found)...' $C.amber)); return }
    $lw = (Get-Item $BridgeFile).LastWriteTime
    $age = ((Get-Date) - $lw).TotalSeconds
    if ($lw -eq $script:lastWrite -and $age -lt 150) { return }
    $script:lastWrite = $lw
    try { $d = Get-Content $BridgeFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return }
    $panel.Children.Clear()

    $hc = LevelColor $d.health
    $head = T ("PCKeeper  {0}" -f $d.health.ToUpper()) $hc 18 $true
    [void]$panel.Children.Add($head)
    $sub = "updated $($d.updated.Substring(11))"; if ($age -gt 150) { $sub += "  -  MONITOR NOT UPDATING ($([int]$age)s old)" }
    if (-not $d.admin) { $sub += '  -  not elevated (limited security checks)' }
    [void]$panel.Children.Add((T $sub $(if ($age -gt 150) { $C.red } else { $C.dim }) 11))

    # --- system
    $s = Card 'System'
    $usedPct = 100 - [double]$d.ram.available_pct
    $rc = $C.green; if ($d.ram.available_pct -lt 12) { $rc = $C.amber }; if ($d.ram.available_pct -lt 5) { $rc = $C.red }
    [void]$s.Children.Add((T ("RAM  {0} GB free of {1} GB  ({2}% free)" -f $d.ram.available_gb, $d.ram.total_gb, $d.ram.available_pct) $rc 13 $true))
    [void]$s.Children.Add((Bar $usedPct $rc))
    $cc = $C.green; if ($d.ram.commit_pct -ge 88) { $cc = $C.red } elseif ($d.ram.commit_pct -ge 75) { $cc = $C.amber }
    [void]$s.Children.Add((T ("Committed {0} / {1} GB ({2}%)   kernel pools {3} GB   standby {4} GB" -f $d.ram.commit_used_gb, $d.ram.commit_limit_gb, $d.ram.commit_pct, $d.ram.kernel_pools_gb, $d.ram.standby_gb) $cc 11))
    [void]$s.Children.Add((T ("CPU {0}%     Network {1} MB/s" -f $d.cpu_pct, $d.net_mbs) $C.text 12))
    foreach ($k in $d.disks) { [void]$s.Children.Add((T ("Disk {0}  {1} GB free of {2} GB ({3}%)" -f $k.drive, $k.free_gb, $k.total_gb, $k.free_pct) $(if ($k.low) { $C.red } else { $C.dim }) 11)) }

    # --- why is RAM high
    $why = Card 'Why is RAM high?'
    foreach ($a in $d.advice) { [void]$why.Children.Add((T ("- " + $a.message + $(if ($a.action) { "  -> " + $a.action } else { '' })) (LevelColor $a.level) 12)) }
    if (-not @($d.advice).Count) { [void]$why.Children.Add((T 'All good.' $C.green)) }

    # --- recommendations (Apply / Undo go to the monitor as commands)
    $recs = @($d.recommendations)
    if ($recs.Count) {
        $rc2 = Card ("Optimisation ({0} applied, {1} to do)" -f @($recs | Where-Object { $_.status -eq 'applied' }).Count, @($recs | Where-Object { $_.status -ne 'applied' }).Count)
        $order = @{ recommended = 0; needs_admin = 1; tip = 2; applied = 3 }
        foreach ($x in ($recs | Sort-Object { $order[[string]$_.status] }, area)) {
            $tagCol = switch ($x.status) { 'applied' { $C.green } 'recommended' { $C.amber } 'needs_admin' { $C.purple } default { $C.blue } }
            $tagTxt = switch ($x.status) { 'applied' { 'DONE' } 'recommended' { 'DO' } 'needs_admin' { 'ADMIN' } default { 'TIP' } }
            $line = New-Object System.Windows.Controls.StackPanel; $line.Orientation = 'Horizontal'; $line.Margin = '0,3,0,0'
            $tg = Cell $tagTxt 48 $tagCol $true; [void]$line.Children.Add($tg)
            $tt = T ("[{0}] {1}" -f $x.area, $x.title) $(if ($x.status -eq 'applied') { $C.dim } else { $C.text }) 12 ($x.status -ne 'applied'); $tt.Width = 360; [void]$line.Children.Add($tt)
            if ($x.can_apply -and $x.status -eq 'recommended') { $bt = New-Btn 'Apply' { Send-Command @{ cmd = 'apply'; id = $this.Tag }; $this.Content = '...' } $x.id; $bt.Padding = '6,0,6,0'; $bt.FontSize = 10; [void]$line.Children.Add($bt) }
            elseif ($x.can_apply -and $x.status -eq 'applied') { $bt = New-Btn 'Undo' { Send-Command @{ cmd = 'undo'; id = $this.Tag }; $this.Content = '...' } $x.id; $bt.Padding = '6,0,6,0'; $bt.FontSize = 10; [void]$line.Children.Add($bt) }
            [void]$rc2.Children.Add($line)
            if ($x.status -ne 'applied') { $dt = T $x.detail $C.dim 11 $false '48,0,0,2'; [void]$rc2.Children.Add($dt) }
        }
    }

    # --- log insights
    if (@($d.insights).Count) {
        $li = Card 'From the logs (today)'
        foreach ($x in $d.insights) {
            $col = LevelColor $x.level; if ($x.source -eq 'pckeeper') { $col = $C.dim }
            $when = ''; if ($x.last) { $when = ", last $($x.last)" }
            [void]$li.Children.Add((T ("{0} x{1}{2}: {3}" -f $x.source, $x.count, $when, $x.text) $col 11 ($x.source -eq 'runner')))
            if ($x.hint) { [void]$li.Children.Add((T ("   -> " + $x.hint) $C.text 11)) }
        }
    }

    # --- runner
    $r = Card 'Production House Runner'
    $rr = $d.runner
    if ($rr.reachable) {
        [void]$r.Children.Add((T ("Today: {0}   state: {1}   severity: {2}   status {3} min old" -f $rr.today, $rr.state, $rr.severity, $rr.status_age_min) (LevelColor $rr.severity) 12 $true))
        if ($rr.current) { [void]$r.Children.Add((T ("Working on: " + $rr.current) $C.dim 11)) }
        if ($rr.claim_owner) { [void]$r.Children.Add((T ("3090 lease: {0}{1}" -f $rr.claim_owner, $(if ($rr.draining) { '   (draining)' } else { '' })) $C.dim 11)) }
    } else { [void]$r.Children.Add((T 'Cannot read runner state\status.json' $C.red 12 $true)) }
    Row $r @((Cell 'ComfyUI' 70 $C.dim $true), (Cell 'GPU' 120 $C.dim $true), (Cell 'queue' 90 $C.dim $true), (Cell 'idle' 60 $C.dim $true), (Cell 'RAM' 70 $C.dim $true), (Cell 'asked' 60 $C.dim $true))
    foreach ($cf in $d.comfy) {   # NOTE: never name a variable $c here - PowerShell is case-insensitive and $C holds the colours
        $col = $C.text; if (-not $cf.up) { $col = $C.dim } elseif ($cf.running -gt 0) { $col = $C.green } elseif ($cf.private_gb -ge 6) { $col = $C.amber }
        $q = if ($cf.up) { "{0} run / {1} wait" -f $cf.running, $cf.pending } else { 'down' }
        Row $r @((Cell ":$($cf.port)" 70 $col $true), (Cell ([string]$cf.device) 120 $C.dim), (Cell $q 90 $col), (Cell "$($cf.idle_min)m" 60 $col), (Cell "$($cf.private_gb) GB" 70 $col), (Cell ([string]$cf.last_request) 60 $C.dim))
    }

    # --- conversation with the runner
    $qv = $d.runner_queue
    $cq = Card 'PCKeeper <-> Runner queue'
    foreach ($p in $qv.pending) { [void]$cq.Children.Add((T ("waiting {0}m: {1} {2} - {3}" -f $p.age_min, $p.type, $(if ($p.port) { ":$($p.port)" } else { '' }), $p.reason) $C.amber 11)) }
    foreach ($p in $qv.replies) { [void]$cq.Children.Add((T ("{0} runner {1}: {2} :{3} - {4}" -f $p.time, $p.status.ToUpper(), $p.type, $p.port, $p.note) (LevelColor $p.status) 11)) }
    if ($qv.runner_report -and $qv.runner_report.report) {
        $rp = $qv.runner_report.report
        [void]$cq.Children.Add((T ("Runner report ({0}): today={1} lease={2} paused={3} draining={4}" -f ([string]$qv.runner_report.answered).Substring(11, 5), $rp.today, $rp.claim_owner, $rp.paused, $rp.draining) $C.dim 11))
        foreach ($cp in $rp.comfy_ports) { [void]$cq.Children.Add((T ("   :{0} ({1}) used by {2}" -f $cp.port, $cp.expect_gpu, ($cp.used_by -join ', ')) $C.dim 11)) }
    }
    if (-not @($qv.pending).Count -and -not @($qv.replies).Count -and -not $qv.runner_report) { [void]$cq.Children.Add((T 'No messages yet. The runner answers once per tick (every 15 min).' $C.dim 11)) }

    # --- browsers
    if (@($d.browsers).Count) {
        $bc = Card 'Browsers'
        foreach ($b in $d.browsers) { [void]$bc.Children.Add((T ("{0}: {1} GB in {2} processes{3}" -f $b.name, $b.ram_gb, $b.processes, $(if ($b.level -ne 'ok') { '   <- TOO MUCH, close tabs (Shift+Esc)' } else { '' })) (LevelColor $b.level) 13 ($b.level -ne 'ok'))) }
    }

    # --- top memory
    $tm = Card 'Top memory users (committed)'
    foreach ($p in $d.top_memory) {
        $tag = ''; $col = $C.text
        if ($p.protected) { $tag = 'RUNNER'; $col = $C.green } elseif ($p.browser) { $tag = 'BROWSER'; $col = $C.amber } elseif (-not $p.window) { $tag = 'background'; $col = $C.purple }
        $cells = @((Cell $p.name 150 $col $true), (Cell ("{0} GB" -f $p.private_gb) 70 $col), (Cell ("cpu {0}%" -f $p.cpu) 70 $C.dim), (Cell $tag 80 $col))
        if (-not $p.protected) {
            $pidv = $p.pid; $nm = $p.name
            $btn = New-Btn 'Close' { $r2 = [System.Windows.MessageBox]::Show("Force-close $($this.Tag[1]) (PID $($this.Tag[0]))? Unsaved work will be lost.", 'PCKeeper', 'YesNo', 'Warning'); if ($r2 -eq 'Yes') { Send-Command @{ cmd = 'kill'; pid = $this.Tag[0] }; $this.Content = 'sent' } } @($pidv, $nm)
            $btn.Padding = '4,0,4,0'; $btn.FontSize = 10; $cells += $btn
        }
        Row $tm $cells
    }

    # --- actions + alerts
    $ac = Card 'What PCKeeper did'
    foreach ($a in @($d.actions | Select-Object -First 8)) { [void]$ac.Children.Add((T ("{0}  {1}" -f $a.time, $a.text) $C.dim 11)) }
    if (-not @($d.actions).Count) { [void]$ac.Children.Add((T 'Nothing yet.' $C.dim 11)) }
    $al = Card 'Alerts'
    foreach ($a in @($d.alerts | Select-Object -First 10)) { [void]$al.Children.Add((T ("{0} [{1}] {2}: {3}" -f $a.time, $a.level, $a.title, $a.msg) (LevelColor $a.level) 11)) }
    if (-not @($d.alerts).Count) { [void]$al.Children.Add((T 'No alerts.' $C.green 11)) }

    # --- security
    $sc = Card 'Security'
    $sec = $d.security; $ss = $d.security_slow
    $line = "Defender real-time: {0}   Firewall: {1}" -f $(if ($null -eq $ss.defender_realtime) { '?' } elseif ($ss.defender_realtime) { 'ON' } else { 'OFF' }), $(if ($null -eq $ss.firewall_on) { '?' } elseif ($ss.firewall_on) { 'ON' } else { 'OFF' })
    [void]$sc.Children.Add((T $line $(if ($ss.defender_realtime -eq $false -or $ss.firewall_on -eq $false) { $C.red } else { $C.green }) 12))
    foreach ($i in $sec.inbound) {
        $tx = T ("INBOUND {0} -> port {1} ({2}){3}" -f $i.remote, $i.port, $i.process, $(if ($i.public) { '  INTERNET' } else { '  LAN' })) $(if ($i.public -or $i.sensitive) { $C.red } else { $C.amber }) 12 $true
        LineWith $sc $tx @((SmallBtn 'Block IP' { if (Ask "Block every connection to and from $($this.Tag)?") { Send-Command @{ cmd = 'block_ip'; ip = $this.Tag }; $this.Content = 'sent' } } ([string]$i.remote)))
    }
    foreach ($i in $sec.smb_sessions) {
        $tx = T ("FILE ACCESS: {0} from {1}, {2} open files" -f $i.user, $i.client, $i.open_files) $C.red 12 $true
        LineWith $sc $tx @((SmallBtn 'Disconnect' { Send-Command @{ cmd = 'close_smb'; client = $this.Tag }; $this.Content = 'sent' } ([string]$i.client)),
                           (SmallBtn 'Block IP' { if (Ask "Block $($this.Tag) completely?") { Send-Command @{ cmd = 'block_ip'; ip = $this.Tag }; $this.Content = 'sent' } } ([string]$i.client)))
    }
    foreach ($i in $sec.remote_tools) {
        $rpid = 0; if ($i -match '\((\d+)\)$') { $rpid = [int]$Matches[1] }
        LineWith $sc (T ("Remote-control tool running: $i") $C.red 12 $true) @((SmallBtn 'Close it' { if (Ask "Force-close $($this.Tag)?") { Send-Command @{ cmd = 'kill'; pid = $this.Tag }; $this.Content = 'sent' } } $rpid))
    }
    foreach ($i in $sec.remote_logons) { [void]$sc.Children.Add((T ("Remote logon: $i") $C.red 12 $true)) }
    if (-not @($sec.inbound).Count -and -not @($sec.smb_sessions).Count -and -not @($sec.remote_tools).Count -and -not @($sec.remote_logons).Count) {
        [void]$sc.Children.Add((T 'No remote connections into this PC.' $C.green 11))
    }

    # --- process watch: sneaky / remote activity
    $w = $d.watch
    if ($w) {
        $wc = Card ("Who is doing what  ({0} processes, {1} background, {2} on the internet, {3} unsigned)" -f $w.total, $w.background, $w.internet, $w.unsigned)
        foreach ($s in $w.sensors) { [void]$wc.Children.Add((T ("{0} is using your {1} (since {2})" -f $s.app, $s.sensor.ToUpper(), $s.since) $C.amber 12 $true)) }
        foreach ($f in $w.flagged) {
            $col = $C.amber; if ($f.sev -ge 2) { $col = $C.red }
            $tx = T ("{0} (PID {1}, from {2}): {3}" -f $f.name, $f.pid, $(if ($f.parent) { $f.parent } else { '?' }), ($f.flags -join ', ')) $col 12 $true
            $btns = @()
            if ($f.path) { $btns += SmallBtn 'Close + block' { if (Ask "Close $([IO.Path]::GetFileName($this.Tag)) and block it from the network?`n`n$($this.Tag)") { Send-Command @{ cmd = 'block_program'; path = $this.Tag; kill = $true }; $this.Content = 'sent' } } ([string]$f.path) }
            LineWith $wc $tx $btns
            [void]$wc.Children.Add((T ("   " + $f.path) $C.dim 10))
        }
        $rs = $w.remote_settings
        if ($rs) {
            $on = @(); if ($rs.rdp_enabled) { $on += , @('Remote Desktop', 'rdp') }; if ($rs.remote_assistance) { $on += , @('Remote Assistance', 'assist') }
            foreach ($svc in 'WinRM', 'sshd', 'RemoteRegistry') { if ($rs.$svc -eq 'Running') { $on += , @($svc, $svc) } }
            foreach ($o in $on) { LineWith $wc (T ("Remote access ON: " + $o[0]) $C.amber 12 $true) @((SmallBtn 'Turn off' { Send-Command @{ cmd = 'remote_off'; what = $this.Tag }; $this.Content = 'sent' } $o[1])) }
            if (-not $on.Count) { [void]$wc.Children.Add((T 'Remote access: RDP, Remote Assistance, WinRM, SSH server, Remote Registry all off.' $C.green 11)) }
            if (@($rs.shares).Count) { [void]$wc.Children.Add((T ("Shared folders: " + ($rs.shares -join '; ')) $C.dim 11)) }
        }
        foreach ($a in @($w.autostart_changes | Select-Object -First 5)) { [void]$wc.Children.Add((T ("{0} {1} auto-start: {2} -> {3}" -f $a.time, $a.change.ToUpper(), $a.name, $a.value) $C.amber 11)) }
        if (@($w.new_programs).Count) { [void]$wc.Children.Add((T ("First run today: " + (@($w.new_programs | ForEach-Object { "{0} {1}{2}" -f $_.time, $_.name, $(if ($_.signer) { " ($($_.signer))" } else { ' (UNSIGNED)' }) }) -join ', ')) $C.dim 11)) }
        if (-not @($w.flagged).Count -and -not @($w.sensors).Count) { [void]$wc.Children.Add((T 'Nothing sneaky spotted.' $C.green 11)) }
        if ($w.sig_pending -gt 0) { [void]$wc.Children.Add((T ("Still checking publisher signatures of {0} programs..." -f $w.sig_pending) $C.dim 10)) }
    }

    # --- protection: lockdown, cookie theft, extensions, blocks
    $g = $d.guard
    if ($g) {
        $pc = Card 'Protection (you are in control)'
        if ($g.lockdown) { [void]$pc.Children.Add((T 'LOCKDOWN ON - nobody outside can connect to this PC.' $C.red 13 $true)); $script:LockBtn.Content = 'END LOCKDOWN'; $script:LockBtn.Tag = 'on' }
        else { $script:LockBtn.Content = 'LOCKDOWN'; $script:LockBtn.Tag = 'off' }
        $ca = switch ([string]$g.cookie_audit) { 'on' { "Cookie/password theft watch: ON ($($g.secret_files) browser secret files guarded)" } default { "Cookie/password theft watch: $($g.cookie_audit)" } }
        [void]$pc.Children.Add((T $ca $(if ($g.cookie_audit -eq 'on') { $C.green } else { $C.amber }) 11))
        foreach ($e in $g.cookie_events) {
            $tx = T ("{0} {1} {2} your {3}" -f $e.time, [IO.Path]::GetFileName($e.process), $(if ($e.blocked_by_windows) { 'TRIED to read' } else { 'READ' }), $e.what) $C.red 12 $true
            LineWith $pc $tx @((SmallBtn 'Close + block' { if (Ask "Close and block from the network:`n$($this.Tag)") { Send-Command @{ cmd = 'block_program'; path = $this.Tag; kill = $true }; $this.Content = 'sent' } } ([string]$e.process)))
        }
        $risky = @($g.extensions | Where-Object { $_.level -ne 'info' })
        if ($risky.Count) {
            [void]$pc.Children.Add((T ("Browser extensions that can read cookies or every site ({0}):" -f $risky.Count) $C.text 12 $true '0,6,0,2'))
            foreach ($x in ($risky | Select-Object -First 12)) {
                $col = $C.dim; if ($x.level -eq 'high') { $col = $C.amber }; if ($x.blocked) { $col = $C.dim }
                $tx = T ("{0}: {1}  -  {2}{3}" -f $x.browser, $x.name, $x.risk, $(if ($x.blocked) { '   [BLOCKED]' } else { '' })) $col 11
                $tag = @($x.browser_id, $x.id, $x.name)
                if ($x.blocked) { $bt = SmallBtn 'Unblock' { Send-Command @{ cmd = 'unblock_extension'; browser = $this.Tag[0]; id = $this.Tag[1] }; $this.Content = 'sent' } $tag }
                else { $bt = SmallBtn 'Block' { if (Ask "Block extension '$($this.Tag[2])'? The browser disables it on its next start; Unblock reverses it.") { Send-Command @{ cmd = 'block_extension'; browser = $this.Tag[0]; id = $this.Tag[1]; name = $this.Tag[2] }; $this.Content = 'sent' } } $tag }
                LineWith $pc $tx @($bt)
            }
        }
        $cl = New-Object System.Windows.Controls.WrapPanel; $cl.Margin = '0,6,0,0'
        [void]$cl.Children.Add((T 'Clear cookies (logs you out everywhere):' $C.dim 11))
        foreach ($bb in @(@('edge', 'Edge'), @('chrome', 'Chrome'), @('brave', 'Brave'), @('firefox', 'Firefox'))) {
            [void]$cl.Children.Add((SmallBtn $bb[1] { if (Ask "Delete ALL $($this.Tag[1]) cookies?`n`nYou will be logged out of every website in $($this.Tag[1]). Do this after a suspected cookie theft, then change your important passwords.`nClose $($this.Tag[1]) completely first.") { Send-Command @{ cmd = 'clear_cookies'; browser = $this.Tag[0] }; $this.Content = 'sent' } } $bb))
        }
        [void]$pc.Children.Add($cl)
        if (@($g.blocks).Count) {
            [void]$pc.Children.Add((T 'Blocks PCKeeper made:' $C.text 12 $true '0,6,0,2'))
            foreach ($bl in @($g.blocks | Where-Object { $_.name -like '*-Inbound' })) {
                LineWith $pc (T (($bl.title -replace ' \(Inbound\)$', '') + "  ($($bl.created -replace '^PCKeeper ', ''))") $C.dim 11) @((SmallBtn 'Unblock' { Send-Command @{ cmd = 'unblock'; name = $this.Tag }; $this.Content = 'sent' } ([string]$bl.name)))
            }
        }
        if ($g.last_action) { [void]$pc.Children.Add((T ("Last: " + $g.last_action) $(if ($g.last_action -match 'FAILED') { $C.amber } else { $C.dim }) 10)) }
    }

    $win.Title = "PCKeeper - $($d.health.ToUpper()) - RAM $($d.ram.available_gb) GB free"
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(5)
$timer.Add_Tick({
    # stay floating on top: re-assert, because other "always on top" windows can push us under
    if ($pin.IsChecked) { $win.Topmost = $false; $win.Topmost = $true }
    try { Render } catch { $script:RenderErr = "$_" }
})
$timer.Start()
$win.Add_Loaded({ try { Render } catch { [void]$panel.Children.Add((T "render error: $_" $C.red)) } })
$win.Add_Closed({
    $timer.Stop(); $mutex.ReleaseMutex(); $mutex.Dispose()
    if ($script:Relaunch) { Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$PSCommandPath`"" }
})
[void]$win.ShowDialog()
