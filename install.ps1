#Requires -Version 5.1
<#
.SYNOPSIS  Register PCKeeper as a hidden background task (at logon + 15-min keep-alive) and a Start-menu shortcut for the dashboard.
.NOTES     Run from an ELEVATED PowerShell so the task gets admin rights (needed for SMB-session,
           Security-log and elevated-process checks). Works non-elevated too, with those checks off.
           -Uninstall removes the task and shortcut.
#>
param([switch]$Uninstall, [string]$User = "$env:USERDOMAIN\$env:USERNAME")

$TaskName = 'PCKeeper'; $TaskPath = '\PCKeeper\'
$ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
$script = Join-Path $PSScriptRoot 'pckeeper.ps1'
$lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'PCKeeper Dashboard.lnk'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Uninstall) {
    Stop-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
    Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'PCKeeper\\(pckeeper|dashboard)\.ps1' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Remove-Item $lnk -ErrorAction SilentlyContinue
    'PCKeeper removed.'; return
}

$user = $User
$run = if ($admin) { 'HighestAvailable' } else { 'LeastPrivilege' }

# Sealed install: the task itself (admin-protected) checks pckeeper.ps1's signature against the pinned
# certificate thumbprint before running it. A modified pckeeper.ps1 is refused.
$taskArgs = "--headless `"$ps`" -NoProfile -ExecutionPolicy Bypass -File `"$script`""
$sealFile = Join-Path $PSScriptRoot 'seal.json'
if (Test-Path $sealFile) {
    $tp = (Get-Content $sealFile -Raw | ConvertFrom-Json).thumbprint
    $log = Join-Path $PSScriptRoot 'logs\pckeeper.log'
    $launch = "`$s = Get-AuthenticodeSignature -LiteralPath '$script'; if (`$s.Status -eq 'Valid' -and `$s.SignerCertificate.Thumbprint -eq '$tp') { & '$script' } else { Add-Content -LiteralPath '$log' -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' [CRITICAL] SEAL BROKEN: pckeeper.ps1 signature is ' + `$s.Status + ' - refusing to start'); exit 77 }"
    $taskArgs = "--headless `"$ps`" -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launch))
}

# Stop a running copy (it holds the single-instance mutex) so the new task starts cleanly.
Stop-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
function Test-IsMonitor([string]$cl) {
    if ($cl -match 'PCKeeper\\pckeeper\.ps1') { return $true }
    if ($cl -match '-EncodedCommand\s+([A-Za-z0-9+/=]+)') { try { return ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) -match 'PCKeeper\\pckeeper\.ps1') } catch {} }
    return $false
}
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.ProcessId -ne $PID -and (Test-IsMonitor ([string]$_.CommandLine)) } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>PCKeeper - lightweight watchdog for RAM, hung apps, disk, security; talks to producthouserunner via D:\AI\PCKeeper\bridge.</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>$user</UserId><Delay>PT45S</Delay></LogonTrigger>
    <CalendarTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled>
      <Repetition><Interval>PT15M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>$user</UserId><LogonType>InteractiveToken</LogonType><RunLevel>$run</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author"><Exec>
    <Command>conhost.exe</Command>
    <Arguments>$taskArgs</Arguments>
    <WorkingDirectory>$PSScriptRoot</WorkingDirectory>
  </Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Xml $xml -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath

$sh = New-Object -ComObject WScript.Shell; $s = $sh.CreateShortcut($lnk)
$s.TargetPath = $ps; $s.Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$(Join-Path $PSScriptRoot 'dashboard.ps1')`""
$s.WorkingDirectory = $PSScriptRoot; $s.IconLocation = "$env:WINDIR\System32\perfmon.exe,0"; $s.Save()

"PCKeeper installed and started (run level: $run)."
if (-not $admin) { 'NOTE: not elevated - re-run from an Administrator PowerShell for SMB/RDP-logon/Security-log checks.' }
"Dashboard: Start menu -> 'PCKeeper Dashboard'  (or: powershell -STA -File `"$PSScriptRoot\dashboard.ps1`")"
