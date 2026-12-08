#Requires -Version 5.1
<#
.SYNOPSIS
    PCKeeper "All processes" window: every process on this PC with its publisher, parent,
    internet connections, camera/mic use and suspicious-behaviour flags. Reads bridge\processes.json
    (written by the monitor every cycle while this window is open). Close / Trust go to the monitor
    as commands - it refuses to close runner or Windows processes.
#>
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$created = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\PCKeeperProcesses', [ref]$created)
if (-not $created) { return }

$Root = $PSScriptRoot
$ProcFile = Join-Path $Root 'bridge\processes.json'
$CmdDir = Join-Path $Root 'bridge\commands'

if (-not ('PKRow' -as [type])) {
Add-Type -TypeDefinition @'
public class PKRow {
    public string Level { get; set; }  public string Name { get; set; }   public int Pid { get; set; }
    public string Parent { get; set; } public int RamMb { get; set; }     public double Cpu { get; set; }
    public int Internet { get; set; }  public string Signer { get; set; } public string Flags { get; set; }
    public string Started { get; set; } public string Path { get; set; } public string Kind { get; set; }
    public string Details { get; set; } public bool Locked { get; set; }  public bool Trusted { get; set; }
}
'@
}

$FlagHelp = @{
    'tampered'         = 'signature does not match the file - it was modified after the publisher signed it'
    'unsigned'         = 'no valid publisher signature - nobody vouches for who made it'
    'new'              = 'first time this program ever ran on this PC (last 24 h)'
    'temp-folder'      = 'runs from Temp/Downloads/Public - typical for installers and malware'
    'fake-system-name' = 'uses a Windows system name but lives outside C:\Windows'
    'remote-control'   = 'remote-control software - lets someone see/control this PC'
    'hidden-script'    = 'script downloading or running hidden/encoded code'
    'odd-parent'       = 'started by a document/browser - how malicious attachments run code'
    'internet'         = 'connected to addresses on the internet'
    'camera'           = 'using the camera now'
    'microphone'       = 'using the microphone now'
}

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="PCKeeper - All processes" Width="1250" Height="760" Background="#15171C" WindowStartupLocation="CenterScreen">
  <DockPanel Margin="10">
    <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <TextBlock Text="Search:" Foreground="#9AA1AD" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox x:Name="Filter" Width="200" Background="#1E2128" Foreground="#E6E8EC" BorderBrush="#3A3F4B" Padding="3"/>
      <CheckBox x:Name="OnlyFlagged" Content="Only suspicious" Foreground="#FFB454" Margin="14,4,0,0"/>
      <CheckBox x:Name="OnlyNet" Content="Talking to the internet" Foreground="#E6E8EC" Margin="14,4,0,0"/>
      <CheckBox x:Name="OnlyBg" Content="Background only (no window)" Foreground="#E6E8EC" Margin="14,4,0,0"/>
      <CheckBox x:Name="OnlyUnsigned" Content="Unsigned only" Foreground="#E6E8EC" Margin="14,4,0,0"/>
      <CheckBox x:Name="HideWin" Content="Hide Microsoft-signed" Foreground="#E6E8EC" Margin="14,4,0,0"/>
    </WrapPanel>
    <TextBlock x:Name="Summary" DockPanel.Dock="Top" Foreground="#9AA1AD" Margin="0,0,0,6"/>
    <WrapPanel DockPanel.Dock="Bottom" Margin="0,6,0,0">
      <Button x:Name="BtnRefresh" Content="Refresh now" Padding="10,3" Margin="0,0,6,0"/>
      <Button x:Name="BtnKill" Content="Close process" Padding="10,3" Margin="0,0,6,0"/>
      <Button x:Name="BtnBlock" Content="Block from network" Padding="10,3" Margin="0,0,6,0"/>
      <Button x:Name="BtnFolder" Content="Open file location" Padding="10,3" Margin="0,0,6,0"/>
      <Button x:Name="BtnVT" Content="Check file on VirusTotal" Padding="10,3" Margin="0,0,6,0"/>
      <Button x:Name="BtnTrust" Content="Trust this program" Padding="10,3" Margin="0,0,6,0"/>
      <Button x:Name="BtnUntrust" Content="Remove trust" Padding="10,3" Margin="0,0,6,0"/>
      <TextBlock x:Name="Status" Foreground="#9AA1AD" VerticalAlignment="Center" Margin="10,0,0,0"/>
    </WrapPanel>
    <TextBox x:Name="Details" DockPanel.Dock="Bottom" Height="140" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
             FontFamily="Consolas" FontSize="12" Background="#1E2128" Foreground="#E6E8EC" BorderBrush="#3A3F4B" Margin="0,6,0,0"/>
    <DataGrid x:Name="Grid" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Single" HeadersVisibility="Column"
              Background="#15171C" RowBackground="#1E2128" AlternatingRowBackground="#23272F" Foreground="#E6E8EC"
              GridLinesVisibility="None" BorderThickness="0" CanUserResizeRows="False">
      <DataGrid.ColumnHeaderStyle>
        <Style TargetType="DataGridColumnHeader">
          <Setter Property="Background" Value="#2B2F38"/><Setter Property="Foreground" Value="#9AA1AD"/><Setter Property="Padding" Value="6,3"/>
        </Style>
      </DataGrid.ColumnHeaderStyle>
      <DataGrid.RowStyle>
        <Style TargetType="DataGridRow">
          <Style.Triggers>
            <DataTrigger Binding="{Binding Level}" Value="HIGH"><Setter Property="Background" Value="#5A1E22"/></DataTrigger>
            <DataTrigger Binding="{Binding Level}" Value="CHECK"><Setter Property="Background" Value="#4A3A1A"/></DataTrigger>
          </Style.Triggers>
        </Style>
      </DataGrid.RowStyle>
      <DataGrid.Columns>
        <DataGridTextColumn Header="Risk" Binding="{Binding Level}" Width="55"/>
        <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="150"/>
        <DataGridTextColumn Header="PID" Binding="{Binding Pid}" Width="60"/>
        <DataGridTextColumn Header="Started by" Binding="{Binding Parent}" Width="120"/>
        <DataGridTextColumn Header="Type" Binding="{Binding Kind}" Width="85"/>
        <DataGridTextColumn Header="RAM MB" Binding="{Binding RamMb}" Width="70"/>
        <DataGridTextColumn Header="CPU %" Binding="{Binding Cpu}" Width="55"/>
        <DataGridTextColumn Header="Internet" Binding="{Binding Internet}" Width="60"/>
        <DataGridTextColumn Header="Publisher" Binding="{Binding Signer}" Width="170"/>
        <DataGridTextColumn Header="Flags" Binding="{Binding Flags}" Width="190"/>
        <DataGridTextColumn Header="Started" Binding="{Binding Started}" Width="85"/>
        <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="*"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
</Window>
'@
$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}; foreach ($n in 'Filter', 'OnlyFlagged', 'OnlyNet', 'OnlyBg', 'OnlyUnsigned', 'HideWin', 'Summary', 'BtnRefresh', 'BtnKill', 'BtnBlock', 'BtnFolder', 'BtnVT', 'BtnTrust', 'BtnUntrust', 'Status', 'Details', 'Grid') { $ui[$n] = $win.FindName($n) }

function Send-Command([hashtable]$cmd) {
    $cmd.from = 'processes window'
    $p = Join-Path $CmdDir ("{0}-{1}.json" -f (Get-Date -Format 'yyyyMMddHHmmssfff'), $cmd.cmd)
    $cmd | ConvertTo-Json -Compress | Set-Content -LiteralPath $p -Encoding UTF8
}

$script:All = @(); $script:LastWrite = [datetime]::MinValue; $script:Updated = ''
function Load-Data {
    if (-not (Test-Path $ProcFile)) { $ui.Summary.Text = 'Waiting for the PCKeeper monitor to write the process list...'; return $false }
    $lw = (Get-Item $ProcFile).LastWriteTime; if ($lw -eq $script:LastWrite) { return $false }
    try { $d = Get-Content $ProcFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $false }
    $script:LastWrite = $lw; $script:Updated = $d.updated
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($p in $d.processes) {
        $r = New-Object PKRow
        $r.Level = switch ([int]$p.sev) { 2 { 'HIGH' } 1 { 'CHECK' } default { '' } }
        $r.Name = $p.name; $r.Pid = $p.pid; $r.Parent = $p.parent; $r.RamMb = $p.ram_mb; $r.Cpu = $p.cpu; $r.Internet = $p.internet
        $r.Signer = $(if ($p.signer) { $p.signer } elseif ($p.sig -eq 'pending') { '(checking...)' } elseif ($p.sig -eq 'no access' -or $p.sig -eq 'Unknown') { '(no access)' } else { 'UNSIGNED' })
        $r.Flags = (@($p.flags) -join ', '); $r.Started = $p.started; $r.Path = $p.path; $r.Locked = [bool]$p.protected; $r.Trusted = [bool]$p.trusted
        $r.Kind = $(if ($p.protected) { 'RUNNER' } elseif ($p.window) { 'window' } else { 'background' })
        $why = @($p.flags | ForEach-Object { "  - $_ : $($FlagHelp[[string]$_])" })
        $r.Details = ("{0}  (PID {1})   started by: {2} (PID {3})   started: {4}   type: {5}{6}`r`nPath     : {7}`r`nPublisher: {8}   signature: {9}   first seen on this PC: {10}`r`nCommand  : {11}`r`nInternet : {12}{13}`r`n{14}" -f
            $p.name, $p.pid, $p.parent, $p.ppid, $p.started, $r.Kind, $(if ($p.trusted) { '   [TRUSTED by you]' } else { '' }),
            $p.path, $p.signer, $p.sig, $p.first_seen, $p.cmd,
            $(if (@($p.remotes).Count) { (@($p.remotes) -join ', ') } else { 'none' }), $(if ($p.lan) { "   + $($p.lan) local-network connection(s)" } else { '' }),
            $(if ($why.Count) { "Why flagged:`r`n" + ($why -join "`r`n") } else { 'No flags.' }))
        $list.Add($r)
    }
    $script:All = $list.ToArray()
    return $true
}

function Show-Data {
    $q = $ui.Filter.Text.Trim()
    $rows = $script:All
    if ($q) { $rows = @($rows | Where-Object { $_.Name -like "*$q*" -or $_.Path -like "*$q*" -or $_.Signer -like "*$q*" -or $_.Parent -like "*$q*" -or $_.Flags -like "*$q*" -or "$($_.Pid)" -eq $q }) }
    if ($ui.OnlyFlagged.IsChecked)  { $rows = @($rows | Where-Object { $_.Level }) }
    if ($ui.OnlyNet.IsChecked)      { $rows = @($rows | Where-Object { $_.Internet -gt 0 }) }
    if ($ui.OnlyBg.IsChecked)       { $rows = @($rows | Where-Object { $_.Kind -eq 'background' }) }
    if ($ui.OnlyUnsigned.IsChecked) { $rows = @($rows | Where-Object { $_.Signer -eq 'UNSIGNED' }) }
    if ($ui.HideWin.IsChecked)      { $rows = @($rows | Where-Object { $_.Signer -notlike 'Microsoft*' }) }
    # keep the user's sort column
    $sort = $null; $old = $ui.Grid.ItemsSource
    if ($old) { $v = [Windows.Data.CollectionViewSource]::GetDefaultView($old); if ($v -and $v.SortDescriptions.Count) { $sort = $v.SortDescriptions[0] } }
    if (-not $sort) { $sort = New-Object System.ComponentModel.SortDescription('RamMb', 'Descending') }
    $rows = @($rows | Sort-Object @{ e = { if ($_.Level -eq 'HIGH') { 0 } elseif ($_.Level -eq 'CHECK') { 1 } else { 2 } } })
    $coll = New-Object 'System.Collections.Generic.List[PKRow]'; foreach ($r in $rows) { $coll.Add($r) }
    $ui.Grid.ItemsSource = $coll
    $v = [Windows.Data.CollectionViewSource]::GetDefaultView($coll); $v.SortDescriptions.Clear()
    $v.SortDescriptions.Add($sort)
    foreach ($c in $ui.Grid.Columns) { $c.SortDirection = $null; if ($c.SortMemberPath -eq $sort.PropertyName) { $c.SortDirection = $sort.Direction } }
    $hi = @($script:All | Where-Object { $_.Level -eq 'HIGH' }).Count; $ck = @($script:All | Where-Object { $_.Level -eq 'CHECK' }).Count
    $ui.Summary.Text = ("{0} processes ({1} shown)   |   {2} HIGH risk, {3} to CHECK   |   {4} talking to the internet   |   {5} background   |   updated {6}" -f
        $script:All.Count, $coll.Count, $hi, $ck, @($script:All | Where-Object { $_.Internet -gt 0 }).Count, @($script:All | Where-Object { $_.Kind -eq 'background' }).Count, ([string]$script:Updated).Replace('T', ' '))
}

function Get-Sel { return $ui.Grid.SelectedItem }
$ui.Grid.Add_SelectionChanged({ $s = Get-Sel; if ($s) { $ui.Details.Text = $s.Details; $ui.Status.Text = 'Auto-refresh paused while a row is selected (press Refresh now).' } else { $ui.Details.Text = '' } })
$ui.Filter.Add_TextChanged({ Show-Data })
foreach ($cb in 'OnlyFlagged', 'OnlyNet', 'OnlyBg', 'OnlyUnsigned', 'HideWin') { $ui[$cb].Add_Click({ Show-Data }) }
$ui.BtnRefresh.Add_Click({ Send-Command @{ cmd = 'scan' }; $ui.Grid.SelectedItem = $null; $ui.Status.Text = 'Asked the monitor for a fresh scan...' })
$ui.BtnKill.Add_Click({
    $s = Get-Sel; if (-not $s) { $ui.Status.Text = 'Select a process first.'; return }
    if ($s.Locked) { $ui.Status.Text = "$($s.Name) belongs to the runner - PCKeeper will not close it."; return }
    $r = [System.Windows.MessageBox]::Show("Force-close $($s.Name) (PID $($s.Pid))?`n`n$($s.Path)`n`nUnsaved work in it will be lost.", 'PCKeeper', 'YesNo', 'Warning')
    if ($r -eq 'Yes') { Send-Command @{ cmd = 'kill'; pid = $s.Pid }; $ui.Status.Text = "Close request sent for $($s.Name). (Windows system processes are refused.)" }
})
$ui.BtnBlock.Add_Click({
    $s = Get-Sel; if (-not $s -or -not $s.Path) { $ui.Status.Text = 'Select a process with a path.'; return }
    if ($s.Locked) { $ui.Status.Text = "$($s.Name) belongs to the runner - not blocked."; return }
    $r = [System.Windows.MessageBox]::Show("Block $($s.Name) from the network (in and out)?`n`n$($s.Path)`n`nYes = block and close it now`nNo = block only (it keeps running offline)`nCancel = do nothing`n`nUndo any time: dashboard > Protection > Unblock.", 'PCKeeper', 'YesNoCancel', 'Warning')
    if ($r -eq 'Cancel') { return }
    Send-Command @{ cmd = 'block_program'; path = $s.Path; kill = ($r -eq 'Yes') }; $ui.Status.Text = "Block request sent for $($s.Name)."
})
$ui.BtnFolder.Add_Click({ $s = Get-Sel; if ($s -and $s.Path) { Start-Process explorer.exe "/select,`"$($s.Path)`"" } else { $ui.Status.Text = 'No file path (no access - run PCKeeper as admin to see it).' } })
$ui.BtnVT.Add_Click({
    $s = Get-Sel; if (-not $s -or -not $s.Path) { $ui.Status.Text = 'Select a process with a path.'; return }
    try { $h = (Get-FileHash -LiteralPath $s.Path -Algorithm SHA256 -ErrorAction Stop).Hash; Start-Process "https://www.virustotal.com/gui/file/$h"; $ui.Status.Text = "Opened VirusTotal for the file's SHA-256 (only the hash is sent, not the file)." }
    catch { $ui.Status.Text = "Cannot read the file: $($_.Exception.Message)" }
})
$ui.BtnTrust.Add_Click({ $s = Get-Sel; if ($s -and $s.Path) { Send-Command @{ cmd = 'trust'; path = $s.Path }; $ui.Status.Text = "Trusted $($s.Name) - no more alerts for it (until its file changes)." } })
$ui.BtnUntrust.Add_Click({ $s = Get-Sel; if ($s -and $s.Path) { Send-Command @{ cmd = 'untrust'; path = $s.Path }; $ui.Status.Text = "Trust removed for $($s.Name)." } })

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(5)
$timer.Add_Tick({ try { if (-not (Get-Sel) -and (Load-Data)) { Show-Data; $ui.Status.Text = '' } } catch {} })
$win.Add_Loaded({ Send-Command @{ cmd = 'scan' }; try { [void](Load-Data); Show-Data } catch { $ui.Summary.Text = "error: $_" }; $timer.Start() })
$win.Add_Closed({ $timer.Stop(); $mutex.ReleaseMutex(); $mutex.Dispose() })
[void]$win.ShowDialog()
