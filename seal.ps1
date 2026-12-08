#Requires -Version 5.1
<#
.SYNOPSIS
    Seal PCKeeper so nobody can change it without your (administrator) permission.

.DESCRIPTION
    Run from an ADMINISTRATOR PowerShell:
        powershell -ExecutionPolicy Bypass -File D:\AI\PCKeeper\seal.ps1

    1. Creates a code-signing certificate "PCKeeper Code Signing" in the LOCAL MACHINE store
       (private key non-exportable, usable by administrators only) and trusts it on this PC.
    2. Digitally signs every PCKeeper script and records SHA-256 hashes of config.json in seal.json.
    3. Locks the folder: owner = Administrators; you and every program running as you can only
       READ it. Only bridge\ stays writable (dashboard buttons + producthouserunner messages).
       logs\ is written by the admin monitor only, so its memory of trusted programs cannot be faked.
    4. Re-registers the PCKeeper task with ADMIN rights. The task checks pckeeper.ps1's signature
       against this certificate before starting it; pckeeper.ps1 checks the other files. Any
       change -> PCKeeper refuses to run it and raises a CRITICAL alert.

    To change PCKeeper later (edit scripts or config.json):
        seal.ps1 -Unseal      (admin)  -> folder editable again, task runs unsealed
        ...edit...
        seal.ps1              (admin)  -> re-sign and lock again
#>
param([switch]$Unseal)

$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'Run this from an ADMINISTRATOR PowerShell (right-click PowerShell > Run as administrator).' -ForegroundColor Red; exit 1 }

$Root = $PSScriptRoot
$SealFile = Join-Path $Root 'seal.json'
$Subject = 'CN=PCKeeper Code Signing'

# The person logged in at the desktop (UAC elevation keeps the same account, but be safe).
$User = "$env:USERDOMAIN\$env:USERNAME"
try {
    $ex = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
    if ($ex) { $o = Invoke-CimMethod -InputObject $ex -MethodName GetOwner; if ($o.User) { $User = "$($o.Domain)\$($o.User)" } }
} catch {}
Write-Host "Desktop user: $User"

if ($Unseal) {
    & icacls $Root /setowner $User /T /C /Q | Out-Null
    & icacls $Root /reset /T /C /Q | Out-Null
    Remove-Item -LiteralPath $SealFile -Force -ErrorAction SilentlyContinue
    & (Join-Path $Root 'install.ps1') -User $User
    Write-Host 'UNSEALED. The folder is editable and PCKeeper runs without signature checks. Run seal.ps1 again when you are done.' -ForegroundColor Yellow
    exit 0
}

# 1. certificate --------------------------------------------------------------------------------
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -CertStoreLocation Cert:\LocalMachine\My `
            -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(10)
    Write-Host "Created signing certificate $($cert.Thumbprint)"
}
$cer = Join-Path $env:TEMP 'pckeeper-sign.cer'
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
foreach ($store in 'Root', 'TrustedPublisher') {
    if (-not (Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $cert.Thumbprint)) { Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null }
}
Remove-Item $cer -Force

# Folder must be editable by us while signing (re-seal after an unseal, or first seal).
& icacls $Root /setowner $User /T /C /Q | Out-Null

# 2. sign + hash ------------------------------------------------------------------------------
$failed = @()
foreach ($f in (Get-ChildItem -LiteralPath $Root -Filter *.ps1 -File)) {
    $r = Set-AuthenticodeSignature -LiteralPath $f.FullName -Certificate $cert -HashAlgorithm SHA256
    if ((Get-AuthenticodeSignature -LiteralPath $f.FullName).Status -ne 'Valid') { $failed += "$($f.Name): $($r.StatusMessage)" } else { Write-Host "  signed $($f.Name)" }
}
if ($failed) { Write-Host "Signing failed:`n$($failed -join "`n")" -ForegroundColor Red; exit 1 }
$hashes = [ordered]@{}
foreach ($n in 'config.json') { $hashes[$n] = (Get-FileHash -LiteralPath (Join-Path $Root $n) -Algorithm SHA256).Hash }
[ordered]@{ thumbprint = $cert.Thumbprint; sealed_at = (Get-Date).ToString('s'); sealed_by = $User; files = $hashes } | ConvertTo-Json | Set-Content -LiteralPath $SealFile -Encoding UTF8

# 3. lock the folder --------------------------------------------------------------------------
foreach ($d in 'logs', 'bridge', 'bridge\commands', 'bridge\to_runner', 'bridge\from_runner') { $p = Join-Path $Root $d; if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p | Out-Null } }
& icacls $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${User}:(OI)(CI)RX" '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
if ($LASTEXITCODE) { throw "icacls failed on $Root" }
& icacls "$Root\*" /reset /T /C /Q | Out-Null                    # children: inherit only the locked rules
& icacls (Join-Path $Root 'bridge') /grant "${User}:(OI)(CI)M" /T /C /Q | Out-Null   # messages stay writable
& icacls $Root /setowner '*S-1-5-32-544' /T /C /Q | Out-Null     # Administrators own everything -> you cannot silently re-grant yourself write

# 4. reinstall the task elevated, with the signature-checking launcher ------------------------
& (Join-Path $Root 'install.ps1') -User $User

Write-Host ''
Write-Host "SEALED with certificate $($cert.Thumbprint)." -ForegroundColor Green
Write-Host "  - Scripts signed; config.json hashed in seal.json"
Write-Host "  - $Root : Administrators/SYSTEM full control, $User read-only (bridge\ writable for messages)"
Write-Host "  - Task \PCKeeper\PCKeeper runs elevated and refuses modified code"
Write-Host "To change anything later: run 'seal.ps1 -Unseal' as admin, edit, then run 'seal.ps1' again."
