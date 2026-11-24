# AitM Phisher - one-time lab setup for testing against real Microsoft.
#
# Adds hosts entries for the phish base domain and every phish host, then
# verifies resolution and that the proxy answers. Idempotent: re-running adds
# nothing and changes nothing.
#
# Run elevated (hosts editing requires admin).

$ErrorActionPreference = 'Stop'

# --- config ---------------------------------------------------------------
# Base domain comes from the app's saved first-run setup (the wizard), falling
# back to the shipped default. Ports likewise.
$SetupFile = Join-Path $env:APPDATA 'AitM Phisher\data\setup.json'
$Setup = if (Test-Path $SetupFile) { Get-Content $SetupFile -Raw | ConvertFrom-Json } else { $null }
$BaseDomain = if ($Setup -and $Setup.baseDomain) { $Setup.baseDomain } else { 'aitm.test' }
$HttpsPort  = if ($Setup -and $Setup.httpsPort)  { [int]$Setup.httpsPort }  else { 8443 }
Write-Output "base domain (from wizard setup): $BaseDomain"
Write-Output "https port                      : $HttpsPort"

$HostsGroups = @{
  'microsoft' = @(
    'aitm.test',
    'login.aitm.test','live.aitm.test','mslogin.aitm.test',
    'aadcdn.aitm.test','logincdn.aitm.test',
    'outlook.aitm.test','office.aitm.test','outlooklive.aitm.test',
    'outlook365.aitm.test','sharepoint.aitm.test','cloud.aitm.test'
  )
  'google' = @(
    'accounts.aitm.test','myaccount.aitm.test',
    'ssl.aitm.test','www.aitm.test','yt.aitm.test'
  )
  'yahoo' = @(
    'ylogin.aitm.test','api.aitm.test','guce.aitm.test',
    'img.aitm.test','mail.aitm.test'
  )
}
$Marker = '# AitM Phisher lab'

# --- sanity ---------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Error "Not elevated. Right-click PowerShell -> Run as administrator."
}

# --- back up --------------------------------------------------------------
$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$Backup    = "$HostsFile.bak"
if (-not (Test-Path $Backup)) { Copy-Item $HostsFile $Backup -Force }
Write-Output "hosts file : $HostsFile"
Write-Output "backup     : $Backup"

# --- add entries ----------------------------------------------------------
$AllNames = $HostsGroups.Values | ForEach-Object { $_ }
$Have = Get-Content $HostsFile |
        Where-Object { $_ -match '^\s*127\.0\.0\.1\s' } |
        ForEach-Object { ($_ -split '\s+')[1] }
$ToAdd = @($AllNames | Where-Object { $Have -notcontains $_ })

if ($ToAdd.Count -gt 0) {
  Add-Content $HostsFile ("`r`n$Marker`r`n" + (($ToAdd | ForEach-Object { "127.0.0.1`t$_" }) -join "`r`n"))
  Write-Output ("added {0} entr{1}" -f $ToAdd.Count, ($(if ($ToAdd.Count -eq 1) {'y'} else {'ies'})))
} else {
  Write-Output "hosts already complete - nothing to add"
}

ipconfig /flushdns | Out-Null

# --- verify resolution ----------------------------------------------------
Write-Output "`n--- resolution ---"
$Failed = @()
foreach ($name in $AllNames) {
  try {
    $ips = (Resolve-DnsName $name -Type A -ErrorAction Stop).IPAddress |
           Where-Object { $_ -match '^127\.0\.0\.1$' }
    if (-not $ips) { $Failed += $name }
  } catch { $Failed += $name }
}
if ($Failed.Count) {
  Write-Warning "did not resolve to 127.0.0.1: $($Failed -join ', ')"
} else {
  Write-Output "all $($AllNames.Count) names resolve to 127.0.0.1"
}

# --- verify the proxy answers --------------------------------------------
Write-Output "`n--- proxy check (login.aitm.test:$HttpsPort) ---"
$Probe = "https://login.$BaseDomain`:$HttpsPort/"
& curl.exe -k --ssl-no-revoke --max-time 15 -sS -o NUL -w "status=%{http_code}`n" $Probe 2>$null
if ($LASTEXITCODE -ne 0) {
  Write-Warning "curl could not reach $Probe - is the app running?"
}

# --- CA trust ------------------------------------------------------------
Write-Output "`n--- CA trust (CurrentUser Root) ---"
$CaPath = Join-Path $env:APPDATA 'AitM Phisher\certs\ca.pem'
if (Test-Path $CaPath) {
  $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($CaPath)
  $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root', 'CurrentUser')
  $store.Open('ReadWrite')
  $already = $store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
  if (-not $already) { $store.Add($cert); Write-Output "trusted $($cert.Subject)" }
  else { Write-Output "already trusted" }
  $store.Close()
} else {
  Write-Warning "no CA at $CaPath - start the app once, then re-run this step"
}

# --- summary -------------------------------------------------------------
Write-Output @"

DONE. Next steps, in the app:
  1. Lures tab -> phishlet 'microsoft' -> Create lure
  2. Take the copied URL and ADD THE PORT, e.g.
       https://login.$BaseDomain`:$HttpsPort/?l=<token>
  3. Open it in Chrome/Edge, pass 'Checking your browser...', sign in
  4. Sessions tab -> click the row -> Open live session

Rollback: delete from '$Marker' down in $HostsFile, or restore $Backup
"@
