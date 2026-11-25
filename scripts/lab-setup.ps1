# AitM Phisher - one-time lab setup for testing against real Microsoft.
#
# Adds hosts entries for the phish base domain (read from the app's saved
# first-run setup) and every phish host, then verifies resolution and that the
# proxy answers. Idempotent: re-running adds nothing and changes nothing.
#
# Run elevated (hosts editing requires admin).

$ErrorActionPreference = 'Stop'
Start-Transcript -Path (Join-Path $env:TEMP 'aitm-lab-setup.log') -Force | Out-Null

try {

# --- config ---------------------------------------------------------------
# Base domain and port come from the wizard (data/setup.json) so this script
# never drifts from what the app is actually serving.
$SetupFile = Join-Path $env:APPDATA 'AitM Phisher\data\setup.json'
$Setup = if (Test-Path $SetupFile) { Get-Content $SetupFile -Raw | ConvertFrom-Json } else { $null }
$BaseDomain = if ($Setup -and $Setup.baseDomain) { $Setup.baseDomain } else { 'aitm.test' }
$HttpsPort  = if ($Setup -and $Setup.httpsPort)  { [int]$Setup.httpsPort }  else { 8443 }
Write-Output "base domain (from wizard setup): $BaseDomain"
Write-Output "https port                      : $HttpsPort"

# Per-phishlet label -> phish_sub. Keep in step with phishlets/*.yaml.
# (Servers only; the wildcard-ish CDN/asset hosts matter for page rendering.)
$Labels = @(
  @{ phishlet = 'microsoft'; subs = @('', 'login', 'live', 'mslogin', 'aadcdn', 'logincdn',
                                      'outlook', 'office', 'outlooklive', 'outlook365',
                                      'sharepoint', 'cloud') },
  @{ phishlet = 'google';    subs = @('accounts', 'myaccount', 'ssl', 'www', 'yt') },
  @{ phishlet = 'yahoo';     subs = @('ylogin', 'api', 'guce', 'img', 'mail') }
)
# IdP drift: hosts the live pages reference that the phishlet never named.
# mapHost sends an unknown sub of a mapped domain to <sub>.<base>, and Windows
# hosts has no wildcards, so each one needs an entry. On a real domain a single
# wildcard A record covers all of this.
$DriftNames = @(
  'portal',               # portal.microsoft.com
  'browser.events.data',  # telemetry SDK
  'aadcdn.msauth',        # aadcdn.msauth.net
  'logincdn.msftauth',
  'outlook.cloud'         # outlook.cloud.microsoft (Outlook Web's home)
  'ms365'                 # www.microsoft365.com (portal redirect)
  'm365'                  # m365.cloud.microsoft (portal redirect)
  'copilot.cloud'         # copilot.cloud.microsoft (portal landing)
  'res.public.onecdn' # OWA/MSAL script CDN (rewrites the MSAL discovery URL)
)

# MSAL (modern Outlook/office web apps) hardcodes its instance-discovery URL to
# https://login.microsoftonline.com/common/discovery/instance. The phishlet's
# inject_js now rewrites that call onto our own authority, so mapping this host is
# OPTIONAL. Leave it empty to be safe; set it if you also want the app's :443
# fallback listener to answer for the real hostname.
$AadNames = @()
$AllNames = @($Labels | ForEach-Object { $_.subs } | ForEach-Object {
  if ($_ -eq '') { $BaseDomain } else { "$_.$BaseDomain" }
} | Select-Object -Unique)
$AllNames += @($DriftNames | ForEach-Object { "$_.$BaseDomain" })
$AllNames += $AadNames
$AllNames = @($AllNames | Select-Object -Unique)
Write-Output ("names to ensure  : {0}" -f $AllNames.Count)

$Marker   = '# AitM Phisher lab'

# --- sanity ---------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Not elevated. Right-click PowerShell -> Run as administrator." }

# --- back up --------------------------------------------------------------
$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$Backup    = "$HostsFile.bak"
if (-not (Test-Path $Backup)) { Copy-Item $HostsFile $Backup -Force }
Write-Output "hosts file : $HostsFile"
Write-Output "backup     : $Backup"

# --- add entries (idempotent, per-domain) ---------------------------------
# Old-domain entries from a previous setup stay put (harmless); this only
# makes sure every name for the CURRENT domain exists.
$Have = @(Get-Content $HostsFile |
          Where-Object { $_ -match '^\s*127\.0\.0\.1\s' } |
          ForEach-Object { ($_ -split '\s+')[1] })
$ToAdd = @($AllNames | Where-Object { $Have -notcontains $_ })

if ($ToAdd.Count -gt 0) {
  Add-Content $HostsFile ("`r`n$Marker ($BaseDomain)`r`n" +
    (($ToAdd | ForEach-Object { "127.0.0.1`t$_" }) -join "`r`n"))
  Write-Output ("added {0} entr{1} for {2}" -f $ToAdd.Count,
    ($(if ($ToAdd.Count -eq 1) {'y'} else {'ies'})), $BaseDomain)
} else {
  Write-Output "hosts already complete for $BaseDomain - nothing to add"
}

ipconfig /flushdns | Out-Null

# --- verify resolution ----------------------------------------------------
Write-Output "`n--- resolution ---"
$Failed = @()
foreach ($name in $AllNames) {
  $ok = $false
  try {
    $ips = @((Resolve-DnsName $name -Type A -ErrorAction Stop) | ForEach-Object { $_.IPAddress })
    $ok = $ips -contains '127.0.0.1'
  } catch { $ok = $false }
  if (-not $ok) { $Failed += $name }
}
if ($Failed.Count) {
  Write-Warning "did not resolve to 127.0.0.1: $($Failed -join ', ')"
} else {
  Write-Output "all $($AllNames.Count) names resolve to 127.0.0.1"
}

# --- verify the proxy answers --------------------------------------------
# curl writes to stderr on connectivity errors; divert it and branch on the
# exit code, otherwise ErrorActionPreference=Stop turns a routine probe into a
# terminating error.
Write-Output "`n--- proxy check (login.$BaseDomain`:$HttpsPort) ---"
$Probe = "https://login.$BaseDomain`:$HttpsPort/"
$out = & curl.exe -k --ssl-no-revoke --max-time 15 -sS -o NUL -w "%{http_code}" $Probe 2>$null
$code = "$out".Trim()
if ($LASTEXITCODE -ne 0) {
  Write-Warning "curl could not reach $Probe (exit $LASTEXITCODE) - is the app running?"
} else {
  Write-Output "status=$code (302 = challenge, 404 = mapped host without lure, both fine)"
}

# --- CA trust ------------------------------------------------------------
Write-Output "`n--- CA trust ---"
$CaPath = Join-Path $env:APPDATA 'AitM Phisher\certs\ca.pem'
if (Test-Path $CaPath) {
  # Windows store: this is what Chrome and Edge read.
  $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($CaPath)
  $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root', 'CurrentUser')
  $store.Open('ReadWrite')
  $already = $store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
  if (-not $already) { $store.Add($cert); Write-Output "trusted in Windows store" }
  else { Write-Output "already trusted in Windows store" }
  $store.Close()

  # Firefox ignores the Windows store, so it needs its own policy or the page
  # loads with a blank body while every asset is blocked as untrusted.
  $ff = Join-Path $PSScriptRoot 'firefox-trust.ps1'
  if (Test-Path $ff) { & $ff | Out-Null; Write-Output "Firefox trust policy written (restart Firefox to apply)" }
} else {
  Write-Warning "no CA at $CaPath - start the app once, then re-run this script"
}

# --- summary -------------------------------------------------------------
Write-Output @"

DONE. Next steps, in the app:
  1. Lures tab -> phishlet 'microsoft' -> Create lure
  2. The copied URL already carries port $HttpsPort, e.g.
       https://login.$BaseDomain`:$HttpsPort/?l=<token>
  3. Open it in Chrome/Edge, pass 'Checking your browser...', sign in
  4. Sessions tab -> click the row -> Open live session

Rollback: delete from '$Marker' down in $HostsFile, or restore $Backup
"@

} finally {
  Stop-Transcript | Out-Null
}
