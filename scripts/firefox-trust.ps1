# Make Firefox trust the AitM Phisher local CA.
#
# Firefox ships its own certificate store and ignores the Windows one, so a CA
# that Chrome and Edge trust is invisible to it - the page loads (HTML arrives)
# while every asset from a sibling host is blocked as untrusted, giving a blank
# body and "Not Secure" in the address bar.
#
# Two independent switches, both applied:
#   ImportEnterpriseRoots - honours the machine's Windows root store, where the
#                           CA already lives.
#   Install               - imports the PEM itself, as a belt-and-braces path in
#                           case enterprise roots are disabled by policy.
#
# Per-user, so no admin needed. Requires a full Firefox restart (all windows).

$ErrorActionPreference = 'Stop'

$ca = Join-Path $env:APPDATA 'AitM Phisher\certs\ca.pem'
if (-not (Test-Path $ca)) {
  Write-Warning "no CA at $ca - start the app once, then re-run"
  exit 1
}

$dir = Join-Path $env:APPDATA 'Mozilla\Firefox\distribution'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$policyFile = Join-Path $dir 'policies.json'

# Preserve any unrelated policies already present.
$policy = if (Test-Path $policyFile) {
  try { Get-Content $policyFile -Raw | ConvertFrom-Json } catch { [pscustomobject]@{ policies = [pscustomobject]@{} } }
} else {
  [pscustomobject]@{ policies = [pscustomobject]@{} }
}
if (-not $policy.policies) { $policy | Add-Member -NotePropertyName policies -NotePropertyValue ([pscustomobject]@{}) }

$certs = [pscustomobject]@{
  ImportEnterpriseRoots = $true
  Install               = @($ca)
}
$policy.policies | Add-Member -NotePropertyName Certificates -NotePropertyValue $certs -Force

$json = $policy | ConvertTo-Json -Depth 6
Set-Content -Path $policyFile -Value $json -Encoding UTF8

Write-Output "wrote $policyFile"
Write-Output $json
Write-Output ""
Write-Output "Installing the CA into the Windows store as well (what Chrome/Edge read):"
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ca)
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root', 'CurrentUser')
$store.Open('ReadWrite')
if (-not ($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })) {
  $store.Add($cert); Write-Output "  trusted $($cert.Subject)"
} else { Write-Output "  already trusted" }
$store.Close()

Write-Output ""
Write-Output "Now QUIT FIREFOX COMPLETELY (every window) and reopen it."
Write-Output "Chrome/Edge already work - the Windows store above is what they read."
