# Self-healing SSH tunnel to the VPS dashboard (localhost:8787).
# Reconnects automatically if the link drops. Ctrl-C to stop.
#
#   powershell -File scripts\tunnel.ps1
#
# The dashboard is ALSO public at https://admin.<domain>, so this is optional.

$ErrorActionPreference = 'Continue'
$key = if ($env:SABLE_SSH_KEY) { $env:SABLE_SSH_KEY } else { "$env:USERPROFILE\.ssh\sable_vps" }
$vps = if ($env:SABLE_VPS) { $env:SABLE_VPS } else { 'root@167.88.172.198' }

Write-Host "tunnel: localhost:8787 -> $vps:8787  (Ctrl-C to stop)" -ForegroundColor Cyan
while ($true) {
  ssh -i $key -N -L 8787:127.0.0.1:8787 `
      -o ServerAliveInterval=20 -o ServerAliveCountMax=3 `
      -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=accept-new $vps
  Write-Host ("tunnel dropped at " + (Get-Date -Format HH:mm:ss) + " - reconnecting in 3s") -ForegroundColor Yellow
  Start-Sleep -Seconds 3
}
