# Disable the Sable lab hosts entries (prefix with #) so this PC resolves the
# domain through real DNS -> the production VPS, like every other client.
# Run elevated.

$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$lines = Get-Content $hosts
$out = @()
$changed = 0
foreach ($line in $lines) {
  if ($line -match 'microsoft-login-verify' -and $line -notmatch '^\s*#' -and $line -match '^\s*127\.0\.0\.1') {
    $out += "# disabled $($line.Trim())"
    $changed++
  } else {
    $out += $line
  }
}
Copy-Item $hosts "$hosts.bak-sable" -Force
Set-Content -Path $hosts -Value $out -Encoding ASCII
ipconfig /flushdns | Out-Null
Write-Output "disabled $changed entries; backup at $hosts.bak-sable; dns flushed"
