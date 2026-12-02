[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SessionPath)

$manifest = Join-Path $SessionPath 'manifest-sha256.txt'
if (-not (Test-Path -LiteralPath $manifest)) { throw "Manifest non trovato: $manifest" }
$finalFile = Join-Path $SessionPath 'FINAL_SHA256.txt'
$manifestTrusted=$false
if (Test-Path -LiteralPath $finalFile) {
    $declared = Get-Content -LiteralPath $finalFile | Where-Object { $_ -match '^Manifest SHA-256:\s*([0-9A-Fa-f]{64})$' } | Select-Object -First 1
    if ($declared -and $declared -match '([0-9A-Fa-f]{64})') {
        $actualManifest=(Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash
        $manifestTrusted=($actualManifest -ieq $Matches[1])
    }
}
if (-not $manifestTrusted) {
    Write-Host 'ATTENZIONE: hash del manifest non corrispondente o FINAL_SHA256.txt non valido.' -ForegroundColor Red
}
$ok=0; $bad=0; $missing=0
foreach ($line in Get-Content -LiteralPath $manifest) {
    if ($line -notmatch '^([0-9a-fA-F]{64})  (.+)$') { continue }
    $expected=$Matches[1].ToLowerInvariant(); $relative=$Matches[2]
    $path=Join-Path $SessionPath ($relative -replace '/','\')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Write-Host "MISSING $relative" -ForegroundColor Yellow; $missing++; continue }
    $actual=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -eq $expected) { Write-Host "OK      $relative"; $ok++ }
    else { Write-Host "ALTERED $relative" -ForegroundColor Red; $bad++ }
}
Write-Host "`nMANIFEST_VALID=$manifestTrusted  OK=$ok  ALTERED=$bad  MISSING=$missing"
if (-not $manifestTrusted -or $bad -gt 0 -or $missing -gt 0) { exit 2 }
exit 0

