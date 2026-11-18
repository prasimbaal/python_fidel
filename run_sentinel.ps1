param([switch]$Demo)
$ErrorActionPreference = 'Stop'
$sentinelRoot = $PSScriptRoot
$sentinelPython = Join-Path $sentinelRoot '.venv-sentinel\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $sentinelPython)) {
    Write-Error 'Set up the environment first: python -m venv .venv-sentinel; .\.venv-sentinel\Scripts\python.exe -m pip install -e .'
}
Push-Location -LiteralPath $sentinelRoot
try {
    if ($Demo) { & $sentinelPython -m sentinel --demo }
    else { & $sentinelPython -m sentinel }
    if ($LASTEXITCODE -ne 0) { throw "Sentinel Desk exited with code $LASTEXITCODE" }
}
finally { Pop-Location }
