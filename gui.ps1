# The local web interface (Windows).
# Runs the read-only checks in assess\. Options are passed on; see .\gui.ps1 --help
$ErrorActionPreference = "Stop"

$venv = Join-Path $PSScriptRoot "assess\.venv"
$python = Join-Path $venv "Scripts\python.exe"

if (-not (Test-Path $python)) {
    $system = Get-Command python -ErrorAction SilentlyContinue
    if (-not $system) { $system = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $system) { Write-Error "Python 3.9 or newer is required."; exit 3 }
    Write-Host "Setting up Python packages in $venv ..."
    & $system.Source -m venv $venv
    if ($LASTEXITCODE -ne 0) { exit 3 }
}
& $python -m pip install --quiet -r (Join-Path $PSScriptRoot "assess\requirements.txt")
if ($LASTEXITCODE -ne 0) { exit 3 }

$env:PYTHONPATH = Join-Path $PSScriptRoot "assess"
& $python -m awsassess.gui @args
exit $LASTEXITCODE
