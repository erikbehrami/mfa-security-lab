# Thin wrapper around the cross-platform bootstrap.py (Windows PowerShell).
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$python = $null
foreach ($candidate in @("py", "python")) {
    if (Get-Command $candidate -ErrorAction SilentlyContinue) { $python = $candidate; break }
}
if (-not $python) {
    Write-Error "Python 3.12+ is required but was not found on PATH."
    exit 1
}

if ($python -eq "py") {
    & py -3.12 bootstrap.py
} else {
    & python bootstrap.py
}
