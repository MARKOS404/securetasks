$ErrorActionPreference = 'Stop'
$securePython = Join-Path $PSScriptRoot '.venv-secure\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $securePython)) {
    throw 'Missing .venv-secure. Follow the environment setup in README.md.'
}
Push-Location -LiteralPath $PSScriptRoot
try {
    & $securePython app.py
    if ($LASTEXITCODE -ne 0) { throw "SecureTasks exited with code $LASTEXITCODE" }
} finally {
    Pop-Location
}
