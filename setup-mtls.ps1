$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv-secure\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python)) {
    throw 'Missing .venv-secure. Follow README.md first.'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    $inventory = Join-Path $PSScriptRoot 'instance\pki\inventory.json'
    if (Test-Path -LiteralPath $inventory) {
        Write-Host 'Existing verified PKI found; skipping certificate generation.'
    } else {
        & $python scripts\generate_pki.py
        if ($LASTEXITCODE -ne 0) { throw "PKI generation failed with code $LASTEXITCODE" }
    }

    & .\scripts\import_pki_certificates.ps1
    if (-not $?) { throw 'Certificate import failed' }

    $result = Join-Path $PSScriptRoot 'instance\pki\mtls-handshake.json'
    & $python scripts\check_mtls.py --output $result
    if ($LASTEXITCODE -ne 0) { throw "mTLS test failed with code $LASTEXITCODE" }

    Write-Host ''
    Write-Host 'CA hierarchy created, certificates imported, and mTLS test passed.' -ForegroundColor Green
    Write-Host 'Close the browser completely and restart the application with .\start-secure.ps1.'
} finally {
    Pop-Location
}
