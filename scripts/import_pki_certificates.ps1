$ErrorActionPreference = 'Stop'

$pki = Join-Path $PSScriptRoot '..\instance\pki'
$rootCertificate = Join-Path $pki 'root\certs\root-ca.cert.pem'
$clientPackage = Join-Path $pki 'client\client.p12'

if (-not (Test-Path -LiteralPath $rootCertificate) -or -not (Test-Path -LiteralPath $clientPackage)) {
    throw 'PKI not found. Run first: python scripts\generate_pki.py'
}

$clientPassword = Read-Host 'Client PKCS#12 (.p12) password' -AsSecureString

$rootResult = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rootCertificate)
$rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
    [System.Security.Cryptography.X509Certificates.StoreName]::Root,
    [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
)
$rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
    $rootStore.Add($rootResult)
} finally {
    $rootStore.Close()
}

$keyFlags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet -bor `
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
$clientResult = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $clientPackage,
    $clientPassword,
    $keyFlags
)
$clientStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
    [System.Security.Cryptography.X509Certificates.StoreName]::My,
    [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
)
$clientStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
    $clientStore.Add($clientResult)
} finally {
    $clientStore.Close()
}

Write-Host "Trusted Root CA: $($rootResult.Thumbprint)"
Write-Host "Client certificate: $($clientResult.Thumbprint)"
Write-Host 'Close the browser completely and reopen it before testing.'
