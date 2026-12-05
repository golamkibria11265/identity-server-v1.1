<#
.SYNOPSIS
  Creates the RSA-3072 PFX used to sign tokens. Store it OUTSIDE the web root (secret store / mounted secret).
  Works on Windows PowerShell 5.1 and PowerShell 7+.
.EXAMPLE
  ./New-SigningCertificate.ps1 -OutFile ../secrets/signing.pfx
  (prompts for the password; set it as TokenServer__SigningCertificatePassword)
#>
param(
    [Parameter(Mandatory)][string]$OutFile,
    [string]$Subject = 'CN=identity-server-signing',
    [int]$Years = 2,
    [securestring]$Password = (Read-Host -AsSecureString 'PFX password')
)

$ErrorActionPreference = 'Stop'
if (Test-Path $OutFile) { throw "$OutFile already exists. Refusing to overwrite a signing key." }
$dir = Split-Path -Parent $OutFile
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$requestType = 'System.Security.Cryptography.X509Certificates.CertificateRequest' -as [type]
if ($requestType) {
    # PowerShell 7+ (.NET Core): fully in-memory, nothing touches the certificate store.
    $rsa = [System.Security.Cryptography.RSA]::Create(3072)
    $request = $requestType::new($Subject, $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddYears($Years))
    $plain = [System.Net.NetworkCredential]::new('', $Password).Password
    [System.IO.File]::WriteAllBytes($OutFile, $certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $plain))
}
else {
    # Windows PowerShell 5.1: use the built-in cmdlet, export, then remove the temporary store entry.
    $certificate = New-SelfSignedCertificate -Subject $Subject -KeyAlgorithm RSA -KeyLength 3072 `
        -HashAlgorithm SHA256 -KeyExportPolicy Exportable -KeyUsage DigitalSignature `
        -NotAfter (Get-Date).AddYears($Years) -CertStoreLocation 'Cert:\CurrentUser\My'
    try {
        Export-PfxCertificate -Cert $certificate -FilePath $OutFile -Password $Password | Out-Null
    }
    finally {
        Remove-Item -Path ("Cert:\CurrentUser\My\" + $certificate.Thumbprint) -DeleteKey -Force
    }
}
Write-Host "Created $OutFile (expires $($certificate.NotAfter.ToString('u'))). Plan rotation ~30 days before expiry; /health/ready warns automatically."
