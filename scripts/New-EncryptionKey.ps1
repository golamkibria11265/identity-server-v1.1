<#
.SYNOPSIS
  Prints a fresh 256-bit Base64 key for TokenServer__EncryptionKey. Put it straight into your secret store.
  Changing this key invalidates every outstanding refresh token and authorization code.
  Works on Windows PowerShell 5.1 and PowerShell 7+.
#>
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
[Convert]::ToBase64String($bytes)
