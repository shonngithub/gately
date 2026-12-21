<#
.SYNOPSIS
    Prepare and install a Gately client certificate using the Windows user certificate store.
.DESCRIPTION
    Compatible with the existing Gately Identity Gateway V1 CSR signing page.
    No OpenSSL, administrator password, certificate authority private key, or exported
    device private key is needed. Run as the same Windows user who will browse the service.
    The administrator must create the device, sign its CSR and authorize the service.
.EXAMPLE
    .\register-device.ps1 -DeviceId test-pc -ServerUrl http://192.168.0.121:16681
.EXAMPLE
    .\register-device.ps1 -Mode Prepare -DeviceId test-pc
.EXAMPLE
    .\register-device.ps1 -Mode Accept -DeviceId test-pc -CertificateFile D:\device.crt
#>
[CmdletBinding()]
param(
    [ValidateSet('Register','Prepare','Accept')]
    [string]$Mode = 'Register',
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$')]
    [string]$DeviceId = $env:COMPUTERNAME.ToLowerInvariant(),
    [string]$ServerUrl,
    [string]$CertificateFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw 'Run this script on Windows.'
}

$certreq = (Get-Command certreq.exe -CommandType Application -ErrorAction Stop).Source
$workDir = Join-Path (Join-Path $env:LOCALAPPDATA 'Gately\Enrollment') $DeviceId
$csrFile = Join-Path $workDir 'device.csr'
$cerFile = Join-Path $workDir 'device.cer'

function Invoke-Certreq {
    param([string[]]$Arguments)
    & $certreq @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "certreq.exe failed (exit code $LASTEXITCODE)."
    }
}

function Get-InstalledCertificate {
    if (-not (Test-Path -LiteralPath $cerFile -PathType Leaf)) { return }
    $saved = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cerFile)
    try {
        $installed = Get-Item -LiteralPath ("Cert:\CurrentUser\My\" + $saved.Thumbprint) -ErrorAction SilentlyContinue
        if ($null -ne $installed -and $installed.HasPrivateKey) { return $installed }
    } finally {
        $saved.Dispose()
    }
}

function Show-Installed {
    param($Certificate)
    Write-Host "Installed: $($Certificate.Subject)"
    Write-Host "Thumbprint: $($Certificate.Thumbprint)"
    Write-Host "Expires: $($Certificate.NotAfter)"
    Write-Host 'Private key: present in the current Windows user store.'
    Write-Host 'Open the protected HTTPS service in Edge or Chrome as this Windows user.'
    Write-Host 'If prompted, select the Gately device certificate.'
}

function Prepare-Request {
    if (-not (Test-Path -LiteralPath $csrFile -PathType Leaf)) {
        $infFile = Join-Path $workDir 'request.inf'
        $rawFile = Join-Path $workDir 'request.raw'
        if (Test-Path -LiteralPath $rawFile) {
            throw "A previous CSR exists at $rawFile. Recover it before creating another key."
        }
        $inf = @'
[Version]
Signature="$Windows NT$"

[NewRequest]
Subject = "CN=__DEVICE_ID__"
RequestType = PKCS10
KeyAlgorithm = RSA
KeyLength = 2048
HashAlgorithm = SHA256
ProviderName = "Microsoft Software Key Storage Provider"
Exportable = FALSE
MachineKeySet = FALSE
KeyUsage = 0x80
'@
        $inf.Replace('__DEVICE_ID__', $DeviceId) | Set-Content -LiteralPath $infFile -Encoding ASCII
        Invoke-Certreq -Arguments @('-new','-user','-q',$infFile,$rawFile)
        $pem = (Get-Content -LiteralPath $rawFile -Raw).Replace('NEW CERTIFICATE REQUEST','CERTIFICATE REQUEST').Trim()
        if ($pem -notmatch '(?s)^-----BEGIN CERTIFICATE REQUEST-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE REQUEST-----$') {
            throw "Unexpected CSR format. Original request retained at $rawFile."
        }
        Set-Content -LiteralPath $csrFile -Value $pem -Encoding ASCII
        Remove-Item -LiteralPath $rawFile,$infFile -ErrorAction SilentlyContinue
    }
    $request = Get-Content -LiteralPath $csrFile -Raw
    Write-Host "Device ID: $DeviceId"
    Write-Host "CSR: $csrFile"
    try {
        Set-Clipboard -Value $request -ErrorAction Stop
        Write-Host 'Public CSR copied to clipboard.'
    } catch {
        Write-Host 'Clipboard unavailable. Open the CSR file and copy its entire PEM text.'
    }
    Write-Host 'In Gately: Web Services > Identity & Devices > Client Certificates.'
    Write-Host 'Select the saved device, paste the CSR, issue its certificate, then copy or save the issued certificate.'
    Write-Host 'Do not copy the CA certificate instead of the device certificate.'
}

function Install-Certificate {
    if (-not (Test-Path -LiteralPath $csrFile -PathType Leaf)) {
        throw 'No pending CSR for this device. Run -Mode Prepare first.'
    }
    if ($CertificateFile) {
        $pem = Get-Content -LiteralPath $CertificateFile -Raw
    } else {
        $pem = Get-Clipboard -Raw
    }
    $match = [regex]::Match(([string]$pem).Trim(), '(?s)^-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----$')
    if (-not $match.Success) {
        throw 'Expected one PEM device certificate. Copy the issued certificate, or use -CertificateFile.'
    }
    $der = [Convert]::FromBase64String($match.Groups[1].Value)
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    try {
        $cn = $certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        if ($cn -cne $DeviceId) { throw "Certificate device ID '$cn' does not match '$DeviceId'." }
        $now = Get-Date
        if ($now -lt $certificate.NotBefore -or $now -ge $certificate.NotAfter) {
            throw 'Certificate is not currently valid.'
        }
        $clientAuth = $false
        foreach ($extension in $certificate.Extensions) {
            if ($extension.Oid.Value -eq '2.5.29.37') {
                $eku = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($extension, $extension.Critical)
                foreach ($oid in $eku.EnhancedKeyUsages) {
                    if ($oid.Value -eq '1.3.6.1.5.5.7.3.2') { $clientAuth = $true }
                }
            }
        }
        if (-not $clientAuth) { throw 'The certificate does not include the Client Authentication EKU.' }
        [System.IO.File]::WriteAllBytes($cerFile, $der)
        # The Gately client CA is intentionally not a Windows trusted root.
        # Install only the supplied leaf through CertEnroll, requiring its
        # outstanding request; do not add a CA to any Windows trust store.
        $enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
        try {
            $enrollment.Initialize(1) # ContextUser
            # AllowUntrustedCertificate | AllowUntrustedRoot; deliberately
            # do not set AllowNoOutstandingRequest.
            $enrollment.InstallResponse(6, [Convert]::ToBase64String($der), 1, '')
        } finally {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($enrollment)
        }
        $installed = Get-InstalledCertificate
        if ($null -eq $installed) {
            throw 'Certificate was not associated with a private key in CurrentUser\My. Keep the CSR and retry -Mode Accept.'
        }
        Show-Installed -Certificate $installed
    } finally {
        $certificate.Dispose()
    }
}

if ($ServerUrl) {
    $uri = $null
    if (-not [Uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -notin @('http','https') -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
        throw 'ServerUrl must be an absolute HTTP(S) administration URL without credentials, query or fragment.'
    }
}

New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$existing = Get-InstalledCertificate
if ($null -ne $existing) {
    Show-Installed -Certificate $existing
    Write-Host 'An installed certificate already exists for this device. No new key or CSR was created.'
    return
}

if ($Mode -eq 'Register' -or $Mode -eq 'Prepare') {
    Prepare-Request
    if ($ServerUrl) {
        if ($uri.Scheme -eq 'http') {
            Write-Warning 'HTTP administration is not encrypted. Use only on a trusted local network; prefer HTTPS.'
        }
        Start-Process $uri.AbsoluteUri
    }
    if ($Mode -eq 'Prepare') { return }
    if (-not $CertificateFile) {
        [void](Read-Host 'After the administrator signs the CSR, copy the issued device certificate PEM, then press Enter')
    }
}
Install-Certificate
