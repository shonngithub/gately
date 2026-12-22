<#
.SYNOPSIS
    Prepare and install a Gately client certificate using the Windows user certificate store.
.DESCRIPTION
    Run without arguments for one-time enrollment with a trusted Gately HTTPS server.
    Explicit -Mode Auto is also supported.
    Manual Prepare/Accept/Register modes remain compatible with the CSR signing page.
    No OpenSSL, administrator password, certificate authority private key, or exported
    device private key is needed. Run as the same Windows user who will browse the service.
    The administrator must create the device, authorize the service and issue a
    one-time invitation (Auto) or sign its CSR manually.
.EXAMPLE
    .\register-device.ps1 -Mode Auto -ServerUrl https://gately.example:16682
.EXAMPLE
    .\register-device.ps1 -DeviceId test-pc -ServerUrl http://192.168.0.121:16681
.EXAMPLE
    .\register-device.ps1 -Mode Prepare -DeviceId test-pc
.EXAMPLE
    .\register-device.ps1 -Mode Accept -DeviceId test-pc -CertificateFile D:\device.crt
#>
[CmdletBinding()]
param(
    [ValidateSet('Register','Prepare','Accept','Auto')]
    [string]$Mode = 'Register',
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$')]
    [string]$DeviceId = $env:COMPUTERNAME.ToLowerInvariant(),
    [string]$ServerUrl,
    [string]$CertificateFile,
    [System.Security.SecureString]$EnrollmentCode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw 'Run this script on Windows.'
}

# A bare invocation is the recommended enrollment flow. Explicit -Mode or
# legacy -DeviceId/-CertificateFile keep the manual signing workflow compatible.
if (-not $PSBoundParameters.ContainsKey('Mode') -and
    -not $PSBoundParameters.ContainsKey('DeviceId') -and
    -not $PSBoundParameters.ContainsKey('CertificateFile')) {
    $Mode = 'Auto'
}
if ($null -ne $EnrollmentCode -and $Mode -ne 'Auto') {
    throw 'Use -Mode Auto with an enrollment code.'
}

$autoCode = $null
$uri = $null
if ($Mode -eq 'Auto') {
    if ($CertificateFile) { throw 'Do not supply -CertificateFile in Auto mode.' }
    if (-not $ServerUrl) { $ServerUrl = Read-Host 'Gately HTTPS administration URL (including port)' }
}
if ($ServerUrl) {
    if (-not [Uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -notin @('http','https') -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
        throw 'ServerUrl must be an absolute HTTP(S) administration URL without credentials, query or fragment.'
    }
}
$rootDir = Join-Path $env:LOCALAPPDATA 'Gately\Enrollment'
if ($Mode -eq 'Auto') {
    if ($uri.Scheme -ne 'https' -or $uri.AbsolutePath -ne '/') {
        throw 'Auto enrollment requires the trusted direct HTTPS management origin. Do not use HTTP or a URL path.'
    }
    if ($null -eq $EnrollmentCode) {
        $EnrollmentCode = Read-Host 'One-time Gately enrollment code' -AsSecureString
    }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($EnrollmentCode)
    try {
        $autoCode = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim()
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $EnrollmentCode = $null
    }
    $codeMatch = [regex]::Match($autoCode, '^gately1\.([A-Za-z0-9][A-Za-z0-9._-]{0,63})\.[A-Za-z0-9_-]{43}$')
    if (-not $codeMatch.Success) { throw 'Invalid enrollment code format.' }
    $invitedID = $codeMatch.Groups[1].Value
    if ($PSBoundParameters.ContainsKey('DeviceId') -and $invitedID -cne $DeviceId) {
        throw 'DeviceId does not match the enrollment invitation.'
    }
    $DeviceId = $invitedID
    # Separate each server/invitation, avoid path traversal/reserved Windows names,
    # and keep pending certificates recoverable without storing the raw code.
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($uri.GetLeftPart([UriPartial]::Authority) + '|' + $autoCode)
        $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
    $workDir = Join-Path (Join-Path $rootDir 'auto') $hash
} else {
    $workDir = Join-Path $rootDir $DeviceId
}
$certreq = (Get-Command certreq.exe -CommandType Application -ErrorAction Stop).Source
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
    Write-Host "Device ID: $DeviceId"
    if ($Mode -eq 'Auto') { return }
    $request = Get-Content -LiteralPath $csrFile -Raw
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

New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$existing = Get-InstalledCertificate
if ($null -ne $existing) {
    Show-Installed -Certificate $existing
    Write-Host 'An installed certificate already exists for this device. No new key or CSR was created.'
    return
}

if ($Mode -eq 'Auto') {
    Prepare-Request
    $CertificateFile = Join-Path $workDir 'issued-device.pem'
    if (-not (Test-Path -LiteralPath $CertificateFile -PathType Leaf)) {
        # Windows PowerShell 5.1 may serialize Get-Content's extended properties
        # instead of a bare string. Read the PEM directly using .NET.
        $csrText = [System.IO.File]::ReadAllText($csrFile, [Text.Encoding]::ASCII)
        $payload = @{ csr = $csrText } | ConvertTo-Json -Compress
        $endpoint = $uri.GetLeftPart([UriPartial]::Authority) + '/api/webservice/public/identity/enroll'
        $oldProtocol = [Net.ServicePointManager]::SecurityProtocol
        try {
            # Support Windows PowerShell 5.1 without weakening certificate verification.
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $result = Invoke-RestMethod -Uri $endpoint -Method Post -ContentType 'application/json' -Headers @{ Authorization = ('Bearer ' + $autoCode) } -Body $payload -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        } catch {
            throw 'Enrollment request failed. Check the trusted HTTPS address, active invitation and mTLS grant. If the server already consumed the code, ask the administrator for a new one.'
        } finally {
            [Net.ServicePointManager]::SecurityProtocol = $oldProtocol
            $autoCode = $null
        }
        if (-not $result.certificate -or $result.certificate -notmatch '^-----BEGIN CERTIFICATE-----') {
            throw 'Server did not return a device certificate.'
        }
        # Save the public leaf before installation. If installation is interrupted,
        # rerun Auto with the SAME code to retry locally, without redeeming it twice.
        Set-Content -LiteralPath $CertificateFile -Value $result.certificate -Encoding ASCII
    }
    $autoCode = $null
    Install-Certificate
    Write-Host 'Automatic enrollment complete.'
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
