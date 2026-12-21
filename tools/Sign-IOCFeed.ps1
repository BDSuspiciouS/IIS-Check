<#
.SYNOPSIS
    Signs the IOC list (feed\iocs.json) so IIS-Check accepts it, or creates a new signing key.

.DESCRIPTION
    IIS-Check fetches feed/iocs.json from GitHub and only uses it when iocs.json.sig is a valid
    RSA/SHA-256 signature made with the private key that belongs to the public key in
    Test-IISVulnerability.ps1. Someone who can change the GitHub repository but does not have the
    private key cannot get a list accepted.

    The private key never goes into the repository. It is stored protected with Windows DPAPI
    (only the Windows account that made it can read it).

    What is signed: the file text without BOM, with line endings as LF and without trailing white
    space. Git line-ending conversion therefore does not break the signature.

.EXAMPLE
    # Once: create a key. Paste the public key that it prints into Test-IISVulnerability.ps1
    .\Sign-IOCFeed.ps1 -NewKey

.EXAMPLE
    # After every change to feed\iocs.json: check and sign
    .\Sign-IOCFeed.ps1

.NOTES
    Author: Batikan Dulger
    Version 1.9.10 - 2026-12-21 (also checks the SHA-1 list)
#>
[CmdletBinding()]
param(
    [string]$FeedPath,
    [string]$KeyPath = (Join-Path $env:USERPROFILE 'IIS-Check-signing\feed-signing-key.dpapi'),
    [switch]$NewKey
)
$ErrorActionPreference = 'Stop'
# (resolved here: Windows PowerShell 5.1 does not always fill $PSScriptRoot in parameter defaults)
if (-not $FeedPath) { $FeedPath = Join-Path (Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent) 'feed\iocs.json' }
Add-Type -AssemblyName System.Security

function Get-CanonicalFeedText([string]$text) {
    $text.TrimStart([char]0xFEFF).Replace("`r`n", "`n").TrimEnd()
}

if ($NewKey) {
    if (Test-Path $KeyPath) { throw "There is already a key in $KeyPath. Move it away first if you really want a new one (every script release then needs the new public key)." }
    $null = New-Item -ItemType Directory -Path (Split-Path $KeyPath) -Force
    $csp = New-Object Security.Cryptography.CspParameters 24   # PROV_RSA_AES: supports SHA-256
    $csp.Flags = [Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider 3072, $csp
    $rsa.PersistKeyInCsp = $false
    $private = [Text.Encoding]::UTF8.GetBytes($rsa.ToXmlString($true))
    $protected = [Security.Cryptography.ProtectedData]::Protect($private, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllBytes($KeyPath, $protected)
    [Array]::Clear($private, 0, $private.Length)
    Write-Host "Private key stored (DPAPI, this Windows account only): $KeyPath" -ForegroundColor Green
    Write-Host 'Public key for $IOCFeedPublicKey in Test-IISVulnerability.ps1:'
    $rsa.ToXmlString($false)
    $rsa.Dispose()
    return
}

if (-not (Test-Path $KeyPath)) { throw "No signing key in $KeyPath. Create one with -NewKey, or sign on the machine that has the key." }
if (-not (Test-Path $FeedPath)) { throw "Feed not found: $FeedPath" }

# Check the feed before signing: valid JSON, format 1, version, and every list a list
$text = Get-CanonicalFeedText ([IO.File]::ReadAllText($FeedPath))
$feed = $text | ConvertFrom-Json
if ($feed.format -ne 1) { throw 'Feed: "format" must be 1' }
if ("$($feed.version)" -notmatch '^\d{4}-\d{2}-\d{2}\.\d+$') { throw 'Feed: "version" must look like 2026-12-18.1' }
foreach ($h in $feed.hashes.PSObject.Properties) {
    if ($h.Name -notmatch '^[0-9A-Fa-f]{64}$') { throw "Feed: not a SHA-256 hash: $($h.Name)" }
}
foreach ($h in $feed.sha1Hashes.PSObject.Properties) {   # 1.9.10
    if ($h.Name -notmatch '^[0-9A-Fa-f]{40}$') { throw "Feed: not a SHA-1 hash: $($h.Name)" }
}
foreach ($p in @($feed.fileNamePatterns) + @($feed.webshellMarkers) + @($feed.webshellNamePatterns)) {
    if ($p) { $null = New-Object regex ([string]$p) }   # throws on an invalid pattern
}
if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 1MB) { throw 'Feed larger than 1 MB: the scanner refuses it' }

$protected = [IO.File]::ReadAllBytes($KeyPath)
$private = [Security.Cryptography.ProtectedData]::Unprotect($protected, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
$csp = New-Object Security.Cryptography.CspParameters 24
$csp.Flags = [Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
$rsa = New-Object Security.Cryptography.RSACryptoServiceProvider $csp
$rsa.PersistKeyInCsp = $false
$rsa.FromXmlString([Text.Encoding]::UTF8.GetString($private))
[Array]::Clear($private, 0, $private.Length)
$signature = [Convert]::ToBase64String($rsa.SignData([Text.Encoding]::UTF8.GetBytes($text), 'SHA256'))
$rsa.Dispose()

# Write the canonical text back, so the file in Git is exactly what was signed
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText($FeedPath, $text + "`n", $utf8)
[IO.File]::WriteAllText("$FeedPath.sig", $signature + "`n", $utf8)
Write-Host "Signed: $FeedPath (version $($feed.version))" -ForegroundColor Green
