<#
.SYNOPSIS
    Builds the two release zips from the files in this folder:
      IIS-Check-Scanner.zip     the scanner, for the engineers
      IIS-Check-Dashboard.zip   the dashboard and the documentation, for the SOC
    The zip names carry no version number, so the download links in the README always point to
    the latest release. The version is in the release title and inside the tools.
    The test lab, passwords and results are NOT included.
.NOTES
    Author: Batikan Dulger
    Version 1.8.7 - 2026-12-16
#>
$ErrorActionPreference = 'Stop'
$source = $PSScriptRoot
$utf8Bom = New-Object Text.UTF8Encoding $true
$out = Join-Path $source 'package'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }

# ---- IIS-Check Scanner ----
$scannerSource = Join-Path $source 'IIS-Check-Scanner'
$scanner = Join-Path $out 'IIS-Check-Scanner'
$null = New-Item -ItemType Directory -Path "$scanner\scripts", "$scanner\Examples" -Force
foreach ($s in 'IIS-Check-Menu.ps1', 'Start-IISCheckCustomer.ps1', 'Test-IISVulnerability.ps1', 'Merge-IISOverview.ps1') {
    # UTF-8 with BOM, otherwise Windows PowerShell 5.1 shows accented characters wrongly
    [IO.File]::WriteAllText((Join-Path "$scanner\scripts" $s), [IO.File]::ReadAllText((Join-Path $scannerSource "scripts\$s")), $utf8Bom)
}
Copy-Item (Join-Path $scannerSource 'Start IIS-Check.cmd') $scanner
[IO.File]::WriteAllText("$scanner\README.txt", [IO.File]::ReadAllText((Join-Path $scannerSource 'README.txt')), $utf8Bom)
Copy-Item (Join-Path $scannerSource 'Examples\servers-example.txt') "$scanner\Examples"

# ---- IIS-Check Dashboard ----
$dashSource = Join-Path $source 'IIS-Check-Dashboard'
$dash = Join-Path $out 'IIS-Check-Dashboard'
$null = New-Item -ItemType Directory -Path "$dash\Documentation" -Force
Copy-Item (Join-Path $dashSource 'IIS-Check-Dashboard.html') $dash
[IO.File]::WriteAllText("$dash\README.txt", [IO.File]::ReadAllText((Join-Path $dashSource 'README.txt')), $utf8Bom)
Get-ChildItem (Join-Path $source 'docs') -File | Copy-Item -Destination "$dash\Documentation"

# ---- Checks ----
foreach ($s in Get-ChildItem "$scanner\scripts\*.ps1") {
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($s.FullName, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw "Syntax error in $($s.Name): $($errors[0].Message)" }
}
$allFiles = Get-ChildItem $out -Recurse -File
$forbidden = $allFiles | Where-Object { $_.Name -match 'password|lab|\.env|vm-ip' -and $_.Name -notmatch 'exposure' }
if ($forbidden) { throw "Unintended files in the package: $($forbidden.Name -join ', ')" }
$leaks = Select-String -Path $allFiles.FullName -Pattern 'iistest|192\.168\.107' -List
if ($leaks) { throw "Test lab data in: $($leaks.Path -join ', ')" }

foreach ($p in @(@{ Folder = $scanner; Zip = 'IIS-Check-Scanner.zip' }, @{ Folder = $dash; Zip = 'IIS-Check-Dashboard.zip' })) {
    $zip = Join-Path $source $p.Zip
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path $p.Folder -DestinationPath $zip
    Write-Output ("{0}  ({1} KB)" -f $p.Zip, [math]::Round((Get-Item $zip).Length / 1KB))
    Get-ChildItem $p.Folder -Recurse -File | ForEach-Object { '    ' + $_.FullName.Substring($p.Folder.Length + 1) }
}
