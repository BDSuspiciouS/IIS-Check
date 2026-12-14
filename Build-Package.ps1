<#
.SYNOPSIS
    Builds the two packages from the files in this folder (the English sources):
      IIS-Check-v<version>.zip   field tool for the lead engineers
      IIS-SOC-v<version>.zip     dashboard + documentation for the SOC
    The test lab, passwords and results are NOT included.
.NOTES
    Author: Batikan Dulger
    Version 1.5 - 2026-12-14
#>
param([string]$Version = '1.5')
$ErrorActionPreference = 'Stop'
$source = $PSScriptRoot
$utf8Bom = New-Object Text.UTF8Encoding $true
if (Test-Path (Join-Path $source 'package')) { Remove-Item (Join-Path $source 'package') -Recurse -Force }

# ---- Field tool ----
$fieldSource = Join-Path $source 'field-tool'
$field = Join-Path $source 'package\IIS-Check'
$null = New-Item -ItemType Directory -Path "$field\scripts", "$field\Examples" -Force
foreach ($s in 'IIS-Check-Menu.ps1', 'Start-IISCheckCustomer.ps1', 'Test-IISVulnerability.ps1', 'Merge-IISOverview.ps1') {
    # UTF-8 with BOM, otherwise Windows PowerShell 5.1 shows accented characters wrongly
    [IO.File]::WriteAllText((Join-Path "$field\scripts" $s), [IO.File]::ReadAllText((Join-Path $fieldSource "scripts\$s")), $utf8Bom)
}
Copy-Item (Join-Path $fieldSource 'Start IIS-Check.cmd') $field
[IO.File]::WriteAllText("$field\README.txt", [IO.File]::ReadAllText((Join-Path $fieldSource 'README.txt')), $utf8Bom)
Copy-Item (Join-Path $fieldSource 'Examples\servers-example.txt') "$field\Examples"

# ---- SOC ----
$socSource = Join-Path $source 'soc-dashboard'
$soc = Join-Path $source 'package\IIS-SOC'
$null = New-Item -ItemType Directory -Path "$soc\Documentation" -Force
Copy-Item (Join-Path $socSource 'IIS-Dashboard.html') $soc
[IO.File]::WriteAllText("$soc\README.txt", [IO.File]::ReadAllText((Join-Path $socSource 'README-SOC.txt')), $utf8Bom)
Copy-Item (Join-Path $source 'docs\*') "$soc\Documentation"

# ---- Checks ----
foreach ($s in Get-ChildItem "$field\scripts\*.ps1") {
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($s.FullName, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw "Syntax error in $($s.Name): $($errors[0].Message)" }
}
$allFiles = Get-ChildItem (Join-Path $source 'package') -Recurse -File
$forbidden = $allFiles | Where-Object { $_.Name -match 'password|lab|\.env|vm-ip' -and $_.Name -notmatch 'exposure' }
if ($forbidden) { throw "Unintended files in the package: $($forbidden.Name -join ', ')" }
$leaks = Select-String -Path $allFiles.FullName -Pattern 'iistest|192\.168\.107' -List
if ($leaks) { throw "Test lab data in: $($leaks.Path -join ', ')" }

foreach ($p in @(@{ Folder = $field; Zip = "IIS-Check-v$Version.zip" }, @{ Folder = $soc; Zip = "IIS-SOC-v$Version.zip" })) {
    $zip = Join-Path $source $p.Zip
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path $p.Folder -DestinationPath $zip
    Write-Output ("{0}  ({1} KB)" -f $p.Zip, [math]::Round((Get-Item $zip).Length / 1KB))
    Get-ChildItem $p.Folder -Recurse -File | ForEach-Object { '    ' + $_.FullName.Substring($p.Folder.Length + 1) }
}
