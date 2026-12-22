<#
.SYNOPSIS
    IIS-Check Scanner: the menu for the IIS check of December 2026 (NemesIIS, iis2bleed, CVE-2026-105519).
    Start it through "Start IIS-Check.cmd" in the IIS-Check-Scanner folder.

.DESCRIPTION
    Meant for the lead engineer at one customer. Enter the customer name, choose how the servers
    are found (Active Directory, network scan, a list or this computer), and run the check.
    After every scan the tool creates one result file (zip) in the Results folder. You send that
    file to the SOC.

.NOTES
    Author: Batikan Dulger
    Version 1.9.11 - 2026-12-22 (This computer: one failed step no longer stops the check, and a failed check always gives a result file with debug). 1.9.10 - 2026-12-21 (new IOCs, SHA-1 hashes). 1.9.9 - 2026-12-18 (IOCs are fetched online, signed; built-in list without internet)
#>
[CmdletBinding()]
param(
    # Internal: 'Local' is used when the menu restarts itself with administrator rights
    [string]$Action,
    [string]$Customer,
    # Optional: start right away with this account (for example from your own start script)
    [System.Management.Automation.PSCredential]$Credential,
    # Start with debug mode on (also: D in the menu)
    [switch]$DebugMode
)

$ErrorActionPreference = 'Stop'
$ToolVersion = '1.9.11'
# Debug mode is per session (not saved): extra timeline per server in the result file
$Script:DebugOn = [bool]$DebugMode
$ScriptFolder = $PSScriptRoot
$PackageFolder = Split-Path $ScriptFolder -Parent
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
try { $Host.UI.RawUI.WindowTitle = "IIS-Check Scanner - version $ToolVersion" } catch { }

# Files from a downloaded zip are 'blocked'; unblocking them is harmless and avoids warnings
Get-ChildItem $PackageFolder -Recurse -File -Include *.ps1, *.cmd -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

foreach ($required in 'Start-IISCheckCustomer.ps1', 'Test-IISVulnerability.ps1', 'Merge-IISOverview.ps1') {
    if (-not (Test-Path (Join-Path $ScriptFolder $required))) {
        Write-Host "File missing: scripts\$required. Extract the zip again, completely." -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
        exit 1
    }
}
if ($PSVersionTable.PSVersion.Major -lt 5) {
    Write-Host "PowerShell $($PSVersionTable.PSVersion) is too old: version 5.1 or newer is required." -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}

# ------------------------------------------------------------------
# Folders and settings
# ------------------------------------------------------------------
$ResultsFolder = Join-Path $PackageFolder 'Results'
$WorkFolder = Join-Path $PackageFolder 'Work'
try { $null = New-Item -ItemType Directory -Path $ResultsFolder, $WorkFolder -Force; [IO.File]::OpenWrite((Join-Path $WorkFolder 'writetest.tmp')).Close(); Remove-Item (Join-Path $WorkFolder 'writetest.tmp') }
catch {
    $baseFolder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'IIS-Check'
    $ResultsFolder = Join-Path $baseFolder 'Results'; $WorkFolder = Join-Path $baseFolder 'Work'
    $null = New-Item -ItemType Directory -Path $ResultsFolder, $WorkFolder -Force
}
$SettingsFile = Join-Path $WorkFolder 'settings.json'
$Settings = [pscustomobject]@{ Customer = ''; Quick = $false }
if (Test-Path $SettingsFile) {
    try {
        $loaded = Get-Content $SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $loaded.PSObject.Properties) { if ($Settings.PSObject.Properties[$p.Name]) { $Settings.($p.Name) = $p.Value } }
    } catch { }
}
function Save-Settings { $Settings | ConvertTo-Json | Set-Content $SettingsFile -Encoding UTF8 }
if ($Customer) { $Settings.Customer = $Customer }
$Script:Account = $Credential   # PSCredential; never stored
$Script:LastRun = $null

# ------------------------------------------------------------------
# Helper functions
# ------------------------------------------------------------------
function Test-IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Write-Line([string]$char = '-') { Write-Host ('  ' + ($char * 74)) -ForegroundColor DarkCyan }
function Wait-ForEnter { Write-Host ''; Read-Host '  Press Enter to go back to the menu' | Out-Null }
function Read-Answer([string]$text, [string]$default = '') {
    $prompt = if ($default) { "  $text [$default]" } else { "  $text" }
    $answer = Read-Host $prompt
    if ([string]::IsNullOrWhiteSpace($answer)) { $default } else { $answer.Trim() }
}
function Read-YesNo([string]$text, [bool]$default = $true) {
    $hint = if ($default) { 'Y/n' } else { 'y/N' }
    $answer = Read-Host "  $text ($hint)"
    if ([string]::IsNullOrWhiteSpace($answer)) { return $default }
    return ($answer -match '^[jJyY]')   # j/J is still accepted as yes
}
function Select-File([string]$title) {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.Title = $title; $dialog.Filter = 'Text file (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*'; $dialog.InitialDirectory = $PackageFolder
        if ($dialog.ShowDialog() -eq 'OK') { return $dialog.FileName }
        return ''
    } catch { return (Read-Answer "$title (full path)") }
}
function Get-SafeName([string]$name) { $name -replace '[^\w\-]', '_' }
function Test-IPRange([string]$range) {
    $range -match '^\d{1,3}(\.\d{1,3}){3}(/(1[6-9]|2\d|3[0-2])|-\d{1,3}|-\d{1,3}(\.\d{1,3}){3})?$'
}

function Set-Customer {
    Write-Host ''
    Write-Host '  For which customer are you running the check? This name goes into the result.' -ForegroundColor Gray
    do { $name = Read-Answer 'Customer name' $Settings.Customer } while (-not $name)
    $Settings.Customer = $name; Save-Settings
}
function New-RunFolder {
    $folder = Join-Path $WorkFolder ("{0}_{1}" -f (Get-SafeName $Settings.Customer), (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $null = New-Item -ItemType Directory -Path $folder -Force
    $folder
}

# ------------------------------------------------------------------
# Result file: one zip with all results + result.json for the SOC
# ------------------------------------------------------------------
function New-Result([string]$run, [string]$scanType, [string]$range, [datetime]$started) {
    $readCsv = { param($name) $path = Join-Path $run $name; if (Test-Path $path) { @(Import-Csv $path -Delimiter ';' -Encoding UTF8) } else { @() } }
    $servers = @(Get-ChildItem $run -Filter '*.csv' -File | Where-Object { $_.Name -notin 'Inventory.csv', 'Unreachable.csv', 'ServerList.csv' } |
        ForEach-Object { Import-Csv $_.FullName -Delimiter ';' -Encoding UTF8 } | Where-Object { $_.Server -and $_.ScriptVersion })
    if (-not $servers.Count -and -not @(& $readCsv 'Unreachable.csv').Count) { return $null }   # @(): one single row has no Count in PowerShell 5.1
    foreach ($s in $servers) {
        # Add the log hits (first 20 lines), from <server>_loghits.txt or <customer>_<server>_<time>_loghits.txt
        $hitFile = Get-ChildItem $run -Filter '*_loghits.txt' -File | Where-Object { $_.Name -like "$($s.Server)_*" -or $_.Name -like "*_$($s.Server)_*" } | Select-Object -First 1
        $sample = if ($hitFile) { (Get-Content $hitFile.FullName -Encoding UTF8 -TotalCount 20) -join "`n" } else { '' }
        $s | Add-Member -NotePropertyName LogSample -NotePropertyValue $sample -Force
    }
    $result = [ordered]@{
        Format        = 'IIS-Check-Result'
        FormatVersion = 2
        ToolVersion   = $ToolVersion
        Customer      = $Settings.Customer
        ScanType      = $scanType
        Range         = $range
        QuickRun      = [bool]$Settings.Quick
        Started       = $started.ToString('yyyy-MM-dd HH:mm:ss')
        Finished      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        RunBy         = "$env:USERDOMAIN\$env:USERNAME"
        Account       = $(if ($Script:Account) { $Script:Account.UserName } else { "$env:USERDOMAIN\$env:USERNAME" })
        Computer      = $env:COMPUTERNAME
        Servers       = $servers
        Unreachable   = @(& $readCsv 'Unreachable.csv')
        Inventory     = @(& $readCsv 'Inventory.csv')
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $run 'result.json') -Encoding UTF8
    $zip = Join-Path $ResultsFolder ("IIS-Check_{0}_{1}.zip" -f (Get-SafeName $Settings.Customer), (Get-Date -Format 'yyyyMMdd_HHmmss'))
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path (Join-Path $run '*') -DestinationPath $zip
    $zip
}

function Show-Result([string]$zip, [string]$run) {
    Write-Host ''
    Write-Line '='
    if ($zip) {
        Write-Host '   RESULT READY - send this file to the SOC:' -ForegroundColor Green
        Write-Host "   $zip" -ForegroundColor White
        Write-Host '   (contains all results, the overview and the log of this run)' -ForegroundColor DarkGray
    } else {
        Write-Host '   No results in this run: no result file was created.' -ForegroundColor Yellow
    }
    Write-Line '='
    if ($zip -and (Read-YesNo 'Open the folder with the result file?')) { Start-Process explorer.exe "/select,`"$zip`"" }
    $html = Join-Path $run 'Overview\Overview.html'
    if ((Test-Path $html) -and (Read-YesNo 'View the overview of this run in the browser?' $false)) { Invoke-Item $html }
}

# ------------------------------------------------------------------
# Scans
# ------------------------------------------------------------------
function Invoke-Scan([hashtable]$source, [string]$scanType, [string]$rangeText = '') {
    $run = New-RunFolder
    $started = Get-Date
    $p = @{ Customer = $Settings.Customer; OutputPath = $run; CreateOverview = $true; AskConfirmation = $true }
    foreach ($k in $source.Keys) { $p[$k] = $source[$k] }
    if ($Settings.Quick) { $p.Quick = $true }
    if ($Script:DebugOn) { $p.DebugMode = $true }
    if ($Script:Account) { $p.Credential = $Script:Account }

    Clear-Host
    Write-Host ''
    Write-Host "  $scanType - customer $($Settings.Customer)" -ForegroundColor White
    try { Start-Transcript -Path (Join-Path $run 'log.txt') | Out-Null } catch { }
    try {
        & (Join-Path $ScriptFolder 'Start-IISCheckCustomer.ps1') @p
    } catch {
        Write-Host ''
        Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host '  Common causes: no administrator rights on the servers, WinRM blocked by the firewall,' -ForegroundColor Red
        Write-Host '  or this computer is not in the customer''s domain (then choose A: Another account).' -ForegroundColor Red
    } finally {
        try { Stop-Transcript | Out-Null } catch { }
    }
    $zip = New-Result $run $scanType $rangeText $started
    $Script:LastRun = $run
    Show-Result $zip $run
    Wait-ForEnter
}

function Read-IPRange {
    Write-Host ''
    Write-Host '  Network range, for example 10.1.0.0/24 or 10.1.0.10-60. Several: separate with a comma.' -ForegroundColor Gray
    Write-Host '  Only scan networks of this customer.' -ForegroundColor Yellow
    $typed = Read-Answer 'Range(s)'
    $parts = @($typed -split '[,; ]+' | Where-Object { $_ })
    if (-not $parts.Count) { Write-Host '  No range given.' -ForegroundColor Yellow; Start-Sleep 2; return $null }
    $invalid = @($parts | Where-Object { -not (Test-IPRange $_) })
    if ($invalid.Count) { Write-Host "  Invalid range: $($invalid -join ', ') (use 10.1.0.0/24 or 10.1.0.10-60, maximum /16)" -ForegroundColor Red; Start-Sleep 3; return $null }
    return , $parts
}

function Start-ADScan([bool]$withNetwork) {
    Write-Host ''
    Write-Host '  Active Directory: press Enter for the domain of this computer.' -ForegroundColor Gray
    $dc = Read-Answer 'Domain controller or domain name (empty = this domain)'
    $ou = Read-Answer 'Only this OU, e.g. OU=Servers,DC=customer,DC=local (empty = whole domain)'
    $source = @{ AD = $true }
    if ($dc) { $source.ADServer = $dc }
    if ($ou) { $source.SearchBase = $ou }
    if ($withNetwork) {
        $range = Read-IPRange
        if (-not $range) { return }
        $source.Range = $range
        Invoke-Scan $source 'AD+Network' ($range -join ', ')
    } else {
        Invoke-Scan $source 'AD'
    }
}

function Start-NetworkScan {
    $range = Read-IPRange
    if (-not $range) { return }
    Invoke-Scan @{ Range = $range } 'Network' ($range -join ', ')
}

function Start-ListScan {
    Write-Host ''
    Write-Host '  Type server names or IP addresses, separated by commas.' -ForegroundColor Gray
    Write-Host '  Or just press Enter to pick a text file (one name per line).' -ForegroundColor Gray
    $typed = Read-Answer 'Servers'
    if ($typed) { $servers = @($typed -split '[,; ]+' | Where-Object { $_ }) }
    else {
        $file = Select-File 'Pick a text file with server names'
        if (-not $file) { return }
        $servers = @($file)
    }
    Invoke-Scan @{ Servers = $servers } 'List'
}

function Start-LocalCheck {
    if (-not (Test-IsAdmin)) {
        Write-Host ''
        Write-Host '  Checking this computer needs administrator rights.' -ForegroundColor Yellow
        if (Read-YesNo 'Restart as administrator (Windows will ask for confirmation)?') {
            $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action Local -Customer `"$($Settings.Customer)`"$(if ($Script:DebugOn) { ' -DebugMode' })"
            try { Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments } catch { Write-Host '  Cancelled.' -ForegroundColor Yellow; Start-Sleep 2 }
        }
        return
    }
    $run = New-RunFolder
    $started = Get-Date
    Clear-Host
    Write-Host ''
    Write-Host "  Check of this computer ($env:COMPUTERNAME) - customer $($Settings.Customer)" -ForegroundColor White
    Write-Host '  This can take a few minutes if there are many IIS logs.' -ForegroundColor DarkGray
    try { Start-Transcript -Path (Join-Path $run 'log.txt') | Out-Null } catch { }
    try {
        # 1.9.11: in its own runspace. Called directly inside this try, every small error in the check would stop
        # the whole check; now such a step is skipped, the same as on servers that are checked over WinRM.
        $ps = [PowerShell]::Create()
        $null = $ps.AddCommand((Join-Path $ScriptFolder 'Test-IISVulnerability.ps1')).AddParameters(@{
            Customer = $Settings.Customer; OutputPath = $run; Quick = [bool]$Settings.Quick; DebugMode = $Script:DebugOn })
        $failure = $null
        try { $ps.Invoke() | ForEach-Object { Write-Host $_ } } catch { $failure = $_.Exception.GetBaseException() }
        $csv = Get-ChildItem $run -Filter '*.csv' | Select-Object -First 1
        if ($csv) {
            $r = Import-Csv $csv.FullName -Delimiter ';' -Encoding UTF8
            $color = switch ([int]$r.PreliminaryStatus) { 0 { 'Gray' } 7 { 'Green' } 6 { 'Red' } default { 'Yellow' } }
            Write-Host ''
            Write-Host "  RESULT: $($r.StatusText)" -ForegroundColor $color
            $r | Select-Object Server, OS, OSBuild, IIS, ASPNET, DotNetBuild, DotNetKB, DotNetOK, OobKB, OobOK, LastReboot,
                RebootAfterPatch, RebootPending, OnTime, IOCCount, IOCDetails, LogAttempts, LogKinds, LogOther, Notes | Format-List | Out-String | Write-Host
            & (Join-Path $ScriptFolder 'Merge-IISOverview.ps1') -InputPath $run -OutputPath (Join-Path $run 'Overview') | Out-Null
        } else {
            # No result: record this server with the reason, so the SOC sees it too
            $step = @($ps.Streams.Information | Where-Object { "$($_.MessageData)" -like 'IISCHECK-STEP *' } | Select-Object -Last 1)
            $step = if ($step.Count) { "$($step[0].MessageData)".Substring(14) } else { 'start' }
            $reason = if ($failure) { $failure.Message } else { 'the check stopped without a result' }
            Write-Host "  ERROR at step '$step': $reason" -ForegroundColor Red
            [pscustomobject]@{ Customer = $Settings.Customer; Server = $env:COMPUTERNAME; Error = "Local check stopped at step '$step': $reason" } |
                Export-Csv (Join-Path $run 'Unreachable.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
            $lines = @("IIS-Check $ToolVersion - $env:COMPUTERNAME - $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) - PowerShell $($PSVersionTable.PSVersion)"
                "No result. Last step: $step", "Reason: $reason")
            if ($failure.ErrorRecord) { $lines += "$($failure.ErrorRecord.InvocationInfo.PositionMessage)" }
            $lines += @($ps.Streams.Error | Select-Object -Last 25 | ForEach-Object { "! line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" })
            $lines | Set-Content (Join-Path $run "$($env:COMPUTERNAME)_debug.txt") -Encoding UTF8
        }
        $ps.Dispose()
        # Debug files in the folder Debug, the same as for a scan of several servers
        $debugFiles = @(Get-ChildItem $run -Filter '*_debug.txt' -File)
        if ($debugFiles.Count) {
            $debugFolder = Join-Path $run 'Debug'
            $null = New-Item -ItemType Directory -Path $debugFolder -Force
            $debugFiles | Move-Item -Destination $debugFolder
            Write-Host "  Debug: $debugFolder (also in the result file)" -ForegroundColor Magenta
        }
    } catch {
        Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
    } finally { try { Stop-Transcript | Out-Null } catch { } }
    $zip = New-Result $run 'This computer' '' $started
    $Script:LastRun = $run
    Show-Result $zip $run
    Wait-ForEnter
}

function Show-Help {
    Clear-Host
    @"

  HELP - IIS-Check Scanner

  WHAT IT DOES
    Checks Windows servers for NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705)
    and CVE-2026-105519: is IIS/ASP.NET present, are the .NET update (8 Dec) and the
    Windows OOB update (10 Dec) installed, was the server rebooted afterwards, and are there
    traces of abuse (files, tasks, accounts, IIS logs). The script CHANGES NOTHING on the servers.

  REQUIREMENTS
    - Run this on a management server in the customer's domain.
    - An account with local administrator rights on the servers (for example a domain admin).
      If you are logged in with a different account, choose A and enter the admin account.
    - WinRM (port 5985) open to the servers. Servers without WinRM are reported as
      'no result' and so also reach the SOC.

  HOW TO USE IT
    1. Choose 3 (AD + network) for the most complete scan, or 1 if AD alone is enough.
    2. First you see which servers were found. Type Y to start the check.
    3. The results appear live on screen.
    4. Afterwards there is a result file (zip) in the Results folder.
       SEND THAT FILE TO THE SOC. You do not need to do anything else.

  QUICK RUN (F)
    Skips searching the IIS logs: much faster in large environments, but it can miss
    possible attack attempts. Only use it if the SOC asks for it.

  DEBUG MODE (D)
    For when a scan hangs or takes very long. The folder Debug appears after a scan, inside the result file
    (and in the Work folder of that run), with:
    Scanner-debug.txt (when every server started, finished, failed or was stopped) and one
    file per server (how long every step took, memory, skipped errors, the log files read).
    A server that does not answer within 20 minutes is always stopped; with debug mode on you
    also see at which step it hung. Send the result file to the SOC as usual.

  COLORS DURING THE SCAN
    Red/white = action needed now (IOC hit or vulnerable). Yellow = attention. Green/gray = fine.
    On an IOC hit: call the SOC right away, do not wait for the result file.

  Tool: Batikan Dulger - version $ToolVersion
"@ | Write-Host
    Wait-ForEnter
}

# ------------------------------------------------------------------
# Restart as administrator for the local check
# ------------------------------------------------------------------
if ($Action -eq 'Local') { Start-LocalCheck; exit 0 }

# ------------------------------------------------------------------
# Start: ask for the customer name, then the menu
# ------------------------------------------------------------------
Clear-Host
Write-Host ''
Write-Line '='
Write-Host '   IIS-CHECK SCANNER' -ForegroundColor White
Write-Host "   Batikan Dulger  -  version $ToolVersion" -ForegroundColor DarkGray
Write-Line '='
Set-Customer

while ($true) {
    Clear-Host
    $accountText = if ($Script:Account) { $Script:Account.UserName } else { "$env:USERDOMAIN\$env:USERNAME (logged-in account)" }
    Write-Host ''
    Write-Line '='
    Write-Host '   IIS-CHECK SCANNER' -ForegroundColor White
    Write-Host '   NemesIIS  |  iis2bleed  |  CVE-2026-105519' -ForegroundColor Gray
    Write-Host "   Batikan Dulger  -  version $ToolVersion" -ForegroundColor DarkGray
    Write-Line '='
    Write-Host '   Customer     : ' -NoNewline; Write-Host $Settings.Customer -ForegroundColor Green
    Write-Host ('   Account      : ' + $accountText)
    if ($Settings.Quick) { Write-Host '   Quick run    : ON (IIS logs are not searched)' -ForegroundColor Yellow }
    if ($Script:DebugOn) { Write-Host '   Debug mode   : ON (timeline per server in the result file, folder Debug)' -ForegroundColor Magenta }
    Write-Line
    Write-Host '   CHECK SERVERS' -ForegroundColor Cyan
    Write-Host '    1  Active Directory        all active Windows servers from AD'
    Write-Host '    2  Network range           scan IP ranges for WinRM and web ports'
    Write-Host '    3  AD + network            ' -NoNewline; Write-Host 'recommended: also finds servers outside AD' -ForegroundColor Green
    Write-Host '    4  Server list             names, IP addresses or a text file'
    Write-Host '    5  This computer           only the server you are on now'
    Write-Host '   RESULT' -ForegroundColor Cyan
    Write-Host '    R  Open the folder with result files (to send to the SOC)'
    Write-Host '    O  View the overview of the last run'
    Write-Host '   OTHER' -ForegroundColor Cyan
    Write-Host '    C  Change customer name   A  Another account   F  Quick run on/off'
    Write-Host '    D  Debug mode on/off      H  Help                   Q  Quit'
    Write-Line
    $choice = (Read-Host '   Choice').Trim().ToUpperInvariant()
    try {
        switch ($choice) {
            '1' { Start-ADScan $false }
            '2' { Start-NetworkScan }
            '3' { Start-ADScan $true }
            '4' { Start-ListScan }
            '5' { Start-LocalCheck }
            'R' { Invoke-Item $ResultsFolder }
            'O' {
                $run = $Script:LastRun
                if (-not $run) { $run = (Get-ChildItem $WorkFolder -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName }
                $html = if ($run) { Join-Path $run 'Overview\Overview.html' } else { '' }
                if ($html -and (Test-Path $html)) { Invoke-Item $html } else { Write-Host '   No overview yet: run a check first.' -ForegroundColor Yellow; Start-Sleep 2 }
            }
            'C' { Set-Customer }
            'A' {
                if ($Script:Account -and (Read-YesNo "Go back to the logged-in account ($env:USERDOMAIN\$env:USERNAME)?" $false)) { $Script:Account = $null }
                else { try { $Script:Account = Get-Credential -Message 'Account with administrator rights on the servers (DOMAIN\user)' } catch { } }
            }
            'F' { $Settings.Quick = -not $Settings.Quick; Save-Settings }
            'D' { $Script:DebugOn = -not $Script:DebugOn }
            'H' { Show-Help }
            'Q' { exit 0 }
            ''  { }
            default { Write-Host '   Unknown choice.' -ForegroundColor Yellow; Start-Sleep 1 }
        }
    } catch {
        Write-Host "   ERROR: $($_.Exception.Message)" -ForegroundColor Red
        Wait-ForEnter
    }
}
