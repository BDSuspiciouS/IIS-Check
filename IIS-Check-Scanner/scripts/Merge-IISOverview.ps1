<#
.SYNOPSIS
    Merges the results of Test-IISVulnerability.ps1 into one overview per server and per customer,
    and calculates the final status with the internet exposure included.

.PARAMETER InputPath
    Folder with the CSV files of Test-IISVulnerability.ps1 (for example the central share).

.PARAMETER Exposure
    CSV (;) with columns: Customer;Server;Public;ReachableUntil;DMZ
      Public         = Yes / No / Unknown   (was the server reachable from the internet?)
      ReachableUntil = date/time until when it was reachable while unpatched (free text field)
      DMZ            = Yes / No / Unknown
    Missing servers count as Public = Unknown: that is treated as Yes (worst case).

.PARAMETER ServerList
    Optional. CSV (;) with columns Customer;Server: all Windows servers that should exist
    (from RMM or CMDB). Servers without a result get status 1 (Unknown).

.PARAMETER OutputPath
    Where the overview goes: Overview_servers.csv, Overview_customers.csv, Today.csv and Overview.html.

.NOTES
    Author: Batikan Dulger
    Version 1.7.1 - 2026-12-15. Only reads the input; only writes in the output folder.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [string]$Exposure,
    [string]$ServerList,
    [string]$OutputPath = (Join-Path $InputPath 'Overview'),
    # Also read subfolders (all customers and all runs). Per customer, the newest ServerList.csv applies.
    [switch]$Recurse
)

$ErrorActionPreference = 'Stop'

$statusName = @{
    0 = '0 - Not applicable'
    1 = '1 - Unknown'
    2 = '2 - Vulnerable'
    3 = '3 - Reboot missing'
    4 = '4 - Cannot be patched (2012)'
    5 = '5 - Assume breach'
    6 = '6 - IOC hit'
    7 = '7 - Done / on time'
}
# Severity to determine the worst status per customer (higher = worse)
$severity = @{ 6 = 8; 2 = 7; 4 = 6; 5 = 5; 1 = 4; 3 = 3; 7 = 1; 0 = 0 }
$action = @{
    0 = 'None (record the HTTP/2 status)'
    1 = 'Run the script or track down the server; counts as red'
    2 = 'Patch + reboot today; take it off the internet until then'
    3 = 'Reboot today'
    4 = 'Isolate today; phase-out plan'
    5 = 'Investigate following the NCSC decision tree; then replace keys and passwords'
    6 = 'To the technical lead within 1 hour; consider isolating'
    7 = 'Record evidence; review log attempts if present'
}

function Get-Key($customerName, $serverName) { ('{0}|{1}' -f $customerName, $serverName).ToUpperInvariant() }

# ---- Read input ---------------------------------------------------------
$csvFiles = @(Get-ChildItem -Path $InputPath -Filter '*.csv' -File -Recurse:$Recurse |
    Where-Object { $_.FullName -notmatch '\\Overview(_all_customers)?\\' })
$results = @($csvFiles | Where-Object { $_.Name -notin 'ServerList.csv', 'Inventory.csv', 'Unreachable.csv' } |
    ForEach-Object { Import-Csv -Path $_.FullName -Delimiter ';' -Encoding UTF8 } |
    Where-Object { $_.Server -and $_.Customer -and $_.ScriptVersion -and $_.Timestamp })   # only script results, not ServerList.csv etc.

# Only the newest result per server
$latest = @{}
foreach ($u in $results) {
    $key = Get-Key $u.Customer $u.Server
    if (-not $latest.ContainsKey($key) -or [datetime]$u.Timestamp -gt [datetime]$latest[$key].Timestamp) {
        $latest[$key] = $u
    }
}

$exposureMap = @{}
if ($Exposure) {
    foreach ($e in (Import-Csv -Path $Exposure -Delimiter ';' -Encoding UTF8)) { $exposureMap[(Get-Key $e.Customer $e.Server)] = $e }
}

# ---- Final status per server --------------------------------------------
$servers = New-Object System.Collections.Generic.List[object]
foreach ($key in $latest.Keys) {
    $u = $latest[$key]
    $e = $exposureMap[$key]
    $public = if ($e -and $e.Public) { $e.Public } else { 'Unknown' }
    $dmz = if ($e -and $e.DMZ) { $e.DMZ } else { 'Unknown' }
    $s = [int]$u.PreliminaryStatus
    $remarks = New-Object System.Collections.Generic.List[string]

    if ($s -eq 5 -and $public -eq 'No') {
        $s = 7; $remarks.Add('Patched late but not reachable from the internet: check the logs (NCSC)')
    }
    if ($s -eq 7 -and $u.OnTime -ne 'Yes' -and $public -ne 'No') { $s = 5 }
    if ($s -in 5, 6 -and $dmz -ne 'Yes') { $remarks.Add('Not (certainly) in a DMZ: assume lateral movement') }
    if ([int]$u.LogAttempts -gt 0) { $remarks.Add("$($u.LogAttempts) attempts in logs ($($u.LogFirst) - $($u.LogLast))$(if ($u.LogKinds) { ": $($u.LogKinds)" })") }
    if ([int]$u.LogOther -gt 0) { $remarks.Add("$($u.LogOther) other log lines, not counted as attempts (usually a vulnerability scanner)") }
    if ($u.LogScanComplete -eq 'No') { $remarks.Add('Log scan incomplete (limit)') }
    if ([int]$u.MachineKeyExplicit -gt 0 -and $s -in 5, 6) { $remarks.Add('Explicit machineKey: replace it') }
    if ($u.AppPoolsLocalSystem) { $remarks.Add('App pool as LocalSystem') }
    if ($u.DefenderPresent -ne 'Yes') { $remarks.Add('No Defender seen: check other EDR') }

    $servers.Add([pscustomobject][ordered]@{
        Customer          = $u.Customer
        Server            = $u.Server
        Status            = $s
        StatusText        = $statusName[$s]
        Action            = $action[$s]
        Public            = $public
        ReachableUntil    = if ($e) { $e.ReachableUntil } else { '' }
        DMZ               = $dmz
        OS                = $u.OS
        Products          = $u.Products
        DotNetOK          = $u.DotNetOK
        OobOK             = $u.OobOK
        RebootAfterPatch  = $u.RebootAfterPatch
        OnTime            = $u.OnTime
        LastReboot        = $u.LastReboot
        IOCCount          = $u.IOCCount
        IOCDetails        = $u.IOCDetails
        LogAttempts       = $u.LogAttempts
        LogKinds          = $u.LogKinds
        LogTopSources     = $u.LogTopSources
        LogOther          = $u.LogOther
        Iis2bleedPatched  = $u.Iis2bleedPatched
        FormsAuthApps     = $u.FormsAuthApps
        Http2Tls          = $u.Http2Tls
        HttpSysOtherApps  = $u.HttpSysOtherApps
        Remarks           = ($remarks -join ' | ')
        ScriptNotes       = $u.Notes
        CheckedAt         = $u.Timestamp
    })
}

# Expected servers without a result -> Unknown
$expected = @()
if ($ServerList) { $expected = @(Import-Csv -Path $ServerList -Delimiter ';' -Encoding UTF8) }
elseif ($Recurse) {
    # Per customer the newest ServerList.csv (older runs can contain servers that are gone by now)
    $lists = foreach ($f in ($csvFiles | Where-Object Name -eq 'ServerList.csv')) {
        $rows = @(Import-Csv -Path $f.FullName -Delimiter ';' -Encoding UTF8)
        if ($rows.Count) { [pscustomobject]@{ Customer = $rows[0].Customer; Time = $f.LastWriteTime; Rows = $rows } }
    }
    $expected = @($lists | Group-Object Customer | ForEach-Object { ($_.Group | Sort-Object Time -Descending | Select-Object -First 1).Rows })
}
if ($expected.Count) {
    foreach ($v in $expected) {
        if (-not $latest.ContainsKey((Get-Key $v.Customer $v.Server))) {
            $servers.Add([pscustomobject][ordered]@{
                Customer = $v.Customer; Server = $v.Server; Status = 1; StatusText = $statusName[1]; Action = $action[1]
                Public = ''; ReachableUntil = ''; DMZ = ''; OS = ''; Products = ''; DotNetOK = ''; OobOK = ''
                RebootAfterPatch = ''; OnTime = ''; LastReboot = ''; IOCCount = ''; IOCDetails = ''
                LogAttempts = ''; LogKinds = ''; LogTopSources = ''; LogOther = ''; Iis2bleedPatched = ''; FormsAuthApps = ''; Http2Tls = ''; HttpSysOtherApps = ''; Remarks = 'No script result'; ScriptNotes = ''; CheckedAt = ''
            })
        }
    }
}

# ---- Per customer -----------------------------------------------------------
$customers = foreach ($g in ($servers | Group-Object Customer)) {
    $worst = ($g.Group | Sort-Object { $severity[[int]$_.Status] } -Descending | Select-Object -First 1).Status
    $row = [ordered]@{ Customer = $g.Name; Servers = $g.Count; Worst = $statusName[[int]$worst]; Severity = $severity[[int]$worst] }
    foreach ($n in 6, 5, 2, 4, 3, 1, 7, 0) { $row["S$n"] = @($g.Group | Where-Object { [int]$_.Status -eq $n }).Count }
    [pscustomobject]$row
}
$customers = @($customers | Sort-Object @{ e = 'Severity'; Descending = $true }, Customer)

$today = @($servers | Where-Object { [int]$_.Status -in 1, 2, 3, 4, 5, 6 } |
    Sort-Object @{ e = { $severity[[int]$_.Status] }; Descending = $true }, Customer, Server)

# ---- Output -----------------------------------------------------------------
$null = New-Item -ItemType Directory -Path $OutputPath -Force
$servers | Sort-Object Customer, Server | Export-Csv (Join-Path $OutputPath 'Overview_servers.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
$customers | Select-Object * -ExcludeProperty Severity | Export-Csv (Join-Path $OutputPath 'Overview_customers.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
$today | Export-Csv (Join-Path $OutputPath 'Today.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8

# HTML overview
function Format-Html($text) { [System.Net.WebUtility]::HtmlEncode([string]$text) }
$color = @{ 6 = '#7f1d1d'; 5 = '#b91c1c'; 2 = '#dc2626'; 4 = '#c2410c'; 3 = '#d97706'; 1 = '#6b7280'; 7 = '#15803d'; 0 = '#9ca3af' }
$total = @{}; foreach ($n in 0..7) { $total[$n] = @($servers | Where-Object { [int]$_.Status -eq $n }).Count }

$sb = New-Object System.Text.StringBuilder
[void]$sb.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>IIS-Check overview</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#111;background:#fafafa}
h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:28px 0 8px}
.sub{color:#555;font-size:13px;margin-bottom:16px}
.tiles{display:flex;flex-wrap:wrap;gap:8px}
.tile{background:#fff;border:1px solid #ddd;border-left:6px solid;padding:8px 12px;min-width:150px}
.tile b{font-size:22px;display:block}
table{border-collapse:collapse;background:#fff;font-size:13px;width:100%}
th,td{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f1f1f1;position:sticky;top:0}
.st{color:#fff;padding:1px 6px;border-radius:3px;white-space:nowrap}
td.n{text-align:right}
</style></head><body>
<h1>IIS vulnerabilities December 2026 - overview</h1>
<div class="sub">NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705), CVE-2026-105519.
Created $(Format-Html ((Get-Date).ToString('yyyy-MM-dd HH:mm'))) from $($latest.Count) script results; $($servers.Count) servers at $($customers.Count) customers.</div>
<div class="tiles">
"@)
foreach ($n in 6, 5, 2, 4, 3, 1, 7, 0) {
    [void]$sb.Append("<div class='tile' style='border-left-color:$($color[$n])'><b>$($total[$n])</b>$(Format-Html $statusName[$n])</div>")
}
[void]$sb.Append("</div><h2>Per customer (worst status first)</h2><table><tr><th>Customer</th><th>Servers</th><th>Worst status</th>")
foreach ($n in 6, 5, 2, 4, 3, 1, 7, 0) { [void]$sb.Append("<th>$n</th>") }
[void]$sb.Append('</tr>')
foreach ($c in $customers) {
    $sn = [int]($c.Worst.Substring(0, 1))
    [void]$sb.Append("<tr><td>$(Format-Html $c.Customer)</td><td class='n'>$($c.Servers)</td><td><span class='st' style='background:$($color[$sn])'>$(Format-Html $c.Worst)</span></td>")
    foreach ($n in 6, 5, 2, 4, 3, 1, 7, 0) { $w = $c."S$n"; [void]$sb.Append("<td class='n'>$(if ($w -gt 0) { $w } else { '' })</td>") }
    [void]$sb.Append('</tr>')
}
[void]$sb.Append("</table><h2>What has to happen today ($($today.Count) servers)</h2><table><tr><th>Status</th><th>Customer</th><th>Server</th><th>Action</th><th>Public</th><th>Products</th><th>IOCs</th><th>Remarks</th></tr>")
foreach ($v in $today) {
    $sn = [int]$v.Status
    [void]$sb.Append("<tr><td><span class='st' style='background:$($color[$sn])'>$(Format-Html $v.StatusText)</span></td><td>$(Format-Html $v.Customer)</td><td>$(Format-Html $v.Server)</td><td>$(Format-Html $v.Action)</td><td>$(Format-Html $v.Public)</td><td>$(Format-Html $v.Products)</td><td>$(Format-Html $v.IOCDetails)</td><td>$(Format-Html $v.Remarks)</td></tr>")
}
[void]$sb.Append("</table><p style='color:#888;font-size:12px;margin-top:24px'>IIS-Check Scanner (NemesIIS, iis2bleed, CVE-2026-105519) &middot; compiled with the scripts of Batikan Dulger &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p></body></html>")
Set-Content -Path (Join-Path $OutputPath 'Overview.html') -Value $sb.ToString() -Encoding UTF8

Write-Output ("{0} servers, {1} customers. IOC: {2} | Assume breach: {3} | Vulnerable: {4} | 2012: {5} | Reboot: {6} | Unknown: {7} | Done: {8} | n/a: {9}" -f
    $servers.Count, $customers.Count, $total[6], $total[5], $total[2], $total[4], $total[3], $total[1], $total[7], $total[0])
Write-Output "Overview: $(Join-Path $OutputPath 'Overview.html')"
