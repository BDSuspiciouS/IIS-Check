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
    Version 1.9.9 - 2026-12-18 (column IOCList: which IOC list each server was checked with). 1.9.8 - 2026-12-17. Only reads the input; only writes in the output folder.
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

# Plain names, the same as in the SOC reports
$statusName = @{
    0 = 'Not affected'
    1 = 'Not checked'
    2 = 'Update missing'
    3 = 'Restart needed'
    4 = 'Windows 2012, no update'
    5 = 'Updated late'
    6 = 'Signs of hacking'
    7 = 'Done'
}
# Severity to sort (higher = more urgent)
$severity = @{ 6 = 8; 2 = 7; 4 = 6; 3 = 5; 5 = 4; 1 = 3; 7 = 1; 0 = 0 }
$order = 6, 2, 4, 3, 5, 1, 7, 0
# Group: now = do now, check = look into, ok = nothing to do
$group = @{ 6 = 'now'; 2 = 'now'; 4 = 'now'; 3 = 'now'; 5 = 'check'; 1 = 'check'; 7 = 'ok'; 0 = 'ok' }
$meaning = @{
    6 = 'The check found traces that attackers leave behind: files, scheduled tasks, accounts or requests in the web logs.'
    2 = 'A security update for these vulnerabilities is not installed. The server can be attacked right now.'
    4 = 'Windows Server 2012 with a website on it. There is no update for these vulnerabilities for this Windows version.'
    3 = 'The update is installed, but it only works after a restart. Until then the server is still vulnerable.'
    5 = 'The update was installed only after attacks had started. If the server could be reached from the internet before that, someone may have got in.'
    1 = 'The scanner got no result from this server, so we do not know whether it is safe.'
    7 = 'Updated in time and restarted, or updated late but not reachable from the internet.'
    0 = 'There is no IIS website with ASP.NET on this server, so these vulnerabilities do not apply.'
}
$action = @{
    6 = 'Call the SOC now. Do not clean up or restart the server yourself.'
    2 = 'Install the December updates today and restart. Until then, keep it off the internet.'
    4 = 'Take it off the internet today (or switch the website off) and plan to replace it.'
    3 = 'Restart the server today.'
    5 = 'The SOC asks whether it can be reached from the internet. No: done. Yes or not sure: the SOC checks it for a break-in.'
    1 = 'Find out why (switched off, firewall, WinRM off) and check it again, for example with option 5 on the server itself.'
    7 = 'Nothing.'
    0 = 'Nothing.'
}
function Get-PlainError([string]$e) {
    if ($e -match 'No answer within') { $s = if ($e -match 'stopped at step (.+)$') { " (at step $($Matches[1]))" } else { '' }; return "The check took too long and was stopped$s" }
    if ($e -match 'TrustedHosts|Kerberos') { return 'Could not log on: the name is not known to Kerberos and logging on via the IP address is not allowed' }
    if ($e -match 'Access is denied|Access denied') { return 'No access: the account is not an administrator on this server' }
    if ($e -match 'cannot be resolved|DNS') { return 'Name not found in DNS' }
    if ($e -match 'WinRM|cannot connect|5985') { return 'Could not connect (WinRM off, firewall, or not Windows)' }
    if (-not $e) { return 'No result' }
    if ($e.Length -gt 140) { $e.Substring(0, 140) + '...' } else { $e }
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

$unreachable = @{}
foreach ($f in ($csvFiles | Where-Object Name -eq 'Unreachable.csv' | Sort-Object LastWriteTime)) {
    foreach ($x in @(Import-Csv -Path $f.FullName -Delimiter ';' -Encoding UTF8)) { if ($x.Server) { $unreachable[(Get-Key $x.Customer $x.Server)] = $x.Error } }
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
    $public = if ($e -and $e.Public) { $e.Public } elseif ($u.InternetExposure -eq 'Yes') { 'Yes' } else { 'Unknown' }   # 1.9.6: the scan's own evidence
    $dmz = if ($e -and $e.DMZ) { $e.DMZ } else { 'Unknown' }
    $s = [int]$u.PreliminaryStatus
    $remarks = New-Object System.Collections.Generic.List[string]
    # 1.9.7: Windows Server 2012 gets no update for these vulnerabilities, also not with IIS without ASP.NET
    # (scanner 1.9.6 and older said "update missing" there)
    if ($s -eq 2 -and $u.Is2012 -eq 'Yes') { $s = 4 }

    if ($s -eq 5 -and $public -eq 'No') {
        $s = 7; $remarks.Add('Updated after the deadline, but not reachable from the internet: no further action needed.')
    }
    if ($s -eq 7 -and $u.OnTime -ne 'Yes' -and $public -ne 'No') { $s = 5 }
    $iocs = @("$($u.IOCDetails)" -split ' \| ' | Where-Object { $_ })
    $late = (@($(if ($u.DotNetInstalled) { ".NET update installed $(([string]$u.DotNetInstalled).Substring(0, [Math]::Min(10, ([string]$u.DotNetInstalled).Length)))" }), $(if ($u.OobInstalled) { "Windows update installed $(([string]$u.OobInstalled).Substring(0, [Math]::Min(10, ([string]$u.OobInstalled).Length)))" })) | Where-Object { $_ }) -join ', '
    $summary = switch ($s) {
        6 { "$(if ($u.IOCCount) { $u.IOCCount } else { $iocs.Count }) trace(s) of hacking found" }
        2 {
            $miss = @()
            if ("$($u.StatusText)" -match 'HTTP\.sys without IIS') { $miss += 'Windows update of 8 December missing' }
            else {
                if ($u.DotNetOK -eq 'No') { $miss += '.NET update of 8 December missing' }
                if ($u.OobOK -eq 'No') { $miss += 'Windows update of 10 December missing' }
            }
            if ($miss) { $miss -join ', ' } else { 'Security update missing' }
        }
        4 { 'Windows Server 2012: no update available' }
        3 { 'Update installed, waiting for a restart' }
        5 { if ($late) { "Updated late ($late)" } else { 'Not certain the update was installed in time' } }
        7 { if ($u.OnTime -eq 'Yes') { 'Updated in time' } else { 'Updated late, but not reachable from the internet' } }
        default { 'No IIS website with ASP.NET' }
    }
    if ($s -eq 6) { foreach ($i in ($iocs | Select-Object -First 3)) { $remarks.Add("Found: $i") } }
    if ($s -eq 2 -and $u.HttpSysOtherApps -and "$($u.StatusText)" -match 'HTTP\.sys without IIS') { $remarks.Add("No IIS, but $($u.HttpSysOtherApps) uses the Windows web component HTTP.sys, which can be attacked until the update is installed.") }
    if ($s -eq 5) { $remarks.Add($(if ($public -eq 'Unknown') { 'Not known yet whether it can be reached from the internet, so we assume it can.' } elseif (-not ($e -and $e.Public) -and $u.InternetEvidence) { "Can be reached from the internet (found by the scan: $($u.InternetEvidence))." } else { 'Can be reached from the internet.' })) }
    if ($s -in 2, 3, 4, 6 -and $u.InternetExposure -in 'Yes', 'Likely' -and -not ($e -and $e.Public)) { $remarks.Add("Reachable from the internet according to the scan: $($u.InternetEvidence).") }
    $ok = $group[$s] -eq 'ok'
    if ([int]$u.LogAttempts -gt 0) {
        if ($ok) { $remarks.Add("$($u.LogAttempts) suspicious request(s) in the web logs. Not a problem on its own, because this server is not vulnerable.") }
        else { $remarks.Add("$($u.LogAttempts) attack attempt(s) in the web logs ($($u.LogFirst) to $($u.LogLast)).") }
    }
    if ($s -in 5, 6 -and $dmz -ne 'Yes' -and $public -ne 'No') { $remarks.Add('Not in a separate network zone (DMZ): after a break-in, other servers in the network may be at risk too.') }
    if ([int]$u.MachineKeyExplicit -gt 0 -and $s -in 5, 6) { $remarks.Add('The website uses a fixed key (machineKey): have it replaced after the check.') }
    if ($u.AppPoolsLocalSystem -and -not $ok) { $remarks.Add('The website runs with full system rights (LocalSystem): a break-in gives full control of the server.') }
    if ($u.DefenderPresent -and $u.DefenderPresent -ne 'Yes' -and -not $ok) { $remarks.Add('No Microsoft Defender found: make sure another virus scanner or EDR is running.') }
    if ($u.LogScanComplete -eq 'No' -and $s -in 2, 5, 6) { $remarks.Add('The web logs were not fully searched.') }
    $servers.Add([pscustomobject][ordered]@{
        Customer          = $u.Customer
        Server            = $u.Server
        Status            = $s
        StatusText        = $statusName[$s]
        WhatIsGoingOn     = $summary
        Action            = $action[$s]
        Public            = $public
        InternetEvidence  = $u.InternetEvidence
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
        IOCList           = $u.IOCList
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
                Customer = $v.Customer; Server = $v.Server; Status = 1; StatusText = $statusName[1]; WhatIsGoingOn = (Get-PlainError $unreachable[(Get-Key $v.Customer $v.Server)]); Action = $action[1]
                Public = ''; ReachableUntil = ''; DMZ = ''; OS = ''; Products = ''; DotNetOK = ''; OobOK = ''
                RebootAfterPatch = ''; OnTime = ''; LastReboot = ''; IOCCount = ''; IOCDetails = ''
                LogAttempts = ''; LogKinds = ''; LogTopSources = ''; LogOther = ''; Iis2bleedPatched = ''; FormsAuthApps = ''; Http2Tls = ''; HttpSysOtherApps = ''; Remarks = ''; ScriptNotes = ''; CheckedAt = ''; IOCList = ''
            })
        }
    }
}

# Servers the scanner could not check (Unreachable.csv), also without a server list
$have = @{}; foreach ($x in $servers) { $have[(Get-Key $x.Customer $x.Server)] = $true }
foreach ($k in @($unreachable.Keys)) {
    if ($have.ContainsKey($k)) { continue }
    $cust, $srv = $k -split '\|', 2
    $orig = @($csvFiles | Where-Object Name -eq 'Unreachable.csv' | ForEach-Object { Import-Csv -Path $_.FullName -Delimiter ';' -Encoding UTF8 } | Where-Object { (Get-Key $_.Customer $_.Server) -eq $k } | Select-Object -First 1)
    if ($orig) { $cust = $orig[0].Customer; $srv = $orig[0].Server }
    $servers.Add([pscustomobject][ordered]@{
        Customer = $cust; Server = $srv; Status = 1; StatusText = $statusName[1]; WhatIsGoingOn = (Get-PlainError $unreachable[$k]); Action = $action[1]
        Public = ''; ReachableUntil = ''; DMZ = ''; OS = ''; Products = ''; DotNetOK = ''; OobOK = ''
        RebootAfterPatch = ''; OnTime = ''; LastReboot = ''; IOCCount = ''; IOCDetails = ''
        LogAttempts = ''; LogKinds = ''; LogTopSources = ''; LogOther = ''; Iis2bleedPatched = ''; FormsAuthApps = ''; Http2Tls = ''; HttpSysOtherApps = ''; Remarks = ''; ScriptNotes = ''; CheckedAt = ''; IOCList = ''
    })
}
# ---- Per customer -----------------------------------------------------------
$customers = foreach ($g in ($servers | Group-Object Customer)) {
    $worst = ($g.Group | Sort-Object { $severity[[int]$_.Status] } -Descending | Select-Object -First 1).Status
    $now = @($g.Group | Where-Object { $group[[int]$_.Status] -eq 'now' }).Count
    $chk = @($g.Group | Where-Object { $group[[int]$_.Status] -eq 'check' }).Count
    $row = [ordered]@{ Customer = $g.Name; Servers = $g.Count; DoNow = $now; LookInto = $chk; NothingToDo = $g.Count - $now - $chk; Severity = $severity[[int]$worst] }
    foreach ($n in $order) { $row[$statusName[$n]] = @($g.Group | Where-Object { [int]$_.Status -eq $n }).Count }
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

# HTML overview, in plain words (same names and groups as the SOC reports)
function Format-Html($text) { [System.Net.WebUtility]::HtmlEncode([string]$text) }
$color = @{ 6 = '#dc3c3d'; 2 = '#f18a59'; 4 = '#f18a59'; 5 = '#f18a59'; 3 = '#fbb315'; 1 = '#fbb315'; 7 = '#0aac23'; 0 = '#9aa0a6' }
$icon = @{ 6 = '!'; 2 = '!'; 4 = '!'; 3 = '&#8635;'; 5 = '?'; 1 = '?'; 7 = '&#10003;'; 0 = '&#8211;' }
$total = @{}; foreach ($n in 0..7) { $total[$n] = @($servers | Where-Object { [int]$_.Status -eq $n }).Count }
function Get-Dot([int]$n) { $ink = if ($n -in 1, 3) { '#191919' } else { '#fff' }; "<span class='dot' style='background:$($color[$n]);color:$ink'>$($icon[$n])</span>" }
function Get-Summary($list) {
    $list = @($list); $now = @($list | Where-Object { $group[[int]$_.Status] -eq 'now' }).Count; $chk = @($list | Where-Object { $group[[int]$_.Status] -eq 'check' }).Count
    $parts = @(); if ($now) { $parts += "<b class='t-now'>$now need$(if ($now -eq 1) { 's' }) action now</b>" }; if ($chk) { $parts += "<b class='t-check'>$chk need$(if ($chk -eq 1) { 's' }) a look</b>" }
    $okN = $list.Count - $now - $chk; $parts += "$okN $(if ($okN -eq 1) { 'is' } else { 'are' }) fine"
    "$($list.Count) server$(if ($list.Count -ne 1) { 's' }) checked: $($parts -join ', ')."
}
$groups = @(
    @{ Key = 'now'; Title = 'Do now'; Sub = 'These servers can be attacked right now, or show signs of hacking.' },
    @{ Key = 'check'; Title = 'Look into'; Sub = 'Not urgent today, but each of these needs an answer or a second look.' }
)
$multi = $customers.Count -gt 1

$sb = New-Object System.Text.StringBuilder
[void]$sb.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>IIS-Check overview</title>
<style>
body{font:14px/1.5 "Segoe UI",Arial,sans-serif;margin:28px;color:#191919;background:#f4f5f7;max-width:1200px}
h1{font-size:21px;margin:0} h2{font-size:17px;margin:28px 0 2px} h3{font-size:14px;margin:4px 0}
.sub{color:#666;font-size:13px;margin:2px 0 14px} .small{color:#666;font-size:12px;font-weight:400}
.lead{font-size:16px;margin:6px 0} .t-now{color:#c62828} .t-check{color:#b45309}
.card{background:#fff;border:1px solid #e3e5e8;border-radius:10px;padding:12px 16px;margin:10px 0}
.dot{display:inline-grid;place-items:center;width:18px;height:18px;border-radius:50%;font-size:11px;font-weight:700;margin-right:6px;vertical-align:-3px}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:6px} th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e3e5e8;vertical-align:top}
th{font-size:11px;color:#666} td ul{margin:4px 0 0 18px;padding:0} .legend td{border:0;padding:3px 8px}
</style></head><body>
<h1>IIS security check - overview</h1>
<div class="sub">Vulnerabilities in Microsoft IIS and ASP.NET from December 2026 (NemesIIS, iis2bleed, CVE-2026-105519) &middot; created $(Format-Html ((Get-Date).ToString('yyyy-MM-dd HH:mm')))</div>
<div class="card"><p class="lead">$(Get-Summary $servers.ToArray())</p><p class="small">The SOC asks which servers can be reached from the internet. Until then, "Updated late" assumes they can.</p></div>
"@)
if ($multi) {
    [void]$sb.Append("<h2>Per customer</h2><div class='card'><table><tr><th>Customer</th><th>In short</th></tr>")
    foreach ($c in $customers) { [void]$sb.Append("<tr><td><b>$(Format-Html $c.Customer)</b></td><td>$(Get-Summary ($servers | Where-Object Customer -eq $c.Customer))</td></tr>") }
    [void]$sb.Append('</table></div>')
}
foreach ($G in $groups) {
    $items = @($servers | Where-Object { $group[[int]$_.Status] -eq $G.Key })
    if (-not $items.Count) { continue }
    [void]$sb.Append("<h2>$($G.Title) <span class='small'>($($items.Count) server$(if ($items.Count -ne 1) { 's' }))</span></h2><p class='small'>$($G.Sub)</p>")
    foreach ($n in ($order | Where-Object { $group[$_] -eq $G.Key })) {
        $rows = @($items | Where-Object { [int]$_.Status -eq $n } | Sort-Object Customer, Server)
        if (-not $rows.Count) { continue }
        [void]$sb.Append("<div class='card'><h3>$(Get-Dot $n)$(Format-Html $statusName[$n]) <span class='small'>($($rows.Count))</span></h3><p><b>What it means:</b> $(Format-Html $meaning[$n])<br><b>What to do:</b> $(Format-Html $action[$n])</p><table><tr>$(if ($multi) { '<th>Customer</th>' })<th style='width:200px'>Server</th><th>Details</th></tr>")
        foreach ($v in $rows) {
            $why = @("$($v.Remarks)" -split ' \| ' | Where-Object { $_ })
            $list = if ($why) { '<ul>' + (($why | ForEach-Object { "<li>$(Format-Html $_)</li>" }) -join '') + '</ul>' } else { '' }
            [void]$sb.Append("<tr>$(if ($multi) { "<td>$(Format-Html $v.Customer)</td>" })<td><b>$(Format-Html $v.Server)</b><div class='small'>$(Format-Html ("$($v.OS)" -replace '^Microsoft ' -replace '^Windows Server','Server'))</div></td><td>$(Format-Html $v.WhatIsGoingOn)$list</td></tr>")
        }
        [void]$sb.Append('</table></div>')
    }
}
$okCount = @($servers | Where-Object { $group[[int]$_.Status] -eq 'ok' }).Count
[void]$sb.Append("<h2>Nothing to do <span class='small'>($okCount server$(if ($okCount -ne 1) { 's' }))</span></h2><p class='small'>Safe for these vulnerabilities: updated in time, or no IIS website with ASP.NET.</p>")
[void]$sb.Append("<h2>All servers</h2><div class='card'><table><tr>$(if ($multi) { '<th>Customer</th>' })<th>Server</th><th>Result</th><th>In short</th><th>Checked</th></tr>")
foreach ($v in ($servers | Sort-Object @{ e = { $severity[[int]$_.Status] }; Descending = $true }, Customer, Server)) {
    $n = [int]$v.Status
    [void]$sb.Append("<tr>$(if ($multi) { "<td>$(Format-Html $v.Customer)</td>" })<td>$(Format-Html $v.Server)</td><td style='white-space:nowrap'>$(Get-Dot $n)$(Format-Html $statusName[$n])</td><td>$(Format-Html $v.WhatIsGoingOn)</td><td>$(Format-Html $v.CheckedAt)</td></tr>")
}
[void]$sb.Append("</table></div><h2>What the results mean</h2><div class='card'><table class='legend'>")
foreach ($n in $order) { [void]$sb.Append("<tr><td style='white-space:nowrap'>$(Get-Dot $n)<b>$(Format-Html $statusName[$n])</b></td><td>$(Format-Html $meaning[$n])</td></tr>") }
[void]$sb.Append("</table></div><p class='small' style='margin-top:20px'>IIS-Check Scanner &middot; Batikan Dulger &middot; send the result file to the SOC.</p></body></html>")
Set-Content -Path (Join-Path $OutputPath 'Overview.html') -Value $sb.ToString() -Encoding UTF8
Write-Output ("{0} servers, {1} customers. Signs of hacking: {2} | Update missing: {3} | Windows 2012: {4} | Restart needed: {5} | Updated late: {6} | Not checked: {7} | Done: {8} | Not affected: {9}" -f
    $servers.Count, $customers.Count, $total[6], $total[2], $total[4], $total[3], $total[5], $total[1], $total[7], $total[0])
Write-Output "Overview: $(Join-Path $OutputPath 'Overview.html')"
