<#
.SYNOPSIS
    Checks ALL servers of one customer at the same time for NemesIIS (CVE-2026-142748), iis2bleed
    (CVE-2026-145705) and CVE-2026-105519, from one management server.

.DESCRIPTION
    Step 1 - Find servers. Three sources, which can be combined:
      -Servers   names or IP addresses, or a text file with one name per line
      -AD        all enabled Windows Server computer accounts from Active Directory that were
                 active in the last -DaysActive days (via LDAP, no RSAT module needed)
      -Range     network scan, for example 10.1.0.0/24 or 10.1.0.10-60. Checks per address whether
                 WinRM (5985) and web ports (80/443) are open. This also finds servers that are
                 not in AD or have been forgotten.
    Step 2 - Test-IISVulnerability.ps1 runs in parallel on all servers with WinRM (64 at a time
             by default). The script travels over the connection: nothing needs to be installed
             on the servers. Every result appears on screen as soon as it arrives.
    Step 3 - Results per server in the output folder, plus:
               Inventory.csv    all found addresses with source, WinRM and web ports
               ServerList.csv   all servers that should have returned a result
               Unreachable.csv  servers without a result, with the reason
    Step 4 - With -CreateOverview, Merge-IISOverview.ps1 runs straight afterwards (HTML + CSV).

    The check script only reads. This script only writes in the output folder.

.PARAMETER InventoryOnly
    Only find servers and show the inventory, no checks. Useful to see first what you will touch.

.EXAMPLE
    # All servers from AD, quick first run, with overview
    .\Start-IISCheckCustomer.ps1 -Customer 'Customer B' -AD -Quick -CreateOverview

.EXAMPLE
    # AD plus network scan of the server segments: also finds servers that are not in AD
    .\Start-IISCheckCustomer.ps1 -Customer 'Customer B' -AD -Range 10.20.0.0/24,10.20.5.0/24 -CreateOverview

.EXAMPLE
    # First see what is found
    .\Start-IISCheckCustomer.ps1 -Customer 'Customer B' -Range 10.20.0.1-254 -InventoryOnly

.EXAMPLE
    # Fixed list, with another account
    .\Start-IISCheckCustomer.ps1 -Customer 'Customer B' -Servers .\servers.txt -Credential (Get-Credential)

.NOTES
    Author: Batikan Dulger
    Version 1.9.11 - 2026-12-22 (version only). 1.9.10 - 2026-12-21 (new IOCs). 1.9.9 - 2026-12-18 (fetches the signed online IOC list once and hands it to every server). 1.9.8 - 2026-12-17. Tested in a test lab with a domain, unpatched, patched and
    unreachable servers. Requires WinRM to the servers and an account with local administrator rights.
    Only scan network segments of the customer itself and with the customer's permission.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Customer,
    [string[]]$Servers,
    [switch]$AD,
    [string]$ADServer,
    [string]$SearchBase,
    [int]$DaysActive = 30,
    [string[]]$Range,
    [string]$OutputPath = (Join-Path (Get-Location) ("IISCheck\" + ($Customer -replace '[^\w\-]', '_'))),
    [switch]$Quick,
    [switch]$InventoryOnly,
    [switch]$CreateOverview,
    # After the inventory, ask whether the check may start (used by the menu)
    [switch]$AskConfirmation,
    [string]$Exposure,
    [int]$ThrottleLimit = 64,
    # A server that has not answered after this many minutes is stopped and reported as 'no answer'
    [int]$ServerTimeoutMinutes = 20,
    # Debug mode: timeline per server in the Debug folder of the output (what ran when, how long, errors, where it hung)
    [switch]$DebugMode,
    [System.Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'
$checkScript = Join-Path $PSScriptRoot 'Test-IISVulnerability.ps1'
if (-not (Test-Path $checkScript)) { throw "Not found: $checkScript" }
if (-not ($Servers -or $AD -or $Range)) { throw 'Give at least one source: -Servers, -AD or -Range' }

function Write-Step([string]$text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }
function Test-IsIP([string]$name) { $name -match '^\d{1,3}(\.\d{1,3}){3}$' }
function Get-ShortName([string]$name) { if (Test-IsIP $name) { $name } else { ($name -split '\.')[0].ToUpperInvariant() } }

# Expand a network range: a.b.c.d/nn or a.b.c.d-e or a.b.c.d-a.b.c.e
function Expand-Range([string]$rangeText) {
    $toInt = { param($ip) $bytes = ([Net.IPAddress]$ip).GetAddressBytes(); [Array]::Reverse($bytes); [BitConverter]::ToUInt32($bytes, 0) }
    $toIp = { param($n) $bytes = [BitConverter]::GetBytes([uint32]$n); [Array]::Reverse($bytes); ([Net.IPAddress]$bytes).ToString() }
    if ($rangeText -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
        $bits = [int]$Matches[2]; if ($bits -lt 16) { throw "Range $rangeText is larger than /16: split it up" }
        $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $bits))
        $network = (& $toInt $Matches[1]) -band $mask
        $count = [math]::Pow(2, 32 - $bits)
        $from = if ($bits -ge 31) { $network } else { $network + 1 }
        $to = if ($bits -ge 31) { $network + $count - 1 } else { $network + $count - 2 }
    } elseif ($rangeText -match '^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$') {
        $from = & $toInt "$($Matches[1]).$($Matches[2])"; $to = & $toInt "$($Matches[1]).$($Matches[3])"
    } elseif ($rangeText -match '^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$') {
        $from = & $toInt $Matches[1]; $to = & $toInt $Matches[2]
    } else { throw "Unknown range: $rangeText (use 10.0.0.0/24 or 10.0.0.10-60)" }
    for ($i = [uint32]$from; $i -le $to; $i++) { & $toIp $i }
}

# Fast TCP scan: all addresses x ports at the same time, with a wait time per round
function Invoke-PortScan([string[]]$addresses, [int[]]$ports, [int]$waitMs = 800) {
    $open = @{}
    $all = foreach ($a in $addresses) { foreach ($p in $ports) { ,@($a, $p) } }
    for ($i = 0; $i -lt $all.Count; $i += 512) {
        $block = $all[$i..([math]::Min($i + 511, $all.Count - 1))]
        $attempts = foreach ($ap in $block) {
            $client = New-Object Net.Sockets.TcpClient
            [pscustomobject]@{ Address = $ap[0]; Port = $ap[1]; Client = $client; Task = $client.ConnectAsync($ap[0], $ap[1]) }
        }
        try { $null = [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($attempts.Task), $waitMs) } catch { }   # refused ports raise an error: expected
        foreach ($p in $attempts) {
            if ($p.Task.Status -eq 'RanToCompletion' -and $p.Client.Connected) {
                if (-not $open[$p.Address]) { $open[$p.Address] = @() }
                $open[$p.Address] += $p.Port
            }
            $p.Client.Dispose()
        }
    }
    $open
}

$null = New-Item -ItemType Directory -Path $OutputPath -Force
$startTime = Get-Date
Write-Host "IIS-Check Scanner - customer: $Customer" -ForegroundColor White
Write-Host "Script: Batikan Dulger - version 1.9.11 - $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor DarkGray

# ============================================================
# STEP 1 - Find servers
# ============================================================
Write-Step 'Step 1 - Find servers'
$inventory = New-Object System.Collections.Generic.List[object]
function Add-Target($name, $address, $source, $os = '') {
    $key = if ($name) { Get-ShortName $name } else { $address }
    $existing = $inventory | Where-Object { $_.Key -eq $key -or ($address -and $_.Address -eq $address) } | Select-Object -First 1
    if ($existing) {
        if ($existing.Source -notmatch $source) { $existing.Source += "+$source" }
        if (-not $existing.Address -and $address) { $existing.Address = $address }
        if (-not $existing.Name -and $name) { $existing.Name = $name; $existing.Key = $key }
        return
    }
    $inventory.Add([pscustomobject]@{ Key = $key; Name = $name; Address = $address; Source = $source; OS = $os; WinRM = '?'; Web = ''; Note = '' })
}

# 1a. List
if ($Servers) {
    $names = foreach ($s in $Servers) {
        if (Test-Path $s -PathType Leaf) { Get-Content $s | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^#' } }
        else { $s }
    }
    foreach ($n in $names) { if (Test-IsIP $n) { Add-Target $null $n 'List' } else { Add-Target $n $null 'List' } }
    Write-Host "  List:    $(@($names).Count) servers"
}

# 1b. Active Directory via LDAP (works without RSAT, also from a management server)
if ($AD) {
    function New-LdapEntry([string]$path) {
        if ($Credential) { New-Object DirectoryServices.DirectoryEntry($path, $Credential.UserName, $Credential.GetNetworkCredential().Password) }
        else { New-Object DirectoryServices.DirectoryEntry($path) }
    }
    $prefix = if ($ADServer) { "LDAP://$ADServer/" } else { 'LDAP://' }
    if (-not $SearchBase) { $SearchBase = [string](New-LdapEntry "${prefix}RootDSE").Properties['defaultNamingContext'].Value }
    $searchRoot = New-LdapEntry "$prefix$SearchBase"
    $logonLimit = (Get-Date).AddDays(-$DaysActive).ToFileTimeUtc()
    $createdLimit = (Get-Date).AddDays(-$DaysActive).ToUniversalTime().ToString('yyyyMMddHHmmss.0Z')
    $searcher = New-Object DirectoryServices.DirectorySearcher($searchRoot)
    # Active = recently logged on, OR recently created (new server that has never logged on yet)
    $searcher.Filter = "(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(lastLogonTimestamp>=$logonLimit)(whenCreated>=$createdLimit)))"
    $searcher.PageSize = 1000
    'dNSHostName', 'name', 'operatingSystem' | ForEach-Object { $null = $searcher.PropertiesToLoad.Add($_) }
    $adHits = @($searcher.FindAll())
    foreach ($hit in $adHits) {
        $name = if ($hit.Properties['dnshostname'].Count) { [string]$hit.Properties['dnshostname'][0] } else { [string]$hit.Properties['name'][0] }
        Add-Target $name $null 'AD' ([string]$hit.Properties['operatingsystem'][0])
    }
    Write-Host "  AD:      $($adHits.Count) active Windows servers ($SearchBase, last $DaysActive days)"
}

# 1c. Network scan
if ($Range) {
    $addresses = @($Range | ForEach-Object { Expand-Range $_ })
    Write-Host "  Scan:    $($addresses.Count) addresses, ports 5985 (WinRM), 80 and 443 ..." -NoNewline
    $scan = Invoke-PortScan $addresses @(5985, 80, 443)
    Write-Host " $($scan.Count) addresses respond"
    # Resolve names of already known servers to an IP, so the same server is not counted twice
    foreach ($i in @($inventory | Where-Object { $_.Name -and -not $_.Address })) {
        try { $i.Address = ([Net.Dns]::GetHostAddresses($i.Name) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString } catch { }
    }
    foreach ($a in $scan.Keys) {
        $name = $null
        try { $name = [Net.Dns]::GetHostEntry($a).HostName } catch { }
        if ($name -eq $a) { $name = $null }
        # Only use a name that also points back to this address (reverse DNS/NetBIOS can give a
        # name that WinRM cannot connect to afterwards; then prefer the IP address)
        if ($name) {
            $resolved = @()
            try { $resolved = @([Net.Dns]::GetHostAddresses($name) | ForEach-Object { $_.IPAddressToString }) } catch { }
            if ($resolved -notcontains $a) { $name = $null }
        }
        Add-Target $name $a 'Network'
        $i = $inventory | Where-Object { $_.Address -eq $a } | Select-Object -First 1
        $i.WinRM = if ($scan[$a] -contains 5985) { 'Yes' } else { 'No' }
        $i.Web = (@($scan[$a] | Where-Object { $_ -ne 5985 }) | Sort-Object) -join ','
    }
}

# Check the WinRM port for targets that were not scanned
$toTest = @($inventory | Where-Object { $_.WinRM -eq '?' })
if ($toTest.Count) {
    $addrList = foreach ($i in $toTest) {
        if (-not $i.Address) { try { $i.Address = ([Net.Dns]::GetHostAddresses($i.Name) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString } catch { $i.Note = 'Name cannot be resolved in DNS' } }
        if ($i.Address) { $i.Address }
    }
    $r = if ($addrList) { Invoke-PortScan @($addrList) @(5985, 80, 443) } else { @{} }
    foreach ($i in $toTest) {
        if (-not $i.Address) { $i.WinRM = 'No'; continue }
        $i.WinRM = if ($r[$i.Address] -contains 5985) { 'Yes' } else { 'No' }
        $i.Web = (@($r[$i.Address] | Where-Object { $_ -ne 5985 }) | Sort-Object) -join ','
    }
}
foreach ($i in $inventory) {
    if ($i.WinRM -eq 'No' -and -not $i.Note) {
        $i.Note = if ($i.Web) { "Web port $($i.Web) open, no WinRM: check manually or via RMM (could also be non-Windows)" } else { 'No WinRM: off, firewall or not Windows' }
    }
    if ($i.Source -eq 'Network' -and $AD) { $i.Note = ("Not found in AD. " + $i.Note).Trim() }
}

$inventory | Sort-Object Key | Select-Object @{n = 'Server'; e = { $_.Key } }, Name, Address, Source, OS, WinRM, Web, Note |
    Export-Csv (Join-Path $OutputPath 'Inventory.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
$inventory | Sort-Object Key | Format-Table @{n = 'Server'; e = { $_.Key } }, Address, Source, @{n = 'OS'; e = { $_.OS -replace 'Windows Server', 'WS' } }, WinRM, @{n = 'Web'; e = { $_.Web } }, Note -AutoSize | Out-String -Width 220 | Write-Host

$targets = @($inventory | Where-Object WinRM -eq 'Yes')
Write-Host "  Total: $($inventory.Count) found, $($targets.Count) reachable with WinRM"
if ($InventoryOnly) { Write-Host "Inventory only: $(Join-Path $OutputPath 'Inventory.csv')"; return }
if (-not $targets.Count) { Write-Host '  No servers with WinRM found: nothing to check.' -ForegroundColor Yellow; return }
if ($AskConfirmation) {
    $answer = Read-Host "  Start the check on $($targets.Count) servers? (Y/N)"
    if ($answer -notmatch '^[jJyY]') { Write-Host '  Stopped after the inventory. Inventory.csv is in the output folder.'; return }
}

# ============================================================
# STEP 2 - Run the check in parallel
# ============================================================
# One check per machine: a cluster name or alias that resolves to the address of a server that is
# already in the list would only check that same server again
# Which name is the real server: the name that reverse DNS gives for the address (looked up only for shared addresses)
$byAddress = @{}
$skipped = New-Object System.Collections.Generic.List[string]
$realName = @{}
foreach ($grp in @($targets | Where-Object Address | Group-Object Address | Where-Object Count -gt 1)) {
    try { $realName[$grp.Name] = (([Net.Dns]::GetHostEntry($grp.Name).HostName) -split '\.')[0].ToUpperInvariant() } catch { }
}
$targets = @(foreach ($t in ($targets | Sort-Object @{ e = { [int]($_.Address -and $realName[$_.Address] -and $realName[$_.Address] -ne (Get-ShortName $_.Key)) } }, @{ e = { [int]($_.Key -match '_|CLUSTER|^CL') } }, Key)) {
    if ($t.Address -and $byAddress.ContainsKey($t.Address)) { $skipped.Add("$($t.Key) (= $($byAddress[$t.Address]))"); continue }
    if ($t.Address) { $byAddress[$t.Address] = $t.Key }
    $t
})
# ============================================================
# 1.9.9: ONLINE IOC LIST
# Fetched once here (servers often have no internet) and handed to every server. Only used when the
# signature matches the public key in Test-IISVulnerability.ps1. A valid list is kept in IOC-cache next
# to the scripts, for runs without internet. Without any list, the servers use their built-in list.
# ============================================================
$feedJson = ''; $feedSig = ''; $feedState = ''
$feedCache = Join-Path (Split-Path $PSScriptRoot -Parent) 'IOC-cache'
$feedKey = if ([IO.File]::ReadAllText($checkScript) -match "\`$IOCFeedPublicKey = '([^']+)'") { $Matches[1] } else { '' }
$feedBase = if ([IO.File]::ReadAllText($checkScript) -match "\`$IOCFeedBaseUrl = '([^']+)'") { $Matches[1] } else { '' }
function Test-FeedSignature([string]$text, [string]$signature) {
    try {
        $canonical = $text.TrimStart([char]0xFEFF).Replace("`r`n", "`n").TrimEnd()
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        $rsa.PersistKeyInCsp = $false
        $rsa.FromXmlString($feedKey)
        $ok = $rsa.VerifyData([Text.Encoding]::UTF8.GetBytes($canonical), 'SHA256', [Convert]::FromBase64String($signature.Trim()))
        $rsa.Clear(); $ok
    } catch { $false }
}
if ($feedKey -and $feedBase) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]3072
        $wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8; $wc.Headers.Add('User-Agent', 'IIS-Check')
        $j = $wc.DownloadString("$feedBase/iocs.json"); $s = $wc.DownloadString("$feedBase/iocs.json.sig")
        if (Test-FeedSignature $j $s) {
            $feedJson = $j; $feedSig = $s; $feedState = 'online'
            $null = New-Item -ItemType Directory -Path $feedCache -Force
            [IO.File]::WriteAllText((Join-Path $feedCache 'iocs.json'), $j, (New-Object Text.UTF8Encoding $false))
            [IO.File]::WriteAllText((Join-Path $feedCache 'iocs.json.sig'), $s, (New-Object Text.UTF8Encoding $false))
        } else { Write-Host '  WARNING: online IOC list has an invalid signature and is NOT used. Report this to the SOC.' -ForegroundColor Red }
    } catch { }
    if (-not $feedJson -and (Test-Path (Join-Path $feedCache 'iocs.json.sig'))) {
        $j = [IO.File]::ReadAllText((Join-Path $feedCache 'iocs.json')); $s = [IO.File]::ReadAllText((Join-Path $feedCache 'iocs.json.sig'))
        if (Test-FeedSignature $j $s) { $feedJson = $j; $feedSig = $s; $feedState = 'cache (no internet)' }
    }
}
if ($feedJson) {
    $feedInfo = $feedJson.TrimStart([char]0xFEFF) | ConvertFrom-Json
    Write-Host "  IOC list: $($feedInfo.version) ($feedState) on top of the built-in list" -ForegroundColor DarkGray
    $mine = if ([IO.File]::ReadAllText($checkScript) -match "\`$ScriptVersion = '([\d.]+)'") { $Matches[1] } else { '0' }
    try {
        if ($feedInfo.latestScriptVersion -and [version]$feedInfo.latestScriptVersion -gt [version]$mine) {
            Write-Host "  A newer IIS-Check is available: $($feedInfo.latestScriptVersion) (you have $mine). Download it from GitHub; the IOCs are already up to date." -ForegroundColor Yellow
        }
    } catch { }
} else {
    Write-Host '  IOC list: built-in only (online list not reachable and no cached copy)' -ForegroundColor DarkGray
}
Write-Step "Step 2 - Check on $($targets.Count) servers, $ThrottleLimit at a time$(if ($Quick) { ' (quick run, without log scan)' })"
if ($skipped.Count) { Write-Host "  Same address as another server, checked once (cluster name or alias): $($skipped -join ', ')" -ForegroundColor DarkGray }
Write-Host "  A server that does not answer within $ServerTimeoutMinutes minutes is stopped and reported without result." -ForegroundColor DarkGray
# With Kerberos (domain) it has to be a name; an IP address only if there is no name
$targetNames = @($targets | ForEach-Object { if ($_.Name) { $_.Name } else { $_.Address } })
$results = New-Object System.Collections.Generic.List[object]
$failed = New-Object System.Collections.Generic.List[object]
$color = @{ '0' = 'DarkGray'; '1' = 'Yellow'; '2' = 'Red'; '3' = 'Yellow'; '4' = 'Magenta'; '5' = 'Red'; '6' = 'White'; '7' = 'Green' }
# Name -> IP address, for a second attempt if the connection by name fails
# (for example a management server outside the domain, or a name that DNS resolves differently)
$nameToAddress = @{}
foreach ($t in $targets) { if ($t.Name -and $t.Address) { $nameToAddress[$t.Name.ToUpperInvariant()] = $t.Address } }

$debugFolder = Join-Path $OutputPath 'Debug'
$debugFile = Join-Path $debugFolder 'Scanner-debug.txt'
function Add-Debug([string]$text) {
    if (-not $DebugMode) { return }
    if (-not (Test-Path $debugFolder)) { $null = New-Item -ItemType Directory -Path $debugFolder -Force }
    Add-Content -Path $debugFile -Value ("{0}  {1}" -f (Get-Date).ToString('HH:mm:ss'), $text) -Encoding UTF8
}
if ($DebugMode) {
    Write-Host "  Debug mode: timeline per server in $debugFolder" -ForegroundColor Magenta
    Add-Debug "IIS-Check scanner debug - customer $Customer - $env:COMPUTERNAME - $env:USERDOMAIN\$env:USERNAME - PowerShell $($PSVersionTable.PSVersion)"
    Add-Debug "Settings: throttle $ThrottleLimit, server timeout $ServerTimeoutMinutes min, quick run $([bool]$Quick), credential $(if ($Credential) { $Credential.UserName } else { 'logged-in account' })"
    foreach ($t in $targets) { Add-Debug ("Target {0,-20} name {1,-30} address {2}" -f $t.Key, $t.Name, $t.Address) }
    foreach ($s in $skipped) { Add-Debug "Skipped (same address): $s" }
}
function Start-Round([string[]]$computers, [bool]$retryAllowed, [int]$throttle) {
    $params = @{
        ComputerName  = $computers
        FilePath      = $checkScript
        ArgumentList  = @($Customer, '', [datetime]'2026-12-07', 5, $true, [bool]$Quick, [string[]]@(), [bool]$DebugMode, $feedJson, $feedSig, $false)
        ThrottleLimit = $throttle
        SessionOption = (New-PSSessionOption -OpenTimeout 30000 -OperationTimeout (($ServerTimeoutMinutes + 5) * 60000))
        AsJob         = $true
    }
    if ($Credential) { $params.Credential = $Credential }
    Add-Debug "Round started ($(if ($retryAllowed) { 'by name' } else { 'retry via IP address' }), throttle $throttle): $($computers.Count) server(s)"
    [pscustomobject]@{ Job = (Invoke-Command @params); Retry = $retryAllowed }
}
# Last step the check script reported (Write-Information 'IISCHECK-STEP ...'), to see where a server hangs
function Get-LastStep($childJob) {
    $last = @($childJob.Information | Where-Object { "$($_.MessageData)" -like 'IISCHECK-STEP *' } | Select-Object -Last 1)
    if ($last.Count) { "$($last[0].MessageData)".Substring(14) } else { 'unknown' }
}
function Add-Failed([string]$location, [string]$reason) {
    Add-Debug "$(Get-ShortName $location): NO RESULT - $reason"
    $failed.Add([pscustomobject]@{ Customer = $Customer; Server = (Get-ShortName $location); Error = $reason })
    Write-Host ("  [{0,3}/{1}] {2,-16} NO RESULT: {3}" -f ($results.Count + $failed.Count), $targetNames.Count, (Get-ShortName $location), ($reason.Substring(0, [math]::Min(110, $reason.Length)))) -ForegroundColor Yellow
}

if ($targetNames.Count) {
    # Retries via IP address start straight away, next to the first round: one slow server must not hold them up
    $rounds = New-Object System.Collections.Generic.List[object]
    $rounds.Add((Start-Round $targetNames $true $ThrottleLimit))
    $reported = @{}
    $started = @{}
    $lastWaitNote = Get-Date
    $lastDebugNote = Get-Date
    $lastState = @{}
    do {
        Start-Sleep -Milliseconds 700
        $retryNow = @()
        $waiting = @()
        $queued = 0
        # not @($rounds): that gives 'Argument types do not match' in PS 5.1
        foreach ($round in $rounds.ToArray()) {
            foreach ($childJob in $round.Job.ChildJobs) {
                $key = "$($round.Job.Id)|$($childJob.Location)"
                if ($reported[$key]) { continue }
                $state = [string]$childJob.State
                if ($DebugMode -and $lastState[$key] -ne $state) {
                    $since = if ($started[$key]) { " after {0:N0} s" -f ((Get-Date) - $started[$key]).TotalSeconds } else { '' }
                    Add-Debug ("{0,-20} {1} -> {2}{3}" -f $childJob.Location, $(if ($lastState[$key]) { $lastState[$key] } else { 'new' }), $state, $(if ($state -ne 'Running') { $since } else { '' }))
                    $lastState[$key] = $state
                }
                if ($state -eq 'Completed') {
                    foreach ($r in @(Receive-Job $childJob -ErrorAction SilentlyContinue)) {
                        if (-not $r.Server) { continue }
                        $results.Add($r)
                        if ($DebugMode -and $r.DebugLog) { Set-Content -Path (Join-Path $debugFolder "$($r.Server)_debug.txt") -Value $r.DebugLog -Encoding UTF8 }
                        $line = "  [{0,3}/{1}] {2,-16} {3,-38} {4}" -f ($results.Count + $failed.Count), $targetNames.Count, $r.Server, $r.StatusText, $r.Notes
                        if ($r.PreliminaryStatus -eq '6') { Write-Host $line -ForegroundColor White -BackgroundColor DarkRed } else { Write-Host $line -ForegroundColor $color[[string]$r.PreliminaryStatus] }
                    }
                    $reported[$key] = $true
                } elseif ($state -in 'Failed', 'Stopped') {
                    $reason = if ($childJob.JobStateInfo.Reason) { $childJob.JobStateInfo.Reason.Message.Trim() -replace '\s+', ' ' } else { 'unknown error' }
                    $address = $nameToAddress[$childJob.Location.ToUpperInvariant()]
                    if ($round.Retry -and $address) {
                        $retryNow += $address
                        Write-Host ("        {0,-16} failed by name, trying again via {1} ({2})" -f (Get-ShortName $childJob.Location), $address, ($reason.Substring(0, [math]::Min(80, $reason.Length)))) -ForegroundColor DarkGray
                    } else {
                        Add-Failed $childJob.Location $reason
                    }
                    $reported[$key] = $true
                } elseif ($state -eq 'NotStarted') {
                    $queued++
                }
                if (-not $reported[$key] -and $state -eq 'Running') {
                    if (-not $started[$key]) { $started[$key] = Get-Date }
                    $minutes = ((Get-Date) - $started[$key]).TotalMinutes
                    if ($minutes -ge $ServerTimeoutMinutes) {
                        $step = Get-LastStep $childJob
                        if ($DebugMode) {
                            # Timeline of the hung server: every step it reported, with the time
                            $steps = @($childJob.Information | Where-Object { "$($_.MessageData)" -like 'IISCHECK-STEP *' } |
                                ForEach-Object { "{0}  {1}" -f $_.TimeGenerated.ToString('HH:mm:ss'), "$($_.MessageData)".Substring(14) })
                            Set-Content -Path (Join-Path $debugFolder "$(Get-ShortName $childJob.Location)_debug.txt") -Encoding UTF8 -Value (
                                @("No answer within $ServerTimeoutMinutes minutes; started $($started[$key].ToString('HH:mm:ss')), stopped $((Get-Date).ToString('HH:mm:ss'))", 'Steps reported (the last one is where it hung):') + $steps)
                        }
                        try { $childJob.StopJob() } catch { }
                        Add-Failed $childJob.Location "No answer within $ServerTimeoutMinutes minutes, stopped at step $step"
                        $reported[$key] = $true
                    } else {
                        $waiting += "{0} ({1:N0} min, step {2})" -f (Get-ShortName $childJob.Location), $minutes, ((Get-LastStep $childJob) -split ' ')[0]
                    }
                }
            }
        }
        if ($DebugMode -and $waiting.Count -and ((Get-Date) - $lastDebugNote).TotalMinutes -ge 1) {
            Add-Debug ("Running ({0}, {1} queued): {2}" -f $waiting.Count, $queued, ($waiting -join ', '))
            $lastDebugNote = Get-Date
        }
        if ($retryNow.Count) { $rounds.Add((Start-Round $retryNow $false ([math]::Min($ThrottleLimit, 16)))) }
        # Last servers: show which ones are still running, so a long wait does not look like a hang
        if ($waiting.Count -and -not $queued -and $waiting.Count -le 10 -and ((Get-Date) - $lastWaitNote).TotalMinutes -ge 1) {
            Write-Host ("        still waiting on: {0}" -f ($waiting -join ', ')) -ForegroundColor DarkGray
            $lastWaitNote = Get-Date
        }
        $open = 0
        foreach ($round in $rounds) { foreach ($childJob in $round.Job.ChildJobs) { if (-not $reported["$($round.Job.Id)|$($childJob.Location)"]) { $open++ } } }
    } while ($open -gt 0 -or $retryNow.Count)
    foreach ($round in $rounds) { Remove-Job $round.Job -Force -ErrorAction SilentlyContinue }
    Add-Debug "All servers done: $($results.Count) result(s), $($failed.Count) without result"
}

# ============================================================
# STEP 3 - Write the results
# ============================================================
Write-Step 'Step 3 - Write the results'
$timeStamp = Get-Date -Format 'yyyyMMddHHmm'
$safeCustomer = $Customer -replace '[^\w\-]', '_'
foreach ($r in $results) {
    if ($r.LogSample) { Set-Content (Join-Path $OutputPath "$($r.Server)_loghits.txt") $r.LogSample -Encoding UTF8 }
    $r | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName, LogSample, DebugLog |
        Export-Csv (Join-Path $OutputPath ("{0}_{1}_{2}.csv" -f $safeCustomer, $r.Server, $timeStamp)) -Delimiter ';' -NoTypeInformation -Encoding UTF8
}

# Without result: not reachable via WinRM, or an error during the check
$answered = @($results | ForEach-Object { $_.Server })
$answeredAddress = @($results | ForEach-Object { Get-ShortName $_.PSComputerName })
$unreachable = @(foreach ($m in $failed) { $m })   # @() on an empty List gives 'Argument types do not match' in PS 5.1
foreach ($i in ($inventory | Where-Object WinRM -ne 'Yes')) {
    $unreachable += [pscustomobject]@{ Customer = $Customer; Server = $i.Key; Error = $i.Note }
}
$unreachable = @($unreachable | Where-Object { $answered -notcontains $_.Server -and $answeredAddress -notcontains $_.Server } | Sort-Object Server -Unique)
$unreachable | Export-Csv (Join-Path $OutputPath 'Unreachable.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8

# Server list for the merge script: real host name if there is a result, otherwise the name/address from the inventory
$serverNames = @($answered) + @($unreachable | ForEach-Object { $_.Server })
$serverNames | Sort-Object -Unique | ForEach-Object { [pscustomobject]@{ Customer = $Customer; Server = $_ } } |
    Export-Csv (Join-Path $OutputPath 'ServerList.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8

$duration = [math]::Round(((Get-Date) - $startTime).TotalMinutes, 1)
Write-Host "  $($results.Count) results, $($unreachable.Count) without result, done in $duration min"
$results | Group-Object StatusText | Sort-Object Name | ForEach-Object { Write-Host ("    {0,-45} {1}" -f $_.Name, $_.Count) }
if ($unreachable.Count) { Write-Host ("    {0,-45} {1}" -f '1 - Unknown (no result)', $unreachable.Count) -ForegroundColor Yellow }
Write-Host "  Output: $OutputPath"

# ============================================================
# STEP 4 - Overview
# ============================================================
if ($CreateOverview) {
    Write-Step 'Step 4 - Create overview'
    $mergeParams = @{ InputPath = $OutputPath; ServerList = (Join-Path $OutputPath 'ServerList.csv'); OutputPath = (Join-Path $OutputPath 'Overview') }
    if ($Exposure) { $mergeParams.Exposure = $Exposure }
    & (Join-Path $PSScriptRoot 'Merge-IISOverview.ps1') @mergeParams
} else {
    Write-Host "Next step: .\Merge-IISOverview.ps1 -InputPath '$OutputPath' -ServerList '$(Join-Path $OutputPath 'ServerList.csv')' -Exposure <list>"
}
