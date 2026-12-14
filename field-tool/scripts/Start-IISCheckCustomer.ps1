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
    Version 1.4 - 2026-12-14. Tested in a test lab with a domain, unpatched, patched and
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
Write-Host "IIS check December 2026 - customer: $Customer" -ForegroundColor White
Write-Host "Script: Batikan Dulger - version 1.4 - $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor DarkGray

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
Write-Step "Step 2 - Check on $($targets.Count) servers, $ThrottleLimit at a time$(if ($Quick) { ' (quick run, without log scan)' })"
# With Kerberos (domain) it has to be a name; an IP address only if there is no name
$targetNames = @($targets | ForEach-Object { if ($_.Name) { $_.Name } else { $_.Address } })
$results = New-Object System.Collections.Generic.List[object]
$failed = New-Object System.Collections.Generic.List[object]
$color = @{ '0' = 'DarkGray'; '1' = 'Yellow'; '2' = 'Red'; '3' = 'Yellow'; '4' = 'Magenta'; '5' = 'Red'; '6' = 'White'; '7' = 'Green' }
# Name -> IP address, for a second attempt if the connection by name fails
# (for example a management server outside the domain, or a name that DNS resolves differently)
$nameToAddress = @{}
foreach ($t in $targets) { if ($t.Name -and $t.Address) { $nameToAddress[$t.Name.ToUpperInvariant()] = $t.Address } }

function Invoke-Round([string[]]$computers, [bool]$retryAllowed) {
    $params = @{
        ComputerName  = $computers
        FilePath      = $checkScript
        ArgumentList  = @($Customer, '', [datetime]'2026-12-07', 5, $true, [bool]$Quick)
        ThrottleLimit = $ThrottleLimit
        SessionOption = (New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 3600000)
        AsJob         = $true
    }
    if ($Credential) { $params.Credential = $Credential }
    $job = Invoke-Command @params
    $reported = @{}
    $retry = @()
    do {
        Start-Sleep -Milliseconds 700
        foreach ($childJob in $job.ChildJobs) {
            if ($reported[$childJob.Location]) { continue }
            if ($childJob.State -eq 'Completed') {
                foreach ($r in @(Receive-Job $childJob -ErrorAction SilentlyContinue)) {
                    if (-not $r.Server) { continue }
                    $results.Add($r)
                    $line = "  [{0,3}/{1}] {2,-16} {3,-38} {4}" -f ($results.Count + $failed.Count), $targetNames.Count, $r.Server, $r.StatusText, $r.Notes
                    if ($r.PreliminaryStatus -eq '6') { Write-Host $line -ForegroundColor White -BackgroundColor DarkRed } else { Write-Host $line -ForegroundColor $color[[string]$r.PreliminaryStatus] }
                }
                $reported[$childJob.Location] = $true
            } elseif ($childJob.State -eq 'Failed') {
                $reason = if ($childJob.JobStateInfo.Reason) { $childJob.JobStateInfo.Reason.Message.Trim() -replace '\s+', ' ' } else { 'unknown error' }
                $address = $nameToAddress[$childJob.Location.ToUpperInvariant()]
                if ($retryAllowed -and $address) {
                    $retry += $address
                    Write-Host ("        {0,-16} failed by name, trying again via {1}" -f (Get-ShortName $childJob.Location), $address) -ForegroundColor DarkGray
                } else {
                    $failed.Add([pscustomobject]@{ Customer = $Customer; Server = (Get-ShortName $childJob.Location); Error = $reason })
                    Write-Host ("  [{0,3}/{1}] {2,-16} NO RESULT: {3}" -f ($results.Count + $failed.Count), $targetNames.Count, (Get-ShortName $childJob.Location), ($reason.Substring(0, [math]::Min(110, $reason.Length)))) -ForegroundColor Yellow
                }
                $reported[$childJob.Location] = $true
            }
        }
    } while ($job.State -eq 'Running' -or $reported.Count -lt $job.ChildJobs.Count)
    Remove-Job $job -Force
    , $retry
}

if ($targetNames.Count) {
    $retry = Invoke-Round $targetNames $true
    if ($retry.Count) { $null = Invoke-Round $retry $false }
}

# ============================================================
# STEP 3 - Write the results
# ============================================================
Write-Step 'Step 3 - Write the results'
$timeStamp = Get-Date -Format 'yyyyMMddHHmm'
$safeCustomer = $Customer -replace '[^\w\-]', '_'
foreach ($r in $results) {
    if ($r.LogSample) { Set-Content (Join-Path $OutputPath "$($r.Server)_loghits.txt") $r.LogSample -Encoding UTF8 }
    $r | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName, LogSample |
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
