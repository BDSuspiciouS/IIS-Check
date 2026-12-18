<#
  Author: Batikan Dulger - test lab IIS vulnerabilities, 2026-12-14 (v2: extended IOCs; v4 2026-12-18: IOCs of 1.9.9)
  Runs INSIDE the test VM. Places harmless fake indicators, or removes them with -Cleanup.
  - All "files" are text files; nothing is executed.
  - The fake webshells contain only text in an HTML comment: IIS executes nothing of it.
  - The attacker domain is only in the hosts file (127.0.0.2): no DNS query goes outside.
  - NO connection is made to attacker IPs and no fake process is running.
#>
param([switch]$Cleanup)
$ErrorActionPreference = 'SilentlyContinue'
$adminProfile = Join-Path $env:SystemDrive 'Users\Administrator'
$files = @(
    'C:\inetpub\wwwroot\aspnet_client\_vti_a1b2c3.aspx',
    'C:\inetpub\wwwroot\testapp\defauIt.aspx',
    'C:\Windows\Temp\o_test01.txt',
    'C:\Windows\Temp\gp.exe',
    # v2
    "$adminProfile\AppData\Local\Temp\nwt.exe",
    'C:\inetpub\wwwroot\testapp\status.aspx',
    'C:\inetpub\wwwroot\testapp\help.aspx',
    'C:\ProgramData\iocdemo.ps1',
    'C:\Users\Public\Documents\annualreport.docx.sorry',
    "$adminProfile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.cmd",
    'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\iostest\phoenixtest.dll',
    # v3 (IIS-Check 1.7)
    'C:\ProgramData\WinHost\winhost.exe',
    "$adminProfile\AppData\Local\Temp\kh_of1a2b",
    'C:\Windows\Temp\svchost.exe_0.b64',
    'C:\inetpub\wwwroot\testapp\inject_memshell.aspx',
    # v4 (IIS-Check 1.9.9): Elastic and Field Effect names, fixed path under %PUBLIC%
    'C:\Windows\Temp\nms123456.txt',
    'C:\Users\Public\Music\rns.exe',
    'C:\inetpub\wwwroot\testapp\settings_prod_x1.aspx',
    'C:\inetpub\wwwroot\testapp\about.aspx'
)
$folder = 'C:\ProgramData\DeviceHealth_0123456789'
$hosts = 'C:\Windows\System32\drivers\etc\hosts'
$log = 'C:\inetpub\logs\LogFiles\W3SVC1\u_ex261210.log'

if ($Cleanup) {
    $files | ForEach-Object { Remove-Item $_ -Force }
    Remove-Item 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\iostest' -Recurse -Force
    Remove-Item $folder -Recurse -Force
    Remove-Item $log -Force
    Unregister-ScheduledTask -TaskName 'WinNetCacheSvc' -Confirm:$false
    Remove-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WinNetCacheSvc'
    Remove-LocalUser -Name 'nmsadm'
    Remove-Item 'C:\ProgramData\WinHost' -Recurse -Force
    Unregister-ScheduledTask -TaskName 'WinComponentJVHZF' -Confirm:$false
    Remove-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WinHealthMonitor'
    Remove-LocalUser -Name 'svc32'
    Unregister-ScheduledTask -TaskName 'WindowsTask' -Confirm:$false
    (Get-Content $hosts) | Where-Object { $_ -notmatch 'IOC-TEST' } | Set-Content $hosts -Encoding ASCII
    Clear-DnsClientCache
    'Fake IOCs removed'
    return
}

foreach ($f in $files) { New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null; Set-Content $f 'IOC-TEST - harmless test file' }
# Webshell with an unknown name: one strong marker (only text in an HTML comment)
Set-Content 'C:\inetpub\wwwroot\testapp\status.aspx' '<html><body>OK<!-- IOC-TEST X-Marker: hackedhacked --></body></html>'
# Webshell with an unknown name: three weak markers together (only text in an HTML comment)
Set-Content 'C:\inetpub\wwwroot\testapp\help.aspx' '<html><body>Help<!-- IOC-TEST Request.Form["c"] Process.Start cmd.exe --></body></html>'
# File for the hash test (fixed content, hash is passed with -ExtraHashes)
Set-Content 'C:\ProgramData\iocdemo.ps1' 'IOC-TEST hashdemo' -Encoding ASCII -NoNewline
Set-Content "$adminProfile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.cmd" 'rem IOC-TEST'

New-Item -ItemType Directory -Force $folder | Out-Null
Set-Content "$folder\project.xml" '<!-- IOC-TEST -->'
$taskAction = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c echo IOC-TEST'
Register-ScheduledTask -TaskName 'WinNetCacheSvc' -Action $taskAction -Description 'IOC-TEST' | Out-Null
Disable-ScheduledTask -TaskName 'WinNetCacheSvc' | Out-Null
Set-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WinNetCacheSvc' -Value 'cmd.exe /c echo IOC-TEST'
$pw = ConvertTo-SecureString ((New-Guid).Guid + 'Aa1!') -AsPlainText -Force
New-LocalUser -Name 'nmsadm' -Password $pw -Description 'IOC-TEST' | Out-Null
Disable-LocalUser -Name 'nmsadm'
# v3 (IIS-Check 1.7): task, Run value and account names from Field Effect and Kaseya, all disabled/harmless
Register-ScheduledTask -TaskName 'WinComponentJVHZF' -Action $taskAction -Description 'IOC-TEST' | Out-Null
Disable-ScheduledTask -TaskName 'WinComponentJVHZF' | Out-Null
Set-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WinHealthMonitor' -Value 'cmd.exe /c echo IOC-TEST'
New-LocalUser -Name 'svc32' -Password $pw -Description 'IOC-TEST' | Out-Null
Disable-LocalUser -Name 'svc32'
# v4 (IIS-Check 1.9.9): WinHost miner task name (Elastic), wrapper marker in a text-only page, disabled
Register-ScheduledTask -TaskName 'WindowsTask' -Action $taskAction -Description 'IOC-TEST' | Out-Null
Disable-ScheduledTask -TaskName 'WindowsTask' | Out-Null
Set-Content 'C:\inetpub\wwwroot\testapp\about.aspx' '<html><body>About<!-- IOC-TEST NEMESIIS-RUN:OK --></body></html>'

# Attacker domain only locally (hosts file), then look it up once so it is in the DNS cache
if (-not (Select-String -Path $hosts -Pattern 'IOC-TEST' -Quiet)) { Add-Content $hosts "`r`n127.0.0.2 test.888317.xyz # IOC-TEST" -Encoding ASCII }
Clear-DnsClientCache
$null = [Net.Dns]::GetHostAddresses('test.888317.xyz')

# Fake IIS log with attack attempts (documentation IPs 203.0.113.x/198.51.100.x, plus one known attacker IP)
$longPath = '/' + ('A' * 300) + '.aspx'
New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null
@(
    '#Software: Microsoft Internet Information Services 10.0',
    '#Version: 1.0',
    '#Date: 2026-12-10 00:00:00',
    '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken',
    '2026-12-10 02:14:07 10.0.0.10 GET /(X(A))/aspnet_webadmin/default.aspx - 80 - 203.0.113.45 Mozilla/5.0 - 200 0 0 31',
    '2026-12-10 02:14:09 10.0.0.10 POST /(X(A))/WinSxS/default.aspx q=%E2%80%A8test 80 - 203.0.113.45 NemesIIS-scanner/1.0 - 500 0 0 120',
    '2026-12-10 02:15:30 10.0.0.10 GET /WEB~1.CON - 80 - 198.51.100.7 curl/8.4 - 404 0 2 2',
    '2026-12-10 02:15:31 10.0.0.10 GET /web.config - 80 - 198.51.100.7 curl/8.4 - 206 0 0 3',
    '2026-12-10 03:01:00 10.0.0.10 GET /testapp/default.aspx - 80 - 45.86.68.64 Mozilla/5.0 - 200 0 0 12',
    "2026-12-10 03:05:00 10.0.0.10 GET $longPath - 80 - 203.0.113.99 Mozilla/5.0 - 404 0 2 4",
    '2026-12-10 09:00:00 10.0.0.10 GET /testapp/default.aspx - 80 - 10.0.0.5 Mozilla/5.0 - 200 0 0 15',
    # v3: known exploit source (attempt, not an IOC), new NemesIIS log string, cookieless token
    '2026-12-11 04:10:00 10.0.0.10 GET /owa/ - 80 - 67.220.72.79 Mozilla/5.0 - 404 0 2 3',
    '2026-12-11 04:12:00 10.0.0.10 GET /Shared+Sub+New/default.aspx - 80 - 203.0.113.50 Mozilla/5.0+(compatible;+exposure-check) - 404 0 2 3',
    '2026-12-11 04:20:00 10.0.0.10 GET /testapp/(S(abc123))/default.aspx - 80 - 10.0.0.6 Mozilla/5.0 - 200 0 0 8',
    # v4: user agent of the NemesIIS Autohunt worm (Microsoft)
    '2026-12-16 05:00:00 10.0.0.10 POST /post.php - 80 - 203.0.113.77 autohunt/1.0 - 404 0 2 3'
) | Set-Content $log -Encoding ASCII
'Fake IOCs placed'
