IIS-CHECK SCANNER - FOR THE LEAD ENGINEER
NemesIIS (CVE-2026-142748) | iis2bleed (CVE-2026-145705) | CVE-2026-105519
Author: Batikan Dulger - version 1.9.11 - 2026-12-22
==========================================================================

IN SHORT
  1. Unzip IIS-Check-Scanner.zip on a management server in the customer's domain
     (for example C:\Admin\IIS-Check-Scanner). Not in Program Files.
  2. Double-click "Start IIS-Check.cmd".
  3. Enter the customer name.
  4. Choose 3 (AD + network) or 1 (AD only). First you see which servers
     were found; type Y to start the check.
  5. Done: the Results folder contains one file
        IIS-Check_<customer>_<date_time>.zip
     SEND THAT FILE TO THE SOC. You do not need to do anything else.

  On an IOC hit (red/white on the screen): call the SOC straight away,
  do not wait for the result file.

NEWEST INDICATORS (IOCs)
  At every start the scanner fetches the newest signed IOC list from GitHub,
  so you do NOT need to download the scanner again for new IOCs. The screen
  shows which list is used ('IOC list: 2026-12-18.1 (online)').
  No internet on this server: the copy from the last run (folder IOC-cache)
  or the list built into the script is used. The servers themselves need no
  internet. A red warning about an invalid signature: tell the SOC.

MENU
  1  Active Directory   All enabled Windows servers that were active or new
                        in the last 30 days. No RSAT needed.
  2  Network range      Scans IP ranges for WinRM (5985) and web ports (80/443).
                        Only networks of this customer.
  3  AD + network       Combination. Also finds servers that are not in AD.
  4  Server list        Type names/IP addresses, or choose a text file
                        (see Examples\servers-example.txt).
  5  This computer      Checks only the computer you are on
                        (asks for administrator rights).
  R  Open the folder with result files.
  O  View the overview of the last run in the browser.
  C  Change the customer name.
  A  Another account: if you are not logged in with an account that has
     administrator rights on the servers. The password is not stored.
  F  Fast (quick) run: skips searching the IIS logs. Only if the SOC
     asks for it.
  D  Debug mode: the result file gets a folder Debug with, per server, how
     long every step took and where it got stuck. Use it when a scan is slow.
  H  Help.
  Q  Quit.

REQUIREMENTS
  - Windows PowerShell 5.1 (standard on Server 2016 and newer).
  - Account with local administrator rights on the servers (for example a
    domain admin).
  - WinRM (TCP 5985) open from the management server to the servers. Servers
    without WinRM are reported as 'without result' and so also reach the SOC.

WHAT THE SCRIPT DOES ON THE SERVERS
  Read only. Nothing is installed, changed or left behind.
  Runs at below-normal priority and reads the logs line by line, so memory
  stays low (about 200 MB) however large the logs are.
  The check script is sent over the WinRM connection and runs in memory.
  Checked: IIS/ASP.NET present, .NET update of 8 Dec, Windows OOB update
  of 10 Dec, reboot after the patch, pending reboot, HTTP/2-3 settings,
  other programs than IIS that use HTTP.sys (iis2bleed also hits those),
  machineKeys (only whether they are set, never the value), and traces of
  a break-in:
  - known files, folders, tasks, Run keys and accounts of the attackers,
    also in the Temp folder of every user
  - SHA-256 hashes of recent programs and scripts (Temp, ProgramData,
    Public, websites) against the known list
  - webshells by name and by content, even if the name is unknown
  - strange DLLs in Temporary ASP.NET Files and new startup files
  - running disguised processes (svchost outside System32, miners)
  - ransomware: Sorry, Mallox and .rox (encrypted files, ransom notes, mutex)
  - connections to and DNS lookups of known attacker IPs/domains
  - Defender detections
  - from the NCSC Hunting Guide (15 Dec), since 8 December:
    IOC: programs such as cmd, powershell or whoami started by w3wp.exe
    (needs process creation auditing, event 4688), an unsigned IIS module
    or one from Temp/ProgramData/Users, a frp or chisel tunnel running.
    Review (in the notes, an admin may have done it): event logs cleared,
    new local accounts and additions to Administrators or Remote Desktop
    Users, new services outside System32/Program Files, newly installed
    remote tools (AnyDesk, ScreenConnect, ...), RDP without NLA, Defender
    switched off or exclusions changed, WMI event subscriptions, ngrok or
    plink running, signed IIS modules outside the Windows/IIS folders
  - IIS and HTTPERR logs: attack attempts per kind (NemesIIS patterns,
    attacker hosts, known exploit sources, the iis2bleed pattern: 404 on
    WEB~1, then 206, and a 200 on a path with ::$DATA or %5c, the
    CVE-2026-105519 trick) with the top source addresses. Counted apart,
    not as attempts: lines with only a URL longer than 259 characters, a
    cookieless token, ::$DATA or %5c without a 200, and generic path
    traversal to win.ini, boot.ini or /etc/passwd ("Scanner probe": what
    OpenVAS, Nessus and Qualys send every night)
  Not checked: memory, process behavior, network traffic and Run keys of
  users who are not logged in. That remains work for the EDR/the SOC.

WHAT IS IN THE RESULT FILE
  result.json         all results in one file (for the SOC)
  <server>.csv        full result per server
  *_loghits.txt       first suspicious log lines
  Inventory.csv       all servers found, with source and ports
  Unreachable.csv     servers without a result, with the reason
  log.txt             everything that was on the screen
  Overview\           overview of this run (HTML and CSV)
  No passwords or secrets: for machineKeys it only says whether they exist.

WITHOUT THE MENU (FOR RMM OR YOUR OWN AUTOMATION)
  Per server, as SYSTEM via the RMM (exit code 0 = ok, 1 = action, 2 = IOC):
    powershell -ExecutionPolicy Bypass -File scripts\Test-IISVulnerability.ps1 -Customer "Customer B" -OutputPath \\share\IISCheck
  A whole customer from a management server:
    scripts\Start-IISCheckCustomer.ps1 -Customer "Customer B" -AD -Range 10.20.0.0/24 -CreateOverview

NOTE
  - The KB numbers and build limits are at the top of scripts\Test-IISVulnerability.ps1
    (CONFIGURATION block). The SOC checks them against MSRC.
  - Tested on Windows Server 2022 (unpatched, patched, with fake IOCs, with a
    pending reboot, extended IOC set) in a test domain. Not yet tested on 2016,
    2019, 2025 and 2012, and not on hundreds of servers at the same time.
  - A server that does not answer within 20 minutes is stopped and reported
    as 'without result', with the step it was stuck at.
  - A server that was updated after the deadline shows as 'Updated late',
    even if it is now fully patched. This is on purpose: the SOC then assesses
    whether there was a break-in.
