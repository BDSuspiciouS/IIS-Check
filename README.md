<h1 align="center">IIS-Check</h1>

<p align="center">
  <a href="https://github.com/BDSuspiciouS/IIS-Check/releases/latest"><img alt="Latest version" src="https://img.shields.io/github/v/release/BDSuspiciouS/IIS-Check?label=version&color=5e7bff&style=flat-square"></a>
  <a href="https://github.com/BDSuspiciouS/IIS-Check/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/BDSuspiciouS/IIS-Check/total?color=8b5cf6&style=flat-square"></a>
  <img alt="Windows Server, tested on 2022" src="https://img.shields.io/badge/Windows%20Server-tested%20on%202022-2a9bff?style=flat-square">
  <img alt="PowerShell 5.1" src="https://img.shields.io/badge/PowerShell-5.1-1f6feb?style=flat-square">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-3bd47a?style=flat-square"></a>
</p>

<p align="center">
  <b>Find every vulnerable and breached IIS server, at every customer, in one afternoon.</b><br>
  IIS-Check finds your Windows servers, checks them all at once for NemesIIS, iis2bleed and CVE-2026-105519,<br>
  hunts for traces of a break-in, and hands the SOC one file per customer. Read-only, nothing to install,<br>and always the newest indicators: a signed IOC list is fetched at every run, with a built-in list for servers without internet.
</p>

<p align="center">
  <a href="https://github.com/BDSuspiciouS/IIS-Check/releases/latest/download/IIS-Check-Scanner.zip"><b>⬇&nbsp; IIS-Check-Scanner.zip</b></a>
  &nbsp;·&nbsp; <a href="#how-it-works">How it works</a>
  &nbsp;·&nbsp; <a href="#what-it-checks">What it checks</a>
</p>

| Part | For | Download | What you do with it |
|---|---|---|---|
| **IIS-Check Scanner** | the engineer at the customer | [IIS-Check-Scanner.zip](https://github.com/BDSuspiciouS/IIS-Check/releases/latest/download/IIS-Check-Scanner.zip) | Unzip, double-click `Start IIS-Check.cmd`, send the result file to the SOC |

## What's new

**1.9.11 (22 December)**
- **Fixed: "ERROR: The parameter is incorrect" with option 5 (This computer).** On a server where an event log does not exist, for example because Microsoft Defender was removed, the local check stopped without a result. A missing log is now skipped
- One failed step no longer stops the local check. If the check does stop, you now always get a result file with the reason, the step and a debug file. Scans over WinRM (options 1 to 4) did not have this problem
- A scan with exactly one unreachable server and no other results now also gives a result file

**IOC list 2026-12-22.1 (22 December), no new download needed for 1.9.9 and later**

- 30 new file hashes (the 5 SHA-1 hashes need 1.9.10), 6 payload and C2 hosts, 37 exploit sources, and new file and webshell names (Datadog, Huntress, Arctic Wolf, Cynet, Field Effect, Previdian, Sophos)
- Markers of the in-memory backdoor **NemMod** (`X-Nem`, `NEM:OK`, `NEM:FAIL`)

**1.9.10 (21 December)**
- New IOCs from Talos, watchTowr, Sophos, Field Effect and Unit 42 (up to 17 December): 13 SHA-256 hashes (Talos payloads; watchTowr Gh0st RAT downloader `1hu1.exe`, implant `Online.dll`, miner dropper `inst178490.hta`, poller `p.ps1`, XMRig), 11 payload and stager hosts, 12 exploit sources, 17 domains (Sophos payload, MeshAgent and out-of-band hosts, the `supportxmr.com` mining pool), payload names (`Windows_Time_update.exe`, `m63.exe`, `dlllhost.exe`, `extract64.exe`, `.dsync_rs.cache`, ...), webshells `win_upd.aspx`, `nx.aspx`, `nmx.aspx`, `w.aspx`, `iis_webshell.aspx` and `C:\ProgramData\b\p.ps1`
- **SHA-1 hashes:** Sophos publishes its NemesIIS file hashes only as SHA-1. The check now also looks for 77 of those; a file is only hashed a second time when its SHA-256 is not already a hit. `-ExtraHashes` also takes SHA-1
- The online IOC list (2026-12-21.1) carries the same new IOCs, so 1.9.9 gets them too (all but the SHA-1 hashes)

**1.9.9 (18 December)**
- **Always the newest IOCs, without downloading the scanner again.** Every run fetches a signed IOC list ([feed/iocs.json](feed/iocs.json)) from this repository. The scanner fetches it once on the engineer's PC and hands it to every server, so servers without internet get it too. A copy is kept in `IOC-cache` for runs without internet. The full list is also built into the script: without internet and without a cached copy, the check runs as before. See [The IOC list](#the-ioc-list)
- The overview gets a column `IOCList`: which list each server was checked with
- **iis2bleed is now actively exploited:** Microsoft confirmed exploitation and CISA added CVE-2026-145705 to the KEV catalog on 16 December. Servers that miss the update of 8 December already got status 2; after patching, also **replace the machineKey** (a leaked key stays valid)
- New IOCs (Elastic, Field Effect, Microsoft, up to 16 December): 10 hashes (WinHost miner, NetExec, the D1-D4 loaders), wrapper markers `NEMESIIS-RUN:OK`, `NEMESIIS-DL:`, `ARTEX-AVK-`, `__NO_WEBCONFIG__`, payload names (`zz.exe`, `cfa64.exe`, `m25.exe`, `ms-render.exe`, `rns.exe`, `runtime.dll`, ...), the worm user agent `autohunt`, task `WindowsTask`, webshells `settings_prod_*.aspx`, a Defender exclusion for `comsvcs.dll`, `dllhost.exe` outside System32, and Defender `Trojan:Win64/Convagent.DA/DB`

**1.9.8 (17 December)**
- New IOCs: local listeners on ports 18445 and 19443 used by NemesIIS attacker tooling (Arctic Wolf), and PrintNotifyPotato (`pnp46.exe`) and CoercedPotato as files and Defender detections (Field Effect)
- `w3wp.exe` running the Visual Basic compiler `vbc.exe` is reported as a second look: every NemesIIS exploitation so far starts this way (Unit 42), but ASP.NET also does it for Visual Basic pages

**1.9.7 (17 December)**
- **Windows Server 2012 with IIS but without ASP.NET** now gets status 4 (cannot be patched) instead of 2 (update missing): there is no Windows update for 2012. The overview also corrects results of older scanner versions
- ASP.NET is also recognised by the managed IIS engine (`webengine4.dll`) in `applicationHost.config`

**1.9.6 (17 December)**
- **Internet exposure from the scan itself:** public client addresses (and `X-Forwarded-For`) in the IIS and HTTPERR logs, known internet exploit sources and a public IP on a network adapter give each server `Yes`, `Likely`, `No evidence` or `Unknown`, with the evidence. The overview uses `Yes` when nobody filled in the question by hand; a manual answer always wins

**1.9.5 (16 December)**
- Detects the **NemesIIS Autohunt worm** (Microsoft, 15 December): its loaders, scheduled tasks, hosts and hashes, and a server that is scanning the internet itself
- **Exchange:** version and Emergency Mitigation Service status, for the unpatched OWA zero-day CVE-2026-145693
- **IFEO** tricks that block backup agents (Sorry/Weaxor ransomware) and logon-screen backdoors
- **ViewState validation failures** (stolen machineKey being abused) and app pools with a stored account
- About 60 attacker hosts, 85 exploit sources, 20 domains and 36 hashes added (Sophos, watchTowr, Field Effect, Microsoft, Arctic Wolf), indicators up to 16 December

**1.9.4 (16 December)**
- **.NET patch check corrected:** the fixed .NET 3.5 build differs per Windows version (2016: 2.0.50727.8990, 2019: .9077, 2022/2025: .9192) and .NET 4.6.2 to 4.7.2 is now recognised. Before, patched Server 2016/2019 machines could show as `update missing`: **rescan them**

All changes: [releases](https://github.com/BDSuspiciouS/IIS-Check/releases)

## The three vulnerabilities

| CVE | Name | What it is | Fixed by |
|---|---|---|---|
| CVE-2026-142748 | **NemesIIS** | Code injection in ASP.NET on .NET Framework: take over the server without logging in | .NET update of 8 December |
| CVE-2026-145705 | **iis2bleed** | HTTP.sys reads past its buffer on HTTP/2 and HTTP/3 multi-range requests, so `web.config` and other files can leak. **Actively exploited** since 16 December (Microsoft, CISA KEV) | Windows cumulative update of 8 December (or the out-of-band update of 10 December) |
| CVE-2026-105519 | – | Bypass of access rules with ASP.NET Forms authentication | Windows out-of-band update of 10 December |

Related, but not one of the three: **CVE-2026-145693**, an actively exploited cross-site scripting flaw in Exchange OWA with **no patch yet**. IIS-Check reports the Exchange version and whether the mitigation can be applied (EEMS on Exchange SE, EOMT on 2016 and 2019).

For each server IIS-Check answers four questions: **Is it vulnerable? Is it patched? Was it patched in time? Are there traces of a break-in?** The answers add up to one status per server, and every scan comes with an overview of all servers.

## What it does

- **One double-click for the engineer.** Unzip, double-click `Start IIS-Check.cmd`, type the customer name and pick a scan. A clear menu, no parameters to remember.
- **Finds the servers for you.** From Active Directory, from a network range (it scans for WinRM and web ports), or both at once without duplicates. Servers outside the domain are found too.
- **Checks them all at the same time.** The check runs on every server in parallel over WinRM, 64 at a time. A server that does not answer on its name is retried right away on its IP address. A server that does not answer within 20 minutes is stopped and reported with the step it was stuck at, so one slow server never holds up the scan. What stays unreachable is listed with the reason, so nothing silently drops off.
- **Knows the patches.** It checks the .NET update of 8 December and the Windows out-of-band update of 10 December down to the build number for Server 2016, 2019, 2022 and 2025 (per Windows version, as MSRC lists them), whether the server rebooted afterwards, and whether it was patched before the deadline.
- **Hunts for a break-in, not just missing patches.** Known attacker files and accounts, SHA-256 hashes, webshells by name *and* by content, persistence in scheduled tasks, Run keys, IIS modules, WMI and Temporary ASP.NET Files, programs started by the web server, cleared logs, disguised processes, miners, ransomware, connections to attacker IPs and attacker domains in the DNS cache. Indicators from NCSC, Rapid7, Kaseya, Field Effect, watchTowr, Bitdefender, Unit 42, Microsoft, Sophos and others, up to 16 December. [The full list is below](#what-it-checks).
- **Reads the IIS logs, and tells attempts from noise.** NemesIIS attack patterns, attacker hosts, known exploit sources and the iis2bleed fingerprint (a 404 on `WEB~1.CON` followed by a 206 from the same client) count as attempts, per kind and with the top source addresses. The nightly probes of your own vulnerability scanner (OpenVAS, Nessus, Qualys: path traversal to `win.ini` and the like), lines with only a very long URL or a cookieless token are counted apart and do not inflate the attempts.
- **Gentle on the server.** It runs at below-normal priority and streams the logs line by line, reading each file once, so memory stays around 200 MB however large the logs are. At most 5 GB of logs per server (`-MaxLogGB`); the quick run skips the logs.
- **Always the newest indicators.** At every run the scanner fetches the signed IOC list from this repository and checks every server with it. New indicators reach every engineer the same day, without a new download. No internet: the copy from the last run, or the list built into the script.
- **Changes nothing.** The check only reads. It installs nothing, writes nothing on the servers and never shows a secret: of a machineKey it only reports *that* one is set.
- **One file to send.** Every scan produces one zip with all results, an overview and the log. The engineer sends that file to the SOC.

## How it works

```
 IIS-Check Scanner
 (engineer at the customer)                    SOC
 ─────────────────────────────                 ───
 Start IIS-Check.cmd
   │  finds the servers (AD and/or network range)
   │  checks them all at once over WinRM
   ▼
 IIS-Check_<customer>_<date_time>.zip  ──────►  assessment and
   (one file per scan, with an overview)          report per customer
```

### IIS-Check Scanner (for the engineer)

1. Download **[IIS-Check-Scanner.zip](https://github.com/BDSuspiciouS/IIS-Check/releases/latest/download/IIS-Check-Scanner.zip)** and unzip it on a management server in the customer's domain, for example `C:\Admin\IIS-Check-Scanner`.
2. Double-click **`Start IIS-Check.cmd`**.
3. Type the customer name, choose **3** (AD + network) or **1** (AD only) and confirm with **Y**.
4. Send the file in `Results\` to the SOC.

```
   CHECK SERVERS
    1  Active Directory        all active Windows servers from AD
    2  Network range           scan IP ranges for WinRM and web ports
    3  AD + network            recommended: also finds servers outside AD
    4  Server list             names, IP addresses or a text file
    5  This computer           only the server you are on now
   RESULT
    R  Open the folder with result files (to send to the SOC)
    O  View the overview of the last run
   OTHER
    C  Change customer name   A  Another account   F  Quick run on/off
    D  Debug mode on/off      H  Help                   Q  Quit
```

**Requirements:** Windows PowerShell 5.1 on the computer you run it from (built into Windows Server 2016 and later), WinRM enabled on the servers (the default), and an account with local administrator rights on them, such as a domain admin. Nothing to install.


## What it checks

The check (`Test-IISVulnerability.ps1`) **only reads**.

**Vulnerability and patches**
- IIS present, and ASP.NET on .NET Framework 3.5 / 4.x
- Products on top: Exchange, SharePoint, WSUS, RD Web Access
- **Exchange:** version (2016, 2019 or SE) and whether the Emergency Mitigation Service runs. The OWA zero-day CVE-2026-145693 has no patch yet: SE gets the mitigation through EEMS, 2016 and 2019 need EOMT
- The .NET update of 8 December (KB numbers and build limits for .NET 4.7.2, 4.8, 4.8.1 and 3.5; the .NET 3.5 limit differs per Windows version)
- The Windows out-of-band update of 10 December (minimum build for Server 2016, 2019, 2022 and 2025)
- iis2bleed: fixed by the cumulative update of 8 December or the OOB update. Microsoft lists Server 2019, 2022 and 2025, not Server 2016
- Apps with **Forms authentication** in `web.config`: only those are hit by CVE-2026-105519
- Rebooted after the patch, reboot pending, patched **on time** (deadlines 9 Dec 08:00 for .NET, 11 Dec 08:00 for the OOB update)
- HTTP/2 (TLS and cleartext) and HTTP/3, which iis2bleed needs
- **HTTP.sys outside IIS:** iis2bleed sits in HTTP.sys, which other programs use too (ADFS, Web Application Proxy, SQL Reporting Services, WinRM over HTTPS, your own services). A server without IIS (Server 2019 or later) where such a program listens over HTTPS (HTTP/2) and the iis2bleed update is missing gets status 2, with the program in the notes
- App pools running as LocalSystem, and whether a machineKey is set explicitly
- **Internet exposure:** whether requests from the internet reach the server, judged from public client addresses and `X-Forwarded-For` in the newest 100 MB of IIS and HTTPERR logs, requests from known exploit sources and a public IPv4 address on a network adapter. `No evidence` is not `No`: a reverse proxy hides the real clients (the scan says so when all requests come from one to three internal addresses), and an organisation that uses public address ranges internally can show as `Yes`. Only a scan from outside gives certainty
- App pools with a stored account (the password is in `applicationHost.config`: rotate it when the server is suspect)

**Traces of a break-in (IOCs)**
- Known attacker files, folders, scheduled tasks, Run keys, services, mutexes and local accounts, also in every user's Temp folder (for example `C:\ProgramData\WinHost\`, `kh_of*` output files, `WinComponent`/`npp_<n>` tasks, `svc32`)
- **SHA-256 hashes** of recent programs and scripts in Temp, ProgramData, Public and the websites, compared with the known hash list. Add new hashes with `-ExtraHashes`
- **Webshells** by name (`_vti_<hex>.aspx`, `inject_memshell.aspx`, `default_jsbg.ashx`, `.q7x` files and mappings, a capital I instead of an l, ...) and **by content**, also when the name is unknown
- `preStartInitList.web` and unknown recent DLLs in *Temporary ASP.NET Files*, where attackers persist
- New startup files in every user's Startup folder
- Running disguised processes (svchost.exe outside System32), cryptominers and a portable Notepad++ in ProgramData or Temp (DLL side-loading)
- **Ransomware:** Sorry (`*.sorry`, `*.tmpab`, `*.tmpac`, mutex `Global\WinSingle`), Mallox (`System32\svchost.<5 characters>.exe`) and the `.rox` ransomware (`RECOVERY INFORMATION.txt`)
- **NemesIIS Autohunt worm** (Microsoft, 15 December): loaders `iis.exe`, `iisadmin.exe`, `sihosts.exe`, tasks `WinDefUpd`/`WinDefUpdBoot`, and a process connecting to many addresses on port 80/443 at once (outgoing scanning)
- **Image File Execution Options:** a `Debugger` or `MinimumStackCommitInBytes` on backup agents (Sorry/Weaxor block backups this way) and a `Debugger` on `sethc`/`utilman` (logon-screen backdoor)
- **ViewState validation failures** (event 1316, code 4009): how a stolen machineKey is abused after the patch
- Blue screens since 1 December (iis2bleed attempts can crash HTTP.sys)
- **Network:** open connections to known attacker IPs, attacker domains in the DNS cache
- Microsoft Defender detections, real-time protection and exclusions
- From the **NCSC Hunting Guide** (15 December), since 8 December. As an IOC: programs such as `cmd`, `powershell` or `whoami` started by `w3wp.exe` (needs process creation auditing, event 4688), an unsigned IIS module or one from Temp/ProgramData/Users, a `frp` or `chisel` tunnel. For review (an admin may have done it): event logs cleared, new local accounts and additions to Administrators or Remote Desktop Users, new services outside System32/Program Files, newly installed remote tools (AnyDesk, ScreenConnect, ...), RDP without NLA, Defender switched off or exclusions changed, WMI event subscriptions, `ngrok` or `plink` running

**IIS and HTTPERR logs**
- NemesIIS attack patterns (`/(X(`, `WinSxS`, `aspnet_webadmin`, Unicode and full-width quotes, `Shared+Sub+New`, `s_autogenKeys`, probe pages, scanner user agents, ...)
- About 100 known attacker hosts (an IOC) and about 135 known exploit sources (an attempt, not an IOC)
- Every hit gets a kind; the result shows the count per kind and the top source addresses
- Counted apart, **not** as attempts: URLs longer than 259 characters (NCSC criterion) and cookieless tokens such as `/(S(` (the CVE-2026-105519 trigger, but also used by some apps), `::$DATA` or `%5c` in a path without a 200 reply, and generic path traversal to `win.ini`, `boot.ini` or `/etc/passwd` ("Scanner probe": OpenVAS, Nessus and Qualys send these every night). Mostly vulnerability scanners
- A **200 reply on a path with `::$DATA` or `%5c`** counts as an attempt (kind "Path trick 200"): the path-equivalence trick of CVE-2026-105519 that got an answer
- The **iis2bleed pattern**: a 404 on an 8.3 name (`WEB~1.CON`) followed within 30 seconds by a 206 from the same client, or a 206 with Win32 status 998

All KB numbers, build limits, hashes, IPs and patterns sit at the top of the script in the **CONFIGURATION** block, so you can update them in one place.

## Results

Every server ends up in one of three groups.

| Group | Result | What it means | What to do |
|---|---|---|---|
| **Do now** | Signs of hacking | Traces that attackers leave behind were found | Call the SOC now; do not clean up or restart the server yourself |
| | Update missing | A security update for these vulnerabilities is not installed | Install the December updates today and restart |
| | Windows 2012, no update | Windows Server 2012 with a website: no update exists | Take it off the internet today, plan to replace it |
| | Restart needed | Update installed, but it only works after a restart | Restart today |
| **Look into** | Updated late | Updated after attacks had started (deadlines 9 Dec 08:00 for .NET, 11 Dec 08:00 for Windows) | Find out whether it can be reached from the internet. No: done. Yes or not sure: the SOC checks it for a break-in |
| | Not checked | No result from this server | Find out why and check it again |
| **Nothing to do** | Done | Updated in time, or late but not reachable from the internet | Nothing |
| | Not affected | No IIS website with ASP.NET, and no other program using HTTP.sys with HTTP/2 or HTTP/3 (or that one is patched) | Nothing |

"Not sure" for *reachable from the internet* counts as yes, to be safe. The result files keep the numeric status for automation: 6 signs of hacking, 2 update missing, 4 Windows 2012, 3 restart needed, 5 updated late, 1 not checked, 7 done, 0 not affected.
## Without the menu (RMM and automation)

Per server, for example as SYSTEM from your RMM. Exit code 0 = OK, 1 = action needed, 2 = IOC:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Test-IISVulnerability.ps1 -Customer "Customer B" -OutputPath \\share\IISCheck
```

A whole customer from a management server:

```powershell
scripts\Start-IISCheckCustomer.ps1 -Customer "Customer B" -AD -Range 10.20.0.0/24 -CreateOverview
```

Merge the results of many customers:

```powershell
scripts\Merge-IISOverview.ps1 -InputPath \\share\IISCheck -Recurse
```

| Option of `Test-IISVulnerability.ps1` | Purpose |
|---|---|
| `-Quick $true` | Skip the logs and data volumes |
| `-ExtraHashes 'HASH=description', ...` | Look for extra SHA-256 hashes, for example from a new NCSC list |
| `-OnlineIOC $false` | Do not fetch the IOC list (run on its own, e.g. through the RMM). The built-in list is used |

## The IOC list

The indicators live in two places:

- **Built into `Test-IISVulnerability.ps1`:** the complete list at the time of the release. This always works, also without internet.
- **[feed/iocs.json](feed/iocs.json) in this repository:** indicators added after the release. It can only **add** to the built-in list, never remove from it.

How it is used:

1. `Start-IISCheckCustomer.ps1` (the menu) fetches `iocs.json` and `iocs.json.sig` from GitHub once, on the engineer's PC.
2. It checks the **signature** against the public key in `Test-IISVulnerability.ps1`. A list with a wrong signature is refused, with a red warning: someone who could change this repository still cannot push a list without the private key, which is not in the repository.
3. A valid list is kept in `IOC-cache` next to the scripts and handed to every server over WinRM. The servers themselves need no internet.
4. `Test-IISVulnerability.ps1` run on its own (RMM) fetches the list itself, waits at most 8 seconds, and otherwise uses its built-in list.
5. Every entry is checked before use (a hash must be a hash, an address an address, a path may only start with `%windir%`, `%ProgramData%`, `%PUBLIC%` or `%SystemDrive%`, a pattern must be short and safe). Invalid entries are skipped and counted in the notes.
6. The result of every server says which list was used: `IOCList` = `2026-12-22.1 (from scanner)`, `(online)`, or `built-in 2026-12-21.1`.

The list only holds data, never code. To update it: edit `feed/iocs.json`, raise `version`, run `tools\Sign-IOCFeed.ps1` on the machine that has the signing key, and commit both files.

## Test it yourself

`testlab/Set-TestIOCs.ps1` places harmless fake indicators on a **test server**, so you can see the check find them. `-Cleanup` removes them again. The files are plain text, the "webshells" are text inside an HTML comment, the attacker domain only goes into the hosts file (127.0.0.2) and nothing connects to an attacker IP.

> Only use it on a test server, never in production.

Tested on Windows Server 2022 in a test domain:

| Test | Result |
|---|---|
| Unpatched, clean | status 2 |
| Unpatched, with fake IOCs | status 6, every planted indicator found |
| Patched, clean | 0 IOCs, no false positives |
| Domain controller without IIS | status 0 |

## Documentation

| Document | Contents |
|---|---|
| [Research: NemesIIS, iis2bleed and CVE-2026-105519](docs/Research%20NemesIIS%20-%20iis2bleed%20-%20CVE-2026-105519.md) | What the vulnerabilities are, the timeline, what attackers do, IOCs, advice from the authorities, sources and uncertainties |
| [MSP-wide approach](docs/MSP-wide%20approach%20-%20IIS%20vulnerabilities%20December%202026.md) | How an MSP tackles this across all customers: steering, statuses, investigation along the NCSC decision tree, recovery, communication, planning |
| [NemesIIS-HTTPsys-IIS V3.3.kql](docs/NemesIIS-HTTPsys-IIS%20V3.3.kql) | KQL for Microsoft Defender XDR / Sentinel to hunt for attacks and traces |

## Limits

Be honest about what a script can see:

- **Not covered:** code that only lives in memory, process behavior, LSASS dumps and network traffic. That is what EDR (such as Defender XDR) and the KQL above are for.
- Run keys of users who are **not logged on** are not read: that would mean loading their registry hive, which does not fit "read-only".
- The hash check only looks at files from 1 December onward, at most 3000 per server.
- HTTP.sys outside IIS: only programs that are **listening at the moment of the scan** are seen. A service that is stopped then is missed. Their own logs are not read, only the IIS and HTTPERR logs.
- **Tell your SOC before you scan.** The check reads `web.config` files, hashes files, reads the DNS cache and searches the logs. An EDR such as Microsoft Defender can see that as attacker behavior and raise an alert, or even isolate the server. Check the alert before you release the server.
- KB numbers, build limits, hashes and IPs come from public sources of December 2026. **Check them against MSRC and the NCSC list** before you rely on them.
- Tested on Windows Server 2022. Not yet tested on 2016, 2019, 2025 and 2012, or on hundreds of servers at once.

## Repository layout

```
IIS-Check-Scanner/             = IIS-Check-Scanner.zip, for the engineer
  Start IIS-Check.cmd          double-click to start
  README.txt
  scripts/
    IIS-Check-Menu.ps1           the menu
    Start-IISCheckCustomer.ps1   find the servers and check them in parallel
    Test-IISVulnerability.ps1    the check on one server
    Merge-IISOverview.ps1        merge overviews
  Examples/servers-example.txt
docs/                          research, MSP approach and KQL
testlab/                       fake IOCs for a test server
Build-Package.ps1              builds IIS-Check-Scanner.zip
```

## License

[MIT](LICENSE) © 2026 Batikan Dulger. Use at your own risk, and only on systems you are allowed to manage.
