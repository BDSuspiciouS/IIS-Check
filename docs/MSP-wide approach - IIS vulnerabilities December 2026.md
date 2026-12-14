# Approach: IIS vulnerabilities across all our customers

NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705) and CVE-2026-105519.
Version 1, 14 December 2026. Background and sources: see *Research NemesIIS - iis2bleed - CVE-2026-105519*.

---

## 1. The problem we are solving

At the moment every engineer works for their own customers, in their own way, with their own
definition of "done". You can already see the result in the tickets: one reports "everything is patched",
another plans a second round for 20 December; the customer asks for proof per server and per CVE, and we
treat it as an information request with five working days. Nobody can currently say:

- at how many customers this vulnerability is an issue;
- which servers are still open;
- at which customers we must assume a breach;
- where we cannot see anything.

**Starting point:** we treat this as **one MSP-wide security incident with one point of control**, not as
hundreds of separate tickets. The engineers keep doing the work at their customers, but following one
way of working, with one script, one status model and one overview.

---

## 2. Governance

| Role | Who | Task |
|---|---|---|
| **Incident control** | 1 person (+ deputy) | Owner of the overview, priorities, daily status, escalations |
| **Technical lead** | 1–2 security engineers | Maintain the script and queries, assess doubtful cases, interpret IOC hits |
| **Customer engineers** | existing teams | Run the script, patch, investigate and recover at their customers following this approach |
| **Customer communication** | service managers | One standard message, status updates, evidence report per customer |
| **Escalation** | management / CISO | Decisions on isolating, rebuilding, an external IR party, notifications |

**Agreements that incident control records:**
- One central overview. A status exists only if it is in there.
- "Patched" means: **both updates demonstrably installed and the server rebooted afterwards**,
  established by the script, not by a verbal report.
- Work on this falls under the incident, not under an RFI per customer. This prevents discussions
  about lead times and changes per ticket.
- A status at a fixed time every day: numbers per status, new hits, blockers.
- An **IOC hit** goes to the technical lead within an hour. The technical lead decides on isolating.

---

## 3. Four questions per server

Everything in this approach revolves around four questions per server. The answers determine the status.

| | Question | Why | Source |
|---|---|---|---|
| **A** | Is IIS running with ASP.NET on .NET Framework (3.5/4.x)? | Without it, no NemesIIS. Note: a bare Default Web Site is already enough. HTTP.sys services without IIS can still have iis2bleed | Script (RMM) |
| **B** | Was the server reachable from the internet, and until when without a patch? | Determines whether we assume a breach (NCSC decision tree) | External scan, firewall/NAT export, DNS, reverse proxy config |
| **C** | Are both updates installed, when, and was the server rebooted afterwards? | The deadlines were 8 December (.NET) and the evening of 10 December (Windows OOB) | Script (RMM), patch reporting, Defender TVM |
| **D** | Are there indications of abuse? | A patched server may already be infected | Script (files, tasks, accounts, IIS logs), EDR, firewall |

### Not only Defender

Not every customer has Defender for Endpoint, and Defender does not see everything: attacks partly run
in memory and CVE-2026-105519 leaves nothing on disk. We therefore combine:

1. **RMM** (reaches almost all managed servers): the check script, see chapter 7.
2. **Patch tool / WSUS / RMM patch report**: second source for question C.
3. **EDR**, whichever: Defender (with multi-tenant advanced hunting, if the licenses allow it),
   SentinelOne, Huntress, etc. The same behavior rules per product: `w3wp.exe` → `vbc.exe` →
   `cmd`/PowerShell, `w3wp.exe` → `MSBuild.exe`, webshells, `preStartInitList.web`.
4. **External**: a list of all public IPs and hostnames per customer, scanned for IIS (and HTTP/2-3)
   **without** exploit code. In addition the port forwards and publication rules from the firewalls.
5. **Logs**: IIS, WAF, reverse proxy and firewall logs from 8 December. The script searches the
   IIS logs locally; the rest is done per customer.

---

## 4. Status model

Every server gets exactly one status. The customer status is the worst server status.

| Status | Meaning | Action | Deadline |
|---|---|---|---|
| **0 – Not applicable** | No IIS / no ASP.NET on .NET Framework, and no other program that uses HTTP.sys with HTTP/2 or HTTP/3 without the OOB update | None; do record the HTTP/2 status for iis2bleed | – |
| **1 – Unknown** | Script not run or failed; server not reachable | Find out; counts as **red** until proven otherwise | 24 hours |
| **2 – Vulnerable** | One or both updates are missing | Patch + reboot immediately; until then take off the internet | Today |
| **3 – Reboot missing** | Updates are installed, server not rebooted | Schedule a reboot | Today |
| **4 – Cannot be patched** | Windows Server 2012 / 2012 R2 with IIS | Isolate from the internet; phase-out plan with the customer | Isolate today |
| **5 – Patched late + internet** | Reachable from the internet and not patched + rebooted on 8 and 10 Dec | **Assume breach**: investigation per chapter 5, recovery per chapter 6 | Start within 24 hours |
| **6 – IOC hit** | Script, EDR or logs find an indicator | **Incident**: technical lead, consider isolating, IR | Within 1 hour |
| **7 – Done** | Patched, rebooted, investigation done, recovery carried out where needed, evidence recorded | Evidence report to the customer | – |

A server that was patched on time and was not reachable from the internet goes straight to **7** after
a clean script result.

---

## 5. Investigation for status 5 and 6 (following the NCSC decision tree)

1. **Preserve evidence first**, only then clean up: IIS logs from 8 December, the contents of
   `C:\Windows\Temp` and `Temporary ASP.NET Files`, EDR timeline. Do not delete anything beforehand.
2. **IIS, WAF and proxy logs** for the patterns from the research (WinSxS/aspnet_webadmin, `/(X(`,
   `/.../`, `%E2%80%A8` / `%E2%80%9C` / `%E2%80%9D`, user agents `NemesIIS-*`, 404 on `WEB~1.CON`
   followed by 206). A hit is an attempt; success shows in what happens afterwards.
3. **Process trees** around the hits: child processes of `w3wp.exe`, downloads, outgoing connections.
4. **Persistence**: webshells (`_vti_<6hex>.aspx` and others), `preStartInitList.web`, new `App_Web_*.dll`,
   scheduled tasks, Run keys, new local administrators (`nmsadm`), IIS modules.
5. **Secrets**: was `machineKey` searched for? Did the app pool run as LocalSystem (Exchange)? If so:
   are there signs of LSASS read-outs or of the EDR being disabled?
6. **Connected systems**: AD, SQL and cloud accounts the server could reach. If the server was not in a
   DMZ, **assume lateral movement** and include the domain controllers.
7. **Decide**: clean → recovery per chapter 6 and on to 7. Indications → incident, consider an IR party,
   notify (chapter 8).

---

## 6. Recovery

For every server with status 5 or 6, even if nothing was found:

- **Regenerate machineKeys** (on all servers of a web farm at the same time). Consequence: users
  have to log in again.
- **Reset passwords** of app pool and service accounts, connection strings, API and cloud keys
  that the server could read.
- **Remove persistence.** In case of manual activity, ransomware preparation or a disabled EDR:
  **rebuild**, do not clean.
- **Look again after the patch**: Sorry ransomware came back at Unit 42 as soon as a flaw was open again.

For all IIS servers, including the clean ones:
- Remove the AV exclusion for `Temporary ASP.NET Files` (Microsoft advice).
- Turn on IIS Enhanced Logging with the `Range` field (needed to see iis2bleed).
- Keep IIS logs centrally and long enough.

---

## 7. The tools

### 7.1 Check script per server: `Test-IISVulnerability.ps1`

- Runs through the RMM on **all** Windows servers, not only known web servers. The script only
  **reads**; it changes nothing and returns no secrets (machineKey: only "explicitly set:
  yes/no" and the path).
- It answers questions A, C and D, with a preliminary status per server.
- It writes one CSV line per server to a central share or to the RMM output.
- The KB numbers and build thresholds are at the top of the script and can be adjusted. Verify them
  against Microsoft before you report on them: as soon as a newer cumulative update appears, the old KB
  is no longer listed separately. That is why the script also looks at the build numbers.

### 7.2 Merge script: `Merge-IISOverview.ps1`

- Reads all CSVs, adds the **internet exposure list** (question B) and calculates the final status per
  server and per customer.
- Delivers the overview for incident control: the worst status per customer, numbers per status and the
  list "what has to happen today".

### 7.3 Internet exposure (question B)

Per customer one list `Customer;Server;Public;ReachableUntil` (CSV). Sources: firewall NAT/port forwards,
reverse proxy, DNS records, and an external scan of the public IPs. The scan only establishes **that**
IIS/ASP.NET or HTTP/2 is running (headers, TLS/ALPN), never with exploit code or PoCs: those are an
attack themselves.

### 7.4 Defender, where present

The KQL query (V3.3) remains usable as an extra source for questions C and D. With multi-tenant Defender
the technical lead can run it centrally across several customers.

---

## 8. Notification and customer communication

- **Evidence report per customer** (the customer already asked for this in M2612 12814): servers and patch
  status per CVE, reboot time, result of the investigation, recovery carried out, open items. The merge
  script provides the basis.
- **Notification duties lie with the customer**, but we must inform them in time:
  - Cyberbeveiligingswet (Cbw, the Dutch NIS2) for essential and important entities: early
    warning within 24 hours of becoming aware of a significant incident.
  - GDPR (AVG): data breach within 72 hours to the Autoriteit Persoonsgegevens (the Dutch Data Protection Authority) if personal data may be affected.
  - Healthcare customers: Z-CERT advises contacting them directly if a breach is suspected.
  - Have the correct deadlines and our role as an MSP (which may itself also fall under the Cbw)
    confirmed by your lawyer or compliance officer.
- One standard message to all customers on day 0, then status updates per customer.

---

## 9. Planning

| Phase | When | What | Done when |
|---|---|---|---|
| **0. Set up** | Day 0 | Control, roles, central share, test the script on 2–3 servers, standard message | Script works, overview is ready |
| **1. Inventory** | Day 0–1 | Script through the RMM on all servers; exposure lists per customer | ≥ 95% of the servers have a result; the rest is called "unknown" and has an owner |
| **2. Close up** | Day 1 | Clear status 2, 3 and 4: patch, reboot, isolate 2012 | No server left in 2, 3 or 4 |
| **3. Investigate** | Day 1–5 | Status 5 and 6 per chapter 5, highest risk first (Exchange, internet, no DMZ) | Every server assessed |
| **4. Recover** | Day 2–10 | Chapter 6 | Keys and passwords replaced, persistence gone or rebuilt |
| **5. Close out** | Day 10+ | Evidence report per customer, evaluation: what went wrong in speed and overview | All servers on 7 |

---

## 10. Blind spots (track explicitly)

- Servers **outside the RMM** or powered off, and customer environments where we only have partial management.
- Customers **without EDR**: only script and logs, less certainty. State this in the report.
- **No IIS logs** (turned off or cleaned up): question D can then only be half answered.
- **Appliances and vendor software** with built-in IIS, and servers that the vendor manages itself.
- **Windows Server 2012/2012 R2**: cannot be patched.
- **Azure App Service (Windows)**: Microsoft patches the platform, but self-configured machineKeys and
  secrets remain our responsibility.
- **iis2bleed without IIS**: other services that use HTTP.sys with HTTP/2. The script reports the
  HTTP/2/3 settings on every server.
