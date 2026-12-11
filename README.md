# IIS2heal

PowerShell scripts that check and fix the three December 2026 IIS vulnerabilities on Windows Server, then rotate ASP.NET machine keys where that's needed. Run the wrapper once and it does the next step that's due. Run it again after each restart until it reports `COMPLETE`.

| Name | CVE | What it is | What fixes it |
|---|---|---|---|
| NemesIIS | [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | ASP.NET / .NET Framework remote code execution through IIS (CVSS 9.8). Exploited in the wild. | December 8, 2026 .NET Framework update (on Server 2016, the December OS cumulative update) |
| IIS2Bleed | [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) | HTTP.sys out-of-bounds read over HTTP/2 and HTTP/3 range requests. Can leak `web.config`, including its `machineKey`. | December 8, 2026 Windows cumulative update (or the December 10 update below). The .NET update does **not** fix it. |
| IIS access bypass | [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | IIS path-equivalence flaw (CVSS 8.1). Lets an unauthenticated attacker get past access rules in apps that use ASP.NET Forms authentication with `<authorization>` rules in `web.config`. Exploited in the wild; on the CISA KEV list. Affects Server 2016 too. | December 10, 2026 out-of-band Windows cumulative update. It includes the December 8 update, so it fixes IIS2Bleed as well. |

## Quick start

Open PowerShell **as administrator** on the server and run one of these:

```powershell
# Short link (works from inside the US only)
irm a.xon.ac/iis2heal | iex

# Full address (works from anywhere)
irm https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main/Secure-IISServer.ps1 | iex
```

It asks up to three questions, so you don't need to set any variables:

1. **At the start:** whether to restart the server automatically if an update needs it. Users who are signed in get a 5-minute warning.
2. **At the start, where IIS is installed:** whether to check the server for signs of compromise once all fixes are in effect (`[Y/n]`; read-only). Answer both, then walk away while it installs.
3. **At the end:** once all fixes are in effect, it shows what it found in `web.config` and recommends whether to rotate the machine keys. Then it asks `[y/N]` before changing anything.

Each step prints a timestamped status line, and its output shows as it runs. Installing a cumulative update can take 30 to 60 minutes.

## The scripts

The wrapper downloads the other scripts from this repository each time it runs. Each one also works on its own.

| Script | Short link | What it does | Changes the server? |
|---|---|---|---|
| [`Secure-IISServer.ps1`](Secure-IISServer.ps1) | `a.xon.ac/iis2heal` | Wrapper: runs the steps below in order | Through the scripts below |
| [`Verify-CVE-2026-142748.ps1`](Verify-CVE-2026-142748.ps1) | `a.xon.ac/check2026142748` | NemesIIS check: compares .NET Framework file versions on disk with the fixed builds | No |
| [`Remediate-CVE-2026-142748.ps1`](Remediate-CVE-2026-142748.ps1) | `a.xon.ac/fix2026142748` | NemesIIS fix: downloads the right .NET MSUs from the Microsoft Update Catalog, checks their SHA-1 and installs them | Yes |
| [`Verify-CVE-2026-145705.ps1`](Verify-CVE-2026-145705.ps1) | `a.xon.ac/check2026145705` | IIS2Bleed check: compares the OS build with the fixed build. Also reports whether IIS is installed, the HTTP/2 and HTTP/3 settings, and any explicit `machineKey` (values are never printed). | No |
| [`Remediate-CVE-2026-145705.ps1`](Remediate-CVE-2026-145705.ps1) | `a.xon.ac/fix2026145705` | IIS2Bleed fix: downloads the December cumulative update from the Microsoft Update Catalog, checks its SHA-1 and installs it | Yes |
| [`Verify-CVE-2026-105519.ps1`](Verify-CVE-2026-105519.ps1) | `a.xon.ac/check2026105519` | CVE-2026-105519 check: compares the OS build with the fixed build. Also lists the `web.config` files that turn on Forms authentication or set access rules (paths only). | No |
| [`Remediate-CVE-2026-105519.ps1`](Remediate-CVE-2026-105519.ps1) | `a.xon.ac/fix2026105519` | CVE-2026-105519 fix: downloads the December 10 out-of-band cumulative update from the Microsoft Update Catalog, checks its SHA-1 and installs it (on Server 2016, the December servicing stack first if it's missing) | Yes |
| [`Rotate-IISMachineKey.ps1`](Rotate-IISMachineKey.ps1) | `a.xon.ac/iiskeyrotate` | Reports machine keys and connection-string passwords. Rotates the keys only after you confirm. | Only if you confirm |
| [`Find-IISCompromise.ps1`](Find-IISCompromise.ps1) | `a.xon.ac/iishunt` | Looks for signs that any of the three flaws was used against the server. The wrapper runs it if you say yes (or `Hunt` = `true`); see [Checking for compromise](#checking-for-compromise). | No |

To run one script on its own, swap in its file name:

```powershell
irm https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main/Verify-CVE-2026-145705.ps1 | iex
```

### Fixed builds

| Windows Server | NemesIIS (.NET) | IIS2Bleed (OS build) | CVE-2026-105519 (OS build) |
|---|---|---|---|
| 2016 | KB5134786 (OS cumulative update, 14393.9782) + KB5137295 (.NET 4.8) | Not affected | 14393.9784, KB5143581 |
| 2019 | KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2) | 17763.9623, KB5134640 | 17763.9625, KB5143582 |
| 2022 | KB5137284 (.NET 4.8.1) or KB5137287 (.NET 4.8) | 20348.6016, KB5133464 | 20348.6019, KB5143584 |
| 2025 | KB5137282 (.NET 4.8.1) | 26100.34029, KB5134635 (hotpatch: KB5134633, KB5143439 or KB5143588) | 26100.34034, KB5143580 (hotpatch: KB5143588) |
| 23H2 | Not covered (no December update) | Not affected | No update (out of support) |
| 2012 / 2012 R2 | No update (out of support since October 13, 2026; the NemesIIS researchers report it is vulnerable) | Not listed | No update (out of support) |

A later cumulative update also passes, because it carries the fix. The IIS2Bleed check and fix also accept the December 10 out-of-band update by KB, so a server with that update waiting for a reboot reports "reboot pending" instead of getting the older December 8 update installed on top. On hotpatched Server 2025, hotpatch builds (26100.33917 to 33922) are numbered below the regular December update and a later hotpatch can replace an earlier one in the installed-updates list, so those hosts are judged by which hotpatch is listed, not by build number. Because Windows cumulative updates include every earlier fix, a server that passes the CVE-2026-105519 check also has the earlier IIS and HTTP.sys fixes, such as CVE-2026-119961 (IIS, November 2026) and CVE-2026-47291 (HTTP.sys, June 2026).

## Results

The wrapper ends with one line, for example `RESULT: COMPLETE | Host: WEB01 | NemesIIS: PATCHED | IIS2Bleed: PATCHED | CVE-2026-105519: PATCHED | hunt: CLEAN | keys: not rotated | ...`

| Result | Exit code | Next step |
|---|---|---|
| `COMPLETE` | 0 | Nothing. All fixes are in effect, and the keys were rotated or don't need to be. |
| `RESTART_SCHEDULED` | 0 | An update is installed and the restart is scheduled (`RebootAfter` was `true`). Run it again after the restart. |
| `FAILED` | 1 | An install or the rotation failed. Read the step output above the result. |
| `WAITING_FOR_REBOOT` | 2 | An update is installed and needs a restart that nobody scheduled. Restart, then run it again. |
| `OUT_OF_SCOPE` | 3 | Not Windows Server 2016-2025. On Server 2012 / 2012 R2 the line says that no fix exists: keep IIS off the internet, remove ASP.NET if nothing uses it, and upgrade or retire the server. |
| `ERROR` | 4 | A script couldn't be downloaded or run. |
| `NEEDS_REVIEW` | 5 | A check needs a person, for example an update listed as installed while the files are still old. |
| `KEYS_TO_REVIEW` | 6 | Datto only: all fixes are in effect, but `web.config` holds a `machineKey` or passwords. |
| `ALREADY_RUNNING` | 7 | Another run is still going on the same server, so this one did nothing. Check that run's result. |
| `COMPROMISE_SUSPECTED` | 8 | All fixes are in effect, but the compromise check found a published indicator. The keys aren't rotated. Isolate the server and investigate (see [What this doesn't do](#what-this-doesnt-do)). If the only finding is a scanner's test request that got through, the line says so: check EDR process history for that time before deciding to isolate. |

Only one run at a time works on a server: a second one stops straight away with `ALREADY_RUNNING`, because two runs would share the download folder and break each other.

## Running from Datto RMM

The quickest way is to import the ready-made component: download [`datto/IIS2Heal.cpt`](datto/IIS2Heal.cpt), then in Datto RMM go to **Automation > Components > Import**. It's a PowerShell component with the wrapper pasted in, a 120-minute timeout, the variables below and their descriptions. Check the variables before you run it.

To build it yourself instead, create a PowerShell component, paste in the contents of `Secure-IISServer.ps1`, and set the timeout to at least **120 minutes**, because one run can install the .NET and Windows updates. Paste the script rather than running it with `irm | iex`, so Datto gets the exit code. A component has no one to answer the questions, so it uses these variables instead. In a console you can set them first (for example `$env:RebootAfter = 'true'`) to skip a question.

| Variable | Values | Default |
|---|---|---|
| `RebootAfter` | `true` / `false` | Don't restart. Restart with a 5-minute warning when `true`. |
| `Apply` | `true` / `false` | Report only. `true` rotates the keys without asking. |
| `KeyMode` | `Remove` / `Replace` | `Remove` |
| `Force` | `true` | Rotate again, or rotate on Server 2016/23H2 |
| `Hunt` | `true` / `false` | Don't run it. `true` runs the compromise check once all fixes are in effect. It reads every IIS log since December 8, so it adds a few minutes, more on busy servers. |
| `ResultUDF` | `1`-`30` | Writes the result line to that Datto UDF |

The `.cpt` holds its own copy of the wrapper, so it's exported again whenever `Secure-IISServer.ps1` changes. If you imported an older copy, import the new one or paste the new script into your component.

**A Failure in Datto doesn't always mean something broke.** Datto marks every non-zero exit code as Failure, so read the `RESULT` line at the end of StdOut, or the UDF:

- `WAITING_FOR_REBOOT` shows as Failure on purpose: the update is installed, and someone needs to restart the server. Run the job with `RebootAfter` = `true` and you get `RESTART_SCHEDULED` instead, which shows as Success.
- `KEYS_TO_REVIEW` and `ALREADY_RUNNING` also need a person, not a fix.
- `COMPROMISE_SUSPECTED` needs a person urgently.

With `ResultUDF` set, the UDF starts with the result word, so a device filter on that UDF (for example, starts with `WAITING_FOR_REBOOT`) lists the servers still waiting for a restart.

Run the job again after each restart. To check servers without changing anything, run `Verify-CVE-2026-105519.ps1` with `ResultUDF` set: the UDF then shows the patch status, whether IIS is installed, and how many `web.config` files use Forms authentication or access rules.

## Machine key rotation

IIS2Bleed's published attack reads `web.config`, and patching doesn't invalidate a key that has already leaked. Rotation is recommended when:

- the server faced the internet while it was unpatched **and** `web.config` holds a `machineKey` or passwords, or
- attacker code ran on the server (for example, an EDR caught a NemesIIS command run by `w3wp.exe`). Code running as the app pool can read its own auto-generated keys, so rotate everything.

When you confirm, `Rotate-IISMachineKey.ps1` does the following:

1. Refuses unless the IIS2Bleed fix is in effect and no restart is pending.
2. Backs up each file it changes to `%windir%\Temp\IISKeyRotate\<date-time>`, readable only by Administrators and SYSTEM.
3. For keys written into `web.config`:
   - `KeyMode = Remove` (the default) sets them to `AutoGenerate,IsolateApps`.
   - `KeyMode = Replace` writes new random keys.
4. Stops IIS, deletes every app pool's auto-generated keys, and starts IIS again. IIS is down for a few seconds.
5. Records the rotation under `HKLM\SOFTWARE\Axon\IISKeyRotate`.

Side effects: everyone signed in to the sites is signed out, and data an app encrypted with the old key may become unreadable. Check with the app vendor first.

It never prints key values. It doesn't change connection-string passwords, which you need to change in the database and in `web.config` together. It refuses to run on SharePoint, which has its own procedure. Web farms need the same key on every server, so set those keys by hand.

## Checking for compromise

`Find-IISCompromise.ps1` looks for signs that NemesIIS, IIS2Bleed or CVE-2026-105519 was used against the server, and for what attackers did afterwards. It changes nothing. Run it on every IIS server that faced the internet before it was patched. The wrapper offers to run it once all fixes are in effect, or you can run it on its own:

```powershell
# Short link (works from inside the US only)
irm a.xon.ac/iishunt | iex

# Full address (works from anywhere)
irm https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main/Find-IISCompromise.ps1 | iex
```

It checks:

- **IIS and HTTPERR logs.** NemesIIS exploit requests and web-shell requests; the IIS2Bleed sequence (a 404 on an 8.3 short name such as `WEB~1.CON`, then a 206 with Win32 status 998 from the same client); and, for CVE-2026-105519, a client refused on a Forms-protected page that then gets a 200 on another spelling of it. An exploit request that got a 2xx back is `HIGH`. One that got an error or a redirect is `HIGH` only if its code could do harm and the reply took 50 ms or more, long enough for the server to compile it; the rest are grouped into one `REVIEW` finding. Fields are read from each log's `#Fields` line, so custom layouts work.
- **Processes started by `w3wp.exe`**, machine-key searches and command lines naming published attacker infrastructure (needs process auditing, event 4688, or Sysmon).
- **Exposure:** apps that use Forms authentication with access rules, and `web.config` files whose keys IIS2Bleed could have read.
- **ASP.NET events:** compile errors from exploit payloads (1309) and ViewState verification failures (1316), which follow a key theft.
- **Files, persistence and Defender:** known dropped files and output markers, web shells and new files in web roots, SHA-256 matches, scheduled tasks, Run keys, IIS native modules, new services and accounts, Defender exclusions and detections, and live connections.

Findings are `HIGH` (a published indicator: treat the server as compromised), `REVIEW` (needs a person) or `INFO`. It ends with `RESULT: HIGH`, `RESULT: REVIEW` or `RESULT: CLEAN`, and saves the full report as text and CSV in `C:\ProgramData\Axon\IISHunt`. Under the wrapper, a `HIGH` finding ends the run with `COMPROMISE_SUSPECTED` and `REVIEW` items are noted in the result line. On its own from Datto RMM, paste it into a PowerShell component: it exits with 1 when there's a `HIGH` finding, so the job shows as Failure, and `ResultUDF` writes the result to a UDF. `SinceDate` (default `2026-12-08`) sets how far back it looks, and `KnownRemoteAccess` (for example your ScreenConnect instance name) stops your own remote-access tool being flagged when it was installed after that date.

No indicators have been published for CVE-2026-105519 and no attacks using IIS2Bleed have been reported, so the log checks for those two follow the attack as the researchers describe it. Treat their findings as leads to check.

## What this doesn't do

Patching closes the hole. It doesn't remove an attacker who already got in. If your EDR saw commands run through IIS on a server, or `Find-IISCompromise.ps1` reports a `HIGH` finding, treat that server as compromised: keep it isolated, restore it from a known-good backup or rebuild it, patch it before it goes back on the network, then rotate keys and credentials. Follow your EDR vendor's guidance before you release it.

## Requirements

- Windows Server 2016, 2019, 2022 or 2025. IIS2Bleed only affects 2019, 2022 and 2025; CVE-2026-105519 affects all four.
- Windows PowerShell 5.1, run as administrator or SYSTEM. 32-bit hosts are handled.
- Outbound HTTPS to `raw.githubusercontent.com`, the Microsoft Update Catalog (`www.catalog.update.microsoft.com`) and its download hosts (`catalog.s.download.windowsupdate.com`, `catalog.sf.dl.delivery.mp.microsoft.com`).
- Free space on the system drive for the Windows cumulative update: 6 GB on 2016 and 2019, 5 GB on 2022, 10 GB on 2025. Each script checks the space and stops if there isn't enough.

## Security

These scripts run as administrator or SYSTEM, and the wrapper downloads the other scripts from the `main` branch each time it runs. Anyone who can change this repository can run code on every server that runs it. Read the scripts before you run them, and keep write access to the repository and the short links limited.

## License

[MIT](LICENSE). Provided as is, without warranty. Test before running on production servers. Not affiliated with or endorsed by Microsoft.

---

*Designed by Humans, Optimized by AI*
