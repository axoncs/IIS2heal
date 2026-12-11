<#
.SYNOPSIS
    Read-only hunt for exploitation of the three December 2026 IIS flaws, and for what attackers did afterwards.

.DESCRIPTION
    Covers:
      NemesIIS        CVE-2026-142748  ASP.NET (.NET Framework) pre-authentication code execution
      IIS2Bleed       CVE-2026-145705  HTTP.sys HTTP/2 and HTTP/3 range over-read (can leak web.config and its machineKey)
      Access bypass   CVE-2026-105519  IIS path equivalence that walks past ASP.NET Forms access rules

    Nothing is changed, deleted or quarantined. Checks:
      1.  Patch state for each of the three, and pending reboot
      2.  ASP.NET and related IIS features
      3.  Exposure: Forms authentication with access rules (CVE-2026-105519); HTTP/2 or HTTP/3 with an explicit
          machineKey in a web.config that has an 8.3 short name (IIS2Bleed); machineKey locations and last-write
          times (key values are never printed)
      4.  IIS W3C logs, one pass per file, fields taken from the file's own #Fields line:
            NemesIIS exploit requests, follow-up / web shell / output read-back requests, over-long paths
            IIS2Bleed: an 8.3 short-name 404 followed by a 206 with Win32 status 998 from the same client;
                       multi-range Range headers (only if the Range header is logged)
            CVE-2026-105519: odd path spellings that returned 200; a client denied on a protected path and then
                       let in on another spelling of it; unauthenticated 200s on Forms-protected pages
      5.  HTTPERR logs
      6.  Processes started by w3wp.exe (Security 4688, Sysmon 1, running now); machine-key discovery and command
          lines naming published infrastructure
      7.  Temporary ASP.NET Files; ASP.NET events 1309 (errors) and 1316 (ViewState verification failures, a sign
          of forged ViewState after a key theft)
      8.  Crashes: bugcheck 0x3B / 0x12E (the IIS2Bleed crash) and unexpected restarts
      9.  Known dropped files, command-output files and NemesIIS output markers
      10. Web roots: web shells, new or changed files, rogue handler mappings
      11. SHA-256 match against published hashes
      12. Persistence: scheduled tasks, Run keys, Startup, IIS native modules, new services, new local accounts,
          side-loaded notepad++.exe
      13. Microsoft Defender: exclusions, protection changes, detections
      14. Live connections and DNS cache against published infrastructure

    Severity:
      HIGH   = matches a published indicator, or a log pattern the researchers give as the exploit's signature;
               treat as compromise until proven otherwise
      REVIEW = could be legitimate; a person needs to look
      INFO   = context

    CVE-2026-105519 has no published request format or IOCs yet (December 11, 2026). Its log checks follow the
    behaviour the researchers describe, so a hit there is a lead to check, not proof.

    Exit code (when run as a file, as a Datto RMM component is): 1 if any HIGH finding, otherwise 0, so Datto
    shows a run with HIGH findings as Failure.

    Sources for indicators (December 2026): Huntress, Field Effect, Sophos, Elastic Security Labs, the iis2bleed
    researchers (HWG Sababa, Equixly), Equixly and ThreatDefence on CVE-2026-105519; the first version also drew
    on LevelBlue SpiderLabs and Cisco Talos.

.NOTES
    Author: Axon Consulting Services
    Version 2.4, 2026-12-11. 2.4: an exploit request that got an error or a redirect (not 400, 403 or 404) is HIGH
    only when its code could do harm and the reply took 50 ms or more, long enough to compile it; a 2xx is HIGH as
    before. The rest are one REVIEW finding (an app server had 52 HIGH findings for requests that all hit its error page).
    2.3: test-only verdict wording (below); Server 2012 / 2012 R2 report that no fix exists
    and which checks can't run there; process events without a parent process are counted, not silently skipped.
    2.2: prints its version in the output and report. A changed web-root file under
    Windows counts as written by Windows Update when it is owned by TrustedInstaller, is a Microsoft-signed DLL,
    or was written in the same second as one of those (RD Web Access files are not always owned by TrustedInstaller).
    2.3: when every HIGH finding is an exploit request whose code only tested the server (set a header or echoed a
    marker), the verdict says to check EDR before isolating; it stays HIGH with exit code 1.
    2.1: fewer false positives (from a first run on a Server 2016 RD Web server): files
    Windows Update wrote (owned by TrustedInstaller) and Microsoft-signed IIS modules aren't flagged for having
    changed; each file is listed once; VB compile errors are matched case-sensitively (hex event IDs matched
    before); a Run value is flagged for what it runs, not for living in ProgramData; exploit requests aren't
    counted again as long or odd paths; a HIGH exploit finding says what the payload did; remote-access services
    show their relay and company; KnownRemoteAccess skips your own; PendingFileRename alone and HTTP.sys rejects
    are INFO.
    2.0: renamed from Check-NemesIIS.ps1; adds IIS2Bleed and CVE-2026-105519, more
    published indicators, per-CVE patch state, Defender detections, ViewState failures and crash checks; reads IIS
    logs by their #Fields line, so custom field orders and IPv6 clients work; lists the earliest exploit request.
    Runs on Windows PowerShell 5.1 as Administrator / SYSTEM. Read-only.
    Run it:  irm a.xon.ac/iishunt | iex   (short link; works from inside the US only)
             irm https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main/Find-IISCompromise.ps1 | iex
    Secure-IISServer.ps1 1.7 and later can run it for you once all fixes are in effect (Hunt = true).
    Optional environment variables (Datto RMM component variables work the same way):
      SinceDate   - start of the hunt window, yyyy-MM-dd (default 2026-12-08)
      ReportDir   - where the text/CSV report is written (default C:\ProgramData\Axon\IISHunt)
      ResultUDF   - Datto RMM UDF number (1-30) to receive a one-line summary (optional; UdfSlot also works)
      KnownRemoteAccess - comma-separated names of your own remote-access tools as they appear in the service
                    command line, for example your ScreenConnect instance (instance-abc123). Matching services
                    installed since the cutoff are INFO instead of REVIEW.
#>

#region --- Setup ----------------------------------------------------------------
# Datto RMM and some other tools launch 32-bit PowerShell; System32\inetsrv and LogFiles are redirected there.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
    $ps64 = Join-Path $env:windir 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
        exit $LASTEXITCODE
    }
}

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$ScriptVersion         = '2.4'

$SinceText = if ($env:SinceDate) { $env:SinceDate } else { '2026-12-08' }
$Since     = [datetime]::ParseExact($SinceText, 'yyyy-MM-dd', $null)
$ReportDir = if ($env:ReportDir) { $env:ReportDir } else { Join-Path $env:ProgramData 'Axon\IISHunt' }
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
$ReportTxt = Join-Path $ReportDir "IISHunt-$env:COMPUTERNAME-$Stamp.txt"
$ReportCsv = Join-Path $ReportDir "IISHunt-$env:COMPUTERNAME-$Stamp.csv"
$Inv       = [Globalization.CultureInfo]::InvariantCulture
$MaxPerCheck = 50   # the text report lists at most this many findings per check; the CSV has them all

$Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([ValidateSet('HIGH','REVIEW','INFO')][string]$Severity, [string]$Check, [string]$Detail)
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Detail = $Detail })
}
function Write-Section([string]$Name) { Write-Output ''; Write-Output "=== $Name ===" }
function Get-Short([string]$s, [int]$n = 300) { if (-not $s) { return '' }; $s.Substring(0, [Math]::Min($n, $s.Length)) }
function Test-MicrosoftSigned([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    return ($sig.Status -eq 'Valid' -and [string]$sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
}
function Get-CommandPath([string]$Cmd) {
    # The program a Run value or service command line starts
    $c = [Environment]::ExpandEnvironmentVariables($Cmd)
    if ($c -match '^\s*"([^"]+)"') { return $Matches[1] }
    if ($c -match '^\s*(.+?\.(exe|com|cmd|bat|ps1|vbs|js|dll))(\s|$)') { return $Matches[1] }
    return ''
}
$TrustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function Test-WindowsServiced([string]$Path) {
    # Windows Update writes OS files as TrustedInstaller; a file an attacker drops belongs to the app pool or SYSTEM
    try { return ((Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $TrustedInstallerSid) } catch { return $false }
}
function Get-PayloadKind([string]$Line) {
    # What a NemesIIS request's VB code does, read from the logged request
    if ($Line -match 'WScript\.Shell|CreateObject|Process\.Start|ProcessStartInfo|\.Exec\(|cmd\.exe|powershell') { return 'runs commands' }
    if ($Line -match 'machineKey|MachineKeySection|validationKey|decryptionKey|AutoGenKey') { return 'reads machine keys' }
    if ($Line -match 'FileStream|WriteAll(Text|Bytes)|StreamWriter|SaveAs\(|CreateTextFile|IO\.File\.|File\.(Write|Create|Copy|Move|AppendAll)') { return 'writes a file' }
    # Response.WriteFile of the temp files o / e: reading back output of commands run earlier
    if ($Line -match 'WriteFile\(') { return 'reads back command output' }
    # Scanners prove the bug by setting a header or echoing a marker (and sometimes the host name) into the response
    if ($Line -match 'X-Marker|X-VulTriggered|X-NemesIIS|NEMESIIS-R|AppendHeader|\.Write\(|Headers\(') { return 'test only' }
    return 'unknown'
}
$KnownRemote = @(([string]$env:KnownRemoteAccess -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$SysRoot = $env:SystemRoot
$SysDrv  = $env:SystemDrive

# Published indicators -------------------------------------------------------------
$KnownHashes = @{
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsvc.exe / netsrv.exe'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'config.json / tesst.json'
    'cbb8f8a2d15268bd0cea5221e2c11994082ea1d2af7845b4dd58c51728bd6e7b' = 'nx.aspx web shell'
    '209bd3b57a87aa2adcfb17ad2d618c570b4a338c7b1b60176f1bd262425920c5' = 'nx.php web shell'
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'batch script "f"'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'NukeRAT (Aliyun-hosted)'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = '"x" loader script'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'ASPX web shell'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'GodPotato-NET4.exe'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'Rust miner dropper'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'svchost.exe malware'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe (TDGate)'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'WINMM.dll (side-load)'
    '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8' = 'zoom.exe used for side-loading'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp'
    '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0' = 'default_jsbg.ashx web shell'
}

$IocIPs = @(
    '129.226.91.205','38.102.85.181','45.39.198.18','104.243.43.115','149.104.111.71','149.56.17.168',
    '132.243.175.158','134.255.225.217','38.242.137.130','180.71.194.241','59.96.60.100','179.43.175.22',
    '45.248.9.172','45.86.68.64','23.166.88.6','38.114.120.119'
)
$IocDomains = @(
    'kaquanhao.oss-cn-hongkong.aliyuncs.com','c05.45-39-198-18.sslip.io','td-pool-01.f1push-eino.workers.dev',
    'un.info.np','moneroocean.stream','179.43.175.22.nip.io','filebin.net','888317.xyz'
)
# Infrastructure in command lines: the IPs and domains above, plus 180.71.194.241 written as a decimal number
$IocCmdRegex = '(' + ((@($IocIPs + $IocDomains) | ForEach-Object { [regex]::Escape($_) }) -join '|') + '|\b3024601841\b)'

# IIS log patterns (IIS writes spaces as '+' and may write Unicode quotes as-is or as '?')
# NemesIIS: VB compiler-directive breakout, legacy "..." traversal to the WinSxS aspnet_webadmin carrier page,
# cookieless token, curly quotes / line separators, the /:",1) path start, and the NEMESIIS marker.
$ExploitRegex  = '\(X\(A\)\)|WinSxS|aspnet_webadmin|Shared\+Sub\+New|Sub\+R\(__ctrl\)|#Const\+P=1|#If\+P=0|#EndIf|HttpContext\.Current\.Response|NEMESIIS|/\.\.\./\.\.\./|%E2%80%9[CD]|%E2%80%A[89]|[\u201C\u201D\u2028\u2029]|^/:[^/]{0,3},1\)'
$FollowUpRegex = 'o_[a-z0-9]{6}\.txt|/w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|/nx\.(aspx|php)|zz_probe\.txt|/(aspnet_client|system_web)/.+\.aspx|default_jsbg\.ashx|/(nmx|nem)_[0-9a-f]{8}\.txt|\.q7x'
# CVE-2026-105519: path spellings that differ from the plain path (cookieless tokens, ';' parameters, backslashes,
# '::$DATA', doubled slashes, a segment ending in '.' or a space) and 8.3 short names
$OddPathRegex  = '\([a-z]\(|;|\\|%5c|::\$|//|[.+]/|[.+]$|~\d'
$ShortNameRegex = '~\d'
# .axd is left out: ASP.NET serves WebResource.axd and ScriptResource.axd to signed-out users by design
$ManagedExtRegex = '\.(aspx|ashx|asmx|svc|cshtml|vbhtml|xamlx|rem|soap)$'

$rxExploit  = New-Object regex ($ExploitRegex,  'IgnoreCase')
$rxFollow   = New-Object regex ($FollowUpRegex, 'IgnoreCase')
$rxOdd      = New-Object regex ($OddPathRegex,  'IgnoreCase')
$rxShort    = New-Object regex ($ShortNameRegex)
$rxManaged  = New-Object regex ($ManagedExtRegex, 'IgnoreCase')
$rxNemUA    = New-Object regex ('nemesiis', 'IgnoreCase')
$rxRange    = New-Object regex ('bytes=(\d+)-(?:,|%2C)\s*(\d+)-', 'IgnoreCase')
$rxCookieless = New-Object regex ('\([a-z]\([^()]*\)\)/?', 'IgnoreCase')
$rxSemi     = New-Object regex (';[^/]*')
$rxTrail    = New-Object regex ('(?<=[^/])[.+ ]+(?=/|$)')
$rxSlashes  = New-Object regex ('/{2,}')

# The same page, spelled the way ASP.NET's URL authorization should have read it
function ConvertTo-NormalPath([string]$s) {
    if (-not $s) { return '' }
    $n = $s.ToLowerInvariant().Replace('\', '/').Replace('%5c', '/').Replace('::$data', '')
    $n = $rxCookieless.Replace($n, '')
    $n = $rxSemi.Replace($n, '')
    $n = $rxTrail.Replace($n, '')
    $n = $rxSlashes.Replace($n, '/')
    if (-not $n.StartsWith('/')) { $n = '/' + $n }
    return $n
}
function Test-UnderPrefix([string]$Path, $Prefixes) {
    foreach ($p in $Prefixes) {
        if ($Path -eq $p -or $Path.StartsWith($p.TrimEnd('/') + '/')) { return $true }
    }
    return $false
}
#endregion

Write-Output "IIS compromise hunt $ScriptVersion (NemesIIS, IIS2Bleed, CVE-2026-105519) on $env:COMPUTERNAME  |  window: $($Since.ToString('yyyy-MM-dd')) to now  |  run: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add-Finding INFO 'Run as' "$([Security.Principal.WindowsIdentity]::GetCurrent().Name); elevated = $IsAdmin"
if (-not $IsAdmin) {
    Add-Finding REVIEW 'Not elevated' 'The script is not running as Administrator/SYSTEM. The Security log (process and account events), Defender exclusions and other users'' temp folders could not be read, so those checks are incomplete. Re-run elevated or through Datto RMM.'
}

#region 1. Patch / reboot state -------------------------------------------------
Write-Section '1. Patch and reboot state'
$os       = Get-CimInstance Win32_OperatingSystem
$lastBoot = $os.LastBootUpTime
$cv       = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build    = [int]$cv.CurrentBuildNumber
$ubr      = [int]$cv.UBR
Add-Finding INFO 'OS' "$($os.Caption) build $build.$ubr; last boot $lastBoot"

$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
if ($ndp) { Add-Finding INFO '.NET Framework' ".NET 4.x Release=$($ndp.Release) Version=$($ndp.Version)" }

$hotfixIds = @(Get-CimInstance Win32_QuickFixEngineering | ForEach-Object { $_.HotFixID })
function Test-KBListed([string]$KB) { $hotfixIds -contains $KB }

# Same fixed builds and KBs as the Verify-CVE-* scripts in this repository
$bleedFix  = @{ 17763 = 9623; 20348 = 6016; 26100 = 34029 }
$bleedHot  = @('KB5134633', 'KB5143439', 'KB5143588')        # Server 2025 hotpatches; builds below 34029
$bypassFix = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
$bypassHot = @('KB5143588')
$netKBs    = @{ 14393 = @('KB5137295'); 17763 = @('KB5137289', 'KB5137290'); 20348 = @('KB5137284', 'KB5137287'); 26100 = @('KB5137282') }

$state = @{}
$is2012 = ($build -eq 9200 -or $build -eq 9600) -and [string]$cv.InstallationType -like 'Server*'   # Windows 8 / 8.1 share these builds
# NemesIIS (.NET). On Server 2016 the OS cumulative update carries the .NET 3.5 / 4.6.2-4.7.2 part.
if ($netKBs.ContainsKey($build)) {
    $listed = @($netKBs[$build] | Where-Object { Test-KBListed $_ })
    if ($build -eq 14393) {
        # 2016 needs the cumulative update (14393.9782 or later) and, where .NET 4.8 is installed, KB5137295 too
        $need48 = $ndp -and [int]$ndp.Release -ge 528040
        $state.NemesIIS = if ($ubr -lt 9782) { "NOT PATCHED (14393.$ubr, needs 14393.9782 or later)" }
                          elseif ($need48 -and -not $listed.Count) { 'NOT PATCHED (.NET 4.8 update KB5137295 not listed)' }
                          else { "fix present (14393.$ubr$(if ($listed.Count) { ', ' + ($listed -join ', ') }))" }
    } else {
        $state.NemesIIS = if ($listed.Count) { "fix present ($($listed -join ', '))" } else { 'NOT PATCHED (no December .NET update listed)' }
    }
} elseif ($is2012) { $state.NemesIIS = 'NO FIX (out of support; the researchers report it is vulnerable)' }
else { $state.NemesIIS = 'unknown for this Windows version' }
# IIS2Bleed
if ($build -eq 14393) { $state.IIS2Bleed = 'not affected (Server 2016)' }
elseif ($bleedFix.ContainsKey($build)) {
    $hp = @($bleedHot | Where-Object { $build -eq 26100 -and (Test-KBListed $_) })
    $state.IIS2Bleed = if ($ubr -ge $bleedFix[$build]) { "patched ($build.$ubr)" } elseif ($hp.Count) { "patched (hotpatch $($hp[-1]))" } else { "NOT PATCHED ($build.$ubr, needs $build.$($bleedFix[$build]))" }
} elseif ($is2012) { $state.IIS2Bleed = 'not listed by Microsoft' }
else { $state.IIS2Bleed = 'unknown for this Windows version' }
# CVE-2026-105519
if ($bypassFix.ContainsKey($build)) {
    $hp = @($bypassHot | Where-Object { $build -eq 26100 -and (Test-KBListed $_) })
    $state.Bypass = if ($ubr -ge $bypassFix[$build]) { "patched ($build.$ubr)" } elseif ($hp.Count) { "patched (hotpatch $($hp[-1]))" } else { "NOT PATCHED ($build.$ubr, needs $build.$($bypassFix[$build]))" }
} elseif ($is2012) { $state.Bypass = 'NO FIX (out of support)' }
else { $state.Bypass = 'unknown for this Windows version' }
if ($is2012) {
    Add-Finding REVIEW 'Unsupported Windows' "Windows Server 2012$(if ($build -eq 9600) { ' R2' }) is out of support since its Extended Security Updates ended on 2026-10-13; Microsoft released no fix for it, and the NemesIIS researchers report it is vulnerable. Keep IIS off the internet, remove ASP.NET if nothing uses it, and upgrade or retire the server. Some checks here need PowerShell 5.1 (WMF 5.1; this is $($PSVersionTable.PSVersion)), and its process events don't record the parent process, so use EDR to look for w3wp.exe children."
}

Add-Finding INFO 'Patch: NemesIIS (CVE-2026-142748)' $state.NemesIIS
Add-Finding INFO 'Patch: IIS2Bleed (CVE-2026-145705)' $state.IIS2Bleed
Add-Finding INFO 'Patch: CVE-2026-105519' $state.Bypass
foreach ($k in 'NemesIIS', 'IIS2Bleed', 'Bypass') {
    if ($state[$k] -like 'NOT PATCHED*') { Add-Finding REVIEW 'Not patched' "$k : $($state[$k]). Patch and restart first (irm a.xon.ac/iis2heal | iex); this server is still exposed." }
}
Add-Finding INFO 'Patch detail' 'For the exact per-component check, run the Verify-CVE-* scripts in the IIS2heal repository.'

foreach ($h in (Get-HotFix | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Since.AddDays(-1) } | Sort-Object InstalledOn)) {
    Add-Finding INFO 'Hotfix since cutoff' "$($h.HotFixID) $($h.Description) installed $($h.InstalledOn.ToString('yyyy-MM-dd'))"
}

$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate' }
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations) { $pending += 'PendingFileRename' }
if ($pending -contains 'CBS' -or $pending -contains 'WindowsUpdate') {
    Add-Finding REVIEW 'Pending reboot' "Reboot pending ($($pending -join ', ')). Patches may not be active yet."
} elseif ($pending) {
    Add-Finding INFO 'Pending reboot' 'Only PendingFileRenameOperations is set. Installers leave this behind often; it does not hold back Windows updates.'
}
#endregion

#region 2. ASP.NET presence ------------------------------------------------------
Write-Section '2. ASP.NET in IIS'
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    $feat = Get-WindowsFeature Web-Asp-Net45, Web-Asp-Net, Web-Server, RDS-Gateway, RDS-Web-Access, Web-Mgmt-Console
    foreach ($f in $feat) { Add-Finding INFO 'Windows feature' "$($f.Name) = $($f.InstallState)" }
    $aspnetOn = [bool]($feat | Where-Object { $_.Name -like 'Web-Asp-Net*' -and $_.InstallState -eq 'Installed' })
    if (-not $aspnetOn) { Add-Finding INFO 'ASP.NET' 'ASP.NET (Web-Asp-Net / Web-Asp-Net45) is not installed in IIS. NemesIIS and CVE-2026-105519 need ASP.NET; IIS2Bleed does not.' }
    else { Add-Finding INFO 'ASP.NET' 'ASP.NET is installed in IIS, so the server had the NemesIIS component if unpatched.' }
}
#endregion

#region 3. IIS configuration and exposure ---------------------------------------
Write-Section '3. IIS configuration and exposure'
$appHostPath = Join-Path $SysRoot 'System32\inetsrv\config\applicationHost.config'
$webRoots    = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
$logDirs     = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
[void]$logDirs.Add((Join-Path $SysDrv 'inetpub\logs\LogFiles'))
foreach ($p in @((Join-Path $SysDrv 'inetpub\wwwroot'), (Join-Path $env:ProgramFiles 'Windows Server\Bin\WebApps\Site'))) {
    if (Test-Path $p) { [void]$webRoots.Add($p) }
}
$ah = $null
$siteOfDir    = @{}   # log folder name (W3SVC<id>) -> site name
$apps         = New-Object System.Collections.Generic.List[object]   # site, app path, physical path
if (Test-Path $appHostPath) {
    try {
        [xml]$ah = Get-Content $appHostPath -Raw
        foreach ($vd in $ah.SelectNodes('//virtualDirectory[@physicalPath]')) {
            $pp = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
            if ($pp -and (Test-Path $pp)) { [void]$webRoots.Add($pp) }
        }
        foreach ($lf in $ah.SelectNodes('//logFile[@directory]')) {
            $ld = [Environment]::ExpandEnvironmentVariables($lf.directory)
            if ($ld) { [void]$logDirs.Add($ld) }
        }
        foreach ($s in $ah.SelectNodes('//sites/site')) {
            $siteOfDir["W3SVC$($s.id)"] = [string]$s.name
            foreach ($a in $s.SelectNodes('application')) {
                $root = $a.SelectSingleNode("virtualDirectory[@path='/']")
                if ($root) {
                    $apps.Add([pscustomobject]@{ Site = [string]$s.name; SiteId = [string]$s.id; Path = [string]$a.path
                                                 Phys = [Environment]::ExpandEnvironmentVariables([string]$root.physicalPath) })
                }
            }
        }
    } catch { Add-Finding REVIEW 'applicationHost.config' "Could not parse $appHostPath : $($_.Exception.Message)" }
}
Add-Finding INFO 'Web roots checked' (($webRoots | Sort-Object) -join '; ')

# CVE-2026-105519 exposure: Forms authentication with access rules in configuration. Protected and anonymous
# prefixes per site feed the log checks in section 4.
$protected = @{}   # site id -> list of protected path prefixes (lower case)
$anonymous = @{}   # site id -> list of prefixes that allow anonymous users (login page and friends)
foreach ($a in $apps) {
    $wc = Join-Path $a.Phys 'web.config'
    if (-not (Test-Path $wc)) { continue }
    $x = $null
    # Old web.config files can carry a default namespace, which would hide every element from XPath
    try { [xml]$x = (Get-Content -LiteralPath $wc -Raw) -replace '\sxmlns="[^"]*"', '' } catch { continue }
    if (-not $x) { continue }
    $forms = $x.SelectSingleNode("/configuration/system.web/authentication[@mode='Forms']")
    if (-not $forms) {
        # An application can inherit Forms from its site's root application
        $siteRoot = $apps | Where-Object { $_.SiteId -eq $a.SiteId -and $_.Path -eq '/' } | Select-Object -First 1
        if ($siteRoot -and $a.Path -ne '/') {
            $rw = Join-Path $siteRoot.Phys 'web.config'
            if ((Test-Path $rw) -and ((Get-Content -LiteralPath $rw -Raw) -match 'mode\s*=\s*"Forms"')) { $forms = $true }
        }
    }
    if (-not $forms) { continue }
    $base = $a.Path.TrimEnd('/').ToLowerInvariant()
    $prot = New-Object System.Collections.Generic.List[string]
    $anon = New-Object System.Collections.Generic.List[string]
    if ($x.SelectSingleNode("/configuration/system.web/authorization/deny[@users='?' or @users='*']")) { $prot.Add($base + '/') }
    foreach ($loc in $x.SelectNodes('/configuration/location[@path]')) {
        $lp = ($base + '/' + ([string]$loc.path).Trim('/').Replace('\', '/')).ToLowerInvariant()
        if ($loc.SelectSingleNode("system.web/authorization/deny[@users='?' or @users='*']")) { $prot.Add($lp) }
        elseif ($loc.SelectSingleNode("system.web/authorization/allow[@users='*' or @users='?']")) { $anon.Add($lp) }
    }
    $login = [string]$x.SelectSingleNode('/configuration/system.web/authentication/forms/@loginUrl').Value
    if ($login) { $anon.Add(($base + '/' + $login.TrimStart('~').TrimStart('/')).ToLowerInvariant().Split('?')[0]) }
    if ($prot.Count -eq 0) {
        Add-Finding INFO 'Forms authentication' "$($a.Site)$($a.Path) uses Forms authentication with no access rules in its web.config (rules in a parent folder or in code aren't read here)."
        continue
    }
    if (-not $protected.ContainsKey($a.SiteId)) { $protected[$a.SiteId] = New-Object System.Collections.Generic.List[string]; $anonymous[$a.SiteId] = New-Object System.Collections.Generic.List[string] }
    foreach ($p in $prot) { $protected[$a.SiteId].Add($p) }
    foreach ($p in $anon) { $anonymous[$a.SiteId].Add($p) }
    $sev = if ($state.Bypass -like 'NOT PATCHED*') { 'REVIEW' } else { 'INFO' }
    Add-Finding $sev 'CVE-2026-105519 exposure' "$($a.Site)$($a.Path): Forms authentication with access rules (the setup CVE-2026-105519 can get past). Protected: $($prot -join ', '); anonymous allowed: $($anon -join ', ')"
}

# IIS2Bleed exposure: the published chain reads web.config through its 8.3 short name over HTTP/2 or HTTP/3 and
# needs runAllManagedModulesForAllRequests to be off; only keys written into web.config can leak that way.
$httpParams = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2tls   = -not ($httpParams -and $null -ne $httpParams.EnableHttp2Tls -and [int]$httpParams.EnableHttp2Tls -eq 0)
$h2clear = -not ($httpParams -and $null -ne $httpParams.EnableHttp2Cleartext -and [int]$httpParams.EnableHttp2Cleartext -eq 0)
$h3      = [bool]($httpParams -and [int]$httpParams.EnableHttp3 -eq 1)
Add-Finding INFO 'HTTP/2 and HTTP/3' "HTTP/2 over TLS: $(if ($h2tls) {'on'} else {'off'}); HTTP/2 cleartext: $(if ($h2clear) {'on (unless set per binding)'} else {'off'}); HTTP/3: $(if ($h3) {'on'} else {'off'})"
$fso = New-Object -ComObject Scripting.FileSystemObject

#endregion

#region 3b. machineKey locations -----------------------------------------------------
$cfgFiles = @()
foreach ($fw in @('Framework','Framework64')) {
    foreach ($v in @('v4.0.30319','v2.0.50727')) {
        $cfgFiles += "$SysRoot\Microsoft.NET\$fw\$v\Config\machine.config"
        $cfgFiles += "$SysRoot\Microsoft.NET\$fw\$v\Config\web.config"
    }
}
foreach ($root in $webRoots) { $cfgFiles += Get-ChildItem $root -Recurse -File -Filter web.config -Depth 3 | Select-Object -ExpandProperty FullName }
foreach ($cf in ($cfgFiles | Where-Object { Test-Path $_ } | Sort-Object -Unique)) {
    $txt = Get-Content $cf -Raw
    if ($txt -match '<machineKey[^>]*>') {
        $tag  = $Matches[0]
        $mode = if ($tag -match 'validationKey\s*=\s*"AutoGenerate') { 'AutoGenerate' } elseif ($tag -match 'validationKey\s*=') { 'explicit keys' } else { 'no keys set' }
        Add-Finding INFO 'machineKey element' "$cf : $mode (file last written $((Get-Item $cf).LastWriteTime)). Key values not shown."
        if ($mode -eq 'explicit keys' -and $cf -notlike "$SysRoot\Microsoft.NET\*") {
            $short = ''
            try { $short = $fso.GetFile($cf).ShortName } catch { }
            $rammfar = $txt -match 'runAllManagedModulesForAllRequests\s*=\s*"true"'
            if (($h2tls -or $h2clear -or $h3) -and $short -match '~' -and -not $rammfar -and $state.IIS2Bleed -notlike 'not affected*') {
                if ((Get-Item $cf).LastWriteTime -ge $Since -and $state.IIS2Bleed -like 'patched*') {
                    Add-Finding INFO 'IIS2Bleed exposure' "$cf had the conditions IIS2Bleed needs (explicit keys, 8.3 short name $short, HTTP/2 or HTTP/3 on) and was rewritten after $($Since.ToString('yyyy-MM-dd')); if that was the key rotation, nothing to do."
                } else {
                    Add-Finding REVIEW 'IIS2Bleed exposure' "$cf has explicit keys, an 8.3 short name ($short), and HTTP/2 or HTTP/3 is on: while IIS2Bleed was unpatched these keys (and any passwords in the file) could be read remotely. Rotate them unless that's done (Rotate-IISMachineKey.ps1) and check section 4 for 206/998 hits."
                }
            }
        }
    }
}
$agk = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
if ($agk) { Add-Finding INFO 'AutoGenKeys' "$(@($agk).Count) auto-generated key set(s) under HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys. NemesIIS attackers read these; they must be regenerated too if apps rely on AutoGenerate." }
#endregion

#region 4. IIS W3C logs ----------------------------------------------------------
Write-Section '4. IIS logs'
$logFiles = @(foreach ($d in $logDirs) {
    if (Test-Path $d) { Get-ChildItem $d -Recurse -File -Filter *.log | Where-Object { $_.LastWriteTime -ge $Since } }
})
$exploitHits  = New-Object System.Collections.Generic.List[object]
$testOnlyHigh = 0   # HIGH exploit findings whose code only tested the server
$followHits   = New-Object System.Collections.Generic.List[object]
$longPaths    = New-Object System.Collections.Generic.List[object]
$oddOk        = New-Object System.Collections.Generic.List[object]
$bleed206     = New-Object System.Collections.Generic.List[object]
$rangeHits    = New-Object System.Collections.Generic.List[object]
$unauth200    = New-Object System.Collections.Generic.List[object]
$short404     = @{}   # "site|ip" -> list of [datetime] for 8.3 short-name 404s with Win32 status 0
$protSeen     = @{}   # "site|ip|normalized path" -> @{ Denied = list of raw paths; Allowed = list of objects }
$userLogged   = @{}   # site -> count of protected-path 200s that carry a user name
$uaOnlyHits = 0; $short404Count = 0; $tilde4045 = 0; $noWin32Files = 0; $linesRead = 0

foreach ($lf in $logFiles) {
    $siteId = ''
    if ($lf.Directory.Name -match '^W3SVC(\d+)$') { $siteId = $Matches[1] }
    # Logs in a W3SVC<id> folder belong to one site; anything else (central logging) is checked against every site
    $prot = $null; $anon = $null
    if ($siteId) {
        if ($protected.ContainsKey($siteId)) { $prot = $protected[$siteId]; $anon = $anonymous[$siteId] }
    } elseif ($protected.Count) {
        $prot = @($protected.Values | ForEach-Object { $_ }); $anon = @($anonymous.Values | ForEach-Object { $_ })
    }
    $hasProt = $null -ne $prot
    $iDate = $iTime = $iMethod = $iStem = $iQuery = $iUser = $iIP = $iUA = $iStatus = $iSub = $iWin = $iTaken = $iRange = 9999
    $fs = $null; $sr = $null
    try {
        $fs = [System.IO.File]::Open($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs)
        while ($null -ne ($line = $sr.ReadLine())) {
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    $names = $line.Substring(8).Trim().Split(' ')
                    $iDate = $iTime = $iMethod = $iStem = $iQuery = $iUser = $iIP = $iUA = $iStatus = $iSub = $iWin = $iTaken = $iRange = 9999
                    for ($i = 0; $i -lt $names.Count; $i++) {
                        switch ($names[$i].ToLowerInvariant()) {
                            'date' { $iDate = $i } 'time' { $iTime = $i } 'cs-method' { $iMethod = $i }
                            'cs-uri-stem' { $iStem = $i } 'cs-uri-query' { $iQuery = $i } 'cs-username' { $iUser = $i }
                            'c-ip' { $iIP = $i } 'cs(user-agent)' { $iUA = $i } 'sc-status' { $iStatus = $i }
                            'sc-substatus' { $iSub = $i } 'sc-win32-status' { $iWin = $i } 'time-taken' { $iTaken = $i }
                            'range' { $iRange = $i } 'cs(range)' { $iRange = $i }
                        }
                    }
                    if ($iWin -eq 9999) { $noWin32Files++ }
                }
                continue
            }
            $linesRead++
            $p      = $line.Split(' ')
            $stem   = [string]$p[$iStem]
            $query  = [string]$p[$iQuery]
            $status = [string]$p[$iStatus]
            $ip     = [string]$p[$iIP]
            $req    = if ($query -and $query -ne '-') { $stem + '?' + $query } else { $stem }

            # NemesIIS
            $isExploit = $rxExploit.IsMatch($req)
            if ($isExploit) {
                $exploitHits.Add([pscustomobject]@{ File = $lf.Name; When = "$($p[$iDate]) $($p[$iTime])"; Status = $status; Taken = [string]$p[$iTaken]; ClientIP = $ip; Payload = (Get-PayloadKind $req); Line = $line })
            } elseif ($iUA -ne 9999 -and $rxNemUA.IsMatch([string]$p[$iUA])) { $uaOnlyHits++ }
            if ($rxFollow.IsMatch($stem)) {
                $followHits.Add([pscustomobject]@{ File = $lf.Name; Status = $status; Line = $line })
            }
            if ($stem.Length -gt 259 -and -not $isExploit) { $longPaths.Add([pscustomobject]@{ File = $lf.Name; Status = $status; ClientIP = $ip; Line = $line }) }

            # IIS2Bleed
            if ($status -eq '404' -and $rxShort.IsMatch($stem)) {
                $short404Count++
                if ([string]$p[$iSub] -eq '5') { $tilde4045++ }
                elseif ([string]$p[$iWin] -eq '0') {
                    $k = "$siteId|$ip"
                    if (-not $short404.ContainsKey($k)) { $short404[$k] = New-Object System.Collections.Generic.List[object] }
                    $short404[$k].Add([pscustomobject]@{ When = "$($p[$iDate]) $($p[$iTime])"; Stem = $stem })
                }
            }
            if ($status -eq '206') {
                if ([string]$p[$iWin] -eq '998') {
                    $bleed206.Add([pscustomobject]@{ File = $lf.Name; Site = $siteId; ClientIP = $ip; When = "$($p[$iDate]) $($p[$iTime])"; Stem = $stem; Line = $line })
                }
                if ($iRange -ne 9999) {
                    $m = $rxRange.Match([string]$p[$iRange])
                    if ($m.Success -and [long]$m.Groups[1].Value -gt [long]$m.Groups[2].Value) {
                        $rangeHits.Add([pscustomobject]@{ File = $lf.Name; ClientIP = $ip; Line = $line })
                    }
                }
            }

            # CVE-2026-105519 (status and file type are checked first: most lines are static files)
            $odd = (-not $isExploit) -and $rxOdd.IsMatch($stem)
            $authStatus = $status -eq '200' -or $status -eq '302' -or $status -eq '401' -or $status -eq '403'
            if (($odd -and $status -eq '200') -or ($hasProt -and $authStatus)) {
                $norm = ConvertTo-NormalPath $stem
                if ($odd -and $status -eq '200') {
                    $oddOk.Add([pscustomobject]@{ File = $lf.Name; Site = $siteId; ClientIP = $ip; Stem = $stem; Norm = $norm; Line = $line })
                }
                if ($hasProt -and $authStatus) {
                    $last = $norm.Substring($norm.LastIndexOf('/') + 1)
                    $managed = $rxManaged.IsMatch($norm) -or ($last.IndexOf('.') -lt 0)
                    if ($managed -and (Test-UnderPrefix $norm $prot) -and -not (Test-UnderPrefix $norm $anon)) {
                        $when = "$($p[$iDate]) $($p[$iTime])"
                        $k = "$siteId|$ip|$norm"
                        if (-not $protSeen.ContainsKey($k)) { $protSeen[$k] = @{ Denied = New-Object System.Collections.Generic.List[string]; FirstDenied = ''; Allowed = New-Object System.Collections.Generic.List[object] } }
                        if ($status -eq '200') {
                            $user = if ($iUser -ne 9999) { [string]$p[$iUser] } else { '' }
                            $signedIn = $user -and $user -ne '-'
                            $protSeen[$k].Allowed.Add([pscustomobject]@{ Raw = $stem.ToLowerInvariant(); When = $when; SignedIn = $signedIn; Line = $line })
                            if ($iUser -ne 9999) {
                                if ($signedIn) { $userLogged[$siteId] = 1 + [int]$userLogged[$siteId] }
                                else { $unauth200.Add([pscustomobject]@{ File = $lf.Name; Site = $siteId; ClientIP = $ip; Norm = $norm; Line = $line }) }
                            }
                        } else {
                            $protSeen[$k].Denied.Add($stem.ToLowerInvariant())
                            if (-not $protSeen[$k].FirstDenied) { $protSeen[$k].FirstDenied = $when }
                        }
                    }
                }
            }
        }
    } catch {
        Add-Finding REVIEW 'IIS log not read' "$($lf.FullName): $($_.Exception.Message)"
    } finally {
        if ($sr) { $sr.Dispose() } elseif ($fs) { $fs.Dispose() }
    }
}
Add-Finding INFO 'IIS logs scanned' "$($logFiles.Count) log file(s) written since $($Since.ToString('yyyy-MM-dd')); $linesRead request line(s)"

# --- NemesIIS ---
if ($uaOnlyHits) { Add-Finding INFO 'NemesIIS scanner user agent' "$uaOnlyHits ordinary request(s) (no exploit payload) from a client whose user agent names NemesIIS. Not counted as exploit attempts." }
if ($exploitHits.Count -gt 0) {
    $sorted   = @($exploitHits | Sort-Object When)
    $byStatus = ($exploitHits | Group-Object Status | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
    $ips      = ($exploitHits | Select-Object -ExpandProperty ClientIP -Unique) -join ', '
    $byKind   = ($exploitHits | Group-Object Payload | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
    # Requests that weren't rejected are listed below, so the summary itself is context
    Add-Finding INFO 'NemesIIS: exploit attempts in IIS logs' "$($exploitHits.Count) request(s); status: $byStatus (400 = rejected, as on a patched server; 404 = the page it aimed at wasn't there, so nothing ran; any other status is listed below); payloads: $byKind; earliest: $($sorted[0].When) (UTC); sources: $(Get-Short $ips 600)"
    # A 2xx means the page ran: HIGH. An error or a redirect (anything else but 400/403/404) is HIGH only when the
    # payload could do harm and the reply took long enough for the server to compile it: NemesIIS carries its code in
    # the URL, so new code needs a compile, and a reply in under $fastMs ms had none. A slow 500 stays HIGH because
    # code can run before the error (Field Effect). A test that got no 2xx back told the sender nothing: REVIEW.
    $fastMs  = 50
    $errored = New-Object System.Collections.Generic.List[object]
    foreach ($h in ($sorted | Where-Object { $_.Status -notin @('404','400','403','') })) {
        $ms = 0
        $fast = [int]::TryParse([string]$h.Taken, [ref]$ms) -and $ms -lt $fastMs
        if ($h.Status -notlike '2*' -and ($h.Payload -eq 'test only' -or $fast)) { $errored.Add($h); continue }
        if ($h.Payload -eq 'test only') { $testOnlyHigh++ }
        $what = switch ($h.Payload) {
            'test only'          { 'Its code only sets a header or echoes a marker: a scanner testing whether the server can be exploited. Code did run, so check what else that client sent and EDR process history for that time.' }
            'reads back command output' { 'It reads back the output of commands run earlier: look for earlier requests that ran commands, and EDR process history.' }
            'runs commands'      { 'Its code runs commands: check EDR process history for w3wp.exe children at that time.' }
            'reads machine keys' { 'Its code reads the machine keys: rotate them.' }
            'writes a file'      { 'Its code writes a file: look for new files in the web roots and temp folders.' }
            default              { 'Read the request to see what its code does.' }
        }
        Add-Finding HIGH 'NemesIIS: exploit request NOT rejected' "[$($h.File)] $($h.When) UTC, status $($h.Status), $($h.Taken) ms, from $($h.ClientIP). $what Request: $(Get-Short $h.Line)"
    }
    if ($errored.Count) {
        $eStatus = ($errored | Group-Object Status | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
        $eKind   = ($errored | Group-Object Payload | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
        $eSlow   = @($errored | Sort-Object { $t = 0; if ([int]::TryParse([string]$_.Taken, [ref]$t)) { $t } else { 0 } } -Descending | Select-Object -First 3)
        $eList   = ($eSlow | ForEach-Object { "$($_.When) UTC, status $($_.Status), $($_.Taken) ms, $($_.Payload)" }) -join '; '
        Add-Finding REVIEW 'NemesIIS: exploit requests that errored or were redirected' "$($errored.Count) request(s) from $($errored[0].When) to $($errored[$errored.Count - 1].When) UTC got an error or a redirect instead of being rejected (status: $eStatus; payloads: $eKind). None got a 2xx back, so the sender saw no output, and each was either a test or came back in under $fastMs ms, too fast for the server to have compiled its code. Check EDR process history for anything w3wp.exe started around these times; if it started anything, treat this as HIGH. Slowest: $eList. Example: $(Get-Short $eSlow[0].Line)"
    }
} else {
    Add-Finding INFO 'NemesIIS: exploit attempts in IIS logs' 'None found.'
}
foreach ($h in $followHits) {
    $sev = if ($h.Status -in @('200','206','304','500')) { 'HIGH' } else { 'REVIEW' }
    Add-Finding $sev 'Web shell / output read-back request' "[$($h.File)] status $($h.Status): $(Get-Short $h.Line)"
}
if ($longPaths.Count) {
    $byStatus = ($longPaths | Group-Object Status | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
    Add-Finding REVIEW 'Paths over 259 characters' "$($longPaths.Count) request(s) not already counted as exploit requests (NemesIIS pads paths to this length); status: $byStatus; example: $(Get-Short $longPaths[0].Line 250)"
}

# --- IIS2Bleed ---
if ($noWin32Files) { Add-Finding INFO 'IIS2Bleed: log fields' "$noWin32Files log file section(s) don't log sc-win32-status, so the 206/998 check can't run on them. Turn on that field in IIS logging." }
if ($short404Count) { Add-Finding INFO 'IIS2Bleed: 8.3 short-name requests' "$short404Count request(s) for 8.3 short names (~1) answered 404 ($tilde4045 blocked by the '~' request-filtering rule, 404.5). Short-name scanning on its own is common." }
foreach ($b in $bleed206) {
    $paired = $null
    try {
        $t206 = [datetime]::ParseExact($b.When, 'yyyy-MM-dd HH:mm:ss', $Inv)
        $k = "$($b.Site)|$($b.ClientIP)"
        if ($short404.ContainsKey($k)) {
            foreach ($s in $short404[$k]) {
                $t404 = [datetime]::ParseExact($s.When, 'yyyy-MM-dd HH:mm:ss', $Inv)
                $gap = ($t206 - $t404).TotalSeconds
                if ($gap -ge -1 -and $gap -le 30) { $paired = $s; break }
            }
        }
    } catch { }
    if ($paired) {
        Add-Finding HIGH 'IIS2Bleed: short-name 404 then 206/998' "[$($b.File)] $($b.When) UTC from $($b.ClientIP): 404 on $($paired.Stem) then 206 with Win32 status 998 on $($b.Stem). This is the published IIS2Bleed sequence: treat the keys and passwords in that site's web.config as exposed and rotate them."
    } else {
        Add-Finding REVIEW 'IIS2Bleed: 206 with Win32 status 998' "[$($b.File)] $($b.When) UTC from $($b.ClientIP) on $($b.Stem) (no matching short-name 404 within 30 s): $(Get-Short $b.Line 250)"
    }
}
foreach ($r in $rangeHits) {
    Add-Finding HIGH 'IIS2Bleed: multi-range request' "[$($r.File)] from $($r.ClientIP): Range header with two open-ended ranges, the first starting after the second (the iis2bleed over-read shape): $(Get-Short $r.Line 250)"
}

# --- CVE-2026-105519 ---
$flipKeys = New-Object System.Collections.Generic.HashSet[string]
foreach ($k in $protSeen.Keys) {
    $e = $protSeen[$k]
    if ($e.Denied.Count -eq 0 -or $e.Allowed.Count -eq 0) { continue }
    foreach ($a in $e.Allowed) {
        # A signed-in 200 is a normal login (cookieless sites change the path after login); order must be denied first
        if ($a.SignedIn -or $a.When -lt $e.FirstDenied) { continue }
        if ($e.Denied -notcontains $a.Raw) {
            [void]$flipKeys.Add($k)
            Add-Finding HIGH 'CVE-2026-105519: denied, then allowed by another spelling' "Client $($k.Split('|')[1]) was refused on $($e.Denied[0]) (302/401/403) and then got 200 on $($a.Raw), the same protected page spelled differently. This is the bypass pattern; check what that request did: $(Get-Short $a.Line 250)"
            break
        }
    }
}
$oddElsewhere = New-Object System.Collections.Generic.List[object]
foreach ($o in $oddOk) {
    $k = "$($o.Site)|$($o.ClientIP)|$($o.Norm)"
    if ($flipKeys.Contains($k)) { continue }
    $inProt = $false
    foreach ($sid in $protected.Keys) {
        if ((-not $o.Site -or $o.Site -eq $sid) -and (Test-UnderPrefix $o.Norm $protected[$sid]) -and -not (Test-UnderPrefix $o.Norm $anonymous[$sid])) { $inProt = $true }
    }
    if ($inProt) {
        Add-Finding REVIEW 'CVE-2026-105519: odd spelling of a protected path returned 200' "[$($o.File)] from $($o.ClientIP): $($o.Stem) (reads as $($o.Norm)). Check whether that client was signed in: $(Get-Short $o.Line 250)"
    } elseif ($o.Stem -match '\([a-z]\(|::\$|%5c|\\') { $oddElsewhere.Add($o) }   # doubled slashes and the like elsewhere are noise
}
if ($oddElsewhere.Count) {
    $ex = ($oddElsewhere | Select-Object -First 3 | ForEach-Object { "$($_.ClientIP) $($_.Stem)" }) -join ' | '
    Add-Finding INFO 'Odd path spellings answered 200 (not on protected paths)' "$($oddElsewhere.Count) request(s) with cookieless tokens, '::`$DATA' or backslashes. Examples: $(Get-Short $ex 400)"
}
foreach ($sid in ($unauth200 | Select-Object -ExpandProperty Site -Unique)) {
    $rows = @($unauth200 | Where-Object { $_.Site -eq $sid })
    if (-not $userLogged.ContainsKey($sid)) {
        Add-Finding INFO 'CVE-2026-105519: unauthenticated 200s' "Site $(if ($sid) { $siteOfDir["W3SVC$sid"] } else { '(central log)' }): no protected-page 200 carries a user name, so cs-username isn't usable here and the check was skipped ($($rows.Count) request(s))."
        continue
    }
    foreach ($g in ($rows | Group-Object Norm | Sort-Object Count -Descending)) {
        Add-Finding REVIEW 'CVE-2026-105519: unauthenticated 200 on a protected page' "Site $(if ($sid) { $siteOfDir["W3SVC$sid"] } else { '(central log)' }): $($g.Name) answered 200 with no signed-in user $($g.Count) time(s) (fine if a sub-folder web.config or the app itself allows anonymous access there); clients: $(Get-Short ((($g.Group | Select-Object -ExpandProperty ClientIP -Unique)) -join ', ') 200). Example: $(Get-Short $g.Group[0].Line 250)"
    }
}
if ($protected.Count -eq 0) { Add-Finding INFO 'CVE-2026-105519: log checks' 'No Forms-authenticated application with access rules found, so only the odd-path check ran.' }
#endregion

#region 5. HTTPERR logs ----------------------------------------------------------
Write-Section '5. HTTPERR logs'
$httpErrDir = Join-Path $SysRoot 'System32\LogFiles\HTTPERR'
if (Test-Path $httpErrDir) {
    $he = Get-ChildItem $httpErrDir -File -Filter *.log | Where-Object { $_.LastWriteTime -ge $Since }
    $heHits = @(foreach ($f in $he) { Select-String -Path $f.FullName -Pattern $ExploitRegex })
    if ($heHits.Count) {
        Add-Finding INFO 'HTTP.sys rejected exploit requests' "$($heHits.Count) line(s) in HTTPERR (rejected before IIS; extra sources not in the IIS log). Example: $(Get-Short $heHits[0].Line 250)"
    } else { Add-Finding INFO 'HTTPERR' "No exploit patterns in $(@($he).Count) HTTPERR file(s)." }
}
#endregion

#region 6. Processes ------------------------------------------------------------------
Write-Section '6. Child processes of w3wp.exe and command lines'
$hiChild   = 'cmd.exe|powershell.exe|pwsh.exe|whoami.exe|hostname.exe|ipconfig.exe|tasklist.exe|netstat.exe|net.exe|net1.exe|route.exe|certutil.exe|reg.exe|schtasks.exe|curl.exe|bitsadmin.exe|mshta.exe|rundll32.exe|regsvr32.exe|wscript.exe|cscript.exe|find.exe|findstr.exe|systeminfo.exe|nltest.exe|quser.exe|query.exe|netsh.exe|sc.exe|wmic.exe|appcmd.exe|aspnet_regiis.exe'
$compChild = 'vbc.exe|csc.exe|cvtres.exe'   # ASP.NET compiling a page; also what NemesIIS triggers
$keyHunt   = 'machineKey|validationKey|decryptionKey|AutoGenKey|MachineKeySection|aspnet_regiis[^|]*-pd'
$cloudMeta = '169\.254\.169\.254|metadata\.google\.internal|netsh\s+wlan\s+show\s+profile'

function Test-ChildProcess([string]$When, [string]$Image, [string]$Parent, [string]$Cmd, [string]$Source) {
    $leaf = if ($Image) { [IO.Path]::GetFileName($Image) } else { '' }
    $fromW3wp = $Parent -match '\\w3wp\.exe$'
    if ($fromW3wp -and $leaf -ne 'conhost.exe') {
        if ($leaf -match "^($compChild)$") { $script:compileCount++ }
        else {
            $sev = if ($leaf -match "^($hiChild)$") { 'HIGH' } else { 'REVIEW' }
            Add-Finding $sev "w3wp.exe child ($Source)" "$When $Image | $Cmd"
        }
    }
    if ($Cmd -match $IocCmdRegex) { Add-Finding HIGH "Published infrastructure in a command line ($Source)" "$When $Image (parent $Parent) | $(Get-Short $Cmd 400)" }
    if ($Cmd -match $keyHunt) {
        $sev = if ($fromW3wp) { 'HIGH' } else { 'REVIEW' }
        if ($Cmd -notmatch 'IIS2heal|Rotate-IISMachineKey|Verify-CVE|Find-IISCompromise') {
            Add-Finding $sev "Machine-key discovery ($Source)" "$When $Image (parent $Parent) | $(Get-Short $Cmd 400)"
        }
    }
    if ($Cmd -match $cloudMeta) {
        $sev = if ($fromW3wp) { 'HIGH' } else { 'REVIEW' }
        Add-Finding $sev "Cloud metadata / credential lookup ($Source)" "$When $Image (parent $Parent) | $(Get-Short $Cmd 400)"
    }
}
$script:compileCount = 0

# Security 4688 (property 13 = ParentProcessName, 5 = NewProcessName, 8 = CommandLine on Server 2016+)
$any4688 = Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4688)]]" -MaxEvents 1
if (-not $IsAdmin) {
    Add-Finding REVIEW 'Process auditing' 'Security log not readable without elevation; w3wp.exe child processes were not checked.'
} elseif (-not $any4688) {
    Add-Finding REVIEW 'Process auditing' 'No 4688 events in the Security log, so process creation auditing is off. Use Huntress/Blackpoint/EDR process history for w3wp.exe children instead.'
} else {
    $n4688 = 0; $noParent = 0
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since })) {
        if ($e.Properties.Count -lt 14) { $noParent++; continue }   # before Server 2016, 4688 has no parent process
        $n4688++
        Test-ChildProcess ([string]$e.TimeCreated) ([string]$e.Properties[5].Value) ([string]$e.Properties[13].Value) ([string]$e.Properties[8].Value) '4688'
    }
    Add-Finding INFO 'Process creation events (4688)' "$n4688 since cutoff checked."
    if ($noParent) { Add-Finding REVIEW 'Process auditing' "$noParent process creation event(s) don't record the parent process (Windows before Server 2016), so w3wp.exe children can't be found here. Use Huntress/Blackpoint/EDR process history." }
    $oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest
    if ($oldest -and $oldest.TimeCreated -gt $Since) {
        Add-Finding REVIEW 'Security log retention' "Oldest Security event is $($oldest.TimeCreated); the log does not reach back to the cutoff."
    }
}

# Sysmon 1
if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational') {
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since })) {
        $x = [xml]$e.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        Test-ChildProcess ([string]$e.TimeCreated) ([string]$d['Image']) ([string]$d['ParentImage']) ([string]$d['CommandLine']) 'Sysmon'
    }
}
if ($script:compileCount) { Add-Finding REVIEW 'ASP.NET compiler runs under w3wp.exe' "$($script:compileCount) vbc.exe/csc.exe/cvtres.exe start(s) since cutoff. Normal after a deploy or app-pool recycle; NemesIIS also starts vbc.exe, in pairs, for each exploit request. Compare the times with section 4." }

# Currently running children
foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'")) {
    foreach ($c in (Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.ProcessId)")) {
        if ($c.Name -eq 'conhost.exe') { continue }
        $sev = if ($c.Name -match "^($compChild)$") { 'REVIEW' } else { 'HIGH' }
        Add-Finding $sev 'w3wp.exe child (running now)' "$($c.Name) PID $($c.ProcessId) | $($c.CommandLine)"
    }
}
# notepad++.exe side-load backdoor (reported with the npp_ scheduled task)
foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='notepad++.exe'")) {
    if ($p.ExecutablePath -match '\\(ProgramData|Windows\\Temp|Temp|Users\\Public)\\') {
        Add-Finding HIGH 'notepad++.exe running from a drop folder' "$($p.ExecutablePath) PID $($p.ProcessId) | $($p.CommandLine)"
    }
}
#endregion

#region 7. Temporary ASP.NET Files and ASP.NET events -----------------------------------
Write-Section '7. Temporary ASP.NET Files and ASP.NET events'
$tmpAsp = @(
    "$SysRoot\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$SysRoot\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$SysRoot\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files",
    "$SysRoot\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
$newCompiled = @(foreach ($t in $tmpAsp) {
    Get-ChildItem $t -Recurse -File -Include *.dll,*.vb,*.cs,*.cmdline,*.compiled | Where-Object { $_.CreationTime -ge $Since }
})
if ($newCompiled.Count) {
    $vbFiles = @($newCompiled | Where-Object { $_.Extension -eq '.vb' })
    # NemesIIS payloads are VB; C#-only compile output is what a patch reboot or app-pool recycle leaves
    $sev = if ($vbFiles.Count) { 'REVIEW' } else { 'INFO' }
    Add-Finding $sev 'New ASP.NET compile output' "$($newCompiled.Count) file(s) created since cutoff ($($vbFiles.Count) .vb). Normal after a deploy, patch reboot or app-pool recycle; .vb files are worth a look if the server runs no VB pages."
    foreach ($v in $vbFiles) {
        $txt = Get-Content $v.FullName -Raw
        if ($txt -match 'aspnet_webadmin|Shared Sub New|WScript\.Shell|Diagnostics\.Process|NEMESIIS|Request\.Headers\(') {
            Add-Finding HIGH 'NemesIIS payload compiled' "$($v.FullName) ($($v.CreationTime)) contains exploit code."
        }
    }
} else { Add-Finding INFO 'Temporary ASP.NET Files' 'Nothing compiled since cutoff.' }

$aspEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $Since })
if ($aspEv.Count) {
    # VB compiler errors are upper-case BC3xxxx/BC4xxxx; matching case-insensitively caught hex event IDs
    $aspHits = @($aspEv | Where-Object { $_.Message -match 'aspnet_webadmin|WinSxS|\(X\(A\)\)|Shared Sub New|NEMESIIS|X-Marker' -or $_.Message -cmatch '\bBC[34]\d{4}\b' })
    Add-Finding INFO 'ASP.NET 1309 events' "$($aspEv.Count) since cutoff; $($aspHits.Count) mention the exploit path or a VB compile error (BCxxxxx)."
    foreach ($e in ($aspHits | Select-Object -First 25)) {
        $msg = ($e.Message -replace '\s+', ' ')
        $exType = if ($msg -match 'Exception type: (\S+)') { $Matches[1] } else { '?' }
        Add-Finding REVIEW 'ASP.NET 1309 tied to exploit' "$($e.TimeCreated) exception $exType : $(Get-Short $msg)"
    }
} else { Add-Finding INFO 'ASP.NET 1309 events' 'None since cutoff (expected if the exploit never reached ASP.NET).' }

# 1316 = ViewState verification failed: attackers trying forged ViewState with stolen (or wrong) machine keys
$vsEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1316; StartTime = $Since } | Where-Object { $_.Message -match 'Viewstate verification failed|ViewState' })
if ($vsEv.Count) {
    $clients = @($vsEv | ForEach-Object { if ($_.Message -match 'User host address:\s*(\S+)') { $Matches[1] } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Name) x$($_.Count)" })
    Add-Finding REVIEW 'ViewState verification failures (1316)' "$($vsEv.Count) since cutoff; clients: $($clients -join ', '). After NemesIIS or IIS2Bleed, attackers send forged ViewState signed with stolen keys; a burst of failures is someone trying. Rotate the machine keys if not done."
} else { Add-Finding INFO 'ViewState verification failures (1316)' 'None since cutoff.' }
#endregion

#region 8. Crashes ---------------------------------------------------------------------
Write-Section '8. Crashes and unexpected restarts'
$bug = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $Since } | Where-Object { $_.Message -match 'bugcheck' })
foreach ($e in $bug) {
    $msg = ($e.Message -replace '\s+', ' ')
    $sev = if ($msg -match '0x0000003b|0x0000012e|0x3b\b|0x12e\b') { 'REVIEW' } else { 'INFO' }
    $why = if ($sev -eq 'REVIEW') { ' A single IIS2Bleed request can crash the host with this bugcheck; check the IIS logs just before it.' } else { '' }
    Add-Finding $sev 'Bugcheck since cutoff' "$($e.TimeCreated): $(Get-Short $msg 250)$why"
}
$unexpected = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 6008; StartTime = $Since })
if ($unexpected.Count) { Add-Finding INFO 'Unexpected restarts' "$($unexpected.Count) Kernel-Power 41 / EventLog 6008 event(s) since cutoff; last $($unexpected[0].TimeCreated)." }
#endregion

#region 9. Known dropped files -----------------------------------------------------
Write-Section '9. Known dropped files'
$userTemps = Get-ChildItem "$SysDrv\Users" -Directory -Force | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' } | Where-Object { Test-Path $_ }
$tempDirs  = @("$SysRoot\Temp", "$SysDrv\inetpub\temp", "$SysRoot\ServiceProfiles\NetworkService\AppData\Local\Temp") + @($userTemps) | Where-Object { Test-Path $_ }

$namePatterns = @(
    '^o_[a-z0-9]{6}\.txt$', '^KB\d+\.tmp$', '^svchost\.exe$', '^svc\.exe$', '^p\.ps1$', '^gp\.exe$', '^GodPotato.*\.exe$',
    '^nm-helper\.exe$', '^hdbnljaf', '^nmx_[0-9a-f]{8}\.txt$', '^nem_[0-9a-f]{8}\.txt$', '^config_oegzvp\.tmp$', '^iis2\.exe$', '^nw\.exe$',
    '^m15\.dll$', '^s\.b64$', '^svchost\.exe_\d+\.b64$', '^winsvc\.exe$', '^netsvc\.exe$', '^netsrv\.exe$', '^install\.ps1$', '^FinalNimAgent\.exe$',
    '^tesst\.json$', '^[0-9a-f]{8}_svc\.cmd$', '^cve\.exe$', '^AGHelper_x64\.exe$', '^v8agent\.exe$', '^avkiller.*\.zip$', '^(o|e)$'
)
$nameRegex   = ($namePatterns -join '|')
$markerRegex = 'NEMESIIS|ENDNMSS|ARTEX-P5-'
foreach ($d in $tempDirs) {
    foreach ($f in (Get-ChildItem $d -File -Force)) {
        if ($f.Name -match $nameRegex) {
            $sev = if ($f.Name -match '^(o|e)$' -and $f.LastWriteTime -lt $Since) { 'REVIEW' } else { 'HIGH' }
            Add-Finding $sev 'Known NemesIIS file name' "$($f.FullName) ($($f.Length) bytes, modified $($f.LastWriteTime))"
        } elseif ($f.Name -match '\.b64$' -and $f.LastWriteTime -ge $Since) {
            Add-Finding REVIEW 'Base64 chunk file' "$($f.FullName) ($($f.Length) bytes). Payloads (m15.dll, svchost.exe) were uploaded this way in chunks and reassembled."
        }
        # Command output files carrying the tool's markers
        if ($f.LastWriteTime -ge $Since -and $f.Length -lt 2MB -and ($f.Extension -in @('.txt', '.tmp', '') )) {
            if ((Get-Content $f.FullName -Raw) -match $markerRegex) { Add-Finding HIGH 'NemesIIS output marker in file' "$($f.FullName) contains a NEMESIIS output marker." }
        }
    }
    foreach ($dir in (Get-ChildItem $d -Directory -Force)) {
        if ($dir.Name -eq 'EdgeComponentStaging') { Add-Finding HIGH 'Known NemesIIS folder' "$($dir.FullName) (embedded Python used by the EtherHiding backdoor)" }
        if ($dir.Name -match '^W\d+$' -and (Test-Path (Join-Path $dir.FullName 'zoom.exe')) -and (Test-Path (Join-Path $dir.FullName 'WINMM.dll'))) {
            Add-Finding HIGH 'Zoom/WINMM.dll side-load' $dir.FullName
        }
    }
}
$fixedPaths = @(
    "$env:ProgramData\winsvc.exe", "$env:ProgramData\netsvc", "$env:ProgramData\netsvc.exe", "$env:ProgramData\netsrv.exe",
    "$SysDrv\Users\Public\AGHelper_x64.exe",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\MicrosoftEdgeUpdate.cmd"
)
$fixedPaths += Get-ChildItem "$SysDrv\Users" -Directory -Force | ForEach-Object {
    Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd'
    Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\WinComponent.lnk'
}
foreach ($p in $fixedPaths) { if (Test-Path $p) { Add-Finding HIGH 'Known NemesIIS path' $p } }
# Any svchost.exe outside System32/SysWOW64/WinSxS in common drop folders
foreach ($d in @("$env:ProgramData", "$SysDrv\Users\Public") + $tempDirs) {
    foreach ($f in (Get-ChildItem $d -Recurse -File -Force -Filter svchost.exe -Depth 2)) {
        Add-Finding HIGH 'svchost.exe outside System32' "$($f.FullName) ($($f.LastWriteTime))"
    }
}
# Mallox ransomware (reported on NemesIIS victims)
$isRansom = { $_.Name -eq 'RECOVERY INFORMATION.txt' -or $_.Extension -eq '.rox' }
$ransomHits = @(Get-ChildItem "$SysDrv\" -File -Force | Where-Object $isRansom)
$ransomDirs = @("$SysDrv\Users\Public") + @(Get-ChildItem "$SysDrv\Users" -Directory -Force | ForEach-Object { Join-Path $_.FullName 'Desktop' }) + @($webRoots)
foreach ($d in ($ransomDirs | Where-Object { Test-Path $_ })) {
    $ransomHits += @(Get-ChildItem $d -Recurse -Depth 1 -File -Force | Where-Object $isRansom | Select-Object -First 5)
}
foreach ($f in ($ransomHits | Sort-Object FullName -Unique)) { Add-Finding HIGH 'Ransomware note or encrypted file (Mallox)' $f.FullName }
#endregion

#region 10. Web roots -----------------------------------------------------------
Write-Section '10. Web roots'
$shellNameRegex = '^(w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|nx\.aspx|nx\.php|zz_probe\.txt|default_jsbg\.ashx)$'
$shellCodeRegex = 'WScript\.Shell|Diagnostics\.Process|ProcessStartInfo|cmd\.exe|Request\.Headers\(|eval\(Request|Assembly\.Load|FromBase64String|ZT8kA2N8lF0rydJsXURN|<%@ *Page[^>]*Language *= *"?(Jscript|VB)'
# Web roots can sit inside each other (RDWeb\ and RDWeb\Pages\), so each file is checked once
$seenWeb    = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
$serviced   = 0
$candidates = New-Object System.Collections.Generic.List[object]   # changed files with nothing bad in them
foreach ($root in $webRoots) {
    foreach ($f in (Get-ChildItem $root -Recurse -File -Force -Include *.aspx,*.ashx,*.asmx,*.asp,*.php,*.config,*.txt,*.dll)) {
        if (-not $seenWeb.Add($f.FullName)) { continue }
        if ($f.Name -match $shellNameRegex -or ($f.Name -match '^_vti_.*\.as[hp]x$' -and $f.DirectoryName -match '\\(aspnet_client|system_web|Config|App_Start)(\\|$)')) {
            Add-Finding HIGH 'Web shell name' "$($f.FullName) (created $($f.CreationTime))"; continue
        }
        if ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since) {
            # Content checks run whoever owns the file
            $sev = $null
            if ($f.Extension -match '^\.(aspx|ashx|asmx|asp|php)$' -and $f.Length -lt 2MB) {
                if ((Get-Content $f.FullName -Raw) -match $shellCodeRegex) { $sev = 'HIGH' }
            }
            if ($f.Extension -eq '.config' -and $f.Length -lt 2MB) {
                $c = Get-Content $f.FullName -Raw
                if ($c -match '\.q7x') { $sev = 'HIGH' }
            }
            if ($f.Extension -eq '.txt' -and $f.Length -lt 2MB -and ((Get-Content $f.FullName -Raw) -match $markerRegex)) { $sev = 'HIGH' }
            if ($sev) { Add-Finding $sev 'New/changed file in web root' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))" }
            else      { $candidates.Add($f) }
        }
    }
}
# Windows Update rewrites the OS's own web pages (RD Web Access, RPC proxy) with each cumulative update. A changed
# file counts as Windows' own when it is owned by TrustedInstaller or is a Microsoft-signed DLL under Windows, or
# when it sits under Windows and was written in the same second as such a file (an update writes a batch at once)
$servicedTimes = New-Object System.Collections.Generic.HashSet[string]
$unexplained   = New-Object System.Collections.Generic.List[object]
foreach ($f in $candidates) {
    $underWindows = $f.FullName -like "$SysRoot\*"
    if ((Test-WindowsServiced $f.FullName) -or ($underWindows -and $f.Extension -match '^\.(dll|exe)$' -and (Test-MicrosoftSigned $f.FullName))) {
        $serviced++
        [void]$servicedTimes.Add($f.LastWriteTime.ToString('yyyyMMddHHmmss'))
    } else { $unexplained.Add($f) }
}
foreach ($f in $unexplained) {
    if ($f.FullName -like "$SysRoot\*" -and $servicedTimes.Contains($f.LastWriteTime.ToString('yyyyMMddHHmmss'))) { $serviced++; continue }
    Add-Finding REVIEW 'New/changed file in web root' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))"
}
if ($serviced) { Add-Finding INFO 'Web root files updated by Windows' "$serviced file(s) under Windows changed since the cutoff as part of a Windows update (owned by TrustedInstaller, Microsoft-signed, or written in the same second as those), for example RD Web Access pages. Their content was still checked for web-shell code." }
#endregion

#region 11. Hash sweep -------------------------------------------------------------
Write-Section '11. Hash sweep'
$hashDirs = @($tempDirs) + @("$env:ProgramData", "$SysDrv\Users\Public") + @($webRoots)
# Skip security/RMM agents and Windows' own ProgramData folders: large, constantly updated, and not where
# these payloads have been reported (those land in Temp, the ProgramData root, Users\Public or web roots).
$hashSkip = '\\ProgramData\\(Microsoft|Package Cache|Blackpoint|Huntress|CentraStage|Datto|Datto RMM|Axcient|regid\.|Packages|USOShared|USOPrivate|SoftwareDistribution|ScreenConnect)'
$hashed = 0
$seenHash = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
foreach ($d in $hashDirs) {
    $depth = if ($d -eq $env:ProgramData) { 2 } else { 3 }
    Write-Output "  hashing in $d ..."
    foreach ($f in (Get-ChildItem $d -Recurse -File -Force -Depth $depth -Include *.exe,*.dll,*.ps1,*.cmd,*.bat,*.aspx,*.ashx,*.php,*.json,*.tmp,*.gz,*.cs |
                    Where-Object { $_.LastWriteTime -ge $Since -and $_.Length -lt 20MB -and $_.FullName -notmatch $hashSkip })) {
        if (-not $seenHash.Add($f.FullName)) { continue }
        $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        $hashed++
        if ($h -and $KnownHashes.ContainsKey($h.ToLower())) {
            Add-Finding HIGH 'Known NemesIIS hash' "$($f.FullName) = $($KnownHashes[$h.ToLower()]) ($h)"
        }
    }
}
Add-Finding INFO 'Hash sweep' "$hashed file(s) modified since cutoff hashed; compared with $($KnownHashes.Count) published hashes."
#endregion

#region 12. Persistence -----------------------------------------------------------
Write-Section '12. Persistence'
foreach ($t in (Get-ScheduledTask)) {
    $n = $t.TaskName
    $actions = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
    if ($n -in @('WinComponent','WinUpdate','WinWatchdog') -or $n -match '^MicrosoftEdgeUpdateTask[0-9a-f]{4}$' -or $n -match '^npp_\d+$') {
        Add-Finding HIGH 'Known NemesIIS scheduled task' "$($t.TaskPath)$n -> $actions"
        continue
    }
    if ($actions -match $IocCmdRegex) { Add-Finding HIGH 'Scheduled task names published infrastructure' "$($t.TaskPath)$n -> $actions"; continue }
    $reg = $null
    if ($t.Date) { [datetime]::TryParse($t.Date, [ref]$reg) | Out-Null }
    if ($reg -and $reg -ge $Since -and $t.TaskPath -notmatch '^\\Microsoft\\') {
        Add-Finding REVIEW 'Scheduled task registered since cutoff' "$($t.TaskPath)$n (registered $reg, author $($t.Author)) -> $actions"
    }
}
# Run keys (HKLM + every loaded user hive)
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
$runKeys += Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -notmatch '_Classes$' } |
            ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run" }
foreach ($k in $runKeys) {
    $props = Get-ItemProperty $k
    if (-not $props) { continue }
    foreach ($pn in ($props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
        $val = [string]$pn.Value
        $exe = Get-CommandPath $val
        if ($pn.Name -eq 'WinComponent') { Add-Finding HIGH 'Known NemesIIS Run value' "$k\WinComponent = $val" }
        elseif ($val -match $IocCmdRegex) { Add-Finding HIGH 'Run value names published infrastructure' "$k\$($pn.Name) = $val" }
        elseif ($val -match '\s-enc|EncodedCommand|\biex\b|Invoke-Expression|DownloadString|DownloadFile|FromBase64String|mshta|pythonw') {
            Add-Finding REVIEW 'Suspicious Run value' "$k\$($pn.Name) = $val (hides or downloads what it runs)"
        }
        elseif ($val -match '\\(Temp|ProgramData|Users\\Public)\\' -and
                ((-not $exe) -or ((Test-Path -LiteralPath $exe) -and -not (Test-MicrosoftSigned $exe)))) {
            # Microsoft's own uninstallers and updaters live in ProgramData too (signed), and a value whose program
            # is gone runs nothing
            Add-Finding REVIEW 'Suspicious Run value' "$k\$($pn.Name) = $val (runs an unsigned program from a drop folder)"
        }
    }
}
# IIS native modules (a malicious module persists inside w3wp.exe and survives patching)
if ($ah) {
    foreach ($gm in $ah.SelectNodes('//globalModules/add')) {
        $img = [Environment]::ExpandEnvironmentVariables($gm.image)
        $file = Get-Item -LiteralPath $img
        if (-not $file) { Add-Finding REVIEW 'IIS native module' "$($gm.name) -> $img (file not found)"; continue }
        # Patching rewrites Microsoft's own modules, so only an unsigned module, or one outside Windows, is flagged
        if ((Test-MicrosoftSigned $img) -and $img -like "$SysRoot\*") { continue }
        $sig = [string](Get-AuthenticodeSignature -LiteralPath $img).SignerCertificate.Subject
        $sev = if ($img -match '\\(Temp|ProgramData|Users\\Public|inetpub)\\') { 'HIGH' } else { 'REVIEW' }
        Add-Finding $sev 'IIS native module' "$($gm.name) -> $img (modified $($file.LastWriteTime); signer: $(if ($sig) { $sig } else { 'none' })). Not a Microsoft module in Windows: confirm it's from software you installed." 
    }
}
# New services (System 7045)
foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since })) {
    $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $img = [string]$d['ImagePath']
    $remote = $img -match 'ScreenConnect|ConnectWise|AnyDesk|TeamViewer|Splashtop|Atera|NinjaRMM|MeshAgent|RustDesk|SimpleHelp|Kaseya|N-able|LogMeIn|GoTo'
    if ($img -match '[?&]h=([^&"]+)') {
        # ScreenConnect-style client: show the relay and company, not the whole key
        $relay   = $Matches[1]
        $company = if ($img -match '[?&]c=([^&"]*)') { [uri]::UnescapeDataString($Matches[1]) } else { '' }
        $shown   = "$(Get-CommandPath $img) (relay $relay$(if ($company) { ", company '$company'" }))"
    } else { $shown = Get-Short $img 300 }
    $known = @($KnownRemote | Where-Object { $img -like "*$_*" }).Count -gt 0
    $sev = if ($img -match '\\(Temp|ProgramData|Users\\Public)\\|cmd(\.exe)? /c|powershell' -or $img -match $IocCmdRegex) { 'HIGH' }
           elseif ($known) { 'INFO' } else { 'REVIEW' }
    $note = if ($remote -and -not $known) { ' Remote-access tool: confirm it is yours (attackers install these too); add its relay or instance name to KnownRemoteAccess to skip it next time.' } else { '' }
    Add-Finding $sev 'Service installed since cutoff' "$($e.TimeCreated) $($d['ServiceName']) -> $shown (account $($d['AccountName'])).$note"
}
# New local accounts / group adds
foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $Since })) {
    Add-Finding REVIEW 'Account change since cutoff' "$($e.TimeCreated) Event $($e.Id): $(($e.Message -split "`n")[0])"
}
#endregion

#region 13. Defender --------------------------------------------------------------
Write-Section '13. Defender'
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    $mp = Get-MpPreference
    foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
        if (-not $x) { continue }
        if ($x -like 'N/A*') { Add-Finding REVIEW 'Defender exclusions hidden' "Defender returned '$x' (not elevated, or exclusions are hidden from admins by policy). Check exclusions in the Blackpoint/Defender console."; break }
        $sev = if ($x -match 'netsvc|winsvc|\\Temp|ProgramData\\?$|Users\\Public|^C:\\?$') { 'HIGH' } else { 'INFO' }
        Add-Finding $sev 'Defender exclusion' $x
    }
    $defEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001, 5007, 5010, 5012; StartTime = $Since })
    $routine = 0
    foreach ($e in $defEv) {
        $msg = ($e.Message -replace '\s+', ' ')
        if ($e.Id -ne 5007 -or $msg -match 'Exclusions|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|TamperProtection') {
            $i = $msg.IndexOf('Old value'); if ($i -lt 0) { $i = 0 }
            Add-Finding REVIEW 'Defender protection change' "$($e.TimeCreated) Event $($e.Id): $($msg.Substring($i, [Math]::Min(300, $msg.Length - $i)))"
        } else { $routine++ }
    }
    if ($routine) { Add-Finding INFO 'Defender config changes' "$routine routine 5007 event(s) since cutoff (service start/stop, platform and signature housekeeping); no exclusion or protection-off changes among them." }
    # Detections (1116 detected, 1117 action taken). Exploit:Script/SuspVbBreakOut.A is the NemesIIS payload.
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $Since })) {
        $msg  = ($e.Message -replace '\s+', ' ')
        $name = if ($msg -match 'Name:\s*(\S+)') { $Matches[1] } else { '?' }
        $path = if ($msg -match 'Path:\s*(.+?)\s+(Detection Origin|Detection Type|Process Name)') { $Matches[1] } else { '' }
        $sev  = if ($name -match 'SuspVbBreakOut|WebShell|Webshell|Backdoor:(ASP|MSIL|Win32/Nimfil)|CoinMiner|Potato|ConPty|NukeRAT|Mallox') { 'HIGH' } else { 'REVIEW' }
        Add-Finding $sev 'Defender detection' "$($e.TimeCreated) Event $($e.Id): $name $path"
    }
}
#endregion

#region 14. Network -----------------------------------------------------------------
Write-Section '14. Network'
foreach ($c in (Get-NetTCPConnection)) {
    if ($c.RemoteAddress -in $IocIPs) {
        $pn = (Get-Process -Id $c.OwningProcess).Path
        Add-Finding HIGH 'Connection to published infrastructure' "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) [$($c.State)] by $pn"
    }
}
foreach ($r in (Get-DnsClientCache)) {
    foreach ($dom in $IocDomains) {
        if ($r.Entry -like "*$dom") { Add-Finding HIGH 'DNS cache: published domain' "$($r.Entry) -> $($r.Data)" }
    }
}
#endregion

#region Report --------------------------------------------------------------------
$high   = @($Findings | Where-Object Severity -eq 'HIGH')
$review = @($Findings | Where-Object Severity -eq 'REVIEW')
# The RESULT line starts with one word (HIGH, REVIEW or CLEAN) so Secure-IISServer.ps1 and Datto filters can read it
if ($high.Count -and $high.Count -eq $testOnlyHigh) {
    # Code ran, but only a scanner's test; what decides isolation is whether anything else ran at that time
    $final   = 'HIGH'
    $verdict = "$($high.Count) exploit request(s) got through, but their code only tested the server (set a header or echoed a marker), $($review.Count) to review - check EDR process history for that time before deciding to isolate"
} elseif ($high.Count) {
    $final   = 'HIGH'
    $verdict = "$($high.Count) indicator(s) of compromise, $($review.Count) to review - treat as compromised: isolate and investigate"
} elseif ($review.Count) {
    $final   = 'REVIEW'
    $verdict = "no known indicators; $($review.Count) item(s) to review"
} else {
    $final   = 'CLEAN'
    $verdict = 'no indicators found'
}
$resultLine = "RESULT: $final | Host: $env:COMPUTERNAME | high: $($high.Count) | review: $($review.Count) | $verdict"

$out = New-Object System.Collections.Generic.List[string]
$out.Add("IIS compromise hunt $ScriptVersion (NemesIIS, IIS2Bleed, CVE-2026-105519) - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
$out.Add("Window: since $($Since.ToString('yyyy-MM-dd'))")
$out.Add("Patch: NemesIIS $($state.NemesIIS) | IIS2Bleed $($state.IIS2Bleed) | CVE-2026-105519 $($state.Bypass)")
$out.Add("Verdict: $final - $verdict")
foreach ($sev in @('HIGH','REVIEW','INFO')) {
    $out.Add(''); $out.Add("---- $sev ----")
    foreach ($g in ($Findings | Where-Object Severity -eq $sev | Group-Object Check)) {
        foreach ($f in ($g.Group | Select-Object -First $MaxPerCheck)) { $out.Add("[$($f.Check)] $($f.Detail)") }
        if ($g.Count -gt $MaxPerCheck) { $out.Add("[$($g.Name)] ... and $($g.Count - $MaxPerCheck) more (all are in the CSV)") }
    }
}
$out | Set-Content -Path $ReportTxt -Encoding UTF8
$Findings | Export-Csv -Path $ReportCsv -NoTypeInformation -Encoding UTF8
if ($exploitHits.Count) { $exploitHits | Export-Csv -Path (Join-Path $ReportDir "IISHunt-$env:COMPUTERNAME-$Stamp-nemesiis-log-hits.csv") -NoTypeInformation -Encoding UTF8 }

Write-Output ''
$out | ForEach-Object { Write-Output $_ }
Write-Output ''
Write-Output "Report: $ReportTxt"

$udfSlot = if ($env:ResultUDF) { $env:ResultUDF } else { $env:UdfSlot }
if ($udfSlot -match '^\d+$' -and [int]$udfSlot -ge 1 -and [int]$udfSlot -le 30) {
    $udf = ($resultLine -replace '^RESULT: ', '') + (' | {0:yyyy-MM-dd HH:mm}' -f (Get-Date))
    if ($udf.Length -gt 255) { $udf = $udf.Substring(0,255) }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\CentraStage' -Name "Custom$udfSlot" -Value $udf -PropertyType String -Force | Out-Null
    Write-Output "Datto RMM UDF $udfSlot : $udf"
}

Write-Output ''
Write-Output $resultLine

# Exit code only when run as a script file, so pasting into a console (or irm | iex) doesn't close it
$code = if ($high.Count) { 1 } else { 0 }
if ($PSCommandPath) { exit $code }
#endregion
