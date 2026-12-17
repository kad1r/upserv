#Requires -Version 5.1
# Dependency-free tests: mock server facts against a fixed mini catalog. Run in both 5.1 and 7.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
. (Join-Path $root 'UpServ.ps1')

$guidance = ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $root 'guidance.json')))
# Values below are the real MSRC numbers of December 2026.
$catalogText = @'
{ "schema": 3,
  "os": {
    "server-26100": { "name": "Windows Server 2025",
      "builds": { "33822": {"kb":"5131080","type":"full"}, "33917": {"kb":"5134633","type":"hot"}, "33922": {"kb":"5143588","type":"hot"},
                  "33991": {"kb":"5141821","type":"full"}, "34029": {"kb":"5134635","type":"full"}, "34034": {"kb":"5143580","type":"full"} },
      "fixes": [ {"full":33822,"hot":null,"total":3,"critical":0}, {"full":34029,"hot":33917,"total":739,"critical":64}, {"full":34034,"hot":33922,"total":1,"critical":1} ] },
    "server-20348": { "name": "Windows Server 2022",
      "builds": { "5761": {"kb":"5126655","type":"full","date":"2026-10-13","total":1034,"critical":33,"exploited":[]},
                  "5870": {"kb":"5131090","type":"full","date":"2026-11-10","total":601,"critical":0,"exploited":[]},
                  "6016": {"kb":"5133464","type":"full","date":"2026-12-08","total":690,"critical":60,"exploited":["CVE-2026-145705"]},
                  "6019": {"kb":"5143584","type":"full","date":"2026-12-10","total":1,"critical":1,"exploited":["CVE-2026-105519"]} },
      "fixes": [ {"full":6016,"hot":null,"total":690,"critical":50}, {"full":6019,"hot":null,"total":1,"critical":1} ] },
    "server-14393": { "name": "Windows Server 2016",
      "builds": { "9782": {"kb":"5134786","type":"full"}, "9784": {"kb":"5143581","type":"full"} },
      "fixes": [ {"full":9782,"hot":null,"total":570,"critical":40}, {"full":9784,"hot":null,"total":1,"critical":1} ] },
    "server-9600": { "name": "Windows Server 2012 R2", "builds": { "23470": {"kb":"5126836","type":"full"} },
      "fixes": [ {"full":23470,"hot":null,"total":600,"critical":20} ] } },
  "netfx": [
    {"os":"server-20348","family":"4.8","v4":"4.8.4811.0","number":4811,"kb":"5127687","date":"2026-10-13","total":20,"critical":1,"exploited":[]},
    {"os":"server-20348","family":"4.8","v4":"4.8.4813.0","number":4813,"kb":"5137287","date":"2026-12-08","total":1,"critical":1,"exploited":["CVE-2026-142748"]},
    {"os":"server-20348","family":"4.8","v4":null,"number":4802,"kb":"5087068","date":"2026-05-12","total":2,"critical":0,"exploited":[]},
    {"os":"server-20348","family":"4.8.1","v4":"4.8.9366.0","number":9366,"kb":"5137284","date":"2026-12-08","total":1,"critical":1,"exploited":["CVE-2026-142748"]},
    {"os":"server-14393","family":"4.7","v4":"4.7.4152.0","number":4152,"kb":"5134786","date":"2026-12-08","total":1,"critical":1,"exploited":["CVE-2026-142748"]} ],
  "cves": [
    { "id":"CVE-2026-142748","title":"NETFX RCE","cvss":9.8,"os":{},"netfx":[
      {"os":"server-26100","family":"4.8.1","v4":"4.8.9366.0","v2":"2.0.50727.9192","kb":"5137282"},
      {"os":"server-20348","family":"4.8.1","v4":"4.8.9366.0","v2":"2.0.50727.9192","kb":"5137284"},
      {"os":"server-20348","family":"4.8","v4":"4.8.4813.0","v2":"2.0.50727.9192","kb":"5137287"},
      {"os":"server-14393","family":"4.7","v4":"4.7.4152.0","v2":"2.0.50727.8990","kb":"5134786"},
      {"os":"server-14393","family":"4.8","v4":"4.8.4813.0","v2":null,"kb":"5137295"} ] },
    { "id":"CVE-2026-105519","title":"IIS RCE","cvss":8.1,"netfx":[],"os":{
      "server-26100":{"full":{"rev":34034,"kb":"5143580"},"hot":{"rev":33922,"kb":"5143588"}},
      "server-20348":{"full":{"rev":6019,"kb":"5143584"}}, "server-14393":{"full":{"rev":9784,"kb":"5143581"}} } },
    { "id":"CVE-2026-145705","title":"HTTP.sys","cvss":7.5,"netfx":[],"os":{
      "server-26100":{"full":{"rev":34029,"kb":"5134635"},"hot":{"rev":33917,"kb":"5134633"}},
      "server-20348":{"full":{"rev":6016,"kb":"5133464"}} } },
    { "id":"CVE-2026-999999","title":"Other NETFX","cvss":8.0,"os":{},"netfx":[ {"os":"server-20348","family":"4.8","v4":"4.8.4813.0","v2":null,"kb":"5137287"} ] } ],
  "dotnet": {
    "10.0": {"latest":"10.0.16","date":"2026-12-08","phase":"active","eol":"2028-11-14","security":[{"version":"10.0.16","cves":23},{"version":"10.0.15","cves":16}]},
    "8.0": {"latest":"8.0.34","date":"2026-11-10","phase":"eol","eol":"2026-11-10","security":[{"version":"8.0.34","cves":14}]} },
  "php": { "branches": {
      "8.4": {"latest":"8.4.28","eol":"2099-12-31","security":["8.4.28","8.4.27","8.4.26"]},
      "8.5": {"latest":"8.5.14","eol":"2099-12-31","security":["8.5.13"]},
      "8.2": {"latest":"8.2.36","eol":"@SOON@","security":["8.2.36"]},
      "7.4": {"latest":"7.4.33","eol":"2022-11-28","security":[]} },
    "cves": [ {"id":"CVE-2026-109618","cvss":9.2,"ranges":[{"from":"8.4.0","to":"8.4.27","inclusive":false}]} ] },
  "wordpress": { "latest":"7.2", "safe":["6.9.12","7.1.5","7.2"], "cves": [
      {"id":"CVE-2026-87902","cvss":8.1,"ranges":[{"from":"0","to":"7.1.2","inclusive":false}]},
      {"id":"CVE-2026-119977","cvss":8.1,"ranges":[{"from":"7.1.0","to":"7.1.3","inclusive":true}]} ] } }
'@
$catalog = ConvertFrom-Json ($catalogText.Replace('@SOON@', (Get-Date).AddDays(14).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)))

$boot = [datetime]::SpecifyKind([datetime]'2026-12-11T03:00:00', 'Utc')
function New-Facts([int]$Build, $Revision, [string[]]$Web, [hashtable]$With = @{}) {
    $f = @{
        Computer = 'TEST'; InstallationType = 'Server'; Build = $Build; Revision = $Revision; Boot = $boot; RebootPending = $false
        Packages = @(); Iis = $true; AspNet = $true; NetFx35 = $false
        SystemWeb = @($Web | ForEach-Object { @{ Path = 'X:\System.Web.dll'; Version = $_ } })
        Runtimes = @(); IocTasks = @(); OtherProducts = @(); Php = @(); WordPress = @(); Errors = @()
        Updates = @(); UpdateScan = @{ Mode = 'Cached'; Date = [datetime]::UtcNow.AddHours(-5); Wsus = $null; Error = $null }
    }
    foreach ($k in $With.Keys) { $f[$k] = $With[$k] }
    $f
}
$script:failures = 0; $script:count = 0
function Assert-Status([string]$Name, $Facts, [hashtable]$Expected) {
    $r = @(Get-Finding $Facts $catalog $guidance)
    foreach ($id in $Expected.Keys) {
        $script:count++
        $got = @($r | Where-Object { $_.Id -ceq $id } | ForEach-Object { $_.Status } | Sort-Object) -join ','
        if ($got -cne $Expected[$id]) { $script:failures++; Write-Host "FAIL  $Name / $id : expected '$($Expected[$id])', got '$got'" -ForegroundColor Red }
        else { Write-Host "ok    $Name / $id = $got" }
    }
}
function Assert-True([string]$Name, [bool]$Condition) {
    $script:count++
    if ($Condition) { Write-Host "ok    $Name" } else { $script:failures++; Write-Host "FAIL  $Name" -ForegroundColor Red }
}
$nemesis = 'CVE-2026-142748'; $iis = 'CVE-2026-105519'; $bleed = 'CVE-2026-145705'

Assert-Status '2022 fully patched' (New-Facts 20348 6019 '4.8.4813.0') @{ $nemesis = 'Patched'; $iis = 'Patched'; $bleed = 'Patched'; 'OS-CU' = 'Patched'; 'IOC-TASK' = 'Clean' }
Assert-Status '2022 without any December update' (New-Facts 20348 5870 '4.8.4811.0') @{ $nemesis = 'Vulnerable'; $iis = 'Vulnerable'; $bleed = 'Vulnerable'; 'OS-CU' = 'Vulnerable' }
Assert-Status '2022 Patch Tuesday only, OOB missing' (New-Facts 20348 6016 '4.8.4813.0') @{ $nemesis = 'Patched'; $iis = 'Vulnerable'; $bleed = 'Patched'; 'OS-CU' = 'Vulnerable' }
Assert-Status '2022 OS patched, .NET forgotten' (New-Facts 20348 6019 '4.8.4811.0') @{ $nemesis = 'Vulnerable'; $iis = 'Patched' }
Assert-Status '2022 future cumulative update' (New-Facts 20348 6200 '4.8.4820.0') @{ $nemesis = 'Patched'; $iis = 'Patched'; 'OS-CU' = 'Patched' }
Assert-Status '4.8.1 build is not compared with the 4.8 fix' (New-Facts 20348 6019 '4.8.9363.0') @{ $nemesis = 'Vulnerable' }
Assert-Status 'one stale GAC copy is enough' (New-Facts 20348 6019 '4.8.4813.0', '4.8.4811.0') @{ $nemesis = 'Vulnerable' }
Assert-Status 'stale 3.5 copy' (New-Facts 20348 6019 '4.8.4813.0', '2.0.50727.9188') @{ $nemesis = 'Vulnerable' }
Assert-Status 'uncurated .NET CVE is never reported as patched' (New-Facts 20348 6019 '4.8.4813.0') @{ 'CVE-2026-999999' = 'Unknown' }

Assert-Status '2025 hotpatch, current' (New-Facts 26100 33922 '4.8.9366.0') @{ $nemesis = 'Patched'; $iis = 'Patched'; $bleed = 'Patched'; 'OS-CU' = 'Patched' }
Assert-Status '2025 hotpatch, OOB missing' (New-Facts 26100 33917 '4.8.9366.0') @{ $iis = 'Vulnerable'; $bleed = 'Patched' }
Assert-Status '2025 non-hotpatch build above the hotpatch number' (New-Facts 26100 33991 '4.8.9366.0') @{ $iis = 'Vulnerable'; $bleed = 'Vulnerable'; 'OS-CU' = 'Vulnerable' }
Assert-Status '2025 unlisted build in the ambiguous range' (New-Facts 26100 33950 '4.8.9366.0') @{ $iis = 'Unknown'; $bleed = 'Unknown'; 'OS-CU' = 'Unknown' }

Assert-Status '2016 with 4.6.x files patched through the OS update' (New-Facts 14393 9784 '4.6.1586.0') @{ $nemesis = 'Patched'; $iis = 'Patched'; $bleed = ''; 'OS-EOL' = $(if ((Get-Date) -gt [datetime]'2027-01-12') { 'NoFix' } else { 'Info' }) }
Assert-Status '2016 with 4.6.x files, old OS update' (New-Facts 14393 9688 '4.6.1586.0') @{ $nemesis = 'Vulnerable' }
Assert-Status '2012 R2 has no fixes' (New-Facts 9600 23470 '4.8.4811.0') @{ $nemesis = 'NoFix'; $iis = 'NoFix'; $bleed = 'NoFix'; 'OS-EOL' = 'NoFix' }
Assert-Status 'unknown OS build' (New-Facts 25398 100 '4.8.9366.0') @{ 'OS-CU' = 'Unknown'; $nemesis = 'Unknown' }
Assert-Status 'missing revision' (New-Facts 20348 $null '4.8.4813.0') @{ 'OS-CU' = 'Unknown'; $iis = 'Unknown' }

$late = @{ Packages = @(@{ Kind = 'netfx'; Revision = 4813; Pending = $false; Time = $boot.AddHours(9) }) }
$finalized = @{ Packages = @(@{ Kind = 'netfx'; Revision = 4813; Pending = $false; Time = $boot.AddMinutes(6) }) }
$pending = @{ RebootPending = $true; Packages = @(@{ Kind = 'netfx'; Revision = 4813; Pending = $true; Time = $boot }, @{ Kind = 'os'; Revision = 6019; Pending = $true; Time = $boot }) }
Assert-Status '.NET installed hours after boot' (New-Facts 20348 6019 '4.8.4813.0' $late) @{ $nemesis = 'RestartRequired' }
Assert-Status '.NET finalized minutes after boot' (New-Facts 20348 6019 '4.8.4813.0' $finalized) @{ $nemesis = 'Patched' }
Assert-Status 'installed but waiting for restart' (New-Facts 20348 5870 '4.8.4811.0' $pending) @{ $nemesis = 'RestartRequired'; $iis = 'RestartRequired'; 'OS-CU' = 'RestartRequired'; 'REBOOT' = 'RestartRequired' }

function New-Runtime([string]$Version, [string]$Root = 'C:\Program Files\dotnet') { @{ Root = $Root; Name = 'Microsoft.AspNetCore.App'; Version = $Version } }
Assert-Status '.NET 10 outdated' (New-Facts 20348 6019 '4.8.4813.0' @{ Runtimes = @(New-Runtime '10.0.9') }) @{ '.NET 10.0' = 'Vulnerable' }
Assert-Status '.NET 10 side by side, newest counts' (New-Facts 20348 6019 '4.8.4813.0' @{ Runtimes = @((New-Runtime '10.0.9'), (New-Runtime '10.0.16')) }) @{ '.NET 10.0' = 'Patched' }
Assert-Status '.NET 10 x86 copy outdated' (New-Facts 20348 6019 '4.8.4813.0' @{ Runtimes = @((New-Runtime '10.0.16'), (New-Runtime '10.0.9' 'C:\Program Files (x86)\dotnet')) }) @{ '.NET 10.0' = 'Patched,Vulnerable' }
Assert-Status '.NET 8 out of support' (New-Facts 20348 6019 '4.8.4813.0' @{ Runtimes = @(New-Runtime '8.0.34') }) @{ '.NET 8.0' = 'NoFix' }

Assert-Status 'worm task present' (New-Facts 20348 6019 '4.8.4813.0' @{ IocTasks = @('\WinDefUpd') }) @{ 'IOC-TASK' = 'Compromised' }
Assert-Status 'tasks unreadable' (New-Facts 20348 6019 '4.8.4813.0' @{ IocTasks = $null }) @{ 'IOC-TASK' = 'Unknown' }

function New-Php([string]$Version) { @{ Php = @(@{ Path = 'C:\PHP'; Version = $Version; InUse = $true }) } }
Assert-Status 'PHP current' (New-Facts 20348 6019 '4.8.4813.0' (New-Php '8.4.28')) @{ 'PHP 8.4' = 'Patched' }
Assert-Status 'PHP missing security releases' (New-Facts 20348 6019 '4.8.4813.0' (New-Php '8.4.20')) @{ 'PHP 8.4' = 'Vulnerable' }
Assert-Status 'PHP behind by a bugfix release only' (New-Facts 20348 6019 '4.8.4813.0' (New-Php '8.5.13')) @{ 'PHP 8.5' = 'Patched' }
Assert-Status 'PHP support ends soon' (New-Facts 20348 6019 '4.8.4813.0' (New-Php '8.2.36')) @{ 'PHP 8.2' = 'Info' }
Assert-Status 'PHP out of support' (New-Facts 20348 6019 '4.8.4813.0' (New-Php '7.4.33')) @{ 'PHP 7.4' = 'NoFix' }
Assert-Status 'PHP unknown branch' (New-Facts 20348 6019 '4.8.4813.0' (New-Php '9.0.0')) @{ 'PHP 9.0' = 'Unknown' }
$hit = { param($v) @(Get-Finding (New-Facts 20348 6019 '4.8.4813.0' (New-Php $v)) $catalog $guidance | Where-Object { $_.Id -ceq 'PHP 8.4' })[0].Exploited }
Assert-True 'PHP exploited range: below the fix matches' (& $hit '8.4.26')
Assert-True 'PHP exploited range: the fix itself does not match' (-not (& $hit '8.4.27'))

function New-Wp([string]$Version, $Plugins = @()) { @{ WordPress = @(@{ Path = 'C:\inetpub\blog'; Version = $Version; Plugins = $Plugins }) } }
Assert-Status 'WordPress latest' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.2')) @{ 'WP-CORE' = 'Patched'; 'WP-PLUGINS' = '' }
Assert-Status 'WordPress patched old branch, despite the broad CVE range' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '6.9.12')) @{ 'WP-CORE' = 'Info' }
Assert-Status 'WordPress insecure' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.1.3')) @{ 'WP-CORE' = 'Vulnerable' }
Assert-Status 'WordPress insecure x.y release' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.1')) @{ 'WP-CORE' = 'Vulnerable' }
Assert-Status 'WordPress newer than the catalog' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.2.1')) @{ 'WP-CORE' = 'Unknown' }
Assert-Status 'WordPress beta' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.3-beta1')) @{ 'WP-CORE' = 'Unknown' }
Assert-Status 'WordPress plugins are only listed' (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.2' @(@{ Slug = 'akismet'; Version = '1.0' }))) @{ 'WP-PLUGINS' = 'Info' }
$wp = @(Get-Finding (New-Facts 20348 6019 '4.8.4813.0' (New-Wp '7.1.3')) $catalog $guidance | Where-Object { $_.Id -ceq 'WP-CORE' })[0]
Assert-True 'WordPress inclusive range end matches' ($wp.Exploited -and $wp.Evidence.Contains('CVE-2026-119977') -and -not $wp.Evidence.Contains('CVE-2026-87902'))
Assert-True 'WordPress same-branch alternative is offered' ($wp.Fix[0].Contains('7.1.5'))

$securityClass = '0fa1201d-4330-4fa8-8ae9-b877473b6441'
function New-Update([string]$Title, [string[]]$Kbs, [string]$Severity, [string]$Class = $securityClass) {
    @{ Title = $Title; Kbs = $Kbs; Severity = $Severity; Class = $Class; Published = '2026-12-10'; Downloaded = $false; Hidden = $false; Optional = $false }
}
function New-Scan($Date, $ScanError) { @{ Mode = 'Cached'; Date = $Date; Wsus = $null; Error = $ScanError } }
$driver = New-Update 'driver' @() '' 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'
$pendingList = @($driver, (New-Update 'low' @('1') 'Low'), (New-Update 'unrated security' @('2') ''), (New-Update 'important' @('3') 'Important'),
    (New-Update 'critical' @('4') 'Critical'), (New-Update 'os' @('5143584') ''), (New-Update 'netfx' @('5137287') 'Important'))

$all = @(Get-Finding (New-Facts 20348 5870 '4.8.4811.0' @{ Updates = $pendingList }) $catalog $guidance)
$u = @($all | Where-Object { $_.Id -ceq 'UPDATES' })[0]
Assert-True 'updates: sorted by priority' ((@($u.Updates | ForEach-Object { $_.Level }) -join ',') -ceq 'Exploited,Exploited,Critical,Important,Security,Low,Other')
Assert-True 'updates: cumulative update lists every open exploited CVE it fixes' ((@(($u.Updates | Where-Object { $_.Title -ceq 'os' }).Cves | Sort-Object) -join ',') -ceq "$iis,$bleed")
Assert-True 'updates: .NET update is linked to NemesIIS' ((($u.Updates | Where-Object { $_.Title -ceq 'netfx' }).Cves -join ',') -ceq $nemesis)
Assert-True 'updates: newer cumulative KB is shown for an older fix' (@($all | Where-Object { $_.Id -ceq $bleed })[0].OfferedKb -ceq '5143584')
$quiet = @(Get-Finding (New-Facts 20348 6019 '4.8.4813.0' @{ Updates = @(New-Update 'os' @('5143584') '') }) $catalog $guidance | Where-Object { $_.Id -ceq 'UPDATES' })[0]
Assert-True 'updates: closed CVEs do not raise the level' ($quiet.Updates[0].Level -ceq 'Security')
$noExploit = ConvertFrom-Json ($catalogText.Replace('@SOON@', '2099-01-01')); $noExploit.cves = @()
$rated = @(Get-Finding (New-Facts 20348 5870 '4.8.4813.0' @{ Updates = @(New-Update 'os' @('5143584') '') }) $noExploit $guidance | Where-Object { $_.Id -ceq 'UPDATES' })[0]
Assert-True 'updates: missing severity is filled from MSRC data' ($rated.Updates[0].Level -ceq 'Critical')

Assert-Status 'updates pending' (New-Facts 20348 6019 '4.8.4813.0' @{ Updates = $pendingList }) @{ 'UPDATES' = 'Vulnerable' }
Assert-Status 'updates: only a driver' (New-Facts 20348 6019 '4.8.4813.0' @{ Updates = @($driver) }) @{ 'UPDATES' = 'Info' }
Assert-Status 'updates: none, recent scan' (New-Facts 20348 6019 '4.8.4813.0') @{ 'UPDATES' = 'Clean' }
Assert-Status 'updates: WSUS offers nothing although releases are missing' (New-Facts 20348 5870 '4.8.4811.0') @{ 'UPDATES' = 'Info'; 'OS-CU' = 'Vulnerable' }
Assert-Status 'updates: none, but the scan is old' (New-Facts 20348 6019 '4.8.4813.0' @{ UpdateScan = (New-Scan ([datetime]::UtcNow.AddDays(-30))) }) @{ 'UPDATES' = 'Unknown' }
Assert-Status 'updates: none, never scanned' (New-Facts 20348 6019 '4.8.4813.0' @{ UpdateScan = (New-Scan $null) }) @{ 'UPDATES' = 'Unknown' }
Assert-Status 'updates: query failed' (New-Facts 20348 6019 '4.8.4813.0' @{ Updates = $null; UpdateScan = (New-Scan $null 'x') }) @{ 'UPDATES' = 'Unknown' }
Assert-Status 'updates: skipped' (New-Facts 20348 6019 '4.8.4813.0' @{ Updates = $null; UpdateScan = @{ Mode = 'Skip' } }) @{ 'UPDATES' = '' }

function Get-Releases($Facts, [string]$Id) { @(Get-Finding $Facts $catalog $guidance | Where-Object { $_.Id -ceq $Id })[0].Releases }
function Format-Releases($Releases) { @($Releases | ForEach-Object { "$($_.Status):$($_.Kb)" }) -join ' ' }
$installedOs = @{ Kind = 'os'; Revision = 5761; Pending = $false; Time = [datetime]::SpecifyKind([datetime]'2026-10-20T12:00:00', 'Utc') }
$r = Get-Releases (New-Facts 20348 5761 '4.8.4811.0' @{ Packages = @($installedOs) }) 'OS-CU'
Assert-True 'releases: everything since the installed update, oldest first' ((Format-Releases $r) -ceq 'Installed:5126655 Missing:5131090 Missing:5133464 Missing:5143584')
Assert-True 'releases: install date comes from the servicing store' ($r[0].Installed -ceq '2026-10-20' -and $r[0].Published -ceq '2026-10-13')
Assert-True 'releases: level per update' ((@($r | Select-Object -Skip 1 | ForEach-Object { $_.Level }) -join ',') -ceq 'Important,Exploited,Exploited')
Assert-True 'releases: not offered by WSUS is visible' ($r[-1].Offered -eq $false)
$r = Get-Releases (New-Facts 20348 5761 '4.8.4811.0' @{ Updates = @(New-Update 'os' @('5143584') '') }) 'OS-CU'
Assert-True 'releases: offered by WSUS' ($r[-1].Offered -eq $true)
$r = Get-Releases (New-Facts 20348 5761 '4.8.4811.0' @{ UpdateScan = (New-Scan ([datetime]::UtcNow.AddDays(-30))) }) 'OS-CU'
Assert-True 'releases: an old scan says nothing about WSUS' ($null -eq $r[-1].Offered)
Assert-True 'releases: up to date server lists only the installed one' ((Format-Releases (Get-Releases (New-Facts 20348 6019 '4.8.4813.0') 'OS-CU')) -ceq 'Installed:5143584')
Assert-True 'releases: unlisted (preview) build' ((Format-Releases (Get-Releases (New-Facts 20348 5900 '4.8.4813.0') 'OS-CU')) -ceq 'Installed: Missing:5133464 Missing:5143584')
Assert-True 'releases: waiting for restart' ((Format-Releases (Get-Releases (New-Facts 20348 5870 '4.8.4811.0' $pending) 'OS-CU')) -ceq 'Installed:5131090 RestartRequired:5133464 RestartRequired:5143584')
Assert-True 'releases: hotpatch server does not list full updates with a hotpatch twin' ((Format-Releases (Get-Releases (New-Facts 26100 33917 '4.8.9366.0') 'OS-CU')) -ceq 'Installed:5134633 Missing:5143588')
Assert-True 'releases: normal server does not list hotpatches' ((Format-Releases (Get-Releases (New-Facts 26100 33822 '4.8.9366.0') 'OS-CU')) -ceq 'Installed:5131080 Missing:5141821 Missing:5134635 Missing:5143580')
Assert-True 'releases: .NET Framework' ((Format-Releases (Get-Releases (New-Facts 20348 6019 '4.8.4811.0') 'NETFX-CU')) -ceq 'Installed:5127687 Missing:5137287')
Assert-True 'releases: .NET update without a version number is not a false alarm' ((Format-Releases (Get-Releases (New-Facts 20348 6019 '4.8.4813.0') 'NETFX-CU')) -ceq 'Installed:5137287')
Assert-Status '.NET Framework behind' (New-Facts 20348 6019 '4.8.4811.0') @{ 'NETFX-CU' = 'Vulnerable' }
Assert-Status '.NET Framework: System.Web.dll lags, clr.dll is current' (New-Facts 20348 6019 '4.8.4811.0' @{ Clr = '4.8.4813.0' }) @{ 'NETFX-CU' = 'Patched'; $nemesis = 'Vulnerable' }
Assert-Status '2016: .NET 4.7 line is covered by the OS update' (New-Facts 14393 9784 '4.7.4152.0') @{ 'NETFX-CU' = '' }

# The generated catalog itself: numbers must fit their product line, otherwise patched servers look outdated.
$live = ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $root 'catalog.json')))
Assert-True 'catalog.json: schema' ($live.schema -eq 3)
Assert-True 'catalog.json: .NET build numbers match their family' (-not @($live.netfx | Where-Object { $_.family -cne '3.5' -and ($_.number -ge 9000) -ne ($_.family -ceq '4.8.1') }).Count)
foreach ($o in $live.os.PSObject.Properties) {
    foreach ($type in 'full', 'hot') {
        $dates = @($o.Value.builds.PSObject.Properties | Where-Object { $_.Value.type -ceq $type } | Sort-Object { [int]$_.Name } | ForEach-Object { $_.Value.date })
        if ($dates.Count -and ($dates -join ',') -cne (@($dates | Sort-Object) -join ',')) { Assert-True "catalog.json: $($o.Name) $type builds are in date order" $false }
    }
}

$offer = @(Get-Finding (New-Facts 20348 6016 '4.8.4813.0') $catalog $guidance | Where-Object { $_.Id -ceq $iis })
Assert-True 'open finding carries the KB and steps' ($offer[0].Kb -ceq '5143584' -and $offer[0].Fix.Count -ge 2 -and $offer[0].Fix[0].Contains('KB5143584'))
foreach ($i in $guidance.ioc) { Assert-True "IOC entry $($i.task) has a name" ([bool]$i.task) }

# 5.1 reads scripts without a BOM as ANSI and would garble the Turkish texts.
$bytes = [IO.File]::ReadAllBytes((Join-Path $root 'UpServ.ps1'))
Assert-True 'UpServ.ps1 starts with a UTF-8 BOM' ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)

# Remoting serializes the facts; a background job uses the same serializer.
$job = Start-Job -ScriptBlock ([scriptblock]::Create($Collector.ToString())) -ArgumentList @(@('WinDefUpd'), 'Cached', @())
$remoteFacts = Receive-Job $job -Wait -AutoRemoveJob
Assert-True 'collector output survives serialization' ($remoteFacts.Build -gt 0 -and $remoteFacts.Boot -is [datetime] -and $remoteFacts.SystemWeb.Count -gt 0)
Assert-True 'collector: cached update list is readable' ($null -ne $remoteFacts.Updates -and -not $remoteFacts.UpdateScan.Error)
Assert-True 'deserialized facts can be evaluated' (@(Get-Finding $remoteFacts $catalog $guidance).Count -gt 0)

# Collector against a fake file system: the Windows folder variables point to a fixture.
$fx = Join-Path ([IO.Path]::GetTempPath()) ('upserv-test-' + [guid]::NewGuid().ToString('N'))
try {
    function Set-Fixture([string]$Path, [string]$Text) {
        $full = Join-Path $fx $Path
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $full))
        [IO.File]::WriteAllText($full, $Text)
    }
    function Set-Wp([string]$Path, [string]$Version) { Set-Fixture "$Path\wp-includes\version.php" "<?php`n`$wp_version = '$Version';`n`$wp_db_version = 1;" }
    Set-Wp 'sites\main' '7.2'
    Set-Wp 'sites\main\sub\blog' '6.9.3'
    Set-Wp 'sites\main\a\b\toodeep' '6.0'
    Set-Wp 'xampp\htdocs\shop' '7.1.5'
    Set-Wp 'extra' '7.0.9'
    Set-Fixture 'sites\main\wp-content\plugins\hello.php' "<?php`n/**`n * Plugin Name: Hello`n * Version: 1.7.2`n */"
    Set-Fixture 'sites\main\wp-content\plugins\index.php' '<?php // Silence is golden.'
    Set-Fixture 'sites\main\wp-content\plugins\my-seo\a-helper.php' '<?php // no header here'
    Set-Fixture 'sites\main\wp-content\plugins\my-seo\main.php' "<?php`r`n/*`r`nPlugin Name: My SEO`r`nVersion: 25.1-rc2`r`n*/"
    Set-Fixture 'xampp\apache\conf\httpd.conf' "# DocumentRoot `"C:/ignored`"`nDocumentRoot `"$($fx.Replace('\', '/'))/xampp/htdocs`"`nLoadModule php_module `"$($fx.Replace('\', '/'))/xampp/php/php8apache2_4.dll`""
    Set-Fixture 'win\System32\inetsrv\config\applicationHost.config' @"
<configuration><system.applicationHost><sites><site name="Main" id="1"><application path="/">
<virtualDirectory path="/" physicalPath="%UPSERV_FX%\sites\main" /><virtualDirectory path="/share" physicalPath="\\nas\web" />
</application></site></sites></system.applicationHost>
<system.webServer><fastCgi><application fullPath="$fx\iisphp\php-cgi.exe" /><application fullPath="$fx\other\node.exe" /></fastCgi></system.webServer></configuration>
"@
    foreach ($d in 'iisphp', 'xampp\php', 'php-old') {
        [void][IO.Directory]::CreateDirectory((Join-Path $fx $d))
        [IO.File]::Copy("$env:SystemRoot\System32\whoami.exe", (Join-Path $fx "$d\php-cgi.exe"))  # any file with version info
    }
    # In process on purpose: 5.1 background jobs crash when SystemRoot is redirected, even without the collector.
    $saved = $env:SystemRoot, $env:SystemDrive, $env:ProgramW6432, ${env:ProgramFiles(x86)}
    try {
        $env:UPSERV_FX = $fx; $env:SystemRoot = "$fx\win"; $env:SystemDrive = $fx; $env:ProgramW6432 = "$fx\pf"; ${env:ProgramFiles(x86)} = "$fx\pf86"
        $f = & $Collector @('WinDefUpd') 'Skip' @("$fx\extra")
    }
    finally { $env:SystemRoot, $env:SystemDrive, $env:ProgramW6432, ${env:ProgramFiles(x86)} = $saved; $env:UPSERV_FX = $null }
    $sites = @{}; foreach ($w in $f.WordPress) { $sites[$w.Path.Substring($fx.Length + 1)] = $w }
    $phpFound = @{}; foreach ($p in $f.Php) { $phpFound[$p.Path.Substring($fx.Length + 1)] = $p.InUse }
    Assert-True 'collector: Apache DocumentRoot and PHP module' ($sites['xampp\htdocs\shop'].Version -ceq '7.1.5' -and $phpFound['xampp\php'] -eq $true)
    Assert-True 'collector: -WebRoot' ($sites['extra'].Version -ceq '7.0.9')
    Assert-True 'collector: unused PHP folder is marked' ($phpFound['php-old'] -eq $false)
    if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
        $list = @($sites['sites\main'].Plugins | ForEach-Object { "$($_.Slug) $($_.Version)" } | Sort-Object) -join ','
        Assert-True 'collector: IIS site with environment variable' ($sites['sites\main'].Version -ceq '7.2')
        Assert-True 'collector: nested site is found, depth is limited' ($sites['sites\main\sub\blog'].Version -ceq '6.9.3' -and $sites.Count -eq 4)
        Assert-True "collector: plugin headers ($list)" ($list -ceq 'hello.php 1.7.2,my-seo 25.1-rc2')
        Assert-True 'collector: IIS FastCGI PHP' ($phpFound['iisphp'] -eq $true -and $phpFound.Count -eq 3)
        Assert-True 'collector: network share is reported, not skipped silently' ([bool]@($f.Errors | Where-Object { $_.Contains('\\nas\web') }).Count)
    }
    else { Write-Host 'skip  IIS configuration checks: IIS is not installed here' }
}
finally { Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "`n$($script:count - $script:failures)/$($script:count) passed (PowerShell $($PSVersionTable.PSVersion), culture $([Globalization.CultureInfo]::CurrentCulture.Name))"
if ($script:failures) { exit 1 }
