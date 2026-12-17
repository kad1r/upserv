#Requires -Version 5.1
<#
.SYNOPSIS
    Builds catalog.json from MSRC (CVRF API), CISA KEV, CVE records and the .NET, PHP and WordPress release data.
.DESCRIPTION
    Run on any machine with internet access, then copy catalog.json next to UpServ.ps1.
    The scanner itself never needs internet access.
.PARAMETER Months
    How many monthly MSRC documents to include, counting back from the current month.
.PARAMETER CacheDir
    Optional folder holding already downloaded files (yyyy-MMM.json, kev.json). Missing files are downloaded there.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 24)][int]$Months = 12,
    [string]$OutFile,
    [string]$CacheDir
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# $PSScriptRoot is empty inside param() defaults when 5.1 runs a script with -File.
if (-not $OutFile) { $OutFile = Join-Path $PSScriptRoot 'catalog.json' }
$inv = [Globalization.CultureInfo]::InvariantCulture

$work = $CacheDir
if (-not $work) { $work = Join-Path ([IO.Path]::GetTempPath()) ('upserv-' + [guid]::NewGuid().ToString('N')) }
[void][IO.Directory]::CreateDirectory($work)

function Get-Json([string]$Url, [string]$Name, [switch]$AllowMissing) {
    $file = Join-Path $work $Name
    if (-not (Test-Path -LiteralPath $file)) {
        $part = "$file.part"
        try { Invoke-WebRequest -Uri $Url -OutFile $part -UseBasicParsing -UserAgent 'UpServ' -Headers @{ Accept = 'application/json' } -TimeoutSec 300 }
        catch {
            $code = 0
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            if ($AllowMissing -and $code -eq 404) { return $null }
            throw "Download failed: $Url - $($_.Exception.Message)"
        }
        Move-Item -LiteralPath $part -Destination $file -Force
    }
    ConvertFrom-Json ([IO.File]::ReadAllText($file))
}

# MSRC product name -> "<server|client>-<build>". Matching is case sensitive on purpose:
# case-insensitive regex is culture dependent and breaks on tr-TR (I/i).
$serverBuild = @{ '2012' = 9200; '2012 R2' = 9600; '2016' = 14393; '2019' = 17763; '2022' = 20348; '2025' = 26100 }
$clientBuild = @{
    '10 1607' = 14393; '10 1809' = 17763; '10 21H2' = 19044; '10 22H2' = 19045
    '11 23H2' = 22631; '11 24H2' = 26100; '11 25H2' = 26200; '11 26H1' = 28000; '11 26H2' = 26300
}
function Resolve-OsKey([string]$Name) {
    if ($Name.Contains('23H2 Edition')) { return }  # "Windows Server 2022, 23H2 Edition" is a different, retired release
    if ($Name -cmatch 'Windows Server (\d{4}( R2)?)') {
        if ($serverBuild.ContainsKey($Matches[1])) { return "server-$($serverBuild[$Matches[1]])" }
    }
    elseif ($Name -cmatch 'Windows (1[01]) [Vv]ersion (\w+)') {
        $k = "$($Matches[1]) $($Matches[2])"
        if ($clientBuild.ContainsKey($k)) { return "client-$($clientBuild[$k])" }
    }
}
# One released update (KB): counts every CVE once and collects their publication dates.
function Add-Release([hashtable]$Releases, [string]$Key, [hashtable]$Info) {
    if (-not $Releases.ContainsKey($Key)) { $Releases[$Key] = $Info + @{ total = 0; critical = 0; exploited = @(); dates = @{}; last = '' } }
    $x = $Releases[$Key]
    if ($x.last -ceq $v.CVE) { return }
    $x.last = $v.CVE; $x.total++
    if ($critical) { $x.critical++ }
    if ($exploited -or $inKev) { $x.exploited += $v.CVE }
    if ($date) { $x.dates[$date] = 1 + $x.dates[$date] }
}
# Single CVEs are published early or added later, so the release day is the date most of them share.
function Get-ReleaseDate([hashtable]$Dates) {
    $best = $null
    foreach ($d in ($Dates.Keys | Sort-Object)) { if (-not $best -or $Dates[$d] -gt $Dates[$best]) { $best = $d } }
    $best
}
function Get-BuildFamily([version]$Version) { if ($Version.Minor -lt 8) { '4.7' } elseif ($Version.Build -ge 9000) { '4.8.1' } else { '4.8' } }
function Resolve-NetFamily([string]$Name) {
    if ($Name -cmatch '4\.8\.1') { '4.8.1' } elseif ($Name -cmatch '4\.8') { '4.8' } elseif ($Name -cmatch '4\.[67]') { '4.7' } else { '3.5' }
}

try {
    Write-Host 'CISA KEV...'
    $kevDoc = Get-Json 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' 'kev.json'
    $kev = @{}
    foreach ($k in $kevDoc.vulnerabilities) { $kev[$k.cveID] = $k }

    $os = @{}        # key -> @{ name; builds = @{rev=@{kb;type}}; groups = @{"full|hot"=@{...}} }
    $netfx = @{}     # "key|family|kb" -> released update
    $cves = [ordered]@{}
    $included = New-Object Collections.Generic.List[string]

    $now = (Get-Date).ToUniversalTime()
    $first = [datetime]::new($now.Year, $now.Month, 1)
    for ($i = $Months - 1; $i -ge 0; $i--) {
        $id = $first.AddMonths(-$i).ToString('yyyy-MMM', $inv)
        Write-Host "MSRC $id..."
        # The current month has no document until Patch Tuesday; any other gap is an error.
        $doc = Get-Json "https://api.msrc.microsoft.com/cvrf/v3.0/document/$id" "$id.json" -AllowMissing:($i -eq 0)
        if (-not $doc) { Write-Warning "$id is not published yet."; continue }
        $included.Add($id)

        # product id -> resolved target
        $target = @{}
        foreach ($p in $doc.ProductTree.FullProductName) {
            $key = Resolve-OsKey $p.Value
            if (-not $key) { continue }
            if ($p.Value -cmatch '^Microsoft \.NET Framework') { $target[$p.ProductID] = @{ kind = 'netfx'; key = $key; family = (Resolve-NetFamily $p.Value) } }
            elseif ($p.Value -cmatch '^Windows ') {
                $target[$p.ProductID] = @{ kind = 'os'; key = $key }
                if (-not $os.ContainsKey($key)) {
                    $os[$key] = @{ name = ($p.Value -creplace ' (\(Server Core installation\)|for .*)$', ''); builds = @{}; groups = @{} }
                }
            }
        }

        foreach ($v in $doc.Vulnerability) {
            $critical = $false; $exploited = $false
            foreach ($t in $v.Threats) {
                if ($t.Type -eq 3 -and $t.Description.Value -ceq 'Critical') { $critical = $true }
                elseif ($t.Type -eq 1 -and "$($t.Description.Value)".Contains('Exploited:Yes')) { $exploited = $true }
            }
            $inKev = $kev.ContainsKey($v.CVE)

            $published = $null; $date = $null
            foreach ($h in $v.RevisionHistory) { $d = [datetime]$h.Date; if (-not $published -or $d -lt $published) { $published = $d } }
            if ($published) { $date = $published.ToString('yyyy-MM-dd', $inv) }

            $osFix = @{}; $netFix = @{}
            foreach ($r in $v.Remediations) {
                if ($r.Type -ne 2 -or -not $r.FixedBuild) { continue }
                # Servicing stack builds are not reflected in the OS revision, IE rollups have no OS build.
                if ($r.SubType -ceq 'Servicing Stack Update' -or $r.SubType -ceq 'IE Cumulative') { continue }
                $kb = "$($r.Description.Value)"
                $hot = "$($r.SubType)".Contains('Hotpatch')
                foreach ($productId in $r.ProductID) {
                    $t = $target[$productId]
                    if (-not $t) { continue }
                    if ($t.kind -eq 'os') {
                        if ($r.FixedBuild -cnotmatch '^\d+\.\d+\.(\d+)\.(\d+)$') { continue }
                        if ($t.key.Split('-')[1] -ne $Matches[1]) { continue }
                        $rev = [int]$Matches[2]
                        $type = if ($hot) { 'hot' } else { 'full' }
                        Add-Release $os[$t.key].builds "$rev" @{ kb = $kb; type = $type }
                        if (-not $osFix.ContainsKey($t.key)) { $osFix[$t.key] = @{} }
                        # Several fixes listed: require the newest one, never report "patched" too early.
                        $cur = $osFix[$t.key][$type]
                        if (-not $cur -or $rev -gt $cur.rev) { $osFix[$t.key][$type] = @{ rev = $rev; kb = $kb } }
                    }
                    else {
                        $v4 = $null; $v2 = $null
                        if ($r.FixedBuild -cmatch '(?<![\d.])(4\.\d+\.\d+\.\d+)') { $v4 = $Matches[1] }
                        if ($r.FixedBuild -cmatch '(?<![\d.])(2\.0\.50727\.\d+)') { $v2 = $Matches[1] }
                        # MSRC sometimes lists the 4.8.1 build number for a 4.8 / 4.7 update. Keep the KB, drop the number.
                        $v4Wrong = $v4 -and $t.family -cne '3.5' -and (Get-BuildFamily ([version]$v4)) -cne $t.family
                        if ($v4Wrong) {
                            $v4 = $null
                            Add-Release $netfx "$($t.key)|$($t.family)|$kb" @{ os = $t.key; family = $t.family; v4 = $null; kb = $kb }
                        }
                        if (-not $v4 -and -not $v2) { continue }
                        $fix = @{ os = $t.key; family = $t.family; v4 = $v4; v2 = $v2; kb = $kb }
                        $nk = "$($t.key)|$($t.family)"
                        $probe = if ($v4) { $v4 } else { $v2 }
                        $old = $netFix[$nk]
                        $oldProbe = if ($old -and $old.v4) { $old.v4 } elseif ($old) { $old.v2 }
                        if (-not $old -or [version]$probe -gt [version]$oldProbe) { $netFix[$nk] = $fix }
                        if ($v4) { Add-Release $netfx "$nk|$kb" @{ os = $t.key; family = $t.family; v4 = $v4; kb = $kb } }
                    }
                }
            }

            foreach ($key in $osFix.Keys) {
                $f = $osFix[$key]
                # Plain $null on purpose: "x = if (..) {..}" yields AutomationNull, which 5.1 serializes as {}.
                $full = $null; $hotRev = $null
                if ($f.full) { $full = $f.full.rev }
                if ($f.hot) { $hotRev = $f.hot.rev }
                $g = "$full|$hotRev"
                if (-not $os[$key].groups.ContainsKey($g)) { $os[$key].groups[$g] = @{ full = $full; hot = $hotRev; total = 0; critical = 0 } }
                $os[$key].groups[$g].total++
                if ($critical) { $os[$key].groups[$g].critical++ }
            }

            # Only exploited CVEs get their own entry; the rest is covered by the counts above.
            if (($exploited -or $inKev) -and ($osFix.Count -or $netFix.Count)) {
                $score = 0.0
                foreach ($s in $v.CVSSScoreSets) { if ([double]$s.BaseScore -gt $score) { $score = [double]$s.BaseScore } }
                $kevInfo = $null
                $k = $kev[$v.CVE]
                if ($k) { $kevInfo = [ordered]@{ added = $k.dateAdded; due = $k.dueDate; ransomware = ($k.knownRansomwareCampaignUse -ceq 'Known') } }
                $cves[$v.CVE] = [ordered]@{
                    id = $v.CVE; title = $v.Title.Value; cvss = $score; critical = $critical
                    published = $date; kev = $kevInfo
                    os = $osFix; netfx = @($netFix.Values)
                }
            }
        }
        $doc = $null
    }
    if (-not $included.Count -or -not $os.Count) { throw 'No MSRC data was parsed; catalog.json was not written.' }

    Write-Host '.NET releases...'
    $dotnet = [ordered]@{}
    $index = Get-Json 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json' 'dotnet-index.json'
    foreach ($c in $index.'releases-index') {
        $channel = $c.'channel-version'
        $entry = [ordered]@{ latest = $c.'latest-runtime'; date = $c.'latest-release-date'; phase = $c.'support-phase'; eol = $c.'eol-date'; security = @() }
        if ([int]$channel.Split('.')[0] -ge 8) {
            $rel = Get-Json $c.'releases.json' "dotnet-$channel.json"
            $entry.security = @(foreach ($r in $rel.releases) {
                    if ($r.security -and $r.runtime -and $r.runtime.version -cmatch '^\d+\.\d+\.\d+$') {
                        [ordered]@{ version = $r.runtime.version; cves = @($r.'cve-list' | Where-Object { $_ }).Count }
                    }
                })
        }
        $dotnet[$channel] = $entry
    }

    # --- PHP and WordPress core: exploited CVEs come from KEV, affected ranges from the CVE record ---
    function Get-ExploitedCve([scriptblock]$Filter) {
        foreach ($k in ($kevDoc.vulnerabilities | Where-Object $Filter)) {
            $record = Get-Json "https://cveawg.mitre.org/api/cve/$($k.cveID)" "$($k.cveID).json" -AllowMissing
            $ranges = @(foreach ($a in $record.containers.cna.affected) {
                    foreach ($r in $a.versions) {
                        if ($r.status -cne 'affected') { continue }
                        $end = $r.PSObject.Properties['lessThan']; $inclusive = $false
                        if (-not $end) { $end = $r.PSObject.Properties['lessThanOrEqual']; $inclusive = $true }
                        $from = "$($r.version)" -creplace '\.\*$', '.0'
                        if (-not $end -or "$($end.Value)" -cnotmatch '^\d+(\.\d+){1,2}$' -or $from -cnotmatch '^\d+(\.\d+){0,2}$') { continue }
                        [ordered]@{ from = $from; to = $end.Value; inclusive = $inclusive }
                    }
                })
            # Old records without machine-readable ranges cannot be matched to a version.
            if (-not $ranges.Count) { Write-Warning "$($k.cveID): no usable version range, skipped."; continue }
            $score = $null
            foreach ($m in @($record.containers.cna) + @($record.containers.adp)) {
                foreach ($x in $m.metrics) {
                    foreach ($p in $x.PSObject.Properties) {
                        if ($p.Name.StartsWith('cvssV') -and $null -ne $p.Value.baseScore -and $p.Value.baseScore -gt $score) { $score = $p.Value.baseScore }
                    }
                }
            }
            [ordered]@{ id = $k.cveID; title = $k.vulnerabilityName; cvss = $score; added = $k.dateAdded; ranges = $ranges }
        }
    }

    Write-Host 'PHP releases...'
    $phpBranches = [ordered]@{}
    foreach ($b in (Get-Json 'https://www.php.net/releases/branches.php' 'php-branches.json')) {
        if ($b.latest -cnotmatch '^\d+\.\d+\.\d+$') { continue }
        $entry = [ordered]@{ latest = $b.latest; eol = ([datetimeoffset]$b.security_support_end).UtcDateTime.ToString('yyyy-MM-dd', $inv); security = @() }
        if ($b.state -cne 'eol') {
            $rel = Get-Json "https://www.php.net/releases/index.php?json&version=$($b.branch)&max=100" "php-$($b.branch).json"
            $entry.security = @(foreach ($p in $rel.PSObject.Properties) { if (@($p.Value.tags) -ccontains 'security') { $p.Name } })
        }
        $phpBranches[$b.branch] = $entry
    }
    if (-not $phpBranches.Count) { throw 'No PHP release data was parsed; catalog.json was not written.' }
    $php = [ordered]@{ branches = $phpBranches; cves = @(Get-ExploitedCve { $_.vendorProject -cin 'PHP', 'PHP Group' -and $_.product -ceq 'PHP' }) }

    Write-Host 'WordPress releases...'
    # "latest" and "outdated" have no known core vulnerability, everything else in this list is "insecure".
    $wpLatest = $null; $wpSafe = @()
    foreach ($p in (Get-Json 'https://api.wordpress.org/core/stable-check/1.0/' 'wordpress.json').PSObject.Properties) {
        if ($p.Value -ceq 'latest') { $wpLatest = $p.Name }
        if ($p.Value -cne 'insecure') { $wpSafe += $p.Name }
    }
    if (-not $wpLatest) { throw 'No WordPress release data was parsed; catalog.json was not written.' }
    $wordpress = [ordered]@{ latest = $wpLatest; safe = $wpSafe; cves = @(Get-ExploitedCve { $_.vendorProject -ceq 'WordPress' -and $_.product -cin 'Core', 'WordPress Core' }) }

    $osOut = [ordered]@{}
    foreach ($key in ($os.Keys | Sort-Object)) {
        $o = $os[$key]
        if (-not $o.builds.Count) { continue }
        $builds = [ordered]@{}; $lastDay = @{ full = ''; hot = '' }
        foreach ($rev in ($o.builds.Keys | Sort-Object { [int]$_ })) {
            $x = $o.builds[$rev]
            $day = Get-ReleaseDate $x.dates
            # Revisions only grow over time. A lower one with a later date is a client update listed for the server by mistake.
            $misplaced = $false
            foreach ($other in $o.builds.Keys) {
                $y = $o.builds[$other]
                if ($y.type -ceq $x.type -and [int]$other -gt [int]$rev -and $y.total -gt $x.total -and (Get-ReleaseDate $y.dates) -clt $day) { $misplaced = $true }
            }
            if ($misplaced) { Write-Warning "$key build $rev (KB$($x.kb)) does not fit the release order, skipped."; continue }
            # An out-of-band update that only re-fixes an older CVE would get that CVE's date; it cannot predate the previous build.
            if ($day -clt $lastDay[$x.type]) { $day = $lastDay[$x.type] }
            $lastDay[$x.type] = $day
            $builds[$rev] = [ordered]@{ kb = $x.kb; type = $x.type; date = $day; total = $x.total; critical = $x.critical; exploited = @($x.exploited) }
        }
        $osOut[$key] = [ordered]@{ name = $o.name; builds = $builds; fixes = @($o.groups.Values) }
    }
    # "number" is the comparable build. Without a usable version it goes right after the previous update of the same line.
    foreach ($x in $netfx.Values) { $x.day = Get-ReleaseDate $x.dates; $x.number = 0; if ($x.v4) { $x.number = ([version]$x.v4).Build } }
    foreach ($x in @($netfx.Values | Where-Object { -not $_.v4 })) {
        $line = @($netfx.Values | Where-Object { $_.v4 -and $_.os -ceq $x.os -and $_.family -ceq $x.family } | Sort-Object { $_.number })
        $before = @($line | Where-Object { $_.day -clt $x.day })
        if ($before.Count) { $x.number = $before[-1].number + 1 } elseif ($line.Count) { $x.number = $line[0].number - 1 }
    }
    $netfxOut = @(foreach ($x in ($netfx.Values | Where-Object { $_.number -gt 0 })) {
            [ordered]@{ os = $x.os; family = $x.family; v4 = $x.v4; number = $x.number; kb = $x.kb; date = (Get-ReleaseDate $x.dates); total = $x.total; critical = $x.critical; exploited = @($x.exploited) }
        })
    $catalog = [ordered]@{
        schema = 3; generated = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv); months = @($included)
        os = $osOut; netfx = $netfxOut; cves = @($cves.Values); dotnet = $dotnet; php = $php; wordpress = $wordpress
    }
    $json = ConvertTo-Json $catalog -Depth 8 -Compress
    [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding $false))
    Write-Host ("{0}: {1} exploited CVEs, {2} OS versions, {3:N0} KB" -f $OutFile, $cves.Count, $osOut.Count, ($json.Length / 1KB))
}
finally {
    if (-not $CacheDir) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
