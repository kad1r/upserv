#Requires -Version 5.1
<#
.SYNOPSIS
    Checks whether recent, actively exploited Windows Server / IIS / .NET / PHP / WordPress vulnerabilities are patched.
.DESCRIPTION
    Read-only. Needs UpServ.ps1, catalog.json and guidance.json in one folder; no internet access, no modules.
    Compares installed builds with the fixed builds published by Microsoft instead of searching for KB numbers,
    so superseding updates are handled correctly.
.PARAMETER ComputerName
    Target servers. Default is the local machine. Remote targets are queried in parallel over WinRM.
.PARAMETER CheckWindowsUpdate
    Runs a fresh online Windows Update / WSUS scan for the pending update list. Slow (can take minutes).
    Without it the list comes from the result of the last scan Windows did itself.
.PARAMETER SkipUpdates
    Skips the pending update list. Fastest option.
.PARAMETER WebRoot
    Extra folders to search for WordPress, for sites that are not found through IIS or Apache. Applies to every target.
.PARAMETER JsonPath
    Writes all findings to a JSON file.
.PARAMETER PassThru
    Returns finding objects instead of the console report.
.EXAMPLE
    .\UpServ.ps1
.EXAMPLE
    .\UpServ.ps1 -ComputerName (Get-Content servers.txt) -JsonPath report.json
.NOTES
    Exit codes: 0 = no open finding, 1 = open vulnerability or pending restart, 2 = something could not be verified.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @('localhost'),
    [pscredential]$Credential,
    [switch]$CheckWindowsUpdate,
    [switch]$SkipUpdates,
    [string[]]$WebRoot = @(),
    [string]$JsonPath,
    [string]$CatalogPath,
    [switch]$PassThru
)

# ---------------------------------------------------------------------------------------------
# Collector: runs on the target, gathers raw facts only. Keep it free of outside references.
# ---------------------------------------------------------------------------------------------
$Collector = {
    param([string[]]$IocTasks, [string]$UpdateMode, [string[]]$ExtraWebRoots)
    $ErrorActionPreference = 'Stop'
    $errors = New-Object Collections.Generic.List[string]
    # Explicit 64-bit view: correct even when started from 32-bit PowerShell.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    function Get-Reg([string]$Path, [string]$Name) {
        $k = $hklm.OpenSubKey($Path)
        if ($k) { try { $k.GetValue($Name) } finally { $k.Close() } }
    }
    function Test-Reg([string]$Path) {
        $k = $hklm.OpenSubKey($Path)
        if ($k) { $k.Close(); $true } else { $false }
    }

    $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $cbs = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    $facts = @{
        Computer         = $env:COMPUTERNAME
        InstallationType = Get-Reg $nt 'InstallationType'
        Build            = [int](Get-Reg $nt 'CurrentBuildNumber')
        Revision         = Get-Reg $nt 'UBR'
        Boot             = $null
        RebootPending    = $null
        Packages         = @()
        Iis              = Test-Reg 'SYSTEM\CurrentControlSet\Services\W3SVC'
        AspNet           = $false
        NetFx35          = (Get-Reg 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v2.0.50727' 'Install') -eq 1
        SystemWeb        = @()
        Clr              = $null
        Runtimes         = @()
        IocTasks         = $null
        OtherProducts    = @()
        Php              = @()
        WordPress        = @()
        Updates          = $null
        UpdateScan       = @{ Mode = $UpdateMode; Date = $null; Wsus = $null; Error = $null }
        Errors           = @()
    }
    foreach ($c in 'ASPNET45', 'ASPNET') { if ((Get-Reg 'SOFTWARE\Microsoft\InetStp\Components' $c) -eq 1) { $facts.AspNet = $true } }

    try { $facts.Boot = (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime).LastBootUpTime.ToUniversalTime() }
    catch { $errors.Add("Boot zamanı okunamadı: $($_.Exception.Message)") }

    try {
        $facts.RebootPending = (Test-Reg "$cbs\RebootPending") -or
            (Test-Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        $root = $hklm.OpenSubKey("$cbs\Packages")
        $facts.Packages = @(foreach ($n in $root.GetSubKeyNames()) {
                if (-not ($n.StartsWith('Package_for_RollupFix~') -or $n.StartsWith('Package_for_DotNetRollup'))) { continue }
                $k = $root.OpenSubKey($n)
                $state = [int]$k.GetValue('CurrentState')
                # 112 = installed, 96 = install pending (waiting for a restart)
                if ($state -eq 112 -or $state -eq 96) {
                    $high = [int64]$k.GetValue('InstallTimeHigh'); $low = [int64]$k.GetValue('InstallTimeLow') -band 4294967295
                    $v = $n.Split('~')[-1].Split('.')
                    $dotNet = $n.StartsWith('Package_for_DotNetRollup')
                    @{
                        Kind     = $(if ($dotNet) { 'netfx' } else { 'os' })
                        Revision = $(if ($dotNet) { [int]$v[2] } else { [int]$v[1] })
                        Pending  = $state -eq 96
                        Time     = [datetime]::FromFileTimeUtc(($high -shl 32) -bor $low)
                    }
                }
                $k.Close()
            })
    }
    catch { $errors.Add("Paket durumu okunamadı: $($_.Exception.Message)") }

    # Every copy counts: 32/64-bit framework folders and the GAC.
    $win = $env:SystemRoot
    $dirs = @(foreach ($a in '', '64') {
            "$win\Microsoft.NET\Framework$a\v4.0.30319"
            if ($facts.NetFx35) { "$win\Microsoft.NET\Framework$a\v2.0.50727" }
        })
    $gac = @(foreach ($a in '32', '64') {
            "$win\Microsoft.NET\assembly\GAC_$a\System.Web"
            if ($facts.NetFx35) { "$win\assembly\GAC_$a\System.Web" }
        })
    foreach ($g in $gac) { if ([IO.Directory]::Exists($g)) { $dirs += [IO.Directory]::GetDirectories($g) } }
    $facts.SystemWeb = @(foreach ($d in $dirs) {
            $f = "$d\System.Web.dll"
            if ([IO.File]::Exists($f)) {
                $i = [Diagnostics.FileVersionInfo]::GetVersionInfo($f)
                @{ Path = $f; Version = "$($i.FileMajorPart).$($i.FileMinorPart).$($i.FileBuildPart).$($i.FilePrivatePart)" }
            }
        })

    $clr = "$win\Microsoft.NET\Framework64\v4.0.30319\clr.dll"
    if ([IO.File]::Exists($clr)) {
        $i = [Diagnostics.FileVersionInfo]::GetVersionInfo($clr)
        $facts.Clr = "$($i.FileMajorPart).$($i.FileMinorPart).$($i.FileBuildPart).$($i.FilePrivatePart)"
    }

    $facts.Runtimes = @(foreach ($pf in @($env:ProgramW6432, ${env:ProgramFiles(x86)})) {
            if (-not $pf) { continue }
            foreach ($n in 'Microsoft.NETCore.App', 'Microsoft.AspNetCore.App') {
                $p = "$pf\dotnet\shared\$n"
                if ([IO.Directory]::Exists($p)) {
                    foreach ($d in [IO.Directory]::GetDirectories($p)) { @{ Root = "$pf\dotnet"; Name = $n; Version = [IO.Path]::GetFileName($d) } }
                }
            }
        })

    # The registry task tree is much faster than Get-ScheduledTask; it needs administrator rights.
    $found = New-Object Collections.Generic.List[string]
    $complete = $true
    $tree = "$nt\Schedule\TaskCache\Tree"
    $stack = New-Object Collections.Generic.Stack[string]
    $stack.Push($tree)
    while ($stack.Count) {
        $p = $stack.Pop()
        try {
            $k = $hklm.OpenSubKey($p)
            if (-not $k) { if ($p -eq $tree) { $complete = $false }; continue }
            foreach ($n in $k.GetSubKeyNames()) {
                if ($IocTasks -contains $n) { $found.Add("$p\$n".Substring($tree.Length)) }
                $stack.Push("$p\$n")
            }
            $k.Close()
        }
        catch { $complete = $false }
    }
    # A hit is reported even from a partial walk; "nothing found" only counts when everything was readable.
    if ($found.Count -or $complete) { $facts.IocTasks = @($found) }

    $facts.OtherProducts = @(
        if (Test-Reg 'SOFTWARE\Microsoft\ExchangeServer\v15\Setup') { 'Exchange Server' }
        if (Test-Reg 'SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0\WSS') { 'SharePoint Server' }
        if (Test-Reg 'SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL') { 'SQL Server' }
    )

    # --- Web sites and PHP: IIS configuration, Apache services, well-known stacks ---
    $roots = New-Object Collections.Generic.List[string]
    $phpDirs = @{}   # folder -> is it wired to a web server?
    foreach ($r in $ExtraWebRoots) { if ($r) { $roots.Add($r) } }

    if ($facts.Iis) {
        try {
            $sys = "$win\System32"
            if ([IntPtr]::Size -eq 4 -and [IO.Directory]::Exists("$win\Sysnative")) { $sys = "$win\Sysnative" }
            $xml = New-Object Xml.XmlDocument
            $xml.Load("$sys\inetsrv\config\applicationHost.config")
            foreach ($n in $xml.SelectNodes('//system.applicationHost/sites/site/application/virtualDirectory/@physicalPath')) { $roots.Add([Environment]::ExpandEnvironmentVariables($n.Value)) }
            foreach ($n in $xml.SelectNodes('//fastCgi/application/@fullPath')) {
                $exe = [Environment]::ExpandEnvironmentVariables($n.Value).Trim('"')
                if ([IO.Path]::GetFileName($exe) -like 'php*.exe') { $phpDirs[[IO.Path]::GetDirectoryName($exe)] = $true }
            }
        }
        catch { $errors.Add("IIS site listesi okunamadı, PHP/WordPress kontrolü eksik (yönetici yetkisi gerekir): $($_.Exception.GetBaseException().Message)") }
    }

    $ignoreCase = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Multiline'
    $services = $hklm.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    $apacheRoots = @{}
    foreach ($n in $services.GetSubKeyNames()) {
        try { $image = [string](Get-Reg "SYSTEM\CurrentControlSet\Services\$n" 'ImagePath') } catch { continue }
        $m = [regex]::Match($image, '([a-z]:[^"]*?)\\bin\\(httpd|mysqld|mariadbd)\.exe', $ignoreCase)
        if ($m.Success) {
            if ($m.Groups[2].Value -eq 'httpd') { $apacheRoots[$m.Groups[1].Value] = $true; $facts.OtherProducts += 'Apache HTTP Server' }
            else { $facts.OtherProducts += 'MySQL/MariaDB' }
        }
        elseif ($image.IndexOf('nginx.exe', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $facts.OtherProducts += 'nginx' }
    }
    $facts.OtherProducts = @($facts.OtherProducts | Select-Object -Unique)
    $drive = $env:SystemDrive
    if ([IO.Directory]::Exists("$drive\xampp\apache")) { $apacheRoots["$drive\xampp\apache"] = $true }
    foreach ($a in @($apacheRoots.Keys)) {
        foreach ($pattern in "$a\conf\*.conf", "$a\conf\extra\*.conf", "$a\conf\sites-enabled\*.conf") {
            foreach ($file in (Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue)) {
                try { $text = [IO.File]::ReadAllText($file.FullName) } catch { $errors.Add("Apache config okunamadı: $($file.FullName)"); continue }
                foreach ($m in [regex]::Matches($text, '^[ \t]*(DocumentRoot|LoadModule[ \t]+php\w*)[ \t]+(?:"([^"\r\n]+)"|(\S+))', $ignoreCase)) {
                    $p = ($m.Groups[2].Value + $m.Groups[3].Value).Replace('${SRVROOT}', $a).Replace('/', '\')
                    if (-not [IO.Path]::IsPathRooted($p)) { $p = "$a\$p" }
                    if ($m.Groups[1].Value -eq 'DocumentRoot') { $roots.Add($p) } else { $phpDirs[[IO.Path]::GetDirectoryName($p)] = $true }
                }
            }
        }
    }
    foreach ($p in "$drive\wamp64\www", "$drive\wamp\www", "$drive\laragon\www") { if ([IO.Directory]::Exists($p)) { $roots.Add($p) } }

    $candidates = "$drive\php*", "$drive\tools\php*", "$drive\xampp\php", "$drive\wamp64\bin\php\php*", "$drive\wamp\bin\php\php*", "$drive\laragon\bin\php\php*",
        "$env:ProgramW6432\PHP", "$env:ProgramW6432\PHP\*", "${env:ProgramFiles(x86)}\PHP", "${env:ProgramFiles(x86)}\PHP\*"
    foreach ($d in (Get-Item -Path $candidates -ErrorAction SilentlyContinue)) { if ($d.PSIsContainer -and -not $phpDirs.ContainsKey($d.FullName)) { $phpDirs[$d.FullName] = $false } }
    $facts.Php = @(foreach ($d in $phpDirs.Keys) {
            $version = $null
            foreach ($f in 'php-cgi.exe', 'php.exe') {
                if ([IO.File]::Exists("$d\$f")) {
                    $i = [Diagnostics.FileVersionInfo]::GetVersionInfo("$d\$f")
                    $version = "$($i.FileMajorPart).$($i.FileMinorPart).$($i.FileBuildPart)"; break
                }
            }
            # A configured but deleted PHP is not a risk; skip folders without a binary.
            if ($version) { @{ Path = $d; Version = $version; InUse = $phpDirs[$d] } }
        })

    # WordPress: every site root plus two folder levels below it.
    $skip = 'wp-admin', 'wp-includes', 'wp-content', 'node_modules', 'vendor', '.git', 'App_Data'
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $facts.WordPress = @(foreach ($r in $roots) {
            if ($r.StartsWith('\\')) { $errors.Add("Ağ paylaşımı taranmadı, WordPress için elle kontrol edin: $r"); continue }
            $level = @($r.TrimEnd('\'))
            if ($level[0].EndsWith(':')) { $level = @("$($level[0])\") }
            for ($depth = 0; $depth -le 2 -and $level.Count; $depth++) {
                $next = New-Object Collections.Generic.List[string]
                foreach ($dir in $level) {
                    if (-not [IO.Directory]::Exists($dir) -or -not $seen.Add("$depth|$dir")) { continue }
                    try {
                        $vf = [IO.Path]::Combine($dir, 'wp-includes\version.php')
                        if ([IO.File]::Exists($vf) -and $seen.Add("wp|$dir")) {
                            $m = [regex]::Match([IO.File]::ReadAllText($vf), '\$wp_version\s*=\s*[''"]([^''"]+)')
                            $plugins = @()
                            $pluginDir = [IO.Path]::Combine($dir, 'wp-content\plugins')
                            if ([IO.Directory]::Exists($pluginDir)) {
                                $sets = @(, @([IO.Directory]::GetFiles($pluginDir, '*.php')))
                                foreach ($pd in [IO.Directory]::GetDirectories($pluginDir)) { $sets += , @([IO.Directory]::GetFiles($pd, '*.php')) }
                                $first = $true
                                foreach ($set in $sets) {
                                    foreach ($pf in $set) {
                                        # WordPress itself only reads the first 8 KB for the plugin header.
                                        $stream = [IO.File]::Open($pf, 'Open', 'Read', 'ReadWrite')
                                        try { $buffer = New-Object byte[] 8192; $length = $stream.Read($buffer, 0, 8192) } finally { $stream.Close() }
                                        $head = [Text.Encoding]::UTF8.GetString($buffer, 0, $length)
                                        if (-not [regex]::IsMatch($head, '^[ \t/*#@]*Plugin Name:', $ignoreCase)) { continue }
                                        $pv = [regex]::Match($head, '^[ \t/*#@]*Version:[ \t]*([^\s*]+)', $ignoreCase)
                                        $slug = if ($first) { [IO.Path]::GetFileName($pf) } else { [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($pf)) }
                                        $plugins += @{ Slug = $slug; Version = $(if ($pv.Success) { $pv.Groups[1].Value } else { '?' }) }
                                        if (-not $first) { break }
                                    }
                                    $first = $false
                                }
                            }
                            @{ Path = $dir; Version = $(if ($m.Success) { $m.Groups[1].Value } else { '' }); Plugins = $plugins }
                        }
                        if ($depth -lt 2) { foreach ($c in [IO.Directory]::GetDirectories($dir)) { if ($skip -notcontains [IO.Path]::GetFileName($c)) { $next.Add($c) } } }
                    }
                    catch { $errors.Add("Klasör okunamadı: $dir - $($_.Exception.GetBaseException().Message)") }
                }
                $level = @($next)
            }
        })

    if ($UpdateMode -ne 'Skip') {
        $scan = $facts.UpdateScan
        try {
            $policy = 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            if ((Get-Reg "$policy\AU" 'UseWUServer') -eq 1) { $scan.Wsus = [string](Get-Reg $policy 'WUServer') }
            $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
            $searcher.Online = $UpdateMode -eq 'Online'
            $result = $searcher.Search('IsInstalled=0')
            if ($result.ResultCode -ne 2) { throw "Arama tamamlanamadı (ResultCode $($result.ResultCode))." }
            if ($UpdateMode -eq 'Online') { $scan.Date = [datetime]::UtcNow }
            else {
                # Documented as UTC, but delivered with an unspecified kind.
                $last = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate
                if ($last) { $scan.Date = [datetime]::SpecifyKind($last, 'Utc') }
            }
            $facts.Updates = @(foreach ($u in $result.Updates) {
                    $class = ''
                    # Category names are localized, the ids are not.
                    foreach ($c in $u.Categories) { if ($c.Type -eq 'UpdateClassification') { $class = "$($c.CategoryID)".ToLowerInvariant() } }
                    @{
                        Title      = [string]$u.Title
                        Kbs        = @(foreach ($kb in $u.KBArticleIDs) { "$kb" })
                        Severity   = [string]$u.MsrcSeverity
                        Class      = $class
                        Published  = $u.LastDeploymentChangeTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                        Downloaded = [bool]$u.IsDownloaded
                        Hidden     = [bool]$u.IsHidden
                        Optional   = [bool]$u.BrowseOnly
                    }
                })
        }
        catch { $facts.Updates = $null; $scan.Error = $_.Exception.GetBaseException().Message }
    }
    $facts.Errors = @($errors)
    $facts
}

# ---------------------------------------------------------------------------------------------
# Evaluation: facts + catalog -> findings. No system access here, so it can be tested with mock facts.
# ---------------------------------------------------------------------------------------------
function Get-Prop($Object, [string]$Name) {
    if ($null -ne $Object) { $p = $Object.PSObject.Properties[$Name]; if ($p) { $p.Value } }
}

# Returns 'yes', 'no', 'unknown' or 'na' for an OS fix.
# Hotpatch revisions are lower than the full update of the same month, and a newer NON-hotpatch build can sit
# between them without the fix. So the kind of the running build decides which number to compare with.
function Test-OsFix([int]$Revision, $Full, $Hot, $Builds) {
    $known = Get-Prop $Builds "$Revision"
    if ($known -and $known.type -ceq 'hot' -and $null -ne $Hot) { if ($Revision -ge $Hot) { return 'yes' } else { return 'no' } }
    if ($null -eq $Full) { return 'na' }
    if ($Revision -ge $Full) { return 'yes' }
    if (-not $known -and $null -ne $Hot -and $Revision -ge $Hot) { return 'unknown' }
    'no'
}

# Callers provide $Facts through dynamic scoping.
function New-Finding([string]$Id, [string]$Title, [string]$Status, [string]$Evidence, $Kb, [string[]]$Fix = @(), [bool]$Exploited, $Cvss, [string]$Exposure, [string[]]$Refs = @()) {
    [pscustomobject]@{
        Computer = $Facts.Computer; Id = $Id; Title = $Title; Status = $Status; Exploited = $Exploited; Cvss = $Cvss
        Exposure = $Exposure; Evidence = $Evidence; Kb = $Kb; OfferedKb = $null
        Fix = @($Fix | Where-Object { $_ }); References = @($Refs); Updates = @(); Releases = @()
    }
}

# Builds the "since the last installed update" list: the installed one first, then everything released after it.
# $Entries: catalog updates that apply to this server, each with Number (comparable), Version, kb, date, total, critical, exploited.
function Get-ReleaseList($Facts, $Entries, [int]$Have, [string]$HaveVersion, [string]$PackageKind) {
    $fresh = $null -ne $Facts.Updates -and $Facts.UpdateScan.Date -and ([datetime]::UtcNow - $Facts.UpdateScan.Date).TotalDays -le 7
    $installed = $null; $pendingUpTo = 0
    foreach ($p in $Facts.Packages) {
        if ($p.Kind -cne $PackageKind) { continue }
        if ($p.Pending) { if ($p.Revision -gt $pendingUpTo) { $pendingUpTo = $p.Revision } }
        elseif ($p.Revision -eq $Have) { $installed = $p.Time.ToLocalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
    }
    $current = $Entries | Where-Object { $_.Number -eq $Have } | Select-Object -First 1
    [pscustomobject]@{
        Status = 'Installed'; Kb = $(if ($current) { $current.Kb }); Version = $HaveVersion; Published = $(if ($current) { $current.Date }); Installed = $installed
        Level = $null; Total = $null; Critical = $null; Exploited = @(); Offered = $null
    }
    foreach ($e in ($Entries | Where-Object { $_.Number -gt $Have } | Sort-Object Number)) {
        $offered = $null
        if ($fresh) { $offered = [bool]@($Facts.Updates | Where-Object { $_.Kbs -ccontains $e.Kb }).Count }
        [pscustomobject]@{
            Status = $(if ($e.Number -le $pendingUpTo) { 'RestartRequired' } else { 'Missing' }); Kb = $e.Kb; Version = $e.Version; Published = $e.Date; Installed = $null
            Level = $(if (@($e.Exploited).Count) { 'Exploited' } elseif ($e.Critical) { 'Critical' } else { 'Important' })
            Total = $e.Total; Critical = $e.Critical; Exploited = @($e.Exploited); Offered = $offered
        }
    }
}
function New-ReleaseEntry([int]$Number, [string]$Version, $Source) {
    [pscustomobject]@{ Number = $Number; Version = $Version; Kb = $Source.kb; Date = (Get-Prop $Source 'date'); Total = (Get-Prop $Source 'total'); Critical = (Get-Prop $Source 'critical'); Exploited = @(Get-Prop $Source 'exploited' | Where-Object { $_ }) }
}
function Get-NetFamily([version]$Version) { if ($Version.Minor -lt 8) { '4.7' } elseif ($Version.Build -ge 9000) { '4.8.1' } else { '4.8' } }

function Get-Finding($Facts, $Catalog, $Guidance) {
    $findings = @(Get-SecurityFinding $Facts $Catalog $Guidance)
    $findings
    if ($Facts.UpdateScan.Mode -cne 'Skip') { Get-UpdateFinding $Facts $Catalog $findings }
}

# Order = priority in the report.
$UpdateLevels = [ordered]@{
    Exploited = 'İSTİSMAR EDİLİYOR'; Critical = 'KRİTİK'; Important = 'ÖNEMLİ'; Security = 'GÜVENLİK (derecesiz)'
    Moderate = 'ORTA'; Low = 'DÜŞÜK'; Other = 'DİĞER'
}
$UpdateClasses = @{
    '0fa1201d-4330-4fa8-8ae9-b877473b6441' = 'güvenlik'
    'e6cf1350-c01b-414d-a61f-263d14d133b4' = 'kritik hata düzeltmesi (güvenlik dışı)'
    'e0789628-ce08-4437-be74-2495b842f43b' = 'tanım güncellemesi'
    'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0' = 'sürücü'
    '28bc880e-0592-4cbf-8f95-c79b17911d5f' = 'toplu güncelleme'
    'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83' = 'güncelleme'
    'b54e7d24-7add-428f-8b75-90a396fa584f' = 'özellik paketi'
    '68c5b0a3-d1a6-4553-ae49-01d3a7827828' = 'service pack'
    '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' = 'sürüm yükseltme'
}

# Rates the not installed updates and links them to the open findings (sets OfferedKb on those).
function Get-UpdateFinding($Facts, $Catalog, $Findings) {
    $row = @{ Id = 'UPDATES'; Title = 'Windows Update/WSUS''ta bekleyen güncellemeler' }
    $scan = $Facts.UpdateScan
    if ($null -eq $Facts.Updates) { New-Finding @row -Status 'Unknown' -Evidence "Güncelleme listesi alınamadı: $($scan.Error)" -Fix 'Windows Update servisinin (wuauserv) çalıştığını doğrulayın ve yönetici olarak yeniden deneyin.'; return }

    $kind = if ("$($Facts.InstallationType)" -ceq 'Client') { 'client' } else { 'server' }
    $osKey = "$kind-$($Facts.Build)"
    $os = Get-Prop $Catalog.os $osKey
    $open = @{}
    foreach ($f in $Findings) { if ($f.Exploited -and $f.Status -ceq 'Vulnerable') { $open[$f.Id] = $f } }

    $updates = @(foreach ($u in $Facts.Updates) {
            $cves = @(); $catalogCritical = $false
            foreach ($cve in $Catalog.cves) {
                if (-not $open.ContainsKey($cve.id)) { continue }
                foreach ($x in $cve.netfx) { if ($x.os -ceq $osKey -and $u.Kbs -ccontains $x.kb) { $cves += $cve.id; break } }
            }
            if ($os) {
                foreach ($b in $os.builds.PSObject.Properties) {
                    if ($u.Kbs -cnotcontains $b.Value.kb) { continue }
                    # A cumulative update also contains every older fix of the same kind (full / hotpatch).
                    $type = $b.Value.type
                    foreach ($cve in $Catalog.cves) {
                        $fix = Get-Prop (Get-Prop $cve.os $osKey) $type
                        if ($fix -and $open.ContainsKey($cve.id) -and [int]$b.Name -ge $fix.rev) { $cves += $cve.id }
                    }
                    foreach ($g in $os.fixes) { $r = $g.$type; if ($null -ne $r -and $g.critical -and $r -le [int]$b.Name -and $null -ne $Facts.Revision -and $r -gt $Facts.Revision) { $catalogCritical = $true } }
                }
            }
            $cves = @($cves | Select-Object -Unique)
            $level = if ($cves.Count) { 'Exploited' }
            elseif ($u.Severity -cin 'Critical', 'Important', 'Moderate', 'Low') { $u.Severity }
            elseif ($catalogCritical) { 'Critical' }
            elseif ($u.Class -ceq '0fa1201d-4330-4fa8-8ae9-b877473b6441') { 'Security' }
            else { 'Other' }
            foreach ($id in $cves) { if ($u.Kbs.Count) { $open[$id].OfferedKb = @($u.Kbs)[0] } }
            $class = $UpdateClasses[$u.Class]
            [pscustomobject]@{
                Level = $level; Title = $u.Title; Kbs = @($u.Kbs); Type = $(if ($class) { $class } else { 'diğer' }); Published = $u.Published
                Cves = $cves; Downloaded = $u.Downloaded; Hidden = $u.Hidden; Optional = $u.Optional
            }
        })
    $order = @($UpdateLevels.Keys)
    $updates = @($updates | Sort-Object @{ E = { $order.IndexOf($_.Level) } }, @{ E = { $_.Published }; Descending = $true }, Title)

    $inv = [Globalization.CultureInfo]::InvariantCulture
    $age = if ($scan.Date) { ([datetime]::UtcNow - $scan.Date).TotalDays }
    $stale = $null -eq $age -or $age -gt 7
    $when = if ($null -eq $age) { 'Windows Update taraması hiç yapılmamış görünüyor.' } else { "Son Windows Update taraması: $($scan.Date.ToLocalTime().ToString('yyyy-MM-dd HH:mm', $inv))." }
    if ($scan.Wsus) { $when += " Kaynak: WSUS ($($scan.Wsus)); WSUS'ta onaylanmamış güncellemeler burada görünmez." }
    $refresh = if ($stale) { 'Liste güncel olmayabilir; -CheckWindowsUpdate ile online tarama yapın.' }
    $counts = @(foreach ($l in $order) { $n = @($updates | Where-Object { $_.Level -ceq $l }).Count; if ($n) { "$n $($UpdateLevels[$l])" } }) -join ', '
    $security = @($updates | Where-Object { $_.Level -cne 'Other' }).Count

    # An empty list next to missing releases means "not offered", not "nothing to do".
    $notOffered = @($Findings | ForEach-Object { $_.Releases } | Where-Object { $_.Status -ceq 'Missing' }).Count

    $finding = if ($security) { New-Finding @row -Status 'Vulnerable' -Evidence "$counts. $when" -Fix @('Aşağıdaki listeyi üstten başlayarak kurun.', $refresh) }
    elseif ($stale) { New-Finding @row -Status 'Unknown' -Evidence "$(if ($counts) { "$counts. " })$when" -Fix $refresh }
    elseif ($notOffered) { New-Finding @row -Status 'Info' -Evidence "Windows Update/WSUS güvenlik güncellemesi sunmuyor, ancak yayınlanmış ve kurulmamış güncellemeler var (aşağıdaki listeler). $when" -Fix 'WSUS onaylarını kontrol edin veya güncellemeleri elle kurun.' }
    elseif ($updates.Count) { New-Finding @row -Status 'Info' -Evidence "Bekleyen güvenlik güncellemesi yok. $counts. $when" }
    else { New-Finding @row -Status 'Clean' -Evidence "Bekleyen güncelleme yok. $when" }
    $finding.Updates = $updates
    $finding
}

# The helpers nested here are also used by Get-NetFxFinding through dynamic scoping.
function Get-SecurityFinding($Facts, $Catalog, $Guidance) {
    $kind = if ("$($Facts.InstallationType)" -ceq 'Client') { 'client' } else { 'server' }
    $osKey = "$kind-$($Facts.Build)"
    $os = Get-Prop $Catalog.os $osKey
    $osName = if ($os) { $os.name } else { "Windows build $($Facts.Build)" }
    $rev = $Facts.Revision
    $running = "$osName, build $($Facts.Build).$rev"
    $hotRunning = $false
    if ($os) { $b = Get-Prop $os.builds "$rev"; $hotRunning = [bool]($b -and $b.type -ceq 'hot') }

    function Get-InstallStep([string]$Kb, [string]$What) {
        "$What için KB$Kb veya daha yeni bir kümülatif güncelleme kurun: https://catalog.update.microsoft.com/Search.aspx?q=KB$Kb"
    }
    function Test-PendingRevision([string]$PackageKind, [int]$Minimum) {
        foreach ($p in $Facts.Packages) { if ($p.Kind -ceq $PackageKind -and $p.Pending -and $p.Revision -ge $Minimum) { return $true } }
        $false
    }
    # An install time long after boot means "installed in this session, not restarted since".
    # Servicing stamps the time some minutes AFTER the finalizing boot, hence the tolerance.
    function Test-InstalledAfterBoot([string]$PackageKind) {
        if ($null -eq $Facts.Boot) { return $false }
        foreach ($p in $Facts.Packages) {
            if ($p.Kind -ceq $PackageKind -and -not $p.Pending -and ($p.Time - $Facts.Boot).TotalMinutes -gt 60) { return $true }
        }
        $false
    }

    # --- Operating system support and cumulative update ---
    $eol = Get-Prop $Guidance.osEol $osKey
    if ($eol) {
        $over = [datetime]::ParseExact($eol.date, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -lt (Get-Date)
        New-Finding -Id 'OS-EOL' -Title 'İşletim sistemi desteği' -Status $(if ($over) { 'NoFix' } else { 'Info' }) `
            -Evidence "$osName destek bitişi: $($eol.date). $($eol.note)" -Fix 'Windows Server 2022 veya 2025 geçişi planlayın; destek bittiyse geçene kadar sunucuyu internetten izole edin.'
    }
    $cu = @{ Id = 'OS-CU'; Title = 'Windows kümülatif güncelleme' }
    if (-not $os -or $null -eq $rev) {
        New-Finding @cu -Status 'Unknown' -Evidence "$running katalogda yok veya revizyon okunamadı." -Fix 'Update-Catalog.ps1 ile kataloğu yenileyin veya build numarasını MSRC üzerinden elle doğrulayın.'
    }
    else {
        $missing = 0; $critical = 0; $unsure = 0; $latest = 0
        foreach ($f in $os.fixes) {
            switch (Test-OsFix $rev $f.full $f.hot $os.builds) {
                'no' { $missing += $f.total; $critical += $f.critical }
                'unknown' { $unsure += $f.total }
            }
        }
        $wanted = if ($hotRunning) { 'hot' } else { 'full' }
        foreach ($p in $os.builds.PSObject.Properties) { if ($p.Value.type -ceq $wanted -and [int]$p.Name -gt $latest) { $latest = [int]$p.Name } }
        $cu.Kb = (Get-Prop $os.builds "$latest").kb
        # A hotpatch server also needs the quarterly full updates, i.e. those without a hotpatch counterpart.
        $entries = @(foreach ($p in $os.builds.PSObject.Properties) {
                if ($p.Value.type -ceq 'full' -and $hotRunning) {
                    $same = @($os.fixes | Where-Object { $_.full -eq [int]$p.Name })
                    if (-not $same.Count -or @($same | Where-Object { $null -ne $_.hot }).Count) { continue }
                }
                elseif ($p.Value.type -ceq 'hot' -and -not $hotRunning) { continue }
                New-ReleaseEntry ([int]$p.Name) "$($Facts.Build).$($p.Name)" $p.Value
            })
        $releases = @(Get-ReleaseList $Facts $entries $rev "$($Facts.Build).$rev" 'os')
        $oldest = ($entries | Sort-Object Number | Select-Object -First 1)
        $gap = if ($oldest -and $rev -lt $oldest.Number) { " Sunucu kataloğun başlangıcından ($($oldest.Date)) daha eski; öncesindeki güncellemeler listede yok." }
        $text = "$running. Son güvenlik build'i $($Facts.Build).$latest (KB$($cu.Kb))."
        $cuFindings = if ($missing) {
            $text += " Eksik: $missing CVE ($critical kritik).$gap"
            if (Test-PendingRevision 'os' $latest) { New-Finding @cu -Status 'RestartRequired' -Evidence $text -Fix 'Güncelleme kurulmuş, etkinleşmesi için sunucuyu yeniden başlatın.' }
            else { New-Finding @cu -Status 'Vulnerable' -Evidence $text -Fix (Get-InstallStep $cu.Kb $osName) }
        }
        elseif ($unsure) { New-Finding @cu -Status 'Unknown' -Evidence "$text Çalışan build katalogda yok." -Fix 'Update-Catalog.ps1 ile kataloğu yenileyin; hotpatch kullanılıyorsa update geçmişini elle doğrulayın.' }
        else { New-Finding @cu -Status 'Patched' -Evidence $text }
        $cuFindings.Releases = $releases
        $cuFindings
    }

    # --- .NET Framework cumulative updates (Server 2016 gets the 4.6.2-4.7.2 ones inside the OS update) ---
    $web = @($Facts.SystemWeb | ForEach-Object { [version]$_.Version } | Where-Object { $_.Major -eq 4 } | Sort-Object)
    if ($web.Count) {
        $family = Get-NetFamily $web[-1]
        $entries = @(foreach ($x in $Catalog.netfx) {
                if ($x.os -cne $osKey -or $x.family -cne $family) { continue }
                if ($os -and @($os.builds.PSObject.Properties | Where-Object { $_.Value.kb -ceq $x.kb }).Count) { continue }
                New-ReleaseEntry $x.number "$(if ($x.v4) { $x.v4 } else { 'sürüm bilgisi yok' })" $x
            })
        if ($entries.Count) {
            # Not every update replaces every file, so take the newest number seen in the files and the servicing store.
            $have = $web[-1].Build
            if ($Facts.Clr -and ([version]$Facts.Clr).Build -gt $have) { $have = ([version]$Facts.Clr).Build }
            foreach ($p in $Facts.Packages) { if ($p.Kind -ceq 'netfx' -and -not $p.Pending -and $p.Revision -gt $have) { $have = $p.Revision } }
            $haveVersion = "$($web[-1].Major).$($web[-1].Minor).$have.0"
            $releases = @(Get-ReleaseList $Facts $entries $have $haveVersion 'netfx')
            $behind = @($releases | Where-Object { $_.Status -cne 'Installed' })
            $last = ($entries | Sort-Object Number)[-1]
            $row = @{ Id = 'NETFX-CU'; Title = ".NET Framework $(if ($family -ceq '4.7') { '4.6.2-4.7.2' } else { $family }) kümülatif güncelleme"; Kb = $last.Kb }
            $text = "Kurulu sürüm $haveVersion. Son güvenlik sürümü $($last.Version) (KB$($last.Kb))."
            $finding = if (-not $behind.Count) { New-Finding @row -Status 'Patched' -Evidence $text }
            elseif ($behind[-1].Status -ceq 'RestartRequired') { New-Finding @row -Status 'RestartRequired' -Evidence $text -Fix 'Güncelleme kurulmuş, etkinleşmesi için sunucuyu yeniden başlatın.' }
            else { New-Finding @row -Status 'Vulnerable' -Evidence "$text Eksik güncelleme sayısı: $($behind.Count)." -Fix (Get-InstallStep $last.Kb '.NET Framework') }
            $finding.Releases = $releases
            $finding
        }
    }

    # --- Exploited CVEs ---
    foreach ($cve in $Catalog.cves) {
        $g = Get-Prop $Guidance.cves $cve.id
        $title = $cve.title; $refs = @("https://msrc.microsoft.com/update-guide/vulnerability/$($cve.id)"); $extra = @(); $exposure = ''
        if ($g) {
            $title = "$($g.alias) - $title"; $refs = @($g.refs); $extra = @($g.mitigation) + @($g.postPatch)
            $exposure = switch ($g.requires) {
                'aspnet' {
                    if ($Facts.Iis -and $Facts.AspNet) { 'IIS + ASP.NET kurulu, doğrudan etkileniyor' }
                    elseif ($Facts.Iis) { 'IIS kurulu, ASP.NET özelliği görünmüyor; risk daha düşük' }
                    else { 'IIS kurulu değil; risk daha düşük' }
                }
                'iis' { if ($Facts.Iis) { 'IIS kurulu, doğrudan etkileniyor' } else { 'IIS kurulu değil; risk daha düşük' } }
                'httpsys' { if ($Facts.Iis) { 'IIS kurulu, doğrudan etkileniyor' } else { 'IIS yok, ama HTTP.sys kullanan başka servisler olabilir' } }
            }
        }
        $common = @{ Id = $cve.id; Title = $title; Exploited = $true; Cvss = $cve.cvss; Exposure = $exposure; Refs = $refs }

        if ($g -and @($g.noFixOs) -ccontains $osKey) {
            New-Finding @common -Status 'NoFix' -Evidence "Microsoft $osName için bu açığa yama yayınlamadı." -Fix (@('Desteklenen bir Windows Server sürümüne geçin veya sunucuyu ağdan izole edin.') + @($g.mitigation))
            continue
        }

        $osFix = Get-Prop $cve.os $osKey
        if ($osFix) {
            $full = Get-Prop $osFix 'full'; $hot = Get-Prop $osFix 'hot'
            $target = if ($hotRunning -and $hot) { $hot } elseif ($full) { $full } else { $hot }
            $common.Kb = $target.kb
            $need = "$running. Düzeltilen build $($Facts.Build).$($target.rev) (KB$($target.kb))."
            $verdict = if ($null -eq $rev) { 'unknown' } else { Test-OsFix $rev (Get-Prop $full 'rev') (Get-Prop $hot 'rev') $os.builds }
            switch ($verdict) {
                'yes' { New-Finding @common -Status 'Patched' -Evidence $need }
                'no' {
                    if (Test-PendingRevision 'os' $target.rev) { New-Finding @common -Status 'RestartRequired' -Evidence "$need Güncelleme kurulmuş, restart bekliyor." -Fix (@('Sunucuyu yeniden başlatın.') + $extra) }
                    else { New-Finding @common -Status 'Vulnerable' -Evidence $need -Fix (@(Get-InstallStep $target.kb $osName) + $extra) }
                }
                'unknown' { New-Finding @common -Status 'Unknown' -Evidence "$need Çalışan build katalogda yok." -Fix 'Kurulu güncellemeleri elle doğrulayın.' }
            }
            continue
        }

        $fixes = @($cve.netfx | Where-Object { $_.os -ceq $osKey })
        if ($g -and $g.systemWeb) {
            if ($fixes.Count) { Get-NetFxFinding $Facts $fixes $os $common $extra }
            else { New-Finding @common -Status 'Unknown' -Evidence "$osName için katalogda .NET Framework düzeltmesi yok." -Fix 'MSRC sayfasından elle doğrulayın.' }
        }
        elseif ($fixes.Count) {
            # The file to compare is not known for this CVE, so never claim "patched".
            New-Finding @common -Status 'Unknown' -Kb $fixes[0].kb -Evidence '.NET Framework açığı; kontrol edilecek dosya guidance.json içinde tanımlı değil.' -Fix (Get-InstallStep $fixes[0].kb '.NET Framework')
        }
    }

    # --- .NET (Core) runtimes: apps roll forward to the newest patch, so only that one counts per channel ---
    $channels = @{}
    foreach ($r in $Facts.Runtimes) {
        if ($r.Version -cnotmatch '^(\d+\.\d+)\.\d+$') { continue }
        $k = "$($Matches[1])|$($r.Name)|$($r.Root)"
        if (-not $channels.ContainsKey($k) -or [version]$r.Version -gt $channels[$k]) { $channels[$k] = [version]$r.Version }
    }
    # One row per channel and version, listing where that version is the newest one.
    $rows = @{}
    foreach ($k in ($channels.Keys | Sort-Object)) {
        $channel, $name, $root = $k.Split('|')
        $rowKey = "$channel|$($channels[$k])"
        if (-not $rows.ContainsKey($rowKey)) { $rows[$rowKey] = @() }
        if ($rows[$rowKey] -cnotcontains $root) { $rows[$rowKey] += $root }
    }
    foreach ($k in ($rows.Keys | Sort-Object)) {
        $channel, $have = $k.Split('|')
        $have = [version]$have
        $info = Get-Prop $Catalog.dotnet $channel
        $row = @{ Id = ".NET $channel"; Title = "runtime $have ($($rows[$k] -join ', '))" }
        if (-not $info) { New-Finding @row -Status 'Unknown' -Evidence "Kurulu $have; kanal katalogda yok." -Fix 'Update-Catalog.ps1 ile kataloğu yenileyin.'; continue }
        $behind = 0; $cveCount = 0
        foreach ($s in $info.security) { if ([version]$s.version -gt $have) { $behind++; $cveCount += $s.cves } }
        $download = "https://dotnet.microsoft.com/download/dotnet/$channel"
        if ($info.phase -ceq 'eol') {
            $text = "Kurulu $have. .NET $channel desteği $($info.eol) tarihinde bitti, yeni açıklar için yama çıkmıyor."
            $steps = @("Uygulamaları desteklenen bir sürüme (ör. .NET 10 LTS) taşıyın, sonra .NET $channel runtime'ını kaldırın.")
            if ($behind) { $text += " Yayınlanmış son sürüm $($info.latest) da kurulu değil ($cveCount CVE)."; $steps += "Geçiş bitene kadar en az $($info.latest) kurun: $download" }
            New-Finding @row -Status 'NoFix' -Evidence $text -Fix $steps
        }
        elseif ($behind) {
            New-Finding @row -Status 'Vulnerable' -Evidence "Kurulu en yeni sürüm $have, güncel sürüm $($info.latest) ($($info.date)). Eksik: $cveCount CVE." `
                -Fix @("$($info.latest) runtime / Hosting Bundle kurun: $download", 'Kurulumdan sonra ilgili app pool ve servisleri yeniden başlatın. Self-contained uygulamaları yeniden publish edin.')
        }
        else { New-Finding @row -Status 'Patched' -Evidence "Kurulu en yeni sürüm $have." }
    }

    Get-PhpFinding $Facts $Catalog.php
    Get-WordPressFinding $Facts $Catalog.wordpress

    # --- Signs of compromise, pending restart, coverage notes ---
    $ioc = @{ Id = 'IOC-TASK'; Title = 'Bilinen NemesIIS solucan görevleri' }
    if ($null -eq $Facts.IocTasks) { New-Finding @ioc -Status 'Unknown' -Evidence 'Zamanlanmış görevler okunamadı.' -Fix 'PowerShell''i yönetici olarak açıp yeniden çalıştırın.' }
    elseif (@($Facts.IocTasks).Count) {
        New-Finding @ioc -Status 'Compromised' -Evidence "Bulunan görevler: $(@($Facts.IocTasks) -join ', ')." `
            -Fix 'Sunucuyu ağdan izole edin, hiçbir şeyi silmeden önce kanıtları (disk, bellek, event log) saklayın ve olay müdahale sürecini başlatın.'
    }
    else { New-Finding @ioc -Status 'Clean' -Evidence 'Bilinen görev adları yok. Bu, sunucunun ele geçirilmediğini kanıtlamaz.' }
    if ($Facts.RebootPending) { New-Finding -Id 'REBOOT' -Title 'Bekleyen restart' -Status 'RestartRequired' -Evidence 'Windows bekleyen bir yeniden başlatma bildiriyor.' -Fix 'Sunucuyu yeniden başlatıp taramayı tekrarlayın.' }
    if (@($Facts.OtherProducts).Count) { New-Finding -Id 'COVERAGE' -Title 'Kapsam dışı ürünler' -Status 'Info' -Evidence "Kurulu: $(@($Facts.OtherProducts) -join ', '). Bu ürünlerin kendi açıkları kontrol edilmedi." -Fix 'Güncel durumlarını MSRC üzerinden ayrıca doğrulayın.' }
    foreach ($e in $Facts.Errors) { New-Finding -Id 'ERROR' -Title 'Veri toplama hatası' -Status 'Unknown' -Evidence $e }
}

function Get-NetFxFinding($Facts, $Fixes, $Os, $Common, $Extra) {
    $old = @(); $checked = @(); $kbs = @(); $want = @()
    foreach ($file in $Facts.SystemWeb) {
        $v = [version]$file.Version
        $fix = $null; $required = $null
        if ($v.Major -eq 2) {
            $fix = $Fixes | Where-Object { $_.v2 } | Select-Object -First 1
            if ($fix) { $required = [version]$fix.v2 }
        }
        else {
            $family = Get-NetFamily $v
            $fix = $Fixes | Where-Object { $_.family -ceq $family } | Select-Object -First 1
            if ($fix) { $required = [version]$fix.v4 }
        }
        if (-not $fix) { New-Finding @Common -Status 'Unknown' -Evidence "$($file.Path) ($v) için katalogda düzeltme yok." -Fix 'Desteklenen bir .NET Framework sürümüne (4.8 / 4.8.1) geçin.'; return }
        $ok = $v -ge $required
        if (-not $ok -and $v.Major -eq 4 -and $v.Minor -lt 7 -and $Os -and $null -ne $Facts.Revision) {
            # Server 2016 gets the 4.6.2-4.7.2 fix through the OS cumulative update; 4.6.x files may keep their own numbering.
            foreach ($b in $Os.builds.PSObject.Properties) { if ($b.Value.kb -ceq $fix.kb -and $Facts.Revision -ge [int]$b.Name) { $ok = $true } }
        }
        $checked += "$v"
        if (-not $ok) { $old += "$($file.Path) = $v"; $kbs += $fix.kb; $want += $required }
    }
    if (-not $checked.Count) { New-Finding @Common -Status 'Unknown' -Evidence 'System.Web.dll bulunamadı.' -Fix '.NET Framework kurulumunu elle doğrulayın.'; return }
    if ($old.Count) {
        $kbs = @($kbs | Select-Object -Unique)
        $text = "Eski System.Web.dll: $($old -join '; '). Gereken sürüm: $(@($want | ForEach-Object { "$_" } | Select-Object -Unique) -join ' / ')."
        $v4 = @($want | Where-Object { $_.Major -eq 4 })
        if ($v4.Count -and (Test-PendingRevision 'netfx' $v4[0].Build)) { New-Finding @Common -Kb $kbs[0] -Status 'RestartRequired' -Evidence "$text Güncelleme kurulmuş, restart bekliyor." -Fix (@('Sunucuyu yeniden başlatın.') + $Extra) }
        else { New-Finding @Common -Kb $kbs[0] -Status 'Vulnerable' -Evidence $text -Fix (@($kbs | ForEach-Object { Get-InstallStep $_ '.NET Framework' }) + $Extra) }
        return
    }
    $text = "Tüm System.Web.dll kopyaları güncel ($(@($checked | Select-Object -Unique) -join ', '))."
    if (Test-InstalledAfterBoot 'netfx') { New-Finding @Common -Status 'RestartRequired' -Evidence "$text Ancak güncelleme son açılıştan sonra kurulmuş; çalışan süreçler eski DLL'i kullanıyor olabilir." -Fix (@('Sunucuyu yeniden başlatın.') + $Extra) }
    else { New-Finding @Common -Status 'Patched' -Evidence $text }
}

function Get-MatchingCve($Cves, [version]$Version) {
    foreach ($c in $Cves) {
        foreach ($r in $c.ranges) {
            $from = [version]$(if ("$($r.from)".Contains('.')) { "$($r.from)" } else { "$($r.from).0" })
            $to = [version]"$($r.to)"
            if ($Version -ge $from -and ($Version -lt $to -or ($r.inclusive -and $Version -eq $to))) { $c; break }
        }
    }
}
function Get-TopScore($Cves) { $top = $null; foreach ($c in $Cves) { if ($c.cvss -gt $top) { $top = $c.cvss } }; $top }

function Get-PhpFinding($Facts, $Catalog) {
    foreach ($p in $Facts.Php) {
        $have = [version]$p.Version
        $branch = "$($have.Major).$($have.Minor)"
        $info = Get-Prop $Catalog.branches $branch
        $exposure = if ($p.InUse) { 'Web sunucusuna bağlı, doğrudan etkileniyor' } else { 'Diskte bulundu, web sunucusu bağlantısı tespit edilmedi; kullanılmıyorsa silin' }
        $hits = @(Get-MatchingCve $Catalog.cves $have)
        $row = @{ Id = "PHP $branch"; Title = "sürüm $have ($($p.Path))"; Exposure = $exposure; Exploited = [bool]$hits.Count; Cvss = (Get-TopScore $hits) }
        if ($hits.Count) { $row.Refs = @($hits | ForEach-Object { "https://www.cve.org/CVERecord?id=$($_.id)" }) }
        if (-not $info) { New-Finding @row -Status 'Unknown' -Evidence "PHP $branch katalogda yok." -Fix 'Update-Catalog.ps1 ile kataloğu yenileyin.'; continue }

        $known = if ($hits.Count) { " İstismar edilen açıklar: $(@($hits | ForEach-Object { $_.id }) -join ', ')." } else { '' }
        $install = "PHP $($info.latest) kurun (https://windows.php.net/download/), php.ini ve extension ayarlarını taşıyın, ardından app pool'u veya web sunucusunu yeniden başlatın."
        $days = ([datetime]::ParseExact($info.eol, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) - (Get-Date).Date).TotalDays
        $newer = @($info.security | Where-Object { $_ -and [version]$_ -gt $have })
        if ($days -lt 0) {
            New-Finding @row -Status 'NoFix' -Evidence "PHP $branch desteği $($info.eol) tarihinde bitti.$known CVE kayıtları destek dışı sürümleri çoğu zaman listelemez; yeni açıklardan etkilendiğini varsayın." `
                -Fix 'Uygulamanın desteklediği güncel bir PHP dalına (8.4 veya üstü) geçin.'
        }
        elseif ($newer.Count) { New-Finding @row -Status 'Vulnerable' -Evidence "Son sürüm $($info.latest). Eksik güvenlik sürümü sayısı: $($newer.Count).$known" -Fix $install }
        elseif ($days -le 60) { New-Finding @row -Status 'Info' -Evidence "Güncel, ancak PHP $branch desteği $($info.eol) tarihinde bitiyor." -Fix 'PHP 8.4 veya üstüne geçiş planlayın.' }
        else { New-Finding @row -Status 'Patched' -Evidence "Eksik güvenlik sürümü yok. Daldaki son sürüm $($info.latest)." }
    }
}

function Get-WordPressFinding($Facts, $Catalog) {
    foreach ($w in $Facts.WordPress) {
        $row = @{ Id = 'WP-CORE'; Title = "WordPress $($w.Version) ($($w.Path))" }
        if ($w.Version -cnotmatch '^\d+\.\d+(\.\d+)?$') { New-Finding @row -Status 'Unknown' -Evidence 'Sürüm okunamadı veya kararlı bir sürüm değil.' -Fix 'Siteyi kararlı son sürüme güncelleyin.' }
        else {
            # WordPress writes "7.2", not "7.2.0"; [version] would treat those as different.
            $have = [version]$(if ($w.Version.Split('.').Count -eq 2) { "$($w.Version).0" } else { $w.Version })
            $latest = [version]$(if ($Catalog.latest.Split('.').Count -eq 2) { "$($Catalog.latest).0" } else { $Catalog.latest })
            if ($w.Version -ceq $Catalog.latest) { New-Finding @row -Status 'Patched' -Evidence 'Son sürüm.' }
            elseif ($have -gt $latest) { New-Finding @row -Status 'Unknown' -Evidence "Katalogdaki son sürümden ($($Catalog.latest)) daha yeni." -Fix 'Update-Catalog.ps1 ile kataloğu yenileyin.' }
            elseif (@($Catalog.safe) -ccontains $w.Version) { New-Finding @row -Status 'Info' -Evidence "Bilinen core açığı yok, ancak eski bir dal. Son sürüm $($Catalog.latest)." -Fix "WordPress $($Catalog.latest) sürümüne geçiş planlayın." }
            else {
                $hits = @(Get-MatchingCve $Catalog.cves $have)
                $text = "WordPress.org bu sürümü güvensiz (insecure) olarak işaretliyor."
                if ($hits.Count) {
                    $text += " İlgili olabilecek, istismar edilen açıklar: $(@($hits | ForEach-Object { $_.id }) -join ', ')."
                    $row.Exploited = $true; $row.Cvss = Get-TopScore $hits; $row.Refs = @($hits | ForEach-Object { "https://www.cve.org/CVERecord?id=$($_.id)" })
                }
                $same = @($Catalog.safe | Where-Object { $_.StartsWith("$($have.Major).$($have.Minor).") })
                $alternative = if ($same.Count) { " Büyük sürüm geçişi hemen mümkün değilse aynı daldaki $($same[-1]) sürümünü kurun." } else { '' }
                New-Finding @row -Status 'Vulnerable' -Evidence $text -Fix @(
                    "Yedek alıp WordPress $($Catalog.latest) sürümüne güncelleyin (Dashboard > Updates veya 'wp core update').$alternative"
                    'Site internete açıktıysa bilinmeyen yönetici hesaplarını, wp-content\uploads altındaki .php dosyalarını ve ''wp core verify-checksums'' çıktısını kontrol edin.'
                )
            }
        }
        $plugins = @($w.Plugins)
        if ($plugins.Count) {
            $list = @($plugins | ForEach-Object { "$($_.Slug) $($_.Version)" } | Sort-Object) -join ', '
            New-Finding -Id 'WP-PLUGINS' -Title "$($plugins.Count) eklenti, açık kontrolü yapılmadı ($($w.Path))" -Status 'Info' -Evidence $list -Fix 'Güncel olduklarını Dashboard > Plugins üzerinden doğrulayın, kullanılmayanları silin.'
        }
    }
}

# ---------------------------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------------------------
$StatusInfo = [ordered]@{
    Compromised     = @{ Label = 'SALDIRI İZİ'; Color = 'Magenta' }
    Vulnerable      = @{ Label = 'AÇIK'; Color = 'Red' }
    NoFix           = @{ Label = 'YAMA YOK'; Color = 'Red' }
    RestartRequired = @{ Label = 'RESTART GEREK'; Color = 'Yellow' }
    Unknown         = @{ Label = 'DOĞRULANAMADI'; Color = 'Yellow' }
    Info            = @{ Label = 'BİLGİ'; Color = 'Cyan' }
    Patched         = @{ Label = 'KAPALI'; Color = 'Green' }
    Clean           = @{ Label = 'BULUNMADI'; Color = 'Green' }
}

function Write-Report($Findings) {
    $order = @($StatusInfo.Keys)
    foreach ($group in ($Findings | Group-Object Computer)) {
        Write-Host "`n=== $($group.Name) ===" -ForegroundColor White
        foreach ($f in ($group.Group | Sort-Object @{ E = { $order.IndexOf($_.Status) } }, @{ E = { $_.Exploited }; Descending = $true }, @{ E = { $_.Cvss }; Descending = $true }, Id)) {
            $s = $StatusInfo[$f.Status]
            Write-Host "[$($s.Label)] ".PadRight(17) -ForegroundColor $s.Color -NoNewline
            $score = if ($f.Cvss) { " (CVSS $(([double]$f.Cvss).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)))" }
            Write-Host "$($f.Id) $($f.Title)$score"
            $closed = $f.Status -ceq 'Patched' -or $f.Status -ceq 'Clean'
            if ($closed -and $f.Id -cnotin 'OS-CU', 'NETFX-CU', 'IOC-TASK', 'UPDATES') { continue }
            Write-Host "    $($f.Evidence)" -ForegroundColor Gray
            if ($closed) { continue }
            if ($f.Exposure) { Write-Host "    Etki: $($f.Exposure)" -ForegroundColor Gray }
            if ($f.OfferedKb) { Write-Host "    Windows Update/WSUS bu sunucuya KB$($f.OfferedKb) ile düzeltmeyi sunuyor." -ForegroundColor Gray }
            foreach ($step in $f.Fix) { Write-Host "    -> $step" }
            if ($f.References.Count) { Write-Host "    Kaynak: $($f.References[0])" -ForegroundColor DarkGray }
        }
        foreach ($f in $group.Group) {
            if (-not $f.Releases.Count) { continue }
            $missing = @($f.Releases | Where-Object { $_.Status -cne 'Installed' })
            Write-Host "`n  $($f.Title): son kurulumdan bugüne yayınlananlar ($($missing.Count))" -ForegroundColor White
            foreach ($r in $f.Releases) {
                if ($r.Status -ceq 'Installed') {
                    $name = if ($r.Kb) { "KB$($r.Kb), yayın $($r.Published)" } else { 'katalogda olmayan güncelleme (isteğe bağlı/preview olabilir)' }
                    Write-Host '  [KURULU]        ' -ForegroundColor Green -NoNewline
                    Write-Host "$($r.Version)  $name$(if ($r.Installed) { ", kurulum $($r.Installed)" })"
                    continue
                }
                $color = if ($r.Status -ceq 'RestartRequired') { 'Yellow' } elseif ($r.Level -ceq 'Exploited') { 'Magenta' } else { 'Red' }
                Write-Host $(if ($r.Status -ceq 'RestartRequired') { '  [RESTART GEREK] ' } else { '  [KURULU DEĞİL]  ' }) -ForegroundColor $color -NoNewline
                Write-Host "$($r.Published)  KB$($r.Kb)  $($r.Version)  $($UpdateLevels[$r.Level]): $($r.Total) CVE, $($r.Critical) kritik$(if ($r.Exploited.Count) { ", istismar edilen: $($r.Exploited -join ' ')" })"
            }
            if ($missing.Count) {
                $newest = $missing[-1]
                if ($missing.Count -gt 1) { Write-Host "    Güncellemeler kümülatif: en yenisini (KB$($newest.Kb)) kurmak listedekilerin hepsini kapsar." -ForegroundColor Gray }
                if ($newest.Offered -eq $false -and $newest.Status -ceq 'Missing') { Write-Host "    Windows Update/WSUS KB$($newest.Kb) paketini bu sunucuya sunmuyor; WSUS onayını kontrol edin veya elle kurun." -ForegroundColor Yellow }
            }
        }
        $updates = @($group.Group | ForEach-Object { $_.Updates })
        if ($updates.Count) {
            Write-Host "`n  Windows Update/WSUS'un sunduğu, kurulmamış güncellemeler ($($updates.Count))" -ForegroundColor White
            foreach ($level in ($updates | Group-Object Level)) {
                $color = switch ($level.Name) { 'Exploited' { 'Magenta' } 'Critical' { 'Red' } { $_ -cin 'Important', 'Security' } { 'Yellow' } default { 'Gray' } }
                Write-Host "  $($UpdateLevels[$level.Name]) ($($level.Count))" -ForegroundColor $color
                foreach ($u in $level.Group) {
                    $notes = @($u.Type, "yayın $($u.Published)")
                    if ($u.Cves.Count) { $notes += $u.Cves -join ' ' }
                    if ($u.Downloaded) { $notes += 'indirilmiş' }
                    if ($u.Hidden) { $notes += 'GİZLENMİŞ' }
                    if ($u.Optional) { $notes += 'isteğe bağlı' }
                    $kb = if ($u.Kbs.Count -and -not $u.Title.Contains($u.Kbs[0])) { " (KB$($u.Kbs[0]))" }
                    Write-Host "    - $($u.Title)$kb"
                    Write-Host "      $($notes -join ', ')" -ForegroundColor DarkGray
                }
            }
        }
    }
    Write-Host ''
    foreach ($k in $order) {
        $n = @($Findings | Where-Object { $_.Status -ceq $k }).Count
        if ($n) { Write-Host "$($StatusInfo[$k].Label): $n   " -ForegroundColor $StatusInfo[$k].Color -NoNewline }
    }
    Write-Host ''
}

if ($MyInvocation.InvocationName -eq '.') { return }  # dot-sourced by the tests

# ---------------------------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$inv = [Globalization.CultureInfo]::InvariantCulture
# Redirected output (logs, RMM tools) would otherwise use the OEM code page and lose Turkish characters.
if ([Console]::IsOutputRedirected) { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false }
$watch = [Diagnostics.Stopwatch]::StartNew()

if (-not $CatalogPath) { $CatalogPath = Join-Path $PSScriptRoot 'catalog.json' }
$guidancePath = Join-Path $PSScriptRoot 'guidance.json'
foreach ($p in $CatalogPath, $guidancePath) { if (-not (Test-Path -LiteralPath $p)) { throw "Dosya bulunamadı: $p (catalog.json, Update-Catalog.ps1 ile üretilir)" } }
$catalog = ConvertFrom-Json ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $CatalogPath).ProviderPath))
$guidance = ConvertFrom-Json ([IO.File]::ReadAllText($guidancePath))
if ($catalog.schema -ne 3) { throw "Desteklenmeyen katalog sürümü: $($catalog.schema). Update-Catalog.ps1 ile yeniden üretin." }

# PowerShell 7 already converts ISO timestamps to DateTime, 5.1 returns the string.
$generated = ([datetime]$catalog.generated).ToUniversalTime()
$age = [int]([datetime]::UtcNow - $generated).TotalDays
if ($age -gt 7) { Write-Warning "Katalog $age günlük. Yeni açıklar eksik olabilir; Update-Catalog.ps1 ile yenileyin." }

$updateMode = if ($SkipUpdates) { 'Skip' } elseif ($CheckWindowsUpdate) { 'Online' } else { 'Cached' }
$taskNames = [string[]]@($guidance.ioc | ForEach-Object { $_.task })
$localNames = @('localhost', '.', '127.0.0.1', $env:COMPUTERNAME)
$names = @($ComputerName | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
$remote = @($names | Where-Object { $localNames -notcontains $_ })

$allFacts = @(); $failed = @()
if ($remote.Count -lt $names.Count) { $allFacts += & $Collector $taskNames $updateMode $WebRoot }
if ($remote.Count) {
    $call = @{
        ComputerName = $remote; ScriptBlock = $Collector; ArgumentList = @($taskNames, $updateMode, $WebRoot)
        ThrottleLimit = 32; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors'
        SessionOption = New-PSSessionOption -OpenTimeout 15000
    }
    if ($Credential) { $call.Credential = $Credential }
    $answers = @(Invoke-Command @call)
    $answered = @(foreach ($a in $answers) { $a.PSComputerName })
    $allFacts += $answers
    foreach ($name in $remote) {
        if ($answered -contains $name) { continue }
        $reason = $remoteErrors | Where-Object { "$($_.TargetObject)" -eq $name -or "$($_.OriginInfo)" -eq $name } | Select-Object -First 1
        $why = if ($reason) { "$($reason.Exception.Message)".Trim() } else { 'Yanıt alınamadı.' }
        $failed += [pscustomobject]@{
            Computer = $name; Id = 'CONNECT'; Title = 'Sunucu taranamadı'; Status = 'Unknown'; Exploited = $false; Cvss = $null
            Exposure = ''; Evidence = $why; Kb = $null; OfferedKb = $null; Updates = @(); Releases = @()
            Fix = @('WinRM erişimini ve yetkileri kontrol edin veya script''i sunucuda yerel çalıştırın.'); References = @()
        }
    }
}

$findings = @(foreach ($f in $allFacts) { Get-Finding $f $catalog $guidance }) + $failed

if ($JsonPath) {
    $report = [ordered]@{
        scanned = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv); catalog = $generated.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv); findings = $findings
    }
    $target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
    [IO.File]::WriteAllText($target, (ConvertTo-Json $report -Depth 6), (New-Object Text.UTF8Encoding $false))
}
if ($PassThru) { $findings }
else {
    Write-Report $findings
    Write-Host "$($names.Count) sunucu, $($watch.Elapsed.TotalSeconds.ToString('0.0', $inv)) sn. Katalog tarihi: $($generated.ToString('yyyy-MM-dd', $inv))" -ForegroundColor DarkGray
}

$states = @($findings | ForEach-Object { $_.Status })
foreach ($s in 'Compromised', 'Vulnerable', 'NoFix', 'RestartRequired') { if ($states -ccontains $s) { exit 1 } }
if ($states -ccontains 'Unknown') { exit 2 }
exit 0
