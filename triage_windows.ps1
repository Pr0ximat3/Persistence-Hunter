<#
.SYNOPSIS
  Windows DFIR triage: network activity, open ports, and persistence-mechanism audit.
.DESCRIPTION
  Strictly read-only - makes no changes to the system. Enumerates TCP/UDP connections and
  maps them to owning processes, then audits the common and advanced Windows persistence
  locations: registry Run keys, Winlogon/AppInit_DLLs, startup folders, non-Microsoft
  scheduled tasks, services (flagging orphaned entries, unsigned binaries, or binaries in
  user-writable paths), WMI event subscriptions, Image File Execution Options hijacks,
  BITS jobs, and HKCU CLSID/COM hijacks.

  Exports a timestamped JSON, HTML, and two CSV reports to -ReportDir. Treat the exported
  reports as sensitive: they may contain whatever legitimately-but-badly-stored secrets
  exist in scheduled task arguments, Run key values, or command lines on this machine.
.PARAMETER ReportDir
  Directory to write the timestamped report files to. Defaults to the current directory.
.EXAMPLE
  .\triage_windows.ps1
  Runs the full triage and writes reports to the current directory.
.EXAMPLE
  .\triage_windows.ps1 -ReportDir C:\triage-reports
  Runs the full triage and writes reports to C:\triage-reports.
.NOTES
  Admin is not required but strongly recommended: without it, some service binary paths,
  other users' registry hives/startup folders, and BITS jobs for other users will be skipped.
#>

[CmdletBinding()]
param(
    [string]$ReportDir = (Get-Location).Path
)

$ErrorActionPreference = 'Continue'
$timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$scriptStart = Get-Date

function Write-SectionHeader($title) {
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkCyan
    Write-Host " $title" -ForegroundColor Cyan
    Write-Host ("=" * 78) -ForegroundColor DarkCyan
}

function Write-SubWarning($context, $err) {
    Write-Host "  [!] $context failed: $($err.Exception.Message)" -ForegroundColor DarkYellow
}

# ---------------------------------------------------------------------------
# Admin check (warn only - do not require)
# ---------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "WARNING: Not running as Administrator. Results will be incomplete:" -ForegroundColor Yellow
    Write-Host "  - Other users' registry hives / startup folders may be inaccessible" -ForegroundColor Yellow
    Write-Host "  - Some service binary paths / BITS jobs for other users may be skipped" -ForegroundColor Yellow
    Write-Host "  Re-run from an elevated PowerShell window for complete results.`n" -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Helpers: process lookup (cached), private-IP test, async DNS with timeout
# ---------------------------------------------------------------------------
$script:ProcessCache = @{}
function Get-ProcessDetailCached {
    param([int]$ProcId)
    if ($script:ProcessCache.ContainsKey($ProcId)) { return $script:ProcessCache[$ProcId] }
    try {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -ErrorAction Stop
        $result = [PSCustomObject]@{ PID = $ProcId; Name = $cim.Name; Path = $cim.ExecutablePath; CommandLine = $cim.CommandLine }
    } catch {
        $result = [PSCustomObject]@{ PID = $ProcId; Name = "Unknown/Exited"; Path = $null; CommandLine = $null }
    }
    $script:ProcessCache[$ProcId] = $result
    return $result
}

function Test-PrivateOrLocalIP {
    param([string]$IP)
    if ([string]::IsNullOrWhiteSpace($IP) -or $IP -eq '0.0.0.0' -or $IP -eq '::' -or $IP -eq '*') { return $true }
    try { $addr = [System.Net.IPAddress]::Parse($IP) } catch { return $true }
    if ([System.Net.IPAddress]::IsLoopback($addr)) { return $true }
    if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($addr.IsIPv6LinkLocal -or $addr.IsIPv6SiteLocal -or $addr.IsIPv6Multicast) { return $true }
        return $false
    }
    $b = $addr.GetAddressBytes()
    if ($b[0] -eq 10) { return $true }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $true }
    return $false
}

$script:DnsCache = @{}
function Resolve-IPWithTimeout {
    param([string]$IP, [int]$TimeoutMs = 600)
    if ($script:DnsCache.ContainsKey($IP)) { return $script:DnsCache[$IP] }
    if (Test-PrivateOrLocalIP -IP $IP) { $script:DnsCache[$IP] = $null; return $null }
    $hostname = $null
    try {
        $iar = [System.Net.Dns]::BeginGetHostEntry($IP, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
            $entry = [System.Net.Dns]::EndGetHostEntry($iar)
            $hostname = $entry.HostName
        }
    } catch { $hostname = $null }
    $script:DnsCache[$IP] = $hostname
    return $hostname
}

function Test-UnderUserWritablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path.ToLower()
    return ($p -match '\\users\\' -or $p -match '\\appdata\\' -or $p -match '\\temp\\' -or $p -match '\\programdata\\' -or $p -match '^[a-z]:\\windows\\temp\\')
}

function Get-FileSignatureStatus {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue)) { return "FileNotFound" }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        return $sig.Status.ToString()
    } catch { return "Unknown" }
}

function Get-CleanExePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return $null }
    $s = $PathName.Trim()
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"', 1)
        if ($end -gt 0) { return $s.Substring(1, $end - 1) }
    }
    return ($s -split '\s+(?=-|/)')[0]
}

# ===========================================================================
$Report = [ordered]@{
    ScanTime   = $scriptStart.ToString("o")
    Hostname   = $env:COMPUTERNAME
    IsElevated = $isAdmin
    Connections = [ordered]@{ Listening = @(); Established = @() }
    Persistence = [ordered]@{
        RunKeys          = @()
        WinlogonAppInit  = @()
        StartupFolders   = @()
        ScheduledTasks   = @()
        Services         = @()
        WmiSubscriptions = @()
        IFEO             = @()
        BitsJobs         = @()
        ComHijacks       = @()
    }
}

# ---------------------------------------------------------------------------
# 1. Network connections & open ports
# ---------------------------------------------------------------------------
Write-SectionHeader "1. Network Connections & Open Ports"

$listening   = @()
$established = @()

try {
    $tcpConns = Get-NetTCPConnection -ErrorAction Stop
    foreach ($c in $tcpConns) {
        $proc = Get-ProcessDetailCached -ProcId $c.OwningProcess
        $row = [PSCustomObject]@{
            Protocol       = "TCP"
            LocalAddress   = $c.LocalAddress
            LocalPort      = $c.LocalPort
            RemoteAddress  = $c.RemoteAddress
            RemotePort     = $c.RemotePort
            State          = $c.State.ToString()
            RemoteHostname = $null
            PID            = $c.OwningProcess
            ProcessName    = $proc.Name
            ProcessPath    = $proc.Path
            CommandLine    = $proc.CommandLine
        }
        if ($c.State -eq 'Listen') {
            $listening += $row
        } else {
            if ($c.State -eq 'Established') { $row.RemoteHostname = Resolve-IPWithTimeout -IP $c.RemoteAddress }
            $established += $row
        }
    }
} catch { Write-SubWarning "Get-NetTCPConnection" $_ }

try {
    $udpEps = Get-NetUDPEndpoint -ErrorAction Stop
    foreach ($u in $udpEps) {
        $proc = Get-ProcessDetailCached -ProcId $u.OwningProcess
        $listening += [PSCustomObject]@{
            Protocol = "UDP"; LocalAddress = $u.LocalAddress; LocalPort = $u.LocalPort
            RemoteAddress = $null; RemotePort = $null; State = "Listening"; RemoteHostname = $null
            PID = $u.OwningProcess; ProcessName = $proc.Name; ProcessPath = $proc.Path; CommandLine = $proc.CommandLine
        }
    }
} catch { Write-SubWarning "Get-NetUDPEndpoint" $_ }

$Report.Connections.Listening   = @($listening   | Sort-Object Protocol, LocalPort)
$Report.Connections.Established = @($established | Sort-Object RemoteAddress)

Write-Host "Listening endpoints: $($listening.Count)   Established connections: $($established.Count)"
$listening   | Sort-Object Protocol, LocalPort | Format-Table Protocol, LocalAddress, LocalPort, PID, ProcessName -AutoSize
if ($established.Count -gt 0) {
    Write-Host "-- Established (external) --"
    $established | Where-Object { -not (Test-PrivateOrLocalIP $_.RemoteAddress) } |
        Format-Table Protocol, LocalPort, RemoteAddress, RemotePort, RemoteHostname, PID, ProcessName -AutoSize
}

# ---------------------------------------------------------------------------
# 2. Registry Run keys
# ---------------------------------------------------------------------------
Write-SectionHeader "2. Registry Run Keys"
$runKeyPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    "HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
$runKeyFindings = @()
foreach ($path in $runKeyPaths) {
    try {
        if (Test-Path $path) {
            $item = Get-Item -LiteralPath $path -ErrorAction Stop
            foreach ($valueName in $item.Property) {
                $value = (Get-ItemProperty -LiteralPath $path -Name $valueName -ErrorAction SilentlyContinue).$valueName
                $runKeyFindings += [PSCustomObject]@{ Hive = $path; Name = $valueName; Value = $value }
            }
        }
    } catch { Write-SubWarning "RunKey $path" $_ }
}
$Report.Persistence.RunKeys = $runKeyFindings
Write-Host "Found $($runKeyFindings.Count) run-key entries"
$runKeyFindings | Format-Table Hive, Name, Value -AutoSize -Wrap

# ---------------------------------------------------------------------------
# 3. Winlogon / Userinit / Notify / AppInit_DLLs
# ---------------------------------------------------------------------------
Write-SectionHeader "3. Winlogon & AppInit_DLLs"
$winlogonFindings = @()
try {
    $winlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    foreach ($name in @("Shell", "Userinit", "Notify")) {
        $v = (Get-ItemProperty -LiteralPath $winlogonPath -Name $name -ErrorAction SilentlyContinue).$name
        if ($v) { $winlogonFindings += [PSCustomObject]@{ Hive = $winlogonPath; Name = $name; Value = $v } }
    }
    foreach ($aiPath in @(
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"
    )) {
        $v = (Get-ItemProperty -LiteralPath $aiPath -Name "AppInit_DLLs" -ErrorAction SilentlyContinue).AppInit_DLLs
        if ($v) { $winlogonFindings += [PSCustomObject]@{ Hive = $aiPath; Name = "AppInit_DLLs"; Value = $v } }
    }
} catch { Write-SubWarning "Winlogon/AppInit" $_ }
$Report.Persistence.WinlogonAppInit = $winlogonFindings
$winlogonFindings | Format-Table Hive, Name, Value -AutoSize -Wrap

# ---------------------------------------------------------------------------
# 4. Startup folders (current user + all users + other profiles if elevated)
# ---------------------------------------------------------------------------
Write-SectionHeader "4. Startup Folders"
$startupFindings = @()
$startupDirs = @(
    [Environment]::GetFolderPath("Startup"),
    [Environment]::GetFolderPath("CommonStartup")
)
try {
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $candidate = Join-Path $_.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        if ($startupDirs -notcontains $candidate) { $startupDirs += $candidate }
    }
} catch { Write-SubWarning "Enumerate user profiles" $_ }

foreach ($dir in $startupDirs | Select-Object -Unique) {
    try {
        if (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $dir -File -ErrorAction Stop | ForEach-Object {
                $startupFindings += [PSCustomObject]@{ Folder = $dir; FileName = $_.Name; FullPath = $_.FullName; LastWriteTime = $_.LastWriteTime }
            }
        }
    } catch { Write-SubWarning "Startup folder $dir" $_ }
}
$Report.Persistence.StartupFolders = $startupFindings
Write-Host "Found $($startupFindings.Count) startup-folder items"
$startupFindings | Format-Table Folder, FileName, LastWriteTime -AutoSize

# ---------------------------------------------------------------------------
# 5. Scheduled tasks (enabled, non-Microsoft)
# ---------------------------------------------------------------------------
Write-SectionHeader "5. Scheduled Tasks (enabled, non-Microsoft)"
$taskFindings = @()
try {
    $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object {
        $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*'
    }
    foreach ($t in $tasks) {
        $actions = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " | "
        $triggers = ($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ", "
        $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
        $taskFindings += [PSCustomObject]@{
            TaskPath   = $t.TaskPath
            TaskName   = $t.TaskName
            State      = $t.State.ToString()
            Author     = $t.Author
            Actions    = $actions
            Triggers   = $triggers
            LastRun    = $info.LastRunTime
            NextRun    = $info.NextRunTime
        }
    }
} catch { Write-SubWarning "Get-ScheduledTask" $_ }
$Report.Persistence.ScheduledTasks = $taskFindings
Write-Host "Found $($taskFindings.Count) non-Microsoft enabled tasks"
$taskFindings | Format-Table TaskPath, TaskName, Author, Actions -AutoSize -Wrap

# ---------------------------------------------------------------------------
# 6. Services (flag unsigned / user-writable-path binaries)
# ---------------------------------------------------------------------------
Write-SectionHeader "6. Services (flagging orphaned entries, unsigned binaries, or user-writable paths)"
$serviceFindings = @()
try {
    $services = Get-CimInstance Win32_Service -ErrorAction Stop
    foreach ($svc in $services) {
        $exePath = Get-CleanExePath -PathName $svc.PathName

        # An empty PathName is normal for many protected/driver-hosted services and is
        # not itself suspicious - only flag when a path is present but doesn't resolve
        # (orphaned entry pointing at a deleted binary), or the binary exists but is
        # unsigned/invalid, or it lives somewhere a non-admin user can write to.
        if ([string]::IsNullOrWhiteSpace($exePath)) { continue }

        $pathExists = Test-Path -LiteralPath $exePath -ErrorAction SilentlyContinue
        $userWritable = Test-UnderUserWritablePath $exePath
        $reasons = @()

        if (-not $pathExists) {
            $reasons += "OrphanedEntry-BinaryMissing"
            $sigStatus = "N/A"
        } else {
            $sigStatus = Get-FileSignatureStatus -Path $exePath
            if ($sigStatus -ne "Valid") { $reasons += "SignatureStatus:$sigStatus" }
        }
        if ($userWritable) { $reasons += "UserWritablePath" }

        if ($reasons.Count -gt 0) {
            $serviceFindings += [PSCustomObject]@{
                Name             = $svc.Name
                DisplayName      = $svc.DisplayName
                State            = $svc.State
                StartMode        = $svc.StartMode
                PathName         = $svc.PathName
                ResolvedPath     = $exePath
                PathExists       = $pathExists
                SignatureStatus  = $sigStatus
                UserWritablePath = $userWritable
                FlagReasons      = ($reasons -join ", ")
            }
        }
    }
} catch { Write-SubWarning "Get-CimInstance Win32_Service" $_ }
$Report.Persistence.Services = $serviceFindings
Write-Host "Flagged $($serviceFindings.Count) services (orphaned entry, unsigned/invalid signature, and/or user-writable path - see FlagReasons)"
$serviceFindings | Format-Table Name, FlagReasons, ResolvedPath -AutoSize -Wrap

# ---------------------------------------------------------------------------
# 7. WMI event subscriptions
# ---------------------------------------------------------------------------
Write-SectionHeader "7. WMI Event Subscriptions"
$wmiFindings = @()
try {
    $filters    = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop
    $consumers  = Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop
    $bindings   = Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop
    foreach ($f in $filters)   { $wmiFindings += [PSCustomObject]@{ Type = "EventFilter";   Name = $f.Name; Detail = $f.Query } }
    foreach ($c in $consumers) { $wmiFindings += [PSCustomObject]@{ Type = "EventConsumer"; Name = $c.Name; Detail = ($c.CommandLineTemplate, $c.ScriptText, $c.Destination -join '') } }
    foreach ($b in $bindings)  { $wmiFindings += [PSCustomObject]@{ Type = "FilterToConsumerBinding"; Name = "$($b.Filter) -> $($b.Consumer)"; Detail = "" } }
} catch { Write-SubWarning "WMI root\subscription" $_ }
$Report.Persistence.WmiSubscriptions = $wmiFindings
Write-Host "Found $($wmiFindings.Count) WMI subscription objects (filters/consumers/bindings)"
$wmiFindings | Format-Table Type, Name, Detail -AutoSize -Wrap

# ---------------------------------------------------------------------------
# 8. Image File Execution Options (IFEO) hijacks
# ---------------------------------------------------------------------------
Write-SectionHeader "8. Image File Execution Options (Debugger / SilentProcessExit hijacks)"
$ifeoFindings = @()
try {
    $ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    if (Test-Path $ifeoRoot) {
        Get-ChildItem $ifeoRoot -ErrorAction Stop | ForEach-Object {
            $keyPath = $_.PSPath
            $debugger = (Get-ItemProperty -LiteralPath $keyPath -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
            if ($debugger) {
                $ifeoFindings += [PSCustomObject]@{ Executable = $_.PSChildName; Type = "Debugger"; Value = $debugger }
            }
        }
    }
    $silentRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
    if (Test-Path $silentRoot) {
        Get-ChildItem $silentRoot -ErrorAction Stop | ForEach-Object {
            $mon = (Get-ItemProperty -LiteralPath $_.PSPath -Name "MonitorProcess" -ErrorAction SilentlyContinue).MonitorProcess
            if ($mon) {
                $ifeoFindings += [PSCustomObject]@{ Executable = $_.PSChildName; Type = "SilentProcessExit:MonitorProcess"; Value = $mon }
            }
        }
    }
} catch { Write-SubWarning "IFEO" $_ }
$Report.Persistence.IFEO = $ifeoFindings
Write-Host "Found $($ifeoFindings.Count) IFEO hijack entries"
$ifeoFindings | Format-Table Executable, Type, Value -AutoSize -Wrap

# ---------------------------------------------------------------------------
# 9. BITS jobs
# ---------------------------------------------------------------------------
Write-SectionHeader "9. BITS Transfer Jobs"
$bitsFindings = @()
try {
    Import-Module BitsTransfer -ErrorAction Stop
    $jobs = Get-BitsTransfer -AllUsers -ErrorAction Stop
    foreach ($j in $jobs) {
        $bitsFindings += [PSCustomObject]@{
            JobId = $j.JobId; DisplayName = $j.DisplayName; Owner = $j.OwnerAccount
            TransferType = $j.TransferType; JobState = $j.JobState; FilesTotal = $j.FilesTotal
        }
    }
} catch { Write-SubWarning "Get-BitsTransfer" $_ }
$Report.Persistence.BitsJobs = $bitsFindings
Write-Host "Found $($bitsFindings.Count) BITS jobs"
$bitsFindings | Format-Table DisplayName, Owner, JobState, FilesTotal -AutoSize

# ---------------------------------------------------------------------------
# 10. COM hijacks (HKCU CLSID overrides of HKLM-registered CLSIDs)
# ---------------------------------------------------------------------------
Write-SectionHeader "10. COM Hijacks (HKCU CLSID overrides)"
$comFindings = @()
try {
    $hkcuClsidPath = "HKCU:\Software\Classes\CLSID"
    if (Test-Path $hkcuClsidPath) {
        Get-ChildItem $hkcuClsidPath -ErrorAction Stop | ForEach-Object {
            $clsid = $_.PSChildName
            $hklmMatch = (Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid") -or (Test-Path "HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID\$clsid")
            if ($hklmMatch) {
                $inproc = Get-ItemProperty -LiteralPath "$($_.PSPath)\InprocServer32" -ErrorAction SilentlyContinue
                $comFindings += [PSCustomObject]@{
                    CLSID = $clsid
                    HKCUPath = $_.PSPath
                    OverridesHKLM = $true
                    InprocServer32 = $inproc.'(default)'
                }
            }
        }
    }
} catch { Write-SubWarning "COM CLSID hijack check" $_ }
$Report.Persistence.ComHijacks = $comFindings
Write-Host "Found $($comFindings.Count) HKCU CLSID entries that override an HKLM-registered CLSID"
$comFindings | Format-Table CLSID, InprocServer32 -AutoSize -Wrap

# ---------------------------------------------------------------------------
# Quick-scan summary (counts only - full detail is in the sections above and the reports)
# ---------------------------------------------------------------------------
Write-SectionHeader "Summary"
Write-Host ("{0,-22} {1}" -f "Category", "Count")
Write-Host ("{0,-22} {1}" -f "Listening ports", $Report.Connections.Listening.Count)
Write-Host ("{0,-22} {1}" -f "Established (ext.)", (@($Report.Connections.Established | Where-Object { -not (Test-PrivateOrLocalIP $_.RemoteAddress) })).Count)
foreach ($cat in $Report.Persistence.Keys) {
    Write-Host ("{0,-22} {1}" -f $cat, $Report.Persistence[$cat].Count)
}

# ===========================================================================
# Export: JSON, HTML, CSV
# ===========================================================================
Write-SectionHeader "Exporting Reports"

if (-not (Test-Path $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
$jsonPath = Join-Path $ReportDir "triage_windows_$timestamp.json"
$htmlPath = Join-Path $ReportDir "triage_windows_$timestamp.html"
$csvConnPath = Join-Path $ReportDir "triage_windows_connections_$timestamp.csv"
$csvPersistPath = Join-Path $ReportDir "triage_windows_persistence_$timestamp.csv"

try {
    $Report | ConvertTo-Json -Depth 8 | Out-File -FilePath $jsonPath -Encoding utf8
    Write-Host "JSON report: $jsonPath"
} catch { Write-SubWarning "JSON export" $_ }

try {
    $allConns = @($Report.Connections.Listening) + @($Report.Connections.Established)
    $allConns | Export-Csv -Path $csvConnPath -NoTypeInformation -Encoding utf8
    Write-Host "Connections CSV: $csvConnPath"
} catch { Write-SubWarning "Connections CSV export" $_ }

try {
    $flatPersistence = @()
    foreach ($cat in $Report.Persistence.Keys) {
        foreach ($item in $Report.Persistence[$cat]) {
            $flatPersistence += [PSCustomObject]@{
                Category = $cat
                Summary  = ($item | ConvertTo-Json -Compress -Depth 3)
            }
        }
    }
    $flatPersistence | Export-Csv -Path $csvPersistPath -NoTypeInformation -Encoding utf8
    Write-Host "Persistence CSV: $csvPersistPath"
} catch { Write-SubWarning "Persistence CSV export" $_ }

try {
    $htmlParts = @()
    $htmlParts += "<html><head><title>Windows DFIR Triage - $timestamp</title><style>
        body{font-family:Segoe UI,Arial,sans-serif;background:#1e1e1e;color:#ddd;margin:20px}
        h1{color:#4fc3f7} h2{color:#81d4fa;border-bottom:1px solid #444;padding-bottom:4px;margin-top:32px}
        table{border-collapse:collapse;width:100%;margin-bottom:16px}
        th,td{border:1px solid #444;padding:6px 10px;text-align:left;font-size:13px}
        th{background:#2d2d2d} tr:nth-child(even){background:#252525}
        .meta{color:#999;margin-bottom:20px}
    </style></head><body>"
    $htmlParts += "<h1>Windows DFIR Triage Report</h1>"
    $htmlParts += "<div class='meta'>Host: $($Report.Hostname) | Scan time: $($Report.ScanTime) | Elevated: $($Report.IsElevated)</div>"

    $htmlParts += "<h2>Listening Ports ($($Report.Connections.Listening.Count))</h2>"
    $htmlParts += ($Report.Connections.Listening | ConvertTo-Html -Fragment)
    $htmlParts += "<h2>Established Connections ($($Report.Connections.Established.Count))</h2>"
    $htmlParts += ($Report.Connections.Established | ConvertTo-Html -Fragment)

    foreach ($cat in $Report.Persistence.Keys) {
        $htmlParts += "<h2>$cat ($($Report.Persistence[$cat].Count))</h2>"
        $htmlParts += ($Report.Persistence[$cat] | ConvertTo-Html -Fragment)
    }
    $htmlParts += "</body></html>"
    $htmlParts -join "`n" | Out-File -FilePath $htmlPath -Encoding utf8
    Write-Host "HTML report: $htmlPath"
} catch { Write-SubWarning "HTML export" $_ }

$elapsed = (Get-Date) - $scriptStart
Write-Host "`nTriage complete in $([math]::Round($elapsed.TotalSeconds,1))s." -ForegroundColor Green
