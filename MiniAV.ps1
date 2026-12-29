#Requires -RunAsAdministrator
<#
  MiniAV: Microsoft Defender scan + recent-malware hash check + anomaly checks.
  Install:   .\MiniAV.ps1 -Install [-AuthKey <abuse.ch key>]
  Uninstall: .\MiniAV.ps1 -Uninstall
  It only reports its own findings. Quarantine is left to Defender.
#>
param([switch]$Install, [switch]$Uninstall, [string]$AuthKey)

$Dir    = Join-Path $env:ProgramFiles 'MiniAV'   # only admins can modify
$Data   = Join-Path $Dir 'data'
$Target = Join-Path $Dir 'MiniAV.ps1'
$Task   = 'MiniAV Scan'

if ($Install) {
    New-Item -ItemType Directory -Force -Path $Data | Out-Null
    Copy-Item $PSCommandPath $Target -Force
    if ($AuthKey) { Set-Content (Join-Path $Dir 'authkey.txt') $AuthKey }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Target`""
    $triggers = @((New-ScheduledTaskTrigger -Daily -At '18:00'),
                  (New-ScheduledTaskTrigger -AtLogOn))
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Hours 3)
    Register-ScheduledTask -TaskName $Task -Action $action -Trigger $triggers `
        -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Installed. Reports: $Data"
    return
}
if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false
    Remove-Item $Dir -Recurse -Force
    return
}

New-Item -ItemType Directory -Force -Path $Data | Out-Null
$start = Get-Date
$findings = New-Object System.Collections.Generic.List[string]
function Flag($level, $text) { $findings.Add("[$level] $text") }

# ---------- 1. Defender: update, scan, health ----------
try { Update-MpSignature -ErrorAction Stop }
catch { Flag WARN "Signature update failed: $($_.Exception.Message)" }
try {
    Start-MpScan -ScanType QuickScan -ErrorAction Stop
    Start-MpScan -ScanType CustomScan -ScanPath "$env:SystemDrive\Users" -ErrorAction Stop
    $status = Get-MpComputerStatus -ErrorAction Stop
    if (-not $status.RealTimeProtectionEnabled) { Flag HIGH 'Real-time protection is OFF' }
    if ($status.AntivirusSignatureAge -gt 2) { Flag WARN 'Signatures are over 2 days old' }
    Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $start } |
        ForEach-Object { Flag HIGH "Defender detection: $($_.Resources -join ', ')" }
    foreach ($x in (Get-MpPreference).ExclusionPath) { Flag WARN "Defender exclusion: $x" }
} catch { Flag WARN "Defender scan failed: $($_.Exception.Message)" }

# ---------- 2. Recent malware hashes (MalwareBazaar) ----------
$cache = Join-Path $Data 'hashes.txt'
$bad = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
if (Test-Path $cache) { Get-Content $cache | ForEach-Object { [void]$bad.Add($_) } }
$keyFile = Join-Path $Dir 'authkey.txt'
if (Test-Path $keyFile) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
        $key = (Get-Content $keyFile -Raw).Trim()
        $csv = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 `
            -Uri "https://mb-api.abuse.ch/v2/files/exports/$key/recent.csv").Content
        if ($csv -is [byte[]]) { $csv = [Text.Encoding]::UTF8.GetString($csv) }
        $new = [regex]::Matches($csv, '\b[a-fA-F0-9]{64}\b')
        if ($new.Count -eq 0) { Flag WARN 'Hash feed returned no hashes' }
        foreach ($m in $new) { [void]$bad.Add($m.Value) }
        Set-Content $cache ([string[]]@($bad))
    } catch { Flag WARN 'Hash feed download failed (check key and connection)' }
} else { Flag INFO 'No abuse.ch key: hash check uses cache only' }

# ---------- 3. User files ----------
$exts = '.exe','.dll','.scr','.com','.msi','.bat','.cmd','.ps1','.vbs','.js','.jse',
        '.wsf','.hta','.lnk','.jar','.iso','.img','.zip','.rar','.7z','.docm','.xlsm'
$areas = 'Downloads','Desktop','Documents','AppData\Roaming','AppData\Local\Temp'
$scanned = 0
foreach ($user in Get-ChildItem "$env:SystemDrive\Users" -Directory) {
    foreach ($area in $areas) {
        $root = Join-Path $user.FullName $area
        if (-not (Test-Path $root)) { continue }
        Get-ChildItem $root -Recurse -File -Force -ErrorAction SilentlyContinue |
          Where-Object { $exts -contains $_.Extension.ToLower() } | ForEach-Object {
            $f = $_; $scanned++
            if ($f.Name -match '\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4)\s*\.(exe|scr|com|bat|cmd|vbs|js|hta)$') {
                Flag HIGH "Disguised double extension: $($f.FullName)"
            }
            if ($bad.Count -gt 0 -and $f.Length -lt 100MB) {
                $h = (Get-FileHash -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Hash
                if ($h -and $bad.Contains($h)) { Flag CRITICAL "Known malware hash: $($f.FullName)" }
            }
            if ($area -like 'AppData*' -and $f.Extension -in '.exe','.scr','.dll' -and
                $f.LastWriteTime -gt (Get-Date).AddDays(-3)) {
                $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
                if ($sig.Status -ne 'Valid') { Flag CHECK "New unsigned binary: $($f.FullName)" }
            }
        }
    }
}

# ---------- 4. Persistence and system irregularities ----------
$sus = '\\AppData\\|%APPDATA%|%TEMP%|\\Temp\\|\\Users\\Public\\|\s-e(nc|ncodedcommand)?\s|DownloadString|FromBase64|mshta|regsvr32.+http'

$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
             'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
             'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | ForEach-Object {
    $runKeys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"
    $runKeys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
}
foreach ($k in $runKeys) {
    $item = Get-Item $k -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    foreach ($n in $item.GetValueNames()) {
        $v = [string]$item.GetValue($n)
        if ($v -match $sus) { Flag CHECK "Autorun '$n': $v" }
    }
}
Get-ScheduledTask | Where-Object { $_.TaskName -ne $Task } | ForEach-Object {
    foreach ($a in $_.Actions) {
        $cmd = "$($a.Execute) $($a.Arguments)"
        if ($cmd -match $sus) { Flag CHECK "Task '$($_.TaskName)': $cmd" }
    }
}
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue |
    ForEach-Object { Flag CHECK "WMI persistence: $($_.Name) -> $($_.CommandLineTemplate)" }
Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" |
    Where-Object { $_.Trim() -and $_.Trim() -notmatch '^#' } |
    ForEach-Object { Flag CHECK "Hosts file entry: $_" }
Get-NetTCPConnection -State Established,Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object {
        $p = Get-Process -Id $_ -ErrorAction SilentlyContinue
        if ($p.Path -match '\\AppData\\|\\Temp\\|\\Users\\Public\\') {
            Flag CHECK "Network activity from user folder: $($p.Path)"
        }
    }

# ---------- 5. Report ----------
$report = Join-Path $Data ("report_{0:yyyy-MM-dd_HHmm}.txt" -f $start)
$header = "MiniAV $start | files checked: $scanned | findings: $($findings.Count)"
Set-Content $report (@($header, '') + $findings)
Get-ChildItem $Data -Filter report_*.txt |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | Remove-Item

$serious = @($findings | Where-Object { $_ -match '^\[(HIGH|CRITICAL)\]' }).Count
if ($serious -gt 0) { msg.exe * "MiniAV: $serious serious finding(s). See $report" 2>$null }
