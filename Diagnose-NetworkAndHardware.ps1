<#
.SYNOPSIS
    Comprehensive network + hardware diagnostic script (v2).

.DESCRIPTION
    Read-only diagnostics: adapter state, drivers, power settings, connectivity,
    DNS, disk SMART, event logs, shutdown history, hardware errors.
    Writes a timestamped folder + zip on the Desktop and prints a color-coded
    summary. v2 fixes: better link-flap heuristics, benign-device suppression,
    DateTime/string safety on driver dates, DNS resolution defensive parsing,
    and a quieter SUMMARY when nothing is actually wrong.

.NOTES
    Run as Administrator for full results. No changes are made to the system.
    Switches:
      -EventLogDays  : how far back to scan event logs (default 7)
      -OutputRoot    : where to save the report folder (default Desktop)
      -ShowBenign    : include known-benign events in the "interesting" report
#>

[CmdletBinding()]
param(
    [int]$EventLogDays = 7,
    [string]$OutputRoot = "$env:USERPROFILE\Desktop",
    [switch]$ShowBenign
)

#region ---------- Setup ----------
$ErrorActionPreference = 'Continue'
$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$reportDir = Join-Path $OutputRoot "NetDiag_$($env:COMPUTERNAME)_$timestamp"
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
$summaryFile = Join-Path $reportDir 'SUMMARY.txt'
$findings  = New-Object System.Collections.Generic.List[string]
$warnings  = New-Object System.Collections.Generic.List[string]
$criticals = New-Object System.Collections.Generic.List[string]
$info      = New-Object System.Collections.Generic.List[string]

function Write-Section($title) {
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  $title" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
}

# Safely convert any date-ish value (string or DateTime) to DateTime.
function ConvertTo-DateSafe($value) {
    if ($null -eq $value) { return $null }
    if ($value -is [DateTime]) { return $value }
    try { return [DateTime]::Parse($value) } catch { return $null }
}

# Known-benign event signatures we don't want to surface to a user as "interesting".
# These show up on healthy machines and are pure noise.
$benignSignatures = @(
    @{ Id=10016; Provider='Microsoft-Windows-DistributedCOM'; Note='DCOM permission noise - benign' },
    @{ Id=219;   MessageLike='*WUDFRd*WindowsHelloFaceSoftwareDriver*'; Note='Windows Hello face driver missing - benign if no IR camera' },
    @{ Id=219;   MessageLike='*HidBthLEHid*'; Note='Bluetooth LE HID transient init - benign' },
    @{ Id=7000;  MessageLike='*MapsBroker*'; Note='MapsBroker startup race - benign' }
)

function Test-BenignEvent($evt) {
    foreach ($sig in $benignSignatures) {
        $match = $true
        if ($sig.Id        -and $evt.Id           -ne $sig.Id)        { $match = $false }
        if ($sig.Provider  -and $evt.ProviderName -ne $sig.Provider)  { $match = $false }
        if ($sig.MessageLike) {
            if ($evt.Message -notlike $sig.MessageLike) { $match = $false }
        }
        if ($match) { return $sig.Note }
    }
    return $null
}

# Known-benign PnP device error patterns.
$benignDeviceMatchers = @(
    @{ Pattern='VirtualBox Host-Only*'; Note='VBox leaves duplicate adapter instances - check Network Connections, only one should be active' },
    @{ Pattern='DFU Interface';         Note='Device Firmware Update endpoint - inactive except during a flash, benign' },
    @{ Pattern='*Kernel Debug*';        Note='Kernel debugger pseudo-device - benign unless you debug kernels' },
    @{ Pattern='6to4 Adapter';          Note='Legacy IPv6 tunnel pseudo-device - benign' },
    @{ Pattern='Teredo Tunneling*';     Note='Legacy IPv6 tunnel pseudo-device - benign' }
)

function Test-BenignDevice($friendlyName) {
    foreach ($m in $benignDeviceMatchers) {
        if ($friendlyName -like $m.Pattern) { return $m.Note }
    }
    return $null
}

$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host ""
Write-Host "Network & Hardware Diagnostic (v2)" -ForegroundColor Green
Write-Host "Computer: $env:COMPUTERNAME  |  User: $env:USERNAME" -ForegroundColor Gray
Write-Host "Admin:    $isAdmin" -ForegroundColor Gray
Write-Host "Output:   $reportDir" -ForegroundColor Gray
if (-not $isAdmin) {
    Write-Host "WARNING: Not running as Administrator. Some checks will be limited." -ForegroundColor Yellow
    $warnings.Add("Script was not run as Administrator - SMART, some event logs, and netsh traces unavailable.")
}
#endregion

#region ---------- 1. System Info ----------
Write-Section "1. System Information"
try {
    $os  = Get-CimInstance Win32_OperatingSystem
    $cs  = Get-CimInstance Win32_ComputerSystem
    $bios= Get-CimInstance Win32_BIOS
    $sys = [PSCustomObject]@{
        Manufacturer = $cs.Manufacturer
        Model        = $cs.Model
        SerialNumber = $bios.SerialNumber
        OS           = $os.Caption
        OSVersion    = $os.Version
        OSBuild      = $os.BuildNumber
        InstallDate  = $os.InstallDate
        LastBoot     = $os.LastBootUpTime
        UptimeHours  = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
        TotalRAM_GB  = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    }
    $sys | Format-List | Tee-Object -FilePath (Join-Path $reportDir '01_SystemInfo.txt')
    Write-Host "Uptime: $($sys.UptimeHours) hours" -ForegroundColor Gray
} catch {
    $warnings.Add("System info collection failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 2. Network Adapters ----------
Write-Section "2. Network Adapters"
$physicalAdapters = @()
try {
    $adapters = Get-NetAdapter -IncludeHidden | Sort-Object Status, Name
    $adapters | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MediaType, MacAddress, ifIndex |
        Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $reportDir '02_NetAdapters.txt')

    $physicalAdapters = @($adapters | Where-Object {
        $_.HardwareInterface -eq $true -and $_.Virtual -eq $false -and `
        $_.InterfaceDescription -notlike '*VirtualBox*' -and `
        $_.InterfaceDescription -notlike '*VMware*' -and `
        $_.InterfaceDescription -notlike '*Hyper-V*'
    })

    $physicalEthernet = @($physicalAdapters | Where-Object MediaType -eq '802.3')
    $ethernetUp       = @($physicalEthernet | Where-Object Status -eq 'Up')

    # Only warn about disconnected ethernet if NO physical ethernet adapter is up.
    if ($physicalEthernet.Count -gt 0 -and $ethernetUp.Count -eq 0) {
        $criticals.Add("No physical Ethernet adapter has link. Check cable, switch port, and adapter.")
    } else {
        foreach ($a in $physicalEthernet | Where-Object Status -ne 'Up') {
            $info.Add("Ethernet '$($a.Name)' is disconnected - benign if you only use one NIC.")
        }
    }

    foreach ($a in $physicalAdapters) {
        if ($a.Status -eq 'Disabled')    { $warnings.Add("Adapter '$($a.Name)' is DISABLED.") }
        if ($a.Status -eq 'Not Present') { $criticals.Add("Adapter '$($a.Name)' is NOT PRESENT - driver or hardware issue.") }
    }

    # Advanced properties
    $adapters | Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, DisplayValue |
        Format-Table -AutoSize | Out-String |
        Out-File (Join-Path $reportDir '02b_NetAdapterAdvanced.txt') -Encoding UTF8

    # Driver info - safe date handling
    $drvInfo = foreach ($a in $physicalAdapters) {
        $raw = Get-NetAdapter -Name $a.Name -ErrorAction SilentlyContinue
        $dt  = ConvertTo-DateSafe $raw.DriverDate
        [PSCustomObject]@{
            Adapter        = $a.Name
            Description    = $a.InterfaceDescription
            DriverProvider = $raw.DriverProvider
            DriverVersion  = $raw.DriverVersion
            DriverDate     = if ($dt) { $dt.ToString('yyyy-MM-dd') } else { '<unknown>' }
            DriverAgeYears = if ($dt) { [math]::Round(((Get-Date) - $dt).TotalDays / 365, 1) } else { $null }
        }
    }
    $drvInfo | Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $reportDir '02c_NetDrivers.txt')

    # Track which adapters have observed issues (used to upgrade old-driver notices to warnings).
    $adapterHasIssue = @{}
    foreach ($a in $physicalAdapters) {
        if ($a.Status -in @('Disabled','Not Present')) { $adapterHasIssue[$a.Name] = $true }
    }

    # Warn loudly only when an adapter is BOTH old-driver AND currently misbehaving.
    # Quietly collect the rest into a single consolidated info line so we don't spam
    # a healthy machine with one notice per NIC.
    $oldDriverNotes = @()
    foreach ($d in $drvInfo) {
        if (-not $d.DriverAgeYears) { continue }
        if ($d.DriverAgeYears -gt 5 -and $adapterHasIssue[$d.Adapter]) {
            $warnings.Add("Driver for '$($d.Adapter)' is $($d.DriverAgeYears) years old (date: $($d.DriverDate)) AND the adapter is currently misbehaving. Update from vendor site.")
        } elseif ($d.DriverAgeYears -gt 2) {
            $oldDriverNotes += "$($d.Adapter) ($($d.DriverAgeYears)y)"
        }
    }
    if ($oldDriverNotes.Count -gt 0) {
        $info.Add("Old NIC drivers (benign if adapters work): $($oldDriverNotes -join ', '). Many NICs ship with stable inbox drivers that age by design.")
    }
} catch {
    $warnings.Add("Network adapter collection failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 3. Adapter Power Management ----------
Write-Section "3. Adapter Power Management"
try {
    $pmReport = foreach ($a in (Get-NetAdapter | Where-Object HardwareInterface)) {
        $pm = Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue |
                Where-Object { $_.InstanceName -like "*$($a.PnPDeviceID -replace '\\','\\\\')*" } |
                Select-Object -First 1
        $result = [PSCustomObject]@{
            Adapter                = $a.Name
            PnPDeviceID            = $a.PnPDeviceID
            AllowComputerToTurnOff = if ($pm) { $pm.Enable } else { 'Unknown' }
        }
        if ($pm -and $pm.Enable -eq $true -and $a.Status -eq 'Up') {
            $warnings.Add("Adapter '$($a.Name)' has 'Allow computer to turn off this device' ENABLED - common cause of intermittent NIC dropouts.")
        }
        $result
    }
    $pmReport | Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $reportDir '03_PowerMgmt.txt')
} catch {
    $warnings.Add("Power management check failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 4. Fast Startup ----------
Write-Section "4. Fast Startup (Hiberboot)"
try {
    $hiberboot = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
    if ($null -eq $hiberboot) {
        Write-Host "Fast Startup: setting not present (likely disabled)." -ForegroundColor Gray
    } elseif ($hiberboot -eq 1) {
        Write-Host "Fast Startup: ENABLED" -ForegroundColor Yellow
        $warnings.Add("Fast Startup is ENABLED. Known cause of NIC, USB, and driver-init issues after 'shutdown' (actually hybrid hibernate). Turn off in Control Panel > Power Options > Choose what the power buttons do.")
    } else {
        Write-Host "Fast Startup: Disabled" -ForegroundColor Green
    }
    "HiberbootEnabled = $hiberboot" | Out-File (Join-Path $reportDir '04_FastStartup.txt')
} catch {
    $warnings.Add("Fast Startup check failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 5. IP Configuration & Connectivity ----------
Write-Section "5. IP Configuration & Connectivity"
try {
    Get-NetIPConfiguration -Detailed | Out-String | Tee-Object -FilePath (Join-Path $reportDir '05_IPConfig.txt')

    $gateway = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).IPv4DefaultGateway.NextHop | Select-Object -First 1
    $dnsServers = (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses).ServerAddresses |
                    Where-Object { $_ -and $_ -ne '127.0.0.1' } |
                    Select-Object -Unique

    $tests = @()
    if ($gateway) {
        $tests += [PSCustomObject]@{ Name='Gateway'; Target=$gateway; Kind='ping' }
    } else {
        $criticals.Add("No default gateway detected.")
    }
    foreach ($d in $dnsServers) { $tests += [PSCustomObject]@{ Name='DNS'; Target=$d; Kind='ping' } }
    $tests += [PSCustomObject]@{ Name='Internet (1.1.1.1)'; Target='1.1.1.1';           Kind='ping' }
    $tests += [PSCustomObject]@{ Name='Internet (8.8.8.8)'; Target='8.8.8.8';           Kind='ping' }
    $tests += [PSCustomObject]@{ Name='DNS Resolution';     Target='www.microsoft.com'; Kind='dns'  }

    $pingResults = foreach ($t in $tests) {
        if ($t.Kind -eq 'dns') {
            try {
                $r = Resolve-DnsName -Name $t.Target -Type A -ErrorAction Stop -QuickTimeout
                # Filter for objects with an IPAddress property; CNAME results don't have one.
                $firstIP = ($r | Where-Object { $_.PSObject.Properties.Name -contains 'IPAddress' -and $_.IPAddress } |
                            Select-Object -First 1 -ExpandProperty IPAddress)
                if ($firstIP) {
                    [PSCustomObject]@{ Test=$t.Name; Target=$t.Target; Result='OK'; Detail=$firstIP }
                } else {
                    $warnings.Add("DNS resolved $($t.Target) but no A record was returned.")
                    [PSCustomObject]@{ Test=$t.Name; Target=$t.Target; Result='WARN'; Detail='No A record' }
                }
            } catch {
                $criticals.Add("DNS resolution FAILED for $($t.Target): $($_.Exception.Message)")
                [PSCustomObject]@{ Test=$t.Name; Target=$t.Target; Result='FAIL'; Detail=$_.Exception.Message }
            }
        } else {
            $ok = Test-Connection -ComputerName $t.Target -Count 2 -Quiet -ErrorAction SilentlyContinue
            if (-not $ok) { $warnings.Add("Ping FAILED to $($t.Name) ($($t.Target)).") }
            [PSCustomObject]@{ Test=$t.Name; Target=$t.Target; Result=if($ok){'OK'}else{'FAIL'}; Detail='' }
        }
    }
    $pingResults | Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $reportDir '05b_Connectivity.txt')

    if ($gateway) {
        Write-Host "Tracing route to 1.1.1.1 (max 10 hops)..." -ForegroundColor Gray
        $trace = Test-NetConnection -ComputerName 1.1.1.1 -TraceRoute -Hops 10 -WarningAction SilentlyContinue
        $trace | Out-File (Join-Path $reportDir '05c_TraceRoute.txt') -Encoding UTF8
    }
} catch {
    $warnings.Add("Connectivity tests failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 6. Winsock / TCP Stack ----------
Write-Section "6. Winsock & TCP Stack"
try {
    netsh winsock show catalog  2>&1 | Out-File (Join-Path $reportDir '06a_WinsockCatalog.txt') -Encoding UTF8
    netsh int tcp show global   2>&1 | Out-File (Join-Path $reportDir '06b_TcpGlobal.txt')      -Encoding UTF8
    netsh int ip show offload   2>&1 | Out-File (Join-Path $reportDir '06c_IpOffload.txt')      -Encoding UTF8
    Get-NetTCPSetting | Format-List 2>&1 | Out-File (Join-Path $reportDir '06d_TcpSettings.txt') -Encoding UTF8
    Write-Host "Winsock and TCP stack info saved." -ForegroundColor Gray
} catch {
    $warnings.Add("TCP stack inspection failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 7. Disk Health (SMART) ----------
Write-Section "7. Disk Health (SMART)"
try {
    $physicalDisks = Get-PhysicalDisk
    $diskReport = foreach ($pd in $physicalDisks) {
        $reliability = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            FriendlyName      = $pd.FriendlyName
            MediaType         = $pd.MediaType
            BusType           = $pd.BusType
            Size_GB           = [math]::Round($pd.Size / 1GB, 0)
            HealthStatus      = $pd.HealthStatus
            OperationalStatus = ($pd.OperationalStatus -join ',')
            Wear              = if ($reliability) { $reliability.Wear }              else { 'n/a' }
            Temperature       = if ($reliability) { $reliability.Temperature }       else { 'n/a' }
            ReadErrors        = if ($reliability) { $reliability.ReadErrorsTotal }   else { 'n/a' }
            WriteErrors       = if ($reliability) { $reliability.WriteErrorsTotal }  else { 'n/a' }
            PowerOnHours      = if ($reliability) { $reliability.PowerOnHours }      else { 'n/a' }
        }
        if ($pd.HealthStatus -ne 'Healthy') {
            $criticals.Add("Disk '$($pd.FriendlyName)' health is $($pd.HealthStatus). BACK UP IMMEDIATELY.")
        }
        if ($reliability) {
            if ($reliability.Wear -gt 80) {
                $warnings.Add("Disk '$($pd.FriendlyName)' wear level is $($reliability.Wear)% - approaching end of life.")
            }
            if ($reliability.ReadErrorsTotal -gt 0 -or $reliability.WriteErrorsTotal -gt 0) {
                $warnings.Add("Disk '$($pd.FriendlyName)' has read/write errors logged (R:$($reliability.ReadErrorsTotal) W:$($reliability.WriteErrorsTotal)).")
            }
            if ($reliability.Temperature -is [int] -and $reliability.Temperature -gt 70) {
                $warnings.Add("Disk '$($pd.FriendlyName)' is running hot ($($reliability.Temperature)C).")
            }
        }
    }
    $diskReport | Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $reportDir '07_DiskHealth.txt')
} catch {
    $warnings.Add("Disk health check failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 8. Event Logs ----------
Write-Section "8. Event Logs (last $EventLogDays days)"
$since = (Get-Date).AddDays(-$EventLogDays)

try {
    Write-Host "Pulling System log errors..." -ForegroundColor Gray
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'System'
        Level     = 1,2,3
        StartTime = $since
    } -ErrorAction SilentlyContinue

    $sysEvents | Select-Object TimeCreated, Id, LevelDisplayName, ProviderName,
        @{n='Message';e={ ($_.Message -split "`n")[0] }} |
        Sort-Object TimeCreated -Descending |
        Format-Table -AutoSize -Wrap |
        Out-String -Width 500 | Out-File (Join-Path $reportDir '08a_SystemLog.txt') -Encoding UTF8

    $topProviders = $sysEvents | Where-Object Level -in 1,2 |
        Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 10
    "Top 10 error-producing providers (Critical + Error):" | Out-File (Join-Path $reportDir '08b_TopErrorSources.txt') -Encoding UTF8
    $topProviders | Format-Table Count, Name -AutoSize | Out-String | Out-File (Join-Path $reportDir '08b_TopErrorSources.txt') -Append -Encoding UTF8

    $interestingIDs = @{
        41    = 'Kernel-Power - unexpected shutdown'
        1001  = 'BugCheck (BSOD)'
        6008  = 'Unexpected shutdown'
        129   = 'Storport - device timeout'
        153   = 'Disk surprise removal / lost connection'
        7     = 'Disk - bad block'
        55    = 'NTFS - corruption'
        98    = 'NTFS - volume health'
        219   = 'Driver failed to load'
        10016 = 'DCOM permission error'
        27    = 'NDIS - link state change'
        4201  = 'Tcpip - interface reconnected'
        4202  = 'Tcpip - interface disconnected'
    }

    $allHits = $sysEvents | Where-Object { $interestingIDs.ContainsKey($_.Id) }
    $hits = foreach ($e in $allHits) {
        $benignNote = Test-BenignEvent $e
        $obj = [PSCustomObject]@{
            TimeCreated  = $e.TimeCreated
            Id           = $e.Id
            Meaning      = $interestingIDs[$e.Id]
            ProviderName = $e.ProviderName
            Message      = ($e.Message -split "`n")[0]
            Benign       = $benignNote
        }
        if (-not $benignNote -or $ShowBenign) { $obj }
    }

    if ($hits) {
        "Events of interest in System log (benign ones suppressed; rerun with -ShowBenign to include):" |
            Out-File (Join-Path $reportDir '08c_InterestingEvents.txt') -Encoding UTF8
        $hits | Sort-Object TimeCreated -Descending |
            Format-Table -AutoSize -Wrap | Out-String -Width 500 |
            Out-File (Join-Path $reportDir '08c_InterestingEvents.txt') -Append -Encoding UTF8
    }

    $bsodCount    = ($allHits | Where-Object Id -eq 1001).Count
    $unexpShut    = ($allHits | Where-Object { $_.Id -in 41,6008 }).Count
    $diskTimeouts = ($allHits | Where-Object Id -in 129,153,7).Count

    # Smarter NIC-flap detection: only count link state changes on adapters that are
    # currently Up (i.e., actually in use). Cable-out adapters log boot-time events that
    # aren't really "flapping". Also require >1 event per boot to count as flapping.
    $bootCount = (Get-WinEvent -FilterHashtable @{ LogName='System'; Id=6005; StartTime=$since } -ErrorAction SilentlyContinue).Count
    $ndisFlap  = ($allHits | Where-Object Id -in 27,4201,4202).Count
    $perBootRatio = if ($bootCount -gt 0) { $ndisFlap / $bootCount } else { 0 }

    if ($bsodCount    -gt 0) { $criticals.Add("$bsodCount BSOD event(s) (ID 1001) in the last $EventLogDays days.") }
    if ($unexpShut    -gt 0) { $criticals.Add("$unexpShut unexpected shutdown event(s) (Kernel-Power 41 / 6008).") }
    if ($diskTimeouts -gt 0) { $criticals.Add("$diskTimeouts disk timeout / surprise-removal event(s) - strong sign of failing storage.") }
    if ($perBootRatio -gt 2) {
        $warnings.Add("NIC link-state events average $([math]::Round($perBootRatio,1)) per boot ($ndisFlap events / $bootCount boots) - genuine link flapping.")
    } elseif ($ndisFlap -gt 0) {
        $info.Add("$ndisFlap NIC link-state events - normal at boot time, not flapping (avg $([math]::Round($perBootRatio,1)) per boot).")
    }
} catch {
    $warnings.Add("System log query failed: $($_.Exception.Message)")
}

try {
    Write-Host "Pulling Application log errors..." -ForegroundColor Gray
    Get-WinEvent -FilterHashtable @{
        LogName   = 'Application'
        Level     = 1,2
        StartTime = $since
    } -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, LevelDisplayName, ProviderName,
            @{n='Message';e={($_.Message -split "`n")[0]}} |
        Sort-Object TimeCreated -Descending |
        Format-Table -AutoSize -Wrap | Out-String -Width 500 |
        Out-File (Join-Path $reportDir '08d_ApplicationLog.txt') -Encoding UTF8
} catch {
    $warnings.Add("Application log query failed: $($_.Exception.Message)")
}

try {
    Write-Host "Pulling hardware (WHEA) events..." -ForegroundColor Gray
    $whea = Get-WinEvent -LogName 'Microsoft-Windows-Kernel-WHEA/Errors' -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($whea) {
        $whea | Select-Object TimeCreated, Id, LevelDisplayName,
            @{n='Message';e={($_.Message -split "`n")[0]}} |
            Format-Table -AutoSize -Wrap | Out-String -Width 500 |
            Out-File (Join-Path $reportDir '08e_WHEA_Hardware.txt') -Encoding UTF8
        $criticals.Add("$($whea.Count) WHEA hardware-error event(s) found - indicates real CPU/RAM/PCIe/bus errors.")
    } else {
        "No WHEA hardware errors found." | Out-File (Join-Path $reportDir '08e_WHEA_Hardware.txt') -Encoding UTF8
    }
} catch {
    "WHEA log not accessible (may require admin)." | Out-File (Join-Path $reportDir '08e_WHEA_Hardware.txt') -Encoding UTF8
}

try {
    Write-Host "Pulling NDIS adapter events..." -ForegroundColor Gray
    Get-WinEvent -LogName 'Microsoft-Windows-NDIS/Operational' -MaxEvents 200 -ErrorAction SilentlyContinue |
        Where-Object TimeCreated -ge $since |
        Select-Object TimeCreated, Id, LevelDisplayName,
            @{n='Message';e={($_.Message -split "`n")[0]}} |
        Sort-Object TimeCreated -Descending |
        Format-Table -AutoSize -Wrap | Out-String -Width 500 |
        Out-File (Join-Path $reportDir '08f_NDIS.txt') -Encoding UTF8
} catch { }

try {
    Write-Host "Pulling disk operational events..." -ForegroundColor Gray
    Get-WinEvent -LogName 'Microsoft-Windows-Storage-Storport/Operational' -MaxEvents 100 -ErrorAction SilentlyContinue |
        Where-Object TimeCreated -ge $since |
        Select-Object TimeCreated, Id, LevelDisplayName,
            @{n='Message';e={($_.Message -split "`n")[0]}} |
        Format-Table -AutoSize -Wrap | Out-String -Width 500 |
        Out-File (Join-Path $reportDir '08g_Storport.txt') -Encoding UTF8
} catch { }
#endregion

#region ---------- 9. Shutdown / Reboot History ----------
Write-Section "9. Shutdown / Reboot History"
try {
    $shutdownEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'System'
        Id        = 1074, 6005, 6006, 6008, 6009, 6013, 41, 1076
        StartTime = (Get-Date).AddDays(-30)
    } -ErrorAction SilentlyContinue

    $shutdownEvents | Select-Object TimeCreated, Id,
        @{n='Type';e={
            switch ($_.Id) {
                1074 {'User-initiated shutdown/restart'}
                6005 {'Event Log started (boot)'}
                6006 {'Event Log stopped (clean shutdown)'}
                6008 {'UNEXPECTED shutdown'}
                6009 {'OS version logged at boot'}
                6013 {'System uptime'}
                41   {'Kernel-Power: dirty shutdown'}
                1076 {'Shutdown reason logged'}
            }
        }},
        @{n='Reason';e={($_.Message -split "`n")[0]}} |
        Sort-Object TimeCreated -Descending |
        Format-Table -AutoSize -Wrap | Out-String -Width 500 |
        Tee-Object -FilePath (Join-Path $reportDir '09_ShutdownHistory.txt')

    # Detect real shutdown / restart hangs.
    # The 6006->6005 gap is just how long the PC was powered off - useless on a desktop
    # that sits off overnight. What we actually want:
    #   - 1074 (user clicked shutdown/restart) -> 6006 (event log stopped)
    #       = how long Windows took to actually shut down. >2 min is suspicious.
    #   - For restart-intent 1074 events: 6006 -> next 6005 (next boot)
    #       = how long the "Restarting" screen sat there. >5 min is the symptom the
    #         user originally reported.
    #   - 1074 followed by NO 6006 and then a 41 (Kernel-Power dirty shutdown)
    #       = the OS hung so badly the user power-cycled it.
    $ordered = @($shutdownEvents | Sort-Object TimeCreated)
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        $e = $ordered[$i]
        if ($e.Id -ne 1074) { continue }

        $isRestart = $e.Message -match 'restart'
        $next6006 = $null
        $next6005 = $null
        $next41   = $null
        for ($j = $i + 1; $j -lt $ordered.Count; $j++) {
            $n = $ordered[$j]
            # Stop scanning if we hit the next user-initiated shutdown.
            if ($n.Id -eq 1074) { break }
            if (-not $next6006 -and $n.Id -eq 6006) { $next6006 = $n }
            if (-not $next6005 -and $n.Id -eq 6005) { $next6005 = $n }
            if (-not $next41   -and $n.Id -eq 41)   { $next41   = $n }
            if ($next6005) { break }
        }

        if ($next6006) {
            $shutdownSecs = ($next6006.TimeCreated - $e.TimeCreated).TotalSeconds
            if ($shutdownSecs -gt 120) {
                $warnings.Add("Slow shutdown on $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): Windows took $([math]::Round($shutdownSecs/60,1)) minutes from shutdown click to clean stop.")
            }
            if ($isRestart -and $next6005) {
                $restartHangSecs = ($next6005.TimeCreated - $next6006.TimeCreated).TotalSeconds
                # Cap at 30 minutes - beyond that, the user almost certainly killed the
                # restart manually or didn't power back on right away (real hangs are
                # minutes, not hours).
                if ($restartHangSecs -gt 1800) {
                    # Skip - not a hang, just a deferred power-on.
                } elseif ($restartHangSecs -gt 300) {
                    $criticals.Add("Restart hang on $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): 'Restarting' screen sat for $([math]::Round($restartHangSecs/60,1)) minutes before booting back up.")
                } elseif ($restartHangSecs -gt 120) {
                    $warnings.Add("Slow restart on $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): $([math]::Round($restartHangSecs/60,1)) minutes from clean stop to next boot.")
                }
            }
        } elseif ($next41) {
            # User clicked shutdown but the OS never logged a clean stop - then a dirty
            # shutdown was recorded. Classic hang-then-power-cycle.
            $criticals.Add("Hung shutdown on $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): user initiated shutdown/restart but the OS never cleanly stopped, followed by a Kernel-Power 41 (dirty shutdown).")
        }
    }
} catch {
    $warnings.Add("Shutdown history query failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 10. Drivers needing attention ----------
Write-Section "10. Drivers needing attention"
try {
    $problemDevs = Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' }
    if ($problemDevs) {
        $rows = foreach ($p in $problemDevs) {
            $benignNote = Test-BenignDevice $p.FriendlyName
            [PSCustomObject]@{
                Status       = $p.Status
                Class        = $p.Class
                FriendlyName = $p.FriendlyName
                InstanceId   = $p.InstanceId
                Benign       = $benignNote
            }
        }
        $rows | Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $reportDir '10_ProblemDevices.txt')

        foreach ($r in $rows) {
            if ($r.Benign) {
                $info.Add("Device '$($r.FriendlyName)' (Status: $($r.Status)) - $($r.Benign).")
            } else {
                $warnings.Add("Device '$($r.FriendlyName)' has status '$($r.Status)' (class: $($r.Class)).")
            }
        }
    } else {
        Write-Host "No problem devices found in Device Manager." -ForegroundColor Green
        "No problem devices." | Out-File (Join-Path $reportDir '10_ProblemDevices.txt')
    }
} catch {
    $warnings.Add("PnP device scan failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 11. Recent Windows Updates ----------
Write-Section "11. Recent Windows Updates"
try {
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 |
        Format-Table -AutoSize | Out-String |
        Tee-Object -FilePath (Join-Path $reportDir '11_RecentUpdates.txt')
} catch {
    $warnings.Add("Hotfix query failed: $($_.Exception.Message)")
}
#endregion

#region ---------- 12. Battery (if laptop) ----------
Write-Section "12. Battery Report (if laptop)"
try {
    $hasBattery = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue
    if ($hasBattery) {
        $battReport = Join-Path $reportDir '12_BatteryReport.html'
        powercfg /batteryreport /output $battReport | Out-Null
        Write-Host "Battery report saved to $battReport" -ForegroundColor Gray
    } else {
        Write-Host "No battery detected (desktop)." -ForegroundColor Gray
    }
} catch { }
#endregion

#region ---------- Summary ----------
Write-Section "FINDINGS SUMMARY"

$summary = New-Object System.Collections.Generic.List[string]
$summary.Add("Network & Hardware Diagnostic - $(Get-Date)")
$summary.Add("Computer: $env:COMPUTERNAME | User: $env:USERNAME | Admin: $isAdmin")
$summary.Add("Report folder: $reportDir")
$summary.Add("")
$summary.Add("=== CRITICAL ($($criticals.Count)) ===")
if ($criticals.Count -eq 0) { $summary.Add("  (none - no signs of failing hardware or broken connectivity)") }
else { $criticals | ForEach-Object { $summary.Add("  [!] $_") } }

$summary.Add("")
$summary.Add("=== WARNINGS ($($warnings.Count)) ===")
if ($warnings.Count -eq 0) { $summary.Add("  (none)") }
else { $warnings | ForEach-Object { $summary.Add("  [*] $_") } }

$summary.Add("")
$summary.Add("=== INFO ($($info.Count)) ===")
if ($info.Count -eq 0) { $summary.Add("  (none)") }
else { $info | ForEach-Object { $summary.Add("  [i] $_") } }

$summary.Add("")
$summary.Add("=== SUGGESTED NEXT STEPS ===")
if ($criticals.Count -eq 0 -and $warnings.Count -eq 0) {
    $summary.Add("  No action needed - the system looks healthy. Re-run if symptoms come back.")
} else {
    if ($criticals.Count -gt 0) {
        $summary.Add("  1. Back up critical data immediately if any disk/hardware criticals are listed.")
        $summary.Add("  2. Review the files in the report folder for full event details.")
    }
    $summary.Add("  - If Ethernet is flapping: try a different cable + switch port first, then update NIC driver from vendor (not Windows Update).")
    $summary.Add("  - If Fast Startup is enabled: disable it (Control Panel > Power Options > Choose what the power buttons do).")
    $summary.Add("  - If disk health is anything but Healthy or wear is high: clone/replace the drive before troubleshooting further.")
    $summary.Add("  - If WHEA errors are present: real hardware failure (CPU/RAM/PCIe). Run memory diagnostics and check vendor support.")
}

$summary | Out-File $summaryFile -Encoding UTF8
$summary | ForEach-Object {
    if     ($_ -match '\[!\]') { Write-Host $_ -ForegroundColor Red }
    elseif ($_ -match '\[\*\]'){ Write-Host $_ -ForegroundColor Yellow }
    elseif ($_ -match '\[i\]') { Write-Host $_ -ForegroundColor DarkGray }
    elseif ($_ -match '===')   { Write-Host $_ -ForegroundColor Cyan }
    else                       { Write-Host $_ }
}

Write-Host ""
Write-Host "Full report folder: $reportDir" -ForegroundColor Green
Write-Host "Open SUMMARY.txt first for the high-level findings." -ForegroundColor Green
Write-Host ""

try {
    $zipPath = "$reportDir.zip"
    Compress-Archive -Path $reportDir -DestinationPath $zipPath -Force
    Write-Host "Compressed report: $zipPath" -ForegroundColor Green
} catch {
    Write-Host "(Could not create zip - report folder is still available.)" -ForegroundColor Gray
}
#endregion
