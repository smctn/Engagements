<#
.SYNOPSIS
    Read-only Hyper-V discovery for a cybersecurity assessment.

.DESCRIPTION
    WHAT THIS SCRIPT DOES
      - Reads the configuration of THIS Hyper-V host: host settings, virtual
        machines, checkpoints, replication, virtual switches, virtual disks,
        storage and who can administer the host.
      - Writes the results as CSV files into ONE new folder and packs them
        into ONE ZIP with a contents page. You look through it, then send the ZIP
        to the assessor.

    WHAT THIS SCRIPT NEVER DOES
      - It makes no changes. It only runs "Get-" commands and registry reads.
        It does not start, stop, move, checkpoint or reconfigure anything.
      - It does not look inside any virtual machine or any virtual disk. The
        guest operating system name is what each running virtual machine
        already reports to the host. For virtual disks it reads the size and
        type of the disk file, not its contents.
      - It does not record the text of a virtual machine's Notes field, only
        whether there is one, because notes sometimes hold passwords.
      - It does not send anything to anyone. No uploads, no email, no web
        requests. It talks only to this host and, on a cluster, to the cluster
        service this host is part of. Windows may also ask your domain
        controller to turn account IDs into names when it lists the
        Administrators groups.
      - It installs nothing and downloads nothing.

    DATA SOURCES TOUCHED
      1. Host basics               (Get-CimInstance Win32_OperatingSystem, Win32_ComputerSystem; Get-HotFix; registry)
      2. Hyper-V host settings     (Get-VMHost, Get-VMMigrationNetwork, Get-VMReplicationServer, Get-VMHostSupportedVersion)
      3. Cluster, if there is one  (Get-Cluster, Get-ClusterNode, Get-ClusterQuorum, Get-ClusterSharedVolume)
      4. Virtual machines          (Get-VM, Get-VMSecurity, Get-VMFirmware, Get-VMIntegrationService,
                                    Get-CimInstance Msvm_KvpExchangeComponent)
      5. Checkpoints               (Get-VMSnapshot)
      6. Replication               (Get-VMReplication)
      7. Virtual networking        (Get-VMSwitch, Get-VMNetworkAdapter, Get-VMNetworkAdapterVlan, Get-NetAdapter, Get-NetIPAddress)
      8. Virtual disks             (Get-VMHardDiskDrive, Get-VHD)
      9. Storage                   (Get-Volume)
     10. Host access and protection (Get-LocalGroupMember, Get-WindowsFeature, Get-NetFirewallProfile,
                                    Get-MpComputerStatus, Get-WBSummary, registry)

    HOW TO RUN
      On the Hyper-V host, in an elevated PowerShell window (Run as administrator):

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-HyperVDiscovery.ps1

      On a failover cluster, run it once on EVERY node. Each run lists the
      virtual machines that are on that node at that moment.

.PARAMETER OutputPath
    Folder to write results to. Defaults to a new timestamped folder next to this script.

.PARAMETER SkipDiskDetails
    Do not open each virtual disk file's header for its size and type. Use this if the host has hundreds of disks.

.NOTES
    Version: 1.1.0
    Requires: Windows PowerShell 5.1 on Windows Server 2016 or later, or Windows 10 or 11 with Hyper-V.
    Uses the Hyper-V PowerShell module that Windows installs with the Hyper-V management tools.
    No other modules to install.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$OutputPath = '',
    [switch]$SkipDiskDetails
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.1.0'
$HostName = "$env:COMPUTERNAME"
if (-not $HostName) { $HostName = [System.Net.Dns]::GetHostName() }

if (-not (Get-Command Get-VMHost -ErrorAction SilentlyContinue)) {
    throw 'The Hyper-V PowerShell commands are not on this computer. Run this script on the Hyper-V host itself. If this is the host, add the feature "Hyper-V Module for Windows PowerShell" first.'
}

# ---------------------------------------------------------------------------
# Output folder and logging helpers
# ---------------------------------------------------------------------------
if (-not $OutputPath) {
    $baseFolder = $PSScriptRoot
    if (-not $baseFolder) { $baseFolder = (Get-Location).Path }
    $folderName = 'HyperV-Discovery_{0}_{1}' -f $HostName, (Get-Date -Format 'yyyyMMdd_HHmmss')
    $OutputPath = Join-Path $baseFolder $folderName
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$LogFile = Join-Path $OutputPath 'run_log.txt'
$CollectedUtc = (Get-Date).ToUniversalTime().ToString('s')

function Write-Log {
    # Writes one line to the screen and to run_log.txt in the output folder.
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 's'), $Level, $Message
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    if ($Level -eq 'INFO') { Write-Host $line }
    elseif ($Level -eq 'SKIPPED') { Write-Host $line -ForegroundColor Yellow }
    else { Write-Host $line -ForegroundColor Red }
}

function Save-Csv {
    # Writes rows to a CSV file in the output folder.
    param($Rows, [string]$FileName)
    $rowArray = @($Rows | Where-Object { $null -ne $_ })
    if ($rowArray.Count -eq 0) {
        Write-Log ('{0} - nothing found, file not written' -f $FileName)
        return
    }
    $path = Join-Path $OutputPath $FileName
    $rowArray | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    $script:SavedFiles.Add([pscustomobject]@{ Name = $FileName; Rows = $rowArray.Count })
    Write-Log ('Wrote {0} ({1} rows)' -f $FileName, $rowArray.Count)
}

# ---------------------------------------------------------------------------
# Contents page and ZIP
# ---------------------------------------------------------------------------
$ResultTitle = 'Hyper-V discovery results'

# What each file holds and why the assessor needs it. Printed on the contents page.
$FileNotes = [ordered]@{
    'hv_host.csv'         = 'Host version, patch level, backup, antivirus and security settings. One row.'
    'hv_vms.csv'          = 'Virtual machines with version, security options and state.'
    'hv_checkpoints.csv'  = 'Checkpoints and their age. Old ones are a risk.'
    'hv_replication.csv'  = 'Replication to another host.'
    'hv_vm_network.csv'   = 'Which network each virtual machine is on.'
    'hv_switches.csv'     = 'Virtual switches.'
    'hv_host_network.csv' = 'The host''s own network adapters.'
    'hv_disks.csv'        = 'Virtual disk files with size and type. No contents.'
    'hv_storage.csv'      = 'Drives and free space.'
    'hv_admins.csv'       = 'Who can administer the host.'
}
$NotCollected = @(
    'Nothing from inside any virtual machine or virtual disk.',
    'No passwords. The text of Notes fields is left out.'
)
$script:SavedFiles = New-Object System.Collections.Generic.List[object]

function Complete-Results {
    # Puts the contents page on top of the log, then packs the files this script
    # wrote (and nothing else in the folder) into one ZIP next to the folder.
    $logLines = @(Get-Content -LiteralPath $LogFile -Encoding UTF8)
    $skipped = @($logLines | Where-Object { $_ -like '* `[SKIPPED`] *' }).Count
    $page = New-Object System.Collections.Generic.List[string]
    $page.Add($ResultTitle)
    $page.Add(('Made on {0} by script version {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $ScriptVersion))
    $page.Add('')
    $page.Add('WHAT IS IN HERE')
    $page.Add('This is everything the script collected. Each file is a plain table you can open in Excel.')
    $page.Add('')
    foreach ($f in @($script:SavedFiles | Sort-Object Name)) {
        $page.Add(('  {0}  ({1} rows)' -f $f.Name, $f.Rows))
        if ($FileNotes.Contains($f.Name)) { $page.Add(('      {0}' -f $FileNotes[$f.Name])) }
    }
    $page.Add('')
    $page.Add('WHAT IS NOT IN HERE')
    foreach ($n in $NotCollected) { $page.Add(('  - {0}' -f $n)) }
    $page.Add('')
    if ($skipped -gt 0) { $page.Add(('{0} notes about things that could not be read are marked in the log below. That is normal when a feature is not in use.' -f $skipped)) }
    $page.Add('The script changed nothing and sent nothing to the assessor. You decide whether to send this.')
    $page.Add('')
    $page.Add('FULL LOG OF WHAT THE SCRIPT DID')
    foreach ($l in $logLines) { $page.Add($l) }
    $pageName = '00_READ_ME_run_log.txt'
    $pagePath = Join-Path $OutputPath $pageName
    $page | Set-Content -LiteralPath $pagePath -Encoding UTF8
    Remove-Item -LiteralPath $LogFile

    $folder = (Resolve-Path -LiteralPath $OutputPath).ProviderPath.TrimEnd('\', '/')
    $zipPath = '{0}.zip' -f $folder
    # Results written straight to the top of a drive: put the ZIP there too.
    if ($folder -match '^([A-Za-z]:)?$') {
        $folder = '{0}{1}' -f $folder, [System.IO.Path]::DirectorySeparatorChar
        $zipPath = Join-Path $folder 'Discovery-Results.zip'
    }
    if (Test-Path -LiteralPath $zipPath) { $zipPath = '{0}_{1}.zip' -f ($zipPath -replace '\.zip$', ''), (Get-Date -Format 'yyyyMMdd_HHmmss') }
    $zipError = ''
    try {
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($name in @($pageName) + @($script:SavedFiles | ForEach-Object { $_.Name } | Sort-Object)) {
                [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $folder $name), $name)
            }
        }
        finally { $zip.Dispose() }
    }
    catch { $zipError = $_.Exception.Message }

    Write-Host ''
    if ($zipError) {
        Write-Host ('The ZIP could not be made: {0}' -f $zipError) -ForegroundColor Yellow
        Write-Host ('Please send this folder instead: {0}' -f $folder)
    }
    else {
        Write-Host 'Done. This is the ONE file to send:' -ForegroundColor Green
        Write-Host ('  {0}' -f $zipPath)
        Write-Host ('To look through it first, open {0}. It says what each file is. The folder next to the ZIP holds the same files.' -f $pageName)
        Write-Host 'Send the ZIP using the secure link your assessor gave you.'
    }
    if ($skipped -gt 0) { Write-Host ('{0} things could not be read. They are marked in {1}.' -f $skipped, $pageName) }
}

function Invoke-Section {
    # Runs one collection section. If it fails, the reason is logged and the
    # script carries on with the next section.
    param([string]$Name, [string]$Commands, [scriptblock]$Action)
    Write-Log ('START {0} | commands used: {1}' -f $Name, $Commands)
    try {
        & $Action
    }
    catch {
        Write-Log ('{0} did not complete: {1}' -f $Name, $_.Exception.Message) 'SKIPPED'
    }
}

function Join-Values {
    # Turns a list into one text cell for the CSV.
    param($Values)
    (@($Values) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" }) -join '; '
}

function Get-DaysSince {
    param($Date)
    if ($Date) { [int]((Get-Date) - [datetime]$Date).TotalDays } else { '' }
}

function Get-RegValue {
    # Reads one registry value. Returns nothing if the key or value is absent.
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch { return $null }
}

function ConvertTo-GB {
    param($Bytes)
    if ($null -eq $Bytes -or "$Bytes" -eq '') { return '' }
    return [math]::Round(([double]$Bytes / 1GB), 1)
}

function ConvertFrom-KvpItems {
    # A running virtual machine reports a few facts about itself to the host as small XML items. Read them into a table.
    param($Items)
    $table = @{}
    foreach ($item in @($Items)) {
        try {
            $xml = [xml]$item
            $name = ''
            $data = ''
            foreach ($p in $xml.INSTANCE.PROPERTY) {
                if ($p.NAME -eq 'Name') { $name = "$($p.VALUE)" }
                elseif ($p.NAME -eq 'Data') { $data = "$($p.VALUE)" }
            }
            if ($name) { $table[$name] = $data }
        }
        catch { }
    }
    return $table
}

function Get-GroupMembers {
    # Members of a built-in local group, found by its fixed ID so that it works in every language.
    param([string]$Sid, [string]$Label)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($m in @(Get-LocalGroupMember -SID $Sid -ErrorAction Stop)) {
        $rows.Add([pscustomobject][ordered]@{
            HostName = $HostName; GroupName = $Label; Member = $m.Name; ObjectClass = "$($m.ObjectClass)"
            PrincipalSource = "$($m.PrincipalSource)"; Sid = "$($m.SID)"
        })
    }
    return $rows.ToArray()
}

Write-Log ('Hyper-V discovery script version {0} started on {1} as {2}' -f $ScriptVersion, $HostName, $env:USERNAME)
Write-Log ('Output folder: {0}' -f $OutputPath)

# Warn (do not stop) if the window is not elevated. Most Hyper-V commands need it.
$Elevated = ''
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $Elevated = [string]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($Elevated -ne 'True') {
        Write-Log 'This PowerShell window is not elevated (Run as administrator). Most sections will be skipped or incomplete.' 'SKIPPED'
    }
}
catch {
    Write-Log 'Could not check whether this window is elevated.' 'SKIPPED'
}

# One row about the host, filled in section by section and written at the end.
$hostRow = [ordered]@{
    HostName = $HostName; CollectedUtc = $CollectedUtc; ScriptVersion = $ScriptVersion; Elevated = $Elevated
    Domain = ''; DomainJoined = ''; OsName = ''; OsVersion = ''; OsBuild = ''; InstallationType = ''
    LastBootUtc = ''; UptimeDays = ''; LastHotfixId = ''; LastHotfixDate = ''; DaysSinceLastHotfix = ''
    Manufacturer = ''; Model = ''; LogicalProcessors = ''; MemoryGB = ''
    ClusterName = ''; ClusterNodes = ''; ClusterQuorum = ''
    VmCount = ''; VmRunning = ''; VirtualProcessorsRunning = ''; VirtualToLogicalProcessorRatio = ''; MemoryAssignedGB = ''; MemoryAssignedPercent = ''
    VmsWithCheckpoints = ''; CheckpointCount = ''; OldestCheckpointDays = ''; VmsReplicated = ''
    DefaultVmPath = ''; DefaultDiskPath = ''; VmFilesOnSystemDrive = ''
    EnhancedSessionMode = ''; NumaSpanning = ''
    LiveMigrationEnabled = ''; LiveMigrationAuthentication = ''; LiveMigrationAnyNetwork = ''; LiveMigrationNetworks = ''
    ReplicaServerEnabled = ''; ReplicaAuthentication = ''; ReplicaFromAnyServer = ''
    DefaultVmConfigVersion = ''; ExternalSwitchesSharedWithHost = ''
    OtherRolesInstalled = ''; FirewallDomain = ''; FirewallPrivate = ''; FirewallPublic = ''
    RdpEnabled = ''; RdpNetworkLevelAuth = ''; DefenderRealTime = ''
    LocalAdminCount = ''; HyperVAdminCount = ''; BackupSoftwareFound = ''; LastWindowsServerBackup = ''
}
$script:VMs = @()
$script:VmFilePaths = New-Object System.Collections.Generic.List[string]
$SystemDrive = "$env:SystemDrive"
if (-not $SystemDrive) { $SystemDrive = 'C:' }

# --- 1. Host basics ---------------------------------------------------------
Invoke-Section 'Host basics' 'Get-CimInstance Win32_OperatingSystem, Win32_ComputerSystem; Get-HotFix; registry' {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $hostRow.OsName = $os.Caption
    $hostRow.OsVersion = $os.Version
    if ($os.LastBootUpTime) {
        $hostRow.LastBootUtc = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('s')
        $hostRow.UptimeDays = Get-DaysSince $os.LastBootUpTime
    }
    $currentVersion = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = Get-RegValue $currentVersion 'CurrentBuild'
    $ubr = Get-RegValue $currentVersion 'UBR'
    if ($build) { $hostRow.OsBuild = $(if ($null -ne $ubr) { '{0}.{1}' -f $build, $ubr } else { "$build" }) }
    $hostRow.InstallationType = "$(Get-RegValue $currentVersion 'InstallationType')"
    $hostRow.Domain = $cs.Domain
    $hostRow.DomainJoined = [string][bool]$cs.PartOfDomain
    $hostRow.Manufacturer = $cs.Manufacturer
    $hostRow.Model = $cs.Model

    try {
        $latest = $null
        foreach ($h in @(Get-HotFix)) {
            $installed = $null
            try { $installed = $h.InstalledOn } catch { }
            if ($installed -and ($null -eq $latest -or [datetime]$installed -gt [datetime]$latest.Date)) { $latest = [pscustomobject]@{ Id = $h.HotFixID; Date = [datetime]$installed } }
        }
        if ($latest) {
            $hostRow.LastHotfixId = $latest.Id
            $hostRow.LastHotfixDate = $latest.Date.ToString('yyyy-MM-dd')
            $hostRow.DaysSinceLastHotfix = Get-DaysSince $latest.Date
        }
    }
    catch { Write-Log ('Installed updates not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
}

# --- 2. Hyper-V host settings ----------------------------------------------
Invoke-Section 'Hyper-V host settings' 'Get-VMHost, Get-VMMigrationNetwork, Get-VMReplicationServer, Get-VMHostSupportedVersion' {
    $vmHost = Get-VMHost
    $hostRow.LogicalProcessors = $vmHost.LogicalProcessorCount
    $hostRow.MemoryGB = ConvertTo-GB $vmHost.MemoryCapacity
    $hostRow.DefaultVmPath = $vmHost.VirtualMachinePath
    $hostRow.DefaultDiskPath = $vmHost.VirtualHardDiskPath
    $hostRow.EnhancedSessionMode = [string]$vmHost.EnableEnhancedSessionMode
    $hostRow.NumaSpanning = [string]$vmHost.NumaSpanningEnabled
    $hostRow.LiveMigrationEnabled = [string]$vmHost.VirtualMachineMigrationEnabled
    $hostRow.LiveMigrationAuthentication = "$($vmHost.VirtualMachineMigrationAuthenticationType)"
    $hostRow.LiveMigrationAnyNetwork = [string]$vmHost.UseAnyNetworkForMigration

    try { $hostRow.LiveMigrationNetworks = Join-Values (@(Get-VMMigrationNetwork) | ForEach-Object { $_.Subnet }) }
    catch { Write-Log ('Live migration networks not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    try {
        $replica = Get-VMReplicationServer
        $hostRow.ReplicaServerEnabled = [string]$replica.ReplicationEnabled
        if ($replica.ReplicationEnabled) {
            $hostRow.ReplicaAuthentication = "$($replica.AllowedAuthenticationType)"
            $hostRow.ReplicaFromAnyServer = [string]$replica.ReplicationAllowedFromAnyServer
        }
    }
    catch { Write-Log ('Replica server settings not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    if (Get-Command Get-VMHostSupportedVersion -ErrorAction SilentlyContinue) {
        try { $hostRow.DefaultVmConfigVersion = "$(@(Get-VMHostSupportedVersion -Default)[0].Version)" }
        catch { Write-Log ('Supported configuration versions not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }
}

# --- 3. Cluster -------------------------------------------------------------
$storageRows = New-Object System.Collections.Generic.List[object]
Invoke-Section 'Failover cluster' 'Get-Cluster, Get-ClusterNode, Get-ClusterQuorum, Get-ClusterSharedVolume' {
    if (-not (Get-Command Get-Cluster -ErrorAction SilentlyContinue)) {
        Write-Log 'The failover cluster commands are not installed, so this host is treated as a standalone host.'
        return
    }
    $cluster = $null
    try { $cluster = Get-Cluster -ErrorAction Stop }
    catch { Write-Log 'This host is not part of a failover cluster.'; return }
    $hostRow.ClusterName = "$($cluster.Name)"
    $hostRow.ClusterNodes = Join-Values (@(Get-ClusterNode) | ForEach-Object { '{0} ({1})' -f $_.Name, $_.State })
    try { $hostRow.ClusterQuorum = "$((Get-ClusterQuorum).QuorumResource)" }
    catch { Write-Log ('Cluster quorum not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    try {
        foreach ($csv in @(Get-ClusterSharedVolume)) {
            foreach ($info in @($csv.SharedVolumeInfo)) {
                $storageRows.Add([pscustomobject][ordered]@{
                    HostName = $HostName; Kind = 'Cluster shared volume'; Name = "$($info.FriendlyVolumeName)"; Label = "$($csv.Name)"
                    FileSystem = "$($info.Partition.FileSystem)"; SizeGB = (ConvertTo-GB $info.Partition.Size); FreeGB = (ConvertTo-GB $info.Partition.FreeSpace)
                    FreePercent = $(if ($null -ne $info.Partition.PercentFree) { [math]::Round([double]$info.Partition.PercentFree, 1) } else { '' })
                    HealthStatus = "$($csv.State)"; HoldsVmFiles = ''
                })
            }
        }
    }
    catch { Write-Log ('Cluster shared volumes not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
}

# --- 4. Virtual machines ----------------------------------------------------
$vmRows = New-Object System.Collections.Generic.List[object]
$checkpointRows = New-Object System.Collections.Generic.List[object]
Invoke-Section 'Virtual machines and checkpoints' 'Get-VM, Get-VMSecurity, Get-VMFirmware, Get-VMIntegrationService, Get-VMSnapshot, Get-CimInstance Msvm_KvpExchangeComponent' {
    $script:VMs = @(Get-VM | Sort-Object Name)
    Write-Log ('{0} virtual machines found on this host' -f $script:VMs.Count)

    # What each running virtual machine reports about its own operating system.
    $guestInfo = @{}
    try {
        foreach ($k in @(Get-CimInstance -Namespace 'root/virtualization/v2' -ClassName Msvm_KvpExchangeComponent)) {
            $guestInfo["$($k.SystemName)".ToUpperInvariant()] = ConvertFrom-KvpItems $k.GuestIntrinsicExchangeItems
        }
    }
    catch { Write-Log ('Guest operating system names not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    $hasSecurity = [bool](Get-Command Get-VMSecurity -ErrorAction SilentlyContinue)
    foreach ($vm in $script:VMs) {
        $row = [ordered]@{
            HostName = $HostName; VMName = $vm.Name; VMId = "$($vm.Id)"; State = "$($vm.State)"; Status = "$($vm.Status)"
            Generation = $vm.Generation; ConfigVersion = "$($vm.Version)"
            UptimeDays = $(if ("$($vm.State)" -eq 'Running' -and $vm.Uptime) { [math]::Round(([timespan]$vm.Uptime).TotalDays, 1) } else { '' })
            CreationTime = $(if ($vm.CreationTime) { ([datetime]$vm.CreationTime).ToString('yyyy-MM-dd') } else { '' })
            ProcessorCount = $vm.ProcessorCount; MemoryStartupGB = (ConvertTo-GB $vm.MemoryStartup); DynamicMemory = [string]$vm.DynamicMemoryEnabled
            MemoryAssignedGB = (ConvertTo-GB $vm.MemoryAssigned)
            GuestOs = ''; GuestOsVersion = ''; GuestFqdn = ''
            AutomaticStartAction = "$($vm.AutomaticStartAction)"; AutomaticStopAction = "$($vm.AutomaticStopAction)"
            CheckpointType = "$($vm.CheckpointType)"; AutomaticCheckpoints = "$($vm.AutomaticCheckpointsEnabled)"
            CheckpointCount = 0; OldestCheckpointDays = ''
            IntegrationServicesState = "$($vm.IntegrationServicesState)"; IntegrationServicesEnabled = ''; GuestFileCopyEnabled = ''
            ReplicationState = "$($vm.ReplicationState)"; ReplicationHealth = "$($vm.ReplicationHealth)"; ReplicationMode = "$($vm.ReplicationMode)"
            SecureBoot = ''; SecureBootTemplate = ''; TpmEnabled = ''; Shielded = ''; EncryptStateAndMigration = ''
            IsClustered = [string]$vm.IsClustered; HasNotes = [string]([bool]"$($vm.Notes)".Trim())
            ConfigurationPath = "$($vm.ConfigurationLocation)"
        }
        if ($vm.ConfigurationLocation) { $script:VmFilePaths.Add("$($vm.ConfigurationLocation)") }

        $kvp = $guestInfo["$($vm.Id)".ToUpperInvariant()]
        if ($kvp) {
            $row.GuestOs = "$($kvp['OSName'])"
            $row.GuestOsVersion = "$($kvp['OSVersion'])"
            $row.GuestFqdn = "$($kvp['FullyQualifiedDomainName'])"
        }

        try {
            $services = @(Get-VMIntegrationService -VM $vm)
            $row.IntegrationServicesEnabled = Join-Values ($services | Where-Object { $_.Enabled } | ForEach-Object { $_.Name })
            $guestCopy = @($services | Where-Object { $_.Name -like '*Guest Service*' })
            if ($guestCopy.Count -gt 0) { $row.GuestFileCopyEnabled = [string][bool]$guestCopy[0].Enabled }
        }
        catch { Write-Log ('{0}: integration services not read: {1}' -f $vm.Name, $_.Exception.Message) 'SKIPPED' }

        if ([int]$vm.Generation -ge 2) {
            try {
                $firmware = Get-VMFirmware -VM $vm
                $row.SecureBoot = "$($firmware.SecureBoot)"
                $row.SecureBootTemplate = "$($firmware.SecureBootTemplate)"
            }
            catch { Write-Log ('{0}: firmware settings not read: {1}' -f $vm.Name, $_.Exception.Message) 'SKIPPED' }
        }
        else { $row.SecureBoot = 'Not available (generation 1)' }

        if ($hasSecurity) {
            try {
                $security = Get-VMSecurity -VM $vm
                $row.TpmEnabled = [string]$security.TpmEnabled
                $row.Shielded = [string]$security.Shielded
                $row.EncryptStateAndMigration = [string]$security.EncryptStateAndVmMigrationTraffic
            }
            catch { Write-Log ('{0}: security settings not read: {1}' -f $vm.Name, $_.Exception.Message) 'SKIPPED' }
        }

        try {
            $snapshots = @(Get-VMSnapshot -VM $vm)
            $row.CheckpointCount = $snapshots.Count
            foreach ($s in $snapshots) {
                $checkpointRows.Add([pscustomobject][ordered]@{
                    HostName = $HostName; VMName = $vm.Name; CheckpointName = $s.Name; CheckpointType = "$($s.SnapshotType)"
                    CreationTime = $(if ($s.CreationTime) { ([datetime]$s.CreationTime).ToString('s') } else { '' })
                    AgeDays = (Get-DaysSince $s.CreationTime); ParentCheckpointName = "$($s.ParentSnapshotName)"
                })
            }
            if ($snapshots.Count -gt 0) { $row.OldestCheckpointDays = (@($snapshots | ForEach-Object { Get-DaysSince $_.CreationTime }) | Measure-Object -Maximum).Maximum }
        }
        catch { Write-Log ('{0}: checkpoints not read: {1}' -f $vm.Name, $_.Exception.Message) 'SKIPPED' }

        $vmRows.Add([pscustomobject]$row)
    }

    $running = @($vmRows | Where-Object { $_.State -eq 'Running' })
    $hostRow.VmCount = $vmRows.Count
    $hostRow.VmRunning = $running.Count
    $virtualProcessors = ($running | Measure-Object -Property ProcessorCount -Sum).Sum
    if ($null -eq $virtualProcessors) { $virtualProcessors = 0 }
    $hostRow.VirtualProcessorsRunning = $virtualProcessors
    if ("$($hostRow.LogicalProcessors)" -ne '' -and [int]$hostRow.LogicalProcessors -gt 0) {
        $hostRow.VirtualToLogicalProcessorRatio = [math]::Round($virtualProcessors / [int]$hostRow.LogicalProcessors, 2)
    }
    $assigned = ($running | ForEach-Object { [double]$_.MemoryAssignedGB } | Measure-Object -Sum).Sum
    if ($null -eq $assigned) { $assigned = 0 }
    $hostRow.MemoryAssignedGB = [math]::Round($assigned, 1)
    if ("$($hostRow.MemoryGB)" -ne '' -and [double]$hostRow.MemoryGB -gt 0) { $hostRow.MemoryAssignedPercent = [math]::Round(100 * $assigned / [double]$hostRow.MemoryGB, 0) }
    $hostRow.VmsWithCheckpoints = @($vmRows | Where-Object { [int]$_.CheckpointCount -gt 0 }).Count
    $hostRow.CheckpointCount = $checkpointRows.Count
    if ($checkpointRows.Count -gt 0) { $hostRow.OldestCheckpointDays = ($checkpointRows | Measure-Object -Property AgeDays -Maximum).Maximum }
    $hostRow.VmsReplicated = @($vmRows | Where-Object { $_.ReplicationState -and $_.ReplicationState -ne 'Disabled' }).Count
}
Save-Csv $vmRows 'hv_vms.csv'
Save-Csv $checkpointRows 'hv_checkpoints.csv'

# --- 5. Replication ---------------------------------------------------------
Invoke-Section 'Replication' 'Get-VMReplication' {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @(Get-VMReplication)) {
        $rows.Add([pscustomobject][ordered]@{
            HostName = $HostName; VMName = $r.VMName; Mode = "$($r.Mode)"; State = "$($r.State)"; Health = "$($r.Health)"
            FrequencySeconds = $r.FrequencySec; PrimaryServer = "$($r.PrimaryServer)"; ReplicaServer = "$($r.ReplicaServer)"
            AuthenticationType = "$($r.AuthenticationType)"
            LastReplicationTime = $(if ($r.LastReplicationTime) { ([datetime]$r.LastReplicationTime).ToString('s') } else { '' })
            HoursSinceLastReplication = $(if ($r.LastReplicationTime) { [math]::Round(((Get-Date) - [datetime]$r.LastReplicationTime).TotalHours, 1) } else { '' })
        })
    }
    Save-Csv $rows 'hv_replication.csv'
}

# --- 6. Virtual networking --------------------------------------------------
Invoke-Section 'Virtual networking' 'Get-VMSwitch, Get-VMNetworkAdapter, Get-VMNetworkAdapterVlan, Get-NetAdapter, Get-NetIPAddress' {
    $adapters = New-Object System.Collections.Generic.List[object]
    foreach ($vm in $script:VMs) {
        try { foreach ($a in @(Get-VMNetworkAdapter -VM $vm)) { $adapters.Add($a) } }
        catch { Write-Log ('{0}: network adapters not read: {1}' -f $vm.Name, $_.Exception.Message) 'SKIPPED' }
    }
    try { foreach ($a in @(Get-VMNetworkAdapter -ManagementOS)) { $adapters.Add($a) } }
    catch { Write-Log ('Host virtual network adapters not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    $adapterRows = New-Object System.Collections.Generic.List[object]
    foreach ($a in $adapters) {
        $vlan = $null
        try { $vlan = Get-VMNetworkAdapterVlan -VMNetworkAdapter $a } catch { $vlan = $a.VlanSetting }
        $mode = "$($vlan.OperationMode)"
        $vlanId = ''
        if ($mode -eq 'Access') { $vlanId = "$($vlan.AccessVlanId)" }
        elseif ($mode -eq 'Trunk') { $vlanId = "$($vlan.NativeVlanId)" }
        $adapterRows.Add([pscustomobject][ordered]@{
            HostName = $HostName; Owner = $(if ($a.IsManagementOs) { 'Management OS' } else { 'Virtual machine' })
            VMName = $(if ($a.IsManagementOs) { '' } else { "$($a.VMName)" }); AdapterName = "$($a.Name)"
            SwitchName = "$($a.SwitchName)"; Connected = [string]([bool]$a.SwitchName)
            VlanMode = $mode; VlanId = $vlanId; AllowedVlans = $(if ($mode -eq 'Trunk') { Join-Values $vlan.AllowedVlanIdList } else { '' })
            MacAddressSpoofing = "$($a.MacAddressSpoofing)"; DhcpGuard = "$($a.DhcpGuard)"; RouterGuard = "$($a.RouterGuard)"
            PortMirroring = "$($a.PortMirroringMode)"; DynamicMacAddress = [string]$a.DynamicMacAddressEnabled
            IPAddresses = (Join-Values $a.IPAddresses)
        })
    }
    Save-Csv $adapterRows 'hv_vm_network.csv'

    $switchRows = New-Object System.Collections.Generic.List[object]
    foreach ($s in @(Get-VMSwitch)) {
        $physical = @($s.NetAdapterInterfaceDescriptions)
        if ($physical.Count -eq 0 -and $s.NetAdapterInterfaceDescription) { $physical = @($s.NetAdapterInterfaceDescription) }
        $onSwitch = @($adapterRows | Where-Object { $_.SwitchName -eq $s.Name })
        $switchRows.Add([pscustomobject][ordered]@{
            HostName = $HostName; SwitchName = $s.Name; SwitchType = "$($s.SwitchType)"; PhysicalAdapters = (Join-Values $physical)
            SharedWithManagementOS = [string]$s.AllowManagementOS; EmbeddedTeaming = [string]$s.EmbeddedTeamingEnabled; IovEnabled = [string]$s.IovEnabled
            VmAdapters = @($onSwitch | Where-Object { $_.Owner -eq 'Virtual machine' }).Count
            HostAdapters = @($onSwitch | Where-Object { $_.Owner -eq 'Management OS' }).Count
            VlansInUse = (Join-Values ($onSwitch | ForEach-Object { $_.VlanId } | Where-Object { $_ } | Sort-Object -Unique))
        })
    }
    Save-Csv $switchRows 'hv_switches.csv'
    $hostRow.ExternalSwitchesSharedWithHost = @($switchRows | Where-Object { $_.SwitchType -eq 'External' -and $_.SharedWithManagementOS -eq 'True' }).Count

    # The host's own network adapters and addresses.
    try {
        $addresses = @{}
        foreach ($ip in @(Get-NetIPAddress -AddressFamily IPv4)) {
            $index = [int]$ip.InterfaceIndex
            if (-not $addresses.ContainsKey($index)) { $addresses[$index] = New-Object System.Collections.Generic.List[string] }
            $addresses[$index].Add(('{0}/{1}' -f $ip.IPAddress, $ip.PrefixLength))
        }
        $hostAdapterRows = New-Object System.Collections.Generic.List[object]
        foreach ($n in @(Get-NetAdapter | Sort-Object Name)) {
            $index = [int]$n.ifIndex
            $hostAdapterRows.Add([pscustomobject][ordered]@{
                HostName = $HostName; AdapterName = $n.Name; Description = $n.InterfaceDescription; Status = "$($n.Status)"; LinkSpeed = "$($n.LinkSpeed)"
                Virtual = [string]$n.Virtual; VlanId = "$($n.VlanID)"
                IPv4Addresses = $(if ($addresses.ContainsKey($index)) { Join-Values $addresses[$index] } else { '' })
            })
        }
        Save-Csv $hostAdapterRows 'hv_host_network.csv'
    }
    catch { Write-Log ('Host network adapters not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
}

# --- 7. Virtual disks -------------------------------------------------------
Invoke-Section 'Virtual disks' 'Get-VMHardDiskDrive, Get-VHD' {
    if ($SkipDiskDetails) { Write-Log 'Size and type of each virtual disk skipped because -SkipDiskDetails was used.' 'SKIPPED' }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($vm in $script:VMs) {
        $drives = @()
        try { $drives = @(Get-VMHardDiskDrive -VM $vm) }
        catch { Write-Log ('{0}: disks not read: {1}' -f $vm.Name, $_.Exception.Message) 'SKIPPED'; continue }
        foreach ($d in $drives) {
            $row = [ordered]@{
                HostName = $HostName; VMName = $vm.Name; Controller = ('{0} {1}:{2}' -f $d.ControllerType, $d.ControllerNumber, $d.ControllerLocation)
                DiskKind = 'Virtual disk file'; Path = "$($d.Path)"; VhdFormat = ''; VhdType = ''; SizeGB = ''; FileSizeGB = ''; ParentPath = ''
            }
            if ($null -ne $d.DiskNumber -and "$($d.DiskNumber)" -ne '') { $row.DiskKind = 'Physical disk passed through' }
            elseif ($d.Path) {
                $script:VmFilePaths.Add("$($d.Path)")
                if (-not $SkipDiskDetails) {
                    try {
                        $vhd = Get-VHD -Path $d.Path
                        $row.VhdFormat = "$($vhd.VhdFormat)"
                        $row.VhdType = "$($vhd.VhdType)"
                        $row.SizeGB = ConvertTo-GB $vhd.Size
                        $row.FileSizeGB = ConvertTo-GB $vhd.FileSize
                        $row.ParentPath = "$($vhd.ParentPath)"
                    }
                    catch { Write-Log ('{0}: details of {1} not read: {2}' -f $vm.Name, $d.Path, $_.Exception.Message) 'SKIPPED' }
                }
            }
            $rows.Add([pscustomobject]$row)
        }
    }
    Save-Csv $rows 'hv_disks.csv'
}

# --- 8. Storage -------------------------------------------------------------
Invoke-Section 'Storage' 'Get-Volume' {
    $usedDrives = @($script:VmFilePaths | Where-Object { $_ -match '^[A-Za-z]:' } | ForEach-Object { $_.Substring(0, 2).ToUpperInvariant() } | Sort-Object -Unique)
    $hostRow.VmFilesOnSystemDrive = [string]($usedDrives -contains $SystemDrive.ToUpperInvariant() -and @($script:VmFilePaths | Where-Object { $_ -like ($SystemDrive + '\*') -and $_ -notlike ($SystemDrive + '\ClusterStorage\*') }).Count -gt 0)
    foreach ($row in $storageRows) {
        $root = "$($row.Name)".TrimEnd('\')
        $row.HoldsVmFiles = [string](@($script:VmFilePaths | Where-Object { $_ -like ($root + '\*') }).Count -gt 0)
    }
    foreach ($v in @(Get-Volume | Where-Object { $_.DriveLetter -and "$($_.DriveType)" -eq 'Fixed' } | Sort-Object DriveLetter)) {
        $letter = ('{0}:' -f $v.DriveLetter).ToUpperInvariant()
        $storageRows.Add([pscustomobject][ordered]@{
            HostName = $HostName; Kind = 'Volume'; Name = $letter; Label = "$($v.FileSystemLabel)"
            FileSystem = "$($v.FileSystem)"; SizeGB = (ConvertTo-GB $v.Size); FreeGB = (ConvertTo-GB $v.SizeRemaining)
            FreePercent = $(if ($v.Size -gt 0) { [math]::Round(100 * [double]$v.SizeRemaining / [double]$v.Size, 1) } else { '' })
            HealthStatus = "$($v.HealthStatus)"; HoldsVmFiles = [string]($usedDrives -contains $letter)
        })
    }
}
Save-Csv $storageRows 'hv_storage.csv'

# --- 9. Host access and protection ------------------------------------------
Invoke-Section 'Host access and protection' 'Get-LocalGroupMember, Get-WindowsFeature, Get-NetFirewallProfile, Get-MpComputerStatus, Get-WBSummary, registry' {
    # Who can administer the host, and with it every virtual machine on it.
    $adminRows = New-Object System.Collections.Generic.List[object]
    try {
        $admins = @(Get-GroupMembers 'S-1-5-32-544' 'Administrators')
        foreach ($r in $admins) { $adminRows.Add($r) }
        $hostRow.LocalAdminCount = $admins.Count
    }
    catch { Write-Log ('Local Administrators group not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    try {
        $hvAdmins = @(Get-GroupMembers 'S-1-5-32-578' 'Hyper-V Administrators')
        foreach ($r in $hvAdmins) { $adminRows.Add($r) }
        $hostRow.HyperVAdminCount = $hvAdmins.Count
    }
    catch { Write-Log ('Hyper-V Administrators group not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    Save-Csv $adminRows 'hv_admins.csv'

    # Other server roles on the host. A host that only runs Hyper-V is easier to protect.
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        try {
            $roles = @(Get-WindowsFeature | Where-Object { $_.Installed -and "$($_.FeatureType)" -eq 'Role' -and @('Hyper-V', 'FileAndStorage-Services') -notcontains $_.Name })
            $hostRow.OtherRolesInstalled = $(if ($roles.Count -gt 0) { Join-Values ($roles | ForEach-Object { $_.DisplayName }) } else { 'None' })
        }
        catch { Write-Log ('Installed server roles not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }

    try {
        foreach ($p in @(Get-NetFirewallProfile)) {
            $on = [string]("$($p.Enabled)" -eq 'True' -or "$($p.Enabled)" -eq '1')
            if ($p.Name -eq 'Domain') { $hostRow.FirewallDomain = $on }
            elseif ($p.Name -eq 'Private') { $hostRow.FirewallPrivate = $on }
            elseif ($p.Name -eq 'Public') { $hostRow.FirewallPublic = $on }
        }
    }
    catch { Write-Log ('Firewall profiles not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $deny = Get-RegValue $ts 'fDenyTSConnections'
    if ($null -ne $deny) { $hostRow.RdpEnabled = [string]("$deny" -eq '0') }
    $nla = Get-RegValue (Join-Path $ts 'WinStations\RDP-Tcp') 'UserAuthentication'
    if ($null -ne $nla) { $hostRow.RdpNetworkLevelAuth = [string]("$nla" -eq '1') }

    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try { $hostRow.DefenderRealTime = [string](Get-MpComputerStatus).RealTimeProtectionEnabled }
        catch { Write-Log ('Microsoft Defender status not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }

    # Backup software installed on the host, by name. Backup run from another server will not show here.
    $patterns = 'Veeam', 'Altaro', 'Hornetsecurity', 'Acronis', 'Datto', 'Unitrends', 'NAKIVO', 'MSP360', 'CloudBerry', 'Commvault', 'Arcserve',
        'StorageCraft', 'ShadowProtect', 'Macrium', 'Cove Data Protection', 'Backup Manager', 'Active Backup', 'Axcient', 'x360Recover', 'Replibit',
        'Carbonite', 'Barracuda Backup', 'Rubrik', 'Cohesity', 'Zerto', 'Rapid Recovery', 'AppAssure', 'Veritas', 'Backup Exec', 'NovaBACKUP',
        'Iperius', 'BackupAssist', 'Druva', 'IDrive', 'Comet Backup', 'Redstor', 'Synology', 'Nutanix', 'Azure Backup', 'Recovery Services Agent', 'Azure Site Recovery'
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        $children = @()
        try { $children = @(Get-ChildItem -LiteralPath $key -ErrorAction Stop) } catch { continue }
        foreach ($k in $children) {
            $name = "$(Get-RegValue $k.PSPath 'DisplayName')"
            if (-not $name) { continue }
            foreach ($pattern in $patterns) {
                if ($name -like ('*' + $pattern + '*')) { if (-not $found.Contains($name)) { $found.Add($name) }; break }
            }
        }
    }
    $hostRow.BackupSoftwareFound = $(if ($found.Count -gt 0) { Join-Values $found } else { 'None found on this host' })

    if (Get-Command Get-WBSummary -ErrorAction SilentlyContinue) {
        try {
            $wb = Get-WBSummary
            if ($wb.LastSuccessfulBackupTime) { $hostRow.LastWindowsServerBackup = ([datetime]$wb.LastSuccessfulBackupTime).ToString('s') }
            else { $hostRow.LastWindowsServerBackup = 'Never' }
        }
        catch { Write-Log ('Windows Server Backup summary not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }
}

Save-Csv @([pscustomobject]$hostRow) 'hv_host.csv'

# ---------------------------------------------------------------------------
# Finish
# ---------------------------------------------------------------------------
Write-Log 'Finished. Nothing has been sent anywhere.'
Complete-Results
