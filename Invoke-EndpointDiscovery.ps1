<#
.SYNOPSIS
    Read-only endpoint discovery for a cybersecurity assessment.

.DESCRIPTION
    WHAT THIS SCRIPT DOES
      - Reads security settings from THIS computer: disk encryption, firewall,
        antivirus, updates, local accounts, installed software, listening
        ports and a short list of hardening settings.
      - Writes the results as CSV files into ONE new folder and packs them
        into ONE ZIP with a contents page. You look through it, then send the ZIP
        to the assessor.

    WHAT THIS SCRIPT NEVER DOES
      - It makes no changes to this computer. It only reads: "Get-" commands,
        registry reads and two read-only Windows objects (the Windows Update
        status object and the shell's drive properties).
      - It does not record BitLocker recovery keys, LAPS passwords, Wi-Fi keys,
        saved passwords, browser history or the contents of any file. For
        BitLocker it records only the TYPE of each key protector.
      - It does not send anything to anyone. No uploads, no email, no web
        requests. Two things can touch your own network: Windows may ask your
        domain controller to turn account IDs into names when it lists the local
        Administrators group, and the results go to a share if you name one
        with -OutputRoot.
      - It installs nothing and downloads nothing.
      - It never uses the Win32_Product class, which can trigger repairs of
        installed software. Installed software is read from the registry.

    DATA SOURCES TOUCHED
      1. Operating system and hardware   (Get-CimInstance Win32_OperatingSystem, Win32_ComputerSystem,
         Win32_BIOS, Win32_SystemEnclosure; registry)
      2. Disk encryption                 (Get-BitLockerVolume, or Win32_EncryptableVolume, or the
         shell's drive property; Get-Tpm; Confirm-SecureBootUEFI)
      3. Firewall                        (Get-NetFirewallProfile; registry)
      4. Antivirus                       (Get-CimInstance AntiVirusProduct; Get-MpComputerStatus)
      5. Updates                         (Get-HotFix; registry; Microsoft.Update.AutoUpdate status object)
      6. Local accounts and admins       (Get-LocalUser, Get-LocalGroupMember, or the WinNT directory provider)
      7. Installed software              (registry Uninstall keys)
      8. Listening ports                 (Get-NetTCPConnection, Get-Process, Get-CimInstance Win32_Service)
      9. Hardening settings              (registry; Get-SmbServerConfiguration; Win32_DeviceGuard)

    HOW TO RUN
      On one computer, in an elevated PowerShell window (Run as administrator):

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-EndpointDiscovery.ps1

      From an RMM tool on many computers, with every computer writing its own
      folder to one share. The account the RMM runs as (usually the computer
      account, "Domain Computers") needs write permission on that share:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-EndpointDiscovery.ps1 -OutputRoot \\FS01\Assessment$

      Runs with -OutputRoot make no ZIP, because the next step makes one for all
      computers together. On any computer that can write to the share, run this
      once to combine all the folders into ONE ZIP:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-EndpointDiscovery.ps1 -MergeFrom \\FS01\Assessment$

      Without an elevated window the script still runs, but disk encryption,
      TPM and Secure Boot details may be marked SKIPPED.

.PARAMETER OutputPath
    Exact folder to write results to. Defaults to a new timestamped folder next to this script.

.PARAMETER OutputRoot
    A folder or share. The script creates one new folder per computer inside it
    and makes no ZIP. Use -MergeFrom afterwards to make one ZIP for all of them.

.PARAMETER MergeFrom
    A folder that holds the per-computer folders. Collects nothing. Combines
    their CSV files into one new folder and one ZIP, keeping the newest run of
    each computer.

.PARAMETER SkipSoftware
    Skip the list of installed software.

.PARAMETER SkipPorts
    Skip the list of listening ports.

.NOTES
    Version: 1.1.0
    Requires: Windows PowerShell 5.1 or PowerShell 7 on Windows 10, Windows 11
    or Windows Server 2016 and later. No modules to install.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$OutputPath = '',
    [string]$OutputRoot = '',
    [string]$MergeFrom = '',
    [switch]$SkipSoftware,
    [switch]$SkipPorts
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.1.0'
$FolderPrefix = 'Endpoint-Discovery'
$ComputerName = "$env:COMPUTERNAME"
if (-not $ComputerName) { $ComputerName = [System.Net.Dns]::GetHostName() }

# ---------------------------------------------------------------------------
# Contents page and ZIP
# ---------------------------------------------------------------------------
$ResultTitle = 'Endpoint discovery results'

# What each file holds and why the assessor needs it. Printed on the contents page.
$FileNotes = [ordered]@{
    'ep_system.csv'          = 'One row per computer: Windows version, encryption, firewall, updates and hardening settings.'
    'ep_volumes.csv'         = 'Drives and whether they are encrypted. No recovery keys.'
    'ep_antivirus.csv'       = 'Antivirus products and their status.'
    'ep_hotfixes.csv'        = 'Installed Windows updates.'
    'ep_local_users.csv'     = 'Local accounts.'
    'ep_local_admins.csv'    = 'Who is a local administrator.'
    'ep_software.csv'        = 'Installed software and versions. Finds outdated programs.'
    'ep_listening_ports.csv' = 'Programs that accept network connections.'
}
$NotCollected = @(
    'No recovery keys, LAPS passwords, Wi-Fi keys or saved passwords.',
    'No browser history, no documents and no lists of files.'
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

# ---------------------------------------------------------------------------
# MERGE MODE: combine per-computer folders, collect nothing
# ---------------------------------------------------------------------------
if ($MergeFrom) {
    if (-not (Test-Path -LiteralPath $MergeFrom -PathType Container)) { throw ('Folder not found: {0}' -f $MergeFrom) }
    $folders = @(Get-ChildItem -LiteralPath $MergeFrom -Directory | Where-Object { $_.Name -like ($FolderPrefix + '_*') -and $_.Name -notlike ($FolderPrefix + '_MERGED_*') })
    if ($folders.Count -eq 0) { throw ('No {0}_* folders found in {1}' -f $FolderPrefix, $MergeFrom) }

    # Keep the newest run of each computer.
    $newest = @{}
    $unreadable = New-Object System.Collections.Generic.List[string]
    foreach ($f in $folders) {
        $systemFile = Join-Path $f.FullName 'ep_system.csv'
        if (-not (Test-Path -LiteralPath $systemFile)) { $unreadable.Add($f.Name); continue }
        $row = @(Import-Csv -LiteralPath $systemFile)[0]
        if (-not $row -or -not $row.ComputerName) { $unreadable.Add($f.Name); continue }
        $key = $row.ComputerName.ToUpperInvariant()
        if (-not $newest.ContainsKey($key) -or "$($row.CollectedUtc)" -gt "$($newest[$key].Collected)") {
            $newest[$key] = [pscustomobject]@{ Folder = $f.FullName; Collected = "$($row.CollectedUtc)" }
        }
    }
    if ($newest.Count -eq 0) { throw 'None of the folders holds a readable ep_system.csv.' }

    $mergedPath = Join-Path $MergeFrom ('{0}_MERGED_{1}' -f $FolderPrefix, (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Path $mergedPath -Force | Out-Null
    $mergeLog = New-Object System.Collections.Generic.List[string]
    $mergeLog.Add(('Combined {0} computers from {1} folders' -f $newest.Count, $folders.Count))
    $fileNames = @($newest.Values | ForEach-Object { Get-ChildItem -LiteralPath $_.Folder -Filter 'ep_*.csv' } | Select-Object -ExpandProperty Name -Unique | Sort-Object)
    foreach ($name in $fileNames) {
        $rows = New-Object System.Collections.Generic.List[object]
        $columns = New-Object System.Collections.Generic.List[string]
        foreach ($entry in @($newest.Values | Sort-Object Folder)) {
            $file = Join-Path $entry.Folder $name
            if (-not (Test-Path -LiteralPath $file)) { continue }
            foreach ($r in @(Import-Csv -LiteralPath $file)) {
                foreach ($p in $r.PSObject.Properties) { if (-not $columns.Contains($p.Name)) { $columns.Add($p.Name) } }
                $rows.Add($r)
            }
        }
        if ($rows.Count -gt 0) {
            # Select-Object with the full column list keeps columns that only some script versions wrote.
            $rows | Select-Object -Property $columns.ToArray() | Export-Csv -Path (Join-Path $mergedPath $name) -NoTypeInformation -Encoding UTF8
            $script:SavedFiles.Add([pscustomobject]@{ Name = $name; Rows = $rows.Count })
            $mergeLog.Add(('Wrote {0} ({1} rows)' -f $name, $rows.Count))
            Write-Host ('Wrote {0} ({1} rows)' -f $name, $rows.Count)
        }
    }
    Write-Host ''
    Write-Host ('Combined {0} computers from {1} folders.' -f $newest.Count, $folders.Count) -ForegroundColor Green
    if ($unreadable.Count -gt 0) { Write-Host ('Left out, no readable ep_system.csv: {0}' -f ($unreadable -join ', ')) -ForegroundColor Yellow }
    if ($unreadable.Count -gt 0) { $mergeLog.Add(('{0} [SKIPPED] Left out, no readable ep_system.csv: {1}' -f (Get-Date -Format 's'), ($unreadable -join ', '))) }

    # Keep each computer's notes about things that could not be read.
    foreach ($entry in @($newest.GetEnumerator() | Sort-Object Name)) {
        foreach ($logName in @('run_log.txt', '00_READ_ME_run_log.txt')) {
            $computerLog = Join-Path $entry.Value.Folder $logName
            if (-not (Test-Path -LiteralPath $computerLog)) { continue }
            foreach ($l in @(Get-Content -LiteralPath $computerLog -Encoding UTF8 | Where-Object { $_ -like '* `[SKIPPED`] *' })) { $mergeLog.Add(($l -replace '\[SKIPPED\] ', ('[SKIPPED] {0}: ' -f $entry.Name))) }
        }
    }
    $OutputPath = $mergedPath
    $LogFile = Join-Path $OutputPath 'run_log.txt'
    $mergeLog | Set-Content -LiteralPath $LogFile -Encoding UTF8
    Complete-Results
    return
}

# ---------------------------------------------------------------------------
# Output folder and logging helpers
# ---------------------------------------------------------------------------
if (-not $OutputPath) {
    $baseFolder = $OutputRoot
    if (-not $baseFolder) { $baseFolder = $PSScriptRoot }
    if (-not $baseFolder) { $baseFolder = (Get-Location).Path }
    $folderName = '{0}_{1}_{2}' -f $FolderPrefix, $ComputerName, (Get-Date -Format 'yyyyMMdd_HHmmss')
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

function Format-Day {
    # A date as 2026-01-31, or an empty cell.
    param($Date)
    if ($Date) { try { return ([datetime]$Date).ToString('yyyy-MM-dd') } catch { return "$Date" } }
    return ''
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

function Test-RegKey {
    param([string]$Path)
    try { return [bool](Test-Path -LiteralPath $Path) } catch { return $false }
}

function Format-Flag {
    # Turns a registry number into Yes / No, or leaves the cell empty when the value is absent.
    param($Value, [int]$YesWhen = 1)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    if ("$Value" -eq "$YesWhen") { return 'Yes' }
    return 'No'
}

Write-Log ('Endpoint discovery script version {0} started on {1} as {2}' -f $ScriptVersion, $ComputerName, $env:USERNAME)
Write-Log ('Output folder: {0}' -f $OutputPath)

# Warn (do not stop) if the window is not elevated. Some sections need it.
$Elevated = ''
$RunAs = "$env:USERNAME"
$RunsAsSystem = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $Elevated = [string]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $RunsAsSystem = [bool]$identity.IsSystem
    if ($RunsAsSystem) { $RunAs = 'SYSTEM' }
    if ($Elevated -ne 'True') {
        Write-Log 'This PowerShell window is not elevated (Run as administrator). Disk encryption, TPM and Secure Boot details may be skipped.' 'SKIPPED'
    }
}
catch {
    Write-Log 'Could not check whether this window is elevated.' 'SKIPPED'
}

# Everything about this computer that fits on one row is gathered here and
# written as ep_system.csv at the end. Every column always exists, so the
# files of many computers can be combined.
$sys = [ordered]@{
    ComputerName = $ComputerName; CollectedUtc = $CollectedUtc; ScriptVersion = $ScriptVersion; RunAs = $RunAs; Elevated = $Elevated
    Domain = ''; DomainJoined = ''; EntraJoined = ''; MdmEnrolled = ''; ComputerRole = ''
    Manufacturer = ''; Model = ''; SerialNumber = ''; ChassisType = ''; IsVirtual = ''
    OsName = ''; OsVersion = ''; OsBuild = ''; OsDisplayVersion = ''; OsInstallDate = ''; LastBootUtc = ''; UptimeDays = ''
    TpmPresent = ''; TpmReady = ''; SecureBoot = ''
    OsVolumeProtection = ''; OsVolumeEncryptionMethod = ''; FixedVolumes = ''; FixedVolumesProtected = ''; EncryptionSource = ''
    FirewallDomain = ''; FirewallPrivate = ''; FirewallPublic = ''; FirewallSetByPolicy = ''
    AntivirusProducts = ''; AntivirusEnabled = ''; AntivirusUpToDate = ''
    DefenderRunningMode = ''; DefenderRealTime = ''; DefenderSignatureAgeDays = ''; DefenderTamperProtection = ''
    LastHotfixId = ''; LastHotfixDate = ''; DaysSinceLastHotfix = ''; LastUpdateInstallUtc = ''; LastUpdateSearchUtc = ''
    PendingReboot = ''; UpdateSource = ''; AutomaticUpdates = ''; QualityUpdateDeferralDays = ''
    ScreenLockSeconds = ''; ScreenLockSource = ''
    MinPasswordLength = ''; PasswordHistoryLength = ''; MaxPasswordAgeDays = ''; LockoutThreshold = ''
    RdpEnabled = ''; RdpNetworkLevelAuth = ''; Smb1ServerEnabled = ''; SmbSigningRequired = ''
    LapsConfigured = ''; UacEnabled = ''; LsaProtection = ''; CredentialGuard = ''; WDigestCleartext = ''
    AutoLogonEnabled = ''; CachedLogons = ''; UsbStorageBlocked = ''; ScriptBlockLogging = ''; LlmnrDisabled = ''
    EdgeSavesPasswords = ''; ChromeSavesPasswords = ''
    LocalAdminCount = ''; BroadGroupInLocalAdmins = ''; EnabledLocalUsers = ''; BuiltInAdminEnabled = ''; GuestEnabled = ''
    RemoteAccessOrRmmTools = ''; InstalledSoftwareCount = ''; ListeningPortCount = ''
}
$IsDomainController = $false

# --- 1. Operating system and hardware ---------------------------------------
Invoke-Section 'Operating system and hardware' 'Get-CimInstance Win32_OperatingSystem, Win32_ComputerSystem, Win32_BIOS, Win32_SystemEnclosure; registry' {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $sys.OsName = $os.Caption
    $sys.OsVersion = $os.Version
    $sys.OsInstallDate = Format-Day $os.InstallDate
    if ($os.LastBootUpTime) {
        $sys.LastBootUtc = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('s')
        $sys.UptimeDays = Get-DaysSince $os.LastBootUpTime
    }
    $currentVersion = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = Get-RegValue $currentVersion 'CurrentBuild'
    $ubr = Get-RegValue $currentVersion 'UBR'
    if ($build) { $sys.OsBuild = $(if ($null -ne $ubr) { '{0}.{1}' -f $build, $ubr } else { "$build" }) }
    $display = Get-RegValue $currentVersion 'DisplayVersion'
    if (-not $display) { $display = Get-RegValue $currentVersion 'ReleaseId' }
    $sys.OsDisplayVersion = "$display"

    $sys.Domain = $cs.Domain
    $sys.DomainJoined = [string][bool]$cs.PartOfDomain
    $roles = @{ 0 = 'Workstation'; 1 = 'Workstation'; 2 = 'Server'; 3 = 'Server'; 4 = 'Domain controller'; 5 = 'Domain controller' }
    $role = [int]$cs.DomainRole
    if ($roles.ContainsKey($role)) { $sys.ComputerRole = $roles[$role] }
    if ($role -ge 4) { $script:IsDomainController = $true }
    $sys.Manufacturer = $cs.Manufacturer
    $sys.Model = $cs.Model
    $virtualHints = 'Virtual', 'VMware', 'KVM', 'QEMU', 'Xen', 'Bochs', 'Parallels', 'HVM domU'
    $isVirtual = $false
    foreach ($hint in $virtualHints) { if ("$($cs.Model) $($cs.Manufacturer)" -like ('*' + $hint + '*')) { $isVirtual = $true } }
    $sys.IsVirtual = [string]$isVirtual

    try { $sys.SerialNumber = (Get-CimInstance -ClassName Win32_BIOS).SerialNumber }
    catch { Write-Log ('Serial number not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    $chassis = ''
    try {
        $types = @((Get-CimInstance -ClassName Win32_SystemEnclosure | Select-Object -First 1).ChassisTypes)
        $laptop = 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32
        $desktop = 3, 4, 5, 6, 7, 13, 15, 16, 35
        $server = 17, 23, 28
        foreach ($t in $types) {
            if ($laptop -contains $t) { $chassis = 'Laptop' }
            elseif ($desktop -contains $t -and -not $chassis) { $chassis = 'Desktop' }
            elseif ($server -contains $t -and -not $chassis) { $chassis = 'Server' }
        }
    }
    catch { Write-Log ('Chassis type not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    if ($isVirtual) { $chassis = 'Virtual' }
    if (-not $chassis) { $chassis = 'Other' }
    $sys.ChassisType = $chassis

    # Joined to Entra ID (Azure AD)? Windows keeps one registry key per join.
    $joinInfo = 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'
    $entra = $false
    if (Test-RegKey $joinInfo) { $entra = (@(Get-ChildItem -LiteralPath $joinInfo -ErrorAction SilentlyContinue).Count -gt 0) }
    $sys.EntraJoined = [string]$entra

    # Enrolled in a device management service such as Intune?
    $mdm = @()
    $enrollments = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
    if (Test-RegKey $enrollments) {
        foreach ($k in @(Get-ChildItem -LiteralPath $enrollments -ErrorAction SilentlyContinue)) {
            $provider = Get-RegValue $k.PSPath 'ProviderID'
            if ($provider -and $provider -ne 'Local_Management') { $mdm += "$provider" }
        }
    }
    $sys.MdmEnrolled = $(if ($mdm.Count -gt 0) { Join-Values ($mdm | Select-Object -Unique) } else { 'No' })
}

# --- 2. Disk encryption, TPM and Secure Boot --------------------------------
$volumeRows = New-Object System.Collections.Generic.List[object]
Invoke-Section 'Disk encryption' 'Get-BitLockerVolume, or Get-CimInstance Win32_EncryptableVolume, or the shell drive property; Get-Tpm; Confirm-SecureBootUEFI' {
    $systemDrive = "$env:SystemDrive"
    $source = ''
    $volumes = @()

    # First choice: the BitLocker module. Only key protector TYPES are recorded.
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try {
            $volumes = @(Get-BitLockerVolume)
            $source = 'Get-BitLockerVolume'
            foreach ($v in $volumes) {
                # Recovery and system partitions have no drive letter and are left out.
                if ("$($v.MountPoint)" -notmatch '^[A-Za-z]:') { continue }
                $volumeRows.Add([pscustomobject][ordered]@{
                    ComputerName = $ComputerName; MountPoint = $v.MountPoint; VolumeType = "$($v.VolumeType)"
                    ProtectionStatus = "$($v.ProtectionStatus)"; VolumeStatus = "$($v.VolumeStatus)"
                    EncryptionPercentage = $v.EncryptionPercentage; EncryptionMethod = "$($v.EncryptionMethod)"
                    KeyProtectorTypes = (Join-Values (@($v.KeyProtector) | ForEach-Object { $_.KeyProtectorType } | Select-Object -Unique))
                    CapacityGB = $v.CapacityGB; Source = $source
                })
            }
        }
        catch { Write-Log ('Get-BitLockerVolume did not work ({0}). Trying another way.' -f $_.Exception.Message); $source = '' }
    }

    # Second choice: the WMI class behind it.
    if (-not $source) {
        try {
            $methods = @{ 0 = 'None'; 1 = 'Aes128Diffuser'; 2 = 'Aes256Diffuser'; 3 = 'Aes128'; 4 = 'Aes256'; 5 = 'HardwareEncryption'; 6 = 'XtsAes128'; 7 = 'XtsAes256' }
            $status = @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' }
            $wmi = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume)
            $source = 'Win32_EncryptableVolume'
            foreach ($v in $wmi) {
                $method = ''
                if ($null -ne $v.EncryptionMethod -and $methods.ContainsKey([int]$v.EncryptionMethod)) { $method = $methods[[int]$v.EncryptionMethod] }
                $protection = 'Unknown'
                if ($null -ne $v.ProtectionStatus -and $status.ContainsKey([int]$v.ProtectionStatus)) { $protection = $status[[int]$v.ProtectionStatus] }
                $types = @{ 0 = 'OperatingSystem'; 1 = 'Data'; 2 = 'Data' }
                $type = ''
                if ($null -ne $v.VolumeType -and $types.ContainsKey([int]$v.VolumeType)) { $type = $types[[int]$v.VolumeType] }
                $volumeRows.Add([pscustomobject][ordered]@{
                    ComputerName = $ComputerName; MountPoint = $v.DriveLetter; VolumeType = $type
                    ProtectionStatus = $protection; VolumeStatus = ''; EncryptionPercentage = ''; EncryptionMethod = $method
                    KeyProtectorTypes = ''; CapacityGB = ''; Source = $source
                })
            }
        }
        catch { Write-Log ('Win32_EncryptableVolume not read ({0}). Trying another way.' -f $_.Exception.Message); $source = '' }
    }

    # Last choice, works without elevation: what File Explorer shows for each fixed drive.
    if (-not $source) {
        $shellStatus = @{ 0 = 'Unknown'; 1 = 'On'; 2 = 'Off'; 3 = 'Off'; 4 = 'Off'; 5 = 'Off'; 6 = 'On'; 7 = 'Unknown' }
        $shellDetail = @{ 3 = 'EncryptionInProgress'; 4 = 'DecryptionInProgress'; 5 = 'Suspended'; 6 = 'Locked' }
        $shell = New-Object -ComObject Shell.Application
        $source = 'Shell drive property'
        foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3')) {
            $value = $null
            try { $value = $shell.NameSpace($d.DeviceID).Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { }
            $protection = 'Unknown'
            $detail = ''
            if ($null -ne $value) {
                if ($shellStatus.ContainsKey([int]$value)) { $protection = $shellStatus[[int]$value] }
                if ($shellDetail.ContainsKey([int]$value)) { $detail = $shellDetail[[int]$value] }
            }
            $volumeRows.Add([pscustomobject][ordered]@{
                ComputerName = $ComputerName; MountPoint = $d.DeviceID; VolumeType = $(if ($d.DeviceID -eq $systemDrive) { 'OperatingSystem' } else { 'Data' })
                ProtectionStatus = $protection; VolumeStatus = $detail; EncryptionPercentage = ''; EncryptionMethod = ''
                KeyProtectorTypes = ''; CapacityGB = [math]::Round($d.Size / 1GB, 1); Source = $source
            })
        }
    }

    $sys.EncryptionSource = $source
    $rows = @($volumeRows | Where-Object { $_.MountPoint -and "$($_.MountPoint)" -match '^[A-Za-z]:' })
    $osRow = @($rows | Where-Object { "$($_.MountPoint)".TrimEnd('\') -eq $systemDrive } | Select-Object -First 1)
    if ($osRow.Count -gt 0) {
        $sys.OsVolumeProtection = $osRow[0].ProtectionStatus
        $sys.OsVolumeEncryptionMethod = $osRow[0].EncryptionMethod
    }
    $sys.FixedVolumes = $rows.Count
    $sys.FixedVolumesProtected = @($rows | Where-Object { $_.ProtectionStatus -eq 'On' }).Count

    # TPM
    try {
        if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
            $tpm = Get-Tpm
            $sys.TpmPresent = [string]$tpm.TpmPresent
            $sys.TpmReady = [string]$tpm.TpmReady
        }
        else {
            $tpm = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftTpm' -ClassName Win32_Tpm)
            $sys.TpmPresent = [string]($tpm.Count -gt 0)
            if ($tpm.Count -gt 0) { $sys.TpmReady = [string]([bool]$tpm[0].IsEnabled_InitialValue -and [bool]$tpm[0].IsActivated_InitialValue) }
        }
    }
    catch { Write-Log ('TPM status not read (needs an elevated window): {0}' -f $_.Exception.Message) 'SKIPPED' }

    # Secure Boot. The command fails on computers that start in legacy BIOS mode.
    try { $sys.SecureBoot = [string](Confirm-SecureBootUEFI) }
    catch {
        if ("$($_.Exception.Message)" -match 'not supported') { $sys.SecureBoot = 'Not supported (legacy BIOS)' }
        else { Write-Log ('Secure Boot not read (needs an elevated window): {0}' -f $_.Exception.Message) 'SKIPPED' }
    }
}
Save-Csv $volumeRows 'ep_volumes.csv'

# --- 3. Firewall ------------------------------------------------------------
Invoke-Section 'Firewall' 'Get-NetFirewallProfile; registry' {
    foreach ($p in @(Get-NetFirewallProfile)) {
        $on = [string]("$($p.Enabled)" -eq 'True' -or "$($p.Enabled)" -eq '1')
        if ($p.Name -eq 'Domain') { $sys.FirewallDomain = $on }
        elseif ($p.Name -eq 'Private') { $sys.FirewallPrivate = $on }
        elseif ($p.Name -eq 'Public') { $sys.FirewallPublic = $on }
    }
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall'
    $set = $false
    foreach ($profileKey in 'DomainProfile', 'StandardProfile', 'PrivateProfile', 'PublicProfile') {
        if ($null -ne (Get-RegValue (Join-Path $policy $profileKey) 'EnableFirewall')) { $set = $true }
    }
    if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Firewall') { $set = $true }
    $sys.FirewallSetByPolicy = [string]$set
}

# --- 4. Antivirus -----------------------------------------------------------
$avRows = New-Object System.Collections.Generic.List[object]
Invoke-Section 'Antivirus' 'Get-CimInstance AntiVirusProduct (root/SecurityCenter2); Get-MpComputerStatus' {
    # Windows Security Center lists every registered antivirus product. It does not exist on Windows Server.
    try {
        foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct)) {
            $hex = '{0:x6}' -f [int]$p.productState
            $avRows.Add([pscustomobject][ordered]@{
                ComputerName = $ComputerName; Product = $p.displayName
                Enabled = [string](@('10', '11') -contains $hex.Substring(2, 2)); UpToDate = [string]($hex.Substring(4, 2) -eq '00')
                Source = 'Windows Security Center'
            })
        }
    }
    catch { Write-Log 'Windows Security Center has no antivirus list here (normal on Windows Server).' }

    # Microsoft Defender's own status, where Defender is present.
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus
            $sys.DefenderRunningMode = "$($mp.AMRunningMode)"
            $sys.DefenderRealTime = [string]$mp.RealTimeProtectionEnabled
            $sys.DefenderSignatureAgeDays = $mp.AntivirusSignatureAge
            $sys.DefenderTamperProtection = [string]$mp.IsTamperProtected
            if (@($avRows | Where-Object { $_.Product -like '*Defender*' }).Count -eq 0) {
                $avRows.Add([pscustomobject][ordered]@{
                    ComputerName = $ComputerName; Product = 'Microsoft Defender Antivirus'
                    Enabled = [string]([bool]$mp.AntivirusEnabled -and [bool]$mp.RealTimeProtectionEnabled)
                    UpToDate = [string]([int]$mp.AntivirusSignatureAge -le 3); Source = 'Get-MpComputerStatus'
                })
            }
        }
        catch { Write-Log ('Microsoft Defender status not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }

    $sys.AntivirusProducts = Join-Values ($avRows | ForEach-Object { $_.Product } | Select-Object -Unique)
    if ($avRows.Count -gt 0) {
        $active = @($avRows | Where-Object { $_.Enabled -eq 'True' })
        $sys.AntivirusEnabled = [string]($active.Count -gt 0)
        $sys.AntivirusUpToDate = [string](@($active | Where-Object { $_.UpToDate -eq 'True' }).Count -gt 0)
    }
}
Save-Csv $avRows 'ep_antivirus.csv'

# --- 5. Updates -------------------------------------------------------------
Invoke-Section 'Updates' 'Get-HotFix; registry; Microsoft.Update.AutoUpdate status object' {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($h in @(Get-HotFix)) {
        $installed = $null
        try { $installed = $h.InstalledOn } catch { }
        $rows.Add([pscustomobject][ordered]@{
            ComputerName = $ComputerName; HotFixId = $h.HotFixID; Description = $h.Description
            InstalledOn = $(if ($installed) { ([datetime]$installed).ToString('yyyy-MM-dd') } else { '' })
        })
    }
    Save-Csv $rows 'ep_hotfixes.csv'
    $latest = @($rows | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1)
    if ($latest.Count -gt 0) {
        $sys.LastHotfixId = $latest[0].HotFixId
        $sys.LastHotfixDate = $latest[0].InstalledOn
        $sys.DaysSinceLastHotfix = Get-DaysSince $latest[0].InstalledOn
    }

    # When Windows Update last looked for and installed updates. Read from Windows' own status object.
    try {
        $results = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results
        if ($results.LastInstallationSuccessDate) { $sys.LastUpdateInstallUtc = ([datetime]$results.LastInstallationSuccessDate).ToString('s') }
        if ($results.LastSearchSuccessDate) { $sys.LastUpdateSearchUtc = ([datetime]$results.LastSearchSuccessDate).ToString('s') }
    }
    catch { Write-Log ('Windows Update status object not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

    $pending = (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    $sys.PendingReboot = [string]$pending

    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $au = Join-Path $wu 'AU'
    $useWsus = Get-RegValue $au 'UseWUServer'
    $wsus = Get-RegValue $wu 'WUServer'
    if ("$useWsus" -eq '1' -and $wsus) { $sys.UpdateSource = 'WSUS' }
    elseif ($null -ne (Get-RegValue $wu 'DeferQualityUpdates') -or (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update')) { $sys.UpdateSource = 'Windows Update with policy' }
    else { $sys.UpdateSource = 'Windows Update' }

    $options = @{ '2' = 'Notify before download'; '3' = 'Download, then notify to install'; '4' = 'Download and install on a schedule'; '5' = 'Local administrator chooses'; '7' = 'Notify to install and restart' }
    $auOption = Get-RegValue $au 'AUOptions'
    if ("$(Get-RegValue $au 'NoAutoUpdate')" -eq '1') { $sys.AutomaticUpdates = 'Turned off by policy' }
    elseif ($null -ne $auOption -and $options.ContainsKey("$auOption")) { $sys.AutomaticUpdates = $options["$auOption"] }
    else { $sys.AutomaticUpdates = 'Windows default (automatic)' }
    $deferral = Get-RegValue $wu 'DeferQualityUpdatesPeriodInDays'
    if ($null -ne $deferral) { $sys.QualityUpdateDeferralDays = $deferral }
}

# --- 6. Local accounts and administrators -----------------------------------
Invoke-Section 'Local accounts and administrators' 'Get-LocalUser, Get-LocalGroupMember, or the WinNT directory provider' {
    if ($IsDomainController) {
        Write-Log 'This is a domain controller. It has no local accounts, so this section is left to the Active Directory script.'
        return
    }

    # Local users
    $userRows = New-Object System.Collections.Generic.List[object]
    $users = @()
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        try { $users = @(Get-LocalUser) } catch { Write-Log ('Get-LocalUser did not work: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }
    if ($users.Count -gt 0) {
        foreach ($u in $users) {
            $sid = "$($u.SID)"
            $userRows.Add([pscustomobject][ordered]@{
                ComputerName = $ComputerName; Name = $u.Name; Enabled = [string]$u.Enabled
                LastLogon = (Format-Day $u.LastLogon); PasswordLastSet = (Format-Day $u.PasswordLastSet); PasswordAgeDays = (Get-DaysSince $u.PasswordLastSet)
                PasswordRequired = [string]$u.PasswordRequired; PasswordNeverExpires = [string]($null -eq $u.PasswordExpires)
                BuiltInAccount = $(if ($sid -like '*-500') { 'Administrator' } elseif ($sid -like '*-501') { 'Guest' } else { '' })
                Description = $u.Description; Sid = $sid
            })
        }
    }
    else {
        foreach ($u in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')) {
            $sid = "$($u.SID)"
            $userRows.Add([pscustomobject][ordered]@{
                ComputerName = $ComputerName; Name = $u.Name; Enabled = [string](-not $u.Disabled)
                LastLogon = ''; PasswordLastSet = ''; PasswordAgeDays = ''
                PasswordRequired = [string]$u.PasswordRequired; PasswordNeverExpires = [string](-not $u.PasswordExpires)
                BuiltInAccount = $(if ($sid -like '*-500') { 'Administrator' } elseif ($sid -like '*-501') { 'Guest' } else { '' })
                Description = $u.Description; Sid = $sid
            })
        }
    }
    Save-Csv $userRows 'ep_local_users.csv'
    $sys.EnabledLocalUsers = @($userRows | Where-Object { $_.Enabled -eq 'True' }).Count
    $sys.BuiltInAdminEnabled = [string](@($userRows | Where-Object { $_.BuiltInAccount -eq 'Administrator' -and $_.Enabled -eq 'True' }).Count -gt 0)
    $sys.GuestEnabled = [string](@($userRows | Where-Object { $_.BuiltInAccount -eq 'Guest' -and $_.Enabled -eq 'True' }).Count -gt 0)

    # Members of the local Administrators group, found by its fixed ID so that it works in every language.
    $adminRows = New-Object System.Collections.Generic.List[object]
    $done = $false
    if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
        try {
            foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544')) {
                $adminRows.Add([pscustomobject][ordered]@{
                    ComputerName = $ComputerName; Member = $m.Name; ObjectClass = "$($m.ObjectClass)"
                    PrincipalSource = "$($m.PrincipalSource)"; Sid = "$($m.SID)"
                })
            }
            $done = $true
        }
        catch { Write-Log ('Get-LocalGroupMember did not work ({0}). Trying another way.' -f $_.Exception.Message) }
    }
    if (-not $done) {
        try {
            $groupName = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            $group = [ADSI]('WinNT://./{0},group' -f $groupName)
            foreach ($m in @($group.Invoke('Members'))) {
                $path = "$($m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null))"
                $class = "$($m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null))"
                $parts = @($path -replace '^WinNT://', '' -split '/')
                $name = $(if ($parts.Count -ge 2) { '{0}\{1}' -f $parts[-2], $parts[-1] } else { $path })
                $sid = ''
                try {
                    $bytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                    $sid = (New-Object Security.Principal.SecurityIdentifier($bytes, 0)).Value
                }
                catch { }
                $adminRows.Add([pscustomobject][ordered]@{
                    ComputerName = $ComputerName; Member = $name; ObjectClass = $class
                    PrincipalSource = $(if ($parts.Count -ge 2 -and $parts[-2] -eq $ComputerName) { 'Local' } else { 'Directory' }); Sid = $sid
                })
            }
            $done = $true
        }
        catch { Write-Log ('Members of the local Administrators group not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }
    Save-Csv $adminRows 'ep_local_admins.csv'
    if ($done) {
        $sys.LocalAdminCount = $adminRows.Count
        # Everyone, Authenticated Users, Interactive, local Users, or the domain's "Domain Users" group.
        $broad = @($adminRows | Where-Object { @('S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-545') -contains $_.Sid -or $_.Sid -match '^S-1-5-21-.*-513$' })
        $sys.BroadGroupInLocalAdmins = [string]($broad.Count -gt 0)
    }

    # The password and lockout rules that apply to accounts on this computer.
    try {
        $computer = [ADSI]('WinNT://{0}' -f $ComputerName)
        $sys.MinPasswordLength = "$($computer.MinPasswordLength.Value)"
        $sys.PasswordHistoryLength = "$($computer.PasswordHistoryLength.Value)"
        $sys.LockoutThreshold = "$($computer.MaxBadPasswordsAllowed.Value)"
        $maxAge = $computer.MaxPasswordAge.Value
        if ($null -ne $maxAge -and "$maxAge" -ne '') { $sys.MaxPasswordAgeDays = [int]([double]$maxAge / 86400) }
    }
    catch { Write-Log ('Password and lockout rules not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
}

# --- 7. Installed software --------------------------------------------------
if ($SkipSoftware) {
    Write-Log 'Installed software skipped because -SkipSoftware was used.' 'SKIPPED'
}
else {
    Invoke-Section 'Installed software' 'registry Uninstall keys (never Win32_Product)' {
        $sources = @(
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'All users' },
            @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'All users (32-bit)' }
        )
        if (-not $RunsAsSystem) { $sources += @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'This user' } }
        $rows = New-Object System.Collections.Generic.List[object]
        $seen = @{}
        foreach ($s in $sources) {
            if (-not (Test-RegKey $s.Path)) { continue }
            foreach ($k in @(Get-ChildItem -LiteralPath $s.Path -ErrorAction SilentlyContinue)) {
                $p = $null
                try { $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
                if (-not $p.DisplayName) { continue }
                if ("$($p.SystemComponent)" -eq '1' -or $p.ParentKeyName) { continue }
                $key = '{0}|{1}' -f $p.DisplayName, $p.DisplayVersion
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                $installDate = "$($p.InstallDate)"
                if ($installDate -match '^(\d{4})(\d{2})(\d{2})$') { $installDate = '{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3] }
                $rows.Add([pscustomobject][ordered]@{
                    ComputerName = $ComputerName; Name = "$($p.DisplayName)".Trim(); Version = "$($p.DisplayVersion)"
                    Publisher = "$($p.Publisher)"; InstallDate = $installDate; Scope = $s.Scope
                })
            }
        }
        Save-Csv ($rows | Sort-Object Name) 'ep_software.csv'
        $sys.InstalledSoftwareCount = $rows.Count

        # Remote access and remote management tools, by name. Shown so they can be set beside the tools IT says it uses.
        $patterns = 'TeamViewer', 'AnyDesk', 'ScreenConnect', 'ConnectWise Control', 'ConnectWise Automate', 'Splashtop', 'LogMeIn', 'GoToAssist',
            'GoTo Resolve', 'GoToMyPC', 'RustDesk', 'Chrome Remote Desktop', 'RealVNC', 'TightVNC', 'UltraVNC', 'TigerVNC', 'VNC Server', 'Radmin',
            'Ammyy', 'Atera', 'NinjaOne', 'NinjaRMM', 'Datto RMM', 'CentraStage', 'Kaseya', 'N-able', 'N-central', 'Take Control', 'SolarWinds MSP',
            'Syncro', 'Action1', 'Tailscale', 'ZeroTier', 'DWService', 'DWAgent', 'Remote Utilities', 'Supremo', 'BeyondTrust', 'Bomgar',
            'Zoho Assist', 'Pulseway', 'Mesh Agent', 'MeshCentral', 'SimpleHelp', 'Parsec', 'NetSupport', 'Dameware', 'ISL Light', 'Remote Desktop Manager',
            'pcAnywhere', 'ShowMyPC', 'Getscreen', 'HopToDesk', 'Level RMM', 'Tactical RMM', 'SuperOps', 'ManageEngine'
        $found = New-Object System.Collections.Generic.List[string]
        foreach ($r in $rows) {
            foreach ($pattern in $patterns) {
                if ($r.Name -like ('*' + $pattern + '*')) { if (-not $found.Contains($r.Name)) { $found.Add($r.Name) }; break }
            }
        }
        $sys.RemoteAccessOrRmmTools = Join-Values $found
    }
}

# --- 8. Listening ports -----------------------------------------------------
if ($SkipPorts) {
    Write-Log 'Listening ports skipped because -SkipPorts was used.' 'SKIPPED'
}
else {
    Invoke-Section 'Listening ports' 'Get-NetTCPConnection -State Listen, Get-Process, Get-CimInstance Win32_Service' {
        $servicesByPid = @{}
        try {
            foreach ($s in @(Get-CimInstance -ClassName Win32_Service -Filter 'ProcessId != 0')) {
                $id = [int]$s.ProcessId
                if (-not $servicesByPid.ContainsKey($id)) { $servicesByPid[$id] = New-Object System.Collections.Generic.List[string] }
                $servicesByPid[$id].Add($s.Name)
            }
        }
        catch { Write-Log ('Service names not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
        $processNames = @{}
        foreach ($p in @(Get-Process)) { $processNames[[int]$p.Id] = $p.ProcessName }

        $rows = New-Object System.Collections.Generic.List[object]
        $seen = @{}
        foreach ($c in @(Get-NetTCPConnection -State Listen | Sort-Object LocalPort, LocalAddress)) {
            $key = '{0}|{1}' -f $c.LocalAddress, $c.LocalPort
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $id = [int]$c.OwningProcess
            $scope = 'All addresses'
            if (@('127.0.0.1', '::1') -contains "$($c.LocalAddress)") { $scope = 'This computer only' }
            elseif (@('0.0.0.0', '::') -notcontains "$($c.LocalAddress)") { $scope = 'One address' }
            $rows.Add([pscustomobject][ordered]@{
                ComputerName = $ComputerName; Protocol = 'TCP'; LocalAddress = $c.LocalAddress; LocalPort = $c.LocalPort; ReachableFrom = $scope
                ProcessName = $(if ($processNames.ContainsKey($id)) { $processNames[$id] } else { '' })
                Services = $(if ($servicesByPid.ContainsKey($id)) { Join-Values $servicesByPid[$id] } else { '' })
            })
        }
        Save-Csv $rows 'ep_listening_ports.csv'
        $sys.ListeningPortCount = @($rows | Where-Object { $_.ReachableFrom -ne 'This computer only' } | ForEach-Object { $_.LocalPort } | Select-Object -Unique).Count
    }
}

# --- 9. Hardening settings --------------------------------------------------
Invoke-Section 'Hardening settings' 'registry; Get-SmbServerConfiguration; Get-CimInstance Win32_DeviceGuard' {
    # Screen lock. The shortest timeout that is in force wins.
    $candidates = New-Object System.Collections.Generic.List[object]
    $machineLimit = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
    if ($machineLimit -and [int]$machineLimit -gt 0) { $candidates.Add([pscustomobject]@{ Seconds = [int]$machineLimit; Source = 'Machine inactivity limit (policy)' }) }
    $mdmLock = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\DeviceLock' 'MaxInactivityTimeDeviceLock'
    if ($mdmLock -and [int]$mdmLock -gt 0) { $candidates.Add([pscustomobject]@{ Seconds = [int]$mdmLock * 60; Source = 'Device management policy' }) }
    # Screen saver settings belong to a user. As SYSTEM, read them from the people who are signed in.
    $hives = New-Object System.Collections.Generic.List[string]
    if ($RunsAsSystem) {
        try {
            foreach ($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
                if ($k.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$') { $hives.Add('Registry::HKEY_USERS\{0}' -f $k.PSChildName) }
            }
        }
        catch { }
    }
    else { $hives.Add('HKCU:') }
    foreach ($hive in $hives) {
        foreach ($sub in 'Software\Policies\Microsoft\Windows\Control Panel\Desktop', 'Control Panel\Desktop') {
            $path = Join-Path $hive $sub
            $active = Get-RegValue $path 'ScreenSaveActive'
            $secure = Get-RegValue $path 'ScreenSaverIsSecure'
            $timeout = Get-RegValue $path 'ScreenSaveTimeOut'
            if ("$active" -eq '1' -and "$secure" -eq '1' -and $timeout -and [int]$timeout -gt 0) {
                $candidates.Add([pscustomobject]@{ Seconds = [int]$timeout; Source = $(if ($sub -like '*Policies*') { 'Screen saver (policy)' } else { 'Screen saver (user setting)' }) })
                break
            }
        }
    }
    if ($candidates.Count -gt 0) {
        $best = @($candidates | Sort-Object Seconds | Select-Object -First 1)[0]
        $sys.ScreenLockSeconds = $best.Seconds
        $sys.ScreenLockSource = $best.Source
    }
    else { $sys.ScreenLockSource = 'No automatic lock found' }

    # Remote Desktop
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $sys.RdpEnabled = Format-Flag (Get-RegValue $ts 'fDenyTSConnections') 0
    $sys.RdpNetworkLevelAuth = Format-Flag (Get-RegValue (Join-Path $ts 'WinStations\RDP-Tcp') 'UserAuthentication')

    # File sharing protocol
    try {
        $smb = Get-SmbServerConfiguration
        $sys.Smb1ServerEnabled = [string]$smb.EnableSMB1Protocol
        $sys.SmbSigningRequired = [string]$smb.RequireSecuritySignature
    }
    catch {
        $lanman = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $smb1 = Get-RegValue $lanman 'SMB1'
        if ($null -ne $smb1) { $sys.Smb1ServerEnabled = [string]("$smb1" -ne '0') }
        $signing = Get-RegValue $lanman 'RequireSecuritySignature'
        if ($null -ne $signing) { $sys.SmbSigningRequired = [string]("$signing" -eq '1') }
    }

    # LAPS: is a policy in place? The password itself is never read.
    $laps = 'No'
    foreach ($path in 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') {
        $backup = Get-RegValue $path 'BackupDirectory'
        if ($null -ne $backup -and "$backup" -ne '0') { $laps = 'Windows LAPS' }
    }
    if ($laps -eq 'No' -and "$(Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled')" -eq '1') { $laps = 'Legacy LAPS' }
    $sys.LapsConfigured = $laps

    # Sign-in protections
    $sys.UacEnabled = Format-Flag (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA')
    $runAsPpl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $sys.LsaProtection = $(if ($null -eq $runAsPpl) { 'Not set' } elseif ("$runAsPpl" -eq '0') { 'No' } else { 'Yes' })
    try {
        $dg = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard
        $sys.CredentialGuard = [string](@($dg.SecurityServicesRunning) -contains 1)
    }
    catch { Write-Log ('Credential Guard status not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    $wdigest = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    $sys.WDigestCleartext = [string]("$wdigest" -eq '1')
    # Automatic sign-in. Only the on/off switch is read, never the stored password.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $sys.AutoLogonEnabled = [string]("$(Get-RegValue $winlogon 'AutoAdminLogon')" -eq '1')
    $sys.CachedLogons = "$(Get-RegValue $winlogon 'CachedLogonsCount')"

    # Removable storage
    $usbStor = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start'
    $denyAll = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_All'
    $sys.UsbStorageBlocked = [string]("$usbStor" -eq '4' -or "$denyAll" -eq '1')

    # Logging and name resolution
    $sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $sys.ScriptBlockLogging = [string]("$sbl" -eq '1')
    $llmnr = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    $sys.LlmnrDisabled = [string]("$llmnr" -eq '0')

    # Are browsers allowed to save passwords? Only the policy switch is read.
    foreach ($browser in @(@{ Column = 'EdgeSavesPasswords'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' }, @{ Column = 'ChromeSavesPasswords'; Path = 'HKLM:\SOFTWARE\Policies\Google\Chrome' })) {
        $value = Get-RegValue $browser.Path 'PasswordManagerEnabled'
        $sys[$browser.Column] = $(if ($null -eq $value) { 'Not set (allowed)' } elseif ("$value" -eq '0') { 'Blocked by policy' } else { 'Allowed by policy' })
    }
}

Save-Csv @([pscustomobject]$sys) 'ep_system.csv'

# ---------------------------------------------------------------------------
# Finish
# ---------------------------------------------------------------------------
Write-Log 'Finished. Nothing has been sent anywhere.'
if ($OutputRoot) {
    Write-Host ('Results folder: {0}' -f $OutputPath) -ForegroundColor Green
    Write-Host 'When every computer has run, use -MergeFrom once to make the ONE ZIP to send.'
}
else { Complete-Results }
