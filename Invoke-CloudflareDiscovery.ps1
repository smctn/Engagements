<#
.SYNOPSIS
    Read-only Cloudflare discovery for a cybersecurity assessment.

.DESCRIPTION
    WHAT THIS SCRIPT DOES
      - Asks for a READ-ONLY Cloudflare API token (typed input is hidden).
      - Reads the configuration of ONE Cloudflare account from Cloudflare's
        official API: members, zones, DNS records, SSL/TLS and security settings,
        WAF rules and Zero Trust settings (if used).
      - Writes the results as CSV files into ONE new folder and packs them
        into ONE ZIP with a contents page. You look through it, then send the ZIP
        to the assessor.

    WHAT THIS SCRIPT NEVER DOES
      - It makes no changes. Every request is an HTTP GET (a read). With a
        read-only token Cloudflare would refuse a change even if one were attempted.
      - It contacts one host only: api.cloudflare.com. The script refuses to call
        any other address. Nothing is uploaded or emailed anywhere.
      - It does not save the API token. The token is held in memory and discarded
        when the script ends. It is never written to the output folder or the log.
      - It never requests tunnel tokens, and it blanks out any field whose name
        looks like a secret, password or private key before writing output.
      - It installs nothing and needs no modules.

    HOW TO CREATE THE READ-ONLY TOKEN (about two minutes)
      1. Sign in at https://dash.cloudflare.com
      2. Go to User settings > API credentials > API tokens > Create Token.
      3. Choose the template "Read All Resources".
      4. Under Account Resources, limit it to the one account being assessed.
      5. Set the expiration to 7 days. Optionally restrict it to your IP address.
      6. Create the token and copy it. Paste it when this script asks.
      7. After the run, delete the token on the same page.

      A token can never do more than the person who created it. If that person
      has the "Administrator Read Only" role, the token is read-only too.

    HOW TO RUN
      From any Windows PC, in a normal PowerShell window:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-CloudflareDiscovery.ps1

      If the token can see more than one account, the script lists them and asks
      which one to collect. Or name it up front with -AccountName.

.PARAMETER AccountName
    Name (or part of the name) of the Cloudflare account to collect.

.PARAMETER AccountId
    ID of the Cloudflare account to collect.

.PARAMETER OutputPath
    Folder to write results to. Defaults to a new timestamped folder next to this script.

.PARAMETER IncludeAuditLog
    Also collect the account's audit log (who changed what, with IP addresses).
    Off unless the assessor asks for it.

.PARAMETER AuditDays
    How many days of audit log to collect with -IncludeAuditLog. Default 30.

.PARAMETER SkipZeroTrust
    Skip the Zero Trust (Access, Gateway, WARP, Tunnel) section.

.NOTES
    Version: 1.1.0
    Requires: Windows PowerShell 5.1 or PowerShell 7. No modules.
    The token can also be supplied in the CLOUDFLARE_API_TOKEN environment
    variable instead of being typed.
#>
[CmdletBinding()]
param(
    [string]$AccountName = '',
    [string]$AccountId = '',
    [string]$OutputPath = '',
    [switch]$IncludeAuditLog,
    [int]$AuditDays = 30,
    [switch]$SkipZeroTrust
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.1.0'
$ApiBase = 'https://api.cloudflare.com/client/v4'

# Field names that could hold a secret. Their values are never written to output.
$SecretNamePattern = '(?i)secret|password|private_key|^token$|^key$'

# Zone settings that matter for security, read one at a time.
$ZoneSettingIds = @(
    'ssl', 'min_tls_version', 'tls_1_3', 'always_use_https', 'automatic_https_rewrites',
    'opportunistic_encryption', 'security_header', 'ciphers', 'tls_client_auth',
    'security_level', 'browser_check', 'challenge_ttl', 'email_obfuscation',
    'development_mode', 'http3', '0rtt'
)

# Older Windows versions need TLS 1.2 switched on explicitly.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# ---------------------------------------------------------------------------
# Output folder and logging helpers
# ---------------------------------------------------------------------------
if (-not $OutputPath) {
    $baseFolder = $PSScriptRoot
    if (-not $baseFolder) { $baseFolder = (Get-Location).Path }
    $OutputPath = Join-Path $baseFolder ('Cloudflare-Discovery_{0}' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$LogFile = Join-Path $OutputPath 'run_log.txt'

function Write-Log {
    # Writes one line to the screen and to run_log.txt in the output folder.
    param([string]$Message, [string]$Level = 'INFO', [switch]$Quiet)
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 's'), $Level, $Message
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    if ($Quiet) { return }
    if ($Level -eq 'INFO') { Write-Host $line }
    elseif ($Level -eq 'SKIPPED') { Write-Host $line -ForegroundColor Yellow }
    else { Write-Host $line -ForegroundColor Red }
}

function Save-Csv {
    # Writes rows to a CSV file in the output folder. Rows may have different
    # columns, so the full set of column names is worked out first.
    param($Rows, [string]$FileName)
    $rowArray = @($Rows | Where-Object { $null -ne $_ })
    if ($rowArray.Count -eq 0) {
        Write-Log ('{0} - nothing found, file not written' -f $FileName)
        return
    }
    $columns = New-Object System.Collections.Generic.List[string]
    foreach ($row in $rowArray) {
        foreach ($p in $row.PSObject.Properties) {
            if (-not $columns.Contains($p.Name)) { $columns.Add($p.Name) }
        }
    }
    $path = Join-Path $OutputPath $FileName
    $rowArray | Select-Object -Property $columns.ToArray() | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    $script:SavedFiles.Add([pscustomobject]@{ Name = $FileName; Rows = $rowArray.Count })
    Write-Log ('Wrote {0} ({1} rows)' -f $FileName, $rowArray.Count)
}

# ---------------------------------------------------------------------------
# Contents page and ZIP
# ---------------------------------------------------------------------------
$ResultTitle = 'Cloudflare discovery results'

# What each file holds and why the assessor needs it. Printed on the contents page.
$FileNotes = [ordered]@{
    'cf_account.csv'               = 'Account name and account-wide settings.'
    'cf_members.csv'               = 'Who can sign in to Cloudflare, their roles and whether two-factor is on.'
    'cf_account_api_tokens.csv'    = 'API token names, permissions and expiry dates. Never the tokens.'
    'cf_zones.csv'                 = 'Your domains on Cloudflare.'
    'cf_dns_records.csv'           = 'DNS records. Shows what is exposed and what is behind Cloudflare.'
    'cf_zone_settings.csv'         = 'Encryption and security settings per domain.'
    'cf_rules.csv'                 = 'Firewall and rate-limiting rules.'
    'cf_ip_access_rules.csv'       = 'Addresses that are always allowed or blocked.'
    'cf_page_rules.csv'            = 'Page rules, which can switch protection off for some pages.'
    'cf_edge_certificates.csv'     = 'Website certificates and expiry dates.'
    'cf_email_routing_rules.csv'   = 'Where routed email is sent.'
    'cf_log_export_jobs.csv'       = 'Whether logs are exported. No storage addresses.'
    'cf_alert_notifications.csv'   = 'Which alerts are switched on.'
    'cf_zt_organization.csv'       = 'Zero Trust account settings.'
    'cf_zt_identity_providers.csv' = 'Sign-in providers, name and type only.'
    'cf_zt_access_apps.csv'        = 'Applications protected by Access.'
    'cf_zt_access_policies.csv'    = 'Who is let in to each application.'
    'cf_zt_access_groups.csv'      = 'Groups used by those policies.'
    'cf_zt_service_tokens.csv'     = 'Service token names and expiry dates. Never the tokens.'
    'cf_zt_gateway_settings.csv'   = 'Web filtering settings.'
    'cf_zt_gateway_policies.csv'   = 'Web filtering rules.'
    'cf_zt_gateway_locations.csv'  = 'Office locations used for DNS filtering.'
    'cf_zt_device_posture.csv'     = 'Health checks a device must pass.'
    'cf_zt_device_profiles.csv'    = 'Settings of the WARP app on devices.'
    'cf_zt_devices.csv'            = 'Devices enrolled in Zero Trust.'
    'cf_tunnels.csv'               = 'Tunnels and the internal services they publish.'
    'cf_audit_log.csv'             = 'Recent changes to the account. Collected only because -IncludeAuditLog was used.'
}
$NotCollected = @(
    'No API tokens, tunnel tokens, passwords or private keys.',
    'No website content or visitor traffic.'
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
    # Runs one collection section. If it fails (for example the feature is not
    # in use or the token cannot read it), the reason is logged and the script carries on.
    param([string]$Name, [scriptblock]$Action)
    Write-Log ('START {0}' -f $Name)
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

function Format-Date {
    # Shows a date as UTC text, the same way on every PowerShell version.
    param($Value)
    if (-not $Value) { return '' }
    try { return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }
    catch { return "$Value" }
}

function New-InfoRow {
    param([string]$Category, [string]$Name, $Value)
    [pscustomobject]@{ Category = $Category; Name = $Name; Value = "$Value" }
}

function ConvertTo-CompactJson {
    # Turns a nested value into one line of JSON text, with secret-looking fields blanked out.
    param($Value)
    if ($null -eq $Value) { return '' }
    $json = ConvertTo-Json -InputObject $Value -Depth 12 -Compress
    return ($json -replace '("[^"]*(?i:secret|password|private_key)[^"]*"\s*:\s*)"[^"]*"', '$1"(not collected)"')
}

function ConvertTo-CellValue {
    # Makes any value fit in one CSV cell.
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return (Format-Date $Value) }
    if ($Value -is [string] -or $Value -is [valuetype]) { return $Value }
    return (ConvertTo-CompactJson $Value)
}

function ConvertTo-FlatRow {
    # Turns one object from the API into one CSV row. Simple values are kept,
    # nested values become JSON text, and secret-looking fields are blanked out.
    param($Object, [System.Collections.IDictionary]$Prefix = $null, [string[]]$Exclude = @())
    $row = [ordered]@{}
    if ($Prefix) { foreach ($key in $Prefix.Keys) { $row[$key] = $Prefix[$key] } }
    foreach ($p in $Object.PSObject.Properties) {
        if ($Exclude -contains $p.Name) { continue }
        if ($p.Name -match $SecretNamePattern) { $row[$p.Name] = '(not collected)'; continue }
        $row[$p.Name] = ConvertTo-CellValue $p.Value
    }
    [pscustomobject]$row
}

function Get-HttpErrorInfo {
    # Pulls the status code and Cloudflare's error text out of a failed web request.
    param($ErrorRecord)
    $status = 0
    $message = $ErrorRecord.Exception.Message
    $retryAfter = 0
    $response = $null
    try { $response = $ErrorRecord.Exception.Response } catch { }
    if ($response) {
        try { $status = [int]$response.StatusCode } catch { }
        $retryValue = $null
        try { $retryValue = $response.Headers['Retry-After'] } catch { }
        if (-not $retryValue) { try { $retryValue = $response.Headers.RetryAfter.Delta.TotalSeconds } catch { } }
        if ($retryValue) { try { $retryAfter = [int]$retryValue } catch { } }
    }
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        try {
            $json = $ErrorRecord.ErrorDetails.Message | ConvertFrom-Json
            $parts = foreach ($e in @($json.errors)) { if ($e) { '{0} {1}' -f $e.code, $e.message } }
            if (@($parts).Count -gt 0) { $message = (@($parts) -join '; ') }
        }
        catch { }
    }
    [pscustomobject]@{ Status = $status; Message = $message; RetryAfter = $retryAfter }
}

# ---------------------------------------------------------------------------
# Cloudflare API helpers. GET requests only, api.cloudflare.com only.
# ---------------------------------------------------------------------------
function Invoke-CfGet {
    # Sends ONE read (GET) request to the Cloudflare API and returns the whole answer.
    # A path such as "/zones" is sent to https://api.cloudflare.com/client/v4/zones.
    param([string]$Path)
    $uri = '{0}{1}' -f $ApiBase, $Path
    if (-not $uri.StartsWith('https://api.cloudflare.com/client/v4/')) { throw ('Refusing to call an address that is not the Cloudflare API: {0}' -f $uri) }
    $headers = @{ Authorization = 'Bearer {0}' -f $script:ApiToken }
    Write-Log ('GET {0}' -f $uri) -Quiet

    for ($attempt = 1; $attempt -le 6; $attempt++) {
        try {
            $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
            if ($null -ne $response -and ($response.PSObject.Properties.Name -contains 'success') -and ($response.success -eq $false)) {
                $parts = foreach ($e in @($response.errors)) { if ($e) { '{0} {1}' -f $e.code, $e.message } }
                throw ('Cloudflare reported an error: {0}' -f (@($parts) -join '; '))
            }
            return $response
        }
        catch {
            $info = Get-HttpErrorInfo $_
            # 429 = Cloudflare asks us to slow down. 5xx = temporary problem. Wait and retry.
            if (($info.Status -eq 429 -or $info.Status -eq 502 -or $info.Status -eq 503 -or $info.Status -eq 504) -and $attempt -lt 6) {
                $wait = $info.RetryAfter
                if ($wait -lt 1) { $wait = 10 * $attempt }
                if ($wait -gt 300) { $wait = 300 }
                Write-Log ('Cloudflare asked the script to wait {0} seconds.' -f $wait)
                Start-Sleep -Seconds $wait
                continue
            }
            if ($info.Status -gt 0) { throw ('HTTP {0} {1}' -f $info.Status, $info.Message) }
            throw $info.Message
        }
    }
}

function Get-CfResult {
    # Reads a single item (not a list) and returns it.
    param([string]$Path)
    $response = Invoke-CfGet $Path
    return $response.result
}

function Get-CfAll {
    # Reads every page of a Cloudflare list and returns all the items.
    param([string]$Path, [int]$MaxItems = 0)
    $items = New-Object System.Collections.Generic.List[object]
    $page = 1
    $cursor = ''
    $previousFirst = ''
    for ($guard = 0; $guard -lt 500; $guard++) {
        $requestPath = $Path
        $separator = '?'
        if ($Path.Contains('?')) { $separator = '&' }
        if ($cursor) { $requestPath = '{0}{1}cursor={2}' -f $Path, $separator, [uri]::EscapeDataString($cursor) }
        elseif ($page -gt 1) { $requestPath = '{0}{1}page={2}' -f $Path, $separator, $page }

        $response = Invoke-CfGet $requestPath
        if ($null -eq $response) { break }
        $batch = @($response.result | Where-Object { $null -ne $_ })
        if ($batch.Count -eq 0) { break }

        # Safety check: stop if the API hands back the same page twice.
        $first = ($batch[0] | ConvertTo-Json -Depth 2 -Compress -WarningAction SilentlyContinue)
        if ($first -eq $previousFirst) { break }
        $previousFirst = $first

        foreach ($item in $batch) { $items.Add($item) }
        if ($MaxItems -gt 0 -and $items.Count -ge $MaxItems) { break }

        # Work out whether there is another page.
        $info = $response.result_info
        if (-not $info) { break }
        $cursor = ''
        if ($info.PSObject.Properties.Name -contains 'cursor' -and $info.cursor) { $cursor = "$($info.cursor)" }
        elseif ($info.PSObject.Properties.Name -contains 'cursors' -and $info.cursors -and $info.cursors.after) { $cursor = "$($info.cursors.after)" }
        if ($cursor) { continue }
        if ($info.total_pages) {
            if ($page -ge [int]$info.total_pages) { break }
        }
        elseif ($info.total_count) {
            if ($items.Count -ge [int]$info.total_count) { break }
        }
        elseif ($info.per_page) {
            if ($batch.Count -lt [int]$info.per_page) { break }
        }
        else { break }
        $page++
    }
    return $items.ToArray()
}

# ---------------------------------------------------------------------------
# START: get the token and choose the account
# ---------------------------------------------------------------------------
Write-Log ('Cloudflare discovery script version {0} started on {1}' -f $ScriptVersion, $env:COMPUTERNAME)
Write-Log ('Output folder: {0}' -f $OutputPath)

$script:ApiToken = $env:CLOUDFLARE_API_TOKEN
if (-not $script:ApiToken) {
    Write-Host ''
    Write-Host 'Paste the READ-ONLY Cloudflare API token and press Enter. It will not be shown or saved.'
    $secureToken = Read-Host -Prompt 'API token' -AsSecureString
    $script:ApiToken = (New-Object System.Net.NetworkCredential('', $secureToken)).Password
}
if ($script:ApiToken) { $script:ApiToken = $script:ApiToken.Trim() }
if (-not $script:ApiToken) {
    Write-Log 'No API token was given, nothing was collected.' 'ERROR'
    return
}

try {
    $accounts = @(Get-CfAll '/accounts?per_page=50')
}
catch {
    Write-Log ('The token was not accepted or cannot list accounts, nothing was collected: {0}' -f $_.Exception.Message) 'ERROR'
    $script:ApiToken = $null
    return
}
if ($accounts.Count -eq 0) {
    Write-Log 'The token cannot see any Cloudflare account, nothing was collected.' 'ERROR'
    $script:ApiToken = $null
    return
}

# Pick exactly one account so that data from different organizations is never mixed.
$account = $null
if ($AccountId) { $account = @($accounts | Where-Object { $_.id -eq $AccountId })[0] }
elseif ($AccountName) {
    $nameMatches = @($accounts | Where-Object { $_.name -like ('*{0}*' -f $AccountName) })
    if ($nameMatches.Count -eq 1) { $account = $nameMatches[0] }
    elseif ($nameMatches.Count -gt 1) { Write-Log ('More than one account matches "{0}". Use -AccountId instead.' -f $AccountName) 'ERROR' }
}
elseif ($accounts.Count -eq 1) { $account = $accounts[0] }
else {
    Write-Host ''
    Write-Host 'This token can see more than one Cloudflare account:'
    for ($i = 0; $i -lt $accounts.Count; $i++) { Write-Host ('  [{0}] {1}  ({2})' -f ($i + 1), $accounts[$i].name, $accounts[$i].id) }
    $choice = Read-Host 'Type the number of the account to collect'
    $number = 0
    if ([int]::TryParse($choice, [ref]$number) -and $number -ge 1 -and $number -le $accounts.Count) { $account = $accounts[$number - 1] }
}
if (-not $account) {
    Write-Log 'No account was selected, nothing was collected.' 'ERROR'
    $script:ApiToken = $null
    return
}
$acct = $account.id
Write-Log ('Collecting account: {0} ({1})' -f $account.name, $acct)
if ($accounts.Count -gt 1) {
    Write-Log ('Note: this token can see {0} accounts. Only the selected one is collected. A token limited to one account is safer.' -f $accounts.Count) 'SKIPPED'
}

# --- 1. Account settings ----------------------------------------------------
Invoke-Section 'Account settings' {
    $rows = New-Object System.Collections.Generic.List[object]
    $rows.Add((New-InfoRow 'Collection' 'Collected at (UTC)' (Format-Date (Get-Date))))
    $rows.Add((New-InfoRow 'Collection' 'Script version' $ScriptVersion))
    $detail = Get-CfResult ('/accounts/{0}' -f $acct)
    $rows.Add((New-InfoRow 'Account' 'Name' $detail.name))
    $rows.Add((New-InfoRow 'Account' 'Account ID' $detail.id))
    $rows.Add((New-InfoRow 'Account' 'Type' $detail.type))
    $rows.Add((New-InfoRow 'Account' 'Created (UTC)' (Format-Date $detail.created_on)))
    if ($detail.settings) {
        foreach ($p in $detail.settings.PSObject.Properties) {
            $rows.Add((New-InfoRow 'Account setting' $p.Name (ConvertTo-CellValue $p.Value)))
        }
    }
    Save-Csv $rows 'cf_account.csv'
}

# --- 2. Members and their roles ---------------------------------------------
Invoke-Section 'Account members' {
    $members = @(Get-CfAll ('/accounts/{0}/members?per_page=50' -f $acct))
    $rows = foreach ($m in $members) {
        $email = $m.user.email
        if (-not $email) { $email = $m.email }
        $permissionGroups = foreach ($pol in @($m.policies)) {
            if (-not $pol) { continue }
            foreach ($pg in @($pol.permission_groups)) { if ($pg) { '{0} ({1})' -f $pg.name, $pol.access } }
        }
        $scopes = foreach ($pol in @($m.policies)) {
            if (-not $pol) { continue }
            foreach ($rg in @($pol.resource_groups)) { if ($rg) { $rg.name } }
        }
        [pscustomobject]@{
            Email                 = $email
            FirstName             = $m.user.first_name
            LastName              = $m.user.last_name
            Status                = $m.status
            TwoFactorEnabled      = $m.user.two_factor_authentication_enabled
            Roles                 = (Join-Values (@($m.roles) | Where-Object { $_ } | ForEach-Object { $_.name }))
            PolicyPermissions     = (Join-Values ($permissionGroups | Select-Object -Unique))
            PolicyScopes          = (Join-Values ($scopes | Select-Object -Unique))
            MembershipId          = $m.id
        }
    }
    Save-Csv $rows 'cf_members.csv'
}

# --- 3. Account-owned API tokens (names and dates only, never the token) ----
Invoke-Section 'Account-owned API tokens' {
    $tokens = @(Get-CfAll ('/accounts/{0}/tokens?per_page=50' -f $acct))
    $rows = foreach ($t in $tokens) {
        $permissions = foreach ($pol in @($t.policies)) {
            if (-not $pol) { continue }
            foreach ($pg in @($pol.permission_groups)) { if ($pg) { $pg.name } }
        }
        [pscustomobject]@{
            Name          = $t.name
            Status        = $t.status
            IssuedUtc     = (Format-Date $t.issued_on)
            ModifiedUtc   = (Format-Date $t.modified_on)
            LastUsedUtc   = (Format-Date $t.last_used_on)
            NotBeforeUtc  = (Format-Date $t.not_before)
            ExpiresUtc    = (Format-Date $t.expires_on)
            IpRestriction = (ConvertTo-CompactJson $t.condition)
            Permissions   = (Join-Values ($permissions | Select-Object -Unique))
            TokenId       = $t.id
        }
    }
    Save-Csv $rows 'cf_account_api_tokens.csv'
}

# --- 4. Zones (domains) -----------------------------------------------------
$script:Zones = @()
Invoke-Section 'Zones' {
    $script:Zones = @(Get-CfAll ('/zones?account.id={0}&per_page=50' -f $acct))
    $rows = foreach ($z in $script:Zones) {
        [pscustomobject]@{
            Zone              = $z.name
            Status            = $z.status
            Paused            = $z.paused
            SetupType         = $z.type
            Plan              = $z.plan.name
            NameServers       = (Join-Values $z.name_servers)
            OriginalRegistrar = $z.original_registrar
            CreatedUtc        = (Format-Date $z.created_on)
            ActivatedUtc      = (Format-Date $z.activated_on)
            ZoneId            = $z.id
        }
    }
    Save-Csv $rows 'cf_zones.csv'
}

# --- 5. Per-zone configuration ----------------------------------------------
$dnsRows = New-Object System.Collections.Generic.List[object]
$settingRows = New-Object System.Collections.Generic.List[object]
$ruleRows = New-Object System.Collections.Generic.List[object]
$accessRuleRows = New-Object System.Collections.Generic.List[object]
$pageRuleRows = New-Object System.Collections.Generic.List[object]
$certRows = New-Object System.Collections.Generic.List[object]
$emailRuleRows = New-Object System.Collections.Generic.List[object]
$logpushRows = New-Object System.Collections.Generic.List[object]

function Add-RulesetRows {
    # Reads the customer's own rulesets (WAF custom rules, managed rule deployments,
    # rate limiting and so on) and adds one row per rule. Cloudflare's own managed
    # rule libraries are not downloaded.
    param([string]$BasePath, [string]$ScopeName)
    $rulesets = @(Get-CfAll ('{0}/rulesets' -f $BasePath))
    foreach ($rs in $rulesets) {
        if ($rs.kind -eq 'managed') { continue }
        $detail = $null
        try { $detail = Get-CfResult ('{0}/rulesets/{1}' -f $BasePath, $rs.id) }
        catch { Write-Log ('Ruleset {0} in {1} not read: {2}' -f $rs.name, $ScopeName, $_.Exception.Message) 'SKIPPED'; continue }
        $rules = @($detail.rules | Where-Object { $_ })
        if ($rules.Count -eq 0) {
            $ruleRows.Add([pscustomobject]@{
                Scope = $ScopeName; Phase = $rs.phase; Ruleset = $rs.name; RulesetKind = $rs.kind; Rule = '(no rules)'
                Action = ''; Enabled = ''; Expression = ''; ActionParameters = ''; RateLimit = ''; LastUpdatedUtc = (Format-Date $rs.last_updated)
            })
        }
        foreach ($r in $rules) {
            $ruleRows.Add([pscustomobject]@{
                Scope            = $ScopeName
                Phase            = $rs.phase
                Ruleset          = $rs.name
                RulesetKind      = $rs.kind
                Rule             = $r.description
                Action           = $r.action
                Enabled          = $r.enabled
                Expression       = $r.expression
                ActionParameters = (ConvertTo-CompactJson $r.action_parameters)
                RateLimit        = (ConvertTo-CompactJson $r.ratelimit)
                LastUpdatedUtc   = (Format-Date $r.last_updated)
            })
        }
    }
}

$zoneIndex = 0
foreach ($zone in $script:Zones) {
    $zoneIndex++
    $zid = $zone.id
    $zname = $zone.name
    Write-Progress -Activity 'Reading zones' -Status $zname -PercentComplete (100 * $zoneIndex / [math]::Max(1, $script:Zones.Count))

    Invoke-Section ('DNS records for {0}' -f $zname) {
        $records = @(Get-CfAll ('/zones/{0}/dns_records?per_page=100' -f $zid))
        foreach ($r in $records) {
            $dnsRows.Add([pscustomobject]@{
                Zone = $zname; Type = $r.type; Name = $r.name; Content = $r.content
                Proxied = $r.proxied; Ttl = $r.ttl; Priority = $r.priority; Comment = $r.comment
                CreatedUtc = (Format-Date $r.created_on); ModifiedUtc = (Format-Date $r.modified_on)
            })
        }
    }

    Invoke-Section ('Security and TLS settings for {0}' -f $zname) {
        foreach ($settingId in $ZoneSettingIds) {
            try {
                $s = Get-CfResult ('/zones/{0}/settings/{1}' -f $zid, $settingId)
                $value = $s.value
                if ($value -is [array]) { $value = Join-Values $value } else { $value = ConvertTo-CellValue $value }
                $settingRows.Add([pscustomobject]@{ Zone = $zname; Category = 'Zone setting'; Setting = $settingId; Value = $value; ModifiedUtc = (Format-Date $s.modified_on) })
            }
            catch { Write-Log ('Setting {0} for {1} not read: {2}' -f $settingId, $zname, $_.Exception.Message) 'SKIPPED' }
        }

        # A few settings live at their own addresses.
        $extras = @(
            @{ Category = 'DNSSEC';                    Path = ('/zones/{0}/dnssec' -f $zid) },
            @{ Category = 'Universal SSL';             Path = ('/zones/{0}/ssl/universal/settings' -f $zid) },
            @{ Category = 'Authenticated origin pulls'; Path = ('/zones/{0}/origin_tls_client_auth/settings' -f $zid) },
            @{ Category = 'Bot protection';            Path = ('/zones/{0}/bot_management' -f $zid) },
            @{ Category = 'Email routing';             Path = ('/zones/{0}/email/routing' -f $zid) }
        )
        foreach ($x in $extras) {
            try {
                $result = Get-CfResult $x.Path
                if ($null -eq $result) { continue }
                foreach ($p in $result.PSObject.Properties) {
                    if ($p.Name -match $SecretNamePattern) { continue }
                    # DNSSEC key material is public data but long and not needed.
                    if ($x.Category -eq 'DNSSEC' -and $p.Name -notin @('status', 'algorithm', 'key_type', 'modified_on', 'dnssec_multi_signer', 'dnssec_presigned')) { continue }
                    $settingRows.Add([pscustomobject]@{ Zone = $zname; Category = $x.Category; Setting = $p.Name; Value = (ConvertTo-CellValue $p.Value); ModifiedUtc = '' })
                }
            }
            catch { Write-Log ('{0} for {1} not read: {2}' -f $x.Category, $zname, $_.Exception.Message) 'SKIPPED' }
        }
    }

    Invoke-Section ('WAF, rate limiting and other rules for {0}' -f $zname) {
        Add-RulesetRows ('/zones/{0}' -f $zid) $zname
    }

    Invoke-Section ('IP access rules for {0}' -f $zname) {
        $accessRules = @(Get-CfAll ('/zones/{0}/firewall/access_rules/rules?per_page=100' -f $zid))
        foreach ($a in $accessRules) {
            $accessRuleRows.Add([pscustomobject]@{
                Scope = $zname; Mode = $a.mode; TargetType = $a.configuration.target; TargetValue = $a.configuration.value
                Notes = $a.notes; AppliesTo = $a.scope.type; CreatedUtc = (Format-Date $a.created_on); ModifiedUtc = (Format-Date $a.modified_on)
            })
        }
    }

    Invoke-Section ('Page rules for {0}' -f $zname) {
        $pageRules = @(Get-CfAll ('/zones/{0}/pagerules' -f $zid))
        foreach ($pr in $pageRules) {
            $targets = foreach ($t in @($pr.targets)) { if ($t) { $t.constraint.value } }
            $pageRuleRows.Add([pscustomobject]@{
                Zone = $zname; Status = $pr.status; Priority = $pr.priority; Targets = (Join-Values $targets)
                Actions = (ConvertTo-CompactJson $pr.actions); ModifiedUtc = (Format-Date $pr.modified_on)
            })
        }
    }

    Invoke-Section ('Edge certificates for {0}' -f $zname) {
        $packs = @(Get-CfAll ('/zones/{0}/ssl/certificate_packs?status=all' -f $zid))
        foreach ($cp in $packs) {
            $expires = foreach ($c in @($cp.certificates)) { if ($c -and $c.expires_on) { Format-Date $c.expires_on } }
            $certRows.Add([pscustomobject]@{
                Zone = $zname; Type = $cp.type; Status = $cp.status; Hosts = (Join-Values $cp.hosts)
                CertificateAuthority = $cp.certificate_authority; ValidityDays = $cp.validity_days
                ExpiresUtc = (Join-Values ($expires | Select-Object -Unique))
            })
        }
    }

    Invoke-Section ('Email routing rules for {0}' -f $zname) {
        $emailRules = @(Get-CfAll ('/zones/{0}/email/routing/rules' -f $zid))
        foreach ($er in $emailRules) {
            $emailRuleRows.Add([pscustomobject]@{
                Zone = $zname; Name = $er.name; Enabled = $er.enabled; Priority = $er.priority
                Matchers = (ConvertTo-CompactJson $er.matchers); Actions = (ConvertTo-CompactJson $er.actions)
            })
        }
    }

    Invoke-Section ('Log export jobs for {0}' -f $zname) {
        $jobs = @(Get-CfAll ('/zones/{0}/logpush/jobs' -f $zid))
        foreach ($j in $jobs) {
            # The destination address can contain storage credentials, so only its type is kept.
            $destinationType = ("$($j.destination_conf)" -split ':', 2)[0]
            $logpushRows.Add([pscustomobject]@{
                Scope = $zname; Name = $j.name; Dataset = $j.dataset; Enabled = $j.enabled
                DestinationType = $destinationType; LastCompleteUtc = (Format-Date $j.last_complete); LastErrorUtc = (Format-Date $j.last_error)
            })
        }
    }
}
Write-Progress -Activity 'Reading zones' -Completed

# --- 6. Account-level rules, alerts and log export --------------------------
Invoke-Section 'Account-level rulesets' {
    Add-RulesetRows ('/accounts/{0}' -f $acct) '(account-wide)'
}

Invoke-Section 'Account-level IP access rules' {
    $accessRules = @(Get-CfAll ('/accounts/{0}/firewall/access_rules/rules?per_page=100' -f $acct))
    foreach ($a in $accessRules) {
        $accessRuleRows.Add([pscustomobject]@{
            Scope = '(account-wide)'; Mode = $a.mode; TargetType = $a.configuration.target; TargetValue = $a.configuration.value
            Notes = $a.notes; AppliesTo = $a.scope.type; CreatedUtc = (Format-Date $a.created_on); ModifiedUtc = (Format-Date $a.modified_on)
        })
    }
}

Invoke-Section 'Account-level log export jobs' {
    $jobs = @(Get-CfAll ('/accounts/{0}/logpush/jobs' -f $acct))
    foreach ($j in $jobs) {
        $destinationType = ("$($j.destination_conf)" -split ':', 2)[0]
        $logpushRows.Add([pscustomobject]@{
            Scope = '(account-wide)'; Name = $j.name; Dataset = $j.dataset; Enabled = $j.enabled
            DestinationType = $destinationType; LastCompleteUtc = (Format-Date $j.last_complete); LastErrorUtc = (Format-Date $j.last_error)
        })
    }
}

Save-Csv $dnsRows 'cf_dns_records.csv'
Save-Csv $settingRows 'cf_zone_settings.csv'
Save-Csv $ruleRows 'cf_rules.csv'
Save-Csv $accessRuleRows 'cf_ip_access_rules.csv'
Save-Csv $pageRuleRows 'cf_page_rules.csv'
Save-Csv $certRows 'cf_edge_certificates.csv'
Save-Csv $emailRuleRows 'cf_email_routing_rules.csv'
Save-Csv $logpushRows 'cf_log_export_jobs.csv'

Invoke-Section 'Alert notifications' {
    $policies = @(Get-CfAll ('/accounts/{0}/alerting/v3/policies' -f $acct))
    $rows = foreach ($p in $policies) {
        [pscustomobject]@{
            Name = $p.name; AlertType = $p.alert_type; Enabled = $p.enabled; Description = $p.description
            SendsTo = (Join-Values (@($p.mechanisms.PSObject.Properties) | Where-Object { $_ -and @($_.Value).Count -gt 0 } | ForEach-Object { $_.Name }))
            ModifiedUtc = (Format-Date $p.modified)
        }
    }
    Save-Csv $rows 'cf_alert_notifications.csv'
}

# --- 7. Zero Trust (Access, Gateway, WARP devices, Tunnels) -----------------
if ($SkipZeroTrust) {
    Write-Log 'Zero Trust section skipped because -SkipZeroTrust was used.' 'SKIPPED'
}
else {
    $script:ZeroTrustInUse = $false
    Invoke-Section 'Zero Trust organization' {
        $org = Get-CfResult ('/accounts/{0}/access/organizations' -f $acct)
        if ($null -eq $org) { throw 'no Zero Trust organization exists' }
        $rows = foreach ($p in $org.PSObject.Properties) {
            if ($p.Name -match $SecretNamePattern) { continue }
            New-InfoRow 'Zero Trust organization' $p.Name (ConvertTo-CellValue $p.Value)
        }
        Save-Csv $rows 'cf_zt_organization.csv'
        $script:ZeroTrustInUse = $true
    }

    if (-not $script:ZeroTrustInUse) {
        Write-Log 'Zero Trust does not appear to be set up on this account (or the token cannot read it). The rest of the Zero Trust section is skipped.' 'SKIPPED'
    }
    else {
        Invoke-Section 'Zero Trust identity providers' {
            $idps = @(Get-CfAll ('/accounts/{0}/access/identity_providers' -f $acct))
            # Only the name and type are kept. The provider configuration is not collected.
            $rows = foreach ($i in $idps) {
                [pscustomobject]@{ Name = $i.name; Type = $i.type; ScimEnabled = $i.scim_config.enabled; Id = $i.id }
            }
            Save-Csv $rows 'cf_zt_identity_providers.csv'
        }

        Invoke-Section 'Zero Trust Access applications and policies' {
            $apps = @(Get-CfAll ('/accounts/{0}/access/apps' -f $acct))
            $appRows = foreach ($a in $apps) { ConvertTo-FlatRow $a -Exclude @('policies', 'saas_app', 'scim_config', 'landing_page_design', 'footer_links') }
            Save-Csv $appRows 'cf_zt_access_apps.csv'

            $policyRows = New-Object System.Collections.Generic.List[object]
            foreach ($a in $apps) {
                $policies = @($a.policies | Where-Object { $_ })
                if ($policies.Count -eq 0) {
                    try { $policies = @(Get-CfAll ('/accounts/{0}/access/apps/{1}/policies' -f $acct, $a.id)) }
                    catch { Write-Log ('Policies for Access app {0} not read: {1}' -f $a.name, $_.Exception.Message) 'SKIPPED' }
                }
                if ($policies.Count -eq 0) {
                    $policyRows.Add([pscustomobject]@{ Application = $a.name; Policy = '(no policies)'; Decision = ''; Precedence = ''; Include = ''; Require = ''; Exclude = ''; SessionDuration = '' })
                }
                foreach ($p in $policies) {
                    $policyRows.Add([pscustomobject]@{
                        Application = $a.name; Policy = $p.name; Decision = $p.decision; Precedence = $p.precedence
                        Include = (ConvertTo-CompactJson $p.include); Require = (ConvertTo-CompactJson $p.require); Exclude = (ConvertTo-CompactJson $p.exclude)
                        SessionDuration = $p.session_duration
                    })
                }
            }
            Save-Csv $policyRows 'cf_zt_access_policies.csv'
        }

        Invoke-Section 'Zero Trust Access groups' {
            $groups = @(Get-CfAll ('/accounts/{0}/access/groups' -f $acct))
            $rows = foreach ($g in $groups) {
                [pscustomobject]@{
                    Name = $g.name; Include = (ConvertTo-CompactJson $g.include); Require = (ConvertTo-CompactJson $g.require)
                    Exclude = (ConvertTo-CompactJson $g.exclude); ModifiedUtc = (Format-Date $g.updated_at)
                }
            }
            Save-Csv $rows 'cf_zt_access_groups.csv'
        }

        Invoke-Section 'Zero Trust service tokens (names and dates only)' {
            $serviceTokens = @(Get-CfAll ('/accounts/{0}/access/service_tokens' -f $acct))
            $rows = foreach ($t in $serviceTokens) {
                [pscustomobject]@{
                    Name = $t.name; CreatedUtc = (Format-Date $t.created_at); ExpiresUtc = (Format-Date $t.expires_at)
                    LastSeenUtc = (Format-Date $t.last_seen_at); Duration = $t.duration
                }
            }
            Save-Csv $rows 'cf_zt_service_tokens.csv'
        }

        Invoke-Section 'Zero Trust Gateway settings' {
            $config = Get-CfResult ('/accounts/{0}/gateway/configuration' -f $acct)
            $rows = New-Object System.Collections.Generic.List[object]
            if ($config -and $config.settings) {
                foreach ($p in $config.settings.PSObject.Properties) {
                    if ($p.Name -match $SecretNamePattern) { continue }
                    $rows.Add((New-InfoRow 'Gateway setting' $p.Name (ConvertTo-CellValue $p.Value)))
                }
            }
            Save-Csv $rows 'cf_zt_gateway_settings.csv'
        }

        Invoke-Section 'Zero Trust Gateway policies' {
            $rules = @(Get-CfAll ('/accounts/{0}/gateway/rules' -f $acct))
            $rows = foreach ($r in $rules) {
                [pscustomobject]@{
                    Name = $r.name; Enabled = $r.enabled; Action = $r.action; Precedence = $r.precedence
                    Filters = (Join-Values $r.filters); Traffic = $r.traffic; Identity = $r.identity; DevicePosture = $r.device_posture
                    Description = $r.description; RuleSettings = (ConvertTo-CompactJson $r.rule_settings); ModifiedUtc = (Format-Date $r.updated_at)
                }
            }
            Save-Csv $rows 'cf_zt_gateway_policies.csv'
        }

        Invoke-Section 'Zero Trust Gateway DNS locations' {
            $locations = @(Get-CfAll ('/accounts/{0}/gateway/locations' -f $acct))
            $rows = foreach ($l in $locations) { ConvertTo-FlatRow $l }
            Save-Csv $rows 'cf_zt_gateway_locations.csv'
        }

        Invoke-Section 'Zero Trust device posture checks' {
            $posture = @(Get-CfAll ('/accounts/{0}/devices/posture' -f $acct))
            $rows = foreach ($p in $posture) {
                [pscustomobject]@{
                    Name = $p.name; Type = $p.type; Description = $p.description; Schedule = $p.schedule
                    Match = (ConvertTo-CompactJson $p.match); Input = (ConvertTo-CompactJson $p.input)
                }
            }
            Save-Csv $rows 'cf_zt_device_posture.csv'
        }

        Invoke-Section 'Zero Trust device (WARP) profiles' {
            $profiles = New-Object System.Collections.Generic.List[object]
            try { $default = Get-CfResult ('/accounts/{0}/devices/policy' -f $acct); if ($default) { $profiles.Add($default) } }
            catch { Write-Log ('Default device profile not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
            try { foreach ($p in @(Get-CfAll ('/accounts/{0}/devices/policies' -f $acct))) { $profiles.Add($p) } }
            catch { Write-Log ('Custom device profiles not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
            $rows = foreach ($p in $profiles) { ConvertTo-FlatRow $p }
            Save-Csv $rows 'cf_zt_device_profiles.csv'
        }

        Invoke-Section 'Zero Trust enrolled devices' {
            $devices = @(Get-CfAll ('/accounts/{0}/devices/physical-devices?per_page=100' -f $acct) -MaxItems 5000)
            $rows = foreach ($d in $devices) { ConvertTo-FlatRow $d }
            Save-Csv $rows 'cf_zt_devices.csv'
        }

        Invoke-Section 'Cloudflare Tunnels and the services they publish' {
            # Tunnel run tokens are NEVER requested. Only names, status and published hostnames are read.
            $tunnels = @(Get-CfAll ('/accounts/{0}/cfd_tunnel?is_deleted=false&per_page=100' -f $acct))
            $rows = New-Object System.Collections.Generic.List[object]
            foreach ($t in $tunnels) {
                $ingress = @()
                $source = $t.config_src
                try {
                    $cfg = Get-CfResult ('/accounts/{0}/cfd_tunnel/{1}/configurations' -f $acct, $t.id)
                    if ($cfg -and $cfg.config) { $ingress = @($cfg.config.ingress | Where-Object { $_ }) }
                }
                catch { Write-Log ('Configuration for tunnel {0} not read (locally managed tunnels keep it on the server): {1}' -f $t.name, $_.Exception.Message) 'SKIPPED' }
                if ($ingress.Count -eq 0) {
                    $rows.Add([pscustomobject]@{
                        Tunnel = $t.name; Status = $t.status; ConfigSource = $source; CreatedUtc = (Format-Date $t.created_at)
                        LastActiveUtc = (Format-Date $t.conns_active_at); PublicHostname = '(none read)'; Path = ''; InternalService = ''; OriginSettings = ''
                    })
                }
                foreach ($i in $ingress) {
                    $rows.Add([pscustomobject]@{
                        Tunnel = $t.name; Status = $t.status; ConfigSource = $source; CreatedUtc = (Format-Date $t.created_at)
                        LastActiveUtc = (Format-Date $t.conns_active_at); PublicHostname = $i.hostname; Path = $i.path
                        InternalService = $i.service; OriginSettings = (ConvertTo-CompactJson $i.originRequest)
                    })
                }
            }
            Save-Csv $rows 'cf_tunnels.csv'
        }
    }
}

# --- 8. Audit log -----------------------------------------------------------
if (-not $IncludeAuditLog) {
    Write-Log 'Audit log not collected. It is off unless -IncludeAuditLog is used.'
}
else {
    Invoke-Section 'Audit log' {
        $before = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $since = (Get-Date).ToUniversalTime().AddDays(-1 * $AuditDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $path = '/accounts/{0}/logs/audit?since={1}&before={2}&limit=1000' -f $acct, [uri]::EscapeDataString($since), [uri]::EscapeDataString($before)
        $entries = @(Get-CfAll $path -MaxItems 10000)
        $rows = foreach ($e in $entries) {
            [pscustomobject]@{
                TimeUtc           = (Format-Date $e.action.time)
                ActorEmail        = $e.actor.email
                ActorType         = $e.actor.type
                ActorIp           = $e.actor.ip_address
                ApiTokenName      = $e.actor.token_name
                ActionType        = $e.action.type
                ActionResult      = $e.action.result
                ActionDescription = $e.action.description
                Product           = $e.resource.product
                ResourceType      = $e.resource.type
                ResourceScope     = $e.resource.scope
                Zone              = $e.zone.name
                Method            = $e.raw.method
                Uri               = $e.raw.uri
            }
        }
        Save-Csv $rows 'cf_audit_log.csv'
        if ($entries.Count -ge 10000) { Write-Log 'Audit log was capped at 10000 rows.' }
    }
}

# ---------------------------------------------------------------------------
# Finish. Forget the API token.
# ---------------------------------------------------------------------------
$script:ApiToken = $null
Write-Log 'Finished. The API token has been discarded. Nothing has been sent anywhere.'
Complete-Results
Write-Host 'Remember to delete the API token in the Cloudflare dashboard now that the run is complete.' -ForegroundColor Yellow
