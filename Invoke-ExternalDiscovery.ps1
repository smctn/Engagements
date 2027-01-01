<#
.SYNOPSIS
    Outside check of a client's domain for a cybersecurity assessment. Passive: no port scanning.

.DESCRIPTION
    WHAT THIS SCRIPT DOES
      - Looks up the public DNS records of each domain you name: mail routing,
        SPF, DKIM, DMARC, MTA-STS, TLS reporting, DNSSEC, CAA, name servers.
      - Looks up a short, fixed list of common host names (remote, vpn, owa,
        autodiscover and so on) in public DNS to see which exist.
      - Visits the domain's own website once, the way a browser does, and
        records the certificate and the security headers.
      - Lists outside services the domain has been registered with, read from
        its public verification records (for example Microsoft 365, OpenAI).
      - Writes the results as CSV files into ONE new folder and packs them
        into ONE ZIP with a contents page.

    WHAT THIS SCRIPT NEVER DOES
      - No port scanning, no sign-in attempts, no vulnerability tests and no
        guessing of names beyond the fixed list. Leave those to nmap, after the
        client has agreed to it.
      - It does not connect to the mail servers or to any host other than the
        website (the bare domain and www), wherever that website redirects to
        (up to five redirects, as a browser would follow), and the mta-sts
        policy host.
      - It changes nothing, installs nothing and needs no credentials.

    WHAT LEAVES THIS COMPUTER
      - DNS questions about the domain go to a public DNS service over HTTPS
        (dns.google unless you choose another with -DohUrl), or to the DNS
        server you name with -Resolver.
      - Web requests go to the domain's website and, if one is published, its
        mta-sts policy host. Use -SkipWeb to send none.
      - Nothing else. Results stay in the output folder.

    DATA SOURCES TOUCHED
      1. Public DNS       (Invoke-RestMethod to a DNS-over-HTTPS service, or Resolve-DnsName with -Resolver)
      2. The website      (System.Net.Sockets.TcpClient and SslStream for the certificate; System.Net.WebRequest for the headers)
      3. MTA-STS policy   (Invoke-WebRequest to https://mta-sts.<domain>/.well-known/mta-sts.txt)

    HOW TO RUN
      From your own computer. It needs no access to the client's network.

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-ExternalDiscovery.ps1 -Domains example.com

      Several domains, and DKIM selector names you already know (from a message
      header). Separate them with commas and no spaces:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-ExternalDiscovery.ps1 -Domains example.com,example.org -DkimSelectors s1,mailo

      On Kali or any Linux with PowerShell 7 (sudo apt install powershell):

        pwsh ./Invoke-ExternalDiscovery.ps1 -Domains example.com

      If DNS over HTTPS is blocked where you are (Windows only, no CAA check):

        .\Invoke-ExternalDiscovery.ps1 -Domains example.com -Resolver 1.1.1.1

.PARAMETER Domains
    One or more domain names, such as example.com, separated by commas with no spaces.
    Use the part after the @ of the client's email addresses.

.PARAMETER DkimSelectors
    Extra DKIM selector names to try, separated by commas with no spaces.
    DKIM selectors cannot be listed from outside, so the script tries common ones as well.

.PARAMETER DohUrl
    The DNS-over-HTTPS service to ask, in the JSON style. Default https://dns.google/resolve. Cloudflare: https://cloudflare-dns.com/dns-query

.PARAMETER Resolver
    Ask this DNS server with Resolve-DnsName instead of DNS over HTTPS. Windows only.

.PARAMETER SkipWeb
    Do not contact the website or the mta-sts policy host. DNS lookups only.

.PARAMETER SkipHosts
    Do not look up the list of common host names.

.PARAMETER OutputPath
    Folder to write results to. Defaults to a new timestamped folder next to this script.

.PARAMETER TimeoutSeconds
    How long to wait for each DNS answer or web connection. Default 15.

.NOTES
    Version: 1.1.0
    Requires: Windows PowerShell 5.1 or PowerShell 7 (Windows or Linux). No modules to install.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Domains,
    [string[]]$DkimSelectors = @(),
    [string]$DohUrl = 'https://dns.google/resolve',
    [string]$Resolver = '',
    [switch]$SkipWeb,
    [switch]$SkipHosts,
    [string]$OutputPath = '',
    [int]$TimeoutSeconds = 15
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.1.0'
$UserAgent = 'Mozilla/5.0 (compatible; External-Discovery/1.0)'

# Tidy the domain names: no scheme, no path, no leading @ or www.
$DomainList = New-Object System.Collections.Generic.List[string]
foreach ($d in $Domains) {
    foreach ($part in ("$d" -split '[,;\s]+')) {
        $name = $part.Trim().ToLowerInvariant() -replace '^[a-z]+://', '' -replace '/.*$', '' -replace '^.*@', '' -replace '^www\.', ''
        $name = $name.TrimEnd('.')
        if (-not $name) { continue }
        if ($name -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$') { throw ('Not a domain name: {0}' -f $part) }
        if (-not $DomainList.Contains($name)) { $DomainList.Add($name) }
    }
}
if ($DomainList.Count -eq 0) { throw 'No domain names given.' }
$GivenSelectors = @($DkimSelectors | ForEach-Object { "$_" -split '[,;\s]+' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })

# ---------------------------------------------------------------------------
# Output folder and logging helpers
# ---------------------------------------------------------------------------
if (-not $OutputPath) {
    $baseFolder = $PSScriptRoot
    if (-not $baseFolder) { $baseFolder = (Get-Location).Path }
    $folderName = 'External-Discovery_{0}_{1}' -f $DomainList[0], (Get-Date -Format 'yyyyMMdd_HHmmss')
    $OutputPath = Join-Path $baseFolder $folderName
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$LogFile = Join-Path $OutputPath 'run_log.txt'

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
$ResultTitle = 'Outside check results'

# What each file holds and why it matters. Printed on the contents page.
$FileNotes = [ordered]@{
    'ext_mail.csv'     = 'Mail routing and anti-spoofing records (SPF, DMARC, MTA-STS).'
    'ext_dkim.csv'     = 'DKIM mail-signing records found.'
    'ext_dns.csv'      = 'Public DNS records.'
    'ext_services.csv' = 'Outside services the domain is registered with.'
    'ext_hosts.csv'    = 'Common host names that exist in public DNS.'
    'ext_web.csv'      = 'Website certificate and security headers.'
}
$NotCollected = @(
    'Only public information. No sign-in, port scan or vulnerability test was done.'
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
    $page.Add('The script changed nothing.')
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
        Write-Host ('The results are in this folder: {0}' -f $folder)
    }
    else {
        Write-Host 'Done. Everything is in this one file:' -ForegroundColor Green
        Write-Host ('  {0}' -f $zipPath)
        Write-Host ('To look through it first, open {0}. It says what each file is. The folder next to the ZIP holds the same files.' -f $pageName)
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

function Get-InnerMessage {
    # The most specific message of an error.
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return "$($e.Message)".Trim()
}

Write-Log ('External discovery script version {0} started for: {1}' -f $ScriptVersion, ($DomainList -join ', '))
Write-Log ('Output folder: {0}' -f $OutputPath)
if ($Resolver) { Write-Log ('DNS questions go to the DNS server {0}' -f $Resolver) }
else { Write-Log ('DNS questions go to {0}' -f $DohUrl) }

# Older Windows PowerShell does not offer TLS 1.2 by default.
try {
    $protocolNames = [enum]::GetNames([System.Net.SecurityProtocolType])
    $wanted = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    if ($protocolNames -contains 'Tls13') { $wanted = $wanted -bor [System.Net.SecurityProtocolType]::Tls13 }
    [System.Net.ServicePointManager]::SecurityProtocol = $wanted
}
catch { }

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
$DnsTypeNumbers = @{ A = 1; NS = 2; CNAME = 5; SOA = 6; MX = 15; TXT = 16; AAAA = 28; DS = 43; CAA = 257 }
$DnsTypeNames = @{}
foreach ($k in $DnsTypeNumbers.Keys) { $DnsTypeNames["$($DnsTypeNumbers[$k])"] = $k }
$script:DnsQueryCount = 0
$script:DnsFailures = 0
$script:LastDnsStatus = ''

function ConvertFrom-TxtData {
    # Some DNS services return TXT text in quoted pieces. Join the pieces.
    param([string]$Data)
    if ($Data -match '^\s*"') {
        $parts = @([regex]::Matches($Data, '"((?:[^"\\]|\\.)*)"') | ForEach-Object { $_.Groups[1].Value })
        return (($parts -join '') -replace '\\"', '"' -replace '\\\\', '\')
    }
    return $Data
}

function Resolve-Dns {
    # Asks one DNS question. Returns the answers as objects with Name, Type, Data and Ttl.
    # $script:LastDnsStatus is OK, NXDOMAIN (the name does not exist), NOTCHECKED or ERROR.
    param([string]$Name, [string]$Type)
    $script:DnsQueryCount++
    $script:LastDnsStatus = 'OK'
    $records = New-Object System.Collections.Generic.List[object]

    if ($Resolver) {
        # Resolve-DnsName has no CAA record type.
        if ($Type -eq 'CAA') { $script:LastDnsStatus = 'NOTCHECKED'; return @() }
        $answers = @()
        try { $answers = @(Resolve-DnsName -Name $Name -Type $Type -Server $Resolver -DnsOnly -ErrorAction Stop) }
        catch {
            $code = 0
            try { $code = [int]$_.Exception.NativeErrorCode } catch { }
            if ($code -eq 9003) { $script:LastDnsStatus = 'NXDOMAIN' }
            elseif ($code -ne 9501) {
                $script:LastDnsStatus = 'ERROR'
                $script:DnsFailures++
                Write-Log ('DNS question {0} {1} failed: {2}' -f $Type, $Name, $_.Exception.Message) 'SKIPPED'
            }
            return @()
        }
        foreach ($a in $answers) {
            if ("$($a.Section)" -ne 'Answer') { continue }
            $typeName = "$($a.Type)"
            $data = ''
            if ($typeName -eq 'A' -or $typeName -eq 'AAAA') { $data = "$($a.IPAddress)" }
            elseif ($typeName -eq 'MX') { $data = '{0} {1}' -f $a.Preference, $a.NameExchange }
            elseif ($typeName -eq 'TXT') { $data = (@($a.Strings) -join '') }
            elseif ($typeName -eq 'NS' -or $typeName -eq 'CNAME') { $data = "$($a.NameHost)" }
            elseif ($typeName -eq 'DS') { $data = 'DS record present' }
            $records.Add([pscustomobject]@{ Name = "$($a.Name)".TrimEnd('.').ToLowerInvariant(); Type = $typeName; Data = $data; Ttl = $a.TTL })
        }
        return $records.ToArray()
    }

    $uri = '{0}?name={1}&type={2}' -f $DohUrl, [uri]::EscapeDataString($Name), $Type
    $response = $null
    for ($try = 1; $try -le 2 -and $null -eq $response; $try++) {
        try {
            $response = Invoke-RestMethod -Uri $uri -Headers @{ Accept = 'application/dns-json' } -TimeoutSec $TimeoutSeconds -UseBasicParsing -ErrorAction Stop
        }
        catch {
            if ($try -eq 2) {
                $script:LastDnsStatus = 'ERROR'
                $script:DnsFailures++
                Write-Log ('DNS question {0} {1} failed: {2}' -f $Type, $Name, (Get-InnerMessage $_)) 'SKIPPED'
                return @()
            }
            Start-Sleep -Milliseconds 700
        }
    }
    if ($response -is [string]) { $response = $response | ConvertFrom-Json }
    if ("$($response.Status)" -eq '3') { $script:LastDnsStatus = 'NXDOMAIN' }
    elseif ("$($response.Status)" -ne '0') {
        $script:LastDnsStatus = 'ERROR'
        Write-Log ('DNS question {0} {1} was answered with error code {2}' -f $Type, $Name, $response.Status) 'SKIPPED'
    }
    foreach ($a in @($response.Answer)) {
        if ($null -eq $a) { continue }
        $typeName = "$($a.type)"
        if ($DnsTypeNames.ContainsKey($typeName)) { $typeName = $DnsTypeNames[$typeName] }
        $data = "$($a.data)"
        if ($typeName -eq 'TXT') { $data = ConvertFrom-TxtData $data }
        $records.Add([pscustomobject]@{ Name = "$($a.name)".TrimEnd('.').ToLowerInvariant(); Type = $typeName; Data = $data; Ttl = $a.TTL })
    }
    return $records.ToArray()
}

function Get-DnsData {
    # The answers of one type, as plain text values.
    param([string]$Name, [string]$Type)
    @(Resolve-Dns $Name $Type | Where-Object { $_.Type -eq $Type } | ForEach-Object { $_.Data })
}

function Test-PrivateAddress {
    # True for addresses that only work inside a private network.
    param([string]$Address)
    return [bool]($Address -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)')
}

# Stop early, with a clear message, if DNS cannot be asked at all.
$null = Resolve-Dns 'example.com' 'A'
if ($script:LastDnsStatus -eq 'ERROR') {
    if ($Resolver) { throw ('The DNS server {0} did not answer. Try another with -Resolver, or leave -Resolver out.' -f $Resolver) }
    throw ('{0} could not be reached. Try -DohUrl https://cloudflare-dns.com/dns-query, or on Windows -Resolver 1.1.1.1' -f $DohUrl)
}

# ---------------------------------------------------------------------------
# Mail checks
# ---------------------------------------------------------------------------
$MailProviders = @(
    @{ Match = 'mail\.protection\.outlook\.com|\.mx\.microsoft$'; Name = 'Microsoft 365' },
    @{ Match = 'aspmx.*\.google(mail)?\.com$|\.google\.com$|\.googlemail\.com$'; Name = 'Google Workspace' },
    @{ Match = 'pphosted\.com$|ppe-hosted\.com$'; Name = 'Proofpoint' },
    @{ Match = 'mimecast'; Name = 'Mimecast' },
    @{ Match = 'barracudanetworks\.com$'; Name = 'Barracuda' },
    @{ Match = 'messagelabs\.com$'; Name = 'Symantec Email Security' },
    @{ Match = 'iphmx\.com$'; Name = 'Cisco Secure Email' },
    @{ Match = 'trendmicro'; Name = 'Trend Micro Email Security' },
    @{ Match = 'sophos\.com$'; Name = 'Sophos Email' },
    @{ Match = 'mailcontrol\.com$'; Name = 'Forcepoint' },
    @{ Match = 'hornetsecurity\.com$'; Name = 'Hornetsecurity' },
    @{ Match = 'spamtitan|titanhq\.com$'; Name = 'SpamTitan' },
    @{ Match = 'antispamcloud\.com$|spamexperts'; Name = 'SpamExperts' },
    @{ Match = 'mailprotector\.net$'; Name = 'Mailprotector' },
    @{ Match = 'appriver\.com$|arsmtp\.com$'; Name = 'AppRiver' },
    @{ Match = 'mailanyone\.net$|electric\.net$'; Name = 'VIPRE Email Security' },
    @{ Match = 'secureserver\.net$'; Name = 'GoDaddy' },
    @{ Match = 'emailsrvr\.com$'; Name = 'Rackspace Email' },
    @{ Match = 'zoho\.(com|eu)$'; Name = 'Zoho Mail' },
    @{ Match = 'protonmail\.ch$'; Name = 'Proton Mail' },
    @{ Match = 'messagingengine\.com$'; Name = 'Fastmail' },
    @{ Match = 'icloud\.com$'; Name = 'iCloud Mail' },
    @{ Match = 'yahoodns\.net$'; Name = 'Yahoo' },
    @{ Match = 'privateemail\.com$|registrar-servers\.com$'; Name = 'Namecheap' },
    @{ Match = 'mx\.cloudflare\.net$'; Name = 'Cloudflare Email Routing' },
    @{ Match = 'amazonaws\.com$'; Name = 'Amazon (SES or WorkMail)' },
    @{ Match = 'serverdata\.net$|intermedia\.net$'; Name = 'Intermedia' },
    @{ Match = 'mailgun\.org$'; Name = 'Mailgun' }
)

$SpfSenders = @(
    @{ Match = 'spf\.protection\.outlook\.com$'; Name = 'Microsoft 365' },
    @{ Match = '_spf\.google\.com$'; Name = 'Google Workspace' },
    @{ Match = 'servers\.mcsv\.net$'; Name = 'Mailchimp' },
    @{ Match = 'mandrillapp\.com$'; Name = 'Mailchimp Transactional' },
    @{ Match = 'sendgrid\.net$'; Name = 'SendGrid' },
    @{ Match = 'mailgun\.org$'; Name = 'Mailgun' },
    @{ Match = 'amazonses\.com$'; Name = 'Amazon SES' },
    @{ Match = 'salesforce\.com$'; Name = 'Salesforce' },
    @{ Match = 'zendesk\.com$'; Name = 'Zendesk' },
    @{ Match = 'hubspot'; Name = 'HubSpot' },
    @{ Match = 'mktomail\.com$'; Name = 'Marketo' },
    @{ Match = 'constantcontact\.com$'; Name = 'Constant Contact' },
    @{ Match = 'pphosted\.com$|ppe-hosted\.com$'; Name = 'Proofpoint' },
    @{ Match = 'mimecast'; Name = 'Mimecast' },
    @{ Match = 'mailjet\.com$'; Name = 'Mailjet' },
    @{ Match = 'sendinblue\.com$|brevo\.com$'; Name = 'Brevo' },
    @{ Match = 'freshdesk\.com$|freshemail\.io$'; Name = 'Freshdesk' },
    @{ Match = 'messagingengine\.com$'; Name = 'Fastmail' },
    @{ Match = 'zoho\.(com|eu)$'; Name = 'Zoho' },
    @{ Match = 'secureserver\.net$'; Name = 'GoDaddy' },
    @{ Match = 'emailsrvr\.com$'; Name = 'Rackspace Email' },
    @{ Match = 'barracudanetworks\.com$'; Name = 'Barracuda' },
    @{ Match = 'atlassian\.net$'; Name = 'Atlassian' },
    @{ Match = 'smtp2go\.com$'; Name = 'SMTP2GO' },
    @{ Match = 'mtasv\.net$'; Name = 'Postmark' },
    @{ Match = 'sparkpostmail\.com$'; Name = 'SparkPost' },
    @{ Match = 'elasticemail\.com$'; Name = 'Elastic Email' },
    @{ Match = 'shopify\.com$'; Name = 'Shopify' },
    @{ Match = 'exclaimer\.net$'; Name = 'Exclaimer' },
    @{ Match = 'createsend\.com$'; Name = 'Campaign Monitor' },
    @{ Match = 'klaviyo'; Name = 'Klaviyo' },
    @{ Match = 'docusign\.net$'; Name = 'DocuSign' },
    @{ Match = 'knowbe4\.com$'; Name = 'KnowBe4' },
    @{ Match = 'autotask\.net$'; Name = 'Datto Autotask' },
    @{ Match = 'connectwise\.com$'; Name = 'ConnectWise' },
    @{ Match = 'helpscoutemail\.com$'; Name = 'Help Scout' }
)

# Public records a company adds to prove to a service that it owns the domain.
$VerificationRecords = @(
    @{ Match = '^MS=|^v=verifydomain MS='; Name = 'Microsoft 365' },
    @{ Match = '^google-site-verification='; Name = 'Google (Search Console or Workspace)' },
    @{ Match = '^apple-domain-verification='; Name = 'Apple Business' },
    @{ Match = '^facebook-domain-verification='; Name = 'Meta Business' },
    @{ Match = '^atlassian-domain-verification='; Name = 'Atlassian' },
    @{ Match = '^status-page-domain-verification='; Name = 'Atlassian Statuspage' },
    @{ Match = '^docusign='; Name = 'DocuSign' },
    @{ Match = '^adobe-idp-site-verification='; Name = 'Adobe' },
    @{ Match = '^adobe-sign-verification='; Name = 'Adobe Acrobat Sign' },
    @{ Match = '^ZOOM_verify_'; Name = 'Zoom' },
    @{ Match = '^openai-domain-verification='; Name = 'OpenAI (ChatGPT)' },
    @{ Match = '^anthropic-domain-verification'; Name = 'Anthropic (Claude)' },
    @{ Match = '^cursor-domain-verification'; Name = 'Cursor' },
    @{ Match = '^knowbe4-site-verification='; Name = 'KnowBe4' },
    @{ Match = '^stripe-verification='; Name = 'Stripe' },
    @{ Match = '^dropbox-domain-verification='; Name = 'Dropbox' },
    @{ Match = '^box-domain-verification='; Name = 'Box' },
    @{ Match = '^slack-domain-verification='; Name = 'Slack' },
    @{ Match = '^cisco-ci-domain-verification=|^webexdomainverification\.'; Name = 'Cisco Webex' },
    @{ Match = '^duo_sso_verification='; Name = 'Cisco Duo' },
    @{ Match = '^onetrust-domain-verification='; Name = 'OneTrust' },
    @{ Match = '^hubspot-(developer|domain)-verification='; Name = 'HubSpot' },
    @{ Match = '^amazonses:'; Name = 'Amazon SES' },
    @{ Match = '^have-i-been-pwned-verification='; Name = 'Have I Been Pwned' },
    @{ Match = '^1password-site-verification='; Name = '1Password' },
    @{ Match = '^lastpass-verification-code='; Name = 'LastPass' },
    @{ Match = '^bw='; Name = 'Bitwarden' },
    @{ Match = '^notion-domain-verification='; Name = 'Notion' },
    @{ Match = '^miro-verification='; Name = 'Miro' },
    @{ Match = '^canva-site-verification='; Name = 'Canva' },
    @{ Match = '^airtable-verification='; Name = 'Airtable' },
    @{ Match = '^smartsheet-site-validation='; Name = 'Smartsheet' },
    @{ Match = '^wrike-verification='; Name = 'Wrike' },
    @{ Match = '^zapier-domain-verification-challenge='; Name = 'Zapier' },
    @{ Match = '^loom-(site-)?verification='; Name = 'Loom' },
    @{ Match = '^calendly-site-verification='; Name = 'Calendly' },
    @{ Match = '^citrix-verification-code='; Name = 'Citrix' },
    @{ Match = '^logmein-(verification-code|domain-confirmation)'; Name = 'LogMeIn or GoTo' },
    @{ Match = '^teamviewer-sso-verification='; Name = 'TeamViewer' },
    @{ Match = '^jamf-site-verification='; Name = 'Jamf' },
    @{ Match = '^sophos-domain-verification='; Name = 'Sophos' },
    @{ Match = '^twilio-domain-verification='; Name = 'Twilio' },
    @{ Match = '^docker-verification='; Name = 'Docker' },
    @{ Match = '^postman-domain-verification='; Name = 'Postman' },
    @{ Match = '^mongodb-site-verification='; Name = 'MongoDB Atlas' },
    @{ Match = '^workplace-domain-verification='; Name = 'Meta Workplace' },
    @{ Match = '^protonmail-verification='; Name = 'Proton Mail' },
    @{ Match = '^zoho-verification='; Name = 'Zoho' },
    @{ Match = '^(brevo|sendinblue)-code:'; Name = 'Brevo' },
    @{ Match = '^SFMC-'; Name = 'Salesforce Marketing Cloud' },
    @{ Match = '^intacct-esk='; Name = 'Sage Intacct' },
    @{ Match = '^globalsign-domain-verification='; Name = 'GlobalSign' },
    @{ Match = '^TAILSCALE-'; Name = 'Tailscale' },
    @{ Match = '^shopify-verification-code='; Name = 'Shopify' },
    @{ Match = '^krisp-domain-verification='; Name = 'Krisp (AI meeting notes)' },
    @{ Match = '^00D[A-Za-z0-9]{12,15}='; Name = 'Salesforce' }
)

$CommonDkimSelectors = 'selector1', 'selector2', 'google', 'default', 'k1', 'k2', 'k3', 's1', 's2', 'mail', 'dkim', 'smtp', 'email',
    'mandrill', 'mxvault', 'pm', 'protonmail', 'protonmail2', 'protonmail3', 'zoho', 'zmail', 'fm1', 'fm2', 'fm3', 'key1', 'key2', 'sig1',
    'cm', 'hs1', 'hs2', 'mg', 'krs', 'mte1', 'mte2', 'dk', 'selector', 'sm', 'scph0123', 'turbo-smtp', 'sendgrid', 'smtpapi', 'mailjet',
    'pp1', 'proofpoint', 'mimecast', 'everlytickey1', 'everlytickey2', 'ctct1', 'ctct2', 'qb1', '20230601', '20210112', '20161025', 'm1', 'mx', 'x'

function Get-SpfLookups {
    # Counts the DNS lookups an SPF record causes, following include and redirect.
    # Mail servers stop reading the record after 10.
    param([string]$Record, [hashtable]$State, [int]$Depth)
    if ($Depth -gt 10) { return }
    $terms = @($Record -split '\s+' | Where-Object { $_ } | Select-Object -Skip 1)
    foreach ($term in $terms) {
        $t = $term.ToLowerInvariant()
        if ($t -match '^[+\-~?]') { $t = $t.Substring(1) }
        $target = ''
        if ($t -match '^include:(.+)$') {
            $target = $Matches[1].TrimEnd('.')
            if ($Depth -eq 0) { $State.Includes.Add($target) }
        }
        elseif ($t -match '^redirect=(.+)$') {
            $target = $Matches[1].TrimEnd('.')
            if ($Depth -eq 0) { $State.Redirect = $target }
        }
        elseif ($t -match '^(a|mx|exists)([:/].*)?$') { $State.Lookups++; continue }
        elseif ($t -match '^ptr([:/].*)?$') { $State.Lookups++; $State.UsesPtr = $true; continue }
        else { continue }
        $State.Lookups++
        if ($target -match '%' -or $State.Visited.ContainsKey($target)) { continue }
        $State.Visited[$target] = $true
        $inner = @(Get-DnsData $target 'TXT' | Where-Object { $_ -match '^\s*v=spf1(\s|$)' })
        if ($inner.Count -eq 0) { $State.Broken.Add($target); continue }
        if ($Depth -eq 0 -and $State.Redirect -eq $target) { $State.RedirectRecord = $inner[0] }
        Get-SpfLookups -Record $inner[0] -State $State -Depth ($Depth + 1)
    }
}

function Get-SpfAll {
    # What the record says about senders it does not list.
    param([string]$Record)
    $all = @($Record -split '\s+' | Where-Object { $_ -match '^[+\-~?]?all$' } | Select-Object -Last 1)
    if ($all.Count -eq 0) { return '' }
    $names = @{ '-' = '-all (reject others)'; '~' = '~all (mark others as suspicious)'; '?' = '?all (no opinion on others)'; '+' = '+all (allows anyone)' }
    $q = $all[0].Substring(0, 1)
    if ($names.ContainsKey($q)) { return $names[$q] }
    return '+all (allows anyone)'
}

function ConvertFrom-TagList {
    # Turns "v=DMARC1; p=none; rua=mailto:x" into a lookup table.
    param([string]$Text)
    $tags = @{}
    foreach ($piece in ($Text -split ';')) {
        $pair = $piece.Trim()
        $i = $pair.IndexOf('=')
        if ($i -gt 0) { $tags[$pair.Substring(0, $i).Trim().ToLowerInvariant()] = $pair.Substring($i + 1).Trim() }
    }
    return $tags
}

# ---------------------------------------------------------------------------
# Web checks
# ---------------------------------------------------------------------------
$script:TlsPolicyErrors = ''

function Get-TlsInfo {
    # Opens one TLS connection and reads the certificate the server presents.
    param([string]$HostName, [int]$Port = 443)
    $info = [ordered]@{ Reachable = 'False'; Protocol = ''; Subject = ''; Issuer = ''; Names = ''; NotBefore = ''; NotAfter = ''; DaysLeft = ''; MatchesName = ''; Trusted = ''; Problems = ''; Error = '' }
    $sslType = [System.Security.Authentication.SslProtocols]
    $attempts = New-Object System.Collections.Generic.List[object]
    if ([enum]::GetNames($sslType) -contains 'Tls13') { $attempts.Add([System.Security.Authentication.SslProtocols]([int]$sslType::Tls12 -bor [int]$sslType::Tls13)) }
    $attempts.Add($sslType::Tls12)
    foreach ($protocols in $attempts) {
        $client = $null
        $ssl = $null
        $done = $false
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $pending = $client.BeginConnect($HostName, $Port, $null, $null)
            if (-not $pending.AsyncWaitHandle.WaitOne($TimeoutSeconds * 1000)) { throw 'The connection timed out.' }
            $client.EndConnect($pending)
            $info.Reachable = 'True'
            $script:TlsPolicyErrors = ''
            # The certificate is accepted here whatever its state, so that a bad one can still be read and reported.
            $callback = [System.Net.Security.RemoteCertificateValidationCallback] { param($source, $certificate, $chain, $policyErrors) $script:TlsPolicyErrors = "$policyErrors"; $true }
            $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $callback)
            $ssl.ReadTimeout = $TimeoutSeconds * 1000
            $ssl.WriteTimeout = $TimeoutSeconds * 1000
            $ssl.AuthenticateAsClient($HostName, $null, $protocols, $false)
            $info.Protocol = "$($ssl.SslProtocol)"
            $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $ssl.RemoteCertificate
            $info.Subject = $certificate.Subject
            $info.Issuer = $certificate.Issuer
            $info.NotBefore = $certificate.NotBefore.ToUniversalTime().ToString('yyyy-MM-dd')
            $info.NotAfter = $certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd')
            $info.DaysLeft = [int]($certificate.NotAfter - (Get-Date)).TotalDays
            $san = @($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
            if ($san.Count -gt 0) { $info.Names = ("$($san[0].Format($false))" -replace 'DNS Name=', '' -replace 'DNS:', '').Trim() }
            $info.MatchesName = [string]($script:TlsPolicyErrors -notmatch 'RemoteCertificateNameMismatch')
            $info.Trusted = [string]($script:TlsPolicyErrors -notmatch 'RemoteCertificateChainErrors|RemoteCertificateNotAvailable')
            if ($script:TlsPolicyErrors -and $script:TlsPolicyErrors -ne 'None') { $info.Problems = $script:TlsPolicyErrors }
            $info.Error = ''
            $done = $true
        }
        catch { $info.Error = Get-InnerMessage $_ }
        finally {
            if ($ssl) { $ssl.Dispose() }
            if ($client) { $client.Close() }
        }
        if ($done -or $info.Reachable -eq 'False') { break }
    }
    return [pscustomobject]$info
}

function Invoke-WebCheck {
    # One request without following redirects. Returns the status and the response headers.
    param([string]$Url)
    $result = [pscustomobject]@{ Status = ''; Headers = @{}; Location = ''; Error = '' }
    $response = $null
    try {
        $request = [System.Net.WebRequest]::Create($Url)
        $request.Method = 'GET'
        $request.AllowAutoRedirect = $false
        $request.Timeout = $TimeoutSeconds * 1000
        $request.UserAgent = $UserAgent
        $response = $request.GetResponse()
    }
    catch {
        # A 403 or 404 arrives as an error that still carries the response.
        $e = $_.Exception
        while ($e -and -not ($e -is [System.Net.WebException])) { $e = $e.InnerException }
        if ($e -and $e.Response) { $response = $e.Response }
        else { $result.Error = Get-InnerMessage $_; return $result }
    }
    try {
        $result.Status = [int]$response.StatusCode
        foreach ($key in $response.Headers.AllKeys) { $result.Headers[$key.ToLowerInvariant()] = "$($response.Headers[$key])" }
        if ($result.Headers.ContainsKey('location')) { $result.Location = $result.Headers['location'] }
    }
    finally { $response.Close() }
    return $result
}

function Get-Header {
    param($Headers, [string]$Name)
    if ($Headers -and $Headers.ContainsKey($Name)) { return $Headers[$Name] }
    return ''
}

# ---------------------------------------------------------------------------
# Collect, one domain at a time
# ---------------------------------------------------------------------------
$mailRows = New-Object System.Collections.Generic.List[object]
$dkimRows = New-Object System.Collections.Generic.List[object]
$dnsRows = New-Object System.Collections.Generic.List[object]
$serviceRows = New-Object System.Collections.Generic.List[object]
$hostRows = New-Object System.Collections.Generic.List[object]
$webRows = New-Object System.Collections.Generic.List[object]

foreach ($Domain in $DomainList) {
    Write-Log ('---- {0} ----' -f $Domain)
    # These three are filled in by the sections below.
    $script:ApexTxt = @()
    $script:ApexAddresses = @()
    $script:WwwAddresses = @()
    $script:DomainMissing = $false

    # --- 1. DNS records of the domain itself --------------------------------
    Invoke-Section ('DNS records of {0}' -f $Domain) 'DNS questions: NS, A, AAAA, MX, TXT, CAA' {
        foreach ($type in 'NS', 'A', 'AAAA', 'MX', 'TXT', 'CAA') {
            foreach ($r in @(Resolve-Dns $Domain $type)) {
                $value = "$($r.Data)"
                if (@('NS', 'MX', 'CNAME') -contains $r.Type -and $value -ne '0 .') { $value = $value.TrimEnd('.') }
                $dnsRows.Add([pscustomobject][ordered]@{ Domain = $Domain; Name = $r.Name; Type = $r.Type; Value = $value; Ttl = $r.Ttl })
            }
            if ($type -eq 'NS' -and $script:LastDnsStatus -eq 'NXDOMAIN') {
                $script:DomainMissing = $true
                throw ('{0} does not exist in public DNS. Check the spelling. Nothing more is checked for it.' -f $Domain)
            }
        }
        $script:ApexTxt = @($dnsRows | Where-Object { $_.Domain -eq $Domain -and $_.Type -eq 'TXT' -and $_.Name -eq $Domain } | ForEach-Object { $_.Value })
        $script:ApexAddresses = @($dnsRows | Where-Object { $_.Domain -eq $Domain -and $_.Type -eq 'A' } | ForEach-Object { $_.Value })
    }
    if ($script:DomainMissing) { continue }

    # --- 2. Mail -------------------------------------------------------------
    Invoke-Section ('Mail settings of {0}' -f $Domain) 'DNS questions: MX, TXT (SPF, _dmarc, _domainkey, _mta-sts, _smtp._tls), DS; Invoke-WebRequest for the MTA-STS policy' {
        $mail = [ordered]@{
            Domain = $Domain; MxRecords = ''; MailProvider = ''; AcceptsMail = ''
            SpfRecord = ''; SpfRecordCount = 0; SpfAll = ''; SpfLookupCount = ''; SpfIncludes = ''; SpfIssues = ''
            DmarcRecord = ''; DmarcPolicy = ''; DmarcSubdomainPolicy = ''; DmarcPercent = ''; DmarcReportsTo = ''; DmarcIssues = ''
            DkimSelectorsFound = ''; DkimSelectorsTried = 0
            MtaStsRecord = ''; MtaStsMode = ''; TlsRptRecord = ''; Dnssec = ''; CaaRecords = ''
        }

        # Mail routing
        $mx = @($dnsRows | Where-Object { $_.Domain -eq $Domain -and $_.Type -eq 'MX' } | ForEach-Object { $_.Value })
        $mxHosts = @($mx | ForEach-Object { ("$_" -split '\s+')[-1].TrimEnd('.').ToLowerInvariant() })
        $mail.MxRecords = Join-Values ($mx | Sort-Object { [int]("$_" -split '\s+')[0] }, { "$_" })
        if ($mx.Count -eq 0) { $mail.AcceptsMail = 'No MX record' }
        elseif ($mxHosts.Count -eq 1 -and $mxHosts[0] -eq '') { $mail.AcceptsMail = 'No (null MX)' }
        else {
            $mail.AcceptsMail = 'Yes'
            $providers = New-Object System.Collections.Generic.List[string]
            foreach ($h in $mxHosts) {
                $name = ''
                foreach ($p in $MailProviders) { if ($h -match $p.Match) { $name = $p.Name; break } }
                if (-not $name) { $name = $(if ($h -eq $Domain -or $h.EndsWith('.' + $Domain)) { 'Own server or unknown (name is under the domain)' } else { 'Other ({0})' -f $h }) }
                if (-not $providers.Contains($name)) { $providers.Add($name) }
            }
            $mail.MailProvider = Join-Values $providers
            foreach ($p in $providers) {
                if ($p -notlike 'Other*' -and $p -notlike 'Own server*') { $serviceRows.Add([pscustomobject][ordered]@{ Domain = $Domain; Service = $p; Evidence = 'Mail is delivered to it (MX record)'; Detail = '' }) }
            }
        }

        # SPF
        $spf = @($script:ApexTxt | Where-Object { $_ -match '^\s*v=spf1(\s|$)' })
        $mail.SpfRecordCount = $spf.Count
        $spfIssues = New-Object System.Collections.Generic.List[string]
        if ($spf.Count -eq 0) { $spfIssues.Add('No SPF record') }
        else {
            $mail.SpfRecord = $spf[0]
            if ($spf.Count -gt 1) { $spfIssues.Add('More than one SPF record, so receivers treat SPF as broken') }
            $state = @{ Lookups = 0; Visited = @{}; Includes = (New-Object System.Collections.Generic.List[string]); Broken = (New-Object System.Collections.Generic.List[string]); UsesPtr = $false; Redirect = ''; RedirectRecord = '' }
            Get-SpfLookups -Record $spf[0] -State $state -Depth 0
            $mail.SpfLookupCount = $state.Lookups
            $mail.SpfIncludes = Join-Values $state.Includes
            $all = Get-SpfAll $spf[0]
            if (-not $all -and $state.RedirectRecord) { $all = Get-SpfAll $state.RedirectRecord }
            if (-not $all) { $all = 'No "all" rule' }
            $mail.SpfAll = $all
            if ($state.Lookups -gt 10) { $spfIssues.Add(('Needs {0} DNS lookups, the limit is 10' -f $state.Lookups)) }
            if ($all.StartsWith('+all')) { $spfIssues.Add('Allows any server to send as this domain') }
            elseif ($all.StartsWith('?all') -or $all.StartsWith('No ')) { $spfIssues.Add('Gives receivers no instruction for other senders') }
            if ($state.UsesPtr) { $spfIssues.Add('Uses the discouraged "ptr" rule') }
            if ($spf[0] -match '%\{') { $spfIssues.Add('Uses macros, so the lookups behind them could not be counted') }
            if ($state.Broken.Count -gt 0) { $spfIssues.Add(('Points to names with no SPF record: {0}' -f ($state.Broken -join ', '))) }
            foreach ($include in $state.Includes) {
                foreach ($s in $SpfSenders) {
                    if ($include -match $s.Match) { $serviceRows.Add([pscustomobject][ordered]@{ Domain = $Domain; Service = $s.Name; Evidence = 'Allowed to send mail as the domain (SPF)'; Detail = $include }); break }
                }
            }
        }
        $mail.SpfIssues = Join-Values $spfIssues

        # DMARC
        $dmarc = @(Get-DnsData ('_dmarc.' + $Domain) 'TXT' | Where-Object { $_ -match '^\s*v=DMARC1' })
        $dmarcIssues = New-Object System.Collections.Generic.List[string]
        if ($dmarc.Count -eq 0) { $dmarcIssues.Add('No DMARC record') }
        else {
            $mail.DmarcRecord = $dmarc[0]
            if ($dmarc.Count -gt 1) { $dmarcIssues.Add('More than one DMARC record') }
            $tags = ConvertFrom-TagList $dmarc[0]
            $mail.DmarcPolicy = "$($tags['p'])".ToLowerInvariant()
            $mail.DmarcSubdomainPolicy = "$($tags['sp'])".ToLowerInvariant()
            $mail.DmarcPercent = $(if ($tags.ContainsKey('pct')) { $tags['pct'] } else { '100' })
            $mail.DmarcReportsTo = "$($tags['rua'])"
            if ($mail.DmarcPolicy -eq 'none') { $dmarcIssues.Add('Policy is "none": forged mail is reported but still delivered') }
            elseif (@('quarantine', 'reject') -notcontains $mail.DmarcPolicy) { $dmarcIssues.Add('No valid policy (p=) in the record') }
            if ($mail.DmarcSubdomainPolicy -eq 'none' -and $mail.DmarcPolicy -ne 'none') { $dmarcIssues.Add('Subdomains are left at "none"') }
            if ("$($mail.DmarcPercent)" -ne '100') { $dmarcIssues.Add(('Applies to only {0} percent of mail' -f $mail.DmarcPercent)) }
            if (-not $mail.DmarcReportsTo) { $dmarcIssues.Add('No address for reports (rua)') }
        }
        $mail.DmarcIssues = Join-Values $dmarcIssues

        # DKIM. Selectors cannot be listed from outside, so common names are tried.
        $selectors = New-Object System.Collections.Generic.List[string]
        foreach ($s in @($GivenSelectors) + @($CommonDkimSelectors)) {
            $clean = "$s".Trim().ToLowerInvariant()
            if ($clean -and -not $selectors.Contains($clean)) { $selectors.Add($clean) }
        }
        $mail.DkimSelectorsTried = $selectors.Count
        $found = New-Object System.Collections.Generic.List[string]
        foreach ($selector in $selectors) {
            $name = '{0}._domainkey.{1}' -f $selector, $Domain
            $answers = @(Resolve-Dns $name 'TXT')
            $keys = @($answers | Where-Object { $_.Type -eq 'TXT' -and ($_.Data -match '(^|;)\s*p=' -or $_.Data -match 'v=DKIM1') })
            if ($keys.Count -eq 0) { continue }
            $tags = ConvertFrom-TagList $keys[0].Data
            $keyType = $(if ($tags.ContainsKey('k')) { $tags['k'] } else { 'rsa' })
            $bits = ''
            $revoked = (-not $tags.ContainsKey('p')) -or ("$($tags['p'])" -eq '')
            if (-not $revoked) {
                if ($keyType -eq 'ed25519') { $bits = '256 (Ed25519)' }
                else {
                    try {
                        $length = [Convert]::FromBase64String(("$($tags['p'])" -replace '\s', '')).Length
                        $bits = $(if ($length -ge 500) { '4096' } elseif ($length -ge 280) { '2048' } elseif ($length -ge 150) { '1024' } else { 'Under 1024' })
                    }
                    catch { $bits = 'Unreadable' }
                }
            }
            $cname = @($answers | Where-Object { $_.Type -eq 'CNAME' } | Select-Object -First 1)
            $found.Add($selector)
            $dkimRows.Add([pscustomobject][ordered]@{
                Domain = $Domain; Selector = $selector; KeyType = $keyType; KeyBitsApprox = $bits
                Revoked = [string]$revoked; TestMode = [string]("$($tags['t'])" -match 'y')
                PointsTo = $(if ($cname.Count -gt 0) { "$($cname[0].Data)".TrimEnd('.') } else { '' })
                Source = $(if ($GivenSelectors -contains $selector) { 'Given with -DkimSelectors' } else { 'Common name' })
            })
        }
        $mail.DkimSelectorsFound = Join-Values $found

        # MTA-STS and TLS reporting
        $sts = @(Get-DnsData ('_mta-sts.' + $Domain) 'TXT' | Where-Object { $_ -match '^\s*v=STSv1' })
        if ($sts.Count -gt 0) {
            $mail.MtaStsRecord = $sts[0]
            if ($SkipWeb) { $mail.MtaStsMode = 'Not checked (-SkipWeb)' }
            else {
                try {
                    $policy = Invoke-WebRequest -Uri ('https://mta-sts.{0}/.well-known/mta-sts.txt' -f $Domain) -UseBasicParsing -TimeoutSec $TimeoutSeconds -UserAgent $UserAgent -ErrorAction Stop
                    $text = $policy.Content
                    if ($text -is [byte[]]) { $text = [System.Text.Encoding]::UTF8.GetString($text) }
                    if ("$text" -match '(?im)^\s*mode\s*:\s*(\w+)') { $mail.MtaStsMode = $Matches[1].ToLowerInvariant() } else { $mail.MtaStsMode = 'Policy file has no mode' }
                }
                catch { $mail.MtaStsMode = 'Policy file not reachable' }
            }
        }
        $tlsRpt = @(Get-DnsData ('_smtp._tls.' + $Domain) 'TXT' | Where-Object { $_ -match '^\s*v=TLSRPTv1' })
        if ($tlsRpt.Count -gt 0) { $mail.TlsRptRecord = $tlsRpt[0] }

        # DNSSEC: a DS record at the parent means the domain is signed.
        $ds = @(Resolve-Dns $Domain 'DS' | Where-Object { $_.Type -eq 'DS' })
        if ($script:LastDnsStatus -eq 'ERROR') { $mail.Dnssec = 'Not checked' }
        else { $mail.Dnssec = $(if ($ds.Count -gt 0) { 'Signed' } else { 'Not signed' }) }

        # CAA: which certificate authorities may issue for the domain.
        if ($Resolver) { $mail.CaaRecords = 'Not checked (needs DNS over HTTPS)' }
        else {
            $caa = @($dnsRows | Where-Object { $_.Domain -eq $Domain -and $_.Type -eq 'CAA' } | ForEach-Object { $_.Value })
            $mail.CaaRecords = $(if ($caa.Count -gt 0) { Join-Values $caa } else { 'None' })
        }

        $mailRows.Add([pscustomobject]$mail)
    }

    # --- 3. Services named in public verification records -------------------
    Invoke-Section ('Outside services of {0}' -f $Domain) 'none (reads the TXT records already collected)' {
        foreach ($txt in $script:ApexTxt) {
            $prefix = ("$txt" -split '[=:]')[0]
            $known = $false
            foreach ($v in $VerificationRecords) {
                if ($txt -match $v.Match) {
                    $serviceRows.Add([pscustomobject][ordered]@{ Domain = $Domain; Service = $v.Name; Evidence = 'Domain ownership record (TXT)'; Detail = $prefix })
                    $known = $true
                    break
                }
            }
            # A record that follows the usual naming but is not in the list above: take the service name from the record.
            if (-not $known -and $txt -match '^([A-Za-z0-9]+)[-_](domain|site|sso|idp)?[-_]?(verification|verify|validation|challenge)') {
                $serviceRows.Add([pscustomobject][ordered]@{ Domain = $Domain; Service = ('{0} (name taken from the record)' -f $Matches[1].ToLowerInvariant()); Evidence = 'Domain ownership record (TXT)'; Detail = $prefix })
            }
        }
    }

    # --- 4. Common host names ------------------------------------------------
    if ($SkipHosts) {
        Write-Log 'Common host names skipped because -SkipHosts was used.' 'SKIPPED'
    }
    else {
        Invoke-Section ('Common host names of {0}' -f $Domain) 'DNS questions: A for a fixed list of names' {
            $names = [ordered]@{
                'www' = 'Website'; 'mail' = 'Mail'; 'webmail' = 'Webmail'; 'owa' = 'Webmail'; 'exchange' = 'Mail server'; 'autodiscover' = 'Mail client setup'
                'smtp' = 'Mail'; 'imap' = 'Mail'; 'pop' = 'Mail'; 'mx' = 'Mail'; 'mta-sts' = 'Mail transport policy'
                'remote' = 'Remote access'; 'vpn' = 'Remote access'; 'sslvpn' = 'Remote access'; 'rdweb' = 'Remote access'; 'rds' = 'Remote access'; 'rdp' = 'Remote access'
                'rdgateway' = 'Remote access'; 'gateway' = 'Remote access'; 'citrix' = 'Remote access'; 'access' = 'Remote access'; 'connect' = 'Remote access'; 'portal' = 'Portal'
                'ftp' = 'File transfer'; 'sftp' = 'File transfer'; 'files' = 'File sharing'; 'share' = 'File sharing'; 'cloud' = 'File sharing'; 'nas' = 'Storage'; 'backup' = 'Backup'
                'fw' = 'Firewall'; 'firewall' = 'Firewall'; 'router' = 'Network device'; 'admin' = 'Administration'; 'cpanel' = 'Administration'
                'intranet' = 'Internal site'; 'helpdesk' = 'Support'; 'support' = 'Support'; 'dev' = 'Test system'; 'test' = 'Test system'; 'staging' = 'Test system'
                'sip' = 'Phone or Teams'; 'pbx' = 'Phone system'; 'voip' = 'Phone system'; 'lyncdiscover' = 'Microsoft Teams'
                'enterpriseregistration' = 'Microsoft device registration'; 'enterpriseenrollment' = 'Microsoft Intune enrolment'
                'cctv' = 'Cameras'; 'camera' = 'Cameras'; 'nvr' = 'Cameras'
            }
            # A domain with a wildcard record answers for every name. Find that first.
            $random = 'zz-{0}' -f ([guid]::NewGuid().ToString('N').Substring(0, 10))
            $wildcard = @(Get-DnsData ('{0}.{1}' -f $random, $Domain) 'A' | Sort-Object)
            if ($wildcard.Count -gt 0) { Write-Log ('{0} answers for any name (wildcard record). Names that only match the wildcard are marked.' -f $Domain) }
            foreach ($label in $names.Keys) {
                $fqdn = '{0}.{1}' -f $label, $Domain
                $answers = @(Resolve-Dns $fqdn 'A')
                $addresses = @($answers | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.Data } | Sort-Object)
                $cname = @($answers | Where-Object { $_.Type -eq 'CNAME' } | Select-Object -First 1)
                if ($addresses.Count -eq 0 -and $cname.Count -eq 0) { continue }
                if ($label -eq 'www') { $script:WwwAddresses = $addresses }
                $hostRows.Add([pscustomobject][ordered]@{
                    Domain = $Domain; HostName = $fqdn; Purpose = $names[$label]; Addresses = (Join-Values $addresses)
                    PointsTo = $(if ($cname.Count -gt 0) { "$($cname[0].Data)".TrimEnd('.') } else { '' })
                    PrivateAddress = [string](@($addresses | Where-Object { Test-PrivateAddress $_ }).Count -gt 0)
                    WildcardOnly = [string]($wildcard.Count -gt 0 -and $cname.Count -eq 0 -and (($addresses -join ',') -eq ($wildcard -join ',')))
                })
            }
        }
    }

    # --- 5. Website ----------------------------------------------------------
    if ($SkipWeb) {
        Write-Log 'Website check skipped because -SkipWeb was used.' 'SKIPPED'
    }
    else {
        Invoke-Section ('Website of {0}' -f $Domain) 'System.Net.Sockets.TcpClient, System.Net.Security.SslStream, System.Net.WebRequest' {
            $targets = New-Object System.Collections.Generic.List[string]
            if (@($script:ApexAddresses).Count -gt 0) { $targets.Add($Domain) }
            $www = 'www.' + $Domain
            if ($SkipHosts) { if (@(Resolve-Dns $www 'A' | Where-Object { $_.Type -eq 'A' }).Count -gt 0) { $targets.Add($www) } }
            elseif (@($script:WwwAddresses).Count -gt 0) { $targets.Add($www) }
            if ($targets.Count -eq 0) { Write-Log ('Neither {0} nor {1} has an address, so there is no website to check.' -f $Domain, $www); return }

            foreach ($target in $targets) {
                $row = [ordered]@{
                    Domain = $Domain; HostName = $target; HttpsReachable = ''; TlsProtocol = ''
                    CertSubject = ''; CertIssuer = ''; CertNames = ''; CertNotBefore = ''; CertNotAfter = ''; CertDaysLeft = ''
                    CertMatchesName = ''; CertTrusted = ''; CertProblems = ''
                    HttpsStatus = ''; FinalUrl = ''; Hsts = ''; ContentSecurityPolicy = ''; XFrameOptions = ''; XContentTypeOptions = ''
                    ReferrerPolicy = ''; PermissionsPolicy = ''; ServerHeader = ''; XPoweredBy = ''
                    HttpStatus = ''; HttpRedirectsToHttps = ''; Note = ''
                }
                $notes = New-Object System.Collections.Generic.List[string]

                $tls = Get-TlsInfo $target
                $row.HttpsReachable = $tls.Reachable
                $row.TlsProtocol = $tls.Protocol
                $row.CertSubject = $tls.Subject; $row.CertIssuer = $tls.Issuer; $row.CertNames = $tls.Names
                $row.CertNotBefore = $tls.NotBefore; $row.CertNotAfter = $tls.NotAfter; $row.CertDaysLeft = $tls.DaysLeft
                $row.CertMatchesName = $tls.MatchesName; $row.CertTrusted = $tls.Trusted; $row.CertProblems = $tls.Problems
                if ($tls.Error) { $notes.Add(('Certificate check: {0}' -f $tls.Error)) }

                # The page itself over HTTPS, following up to five redirects by hand.
                # The headers recorded are those of the last page that answered.
                $url = 'https://{0}/' -f $target
                $last = $null
                $lastUrl = ''
                for ($hop = 0; $hop -le 5; $hop++) {
                    $answer = Invoke-WebCheck $url
                    if ($hop -eq 0) { $row.HttpsStatus = $(if ($answer.Status) { $answer.Status } else { '' }) }
                    if ($answer.Error) { $notes.Add(('HTTPS request to {0}: {1}' -f $url, $answer.Error)); break }
                    $last = $answer
                    $lastUrl = $url
                    if ($hop -lt 5 -and @(301, 302, 303, 307, 308) -contains [int]$answer.Status -and $answer.Location) {
                        $url = (New-Object System.Uri((New-Object System.Uri($url)), $answer.Location)).AbsoluteUri
                        continue
                    }
                    break
                }
                if ($last) {
                    $row.FinalUrl = $lastUrl
                    $h = $last.Headers
                    $row.Hsts = Get-Header $h 'strict-transport-security'
                    $row.ContentSecurityPolicy = $(if (Get-Header $h 'content-security-policy') { 'Yes' } else { 'No' })
                    $row.XFrameOptions = Get-Header $h 'x-frame-options'
                    $row.XContentTypeOptions = Get-Header $h 'x-content-type-options'
                    $row.ReferrerPolicy = Get-Header $h 'referrer-policy'
                    $row.PermissionsPolicy = $(if (Get-Header $h 'permissions-policy') { 'Yes' } else { 'No' })
                    $row.ServerHeader = Get-Header $h 'server'
                    $row.XPoweredBy = Get-Header $h 'x-powered-by'
                }

                # Plain HTTP: does it send visitors on to HTTPS?
                $plain = Invoke-WebCheck ('http://{0}/' -f $target)
                if ($plain.Error) { $row.HttpStatus = 'No answer'; $row.HttpRedirectsToHttps = '' }
                else {
                    $row.HttpStatus = $plain.Status
                    $row.HttpRedirectsToHttps = [string](@(301, 302, 303, 307, 308) -contains [int]$plain.Status -and $plain.Location -like 'https://*')
                }
                $row.Note = Join-Values $notes
                $webRows.Add([pscustomobject]$row)
            }
        }
    }
}

Save-Csv $mailRows 'ext_mail.csv'
Save-Csv $dkimRows 'ext_dkim.csv'
Save-Csv $dnsRows 'ext_dns.csv'
Save-Csv ($serviceRows | Sort-Object Domain, Service, Evidence -Unique) 'ext_services.csv'
Save-Csv $hostRows 'ext_hosts.csv'
Save-Csv $webRows 'ext_web.csv'

# ---------------------------------------------------------------------------
# Finish
# ---------------------------------------------------------------------------
Write-Log ('Finished. {0} DNS questions asked, {1} failed.' -f $script:DnsQueryCount, $script:DnsFailures)
Complete-Results
Write-Host 'A DKIM selector that was not found is not proof that DKIM is off. Check a real message header and run again with -DkimSelectors.'
