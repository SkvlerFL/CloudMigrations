#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Domain,
    [switch]$ExportJson,
    [string]$DkimSelector = "selector1"
)

$ErrorActionPreference = "SilentlyContinue"

function Show-RRLogo {
    $E  = [char]27
    $R  = "$E[0m"
    $B  = "$E[1m"
    $WH = "$E[97m"
    $DB = "$E[34m"
    $LB = "$E[94m"
    $DG = "$E[90m"
    Write-Host ""
    Write-Host "$DG+----------------------------------------------------------------+$R"
    Write-Host "$DG|$R                                                                $DG|$R"
    Write-Host "$DG|$R$DB   ###  ###                                                     $R$DG|$R"
    Write-Host "$DG|$R$DB   # #  # #                                                     $R$DG|$R"
    Write-Host "$DG|$R$DB   ###  ###     Reynolds & Reynolds                             $R$DG|$R"
    Write-Host "$DG|$R$LB   # \  # \     IT  |  Cloud  |  Security                       $R$DG|$R"
    Write-Host "$DG|$R$LB   #  \ #  \                                                    $R$DG|$R"
    Write-Host "$DG|$R                                                                $DG|$R"
    Write-Host "$DG|$R$DG                 - - -  created by skyler garner  - - -         $R$DG|$R"
    Write-Host "$DG|$R                                                                $DG|$R"
    Write-Host "$DG+----------------------------------------------------------------+$R"
    Write-Host ""
}

function Write-Header {
    param([string]$Title)
    Write-Host ""
    Write-Host ("  " + ("-" * 62)) -ForegroundColor DarkGray
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("  " + ("-" * 62)) -ForegroundColor DarkGray
}

function Write-Field {
    param([string]$Label, [string]$Value, [string]$Color = "White")
    Write-Host ("  {0,-24} " -f "${Label}:") -NoNewline -ForegroundColor DarkGray
    Write-Host $Value -ForegroundColor $Color
}

function Resolve-Safe {
    param([string]$Name, [string]$Type)
    try { return Resolve-DnsName -Name $Name -Type $Type -ErrorAction Stop }
    catch { return $null }
}

Clear-Host
Show-RRLogo

Write-Host "  Target  : " -NoNewline -ForegroundColor DarkGray
Write-Host $Domain -ForegroundColor Yellow
Write-Host "  Started : " -NoNewline -ForegroundColor DarkGray
Write-Host (Get-Date -Format "yyyy-MM-dd HH:mm:ss") -ForegroundColor DarkGray
Write-Host ""

$report = [ordered]@{ Domain = $Domain; Timestamp = (Get-Date -Format "o"); Results = [ordered]@{} }

Write-Header "1 - Nameservers"
$nsRecords = Resolve-Safe -Name $Domain -Type NS
$nsValues  = @()
if ($nsRecords) { $nsValues = @($nsRecords | Where-Object { $_.Type -eq "NS" } | Select-Object -ExpandProperty NameHost) }
if ($nsValues.Count -gt 0) { foreach ($ns in $nsValues) { Write-Field "NS" $ns "Green" } }
else { Write-Field "NS" "(none found)" "Red" }
$report.Results.Nameservers = $nsValues

Write-Header "2 - Web Presence (A / CNAME)"
$aRoot = Resolve-Safe -Name $Domain -Type A
$aWww  = Resolve-Safe -Name "www.$Domain" -Type A
$cWww  = Resolve-Safe -Name "www.$Domain" -Type CNAME
$aRootVal = "(none)"; $aWwwVal = "(none)"; $cWwwVal = "(none)"
if ($aRoot) { $ips = @($aRoot | Where-Object { $_.Type -eq "A" } | Select-Object -ExpandProperty IPAddress); if ($ips.Count -gt 0) { $aRootVal = $ips -join ", " } }
if ($aWww)  { $ips = @($aWww  | Where-Object { $_.Type -eq "A" } | Select-Object -ExpandProperty IPAddress); if ($ips.Count -gt 0) { $aWwwVal  = $ips -join ", " } }
if ($cWww)  { $h   = @($cWww  | Where-Object { $_.Type -eq "CNAME" } | Select-Object -ExpandProperty NameHost); if ($h.Count -gt 0) { $cWwwVal  = $h -join ", " } }
Write-Field "$Domain (A)"         $aRootVal "White"
Write-Field "www.$Domain (A)"     $aWwwVal  "White"
Write-Field "www.$Domain (CNAME)" $cWwwVal  "White"
try {
    $web = Invoke-WebRequest -Uri "https://$Domain" -Method Head -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
    $sv  = $web.Headers["Server"];        if (-not $sv)  { $sv  = "(not disclosed)" }
    $px  = $web.Headers["X-Powered-By"]; if (-not $px)  { $px  = "(not disclosed)" }
    Write-Field "HTTP Server"   $sv  "Gray"
    Write-Field "X-Powered-By" $px  "Gray"
    $report.Results.WebServer = @{ Server = $sv; PoweredBy = $px; StatusCode = $web.StatusCode }
} catch { Write-Field "HTTPS Check" "Failed or no web presence" "DarkYellow"; $report.Results.WebServer = @{ Error = $_.Exception.Message } }
$report.Results.DNS_A = @{ Root = $aRootVal; Www_A = $aWwwVal; Www_CNAME = $cWwwVal }

Write-Header "3 - Mail (MX)"
$mxRecords = Resolve-Safe -Name $Domain -Type MX
$mxValues  = @()
if ($mxRecords) { $mxValues = @($mxRecords | Where-Object { $_.Type -eq "MX" } | ForEach-Object { "[{0}] {1}" -f $_.Preference, $_.NameExchange }) }
if ($mxValues.Count -gt 0) {
    foreach ($mx in $mxValues) {
        $color = "White"
        if ($mx -match "protection\.outlook|mail\.protection") { $color = "Cyan" }
        elseif ($mx -match "google|gmail") { $color = "Yellow" }
        Write-Field "MX" $mx $color
    }
} else { Write-Field "MX" "(none found)" "Red" }
$mailPlatform = "Unknown"
$mxRaw = $mxValues -join " "
if     ($mxRaw -match "protection\.outlook|mail\.protection") { $mailPlatform = "Microsoft 365" }
elseif ($mxRaw -match "google\.com|googlemail")               { $mailPlatform = "Google Workspace" }
elseif ($mxRaw -match "mimecast")                             { $mailPlatform = "Mimecast Gateway" }
elseif ($mxRaw -match "pphosted|proofpoint")                  { $mailPlatform = "Proofpoint Gateway" }
elseif ($mxRaw -match "barracuda")                            { $mailPlatform = "Barracuda Gateway" }
$mailColor = if ($mailPlatform -ne "Unknown") { "Green" } else { "DarkYellow" }
Write-Field "Detected Platform" $mailPlatform $mailColor
$report.Results.MX = @{ Records = $mxValues; DetectedPlatform = $mailPlatform }

Write-Header "4 - Email Auth (SPF / DKIM / DMARC)"
$txtRecords = Resolve-Safe -Name $Domain -Type TXT
$spfVal = $null; $spfStatus = "Missing"
if ($txtRecords) {
    $spfRec = $txtRecords | Where-Object { $_.Strings -match "v=spf1" } | Select-Object -First 1
    if ($spfRec) { $spfVal = ($spfRec.Strings -join ""); $spfStatus = "Present" }
}
if ($spfVal) { Write-Field "SPF" $spfVal "Green" } else { Write-Field "SPF" "(missing)" "Red" }
$dkimRecord = Resolve-Safe -Name "$DkimSelector._domainkey.$Domain" -Type TXT
$dkimVal = $null; $dkimStatus = "Missing"
if ($dkimRecord) {
    $df = $dkimRecord | Select-Object -First 1
    if ($df -and $df.Strings) { $dkimVal = ($df.Strings -join ""); $dkimStatus = "Present" }
}
if ($dkimVal) { Write-Field "DKIM ($DkimSelector)" ($dkimVal.Substring(0,[Math]::Min(60,$dkimVal.Length)) + "...") "Green" }
else          { Write-Field "DKIM ($DkimSelector)" "(missing or wrong selector)" "Red" }
$dmarcRecord = Resolve-Safe -Name "_dmarc.$Domain" -Type TXT
$dmarcVal = $null; $dmarcPolicy = "Missing"
if ($dmarcRecord) {
    $df = $dmarcRecord | Select-Object -First 1
    if ($df -and $df.Strings) { $dmarcVal = ($df.Strings -join "") }
}
if ($dmarcVal) {
    Write-Field "DMARC" $dmarcVal "Green"
    if ($dmarcVal -match "p=(\w+)") { $dmarcPolicy = $Matches[1] } else { $dmarcPolicy = "unknown" }
    $pc = switch ($dmarcPolicy) { "reject" { "Green" } "quarantine" { "Yellow" } default { "Red" } }
    Write-Field "DMARC Policy" $dmarcPolicy $pc
} else { Write-Field "DMARC" "(missing)" "Red" }
$report.Results.EmailAuth = @{
    SPF   = @{ Status = $spfStatus; Record = $spfVal }
    DKIM  = @{ Status = $dkimStatus; Selector = $DkimSelector }
    DMARC = @{ Status = if ($dmarcVal) { "Present" } else { "Missing" }; Policy = $dmarcPolicy; Record = $dmarcVal }
}

Write-Header "5 - Microsoft 365 / Entra Tenant"
$tenantId = $null
try {
    $oidc = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$Domain/v2.0/.well-known/openid-configuration" -TimeoutSec 10 -ErrorAction Stop
    if ($oidc.issuer -match "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})") { $tenantId = $Matches[1] }
    Write-Field "Tenant Found" "YES" "Green"
    Write-Field "Tenant ID"    $tenantId "Cyan"
} catch { Write-Field "M365 Tenant" "(not found or not federated)" "DarkYellow" }
$autoDiscover = Resolve-Safe -Name "autodiscover.$Domain" -Type CNAME
$autoVal = "(none)"
if ($autoDiscover) { $ac = $autoDiscover | Where-Object { $_.Type -eq "CNAME" } | Select-Object -ExpandProperty NameHost -First 1; if ($ac) { $autoVal = $ac } }
Write-Field "Autodiscover" $autoVal "White"
$report.Results.M365 = @{ TenantFound = ($null -ne $tenantId); TenantId = $tenantId; Autodiscover = $autoVal }

Write-Header "6 - Summary"
$checks = [ordered]@{
    "Nameservers"  = ($nsValues.Count -gt 0)
    "Web Presence" = ($aRootVal -ne "(none)")
    "MX Records"   = ($mxValues.Count -gt 0)
    "SPF"          = ($spfStatus -eq "Present")
    "DKIM"         = ($dkimStatus -eq "Present")
    "DMARC"        = ($null -ne $dmarcVal)
    "M365 Tenant"  = ($null -ne $tenantId)
}
foreach ($check in $checks.GetEnumerator()) {
    $icon  = if ($check.Value) { "[OK]" } else { "[--]" }
    $color = if ($check.Value) { "Green" } else { "DarkYellow" }
    Write-Field $check.Key $icon $color
}
Write-Host ""
Write-Host ("  {0,-24} {1}" -f "ICANN WHOIS:", "https://lookup.icann.org/en/lookup?name=$Domain") -ForegroundColor DarkGray
Write-Host ("  {0,-24} {1}" -f "MXToolbox:", "https://mxtoolbox.com/SuperTool.aspx?action=mx:$Domain") -ForegroundColor DarkGray
Write-Host ("  {0,-24} {1}" -f "DMARC Analyzer:", "https://dmarcian.com/dmarc-inspector/?domain=$Domain") -ForegroundColor DarkGray
Write-Host ""
$report.Results.Summary = $checks

if ($ExportJson) {
    $jsonPath = ".\DomainReport_${Domain}_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
    $report | ConvertTo-Json -Depth 10 | Out-File -FilePath $jsonPath -Encoding UTF8
    Write-Host "  Report exported: $jsonPath" -ForegroundColor Cyan
    Write-Host ""
}

Write-Host "  Done." -ForegroundColor DarkGray
Write-Host ""
Read-Host "  Press Enter to exit"
