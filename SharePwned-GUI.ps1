#Requires -Version 5.1
<#
.SYNOPSIS
    Interactive SharePoint / OneDrive file explorer.

.DESCRIPTION
    Windows Forms GUI

    Architecture:
        API layer    — functions that call Microsoft Graph (no UI side-effects)
        UI layer     — helper functions that update form controls
        Event wiring — thin handlers that delegate to the two layers above

    Compatible with Windows PowerShell 5.1 and PowerShell 7+.

.NOTES
    Must run in STA apartment mode. Auto-restarts under powershell.exe -STA if needed.
#>

# ── STA guard ─────────────────────────────────────────────────────────────────
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path $psExe)) { $psExe = 'powershell.exe' }
    $script = $MyInvocation.MyCommand.Path
    if ($script) {
        Start-Process $psExe -ArgumentList "-STA -NonInteractive -File `"$script`""
    } else {
        [System.Windows.Forms.MessageBox]::Show('Please run this script with powershell.exe -STA.', 'STA Required')
    }
    exit
}

# ── Assemblies ────────────────────────────────────────────────────────────────
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# ── Win32 helper: EM_SETCUEBANNER (placeholder text, PS 5.1 / .NET Framework) ─
# TextBox.PlaceholderText is .NET 6+ only; EM_SETCUEBANNER works on .NET Framework.
if (-not ([System.Management.Automation.PSTypeName]'SharePwned.Win32').Type) {
    Add-Type -MemberDefinition @'
        [DllImport("user32.dll", CharSet=CharSet.Unicode)]
        public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);
'@ -Name 'Win32' -Namespace 'SharePwned'
}
# Queue of {Ctrl; Text} — placeholders applied after form handles are created (in Add_Shown)
$script:_placeholderQueue = [System.Collections.ArrayList]::new()

# ══════════════════════════════════════════════════════════════════════════════
#  SHAREPPWNED GRAPH API LAYER
#  All Microsoft Graph calls. No dependency on an external script file.
#  Segment: Authentication | Token | Search | Drive | File
# ══════════════════════════════════════════════════════════════════════════════

# ── Authentication ─────────────────────────────────────────────────────────────

<#
.SYNOPSIS Connects to Microsoft Graph using client-secret or certificate credentials.
Returns a hashtable { accessToken; tokenExpirationDate } or $null on failure.
#>
function Connect-ToGraph {
    param (
        [Parameter(Mandatory=$true)]  [string]$TenantId,
        [Parameter(Mandatory=$true)]  [string]$ClientId,
        [Parameter(Mandatory=$false)] [string]$ClientSecret,
        [Parameter(Mandatory=$false)] [string]$CertificateThumbprint,
        [Parameter(Mandatory=$true)]  [bool]$DebugMode
    )

    if ($CertificateThumbprint) {
        if ($DebugMode) { Write-Host "[DEBUG] Authenticating with certificate." -ForegroundColor Yellow }
        $cert = $null
        foreach ($store in 'CurrentUser','LocalMachine') {
            $cert = Get-Item "Cert:\$store\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
            if ($cert) { break }
        }
        if (-not $cert -or $cert.NotAfter -lt (Get-Date)) {
            if ($DebugMode) { Write-Host "[ERROR] Certificate missing or expired." -ForegroundColor Red }
            return $null
        }
        function b64url([byte[]]$bytes) { [Convert]::ToBase64String($bytes).Split('=')[0].Replace('+','-').Replace('/','_') }
        $header  = @{ alg='RS256'; typ='JWT'; x5t=(b64url $cert.GetCertHash()) } | ConvertTo-Json -Compress
        $now     = [DateTimeOffset]::Now.ToUnixTimeSeconds()
        $payload = @{ aud="https://login.microsoftonline.com/$TenantId/v2.0"; exp=($now+600)
                      iss=$ClientId; jti=[guid]::NewGuid().ToString(); nbf=$now; sub=$ClientId } | ConvertTo-Json -Compress
        $data    = "$(b64url([System.Text.Encoding]::UTF8.GetBytes($header))).$(b64url([System.Text.Encoding]::UTF8.GetBytes($payload)))"
        $rsa     = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        $sig     = b64url($rsa.SignData([System.Text.Encoding]::UTF8.GetBytes($data),
                    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1))
        $body = @{
            grant_type            = 'client_credentials'
            client_id             = $ClientId
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion      = "$data.$sig"
            scope                 = 'https://graph.microsoft.com/.default'
        }
        $headers = @{}
    } else {
        if ($DebugMode) { Write-Host "[DEBUG] Authenticating with Client Secret." -ForegroundColor Yellow }
        $body = @{
            grant_type    = 'client_credentials'
            client_id     = $ClientId
            client_secret = $ClientSecret
            scope         = 'https://graph.microsoft.com/.default'
        }
        $headers = @{ 'Content-Type' = 'application/x-www-form-urlencoded' }
    }

    $resp = Invoke-RestMethod -Method Post `
                -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
                -Body $body -Headers $headers

    if (-not $resp.access_token) {
        if ($DebugMode) { Write-Host "[ERROR] Authentication failed." -ForegroundColor Red }
        return $null
    }
    return @{
        accessToken         = $resp.access_token
        tokenExpirationDate = (Get-Date).AddSeconds($resp.expires_in)
    }
}

<#
.SYNOPSIS Decodes a JWT and returns ( [string[]]$roles , [datetime]$expiration ).
#>
function Get-TokenInformation {
    param (
        [Parameter(Mandatory=$true)] [string]$Token,
        [Parameter(Mandatory=$true)] [bool]$DebugMode
    )
    $part    = $Token.Split('.')[1]
    $padded  = $part + ('=' * ((4 - $part.Length % 4) % 4))
    $json    = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($padded)) | ConvertFrom-Json
    $exp     = [DateTimeOffset]::FromUnixTimeSeconds($json.exp).DateTime.ToLocalTime()
    $roles   = if ($json.roles) { $json.roles } else { $json.scp }
    return $roles, $exp
}

<#
.SYNOPSIS Silently refreshes $TokenInfo if expired. Returns the (possibly refreshed) hashtable.
#>
function Update-AccessToken {
    param (
        [Parameter(Mandatory=$true)]  $TokenInfo,
        [Parameter(Mandatory=$false)] [string]$TenantId,
        [Parameter(Mandatory=$false)] [string]$ClientId,
        [Parameter(Mandatory=$false)] [string]$ClientSecret,
        [Parameter(Mandatory=$false)] [string]$CertificateThumbprint,
        [Parameter(Mandatory=$true)]  [bool]$DebugMode
    )
    if ((Get-Date) -lt $TokenInfo.tokenExpirationDate) { return $TokenInfo }
    if ($DebugMode) { Write-Host "[DEBUG] Token expired — refreshing." -ForegroundColor Yellow }
    if (-not $TenantId -or -not $ClientId -or (-not $ClientSecret -and -not $CertificateThumbprint)) {
        if ($DebugMode) { Write-Host "[DEBUG] Cannot refresh without credentials." -ForegroundColor Yellow }
        return $TokenInfo   # return stale but don't break the caller
    }
    $fresh = Connect-ToGraph -TenantId $TenantId -ClientId $ClientId `
                             -ClientSecret $ClientSecret -CertificateThumbprint $CertificateThumbprint `
                             -DebugMode $DebugMode
    if ($fresh) { return $fresh } else { return $TokenInfo }
}

# ── Search ──────────────────────────────────────────────────────────────────────

<#
.SYNOPSIS Searches SharePoint / OneDrive via the Graph /search/query endpoint.
Honours -URL (path scoping), -Recursive (page through all results) and -Region.
Returns an array of PSCustomObjects: Name, ID, DriveID, WebUrl, LastModifiedDateTime, Size, Summary.
#>
function Search-FilesWithGraphAPI {
    param (
        [Parameter(Mandatory=$true)]  [string]$Query,
        [Parameter(Mandatory=$true)]  [string]$Token,
        [Parameter(Mandatory=$false)] [string]$Region    = '',
        [Parameter(Mandatory=$false)] [string]$URL,
        [Parameter(Mandatory=$false)] [string]$OutFile   = $null,
        [Parameter(Mandatory=$false)] [bool]$Recursive   = $false,
        [Parameter(Mandatory=$true)]  [bool]$DebugMode
    )

    $headers    = @{ 'Authorization' = "Bearer $Token"; 'Content-Type' = 'application/json' }
    $allResults = @()
    $from       = 0
    $size       = 500
    $count      = 0

    do {
        $req = @{
            entityTypes    = @('driveItem')
            query          = @{ queryString = if ($URL) { "$Query path:`"$URL`"" } else { $Query } }
            region         = $Region
            from           = $from
            size           = $size
            fields         = @('id','parentReference','name','summary','webUrl','lastModifiedDateTime','size')
            sortProperties = @(@{ name = 'lastModifiedDateTime'; isDescending = $true })
        }
        if (-not $URL) {
            $req.sharePointOneDriveOptions = @{
                includeHiddenContent = $true
                includeContent       = 'privateContent,sharedContent'
            }
            $req.entityTypes += 'listItem','list'
        }

        $payload = @{ requests = @($req) } | ConvertTo-Json -Depth 10

        try {
            $resp = Invoke-RestMethod -Uri 'https://graph.microsoft.com/v1.0/search/query' `
                        -Method Post -Headers $headers -Body $payload -ErrorAction Stop
        } catch {
            if ($DebugMode) { Write-Host "[DEBUG] Search error: $($_.Exception.Message)" -ForegroundColor Red }
            break
        }

        $container = $resp.value[0].hitsContainers[0]
        if (-not $container) {
            if ($DebugMode) { Write-Host "[DEBUG] No hitsContainers in response." -ForegroundColor Yellow }
            break
        }

        foreach ($hit in $container.hits) {
            $r          = $hit.resource
            $allResults += [PSCustomObject]@{
                ArrayID              = $count
                Name                 = $r.name
                ID                   = $r.id
                DriveID              = $r.parentReference.driveId
                WebUrl               = $r.webUrl
                LastModifiedDateTime = $r.lastModifiedDateTime
                Size                 = $r.size
                Summary              = $hit.summary
            }
            $count++
        }

        $from += $size
    } while ($Recursive -and $container.moreResultsAvailable)

    return $allResults
}

<#
.SYNOPSIS Enumerates all OneDrive users and SharePoint site drives then searches each one.
Fallback for tenants without Sites.Read.All — slower but broader coverage.
#>
function Search-InAllDrivesWithGraphAPI {
    param (
        [Parameter(Mandatory=$true)]  [string]$Query,
        [Parameter(Mandatory=$true)]  [string]$Token,
        [Parameter(Mandatory=$false)] [bool]$Recursive   = $false,
        [Parameter(Mandatory=$false)] [string]$OutFile   = $null,
        [Parameter(Mandatory=$true)]  [bool]$DebugMode
    )

    $headers    = @{ 'Authorization' = "Bearer $Token"; 'Content-Type' = 'application/json' }
    $allResults = @()
    $count      = 0

    # OneDrive users (requires Directory.Read.All)
    $roles, $_ = Get-TokenInformation -Token $Token -DebugMode $DebugMode
    if ($roles -and ($roles -contains 'Directory.Read.All' -or $roles -contains 'Directory.ReadWrite.All')) {
        try {
            $users = (Invoke-RestMethod -Uri 'https://graph.microsoft.com/v1.0/users' -Headers $headers -Method Get -ErrorAction Stop).value
            foreach ($u in $users) {
                try {
                    $resp = Invoke-RestMethod `
                        -Uri "https://graph.microsoft.com/v1.0/users/$($u.id)/drive/root/search(q='$Query')" `
                        -Headers $headers -Method Get -ErrorAction Stop
                    foreach ($r in $resp.value) {
                        $allResults += [PSCustomObject]@{
                            ArrayID              = $count; Name = $r.name; ID = $r.id
                            DriveID              = $r.parentReference.driveId; WebUrl = $r.webUrl
                            LastModifiedDateTime = $r.lastModifiedDateTime; Size = $r.size; Summary = ''
                        }
                        $count++
                    }
                } catch { if ($DebugMode) { Write-Host "[DEBUG] OneDrive error for $($u.id): $($_.Exception.Message)" -ForegroundColor Yellow } }
            }
        } catch { if ($DebugMode) { Write-Host "[DEBUG] User enum error: $($_.Exception.Message)" -ForegroundColor Red } }
    } elseif ($DebugMode) { Write-Host "[DEBUG] No Directory.Read.All — skipping user enumeration." -ForegroundColor Yellow }

    # SharePoint sites
    try {
        $sites = (Invoke-RestMethod -Uri 'https://graph.microsoft.com/v1.0/sites?search=*' -Headers $headers -Method Get -ErrorAction Stop).value
        foreach ($site in $sites) {
            try {
                $drives = (Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/sites/$($site.id)/drives" -Headers $headers -Method Get).value
                foreach ($drive in $drives) {
                    try {
                        $resp = Invoke-RestMethod `
                            -Uri "https://graph.microsoft.com/v1.0/drives/$($drive.id)/root/search(q='$Query')" `
                            -Headers $headers -Method Get -ErrorAction Stop
                        foreach ($r in $resp.value) {
                            $allResults += [PSCustomObject]@{
                                ArrayID              = $count; Name = $r.name; ID = $r.id
                                DriveID              = $r.parentReference.driveId; WebUrl = $r.webUrl
                                LastModifiedDateTime = $r.lastModifiedDateTime; Size = $r.size; Summary = ''
                            }
                            $count++
                        }
                    } catch { if ($DebugMode) { Write-Host "[DEBUG] Drive search error: $($_.Exception.Message)" -ForegroundColor Yellow } }
                }
            } catch { if ($DebugMode) { Write-Host "[DEBUG] Drives error for site $($site.id): $($_.Exception.Message)" -ForegroundColor Yellow } }
        }
    } catch { if ($DebugMode) { Write-Host "[DEBUG] Site enum error: $($_.Exception.Message)" -ForegroundColor Red } }

    return $allResults
}

# ── Drive / File ────────────────────────────────────────────────────────────────

<#
.SYNOPSIS Returns metadata for a single drive item (file or folder).
#>
function Get-FileInformationWithGraphAPI {
    param (
        [Parameter(Mandatory=$true)] [string]$DriveId,
        [Parameter(Mandatory=$true)] [string]$DriveItemId,
        [Parameter(Mandatory=$true)] [string]$Token,
        [Parameter(Mandatory=$true)] [bool]$DebugMode
    )
    try {
        return Invoke-RestMethod `
            -Uri "https://graph.microsoft.com/v1.0/drives/$DriveId/items/$DriveItemId" `
            -Headers @{ 'Authorization' = "Bearer $Token"; 'Content-Type' = 'application/json' } `
            -Method Get -ErrorAction Stop
    } catch {
        if ($DebugMode) { Write-Host "[DEBUG] GetFileInfo error: $($_.Exception.Message)" -ForegroundColor Red }
        return $null
    }
}

<#
.SYNOPSIS Downloads a drive item to disk via System.Net.WebClient (STA-safe).
Returns $true on success, $null on failure or if the item is a folder / empty.
NOTE: Prefer calling this from within Invoke-Download (GUI) which handles folder/size guards.
#>
function Get-FileWithGraphAPI {
    param (
        [Parameter(Mandatory=$true)]  [string]$DriveId,
        [Parameter(Mandatory=$true)]  [string]$DriveItemId,
        [Parameter(Mandatory=$false)] [string]$Size      = $null,
        [Parameter(Mandatory=$false)] [string]$OutFile   = $null,
        [Parameter(Mandatory=$false)] [string]$Folder    = $null,
        [Parameter(Mandatory=$true)]  [string]$Token,
        [Parameter(Mandatory=$true)]  [bool]$DebugMode
    )
    if (-not $OutFile -or -not $Size) {
        $meta    = Get-FileInformationWithGraphAPI -DriveId $DriveId -DriveItemId $DriveItemId -Token $Token -DebugMode $DebugMode
        if (-not $OutFile) { $OutFile = $meta.name }
        if (-not $Size)    { $Size    = $meta.size }
    }
    if (-not $Size -or $Size -eq 0) {
        if ($DebugMode) { Write-Host "[DEBUG] Folder or empty — skipping download." -ForegroundColor Yellow }
        return $null
    }
    $dest = "$Folder$OutFile"
    $dlUrl = "https://graph.microsoft.com/v1.0/drives/$DriveId/items/$DriveItemId/content"
    try {
        # Use WebClient — STA-safe; Invoke-RestMethod -OutFile is not.
        $wc = New-Object System.Net.WebClient
        try {
            $wc.Headers.Add('Authorization', "Bearer $Token")
            $wc.DownloadFile($dlUrl, $dest)
        } finally { $wc.Dispose() }
        if ($DebugMode) { Write-Host "[DEBUG] Downloaded to: $dest" -ForegroundColor Green }
        return $true
    } catch {
        if ($DebugMode) { Write-Host "[DEBUG] Download error: $($_.Exception.Message)" -ForegroundColor Red }
        return $null
    }
}

# ══════════════════════════════════════════════════════════════════════════════
#  SCRIPT-SCOPE STATE
# ══════════════════════════════════════════════════════════════════════════════
$script:tokenInfo         = $null
$script:searchResults     = @()
$script:downloadFolder    = [Environment]::GetFolderPath('Desktop')
$script:debugMode         = $false
$script:recursive         = $false
$script:region            = 'EUR'
$script:sortColumn        = 0
$script:sortAscending     = $true
$script:selectedSiteUrl   = $null    # webUrl of the currently scoped SharePoint site
$script:selectedODUpn     = $null    # UPN of the currently scoped OneDrive user
$script:selectedODUrl     = $null    # webUrl of that drive (for search scoping)
$script:navHistory        = New-Object 'System.Collections.Generic.Stack[System.Object]'
$script:currentBrowseUrl  = $null    # URL of the last successfully browsed folder
$script:currentBrowseName = $null    # DisplayName of the last successfully browsed folder

# ── Colour palette ────────────────────────────────────────────────────────────
$clrAccent   = [System.Drawing.Color]::FromArgb(0,   120, 215)
$clrGreen    = [System.Drawing.Color]::FromArgb(16,  124, 16)
$clrRed      = [System.Drawing.Color]::FromArgb(196, 43,  28)
$clrGrayBg   = [System.Drawing.Color]::FromArgb(245, 245, 245)
$clrPanelBg  = [System.Drawing.Color]::FromArgb(250, 250, 250)
$clrDarkText = [System.Drawing.Color]::FromArgb(32,  32,  32)

# ══════════════════════════════════════════════════════════════════════════════
#  UI CONSTRUCTION — FORM
# ══════════════════════════════════════════════════════════════════════════════
$form               = New-Object System.Windows.Forms.Form
$form.Text          = 'SharePwned  ·  SharePoint / OneDrive Explorer'
$form.Size          = New-Object System.Drawing.Size(1280, 820)
$form.MinimumSize   = New-Object System.Drawing.Size(960,  620)
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$form.BackColor     = $clrGrayBg
$form.Font          = New-Object System.Drawing.Font('Segoe UI', 9)
$form.Icon          = [System.Drawing.SystemIcons]::Application

# ── UI builder helpers (scoped to Auth GroupBox) ──────────────────────────────
$_rowH = 28   # row-height unit

function New-AuthLabel([string]$text, [int]$x, [int]$w = 68, [int]$row = 1) {
    $l           = New-Object System.Windows.Forms.Label
    $l.Text      = $text
    $l.Location  = New-Object System.Drawing.Point($x, ($_rowH * $row + 3))
    $l.Size      = New-Object System.Drawing.Size($w, 20)
    $l.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    return $l
}
function New-AuthTextBox([string]$placeholder, [int]$x, [int]$w = 215, [bool]$isPassword = $false, [int]$row = 1) {
    $t                       = New-Object System.Windows.Forms.TextBox
    $t.Location              = New-Object System.Drawing.Point($x, ($_rowH * $row))
    $t.Size                  = New-Object System.Drawing.Size($w, 24)
    $t.UseSystemPasswordChar = $isPassword
    if (-not [string]::IsNullOrEmpty($placeholder)) {
        $script:_placeholderQueue.Add([PSCustomObject]@{ Ctrl = $t; Text = $placeholder }) | Out-Null
    }
    return $t
}
function New-AccentButton([string]$text, [int]$x, [int]$w = 80, [int]$h = 28, [int]$row = 1) {
    $b                           = New-Object System.Windows.Forms.Button
    $b.Text                      = $text
    $b.Location                  = New-Object System.Drawing.Point($x, ($row * $_rowH))
    $b.Size                      = New-Object System.Drawing.Size($w, $h)
    $b.BackColor                 = $clrAccent
    $b.ForeColor                 = [System.Drawing.Color]::White
    $b.FlatStyle                 = [System.Windows.Forms.FlatStyle]::Flat
    $b.FlatAppearance.BorderSize = 0
    $b.Font                      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $b.TextAlign                 = [System.Drawing.ContentAlignment]::MiddleCenter
    return $b
}

# ── TOP PANEL (Auth + Search) ─────────────────────────────────────────────────
$topPanel           = New-Object System.Windows.Forms.Panel
$topPanel.Dock      = [System.Windows.Forms.DockStyle]::Top
$topPanel.Height    = 168
$topPanel.BackColor = $clrPanelBg
$topPanel.Padding   = New-Object System.Windows.Forms.Padding(8, 6, 8, 4)

$grpAuth          = New-Object System.Windows.Forms.GroupBox
$grpAuth.Text     = 'Authentication'
$grpAuth.Font     = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$grpAuth.Location = New-Object System.Drawing.Point(8, 6)
$grpAuth.Size     = New-Object System.Drawing.Size(1240, 112)
$grpAuth.Anchor   = [System.Windows.Forms.AnchorStyles]::Left -bor
                    [System.Windows.Forms.AnchorStyles]::Right -bor
                    [System.Windows.Forms.AnchorStyles]::Top

# Row 1: TenantId / ClientId / Secret
$lblTenant     = New-AuthLabel    'Tenant ID:'    8   68  1
$txtTenant     = New-AuthTextBox  ''             80  215 $false 1
$lblClient     = New-AuthLabel    'Client ID:'  308   68  1
$txtClient     = New-AuthTextBox  ''            380  215 $false 1
$lblSecret     = New-AuthLabel    'Secret:'     605   55  1
$txtSecret     = New-AuthTextBox  ''            664  215 $true  1
# Row 2: Certificate thumbprint
$lblThumbprint = New-AuthLabel    'Certificat:'   8   68  2
$txtThumbprint = New-AuthTextBox  '  Thumbprint' 80  300 $false 2
# Row 3: Raw access token
$lblToken      = New-AuthLabel    'Token:'        8   68  3
$txtToken      = New-AuthTextBox  '  Access Token' 80 300 $true  3

$btnConnect    = New-AccentButton 'Connect'     1000  130  28  1

$grpAuth.Controls.AddRange(@(
    $lblTenant, $txtTenant, $lblClient, $txtClient, $lblSecret, $txtSecret,
    $lblThumbprint, $txtThumbprint, $lblToken, $txtToken,
    $btnConnect
))

# Search bar
$pnlSearch           = New-Object System.Windows.Forms.Panel
$pnlSearch.Location  = New-Object System.Drawing.Point(8, 122)
$pnlSearch.Size      = New-Object System.Drawing.Size(1240, 36)
$pnlSearch.Anchor    = [System.Windows.Forms.AnchorStyles]::Left -bor
                       [System.Windows.Forms.AnchorStyles]::Right -bor
                       [System.Windows.Forms.AnchorStyles]::Top

$lblSearch           = New-Object System.Windows.Forms.Label
$lblSearch.Text      = 'Search:'
$lblSearch.Location  = New-Object System.Drawing.Point(0, 8)
$lblSearch.Size      = New-Object System.Drawing.Size(52, 22)
$lblSearch.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight

$txtSearch           = New-Object System.Windows.Forms.TextBox
$txtSearch.Location  = New-Object System.Drawing.Point(58, 5)
$txtSearch.Size      = New-Object System.Drawing.Size(1000, 25)
$txtSearch.Anchor    = [System.Windows.Forms.AnchorStyles]::Left -bor
                       [System.Windows.Forms.AnchorStyles]::Right -bor
                       [System.Windows.Forms.AnchorStyles]::Top
$script:_placeholderQueue.Add([PSCustomObject]@{
    Ctrl = $txtSearch
    Text = 'Search all SharePoint / OneDrive  (e.g.  "password"   "confidential filetype:xlsx")'
}) | Out-Null

$chkRecursive          = New-Object System.Windows.Forms.CheckBox
$chkRecursive.Text     = 'Recursive'
$chkRecursive.Location = New-Object System.Drawing.Point(1068, 7)
$chkRecursive.Size     = New-Object System.Drawing.Size(82, 22)
$chkRecursive.Anchor   = [System.Windows.Forms.AnchorStyles]::Right -bor
                         [System.Windows.Forms.AnchorStyles]::Top

$btnSearch             = New-Object System.Windows.Forms.Button
$btnSearch.Text        = 'Search All'
$btnSearch.Location    = New-Object System.Drawing.Point(1154, 3)
$btnSearch.Size        = New-Object System.Drawing.Size(86, 28)
$btnSearch.BackColor   = $clrGreen
$btnSearch.ForeColor   = [System.Drawing.Color]::White
$btnSearch.FlatStyle   = [System.Windows.Forms.FlatStyle]::Flat
$btnSearch.FlatAppearance.BorderSize = 0
$btnSearch.Font        = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$btnSearch.Anchor      = [System.Windows.Forms.AnchorStyles]::Right -bor
                         [System.Windows.Forms.AnchorStyles]::Top

$pnlSearch.Controls.AddRange(@($lblSearch, $txtSearch, $chkRecursive, $btnSearch))
$topPanel.Controls.AddRange(@($grpAuth, $pnlSearch))

# ── OUTER SPLIT (Sites | Results + Preview) ───────────────────────────────────
$splitOuter               = New-Object System.Windows.Forms.SplitContainer
$splitOuter.Dock          = [System.Windows.Forms.DockStyle]::Fill
$splitOuter.Orientation   = [System.Windows.Forms.Orientation]::Vertical
$splitOuter.SplitterWidth = 5
$splitOuter.Panel1MinSize = 160
$splitOuter.Panel2MinSize = 480
$splitOuter.BackColor     = [System.Drawing.Color]::Silver

# ── INNER SPLIT (Results | Preview) ──────────────────────────────────────────
$splitMain               = New-Object System.Windows.Forms.SplitContainer
$splitMain.Dock          = [System.Windows.Forms.DockStyle]::Fill
$splitMain.Orientation   = [System.Windows.Forms.Orientation]::Vertical
$splitMain.SplitterWidth = 5
$splitMain.Panel1MinSize = 300
$splitMain.Panel2MinSize = 260
$splitMain.BackColor     = [System.Drawing.Color]::Silver

# ── LISTVIEW PANEL (nav toolbar above + list below) ───────────────────────────
$pnlListHost             = New-Object System.Windows.Forms.Panel
$pnlListHost.Dock        = [System.Windows.Forms.DockStyle]::Fill

$pnlNavToolbar           = New-Object System.Windows.Forms.Panel
$pnlNavToolbar.Dock      = [System.Windows.Forms.DockStyle]::Top
$pnlNavToolbar.Height    = 30
$pnlNavToolbar.BackColor = [System.Drawing.Color]::FromArgb(240, 240, 240)
$pnlNavToolbar.Padding   = New-Object System.Windows.Forms.Padding(2, 2, 2, 2)

$btnNavBack                  = New-Object System.Windows.Forms.Button
$btnNavBack.Text             = ([char]0x2190) + '  Back'
$btnNavBack.Dock             = [System.Windows.Forms.DockStyle]::Left
$btnNavBack.Width            = 80
$btnNavBack.FlatStyle        = [System.Windows.Forms.FlatStyle]::Flat
$btnNavBack.FlatAppearance.BorderSize = 1
$btnNavBack.Font             = New-Object System.Drawing.Font('Segoe UI', 8.5)
$btnNavBack.Enabled          = $false

$lblNavPath                  = New-Object System.Windows.Forms.Label
$lblNavPath.Dock             = [System.Windows.Forms.DockStyle]::Fill
$lblNavPath.Font             = New-Object System.Drawing.Font('Segoe UI', 8)
$lblNavPath.ForeColor        = [System.Drawing.Color]::FromArgb(80, 80, 80)
$lblNavPath.TextAlign        = [System.Drawing.ContentAlignment]::MiddleLeft
$lblNavPath.Padding          = New-Object System.Windows.Forms.Padding(6, 0, 0, 0)
$lblNavPath.Text             = ''

$pnlNavToolbar.Controls.Add($lblNavPath)
$pnlNavToolbar.Controls.Add($btnNavBack)

$listView               = New-Object System.Windows.Forms.ListView
$listView.Dock          = [System.Windows.Forms.DockStyle]::Fill
$listView.View          = [System.Windows.Forms.View]::Details
$listView.FullRowSelect = $true
$listView.GridLines     = $true
$listView.MultiSelect   = $false
$listView.HideSelection = $false
$listView.Font          = New-Object System.Drawing.Font('Consolas', 8.5)
$listView.BackColor     = [System.Drawing.Color]::White

foreach ($colDef in @(
    @{ Text = 'Name';                      Width = 280; Align = 'Left'  }
    @{ Text = 'Size';                      Width =  75; Align = 'Right' }
    @{ Text = 'Last Modified';             Width = 145; Align = 'Left'  }
    @{ Text = 'SharePoint / OneDrive URL'; Width = 500; Align = 'Left'  }
    @{ Text = 'Summary';                   Width = 300; Align = 'Left'  }
)) {
    $ch           = New-Object System.Windows.Forms.ColumnHeader
    $ch.Text      = $colDef.Text
    $ch.Width     = $colDef.Width
    $ch.TextAlign = [System.Windows.Forms.HorizontalAlignment]::($colDef.Align)
    $listView.Columns.Add($ch) | Out-Null
}

$pnlListHost.Controls.Add($listView)
$pnlListHost.Controls.Add($pnlNavToolbar)
$splitMain.Panel1.Controls.Add($pnlListHost)

# ── PREVIEW PANEL ─────────────────────────────────────────────────────────────
$pnlPreview              = New-Object System.Windows.Forms.Panel
$pnlPreview.Dock         = [System.Windows.Forms.DockStyle]::Fill
$pnlPreview.Padding      = New-Object System.Windows.Forms.Padding(6)
$pnlPreview.BackColor    = $clrPanelBg

$pnlPreviewHeader        = New-Object System.Windows.Forms.Panel
$pnlPreviewHeader.Dock   = [System.Windows.Forms.DockStyle]::Top
$pnlPreviewHeader.Height = 36
$pnlPreviewHeader.BackColor = $clrAccent
$pnlPreviewHeader.Padding   = New-Object System.Windows.Forms.Padding(8, 0, 4, 0)

$lblPreviewTitle           = New-Object System.Windows.Forms.Label
$lblPreviewTitle.Dock      = [System.Windows.Forms.DockStyle]::Fill
$lblPreviewTitle.Text      = 'File Preview'
$lblPreviewTitle.ForeColor = [System.Drawing.Color]::White
$lblPreviewTitle.Font      = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$lblPreviewTitle.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$pnlPreviewHeader.Controls.Add($lblPreviewTitle)

$rtbPreview              = New-Object System.Windows.Forms.RichTextBox
$rtbPreview.Dock         = [System.Windows.Forms.DockStyle]::Fill
$rtbPreview.ReadOnly     = $true
$rtbPreview.BackColor    = [System.Drawing.Color]::White
$rtbPreview.Font         = New-Object System.Drawing.Font('Consolas', 9)
$rtbPreview.ScrollBars   = [System.Windows.Forms.RichTextBoxScrollBars]::Vertical
$rtbPreview.BorderStyle  = [System.Windows.Forms.BorderStyle]::None
$rtbPreview.Text         = "`r`n  Select a file from the list to preview its details here."

$pnlPreviewActions           = New-Object System.Windows.Forms.Panel
$pnlPreviewActions.Dock      = [System.Windows.Forms.DockStyle]::Bottom
$pnlPreviewActions.Height    = 42
$pnlPreviewActions.BackColor = $clrPanelBg
$pnlPreviewActions.Padding   = New-Object System.Windows.Forms.Padding(4)

$btnDownload                          = New-Object System.Windows.Forms.Button
$btnDownload.Text                     = '⬇  Download'
$btnDownload.Dock                     = [System.Windows.Forms.DockStyle]::Left
$btnDownload.Width                    = 130
$btnDownload.BackColor                = $clrAccent
$btnDownload.ForeColor                = [System.Drawing.Color]::White
$btnDownload.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnDownload.FlatAppearance.BorderSize = 0
$btnDownload.Font                     = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$btnDownload.Enabled                  = $false

$btnOpenBrowser                          = New-Object System.Windows.Forms.Button
$btnOpenBrowser.Text                     = '🌐  Open in Browser'
$btnOpenBrowser.Dock                     = [System.Windows.Forms.DockStyle]::Left
$btnOpenBrowser.Width                    = 150
$btnOpenBrowser.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnOpenBrowser.FlatAppearance.BorderColor = $clrAccent
$btnOpenBrowser.ForeColor                = $clrAccent
$btnOpenBrowser.Font                     = New-Object System.Drawing.Font('Segoe UI', 9)
$btnOpenBrowser.Enabled                  = $false

$btnCopyUrl                          = New-Object System.Windows.Forms.Button
$btnCopyUrl.Text                     = '📋  Copy URL'
$btnCopyUrl.Dock                     = [System.Windows.Forms.DockStyle]::Left
$btnCopyUrl.Width                    = 110
$btnCopyUrl.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnCopyUrl.FlatAppearance.BorderColor = [System.Drawing.Color]::Gray
$btnCopyUrl.Font                     = New-Object System.Drawing.Font('Segoe UI', 9)
$btnCopyUrl.Enabled                  = $false

# Dock::Left stacks right-to-left — add in reverse desired display order
$pnlPreviewActions.Controls.Add($btnCopyUrl)
$pnlPreviewActions.Controls.Add($btnOpenBrowser)
$pnlPreviewActions.Controls.Add($btnDownload)

$pnlPreview.Controls.Add($rtbPreview)
$pnlPreview.Controls.Add($pnlPreviewHeader)
$pnlPreview.Controls.Add($pnlPreviewActions)
$splitMain.Panel2.Controls.Add($pnlPreview)

# ── LEFT PANEL — TabControl ───────────────────────────────────────────────────
$tcLeftPanel          = New-Object System.Windows.Forms.TabControl
$tcLeftPanel.Dock     = [System.Windows.Forms.DockStyle]::Fill
$tcLeftPanel.Font     = New-Object System.Drawing.Font('Segoe UI', 8.5)
$tcLeftPanel.ItemSize = New-Object System.Drawing.Size(0, 24)

# -- Sites tab --
$tabSites                       = New-Object System.Windows.Forms.TabPage
$tabSites.Text                  = 'Sites'
$tabSites.Padding               = New-Object System.Windows.Forms.Padding(0)
$tabSites.UseVisualStyleBackColor = $true

$pnlSites           = New-Object System.Windows.Forms.Panel
$pnlSites.Dock      = [System.Windows.Forms.DockStyle]::Fill
$pnlSites.BackColor = $clrPanelBg

$pnlSitesHeader           = New-Object System.Windows.Forms.Panel
$pnlSitesHeader.Dock      = [System.Windows.Forms.DockStyle]::Top
$pnlSitesHeader.Height    = 36
$pnlSitesHeader.BackColor = $clrAccent
$pnlSitesHeader.Padding   = New-Object System.Windows.Forms.Padding(8, 0, 2, 0)

$lblSitesTitle           = New-Object System.Windows.Forms.Label
$lblSitesTitle.Dock      = [System.Windows.Forms.DockStyle]::Fill
$lblSitesTitle.Text      = 'SharePoint Sites'
$lblSitesTitle.ForeColor = [System.Drawing.Color]::White
$lblSitesTitle.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$lblSitesTitle.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft

$btnLoadSites                          = New-Object System.Windows.Forms.Button
$btnLoadSites.Text                     = [char]0x21BA
$btnLoadSites.Dock                     = [System.Windows.Forms.DockStyle]::Right
$btnLoadSites.Width                    = 32
$btnLoadSites.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnLoadSites.FlatAppearance.BorderSize = 0
$btnLoadSites.ForeColor                = [System.Drawing.Color]::White
$btnLoadSites.BackColor                = $clrAccent
$btnLoadSites.Font                     = New-Object System.Drawing.Font('Segoe UI', 12)

$pnlSitesHeader.Controls.Add($lblSitesTitle)
$pnlSitesHeader.Controls.Add($btnLoadSites)

$pnlSiteFilter           = New-Object System.Windows.Forms.Panel
$pnlSiteFilter.Dock      = [System.Windows.Forms.DockStyle]::Top
$pnlSiteFilter.Height    = 30
$pnlSiteFilter.BackColor = $clrPanelBg
$pnlSiteFilter.Padding   = New-Object System.Windows.Forms.Padding(4, 4, 4, 2)

$txtSiteFilter              = New-Object System.Windows.Forms.TextBox
$txtSiteFilter.Dock         = [System.Windows.Forms.DockStyle]::Fill
$txtSiteFilter.Font         = New-Object System.Drawing.Font('Segoe UI', 9)
$txtSiteFilter.BorderStyle  = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:_placeholderQueue.Add([PSCustomObject]@{ Ctrl = $txtSiteFilter; Text = 'Filter sites…' }) | Out-Null
$pnlSiteFilter.Controls.Add($txtSiteFilter)

$tvSites                  = New-Object System.Windows.Forms.TreeView
$tvSites.Dock             = [System.Windows.Forms.DockStyle]::Fill
$tvSites.BackColor        = [System.Drawing.Color]::White
$tvSites.Font             = New-Object System.Drawing.Font('Segoe UI', 9)
$tvSites.BorderStyle      = [System.Windows.Forms.BorderStyle]::None
$tvSites.ShowLines        = $false
$tvSites.ShowPlusMinus    = $false
$tvSites.FullRowSelect    = $true
$tvSites.HideSelection    = $false
$tvSites.ShowNodeToolTips = $true

$nodeAllSites          = New-Object System.Windows.Forms.TreeNode
$nodeAllSites.Text     = '[All Sites — global search]'
$nodeAllSites.ToolTipText = 'Search across all sites (no scope filter)'
$nodeAllSites.Tag      = '__GLOBAL__'
$nodeAllSites.NodeFont = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Italic)
$tvSites.Nodes.Add($nodeAllSites) | Out-Null

$pnlSitesFooter           = New-Object System.Windows.Forms.Panel
$pnlSitesFooter.Dock      = [System.Windows.Forms.DockStyle]::Bottom
$pnlSitesFooter.Height    = 34
$pnlSitesFooter.BackColor = $clrPanelBg
$pnlSitesFooter.Padding   = New-Object System.Windows.Forms.Padding(4, 3, 4, 3)

$btnSearchInSite                          = New-Object System.Windows.Forms.Button
$btnSearchInSite.Text                     = 'Search in Site'
$btnSearchInSite.Dock                     = [System.Windows.Forms.DockStyle]::Fill
$btnSearchInSite.BackColor                = $clrAccent
$btnSearchInSite.ForeColor                = [System.Drawing.Color]::White
$btnSearchInSite.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnSearchInSite.FlatAppearance.BorderSize = 0
$btnSearchInSite.Font                     = New-Object System.Drawing.Font('Segoe UI', 8.5, [System.Drawing.FontStyle]::Bold)
$btnSearchInSite.Enabled                  = $false
$pnlSitesFooter.Controls.Add($btnSearchInSite)

$pnlSites.Controls.Add($tvSites)
$pnlSites.Controls.Add($pnlSiteFilter)
$pnlSites.Controls.Add($pnlSitesHeader)
$pnlSites.Controls.Add($pnlSitesFooter)
$tabSites.Controls.Add($pnlSites)

# -- OneDrive tab --
$tabOneDrive                       = New-Object System.Windows.Forms.TabPage
$tabOneDrive.Text                  = 'OneDrive'
$tabOneDrive.Padding               = New-Object System.Windows.Forms.Padding(0)
$tabOneDrive.UseVisualStyleBackColor = $true

$pnlOneDrive           = New-Object System.Windows.Forms.Panel
$pnlOneDrive.Dock      = [System.Windows.Forms.DockStyle]::Fill
$pnlOneDrive.BackColor = $clrPanelBg

$pnlODHeader           = New-Object System.Windows.Forms.Panel
$pnlODHeader.Dock      = [System.Windows.Forms.DockStyle]::Top
$pnlODHeader.Height    = 36
$pnlODHeader.BackColor = $clrAccent
$pnlODHeader.Padding   = New-Object System.Windows.Forms.Padding(8, 0, 2, 0)

$lblODTitle           = New-Object System.Windows.Forms.Label
$lblODTitle.Dock      = [System.Windows.Forms.DockStyle]::Fill
$lblODTitle.Text      = 'OneDrive'
$lblODTitle.ForeColor = [System.Drawing.Color]::White
$lblODTitle.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$lblODTitle.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$pnlODHeader.Controls.Add($lblODTitle)

$pnlODInput           = New-Object System.Windows.Forms.Panel
$pnlODInput.Dock      = [System.Windows.Forms.DockStyle]::Top
$pnlODInput.Height    = 32
$pnlODInput.BackColor = $clrPanelBg
$pnlODInput.Padding   = New-Object System.Windows.Forms.Padding(4, 4, 4, 2)

$btnBrowseOD                          = New-Object System.Windows.Forms.Button
$btnBrowseOD.Text                     = [char]0x21BA
$btnBrowseOD.Dock                     = [System.Windows.Forms.DockStyle]::Right
$btnBrowseOD.Width                    = 28
$btnBrowseOD.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnBrowseOD.FlatAppearance.BorderSize = 0
$btnBrowseOD.BackColor                = $clrAccent
$btnBrowseOD.ForeColor                = [System.Drawing.Color]::White
$btnBrowseOD.Font                     = New-Object System.Drawing.Font('Segoe UI', 10)

$txtODUser             = New-Object System.Windows.Forms.TextBox
$txtODUser.Dock        = [System.Windows.Forms.DockStyle]::Fill
$txtODUser.Font        = New-Object System.Drawing.Font('Segoe UI', 9)
$txtODUser.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:_placeholderQueue.Add([PSCustomObject]@{ Ctrl = $txtODUser; Text = 'user@domain.com' }) | Out-Null

$pnlODInput.Controls.Add($txtODUser)
$pnlODInput.Controls.Add($btnBrowseOD)

$tvOneDrive                  = New-Object System.Windows.Forms.TreeView
$tvOneDrive.Dock             = [System.Windows.Forms.DockStyle]::Fill
$tvOneDrive.BackColor        = [System.Drawing.Color]::White
$tvOneDrive.Font             = New-Object System.Drawing.Font('Segoe UI', 9)
$tvOneDrive.BorderStyle      = [System.Windows.Forms.BorderStyle]::None
$tvOneDrive.ShowLines        = $false
$tvOneDrive.ShowPlusMinus    = $false
$tvOneDrive.FullRowSelect    = $true
$tvOneDrive.HideSelection    = $false
$tvOneDrive.ShowNodeToolTips = $true

$nodeAllOD          = New-Object System.Windows.Forms.TreeNode
$nodeAllOD.Text     = '[Global — all sources]'
$nodeAllOD.ToolTipText = 'Clear OneDrive scope and search globally'
$nodeAllOD.Tag      = '__GLOBAL__'
$nodeAllOD.NodeFont = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Italic)
$tvOneDrive.Nodes.Add($nodeAllOD) | Out-Null

$pnlOneDrive.Controls.Add($tvOneDrive)
$pnlOneDrive.Controls.Add($pnlODInput)
$pnlOneDrive.Controls.Add($pnlODHeader)
$tabOneDrive.Controls.Add($pnlOneDrive)

$tcLeftPanel.TabPages.AddRange(@($tabSites, $tabOneDrive))
$splitOuter.Panel1.Controls.Add($tcLeftPanel)
$splitOuter.Panel2.Controls.Add($splitMain)

# ── STATUS BAR ────────────────────────────────────────────────────────────────
$statusStrip           = New-Object System.Windows.Forms.StatusStrip
$statusStrip.BackColor = $clrGrayBg
$statusStrip.SizingGrip = $true

$statusLabel              = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusLabel.Text         = 'Not connected.  ·  Authentication required before searching.'
$statusLabel.Spring       = $true
$statusLabel.TextAlign    = [System.Drawing.ContentAlignment]::MiddleLeft
$statusLabel.ForeColor    = $clrDarkText

$statusRegion             = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusRegion.Text        = 'Region: EUR'
$statusRegion.BorderSides = [System.Windows.Forms.ToolStripStatusLabelBorderSides]::Left
$statusRegion.ForeColor   = [System.Drawing.Color]::Gray

$statusResultCount             = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusResultCount.Text        = 'Results: 0'
$statusResultCount.BorderSides = [System.Windows.Forms.ToolStripStatusLabelBorderSides]::Left
$statusResultCount.ForeColor   = [System.Drawing.Color]::Gray

$statusProgress                       = New-Object System.Windows.Forms.ToolStripProgressBar
$statusProgress.Width                 = 140
$statusProgress.Style                 = [System.Windows.Forms.ProgressBarStyle]::Marquee
$statusProgress.Visible               = $false
$statusProgress.MarqueeAnimationSpeed = 30

$statusStrip.Items.AddRange(@($statusLabel, $statusRegion, $statusResultCount, $statusProgress))

# ── MENU STRIP ────────────────────────────────────────────────────────────────
$menuStrip           = New-Object System.Windows.Forms.MenuStrip
$menuStrip.BackColor = $clrPanelBg

$menuFile            = New-Object System.Windows.Forms.ToolStripMenuItem('File')
$miSetDownloadFolder = New-Object System.Windows.Forms.ToolStripMenuItem('Set Download Folder…')
$miExportResults     = New-Object System.Windows.Forms.ToolStripMenuItem('Export Results to CSV…')
$miSep1              = New-Object System.Windows.Forms.ToolStripSeparator
$miExit              = New-Object System.Windows.Forms.ToolStripMenuItem('Exit')
$menuFile.DropDownItems.AddRange(@($miSetDownloadFolder, $miExportResults, $miSep1, $miExit))

$menuSettings        = New-Object System.Windows.Forms.ToolStripMenuItem('Settings')
$miRegion            = New-Object System.Windows.Forms.ToolStripMenuItem('Set Region…')
$miDebug             = New-Object System.Windows.Forms.ToolStripMenuItem('Debug Mode')
$miDebug.CheckOnClick = $true
$miSepSettings       = New-Object System.Windows.Forms.ToolStripSeparator
$miPaging            = New-Object System.Windows.Forms.ToolStripMenuItem('Enable Paging (fetch all pages)')
$miPaging.CheckOnClick = $true
$miPaging.ToolTipText  = 'Fetches all available result pages. May be slow.'
$menuSettings.DropDownItems.AddRange(@($miRegion, $miDebug, $miSepSettings, $miPaging))

$menuHelp   = New-Object System.Windows.Forms.ToolStripMenuItem('Help')
$miAbout    = New-Object System.Windows.Forms.ToolStripMenuItem('About SharePwned GUI')
$menuHelp.DropDownItems.Add($miAbout) | Out-Null

$menuStrip.Items.AddRange(@($menuFile, $menuSettings, $menuHelp))

# ── CONTEXT MENU on ListView ──────────────────────────────────────────────────
$ctxMenu        = New-Object System.Windows.Forms.ContextMenuStrip
$ctxDownload    = New-Object System.Windows.Forms.ToolStripMenuItem('⬇  Download')
$ctxOpenBrowser = New-Object System.Windows.Forms.ToolStripMenuItem('🌐  Open in Browser')
$ctxCopyUrl     = New-Object System.Windows.Forms.ToolStripMenuItem('📋  Copy URL')
$ctxCopyName    = New-Object System.Windows.Forms.ToolStripMenuItem('📋  Copy Filename')
$ctxMenu.Items.AddRange(@($ctxDownload, $ctxOpenBrowser, $ctxCopyUrl, $ctxCopyName))
$listView.ContextMenuStrip = $ctxMenu

# ── ASSEMBLE FORM ─────────────────────────────────────────────────────────────
$form.Controls.Add($splitOuter)
$form.Controls.Add($topPanel)
$form.Controls.Add($statusStrip)
$form.Controls.Add($menuStrip)
$form.MainMenuStrip = $menuStrip

# ══════════════════════════════════════════════════════════════════════════════
#  API LAYER — pure Graph API calls; no direct UI side-effects
# ══════════════════════════════════════════════════════════════════════════════

function Get-AuthHeaders {
    <#
    .SYNOPSIS Returns a Hashtable ready for use as -Headers in Invoke-RestMethod.
    #>
    param([string]$Token, [switch]$NoContentType)
    $h = @{ 'Authorization' = "Bearer $Token" }
    if (-not $NoContentType) { $h['Content-Type'] = 'application/json' }
    return $h
}

function Invoke-TokenRefresh {
    <#
    .SYNOPSIS Refreshes $script:tokenInfo from UI credential fields via Update-AccessToken.
    Silently no-ops if the token is still valid or if Update-AccessToken throws.
    #>
    $tc = $txtTenant.Text.Trim()
    $cc = $txtClient.Text.Trim()
    $sc = $txtSecret.Text.Trim()
    $th = $txtThumbprint.Text.Trim()
    try {
        $script:tokenInfo = Update-AccessToken `
            -TenantId              $tc `
            -ClientId              $cc `
            -ClientSecret          $sc `
            -CertificateThumbprint $th `
            -TokenInfo             $script:tokenInfo `
            -DebugMode             $script:debugMode
    } catch { }
}

function Get-AllSharePointSites {
    <#
    .SYNOPSIS Returns all SharePoint sites visible to the token (follows @odata.nextLink).
    #>
    param([string]$Token)
    $headers = Get-AuthHeaders -Token $Token
    $url     = 'https://graph.microsoft.com/v1.0/sites?search=*'
    $result  = @()
    do {
        $resp    = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -ErrorAction Stop
        $result += $resp.value
        $url     = $resp.'@odata.nextLink'
    } while ($url)
    return $result
}

function Get-ItemChildren {
    <#
    .SYNOPSIS Fetches the direct children of a drive item by URL.
    #>
    param([string]$ChildrenUrl, [string]$Token)
    $resp = Invoke-RestMethod -Uri $ChildrenUrl -Headers (Get-AuthHeaders -Token $Token) `
                              -Method Get -ErrorAction Stop
    if ($resp.value) { return @($resp.value) } else { return @() }
}

function Get-FileDownloadUrl {
    <#
    .SYNOPSIS Returns a pre-authenticated CDN download URL for a drive item.
    Falls back to the Graph /content URL if the CDN URL is unavailable.
    NOTE: Callers MUST use System.Net.WebClient for the actual byte transfer.
    Invoke-RestMethod -OutFile crashes in STA apartments (0xC0000005).
    #>
    param([string]$DriveId, [string]$ItemId, [string]$Token)
    $metaUrl = "https://graph.microsoft.com/v1.0/drives/$DriveId/items/$ItemId" +
               '?$select=name,size,@microsoft.graph.downloadUrl'
    $meta    = Invoke-RestMethod -Uri $metaUrl -Headers (Get-AuthHeaders -Token $Token -NoContentType) `
                                 -Method Get -ErrorAction Stop
    $dlUrl   = $meta.'@microsoft.graph.downloadUrl'
    if (-not $dlUrl) {
        $dlUrl = "https://graph.microsoft.com/v1.0/drives/$DriveId/items/$ItemId/content"
    }
    return $dlUrl
}

function Get-TextExtractFromSearch {
    <#
    .SYNOPSIS Fetches a text extract / summary for a file via the Graph Search API.
    Returns $null if no matching result is found.
    #>
    param([string]$WebUrl, [string]$FileName, [string]$Token)
    $safeUrl = $WebUrl -replace '"', '\"'
    $body    = @"
{
    "requests": [{
        "entityTypes": ["driveItem"],
        "query": { "queryString": "path:\"$safeUrl\"" },
        "fields": ["name","summary","webUrl","id"],
        "from": 0, "size": 5
    }]
}
"@
    try {
        $resp = Invoke-RestMethod -Uri 'https://graph.microsoft.com/v1.0/search/query' `
                    -Method Post -Headers (Get-AuthHeaders -Token $Token) -Body $body -ErrorAction Stop
        $hits = $resp.value[0].hitsContainers[0].hits
        if (-not $hits) { return $null }
        foreach ($hit in $hits) {
            if ($hit.resource.webUrl -eq $WebUrl -or $hit.resource.name -eq $FileName) {
                return $hit.summary
            }
        }
        return $hits[0].summary
    } catch { return $null }
}

# ══════════════════════════════════════════════════════════════════════════════
#  UI HELPER LAYER — update form controls; may call API layer functions
# ══════════════════════════════════════════════════════════════════════════════

function Format-FileSize([long]$bytes) {
    if ($null -eq $bytes -or $bytes -eq 0) { return '0 B' }
    if ($bytes -lt 1KB) { return "$bytes B" }
    elseif ($bytes -lt 1MB) { return '{0:N1} KB' -f ($bytes / 1KB) }
    elseif ($bytes -lt 1GB) { return '{0:N1} MB' -f ($bytes / 1MB) }
    else                    { return '{0:N2} GB' -f ($bytes / 1GB) }
}

function Get-FileTypeIcon([string]$Name) {
    switch ([System.IO.Path]::GetExtension($Name).ToLower()) {
        { $_ -in '.pdf' }                                       { return '📄' }
        { $_ -in '.doc','.docx','.odt' }                        { return '📝' }
        { $_ -in '.xls','.xlsx','.csv','.ods' }                 { return '📊' }
        { $_ -in '.ppt','.pptx','.odp' }                        { return '📋' }
        { $_ -in '.txt','.log','.md' }                          { return '📃' }
        { $_ -in '.zip','.7z','.rar','.tar','.gz' }             { return '🗜' }
        { $_ -in '.ps1','.sh','.bat','.cmd' }                   { return '⚙' }
        { $_ -in '.jpg','.jpeg','.png','.gif','.bmp','.svg','.webp' } { return '🖼' }
        { $_ -in '.mp4','.avi','.mov','.mkv','.wmv' }           { return '🎬' }
        { $_ -in '.mp3','.wav','.flac','.aac' }                 { return '🎵' }
        { $_ -in '.json','.xml','.yaml','.yml','.toml' }        { return '🔧' }
        { $_ -in '.exe','.msi','.dll','.bin' }                  { return '⚡' }
        { $_ -in '.pfx','.pem','.key','.crt','.cer' }           { return '🔑' }
        default                                                  { return '📁' }
    }
}

function Update-Status {
    param([string]$Message, [bool]$Busy = $false, [System.Drawing.Color]$Color = $clrDarkText)
    $statusLabel.Text       = $Message
    $statusLabel.ForeColor  = $Color
    $statusProgress.Visible = $Busy
    $statusStrip.Refresh()
    [System.Windows.Forms.Application]::DoEvents()
}

function Clear-NavigationState {
    <# Resets browse history, breadcrumb label and Back button. #>
    $script:navHistory.Clear()
    $script:currentBrowseUrl  = $null
    $script:currentBrowseName = $null
    $btnNavBack.Enabled       = $false
    $lblNavPath.Text          = ''
}

function Set-ItemActionButtons {
    <# Enables / disables preview-panel and context-menu buttons based on item type. #>
    param([PSCustomObject]$Item)
    $isFolder = $Item.PSObject.Properties['_IsFolder'] -and $Item._IsFolder
    $hasUrl   = $null -ne $Item.WebUrl -and $Item.WebUrl.Length -gt 0
    $btnDownload.Enabled    = -not $isFolder
    $btnOpenBrowser.Enabled = $hasUrl
    $btnCopyUrl.Enabled     = $hasUrl
    $ctxDownload.Enabled    = -not $isFolder
    $ctxOpenBrowser.Enabled = $hasUrl
    $ctxCopyUrl.Enabled     = $hasUrl
    $ctxCopyName.Enabled    = $true
}

function New-GlobalTreeNode {
    <# Returns a styled italic sentinel node for "global / all sources". #>
    param([string]$Label, [string]$Tip)
    $n             = New-Object System.Windows.Forms.TreeNode
    $n.Text        = $Label
    $n.ToolTipText = $Tip
    $n.Tag         = '__GLOBAL__'
    $n.NodeFont    = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Italic)
    return $n
}

function Add-SiteTreeNode {
    <# Creates a TreeNode for a SharePoint site with a dummy expander child. #>
    param($Site)
    $node             = New-Object System.Windows.Forms.TreeNode
    $node.Text        = if ($Site.displayName) { $Site.displayName } else { $Site.name }
    $node.ToolTipText = $Site.webUrl
    $node.Tag         = @{ Kind = 'site'; SiteId = $Site.id; WebUrl = $Site.webUrl }
    $dummy            = New-Object System.Windows.Forms.TreeNode '[… double-click to browse]'
    $dummy.Tag        = '__DUMMY__'
    $node.Nodes.Add($dummy) | Out-Null
    return $node
}

function Resolve-HttpError {
    <# Returns a human-readable hint string for a common HTTP error. #>
    param([System.Exception]$Exception, [string]$Name = '')
    $code = 0
    if ($null -ne $Exception.Response) {
        try { $code = [int]$Exception.Response.StatusCode } catch {}
    }
    if ($code -eq 0 -and $null -ne $Exception.InnerException -and $null -ne $Exception.InnerException.Response) {
        try { $code = [int]$Exception.InnerException.Response.StatusCode } catch {}
    }
    $msg = $Exception.Message
    switch ($code) {
        403     { return 'Access denied (403) — the app may lack Files.Read.All or Sites.Read.All.' }
        401     { return 'Unauthorized (401) — token may have expired. Try reconnecting.' }
        404     { return "'$Name' has no default document library or was not found (404)." }
        default {
            if ($msg -match '403|Forbidden|AccessDenied') { return 'Access denied — check app permissions.' }
            if ($msg -match '401|Unauthorized')           { return 'Unauthorized — try reconnecting.' }
            if ($msg -match '404|itemNotFound')           { return "'$Name' was not found." }
            if ($code) { return "Browse failed (HTTP $code): $msg" } else { return "Browse failed: $msg" }
        }
    }
}

function Populate-ListView {
    param([array]$Results)
    $listView.BeginUpdate()
    $listView.Items.Clear()
    if ($Results -and $Results.Count -gt 0) {
        foreach ($item in $Results) {
            $icon = if ($item.PSObject.Properties['_IsFolder'] -and $item._IsFolder) {
                        [System.Char]::ConvertFromUtf32(0x1F4C2)
                    } else {
                        Get-FileTypeIcon $item.Name
                    }
            $lvi = New-Object System.Windows.Forms.ListViewItem("$icon  $($item.Name)")
            $lvi.SubItems.Add((Format-FileSize ([long]$item.Size)))   | Out-Null
            $lvi.SubItems.Add(([string]$item.LastModifiedDateTime))   | Out-Null
            $lvi.SubItems.Add($item.WebUrl)                           | Out-Null
            $lvi.SubItems.Add($item.Summary)                          | Out-Null
            $lvi.Tag = $item
            $listView.Items.Add($lvi) | Out-Null
        }
        $statusResultCount.Text = "Results: $($Results.Count)"
        Update-Status "  $($Results.Count) result(s) found." $false $clrGreen
    } else {
        $statusResultCount.Text = 'Results: 0'
        Update-Status '  No results found.' $false ([System.Drawing.Color]::DarkOrange)
    }
    $listView.EndUpdate()
}

function Get-SelectedItem {
    $sel = $listView.SelectedItems
    if ($sel.Count -gt 0) { return $sel[0].Tag }
    return $null
}

function Show-Preview {
    param([PSCustomObject]$Item)
    if (-not $Item) { return }

    Set-ItemActionButtons -Item $Item

    if ($Item.PSObject.Properties['_IsFolder'] -and $Item._IsFolder) {
        $lblPreviewTitle.Text = "$([System.Char]::ConvertFromUtf32(0x1F4C2))  $($Item.Name)"
        $rtbPreview.Text      = "`r`n  This is a folder.`r`n`r`n  Double-click it in the list to navigate into it."
        return
    }

    $lblPreviewTitle.Text = "$(Get-FileTypeIcon $Item.Name)  $($Item.Name)"

    # ── Phase 1 — render immediately with data already in hand ────────────
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine(' ┌─────────────────────────────────────────┐')
    $null = $sb.AppendLine(' │  FILE DETAILS                           │')
    $null = $sb.AppendLine(' └─────────────────────────────────────────┘')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine("  Name      :  $($Item.Name)")
    $null = $sb.AppendLine("  Size      :  $(Format-FileSize ([long]$Item.Size))")
    $null = $sb.AppendLine("  Modified  :  $($Item.LastModifiedDateTime)")
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine(' ┌─────────────────────────────────────────┐')
    $null = $sb.AppendLine(' │  LOCATION                               │')
    $null = $sb.AppendLine(' └─────────────────────────────────────────┘')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine("  URL       :  $($Item.WebUrl)")
    $null = $sb.AppendLine("  Drive ID  :  $($Item.DriveID)")
    $null = $sb.AppendLine("  Item ID   :  $($Item.ID)")
    $null = $sb.AppendLine('')

    if ($Item.Summary) {
        $null = $sb.AppendLine(' ┌─────────────────────────────────────────┐')
        $null = $sb.AppendLine(' │  SHAREPOINT TEXT EXTRACT                │')
        $null = $sb.AppendLine(' └─────────────────────────────────────────┘')
        $null = $sb.AppendLine('')
        $clean = $Item.Summary -replace '<[^>]+>','' -replace '&lt;','<' -replace '&gt;','>' -replace '&amp;','&' -replace '&nbsp;',' '
        $null = $sb.AppendLine("  $clean")
        $null = $sb.AppendLine('')
    }

    $rtbPreview.Text = $sb.ToString()

    # ── Phase 2 — live enrichment via API (only when connected and IDs present) ─
    if (-not $script:tokenInfo -or -not $Item.DriveID -or -not $Item.ID) { return }

    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        $tok = $script:tokenInfo.accessToken

        # Extended metadata via SharePwned helper function
        $meta = Get-FileInformationWithGraphAPI `
            -DriveId     $Item.DriveID `
            -DriveItemId $Item.ID `
            -Token       $tok `
            -DebugMode   $script:debugMode

        if ($meta) {
            $null = $sb.AppendLine(' ┌─────────────────────────────────────────┐')
            $null = $sb.AppendLine(' │  METADATA                               │')
            $null = $sb.AppendLine(' └─────────────────────────────────────────┘')
            $null = $sb.AppendLine('')
            if ($meta.createdDateTime)                 { $null = $sb.AppendLine("  Created     :  $($meta.createdDateTime)") }
            if ($meta.createdBy.user.displayName)      { $null = $sb.AppendLine("  Created by  :  $($meta.createdBy.user.displayName)") }
            if ($meta.lastModifiedBy.user.displayName) { $null = $sb.AppendLine("  Modified by :  $($meta.lastModifiedBy.user.displayName)") }
            if ($meta.file.mimeType)                   { $null = $sb.AppendLine("  MIME type   :  $($meta.file.mimeType)") }
            if ($meta.description)                     { $null = $sb.AppendLine("  Description :  $($meta.description)") }
            $null = $sb.AppendLine('')
        }

        # Text extract — only needed in browse mode (item has no search summary yet)
        if (-not $Item.Summary -and $Item.WebUrl) {
            $extract = Get-TextExtractFromSearch -WebUrl $Item.WebUrl -FileName $Item.Name -Token $tok
            if ($extract) {
                $null = $sb.AppendLine(' ┌─────────────────────────────────────────┐')
                $null = $sb.AppendLine(' │  SHAREPOINT TEXT EXTRACT                │')
                $null = $sb.AppendLine(' └─────────────────────────────────────────┘')
                $null = $sb.AppendLine('')
                $clean = $extract -replace '<[^>]+>','' -replace '&lt;','<' -replace '&gt;','>' -replace '&amp;','&' -replace '&nbsp;',' '
                $null = $sb.AppendLine("  $clean")
                $null = $sb.AppendLine('')
            }
        }

        $rtbPreview.Text = $sb.ToString()
    } catch { }
    finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

function Open-SelectedInBrowser {
    $item = Get-SelectedItem
    if ($item -and $item.WebUrl) { Start-Process $item.WebUrl }
}

function Copy-SelectedUrl {
    $item = Get-SelectedItem
    if ($item -and $item.WebUrl) {
        [System.Windows.Forms.Clipboard]::SetText($item.WebUrl)
        Update-Status '  URL copied to clipboard.' $false
    }
}

function Invoke-Download {
    $item = Get-SelectedItem
    if (-not $item) { return }

    if (-not $script:tokenInfo) {
        [System.Windows.Forms.MessageBox]::Show(
            'Not connected. Please authenticate first.',
            'Not Connected', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }
    if ($item.PSObject.Properties['_IsFolder'] -and $item._IsFolder) {
        [System.Windows.Forms.MessageBox]::Show(
            'This item is a folder and cannot be downloaded directly.',
            'Cannot Download Folder', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
        return
    }

    $fbd                     = New-Object System.Windows.Forms.FolderBrowserDialog
    $fbd.Description         = 'Select the download destination folder'
    $fbd.SelectedPath        = $script:downloadFolder
    $fbd.ShowNewFolderButton = $true
    if ($fbd.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $script:downloadFolder = $fbd.SelectedPath

    $destPath = Join-Path $script:downloadFolder $item.Name
    Update-Status "  Downloading  $($item.Name) …" $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    try {
        Invoke-TokenRefresh

        $tok   = $script:tokenInfo.accessToken
        $dlUrl = Get-FileDownloadUrl -DriveId $item.DriveID -ItemId $item.ID -Token $tok

        # System.Net.WebClient is STA-safe; Invoke-RestMethod -OutFile is NOT.
        $wc = New-Object System.Net.WebClient
        try {
            if ($dlUrl -match 'graph\.microsoft\.com') {
                $wc.Headers.Add('Authorization', "Bearer $tok")
            }
            $wc.DownloadFile($dlUrl, $destPath)
        } finally {
            $wc.Dispose()
        }

        Update-Status "  Downloaded: $destPath" $false $clrGreen
        [System.Windows.Forms.MessageBox]::Show(
            "File downloaded successfully:`n`n$destPath",
            'Download Complete', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
    } catch {
        Update-Status "  Error: $($_.Exception.Message)" $false $clrRed
        [System.Windows.Forms.MessageBox]::Show(
            "Download failed:`n`n$($_.Exception.Message)",
            'Download Error', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

function Invoke-Search {
    <#
    .SYNOPSIS
    Calls Search-FilesWithGraphAPI, populates the ListView and updates the preview panel.
    Used by both "Search All" and "Search in Site"; the effective scope URL is resolved
    automatically from script state unless overridden with -ScopeUrl.
    #>
    param(
        [string]$Query,
        [string]$ScopeUrl = $null   # explicit override — $null means auto-detect from state
    )
    if (-not $script:tokenInfo) { return }

    try {
        Invoke-TokenRefresh

        # Resolve effective scope: explicit > selected site > selected OneDrive > global
        $effectiveUrl = if ($ScopeUrl)                   { $ScopeUrl                } `
                        elseif ($script:selectedSiteUrl) { $script:selectedSiteUrl  } `
                        elseif ($script:selectedODUrl)   { $script:selectedODUrl    } `
                        else                             { $null                    }

        $searchParams = @{
            Query     = $Query
            Token     = $script:tokenInfo.accessToken
            Region    = $script:region
            Recursive = $script:recursive
            DebugMode = $script:debugMode
        }
        if ($effectiveUrl) { $searchParams['URL'] = $effectiveUrl }

        $results              = Search-FilesWithGraphAPI @searchParams
        $script:searchResults = $results
        Populate-ListView -Results $results

        $scopeDesc = if ($script:selectedSiteUrl -and $tvSites.SelectedNode) {
                         "`r`n  Scope: $($tvSites.SelectedNode.Text)"
                     } elseif ($script:selectedODUpn) {
                         "`r`n  Scope: OneDrive — $($script:selectedODUpn)"
                     } else { ' (all sources)' }

        if (-not $results -or $results.Count -eq 0) {
            $rtbPreview.Text = "`r`n  No results returned for '$Query'.$scopeDesc"
        } else {
            $rtbPreview.Text = "`r`n  $($results.Count) result(s) for '$Query'$scopeDesc.`r`n`r`n  Click a row to preview.`r`n  Double-click or press Download to save the file."
        }
    } catch {
        Update-Status "  Search error: $($_.Exception.Message)" $false $clrRed
        $rtbPreview.Text = "`r`n  Search failed:`r`n`r`n  $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show(
            "Search error:`n$($_.Exception.Message)",
            'Error', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

function Load-SharePointSites {
    if (-not $script:tokenInfo) {
        Update-Status '  Connect first to load SharePoint sites.' $false ([System.Drawing.Color]::DarkOrange)
        return
    }
    Update-Status '  Enumerating SharePoint sites…' $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $tvSites.Nodes.Clear()
    $script:selectedSiteUrl  = $null
    $btnSearchInSite.Enabled = $false
    Clear-NavigationState

    try {
        $allSites = Get-AllSharePointSites -Token $script:tokenInfo.accessToken
        $tvSites.BeginUpdate()
        $tvSites.Nodes.Add(
            (New-GlobalTreeNode '[All Sites — global search]' 'Search across all sites (no scope filter)')
        ) | Out-Null
        foreach ($site in ($allSites | Sort-Object { if ($_.displayName) { $_.displayName } else { $_.name } })) {
            $tvSites.Nodes.Add((Add-SiteTreeNode $site)) | Out-Null
        }
        $tvSites.EndUpdate()
        Update-Status "  Loaded $($allSites.Count) SharePoint site(s).  Select a site and click 'Search in Site'." $false $clrGreen
    } catch {
        Update-Status "  Could not load sites: $($_.Exception.Message)" $false $clrRed
        if ($script:debugMode) {
            [System.Windows.Forms.MessageBox]::Show(
                "Failed to enumerate SharePoint sites.`n`nRequires Sites.Read.All permission.`n`nError: $($_.Exception.Message)",
                'Sites Error', [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
        }
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

function Invoke-BrowseDriveChildren {
    <#
    .SYNOPSIS
    Fetches children of a drive item URL, populates the ListView and updates the TreeNode.
    Pushes the current location onto the nav history stack unless -IsBack is used.
    #>
    param(
        [string]$ChildrenUrl,
        [System.Windows.Forms.TreeNode]$TreeNode,
        [string]$DisplayName,
        [switch]$IsBack
    )
    if (-not $script:tokenInfo) { return }

    # Save current location before navigating forward
    if (-not $IsBack -and $script:currentBrowseUrl) {
        $script:navHistory.Push(@{ Url = $script:currentBrowseUrl; DisplayName = $script:currentBrowseName })
    }

    Update-Status "  Browsing: $DisplayName …" $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    try {
        $items = Get-ItemChildren -ChildrenUrl $ChildrenUrl -Token $script:tokenInfo.accessToken

        # Map Graph driveItem objects to flat ListView-compatible PSCustomObjects
        $listItems = $items | ForEach-Object {
            $isFolder = $null -ne $_.folder
            [PSCustomObject]@{
                Name                 = $_.name
                Size                 = if ($isFolder) { 0 } else { $_.size }
                LastModifiedDateTime = $_.lastModifiedDateTime
                WebUrl               = $_.webUrl
                Summary              = if ($isFolder) { "Folder  ($($_.folder.childCount) item(s))" } else { '' }
                DriveID              = $_.parentReference.driveId
                ID                   = $_.id
                _IsFolder            = $isFolder
                _ChildCount          = if ($isFolder) { $_.folder.childCount } else { 0 }
            }
        } | Sort-Object { -not $_._IsFolder }, Name

        # Refresh tree node: replace dummy placeholder with actual sub-folders
        if ($TreeNode) {
            $TreeNode.Nodes.Clear()
            foreach ($rawItem in ($items | Where-Object { $null -ne $_.folder } | Sort-Object name)) {
                $child             = New-Object System.Windows.Forms.TreeNode
                $child.Text        = $rawItem.name
                $child.ToolTipText = $rawItem.webUrl
                $child.Tag         = @{
                    Kind       = 'folder'
                    DriveId    = $rawItem.parentReference.driveId
                    ItemId     = $rawItem.id
                    WebUrl     = $rawItem.webUrl
                    Name       = $rawItem.name
                    ChildCount = $rawItem.folder.childCount
                }
                if ($rawItem.folder.childCount -gt 0) {
                    $dummy     = New-Object System.Windows.Forms.TreeNode '[...]'
                    $dummy.Tag = '__DUMMY__'
                    $child.Nodes.Add($dummy) | Out-Null
                }
                $TreeNode.Nodes.Add($child) | Out-Null
            }
        }

        $lblPreviewTitle.Text = "Browse: $DisplayName"
        if ($items.Count -gt 0) {
            $script:searchResults     = $listItems
            Populate-ListView         -Results $listItems
            $rtbPreview.Text          = "`r`n  $($items.Count) item(s) in: $DisplayName`r`n`r`n  Click a file row to preview.`r`n  Double-click a folder to navigate into it."
            $script:currentBrowseUrl  = $ChildrenUrl
            $script:currentBrowseName = $DisplayName
            $btnNavBack.Enabled       = $script:navHistory.Count -gt 0
            $lblNavPath.Text          = $DisplayName
        } else {
            $rtbPreview.Text = "`r`n  '$DisplayName' is empty.`r`n`r`n  Previous results are still shown in the list."
            Update-Status "  '$DisplayName' is empty." $false ([System.Drawing.Color]::DarkOrange)
        }
    } catch {
        $hint                 = Resolve-HttpError -Exception $_.Exception -Name $DisplayName
        $lblPreviewTitle.Text = "Browse: $DisplayName"
        $rtbPreview.Text      = "`r`n  $hint`r`n`r`n  Previous results are still shown in the list."
        Update-Status "  Cannot browse '$DisplayName': $hint" $false $clrRed
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

# ══════════════════════════════════════════════════════════════════════════════
#  EVENT HANDLERS
# ══════════════════════════════════════════════════════════════════════════════

$form.Add_Shown({
    $splitOuter.SplitterDistance = 220
    $splitMain.SplitterDistance  = [int]($splitOuter.Panel2.Width * 0.65)
    # Apply placeholder texts now that all window handles are created
    foreach ($ph in $script:_placeholderQueue) {
        try { [SharePwned.Win32]::SendMessage($ph.Ctrl.Handle, 0x1501, [IntPtr]1, $ph.Text) | Out-Null } catch {}
    }
})

# ── Connect ───────────────────────────────────────────────────────────────────
$btnConnect.Add_Click({
    $tc  = $txtTenant.Text.Trim()
    $cc  = $txtClient.Text.Trim()
    $sc  = $txtSecret.Text.Trim()
    $th  = $txtThumbprint.Text.Trim()
    $tok = $txtToken.Text.Trim()

    Update-Status '  Connecting to Microsoft Graph…' $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    try {
        if ($tok) {
            # Raw token path
            $roles, $expDate  = Get-TokenInformation -Token $tok -DebugMode $script:debugMode
            $script:tokenInfo = @{ accessToken = $tok; tokenExpirationDate = $expDate }
        } elseif ($tc -and $cc -and ($sc -or $th)) {
            # App credential path (secret or certificate)
            $ti = Connect-ToGraph -TenantId $tc -ClientId $cc -ClientSecret $sc `
                                  -CertificateThumbprint $th -DebugMode $script:debugMode
            if ($ti) {
                $script:tokenInfo = $ti
                $roles, $expDate  = Get-TokenInformation -Token $ti.accessToken -DebugMode $script:debugMode
            } else {
                Update-Status '  Authentication failed. Check your credentials.' $false $clrRed
                [System.Windows.Forms.MessageBox]::Show(
                    "Authentication failed.`nVerify TenantId, ClientId and ClientSecret / Certificate Thumbprint.",
                    'Auth Error', [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Error
                ) | Out-Null
                return
            }
        } else {
            [System.Windows.Forms.MessageBox]::Show(
                "Provide either:`n  • TenantId + ClientId + ClientSecret`n  • TenantId + ClientId + Certificate Thumbprint`n  • OR an Access Token",
                'Missing Credentials', [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            Update-Status '  Credentials missing.' $false ([System.Drawing.Color]::DarkOrange)
            return
        }

        $roleStr = if ($roles)   { $roles -join ', ' }      else { '(no roles decoded)' }
        $expStr  = if ($expDate) { $expDate.ToString('g') } else { 'unknown' }
        Update-Status "  Connected  ·  Roles: $roleStr  ·  Expires: $expStr" $false $clrGreen
        $btnConnect.BackColor = $clrGreen
        $btnConnect.Text      = 'Connected'
    } catch {
        Update-Status "  Error: $($_.Exception.Message)" $false $clrRed
        [System.Windows.Forms.MessageBox]::Show(
            "Connection error:`n$($_.Exception.Message)",
            'Error', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
})

# ── Search All ────────────────────────────────────────────────────────────────
$doSearch = {
    if (-not $script:tokenInfo) {
        [System.Windows.Forms.MessageBox]::Show(
            'Please connect first before searching.',
            'Not Connected', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }
    $query = $txtSearch.Text.Trim()
    if (-not $query) {
        [System.Windows.Forms.MessageBox]::Show(
            'Please enter a search query.',
            'Empty Query', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    $script:recursive       = $chkRecursive.Checked
    $listView.Items.Clear()
    $rtbPreview.Text        = "`r`n  Searching…  please wait."
    $lblPreviewTitle.Text   = 'File Preview'
    $btnDownload.Enabled    = $false
    $btnOpenBrowser.Enabled = $false
    $btnCopyUrl.Enabled     = $false
    Clear-NavigationState

    $scopeLabel = if ($script:selectedSiteUrl) {
                      $sn = if ($tvSites.SelectedNode) { $tvSites.SelectedNode.Text } else { $script:selectedSiteUrl }
                      "  Searching '$query' in site: $sn …"
                  } elseif ($script:selectedODUpn) {
                      "  Searching '$query' in OneDrive: $($script:selectedODUpn) …"
                  } else { "  Searching for: '$query'  …" }

    Update-Status $scopeLabel $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    Invoke-Search -Query $query
}

$btnSearch.Add_Click($doSearch)

$txtSearch.Add_KeyDown({
    param($s, $e)
    if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Return) {
        & $doSearch
        $e.SuppressKeyPress = $true
        $e.Handled          = $true
    }
})

# ── Back navigation ───────────────────────────────────────────────────────────
$btnNavBack.Add_Click({
    if ($script:navHistory.Count -eq 0) { return }
    $prev = $script:navHistory.Pop()
    Invoke-BrowseDriveChildren -ChildrenUrl $prev.Url -TreeNode $null -DisplayName $prev.DisplayName -IsBack
})

# ── ListView ──────────────────────────────────────────────────────────────────
$listView.Add_SelectedIndexChanged({
    $item = Get-SelectedItem
    if ($item) { Show-Preview -Item $item }
})

$listView.Add_DoubleClick({
    $item = Get-SelectedItem
    if (-not $item) { return }
    if ($item.PSObject.Properties['_IsFolder'] -and $item._IsFolder) {
        $url = "https://graph.microsoft.com/v1.0/drives/$($item.DriveID)/items/$($item.ID)/children"
        Invoke-BrowseDriveChildren -ChildrenUrl $url -TreeNode $null -DisplayName $item.Name
    } else {
        Invoke-Download
    }
})

$listView.Add_ColumnClick({
    param($s, $e)
    if ($script:sortColumn -eq $e.Column) {
        $script:sortAscending = -not $script:sortAscending
    } else {
        $script:sortColumn    = $e.Column
        $script:sortAscending = $true
    }
    $col    = $e.Column
    $asc    = $script:sortAscending
    $sorted = if ($asc) { @($listView.Items) | Sort-Object { $_.SubItems[$col].Text } }
              else      { @($listView.Items) | Sort-Object { $_.SubItems[$col].Text } -Descending }
    $listView.BeginUpdate()
    $listView.Items.Clear()
    $listView.Items.AddRange($sorted)
    $listView.EndUpdate()
    for ($i = 0; $i -lt $listView.Columns.Count; $i++) {
        $listView.Columns[$i].Text = $listView.Columns[$i].Text -replace ' [▲▼]$', ''
    }
    $listView.Columns[$col].Text += if ($asc) { ' ▲' } else { ' ▼' }
})

# ── Preview action buttons ────────────────────────────────────────────────────
$btnDownload.Add_Click(    { Invoke-Download })
$btnOpenBrowser.Add_Click( { Open-SelectedInBrowser })
$btnCopyUrl.Add_Click(     { Copy-SelectedUrl })

# ── Context menu ──────────────────────────────────────────────────────────────
$ctxDownload.Add_Click(    { Invoke-Download })
$ctxOpenBrowser.Add_Click( { Open-SelectedInBrowser })
$ctxCopyUrl.Add_Click(     { Copy-SelectedUrl })
$ctxCopyName.Add_Click({
    $item = Get-SelectedItem
    if ($item -and $item.Name) {
        [System.Windows.Forms.Clipboard]::SetText($item.Name)
        Update-Status '  Filename copied to clipboard.' $false
    }
})

# ── Menu items ────────────────────────────────────────────────────────────────
$miSetDownloadFolder.Add_Click({
    $fbd              = New-Object System.Windows.Forms.FolderBrowserDialog
    $fbd.Description  = 'Default download folder'
    $fbd.SelectedPath = $script:downloadFolder
    if ($fbd.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
        $script:downloadFolder = $fbd.SelectedPath
        Update-Status "  Default download folder: $($script:downloadFolder)" $false
    }
})

$miExportResults.Add_Click({
    if (-not $script:searchResults -or $script:searchResults.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show(
            'No results to export. Run a search first.',
            'Nothing to Export', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
        return
    }
    $sfd                  = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter           = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
    $sfd.FileName         = "SharePwned_Results_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $sfd.InitialDirectory = $script:downloadFolder
    if ($sfd.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
        $script:searchResults | Export-Csv -Path $sfd.FileName -NoTypeInformation -Encoding UTF8
        Update-Status "  Exported $($script:searchResults.Count) rows to: $($sfd.FileName)" $false $clrGreen
        [System.Windows.Forms.MessageBox]::Show(
            "Exported $($script:searchResults.Count) rows to:`n$($sfd.FileName)",
            'Export Complete', [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
    }
})

$miExit.Add_Click({ $form.Close() })

$miRegion.Add_Click({
    $input = [Microsoft.VisualBasic.Interaction]::InputBox(
        'Enter region code (e.g. EUR, AMA, APC):', 'Set Region', $script:region
    )
    if ($input) {
        $script:region     = $input.Trim().ToUpper()
        $statusRegion.Text = "Region: $($script:region)"
        Update-Status "  Region set to: $($script:region)" $false
    }
})

$miDebug.Add_Click({
    $script:debugMode = $miDebug.Checked
    Update-Status "  Debug mode $(if ($script:debugMode) { 'enabled' } else { 'disabled' })." $false
})

$miPaging.Add_Click({
    $script:recursive     = $miPaging.Checked
    $chkRecursive.Checked = $miPaging.Checked
    Update-Status "  Paging $(if ($script:recursive) { 'enabled — all pages will be fetched' } else { 'disabled — first page only' })." $false
})

$chkRecursive.Add_CheckedChanged({
    if ($miPaging.Checked -ne $chkRecursive.Checked) {
        $miPaging.Checked = $chkRecursive.Checked
        $script:recursive = $chkRecursive.Checked
    }
})

$miAbout.Add_Click({
    [System.Windows.Forms.MessageBox]::Show(
        "SharePwned GUI`n`nStandalone SharePoint / OneDrive file explorer for Microsoft Graph.`n`nFeatures:`n  • Connect via App ID + Secret, Certificate Thumbprint, or raw token`n  • Search with optional site/OneDrive scope and recursive (paged) mode`n  • Explorer-style results list with sortable columns`n  • File preview — metadata + live text extract (two-phase)`n  • Download, Open in Browser, Copy URL, CSV export`n  • Browse SharePoint sites and OneDrive folder trees`n  • Back navigation with history stack`n`nAll Graph API calls are self-contained — no external script required.",
        'About SharePwned GUI', [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information
    ) | Out-Null
})

# ── SharePoint Sites panel ────────────────────────────────────────────────────
$btnLoadSites.Add_Click({ Load-SharePointSites })

# Live filter on every keystroke — dims non-matching nodes
$txtSiteFilter.Add_TextChanged({
    $filter = $txtSiteFilter.Text.Trim()
    $tvSites.BeginUpdate()
    foreach ($node in $tvSites.Nodes) {
        if ($node.Tag -eq '__GLOBAL__') { continue }
        if ([string]::IsNullOrEmpty($filter) -or ($node.Text -match [regex]::Escape($filter))) {
            $node.ForeColor = [System.Drawing.Color]::Empty
            $node.NodeFont  = $null
        } else {
            $node.ForeColor = [System.Drawing.Color]::LightGray
            $node.NodeFont  = New-Object System.Drawing.Font('Segoe UI', 9)
        }
    }
    $tvSites.EndUpdate()
})

$tvSites.Add_AfterSelect({
    param($s, $e)
    $node = $e.Node
    if (-not $node -or $node.Tag -eq '__DUMMY__') { return }

    if ($node.Tag -eq '__GLOBAL__') {
        $script:selectedSiteUrl  = $null
        $btnSearchInSite.Enabled = $false
        Update-Status '  Global search active — next search covers all sites.' $false $clrGreen
        return
    }

    if ($node.Tag -is [hashtable]) {
        switch ($node.Tag.Kind) {
            'site' {
                $script:selectedSiteUrl  = $node.Tag.WebUrl
                $btnSearchInSite.Enabled = $true
                Update-Status "  Site: $($node.Text)  ·  Double-click to browse its files." $false
            }
            'folder' {
                $script:selectedSiteUrl  = $node.Tag.WebUrl
                $btnSearchInSite.Enabled = $true
                $url = "https://graph.microsoft.com/v1.0/drives/$($node.Tag.DriveId)/items/$($node.Tag.ItemId)/children"
                Invoke-BrowseDriveChildren -ChildrenUrl $url -TreeNode $node -DisplayName $node.Text
                $node.Expand()
            }
        }
    } elseif ($node.Tag) {
        # Legacy plain-string WebUrl tag
        $script:selectedSiteUrl  = $node.Tag
        $btnSearchInSite.Enabled = $true
        Update-Status "  Site selected: $($node.Text)" $false
    }
})

$tvSites.Add_DoubleClick({
    $node = $tvSites.SelectedNode
    if (-not $node -or $node.Tag -isnot [hashtable] -or $node.Tag.Kind -ne 'site') { return }
    $url = "https://graph.microsoft.com/v1.0/sites/$($node.Tag.SiteId)/drive/root/children"
    Invoke-BrowseDriveChildren -ChildrenUrl $url -TreeNode $node -DisplayName $node.Text
    $node.Expand()
})

$btnSearchInSite.Add_Click({
    if (-not $script:tokenInfo) {
        [System.Windows.Forms.MessageBox]::Show(
            'Please connect first.', 'Not Connected',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }
    if (-not $script:selectedSiteUrl) { return }

    # Use search box query; default to wildcard if empty
    $query    = $txtSearch.Text.Trim()
    if (-not $query) { $query = '*' }
    $siteName = if ($tvSites.SelectedNode) { $tvSites.SelectedNode.Text } else { $script:selectedSiteUrl }

    $listView.Items.Clear()
    $rtbPreview.Text        = "`r`n  Searching in site — please wait…"
    $lblPreviewTitle.Text   = 'File Preview'
    $btnDownload.Enabled    = $false
    $btnOpenBrowser.Enabled = $false
    $btnCopyUrl.Enabled     = $false

    Update-Status "  Searching '$query' in: $siteName …" $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    Invoke-Search -Query $query -ScopeUrl $script:selectedSiteUrl
})

# ── OneDrive tab ──────────────────────────────────────────────────────────────
$txtODUser.Add_KeyDown({
    param($s, $e)
    if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Return) {
        $btnBrowseOD.PerformClick()
        $e.SuppressKeyPress = $true
    }
})

$btnBrowseOD.Add_Click({
    if (-not $script:tokenInfo) {
        [System.Windows.Forms.MessageBox]::Show(
            'Please connect first.', 'Not Connected',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }
    $upn = $txtODUser.Text.Trim()
    if ([string]::IsNullOrEmpty($upn)) {
        [System.Windows.Forms.MessageBox]::Show(
            'Please enter a user UPN (e.g. user@domain.com).', 'No User Specified',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    $tvOneDrive.Nodes.Clear()
    $lblODTitle.Text = "OneDrive: $upn"
    Update-Status "  Loading OneDrive for: $upn …" $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    try {
        $headers = Get-AuthHeaders -Token $script:tokenInfo.accessToken

        $tvOneDrive.Nodes.Add(
            (New-GlobalTreeNode '[Global — all sources]' 'Clear OneDrive scope and search globally')
        ) | Out-Null

        # Fetch drive metadata to obtain webUrl for search scoping
        try {
            $driveInfo            = Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/users/$upn/drive" `
                                        -Headers $headers -Method Get -ErrorAction Stop
            $script:selectedODUrl = $driveInfo.webUrl
        } catch {
            $script:selectedODUrl = $null
        }
        $script:selectedODUpn = $upn

        $rootNode              = New-Object System.Windows.Forms.TreeNode
        $rootNode.Text         = "OneDrive ($upn)"
        $rootNode.ToolTipText  = "Root of $upn's OneDrive"
        $rootNode.Tag          = @{ Kind = 'od-root'; Upn = $upn }
        $dummy                 = New-Object System.Windows.Forms.TreeNode '[… click to browse]'
        $dummy.Tag             = '__DUMMY__'
        $rootNode.Nodes.Add($dummy) | Out-Null
        $tvOneDrive.Nodes.Add($rootNode) | Out-Null

        $rootUrl = "https://graph.microsoft.com/v1.0/users/$upn/drive/root/children"
        Invoke-BrowseDriveChildren -ChildrenUrl $rootUrl -TreeNode $rootNode -DisplayName "OneDrive: $upn"
        $rootNode.Expand()

        $scopeHint = if ($script:selectedODUrl) { '  ·  searches scoped to this drive' } else { '' }
        Update-Status "  OneDrive loaded for: $upn$scopeHint" $false $clrGreen
    } catch {
        Update-Status "  Failed to load OneDrive for ${upn}: $($_.Exception.Message)" $false $clrRed
        $rtbPreview.Text = "`r`n  Could not load OneDrive for: $upn`r`n`r`n  $($_.Exception.Message)"
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
})

$tvOneDrive.Add_AfterSelect({
    param($s, $e)
    $node = $e.Node
    if (-not $node -or $node.Tag -eq '__DUMMY__') { return }

    if ($node.Tag -eq '__GLOBAL__') {
        $script:selectedODUpn = $null
        $script:selectedODUrl = $null
        Update-Status '  Global search active — OneDrive scope cleared.' $false $clrGreen
        return
    }

    if ($node.Tag -is [hashtable]) {
        switch ($node.Tag.Kind) {
            'od-root' {
                if ($script:selectedODUpn) {
                    Update-Status "  OneDrive scoped to: $($script:selectedODUpn)  ·  next search targets this drive." $false $clrGreen
                }
            }
            'folder' {
                $url = "https://graph.microsoft.com/v1.0/drives/$($node.Tag.DriveId)/items/$($node.Tag.ItemId)/children"
                Invoke-BrowseDriveChildren -ChildrenUrl $url -TreeNode $node -DisplayName $node.Text
                $node.Expand()
            }
        }
    }
})

# ══════════════════════════════════════════════════════════════════════════════
#  VisualBasic InputBox shim (Microsoft.VisualBasic may be absent on PS 7+)
# ══════════════════════════════════════════════════════════════════════════════
try {
    Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
} catch {
    if (-not ([System.Management.Automation.PSTypeName]'Microsoft.VisualBasic.Interaction').Type) {
        Add-Type @"
namespace Microsoft.VisualBasic {
    public class Interaction {
        public static string InputBox(string prompt, string title = "", string defaultValue = "") {
            var form = new System.Windows.Forms.Form {
                Text = title, Width = 420, Height = 150,
                StartPosition = System.Windows.Forms.FormStartPosition.CenterScreen,
                FormBorderStyle = System.Windows.Forms.FormBorderStyle.FixedDialog,
                MaximizeBox = false, MinimizeBox = false
            };
            var lbl = new System.Windows.Forms.Label { Left = 10, Top = 15, Width = 380, Text = prompt };
            var txt = new System.Windows.Forms.TextBox { Left = 10, Top = 40, Width = 380, Text = defaultValue };
            var ok  = new System.Windows.Forms.Button { Text = "OK",     Left = 230, Top = 75, Width = 75, DialogResult = System.Windows.Forms.DialogResult.OK };
            var can = new System.Windows.Forms.Button { Text = "Cancel", Left = 315, Top = 75, Width = 75, DialogResult = System.Windows.Forms.DialogResult.Cancel };
            form.Controls.AddRange(new System.Windows.Forms.Control[]{ lbl, txt, ok, can });
            form.AcceptButton = ok; form.CancelButton = can;
            return form.ShowDialog() == System.Windows.Forms.DialogResult.OK ? txt.Text : "";
        }
    }
}
"@ -ReferencedAssemblies 'System.Windows.Forms' -ErrorAction SilentlyContinue
    }
}

# ══════════════════════════════════════════════════════════════════════════════
#  LAUNCH
# ══════════════════════════════════════════════════════════════════════════════
$form.ShowDialog() | Out-Null
