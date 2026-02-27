#Requires -Version 5.1
<#
.SYNOPSIS
    GUI tool for reading, searching and sending mails via Microsoft Graph API.
.DESCRIPTION
    Standalone Windows Forms application. No external scripts required.
    Requires an Azure app with Mail.ReadWrite.All (and optionally Mail.Send).

    Architecture:
        API layer    — pure Graph calls (no UI side-effects)
        UI layer     — helper functions that update form controls
        Event wiring — thin handlers that delegate to the two layers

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
if (-not ([System.Management.Automation.PSTypeName]'MailPwned.Win32').Type) {
    Add-Type -MemberDefinition @'
        [DllImport("user32.dll", CharSet=CharSet.Unicode)]
        public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);
'@ -Name 'Win32' -Namespace 'MailPwned'
}
$script:_placeholderQueue = [System.Collections.ArrayList]::new()

# ══════════════════════════════════════════════════════════════════════════════
#  GRAPH API LAYER — pure calls, no UI side-effects
# ══════════════════════════════════════════════════════════════════════════════

# ── Authentication ─────────────────────────────────────────────────────────────

function Connect-ToGraph {
    param (
        [Parameter(Mandatory=$true)]  [string]$TenantId,
        [Parameter(Mandatory=$true)]  [string]$ClientId,
        [Parameter(Mandatory=$false)] [string]$ClientSecret,
        [Parameter(Mandatory=$false)] [string]$CertificateThumbprint,
        [Parameter(Mandatory=$true)]  [bool]$DebugMode
    )
    if ($CertificateThumbprint) {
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
        $now     = [DateTimeOffset]::Now.ToUnixTimeSeconds()
        $header  = @{ alg='RS256'; typ='JWT'; x5t=(b64url $cert.GetCertHash()) } | ConvertTo-Json -Compress
        $jwtpay  = @{ aud="https://login.microsoftonline.com/$TenantId/v2.0"; exp=($now+600)
                      iss=$ClientId; jti=[guid]::NewGuid().ToString(); nbf=$now; sub=$ClientId } | ConvertTo-Json -Compress
        $data    = "$(b64url([System.Text.Encoding]::UTF8.GetBytes($header))).$(b64url([System.Text.Encoding]::UTF8.GetBytes($jwtpay)))"
        $rsa     = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        $sig     = b64url($rsa.SignData([System.Text.Encoding]::UTF8.GetBytes($data),
                    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1))
        $body    = @{ grant_type='client_credentials'; client_id=$ClientId
                      client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
                      client_assertion="$data.$sig"; scope='https://graph.microsoft.com/.default' }
        $reqHdrs = @{}
    } else {
        $body    = @{ grant_type='client_credentials'; client_id=$ClientId
                      client_secret=$ClientSecret; scope='https://graph.microsoft.com/.default' }
        $reqHdrs = @{ 'Content-Type'='application/x-www-form-urlencoded' }
    }
    $resp = Invoke-RestMethod -Method Post `
                -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
                -Body $body -Headers $reqHdrs
    if (-not $resp.access_token) { return $null }
    return @{ accessToken = $resp.access_token
              tokenExpirationDate = (Get-Date).AddSeconds($resp.expires_in) }
}

function Get-TokenInformation {
    param ([Parameter(Mandatory=$true)][string]$Token, [Parameter(Mandatory=$true)][bool]$DebugMode)
    $part   = $Token.Split('.')[1]
    $padded = $part + ('=' * ((4 - $part.Length % 4) % 4))
    $json   = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($padded)) | ConvertFrom-Json
    $exp    = [DateTimeOffset]::FromUnixTimeSeconds($json.exp).DateTime.ToLocalTime()
    $roles  = if ($json.roles) { $json.roles } else { $json.scp }
    return $roles, $exp
}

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
    $fresh = Connect-ToGraph -TenantId $TenantId -ClientId $ClientId `
                             -ClientSecret $ClientSecret -CertificateThumbprint $CertificateThumbprint `
                             -DebugMode $DebugMode
    if ($fresh) { return $fresh } else { return $TokenInfo }
}

# ── Shared header helper ────────────────────────────────────────────────────────
function Get-AuthHeaders {
    param ([string]$Token, [switch]$NoContentType, [string]$Region = '')
    $h = @{ 'Authorization' = "Bearer $Token" }
    if (-not $NoContentType) { $h['Content-Type'] = 'application/json' }
    if ($Region) { $h['Prefer'] = "outlook.body-content-type=`"html`", exchange.region=`"$Region`"" }
    return $h
}

# ── Users ───────────────────────────────────────────────────────────────────────
function Get-AllUsers {
    <# Returns all users (follows @odata.nextLink). #>
    param ([string]$Token)
    $headers = Get-AuthHeaders -Token $Token
    $url     = 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,mail&$top=999'
    $result  = @()
    do {
        $resp    = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -ErrorAction Stop
        $result += $resp.value
        $url     = $resp.'@odata.nextLink'
    } while ($url)
    return $result
}

# ── Mail folders ────────────────────────────────────────────────────────────────
function Get-MailFolders {
    <# Returns the well-known and child mail folders for a user. #>
    param ([string]$UserId, [string]$Token)
    $headers = Get-AuthHeaders -Token $Token
    # NOTE: includeHiddenFolders=true requires MailboxSettings.Read — omitted for Mail.Read compat
    $url     = "https://graph.microsoft.com/v1.0/users/$UserId/mailFolders?`$top=100"
    $result  = @()
    Write-Log "GET $url" 'REQ'
    do {
        try {
            $resp = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -ErrorAction Stop
        } catch {
            $ex = $_
            Write-Log "Get-MailFolders FAILED: $($ex.Exception.Message)" 'ERR'
            $errBody = ''
            if ($ex.Exception.Response) {
                try {
                    $stream  = $ex.Exception.Response.GetResponseStream()
                    $errBody = (New-Object System.IO.StreamReader($stream)).ReadToEnd()
                } catch {
                    try { $errBody = $ex.Exception.Response.Content.ReadAsStringAsync().Result } catch {}
                }
            }
            if ($errBody) { Write-Log "Response body: $errBody" 'ERR' }
            throw $ex
        }
        Write-Log "Got $($resp.value.Count) folder(s)  nextLink=$(if($resp.'@odata.nextLink'){'yes'}else{'no'})" 'RESP'
        $result += $resp.value
        $url     = $resp.'@odata.nextLink'
        if ($url) { Write-Log "Paging: GET $url" 'REQ' }
    } while ($url)
    Write-Log "Get-MailFolders total: $($result.Count) folder(s)" 'OK'
    return $result
}

# ── Messages ────────────────────────────────────────────────────────────────────
function Get-Messages {
    <#
    Returns messages from a folder (or Inbox if $FolderId is empty).
    Supports optional $Filter (OData) and $Search (KQL).
    NOTE: $search value must be URL-encoded including the surrounding quotes,
          encoding: EscapeDataString('"query"') produces %22query%22.
    #>
    param (
        [string]$UserId,
        [string]$Token,
        [string]$FolderId  = '',
        [string]$Filter    = '',
        [string]$Search    = '',
        [int]   $Top       = 50,
        [string]$OrderBy   = 'receivedDateTime desc',
        [string]$Region    = ''
    )
    $headers = Get-AuthHeaders -Token $Token -Region $Region
    # Folder browsing uses full field set; $search only allows a reduced set under Mail.Read
    # Minimal $select required when using $search:
    if ($Search) {
        $fields = 'id,subject,from,receivedDateTime,isRead,hasAttachments,bodyPreview'
    } else {
        $fields = 'id,subject,from,toRecipients,ccRecipients,receivedDateTime,isRead,hasAttachments,bodyPreview,importance,flag'
    }
    if ($FolderId) {
        $base = "https://graph.microsoft.com/v1.0/users/$UserId/mailFolders/$FolderId/messages"
    } else {
        $base = "https://graph.microsoft.com/v1.0/users/$UserId/messages"
    }

    $query = "`$select=$fields&`$top=$Top"
    if ($Filter) { $query += "&`$filter=$([Uri]::EscapeDataString($Filter))" }
    if ($Search) {
        # Quotes must be INSIDE EscapeDataString so the URL contains %22query%22
        $encodedSearch = [Uri]::EscapeDataString('"' + $Search + '"')
        $query += "&`$search=$encodedSearch"
    }
    # $orderby is incompatible with $search
    if (-not $Search) { $query += "&`$orderby=$([Uri]::EscapeDataString($OrderBy))" }

    $url     = "$base`?$query"
    Write-Log "GET $url" 'REQ'
    if ($Region) { Write-Log "Prefer: exchange.region=$Region" 'DEBUG' }
    $result  = @()
    $page    = 0
    do {
        try {
            $resp = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -ErrorAction Stop
        } catch {
            $ex = $_
            Write-Log "Get-Messages FAILED (user=$UserId): $($ex.Exception.Message)" 'ERR'
            $errBody = ''
            if ($ex.Exception.Response) {
                try {
                    $stream  = $ex.Exception.Response.GetResponseStream()
                    $errBody = (New-Object System.IO.StreamReader($stream)).ReadToEnd()
                } catch {
                    try { $errBody = $ex.Exception.Response.Content.ReadAsStringAsync().Result } catch {}
                }
            }
            if ($errBody) { Write-Log "Response body: $errBody" 'ERR' }
            throw $ex
        }
        Write-Log "Page $($page+1): $($resp.value.Count) message(s)  nextLink=$(if($resp.'@odata.nextLink'){'yes'}else{'no'})" 'RESP'
        $result += $resp.value
        $url     = $resp.'@odata.nextLink'
        $page++
    } while ($url -and $page -lt 10)   # safety cap: 10 pages = 500 items max
    Write-Log "Get-Messages total: $($result.Count) message(s) for $UserId" 'OK'
    return $result
}

function Search-AllMailboxes {
    <#
    Searches across every user mailbox the app can access (global / org-wide).
    Returns merged results; each item carries a _mailboxUpn NoteProperty.
    Stops after $MaxUsers mailboxes to avoid timeouts on large tenants.
    #>
    param (
        [string]$Token,
        [string]$Search,
        [int]   $TopPerUser = 10,
        [int]   $MaxUsers   = 200,
        [string]$Region     = ''
    )
    $allUsers = Get-AllUsers -Token $Token
    Write-Log "Global search '$Search' across $($allUsers.Count) user(s) (cap=$MaxUsers)" 'INFO'
    $result   = @()
    $checked  = 0
    foreach ($user in $allUsers) {
        if ($checked -ge $MaxUsers) { break }
        $checked++
        Write-Log "[$checked/$([Math]::Min($allUsers.Count,$MaxUsers))] Searching $($user.userPrincipalName)" 'DEBUG'
        try {
            $msgs = Get-Messages -UserId $user.userPrincipalName -Token $Token `
                                 -Search $Search -Top $TopPerUser -Region $Region
            if ($msgs.Count -gt 0) {
                Write-Log "  -> $($msgs.Count) hit(s) in $($user.userPrincipalName)" 'OK'
            }
            foreach ($m in $msgs) {
                Add-Member -InputObject $m -NotePropertyName '_mailboxUpn' `
                           -NotePropertyValue $user.userPrincipalName -Force
                $result += $m
            }
        } catch {
            Write-Log "  -> skip $($user.userPrincipalName): $($_.Exception.Message)" 'WARN'
        }
    }
    Write-Log "Global search done. Total hits: $($result.Count)" 'OK'
    return $result
}

function Get-MessageBody {
    <# Returns the full body (HTML + text) and attachment list for a single message. #>
    param ([string]$UserId, [string]$MessageId, [string]$Token, [string]$Region = '')
    $headers = Get-AuthHeaders -Token $Token -Region $Region
    $msg     = Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId`?`$select=id,subject,from,toRecipients,ccRecipients,receivedDateTime,body,hasAttachments,importance,isRead" `
        -Headers $headers -Method Get -ErrorAction Stop
    $attachments = @()
    if ($msg.hasAttachments) {
        $ar          = Invoke-RestMethod `
            -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId/attachments" `
            -Headers $headers -Method Get -ErrorAction Stop
        $attachments = $ar.value
    }
    return $msg, $attachments
}

function Save-Attachment {
    <# Downloads an attachment to $DestPath. #>
    param ([string]$UserId, [string]$MessageId, [string]$AttachmentId, [string]$DestPath, [string]$Token)
    $headers = Get-AuthHeaders -Token $Token -NoContentType
    $raw     = Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId/attachments/$AttachmentId" `
        -Headers $headers -Method Get -ErrorAction Stop
    $bytes   = [Convert]::FromBase64String($raw.contentBytes)
    [System.IO.File]::WriteAllBytes($DestPath, $bytes)
}

function Set-MessageRead {
    <# Marks a message as read or unread. #>
    param ([string]$UserId, [string]$MessageId, [bool]$IsRead, [string]$Token)
    $body = '{"isRead":' + ($IsRead.ToString().ToLower()) + '}'
    Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId" `
        -Headers (Get-AuthHeaders -Token $Token) -Method Patch -Body $body -ErrorAction Stop | Out-Null
}

function Move-Message {
    <# Moves a message to $DestFolderId (use 'deleteditems', 'inbox', etc.). #>
    param ([string]$UserId, [string]$MessageId, [string]$DestFolderId, [string]$Token)
    $body = "{`"destinationId`":`"$DestFolderId`"}"
    Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId/move" `
        -Headers (Get-AuthHeaders -Token $Token) -Method Post -Body $body -ErrorAction Stop | Out-Null
}

function Remove-Message {
    <# Permanently deletes a message. #>
    param ([string]$UserId, [string]$MessageId, [string]$Token)
    Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId" `
        -Headers (Get-AuthHeaders -Token $Token -NoContentType) -Method Delete -ErrorAction Stop | Out-Null
}

function Send-GraphMail {
    <#
    Sends a mail on behalf of $FromUserId.
    $ToList / $CcList are comma-separated address strings.
    #>
    param (
        [string]$FromUserId,
        [string]$Token,
        [string]$Subject,
        [string]$Body,
        [string]$BodyType   = 'HTML',   # 'HTML' or 'Text'
        [string]$ToList,
        [string]$CcList     = '',
        [bool]  $SaveToSent = $true
    )
    function recipJson([string]$csv) {
        $list = [System.Collections.ArrayList]@()
        $csv.Split(',') | Where-Object { $_.Trim() } | ForEach-Object {
            $null = $list.Add([pscustomobject]@{ emailAddress = [pscustomobject]@{ address = $_.Trim() } })
        }
        return ,$list
    }
    $msgObj = [pscustomobject]@{
        subject      = $Subject
        body         = [pscustomobject]@{ contentType = $BodyType.ToLower(); content = $Body }
        toRecipients = (recipJson $ToList)
    }
    if ($CcList) { $msgObj | Add-Member -NotePropertyName ccRecipients -NotePropertyValue (recipJson $CcList) -Force }
    $payloadStr = ([pscustomobject]@{ message = $msgObj; saveToSentItems = $SaveToSent } | ConvertTo-Json -Depth 10)
    $bodyBytes  = [System.Text.Encoding]::UTF8.GetBytes($payloadStr)
    Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$FromUserId/sendMail" `
        -Headers (Get-AuthHeaders -Token $Token) -Method Post -Body $bodyBytes -ErrorAction Stop | Out-Null
}

function Send-GraphReply {
    <# Replies to a message (reply or reply-all). #>
    param (
        [string]$UserId,
        [string]$MessageId,
        [string]$Token,
        [string]$Body,
        [string]$BodyType = 'HTML',
        [bool]  $ReplyAll = $false
    )
    $action     = if ($ReplyAll) { 'replyAll' } else { 'reply' }
    $payloadStr = ([pscustomobject]@{ message = [pscustomobject]@{}; comment = $Body } | ConvertTo-Json -Depth 5)
    $bodyBytes  = [System.Text.Encoding]::UTF8.GetBytes($payloadStr)
    Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId/$action" `
        -Headers (Get-AuthHeaders -Token $Token) -Method Post -Body $bodyBytes -ErrorAction Stop | Out-Null
}

function Send-GraphForward {
    <# Forwards a message to a comma-separated list of addresses. #>
    param (
        [string]$UserId,
        [string]$MessageId,
        [string]$Token,
        [string]$ToList,
        [string]$Comment = ''
    )
    $recipList = [System.Collections.ArrayList]@()
    $ToList.Split(',') | Where-Object { $_.Trim() } | ForEach-Object {
        $null = $recipList.Add([pscustomobject]@{ emailAddress = [pscustomobject]@{ address = $_.Trim() } })
    }
    $payloadStr = ([pscustomobject]@{ toRecipients = $recipList; comment = $Comment } | ConvertTo-Json -Depth 5)
    $bodyBytes  = [System.Text.Encoding]::UTF8.GetBytes($payloadStr)
    Invoke-RestMethod `
        -Uri "https://graph.microsoft.com/v1.0/users/$UserId/messages/$MessageId/forward" `
        -Headers (Get-AuthHeaders -Token $Token) -Method Post -Body $bodyBytes -ErrorAction Stop | Out-Null
}

# ══════════════════════════════════════════════════════════════════════════════
#  SCRIPT-SCOPE STATE
# ══════════════════════════════════════════════════════════════════════════════
$script:tokenInfo       = $null
$script:debugMode       = $false
$script:currentUserId    = $null      # UPN or id of the mailbox being browsed
$script:currentFolderId  = ''
$script:globalSearchMode = $false    # $true when displaying cross-mailbox search results
$script:region           = ''        # e.g. 'EUR', 'FRA', 'NAM' — passed as Prefer header
$script:messages        = @()        # currently displayed messages
$script:currentMessage  = $null      # full message object (body fetched)
$script:currentMsgUserId = $null     # resolved userId used to load current message
$script:currentAttachments = @()
$script:downloadFolder  = [Environment]::GetFolderPath('Desktop')

# ── Colour palette ─────────────────────────────────────────────────────────────
$clrAccent   = [System.Drawing.Color]::FromArgb(0,  120, 215)
$clrGreen    = [System.Drawing.Color]::FromArgb(16, 124, 16)
$clrRed      = [System.Drawing.Color]::FromArgb(196, 43, 28)
$clrOrange   = [System.Drawing.Color]::FromArgb(202, 80, 16)
$clrGrayBg   = [System.Drawing.Color]::FromArgb(245, 245, 245)
$clrPanelBg  = [System.Drawing.Color]::FromArgb(250, 250, 250)
$clrDarkText = [System.Drawing.Color]::FromArgb(32,  32,  32)
$clrUnread   = [System.Drawing.Color]::FromArgb(0,  84, 166)

# ══════════════════════════════════════════════════════════════════════════════
#  FORM
# ══════════════════════════════════════════════════════════════════════════════
$form               = New-Object System.Windows.Forms.Form
$form.Text          = 'MailPwned  ·  Exchange / M365 Mail Explorer'
$form.Size          = New-Object System.Drawing.Size(1380, 860)
$form.MinimumSize   = New-Object System.Drawing.Size(1024, 620)
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$form.BackColor     = $clrGrayBg
$form.Font          = New-Object System.Drawing.Font('Segoe UI', 9)
$form.Icon          = [System.Drawing.SystemIcons]::Application

# ── Helper builders ────────────────────────────────────────────────────────────
$_rowH = 28
function New-AuthLabel([string]$text, [int]$x, [int]$w = 68, [int]$row = 1) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text; $l.Location = New-Object System.Drawing.Point($x, ($_rowH * $row + 3))
    $l.Size = New-Object System.Drawing.Size($w, 20)
    $l.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight; return $l
}
function New-AuthTextBox([string]$placeholder, [int]$x, [int]$w = 215, [bool]$isPassword = $false, [int]$row = 1) {
    $t = New-Object System.Windows.Forms.TextBox
    $t.Location = New-Object System.Drawing.Point($x, ($_rowH * $row))
    $t.Size = New-Object System.Drawing.Size($w, 24); $t.UseSystemPasswordChar = $isPassword
    if ($placeholder) { $script:_placeholderQueue.Add([PSCustomObject]@{ Ctrl=$t; Text=$placeholder }) | Out-Null }
    return $t
}
function New-AccentButton([string]$text, [int]$x, [int]$w = 80, [int]$h = 28, [int]$row = 1) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text; $b.Location = New-Object System.Drawing.Point($x, ($row * $_rowH))
    $b.Size = New-Object System.Drawing.Size($w, $h)
    $b.BackColor = $clrAccent; $b.ForeColor = [System.Drawing.Color]::White
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.FlatAppearance.BorderSize = 0
    $b.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    return $b
}

# ── TOP PANEL ─────────────────────────────────────────────────────────────────
$topPanel           = New-Object System.Windows.Forms.Panel
$topPanel.Dock      = [System.Windows.Forms.DockStyle]::Top
$topPanel.Height    = 140
$topPanel.BackColor = $clrPanelBg
$topPanel.Padding   = New-Object System.Windows.Forms.Padding(8, 6, 8, 4)

$grpAuth          = New-Object System.Windows.Forms.GroupBox
$grpAuth.Text     = 'Authentication'
$grpAuth.Font     = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$grpAuth.Location = New-Object System.Drawing.Point(8, 6)
$grpAuth.Size     = New-Object System.Drawing.Size(1340, 84)
$grpAuth.Anchor   = [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top

$lblTenant     = New-AuthLabel 'Tenant ID:'    8   68  1
$txtTenant     = New-AuthTextBox ''            80  215 $false 1
$lblClient     = New-AuthLabel 'Client ID:'  308   68  1
$txtClient     = New-AuthTextBox ''          380  215 $false 1
$lblSecret     = New-AuthLabel 'Secret:'    605   55  1
$txtSecret     = New-AuthTextBox ''         664  215 $true   1
$lblThumb      = New-AuthLabel 'Thumb:'     890   50  1
$txtThumb      = New-AuthTextBox ''         944  180 $false  1
$btnConnect    = New-AccentButton 'Connect' 1130  120  28     1

$lblRawToken   = New-AuthLabel 'Token:'      8    55   2
$txtRawToken   = New-AuthTextBox ''         64   740  $true   2

$lblRegion           = New-Object System.Windows.Forms.Label
$lblRegion.Text      = 'Region:'
$lblRegion.Location  = New-Object System.Drawing.Point(812, ($_rowH * 2 + 3))
$lblRegion.Size      = New-Object System.Drawing.Size(50, 20)
$lblRegion.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight

$cboRegion                     = New-Object System.Windows.Forms.ComboBox
$cboRegion.Location            = New-Object System.Drawing.Point(866, ($_rowH * 2))
$cboRegion.Size                = New-Object System.Drawing.Size(80, 24)
$cboRegion.DropDownStyle       = [System.Windows.Forms.ComboBoxStyle]::DropDown
$cboRegion.Items.AddRange(@('', 'EUR', 'FRA', 'NAM', 'GBR', 'APC', 'AUS', 'CAN', 'IND', 'JPN'))
$cboRegion.SelectedIndex       = 0

$grpAuth.Controls.AddRange(@($lblTenant,$txtTenant,$lblClient,$txtClient,$lblSecret,$txtSecret,$lblThumb,$txtThumb,$btnConnect,$lblRawToken,$txtRawToken,$lblRegion,$cboRegion))

# ── Mailbox / Search bar ───────────────────────────────────────────────────────
$pnlMailbar           = New-Object System.Windows.Forms.Panel
$pnlMailbar.Location  = New-Object System.Drawing.Point(8, 94)
$pnlMailbar.Size      = New-Object System.Drawing.Size(1340, 34)
$pnlMailbar.Anchor    = [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top

$lblMailbox           = New-Object System.Windows.Forms.Label
$lblMailbox.Text      = 'Mailbox:'
$lblMailbox.Location  = New-Object System.Drawing.Point(0, 8)
$lblMailbox.Size      = New-Object System.Drawing.Size(56, 22)
$lblMailbox.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight

$txtMailbox           = New-Object System.Windows.Forms.TextBox
$txtMailbox.Location  = New-Object System.Drawing.Point(60, 5)
$txtMailbox.Size      = New-Object System.Drawing.Size(260, 24)
$script:_placeholderQueue.Add([PSCustomObject]@{ Ctrl=$txtMailbox; Text='user@domain.com' }) | Out-Null

$btnLoadMailbox       = New-Object System.Windows.Forms.Button
$btnLoadMailbox.Text  = 'Load'
$btnLoadMailbox.Location = New-Object System.Drawing.Point(326, 3)
$btnLoadMailbox.Size  = New-Object System.Drawing.Size(60, 26)
$btnLoadMailbox.BackColor = $clrAccent
$btnLoadMailbox.ForeColor = [System.Drawing.Color]::White
$btnLoadMailbox.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$btnLoadMailbox.FlatAppearance.BorderSize = 0
$btnLoadMailbox.Font  = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

$btnClearMailbox              = New-Object System.Windows.Forms.Button
$btnClearMailbox.Text         = '✕'
$btnClearMailbox.Location     = New-Object System.Drawing.Point(390, 3)
$btnClearMailbox.Size         = New-Object System.Drawing.Size(30, 26)
$btnClearMailbox.BackColor    = $clrRed
$btnClearMailbox.ForeColor    = [System.Drawing.Color]::White
$btnClearMailbox.FlatStyle    = [System.Windows.Forms.FlatStyle]::Flat
$btnClearMailbox.FlatAppearance.BorderSize = 0
$btnClearMailbox.Font         = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

$lblSearch2           = New-Object System.Windows.Forms.Label
$lblSearch2.Text      = 'Search:'
$lblSearch2.Location  = New-Object System.Drawing.Point(428, 8)
$lblSearch2.Size      = New-Object System.Drawing.Size(50, 22)
$lblSearch2.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight

$txtSearch            = New-Object System.Windows.Forms.TextBox
$txtSearch.Location   = New-Object System.Drawing.Point(482, 5)
$txtSearch.Size       = New-Object System.Drawing.Size(648, 24)
$txtSearch.Anchor     = [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top
$script:_placeholderQueue.Add([PSCustomObject]@{ Ctrl=$txtSearch; Text='Search mails (KQL: subject:"password"  from:user@domain  hasAttachments:true …)' }) | Out-Null

$btnSearch            = New-Object System.Windows.Forms.Button
$btnSearch.Text       = 'Search'
$btnSearch.Location   = New-Object System.Drawing.Point(1138, 3)
$btnSearch.Size       = New-Object System.Drawing.Size(76, 26)
$btnSearch.Anchor     = [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top
$btnSearch.BackColor  = $clrGreen
$btnSearch.ForeColor  = [System.Drawing.Color]::White
$btnSearch.FlatStyle  = [System.Windows.Forms.FlatStyle]::Flat
$btnSearch.FlatAppearance.BorderSize = 0
$btnSearch.Font       = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

$btnCompose           = New-Object System.Windows.Forms.Button
$btnCompose.Text      = '✉  New Mail'
$btnCompose.Location  = New-Object System.Drawing.Point(1222, 3)
$btnCompose.Size      = New-Object System.Drawing.Size(112, 26)
$btnCompose.Anchor    = [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top
$btnCompose.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$btnCompose.FlatAppearance.BorderColor = $clrAccent
$btnCompose.ForeColor = $clrAccent
$btnCompose.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

$pnlMailbar.Controls.AddRange(@($lblMailbox,$txtMailbox,$btnLoadMailbox,$btnClearMailbox,$lblSearch2,$txtSearch,$btnSearch,$btnCompose))
$topPanel.Controls.AddRange(@($grpAuth,$pnlMailbar))

# ── OUTER SPLIT (Folders | Message list + Reading pane) ───────────────────────
$splitOuter               = New-Object System.Windows.Forms.SplitContainer
$splitOuter.Dock          = [System.Windows.Forms.DockStyle]::Fill
$splitOuter.Orientation   = [System.Windows.Forms.Orientation]::Vertical
$splitOuter.SplitterWidth = 5
$splitOuter.Panel1MinSize = 170
$splitOuter.Panel2MinSize = 600
$splitOuter.BackColor     = [System.Drawing.Color]::Silver

# ── INNER SPLIT (Message list | Reading pane) ─────────────────────────────────
$splitMain               = New-Object System.Windows.Forms.SplitContainer
$splitMain.Dock          = [System.Windows.Forms.DockStyle]::Fill
$splitMain.Orientation   = [System.Windows.Forms.Orientation]::Vertical
$splitMain.SplitterWidth = 5
$splitMain.Panel1MinSize = 380
$splitMain.Panel2MinSize = 340
$splitMain.BackColor     = [System.Drawing.Color]::Silver

# ── FOLDER TREE ───────────────────────────────────────────────────────────────
$pnlFolders           = New-Object System.Windows.Forms.Panel
$pnlFolders.Dock      = [System.Windows.Forms.DockStyle]::Fill
$pnlFolders.BackColor = $clrPanelBg

$pnlFoldersHdr            = New-Object System.Windows.Forms.Panel
$pnlFoldersHdr.Dock       = [System.Windows.Forms.DockStyle]::Top
$pnlFoldersHdr.Height     = 34
$pnlFoldersHdr.BackColor  = $clrAccent
$pnlFoldersHdr.Padding    = New-Object System.Windows.Forms.Padding(8,0,2,0)

$lblFoldersTitle           = New-Object System.Windows.Forms.Label
$lblFoldersTitle.Dock      = [System.Windows.Forms.DockStyle]::Fill
$lblFoldersTitle.Text      = 'Folders'
$lblFoldersTitle.ForeColor = [System.Drawing.Color]::White
$lblFoldersTitle.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$lblFoldersTitle.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$pnlFoldersHdr.Controls.Add($lblFoldersTitle)

$tvFolders                  = New-Object System.Windows.Forms.TreeView
$tvFolders.Dock             = [System.Windows.Forms.DockStyle]::Fill
$tvFolders.BackColor        = [System.Drawing.Color]::White
$tvFolders.Font             = New-Object System.Drawing.Font('Segoe UI', 9)
$tvFolders.BorderStyle      = [System.Windows.Forms.BorderStyle]::None
$tvFolders.ShowLines        = $false
$tvFolders.ShowPlusMinus    = $false
$tvFolders.FullRowSelect    = $true
$tvFolders.HideSelection    = $false
$tvFolders.ShowNodeToolTips = $true

$pnlFolders.Controls.Add($tvFolders)
$pnlFolders.Controls.Add($pnlFoldersHdr)

# ── LOG PANEL (below folder tree) ─────────────────────────────────────────────────────────────────────
$pnlLog              = New-Object System.Windows.Forms.Panel
$pnlLog.Dock         = [System.Windows.Forms.DockStyle]::Fill
$pnlLog.BackColor    = [System.Drawing.Color]::FromArgb(18, 18, 18)

$pnlLogHdr            = New-Object System.Windows.Forms.Panel
$pnlLogHdr.Dock       = [System.Windows.Forms.DockStyle]::Top
$pnlLogHdr.Height     = 26
$pnlLogHdr.BackColor  = [System.Drawing.Color]::FromArgb(40, 40, 40)

$lblLogTitle          = New-Object System.Windows.Forms.Label
$lblLogTitle.Dock     = [System.Windows.Forms.DockStyle]::Fill
$lblLogTitle.Text     = '  API Log'
$lblLogTitle.ForeColor= [System.Drawing.Color]::FromArgb(160, 160, 160)
$lblLogTitle.Font     = New-Object System.Drawing.Font('Consolas', 8)
$lblLogTitle.TextAlign= [System.Drawing.ContentAlignment]::MiddleLeft

$btnClearLog          = New-Object System.Windows.Forms.Button
$btnClearLog.Text     = 'Clear'
$btnClearLog.Dock     = [System.Windows.Forms.DockStyle]::Right
$btnClearLog.Width    = 46
$btnClearLog.FlatStyle= [System.Windows.Forms.FlatStyle]::Flat
$btnClearLog.FlatAppearance.BorderSize = 0
$btnClearLog.ForeColor= [System.Drawing.Color]::Silver
$btnClearLog.BackColor= [System.Drawing.Color]::FromArgb(55, 55, 55)
$btnClearLog.Font     = New-Object System.Drawing.Font('Segoe UI', 7)

$pnlLogHdr.Controls.Add($btnClearLog)
$pnlLogHdr.Controls.Add($lblLogTitle)

$rtbLog              = New-Object System.Windows.Forms.RichTextBox
$rtbLog.Dock         = [System.Windows.Forms.DockStyle]::Fill
$rtbLog.ReadOnly     = $true
$rtbLog.BackColor    = [System.Drawing.Color]::FromArgb(12, 12, 12)
$rtbLog.ForeColor    = [System.Drawing.Color]::FromArgb(200, 200, 200)
$rtbLog.Font         = New-Object System.Drawing.Font('Consolas', 8)
$rtbLog.BorderStyle  = [System.Windows.Forms.BorderStyle]::None
$rtbLog.ScrollBars   = [System.Windows.Forms.RichTextBoxScrollBars]::Both
$rtbLog.WordWrap     = $false

$pnlLog.Controls.Add($rtbLog)
$pnlLog.Controls.Add($pnlLogHdr)

$splitFolderLog               = New-Object System.Windows.Forms.SplitContainer
$splitFolderLog.Dock          = [System.Windows.Forms.DockStyle]::Fill
$splitFolderLog.Orientation   = [System.Windows.Forms.Orientation]::Horizontal
$splitFolderLog.SplitterWidth = 4
$splitFolderLog.Panel1MinSize = 80
$splitFolderLog.Panel2MinSize = 50
$splitFolderLog.BackColor     = [System.Drawing.Color]::FromArgb(40,40,40)
$splitFolderLog.Panel1.Controls.Add($pnlFolders)
$splitFolderLog.Panel2.Controls.Add($pnlLog)
$splitOuter.Panel1.Controls.Add($splitFolderLog)

# ── MESSAGE LIST (left part of inner split) ────────────────────────────────────
$pnlMessages           = New-Object System.Windows.Forms.Panel
$pnlMessages.Dock      = [System.Windows.Forms.DockStyle]::Fill

$pnlMsgToolbar           = New-Object System.Windows.Forms.Panel
$pnlMsgToolbar.Dock      = [System.Windows.Forms.DockStyle]::Top
$pnlMsgToolbar.Height    = 30
$pnlMsgToolbar.BackColor = [System.Drawing.Color]::FromArgb(240,240,240)
$pnlMsgToolbar.Padding   = New-Object System.Windows.Forms.Padding(2)

$btnMarkRead                          = New-Object System.Windows.Forms.Button
$btnMarkRead.Text                     = 'Mark Read'
$btnMarkRead.Dock                     = [System.Windows.Forms.DockStyle]::Left
$btnMarkRead.Width                    = 82
$btnMarkRead.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnMarkRead.FlatAppearance.BorderSize = 1
$btnMarkRead.Font                     = New-Object System.Drawing.Font('Segoe UI', 8)
$btnMarkRead.Enabled                  = $false

$btnMarkUnread                          = New-Object System.Windows.Forms.Button
$btnMarkUnread.Text                     = 'Unread'
$btnMarkUnread.Dock                     = [System.Windows.Forms.DockStyle]::Left
$btnMarkUnread.Width                    = 58
$btnMarkUnread.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnMarkUnread.FlatAppearance.BorderSize = 1
$btnMarkUnread.Font                     = New-Object System.Drawing.Font('Segoe UI', 8)
$btnMarkUnread.Enabled                  = $false

$btnDelete                          = New-Object System.Windows.Forms.Button
$btnDelete.Text                     = '🗑 Delete'
$btnDelete.Dock                     = [System.Windows.Forms.DockStyle]::Left
$btnDelete.Width                    = 72
$btnDelete.FlatStyle                = [System.Windows.Forms.FlatStyle]::Flat
$btnDelete.FlatAppearance.BorderSize = 1
$btnDelete.Font                     = New-Object System.Drawing.Font('Segoe UI', 8)
$btnDelete.ForeColor                = $clrRed
$btnDelete.Enabled                  = $false

$lblMsgCount                  = New-Object System.Windows.Forms.Label
$lblMsgCount.Dock             = [System.Windows.Forms.DockStyle]::Fill
$lblMsgCount.Text             = ''
$lblMsgCount.Font             = New-Object System.Drawing.Font('Segoe UI', 8)
$lblMsgCount.ForeColor        = [System.Drawing.Color]::Gray
$lblMsgCount.TextAlign        = [System.Drawing.ContentAlignment]::MiddleRight
$lblMsgCount.Padding          = New-Object System.Windows.Forms.Padding(0,0,6,0)

$pnlMsgToolbar.Controls.Add($lblMsgCount)
$pnlMsgToolbar.Controls.Add($btnDelete)
$pnlMsgToolbar.Controls.Add($btnMarkUnread)
$pnlMsgToolbar.Controls.Add($btnMarkRead)

$listMessages               = New-Object System.Windows.Forms.ListView
$listMessages.Dock          = [System.Windows.Forms.DockStyle]::Fill
$listMessages.View          = [System.Windows.Forms.View]::Details
$listMessages.FullRowSelect = $true
$listMessages.GridLines     = $false
$listMessages.MultiSelect   = $false
$listMessages.HideSelection = $false
$listMessages.Font          = New-Object System.Drawing.Font('Segoe UI', 9)
$listMessages.BackColor     = [System.Drawing.Color]::White

foreach ($colDef in @(
    @{ Text='📎'; Width=20; Align='Center' }
    @{ Text='From';                Width=180; Align='Left' }
    @{ Text='Subject';             Width=340; Align='Left' }
    @{ Text='Date';                Width=140; Align='Left' }
    @{ Text='Preview';             Width=400; Align='Left' }
    @{ Text='Mailbox';             Width=0;   Align='Left' }   # hidden; shown during global search
)) {
    $ch = New-Object System.Windows.Forms.ColumnHeader
    $ch.Text = $colDef.Text; $ch.Width = $colDef.Width
    $ch.TextAlign = [System.Windows.Forms.HorizontalAlignment]::($colDef.Align)
    $listMessages.Columns.Add($ch) | Out-Null
}

# Context menu for message list
$ctxMsg          = New-Object System.Windows.Forms.ContextMenuStrip
$ctxReply        = New-Object System.Windows.Forms.ToolStripMenuItem('↩  Reply')
$ctxReplyAll     = New-Object System.Windows.Forms.ToolStripMenuItem('↩↩  Reply All')
$ctxForward      = New-Object System.Windows.Forms.ToolStripMenuItem('→  Forward')
$ctxSep1         = New-Object System.Windows.Forms.ToolStripSeparator
$ctxMarkRead     = New-Object System.Windows.Forms.ToolStripMenuItem('Mark as Read')
$ctxMarkUnread   = New-Object System.Windows.Forms.ToolStripMenuItem('Mark as Unread')
$ctxSep2         = New-Object System.Windows.Forms.ToolStripSeparator
$ctxDelete       = New-Object System.Windows.Forms.ToolStripMenuItem('🗑  Delete')
$ctxDelete.ForeColor = $clrRed
$ctxMsg.Items.AddRange(@($ctxReply,$ctxReplyAll,$ctxForward,$ctxSep1,$ctxMarkRead,$ctxMarkUnread,$ctxSep2,$ctxDelete))
$listMessages.ContextMenuStrip = $ctxMsg

$pnlMessages.Controls.Add($listMessages)
$pnlMessages.Controls.Add($pnlMsgToolbar)
$splitMain.Panel1.Controls.Add($pnlMessages)

# ── READING PANE ──────────────────────────────────────────────────────────────
$pnlReading              = New-Object System.Windows.Forms.Panel
$pnlReading.Dock         = [System.Windows.Forms.DockStyle]::Fill
$pnlReading.BackColor    = $clrPanelBg

$pnlReadingHdr            = New-Object System.Windows.Forms.Panel
$pnlReadingHdr.Dock       = [System.Windows.Forms.DockStyle]::Top
$pnlReadingHdr.Height     = 90
$pnlReadingHdr.BackColor  = [System.Drawing.Color]::White
$pnlReadingHdr.Padding    = New-Object System.Windows.Forms.Padding(10, 6, 8, 4)
$pnlReadingHdr.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle

$lblSubject            = New-Object System.Windows.Forms.Label
$lblSubject.Dock       = [System.Windows.Forms.DockStyle]::Top
$lblSubject.Text       = 'Select a message to read it here.'
$lblSubject.Font       = New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)
$lblSubject.ForeColor  = $clrDarkText
$lblSubject.Height     = 32
$lblSubject.Padding    = New-Object System.Windows.Forms.Padding(0,4,0,0)

$lblMeta               = New-Object System.Windows.Forms.Label
$lblMeta.Dock          = [System.Windows.Forms.DockStyle]::Fill
$lblMeta.Text          = ''
$lblMeta.Font          = New-Object System.Drawing.Font('Segoe UI', 8.5)
$lblMeta.ForeColor     = [System.Drawing.Color]::FromArgb(90,90,90)
$lblMeta.Padding       = New-Object System.Windows.Forms.Padding(0,2,0,0)

$pnlReadingHdr.Controls.Add($lblMeta)
$pnlReadingHdr.Controls.Add($lblSubject)

$pnlReadingActions            = New-Object System.Windows.Forms.Panel
$pnlReadingActions.Dock       = [System.Windows.Forms.DockStyle]::Top
$pnlReadingActions.Height     = 34
$pnlReadingActions.BackColor  = [System.Drawing.Color]::FromArgb(248,248,248)
$pnlReadingActions.Padding    = New-Object System.Windows.Forms.Padding(6,3,4,2)

function New-ActionBtn([string]$text, [int]$w = 90) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text; $b.Dock = [System.Windows.Forms.DockStyle]::Left; $b.Width = $w
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.FlatAppearance.BorderColor = [System.Drawing.Color]::LightGray
    $b.Font = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $b.Enabled = $false
    return $b
}

$btnReply       = New-ActionBtn '↩ Reply'         80
$btnReplyAll    = New-ActionBtn '↩↩ Reply All'     96
$btnForward     = New-ActionBtn '→ Forward'        80
$btnSaveAttach  = New-ActionBtn '📎 Attachments'   110
$btnSaveAttach.Enabled = $false

$pnlReadingActions.Controls.Add($btnSaveAttach)
$pnlReadingActions.Controls.Add($btnForward)
$pnlReadingActions.Controls.Add($btnReplyAll)
$pnlReadingActions.Controls.Add($btnReply)

$wbBody                   = New-Object System.Windows.Forms.WebBrowser
$wbBody.Dock              = [System.Windows.Forms.DockStyle]::Fill
$wbBody.IsWebBrowserContextMenuEnabled = $false
$wbBody.AllowNavigation   = $true
$wbBody.ScriptErrorsSuppressed = $true
$wbBody.AllowWebBrowserDrop = $false
$wbBody.ScrollBarsEnabled = $true

$pnlReading.Controls.Add($wbBody)
$pnlReading.Controls.Add($pnlReadingActions)
$pnlReading.Controls.Add($pnlReadingHdr)
$splitMain.Panel2.Controls.Add($pnlReading)

$splitOuter.Panel2.Controls.Add($splitMain)

# ── STATUS BAR ────────────────────────────────────────────────────────────────
$statusStrip             = New-Object System.Windows.Forms.StatusStrip
$statusStrip.BackColor   = $clrGrayBg
$statusLabel             = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusLabel.Text        = 'Not connected.'
$statusLabel.Spring      = $true
$statusLabel.TextAlign   = [System.Drawing.ContentAlignment]::MiddleLeft
$statusLabel.ForeColor   = $clrDarkText
$statusResultCount             = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusResultCount.Text        = 'Messages: 0'
$statusResultCount.BorderSides = [System.Windows.Forms.ToolStripStatusLabelBorderSides]::Left
$statusResultCount.ForeColor   = [System.Drawing.Color]::Gray
$statusProgress                       = New-Object System.Windows.Forms.ToolStripProgressBar
$statusProgress.Width                 = 140
$statusProgress.Style                 = [System.Windows.Forms.ProgressBarStyle]::Marquee
$statusProgress.Visible               = $false
$statusProgress.MarqueeAnimationSpeed = 30
$statusStrip.Items.AddRange(@($statusLabel,$statusResultCount,$statusProgress))

# ── MENU STRIP ────────────────────────────────────────────────────────────────
$menuStrip           = New-Object System.Windows.Forms.MenuStrip
$menuStrip.BackColor = $clrPanelBg

$menuFile         = New-Object System.Windows.Forms.ToolStripMenuItem('File')
$miSetDownload    = New-Object System.Windows.Forms.ToolStripMenuItem('Set Download Folder…')
$miExportCsv      = New-Object System.Windows.Forms.ToolStripMenuItem('Export Message List to CSV…')
$miSepF           = New-Object System.Windows.Forms.ToolStripSeparator
$miExit           = New-Object System.Windows.Forms.ToolStripMenuItem('Exit')
$menuFile.DropDownItems.AddRange(@($miSetDownload,$miExportCsv,$miSepF,$miExit))

$menuView         = New-Object System.Windows.Forms.ToolStripMenuItem('View')
$miShowUnread     = New-Object System.Windows.Forms.ToolStripMenuItem('Show Unread Only')
$miShowUnread.CheckOnClick = $true
$miTopCount       = New-Object System.Windows.Forms.ToolStripMenuItem('Max messages per load (default 50)…')
$miToggleLog      = New-Object System.Windows.Forms.ToolStripMenuItem('Show / Hide API Log')
$miToggleLog.CheckOnClick = $true
$miToggleLog.Checked      = $true
$menuView.DropDownItems.AddRange(@($miShowUnread,$miTopCount,$miToggleLog))

$menuHelp  = New-Object System.Windows.Forms.ToolStripMenuItem('Help')
$miAbout   = New-Object System.Windows.Forms.ToolStripMenuItem('About MailPwned GUI')
$menuHelp.DropDownItems.Add($miAbout) | Out-Null
$menuStrip.Items.AddRange(@($menuFile,$menuView,$menuHelp))

# ── ASSEMBLE FORM ─────────────────────────────────────────────────────────────
$form.Controls.Add($splitOuter)
$form.Controls.Add($topPanel)
$form.Controls.Add($statusStrip)
$form.Controls.Add($menuStrip)
$form.MainMenuStrip = $menuStrip

# ══════════════════════════════════════════════════════════════════════════════
#  UI HELPER LAYER
# ══════════════════════════════════════════════════════════════════════════════

function Update-Status {
    param ([string]$Message, [bool]$Busy = $false, [System.Drawing.Color]$Color = $clrDarkText)
    $statusLabel.Text = $Message; $statusLabel.ForeColor = $Color
    $statusProgress.Visible = $Busy; $statusStrip.Refresh()
    [System.Windows.Forms.Application]::DoEvents()
}

function Set-WbContent {
    # Write HTML to a temp file and navigate to it — avoids all async race conditions
    # with DocumentText / Navigate('about:blank') on WinForms WebBrowser.
    param ([string]$Html = '')
    if (-not $Html) {
        $wbBody.Navigate('about:blank')
        return
    }
    try {
        $tmp = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'mailpwned_preview.html')
        [System.IO.File]::WriteAllText($tmp, $Html, [System.Text.Encoding]::UTF8)
        $wbBody.Navigate($tmp)
    } catch { }
}

function Write-Log {
    param ([string]$Message, [string]$Level = 'INFO')
    $ts    = (Get-Date).ToString('HH:mm:ss.fff')
    $line  = "[$ts][$Level] $Message"
    $color = switch ($Level) {
        'OK'   { [System.Drawing.Color]::FromArgb(80,  220, 80)  }
        'WARN' { [System.Drawing.Color]::FromArgb(255, 200, 0)   }
        'ERR'  { [System.Drawing.Color]::FromArgb(255, 90,  90)  }
        'REQ'  { [System.Drawing.Color]::FromArgb(100, 190, 255) }
        'RESP' { [System.Drawing.Color]::FromArgb(180, 140, 255) }
        'DEBUG'{ [System.Drawing.Color]::FromArgb(140, 140, 140) }
        default{ [System.Drawing.Color]::FromArgb(200, 200, 200) }
    }
    $rtbLog.SelectionStart  = $rtbLog.TextLength
    $rtbLog.SelectionLength = 0
    $rtbLog.SelectionColor  = $color
    $rtbLog.AppendText("$line`n")
    $rtbLog.ScrollToCaret()
    [System.Windows.Forms.Application]::DoEvents()
}

function Invoke-GuiTokenRefresh {
    $tc = $txtTenant.Text.Trim(); $cc = $txtClient.Text.Trim()
    $sc = $txtSecret.Text.Trim(); $th = $txtThumb.Text.Trim()
    if (-not $script:tokenInfo -or -not $tc -or -not $cc) { return }
    try {
        $script:tokenInfo = Update-AccessToken -TokenInfo $script:tokenInfo `
            -TenantId $tc -ClientId $cc -ClientSecret $sc -CertificateThumbprint $th -DebugMode $script:debugMode
    } catch { }
}

function Get-SelectedMessage {
    if ($listMessages.SelectedItems.Count -gt 0) { return $listMessages.SelectedItems[0].Tag }
    return $null
}

function Populate-MessageList {
    param ([array]$Msgs)
    # Show / hide the Mailbox column (index 5) depending on search mode
    $mailboxCol = $listMessages.Columns[5]
    if ($script:globalSearchMode) {
        if ($mailboxCol.Width -eq 0) { $mailboxCol.Width = 200 }
    } else {
        $mailboxCol.Width = 0
    }
    $listMessages.BeginUpdate()
    $listMessages.Items.Clear()
    foreach ($m in $Msgs) {
        $fromAddr  = if ($m.from.emailAddress.address) { $m.from.emailAddress.address } else { '(unknown)' }
        $fromDisp  = if ($m.from.emailAddress.name)    { $m.from.emailAddress.name    } else { $fromAddr  }
        $attach    = if ($m.hasAttachments) { '📎' } else { '' }
        $mailboxHint = if ($m._mailboxUpn) { $m._mailboxUpn } else { '' }
        $rcvd      = try { ([datetime]$m.receivedDateTime).ToString('yyyy-MM-dd HH:mm') } catch { [string]$m.receivedDateTime }
        $lvi       = New-Object System.Windows.Forms.ListViewItem($attach)
        $lvi.SubItems.Add($fromDisp)          | Out-Null
        $lvi.SubItems.Add($m.subject)         | Out-Null
        $lvi.SubItems.Add($rcvd)              | Out-Null
        $lvi.SubItems.Add($m.bodyPreview)     | Out-Null
        $lvi.SubItems.Add($mailboxHint)       | Out-Null
        $lvi.Tag = $m
        if (-not $m.isRead) {
            $lvi.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
            $lvi.ForeColor = $clrUnread
        }
        $listMessages.Items.Add($lvi) | Out-Null
    }
    $listMessages.EndUpdate()
    $statusResultCount.Text = "Messages: $($Msgs.Count)"
}

function Show-Message {
    param ([object]$MsgSummary)
    if (-not $MsgSummary) { return }
    # In global-search mode each message carries _mailboxUpn; fall back to it when no mailbox is loaded
    $targetUserId = if ($script:currentUserId) { $script:currentUserId } `
                    elseif ($MsgSummary._mailboxUpn) { $MsgSummary._mailboxUpn } `
                    else { return }

    Update-Status '  Loading message…' $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    try {
        Invoke-GuiTokenRefresh
        $rgn = $cboRegion.Text.Trim()
        $msg, $atts = Get-MessageBody -UserId $targetUserId -MessageId $MsgSummary.id -Token $script:tokenInfo.accessToken -Region $rgn
        $script:currentMessage     = $msg
        $script:currentAttachments = $atts
        $script:currentMsgUserId   = $targetUserId

        # Header
        $lblSubject.Text = if ($msg.subject) { $msg.subject } else { '(no subject)' }
        $fromLine  = "From: $($msg.from.emailAddress.name) <$($msg.from.emailAddress.address)>"
        $toLine    = "To: " + (($msg.toRecipients | ForEach-Object { $_.emailAddress.address }) -join ', ')
        $dateLine  = "Date: $($msg.receivedDateTime)"
        $ccLine    = if ($msg.ccRecipients) { "  |  Cc: " + (($msg.ccRecipients | ForEach-Object { $_.emailAddress.address }) -join ', ') } else { '' }
        $lblMeta.Text = "$fromLine   |   $toLine$ccLine   |   $dateLine"

        # Body — render HTML in WebBrowser, embedding inline images as base64 data URIs
        $htmlContent = $msg.body.content
        if ($msg.body.contentType -eq 'html' -or $msg.body.contentType -eq 'HTML') {
            foreach ($att in $atts) {
                if ($att.isInline -and $att.contentId -and $att.contentBytes) {
                    $dataUri     = "data:$($att.contentType);base64,$($att.contentBytes)"
                    $htmlContent = $htmlContent -replace [regex]::Escape("cid:$($att.contentId)"), $dataUri
                }
            }
        } else {
            $escaped     = [System.Net.WebUtility]::HtmlEncode($htmlContent)
            $htmlContent = "<pre style='font-family:Segoe UI,sans-serif;font-size:13px;white-space:pre-wrap;'>$escaped</pre>"
        }
        $baseCss = "body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;margin:12px;word-wrap:break-word;}img{max-width:100%;height:auto;}"
        Set-WbContent "<!DOCTYPE html><html><head><meta http-equiv=`"X-UA-Compatible`" content=`"IE=edge`"><meta charset=`"UTF-8`"><style>$baseCss</style></head><body>$htmlContent</body></html>"

        # Action buttons
        $btnReply.Enabled      = $true
        $btnReplyAll.Enabled   = $true
        $btnForward.Enabled    = $true
        $btnSaveAttach.Enabled = ($atts.Count -gt 0)
        $btnMarkRead.Enabled   = $true
        $btnMarkUnread.Enabled = $true
        $btnDelete.Enabled     = $true

        # Attachment label
        if ($atts.Count -gt 0) {
            $attNames = ($atts | ForEach-Object { $_.name }) -join ', '
            $btnSaveAttach.Text = "📎 $($atts.Count) Attachment(s)"
            Update-Status "  $($msg.subject)  |  $($atts.Count) attachment(s): $attNames" $false $clrGreen
        } else {
            $btnSaveAttach.Text = '📎 Attachments'
            Update-Status "  $($msg.subject)" $false $clrGreen
        }

        # Mark as read in the background (fire-and-forget)
        try {
            if (-not $MsgSummary.isRead) {
                Set-MessageRead -UserId $targetUserId -MessageId $msg.id `
                    -IsRead $true -Token $script:tokenInfo.accessToken
                # Update list item visual
                if ($listMessages.SelectedItems.Count -gt 0) {
                    $lvi           = $listMessages.SelectedItems[0]
                    $lvi.Font      = New-Object System.Drawing.Font('Segoe UI', 9)
                    $lvi.ForeColor = [System.Drawing.Color]::Empty
                    $lvi.Tag.isRead = $true
                }
            }
        } catch { }

    } catch {
        $lblSubject.Text = 'Error loading message.'
        $lblMeta.Text    = ''
        Set-WbContent "<html><body><p style='color:red;font-family:Segoe UI,sans-serif;'>$([System.Net.WebUtility]::HtmlEncode($_.Exception.Message))</p></body></html>"
        Update-Status "  Error: $($_.Exception.Message)" $false $clrRed
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

function Load-FolderMessages {
    param ([string]$FolderId = '', [string]$Label = 'Inbox')
    if (-not $script:tokenInfo -or -not $script:currentUserId) {
        Write-Log 'Load-FolderMessages: no token or no user selected' 'WARN'
        return
    }

    Update-Status "  Loading $Label …" $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    Write-Log "Loading folder '$Label' (FolderId='$FolderId') for $($script:currentUserId)" 'INFO'

    try {
        Invoke-GuiTokenRefresh
        $top    = if ($script:_maxMessages) { $script:_maxMessages } else { 50 }
        $filter = if ($miShowUnread.Checked) { 'isRead eq false' } else { '' }
        $rgn    = $cboRegion.Text.Trim()
        $msgs   = Get-Messages -UserId $script:currentUserId -Token $script:tokenInfo.accessToken `
                               -FolderId $FolderId -Filter $filter -Top $top -Region $rgn
        $script:messages        = $msgs
        $script:currentFolderId = $FolderId
        Populate-MessageList -Msgs $msgs
        Write-Log "Folder '$Label' loaded: $($msgs.Count) message(s)" 'OK'
        Update-Status "  $Label  ·  $($msgs.Count) message(s) loaded." $false $clrGreen
    } catch {
        Write-Log "Load-FolderMessages ERROR: $($_.Exception.Message)" 'ERR'
        Update-Status "  Error loading $Label`: $($_.Exception.Message)" $false $clrRed
    } finally {
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

function Load-Folders {
    if (-not $script:tokenInfo -or -not $script:currentUserId) {
        Write-Log 'Load-Folders: no token or no user set' 'WARN'
        return
    }

    Update-Status '  Loading folders…' $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $tvFolders.Nodes.Clear()
    $lblFoldersTitle.Text = $script:currentUserId
    Write-Log "Loading folders for mailbox: $($script:currentUserId)" 'INFO'

    try {
        $folders = Get-MailFolders -UserId $script:currentUserId -Token $script:tokenInfo.accessToken
        Write-Log "Raw folder count from API: $($folders.Count)" 'DEBUG'
        $tvFolders.BeginUpdate()

        # Well-known folders first, then the rest alphabetically
        $wellKnown = @('inbox','sentitems','drafts','deleteditems','junkemail','outbox','archive','recoverableitemsdeletions')
        $icons     = @{
            inbox                      = '📥'
            sentitems                  = '📤'
            drafts                     = '📝'
            deleteditems               = '🗑'
            junkemail                  = '⚠'
            outbox                     = '📬'
            archive                    = '📦'
            recoverableitemsdeletions  = '♻'
        }
        $ordered = @()
        foreach ($wk in $wellKnown) {
            $f = $folders | Where-Object { $_.wellKnownName -eq $wk -or $_.id -eq $wk }
            if ($f) { $ordered += $f }
        }
        $others = $folders | Where-Object { $_.wellKnownName -notin $wellKnown } | Sort-Object displayName
        $ordered += $others

        foreach ($folder in $ordered) {
            $wkn     = if ($folder.wellKnownName) { $folder.wellKnownName } else { '' }
            $icon    = if ($wkn -and $icons.ContainsKey($wkn)) { $icons[$wkn] } else { '📁' }
            $unread  = if ($folder.unreadItemCount -gt 0) { "  [$($folder.unreadItemCount)]" } else { '' }
            $node             = New-Object System.Windows.Forms.TreeNode
            $node.Text        = "$icon  $($folder.displayName)$unread"
            $node.ToolTipText = "$($folder.totalItemCount) items / $($folder.unreadItemCount) unread"
            $node.Tag         = @{ FolderId = $folder.id; WellKnown = $wkn; Label = $folder.displayName }
            Write-Log "  Folder: '$($folder.displayName)' id=$($folder.id) unread=$($folder.unreadItemCount)" 'DEBUG'
            if ($folder.childFolderCount -gt 0) {
                $dummy = New-Object System.Windows.Forms.TreeNode '[…]'
                $dummy.Tag = '__DUMMY__'
                $node.Nodes.Add($dummy) | Out-Null
            }
            $tvFolders.Nodes.Add($node) | Out-Null
        }
        Write-Log "Folders rendered: $($tvFolders.Nodes.Count) top-level node(s)" 'OK'
        Update-Status "  Folders loaded for $($script:currentUserId)." $false $clrGreen

        # Auto-select inbox
        $inboxNode = $tvFolders.Nodes | Where-Object { $_.Tag -is [hashtable] -and $_.Tag.WellKnown -eq 'inbox' }
        if ($inboxNode) {
            $tvFolders.SelectedNode = $inboxNode
            Load-FolderMessages -FolderId $inboxNode.Tag.FolderId -Label 'Inbox'
        } else {
            Write-Log 'Inbox node not found after folder load' 'WARN'
        }
    } catch {
        Write-Log "Load-Folders ERROR: $($_.Exception.Message)" 'ERR'
        Update-Status "  Error loading folders: $($_.Exception.Message)" $false $clrRed
    } finally {
        $tvFolders.EndUpdate()   # always call, even after an exception
        $form.Cursor            = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

# ── Compose window ─────────────────────────────────────────────────────────────
function Show-ComposeWindow {
    param (
        [string]$To         = '',
        [string]$Subject    = '',
        [string]$Body       = '',
        [string]$Mode       = 'New',    # 'New' | 'Reply' | 'ReplyAll' | 'Forward'
        [string]$MessageId  = ''
    )

    $cw               = New-Object System.Windows.Forms.Form
    $cw.Text          = switch ($Mode) { 'Reply' {'Reply'} 'ReplyAll' {'Reply All'} 'Forward' {'Forward'} default {'New Message'} }
    $cw.Size          = New-Object System.Drawing.Size(820, 620)
    $cw.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterParent
    $cw.Font          = New-Object System.Drawing.Font('Segoe UI', 9)
    $cw.BackColor     = [System.Drawing.Color]::White
    $cw.MinimumSize   = New-Object System.Drawing.Size(600, 400)

    $pnlTop            = New-Object System.Windows.Forms.Panel
    $pnlTop.Dock       = [System.Windows.Forms.DockStyle]::Top
    $pnlTop.Height     = 110
    $pnlTop.Padding    = New-Object System.Windows.Forms.Padding(8, 8, 8, 4)
    $pnlTop.BackColor  = [System.Drawing.Color]::FromArgb(248,248,248)
    $pnlTop.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle

    function New-FieldRow([string]$label, [string]$prefill, [int]$y) {
        $lbl = New-Object System.Windows.Forms.Label
        $lbl.Text = $label; $lbl.Location = New-Object System.Drawing.Point(4, ($y+3))
        $lbl.Size = New-Object System.Drawing.Size(60, 22); $lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
        $txt = New-Object System.Windows.Forms.TextBox
        $txt.Text = $prefill; $txt.Location = New-Object System.Drawing.Point(68, $y)
        $txt.Size = New-Object System.Drawing.Size(720, 24); $txt.Anchor = [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top
        $pnlTop.Controls.AddRange(@($lbl,$txt))
        return $txt
    }
    $txtTo      = New-FieldRow 'To:'       $To       4
    $txtCc      = New-FieldRow 'Cc:'       ''        30
    $txtSubject = New-FieldRow 'Subject:'  $Subject  56
    $txtBodyType           = New-Object System.Windows.Forms.ComboBox
    $txtBodyType.Location  = New-Object System.Drawing.Point(68, 84)
    $txtBodyType.Size      = New-Object System.Drawing.Size(80, 24)
    $txtBodyType.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $txtBodyType.Items.AddRange(@('Text','HTML'))
    $txtBodyType.SelectedIndex = 0
    $lblBodyType           = New-Object System.Windows.Forms.Label
    $lblBodyType.Text      = 'Format:'
    $lblBodyType.Location  = New-Object System.Drawing.Point(4, 87)
    $lblBodyType.Size      = New-Object System.Drawing.Size(60, 22)
    $lblBodyType.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $pnlTop.Controls.AddRange(@($lblBodyType,$txtBodyType))

    $rtbCompose           = New-Object System.Windows.Forms.RichTextBox
    $rtbCompose.Dock      = [System.Windows.Forms.DockStyle]::Fill
    $rtbCompose.Font      = New-Object System.Drawing.Font('Consolas', 10)
    $rtbCompose.Text      = $Body
    $rtbCompose.ScrollBars = [System.Windows.Forms.RichTextBoxScrollBars]::Vertical
    $rtbCompose.BorderStyle = [System.Windows.Forms.BorderStyle]::None

    $pnlBottom            = New-Object System.Windows.Forms.Panel
    $pnlBottom.Dock       = [System.Windows.Forms.DockStyle]::Bottom
    $pnlBottom.Height     = 40
    $pnlBottom.BackColor  = [System.Drawing.Color]::FromArgb(245,245,245)
    $pnlBottom.Padding    = New-Object System.Windows.Forms.Padding(8,5,8,5)

    $btnSend             = New-Object System.Windows.Forms.Button
    $btnSend.Text        = '✉  Send'
    $btnSend.Dock        = [System.Windows.Forms.DockStyle]::Right
    $btnSend.Width       = 100
    $btnSend.BackColor   = $clrGreen
    $btnSend.ForeColor   = [System.Drawing.Color]::White
    $btnSend.FlatStyle   = [System.Windows.Forms.FlatStyle]::Flat
    $btnSend.FlatAppearance.BorderSize = 0
    $btnSend.Font        = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

    $btnCancelC         = New-Object System.Windows.Forms.Button
    $btnCancelC.Text    = 'Cancel'
    $btnCancelC.Dock    = [System.Windows.Forms.DockStyle]::Right
    $btnCancelC.Width   = 80
    $btnCancelC.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat

    $pnlBottom.Controls.Add($btnSend)
    $pnlBottom.Controls.Add($btnCancelC)

    $cw.Controls.Add($rtbCompose)
    $cw.Controls.Add($pnlTop)
    $cw.Controls.Add($pnlBottom)

    $btnCancelC.Add_Click({ $cw.Close() })

    $btnSend.Add_Click({
        $toAddr  = $txtTo.Text.Trim()
        $subj    = $txtSubject.Text.Trim()
        $bdy     = $rtbCompose.Text
        $btype   = $txtBodyType.SelectedItem.ToString()
        $ccAddr  = $txtCc.Text.Trim()

        if ([string]::IsNullOrEmpty($toAddr)) {
            [System.Windows.Forms.MessageBox]::Show('Please fill in the To field.', 'Missing Recipient',
                [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            return
        }
        $btnSend.Enabled = $false; $btnSend.Text = 'Sending…'
        try {
            Invoke-GuiTokenRefresh
            switch ($Mode) {
                'Reply' {
                    Send-GraphReply -UserId $script:currentUserId -MessageId $MessageId `
                        -Token $script:tokenInfo.accessToken -Body $bdy -BodyType $btype -ReplyAll $false
                }
                'ReplyAll' {
                    Send-GraphReply -UserId $script:currentUserId -MessageId $MessageId `
                        -Token $script:tokenInfo.accessToken -Body $bdy -BodyType $btype -ReplyAll $true
                }
                'Forward' {
                    Send-GraphForward -UserId $script:currentUserId -MessageId $MessageId `
                        -Token $script:tokenInfo.accessToken -ToList $toAddr -Comment $bdy
                }
                default {
                    Send-GraphMail -FromUserId $script:currentUserId -Token $script:tokenInfo.accessToken `
                        -Subject $subj -Body $bdy -BodyType $btype -ToList $toAddr -CcList $ccAddr -SaveToSent $true
                }
            }
            Update-Status '  Mail sent successfully.' $false $clrGreen
            $cw.Close()
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Send failed:`n$($_.Exception.Message)", 'Send Error',
                [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
            $btnSend.Enabled = $true; $btnSend.Text = '✉  Send'
        }
    })

    $cw.ShowDialog($form) | Out-Null
}

# ══════════════════════════════════════════════════════════════════════════════
#  EVENT HANDLERS
# ══════════════════════════════════════════════════════════════════════════════
$script:_maxMessages = 50

$form.Add_Shown({
    $splitOuter.SplitterDistance      = 220
    $splitMain.SplitterDistance       = [int]($splitOuter.Panel2.Width * 0.50)
    $splitFolderLog.SplitterDistance  = 380
    foreach ($ph in $script:_placeholderQueue) {
        try { [MailPwned.Win32]::SendMessage($ph.Ctrl.Handle, 0x1501, [IntPtr]1, $ph.Text) | Out-Null } catch {}
    }
})

# ── Connect ────────────────────────────────────────────────────────────────────
$btnConnect.Add_Click({
    $tc  = $txtTenant.Text.Trim(); $cc  = $txtClient.Text.Trim()
    $sc  = $txtSecret.Text.Trim(); $th  = $txtThumb.Text.Trim()
    $tok = $txtRawToken.Text.Trim()

    Update-Status '  Connecting…' $true
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        if ($tok) {
            $roles, $exp      = Get-TokenInformation -Token $tok -DebugMode $script:debugMode
            $script:tokenInfo = @{ accessToken = $tok; tokenExpirationDate = $exp }
        } elseif ($tc -and $cc -and ($sc -or $th)) {
            $ti = Connect-ToGraph -TenantId $tc -ClientId $cc -ClientSecret $sc `
                                  -CertificateThumbprint $th -DebugMode $script:debugMode
            if ($ti) {
                $script:tokenInfo = $ti
                $roles, $exp      = Get-TokenInformation -Token $ti.accessToken -DebugMode $script:debugMode
            } else {
                Update-Status '  Authentication failed.' $false $clrRed; return
            }
        } else {
            [System.Windows.Forms.MessageBox]::Show(
                "Provide TenantId + ClientId + Secret/Thumbprint, or a raw Access Token.",
                'Missing Credentials', [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            Update-Status '  Credentials missing.' $false $clrOrange; return
        }
        $expStr = if ($exp) { $exp.ToString('g') } else { 'unknown' }
        $roleStr = if ($roles) { $roles -join ', ' } else { '(no roles)' }
        $script:region = $cboRegion.Text.Trim()
        $regionStr = if ($script:region) { "  ·  Region: $($script:region)" } else { '' }
        Update-Status "  Connected  ·  Roles: $roleStr  ·  Expires: $expStr$regionStr" $false $clrGreen
        $btnConnect.BackColor = $clrGreen; $btnConnect.Text = 'Connected'
    } catch {
        Update-Status "  Error: $($_.Exception.Message)" $false $clrRed
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
})

# ── Load mailbox ───────────────────────────────────────────────────────────────
$doLoadMailbox = {
    if (-not $script:tokenInfo) {
        [System.Windows.Forms.MessageBox]::Show('Connect first.', 'Not Connected',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        return
    }
    $upn = $txtMailbox.Text.Trim()
    if ([string]::IsNullOrEmpty($upn)) {
        [System.Windows.Forms.MessageBox]::Show('Enter a mailbox UPN.', 'No Mailbox',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        return
    }
    $script:globalSearchMode = $false   # scoped to this mailbox
    $script:currentUserId = $upn
    Load-Folders
}

$btnLoadMailbox.Add_Click($doLoadMailbox)
$txtMailbox.Add_KeyDown({ param($s,$e)
    if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Return) { & $doLoadMailbox; $e.SuppressKeyPress = $true }
})

# ── Clear mailbox (de-scope) ───────────────────────────────────────────────────
$btnClearMailbox.Add_Click({
    $script:currentUserId    = $null
    $script:currentFolderId  = ''
    $script:globalSearchMode = $false
    $txtMailbox.Text         = ''
    $tvFolders.Nodes.Clear()
    $lblFoldersTitle.Text    = 'All Mailboxes'
    $listMessages.Items.Clear()
    $listMessages.Columns[5].Width = 0   # hide Mailbox column until next global search
    $statusResultCount.Text  = 'Messages: 0'
    Set-WbContent ''
    $lblSubject.Text         = 'Select a message to read it here.'
    $lblMeta.Text            = ''
    Update-Status '  Mailbox cleared — search is now global across all mailboxes.' $false $clrOrange
})

# ── Search ─────────────────────────────────────────────────────────────────────
$doSearch = {
    if (-not $script:tokenInfo) {
        [System.Windows.Forms.MessageBox]::Show('Connect first.', 'Not Connected',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        return
    }
    $q = $txtSearch.Text.Trim()
    if ([string]::IsNullOrEmpty($q)) { return }
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        Invoke-GuiTokenRefresh
        $top = if ($script:_maxMessages) { $script:_maxMessages } else { 50 }
        $rgn = $cboRegion.Text.Trim()

        if ($script:currentUserId) {
            # ── Scoped: search within the loaded mailbox ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
            Update-Status "  Searching in $($script:currentUserId): $q …" $true
            $msgs = Get-Messages -UserId $script:currentUserId -Token $script:tokenInfo.accessToken `
                                 -Search $q -Top $top -Region $rgn
            $script:globalSearchMode = $false
            $script:messages = $msgs
            Populate-MessageList -Msgs $msgs
            Update-Status "  [$($script:currentUserId)] Search '$q': $($msgs.Count) result(s)." $false $clrGreen
        } else {
            # ── Global: search across all accessible mailboxes ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
            Update-Status "  🌐 Global search: $q …  (enumerating mailboxes)" $true
            $perUser = [Math]::Max(1, [Math]::Min(20, $top))
            $msgs = Search-AllMailboxes -Token $script:tokenInfo.accessToken `
                                        -Search $q -TopPerUser $perUser -MaxUsers 200 -Region $rgn
            $script:globalSearchMode = $true
            $script:messages = $msgs
            Populate-MessageList -Msgs $msgs
            Update-Status "  🌐 Global search '$q': $($msgs.Count) result(s) across all mailboxes." $false $clrGreen
        }
    } catch {
        Update-Status "  Search error: $($_.Exception.Message)" $false $clrRed
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        $statusProgress.Visible = $false
    }
}

$btnSearch.Add_Click($doSearch)
$txtSearch.Add_KeyDown({ param($s,$e)
    if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Return) { & $doSearch; $e.SuppressKeyPress = $true }
})

$btnClearLog.Add_Click({ $rtbLog.Clear() })
$miToggleLog.Add_Click({
    $splitFolderLog.Panel2Collapsed = -not $miToggleLog.Checked
})

# ── Folder tree ────────────────────────────────────────────────────────────────
$tvFolders.Add_AfterSelect({ param($s,$e)
    $node = $e.Node
    if (-not $node -or $node.Tag -eq '__DUMMY__') { return }
    if ($node.Tag -is [hashtable]) {
        Load-FolderMessages -FolderId $node.Tag.FolderId -Label $node.Tag.Label
    }
})

$tvFolders.Add_BeforeExpand({ param($s,$e)
    $node = $e.Node
    if ($node.Nodes.Count -eq 1 -and $node.Nodes[0].Tag -eq '__DUMMY__') {
        $node.Nodes.Clear()
        if (-not $script:tokenInfo -or -not $script:currentUserId) { return }
        try {
            $sub = Get-MailFolders -UserId "$($script:currentUserId)/mailFolders/$($node.Tag.FolderId)/childFolders" `
                                   -Token $script:tokenInfo.accessToken
            foreach ($f in ($sub | Sort-Object displayName)) {
                $child             = New-Object System.Windows.Forms.TreeNode
                $child.Text        = "📁  $($f.displayName)"
                $child.ToolTipText = "$($f.totalItemCount) items"
                $child.Tag         = @{ FolderId=$f.id; WellKnown=$f.wellKnownName; Label=$f.displayName }
                if ($f.childFolderCount -gt 0) {
                    $dummy = New-Object System.Windows.Forms.TreeNode '[…]'; $dummy.Tag = '__DUMMY__'
                    $child.Nodes.Add($dummy) | Out-Null
                }
                $node.Nodes.Add($child) | Out-Null
            }
        } catch { }
    }
})

# ── Message selection ──────────────────────────────────────────────────────────
$listMessages.Add_SelectedIndexChanged({
    $m = Get-SelectedMessage
    if ($m) { Show-Message -MsgSummary $m }
})

# ── Message list toolbar / context menu ────────────────────────────────────────
$markRead = {
    $m = Get-SelectedMessage; if (-not $m -or -not $script:tokenInfo) { return }
    $userId = if ($script:currentUserId) { $script:currentUserId } elseif ($m._mailboxUpn) { $m._mailboxUpn } else { return }
    try { Set-MessageRead -UserId $userId -MessageId $m.id -IsRead $true -Token $script:tokenInfo.accessToken
          $listMessages.SelectedItems[0].Font = New-Object System.Drawing.Font('Segoe UI',9)
          $listMessages.SelectedItems[0].ForeColor = [System.Drawing.Color]::Empty
          Update-Status '  Marked as read.' $false }
    catch { Update-Status "  Error: $($_.Exception.Message)" $false $clrRed }
}
$markUnread = {
    $m = Get-SelectedMessage; if (-not $m -or -not $script:tokenInfo) { return }
    $userId = if ($script:currentUserId) { $script:currentUserId } elseif ($m._mailboxUpn) { $m._mailboxUpn } else { return }
    try { Set-MessageRead -UserId $userId -MessageId $m.id -IsRead $false -Token $script:tokenInfo.accessToken
          $listMessages.SelectedItems[0].Font = New-Object System.Drawing.Font('Segoe UI',9,[System.Drawing.FontStyle]::Bold)
          $listMessages.SelectedItems[0].ForeColor = $clrUnread
          Update-Status '  Marked as unread.' $false }
    catch { Update-Status "  Error: $($_.Exception.Message)" $false $clrRed }
}
$deleteMsg = {
    $m = Get-SelectedMessage; if (-not $m -or -not $script:tokenInfo) { return }
    $userId = if ($script:currentUserId) { $script:currentUserId } elseif ($m._mailboxUpn) { $m._mailboxUpn } else { return }
    $ans = [System.Windows.Forms.MessageBox]::Show(
        "Permanently delete this message?`n`n$($m.subject)",
        'Confirm Delete', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }
    try { Remove-Message -UserId $userId -MessageId $m.id -Token $script:tokenInfo.accessToken
          $listMessages.Items.Remove($listMessages.SelectedItems[0])
          Set-WbContent ''; $lblSubject.Text = ''; $lblMeta.Text = ''
          Update-Status '  Message deleted.' $false $clrGreen }
    catch { Update-Status "  Delete error: $($_.Exception.Message)" $false $clrRed }
}

$btnMarkRead.Add_Click($markRead);   $ctxMarkRead.Add_Click($markRead)
$btnMarkUnread.Add_Click($markUnread); $ctxMarkUnread.Add_Click($markUnread)
$btnDelete.Add_Click($deleteMsg);    $ctxDelete.Add_Click($deleteMsg)

# ── Compose / reply / forward ──────────────────────────────────────────────────
$btnCompose.Add_Click({
    if (-not $script:tokenInfo -or -not $script:currentUserId) {
        [System.Windows.Forms.MessageBox]::Show('Load a mailbox first.', 'No Mailbox',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        return
    }
    Show-ComposeWindow -Mode 'New'
})

$replyAction    = { $m = Get-SelectedMessage; if ($m) { Show-ComposeWindow -Mode 'Reply'   -MessageId $m.id -To $m.from.emailAddress.address -Subject "Re: $($m.subject)" } }
$replyAllAction = { $m = Get-SelectedMessage; if ($m) { Show-ComposeWindow -Mode 'ReplyAll' -MessageId $m.id -Subject "Re: $($m.subject)" } }
$forwardAction  = { $m = Get-SelectedMessage; if ($m) { Show-ComposeWindow -Mode 'Forward'  -MessageId $m.id -Subject "Fwd: $($m.subject)" } }

$btnReply.Add_Click($replyAction);       $ctxReply.Add_Click($replyAction)
$btnReplyAll.Add_Click($replyAllAction); $ctxReplyAll.Add_Click($replyAllAction)
$btnForward.Add_Click($forwardAction);   $ctxForward.Add_Click($forwardAction)

# ── Attachment save ────────────────────────────────────────────────────────────
$btnSaveAttach.Add_Click({
    if (-not $script:currentAttachments -or $script:currentAttachments.Count -eq 0) { return }

    if ($script:currentAttachments.Count -eq 1) {
        $att = $script:currentAttachments[0]
        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.FileName         = $att.name
        $sfd.InitialDirectory = $script:downloadFolder
        if ($sfd.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        Update-Status "  Downloading $($att.name) …" $true
        try {
            Invoke-GuiTokenRefresh
            Save-Attachment -UserId $script:currentMsgUserId -MessageId $script:currentMessage.id `
                -AttachmentId $att.id -DestPath $sfd.FileName -Token $script:tokenInfo.accessToken
            Update-Status "  Saved: $($sfd.FileName)" $false $clrGreen
        } catch { Update-Status "  Error: $($_.Exception.Message)" $false $clrRed }
        finally { $statusProgress.Visible = $false }
    } else {
        # Multiple attachments — pick a folder
        $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
        $fbd.Description  = 'Select folder to save all attachments'
        $fbd.SelectedPath = $script:downloadFolder
        if ($fbd.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $script:downloadFolder = $fbd.SelectedPath
        Update-Status "  Downloading $($script:currentAttachments.Count) attachment(s) …" $true
        $err = 0
        foreach ($att in $script:currentAttachments) {
            try {
                Invoke-GuiTokenRefresh
                $dest = Join-Path $script:downloadFolder $att.name
                Save-Attachment -UserId $script:currentMsgUserId -MessageId $script:currentMessage.id `
                    -AttachmentId $att.id -DestPath $dest -Token $script:tokenInfo.accessToken
            } catch { $err++ }
        }
        $statusProgress.Visible = $false
        if ($err -eq 0) { Update-Status "  All attachments saved to: $($script:downloadFolder)" $false $clrGreen }
        else { Update-Status "  Saved with $err error(s). Check $($script:downloadFolder)" $false $clrOrange }
    }
})

# ── Menu ───────────────────────────────────────────────────────────────────────
$miSetDownload.Add_Click({
    $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
    $fbd.SelectedPath = $script:downloadFolder
    if ($fbd.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
        $script:downloadFolder = $fbd.SelectedPath
        Update-Status "  Download folder: $($script:downloadFolder)" $false
    }
})

$miExportCsv.Add_Click({
    if (-not $script:messages -or $script:messages.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show('No messages to export.', 'Nothing to Export',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter   = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
    $sfd.FileName = "MailPwned_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $sfd.InitialDirectory = $script:downloadFolder
    if ($sfd.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $script:messages | Select-Object subject,
        @{N='from';E={ $_.from.emailAddress.address }},
        receivedDateTime, isRead, hasAttachments, bodyPreview |
        Export-Csv -Path $sfd.FileName -NoTypeInformation -Encoding UTF8
    Update-Status "  Exported $($script:messages.Count) rows to $($sfd.FileName)" $false $clrGreen
})

$miShowUnread.Add_Click({
    if ($script:currentUserId) { Load-FolderMessages -FolderId $script:currentFolderId -Label 'Current folder' }
})

$miTopCount.Add_Click({
    $current = if ($script:_maxMessages) { $script:_maxMessages } else { 50 }
    $inp = [Microsoft.VisualBasic.Interaction]::InputBox(
        "Maximum messages to load per folder / search:`n(current: $current)", 'Max Messages', "$current")
    if ($inp -match '^\d+$') { $script:_maxMessages = [int]$inp; Update-Status "  Max messages set to $inp." $false }
})

$miExit.Add_Click({ $form.Close() })

$miAbout.Add_Click({
    [System.Windows.Forms.MessageBox]::Show(
        "MailPwned GUI`n`nStandalone Exchange / M365 mail explorer via Microsoft Graph.`n`nFeatures:`n  • Connect via App ID + Secret, Certificate Thumbprint, or raw token`n  • Browse any mailbox the app has access to (Mail.ReadWrite.All)`n  • Folder tree with unread counts`n  • Search with KQL (subject, from, hasAttachments, body…)`n  • Reading pane with HTML-to-text rendering`n  • Reply, Reply All, Forward, New Mail composition`n  • Download attachments`n  • Mark read/unread, delete messages`n  • Export message list to CSV`n`nAll Graph API calls are self-contained.",
        'About MailPwned GUI', [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
})

# ══════════════════════════════════════════════════════════════════════════════
#  VisualBasic InputBox shim (absent on PS 7+ by default)
# ══════════════════════════════════════════════════════════════════════════════
try {
    Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
} catch {
    if (-not ([System.Management.Automation.PSTypeName]'Microsoft.VisualBasic.Interaction').Type) {
        Add-Type @"
namespace Microsoft.VisualBasic {
    public class Interaction {
        public static string InputBox(string prompt, string title = "", string defaultValue = "") {
            var f = new System.Windows.Forms.Form {
                Text=title, Width=420, Height=150,
                StartPosition=System.Windows.Forms.FormStartPosition.CenterScreen,
                FormBorderStyle=System.Windows.Forms.FormBorderStyle.FixedDialog,
                MaximizeBox=false, MinimizeBox=false
            };
            var l = new System.Windows.Forms.Label  { Left=10, Top=15, Width=380, Text=prompt };
            var t = new System.Windows.Forms.TextBox{ Left=10, Top=40, Width=380, Text=defaultValue };
            var ok  = new System.Windows.Forms.Button{ Text="OK",     Left=230, Top=75, Width=75, DialogResult=System.Windows.Forms.DialogResult.OK };
            var can = new System.Windows.Forms.Button{ Text="Cancel", Left=315, Top=75, Width=75, DialogResult=System.Windows.Forms.DialogResult.Cancel };
            f.Controls.AddRange(new System.Windows.Forms.Control[]{ l, t, ok, can });
            f.AcceptButton=ok; f.CancelButton=can;
            return f.ShowDialog()==System.Windows.Forms.DialogResult.OK ? t.Text : "";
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
