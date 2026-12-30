param(
  [Parameter(Mandatory = $true)]
  [string]$PublicIp,

  [string[]]$Domains = @("aptino.com"),
  [string]$SimUrl = "",

  [string]$ConnectorName = "Aptino Phishing Simulation Engine",
  [string]$PolicyName = "PhishSimOverridePolicy",
  [string]$RuleName = "PhishSimOverrideRule",
  [string]$TransportRuleName = "Aptino Phishing Sim - SCL -1"
)

$ErrorActionPreference = "Stop"

try {
  . (Join-Path $PSScriptRoot "audit.ps1")
} catch {
  Write-Host "[AUDIT ERROR] $($_.Exception.Message)" -ForegroundColor Red
  throw
}

if ([string]::IsNullOrWhiteSpace($SimUrl)) {
  $SimUrl = "$PublicIp/*"
}

$Domains = @($Domains | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$script:connected = $false

try {
  if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    throw "ExchangeOnlineManagement module is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force (STEPS.md 1.2)."
  }

  Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
  Import-Module ExchangeOnlineManagement -ErrorAction Stop
  Invoke-AuditedStep "Connect to Exchange Online" {
    Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop | Out-Null
    $script:connected = $true
    "signed in as $((Get-ConnectionInformation | Select-Object -Last 1).UserPrincipalName)"
  } | Out-Null

  # 1. Exchange Inbound Connector (Partner -> Office 365, IP-trusted, TLS required)
  Write-Host "[1/4] Configuring Exchange Inbound Connector ($PublicIp)" -ForegroundColor Cyan
  Invoke-AuditedStep "Configure inbound connector" {
    if (Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue) {
      Set-InboundConnector -Identity $ConnectorName -Enabled $true -SenderDomains "*" -SenderIPAddresses $PublicIp -RequireTls $true | Out-Null
    } else {
      New-InboundConnector -Name $ConnectorName -ConnectorType Partner -Enabled $true -SenderDomains "*" -SenderIPAddresses $PublicIp -RequireTls $true | Out-Null
    }
    "$ConnectorName, IP $PublicIp"
  } | Out-Null

  # 2. Defender Phishing Simulation Override (IP + Domains)
  Write-Host "[2/4] Configuring Defender Phishing Simulation ($PublicIp)" -ForegroundColor Cyan
  Invoke-AuditedStep "Configure Defender phishing simulation" {
    if (-not (Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue)) {
      New-PhishSimOverridePolicy -Name $PolicyName | Out-Null
    }

    $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue |
      Where-Object { "$($_.Mode)" -ne "PendingDeletion" } | Select-Object -First 1
    if ($overrideRule) {
      # Set- has no -SenderIpRanges/-Domains: it only adds and removes entries, so send the difference
      $props = $overrideRule.PSObject.Properties.Name
      $domainProp = @("Domains", "SenderDomainIs") | Where-Object { $props -contains $_ } | Select-Object -First 1
      if (-not $domainProp -or $props -notcontains "SenderIpRanges") {
        throw "Cannot read the domains and IPs of the existing phishing simulation rule. Properties found: $($props -join ', ')"
      }
      $oldIps     = @($overrideRule.SenderIpRanges | ForEach-Object { "$_" } | Where-Object { $_ })
      $oldDomains = @($overrideRule.$domainProp | ForEach-Object { "$_" } | Where-Object { $_ })

      # Microsoft documents both -AddDomains and -AddSenderDomainIs; use the one this module has
      $setCommand = Get-Command Set-ExoPhishSimOverrideRule
      $suffix = if ($setCommand.Parameters.ContainsKey("AddDomains")) { "Domains" } else { "SenderDomainIs" }

      $changes = @{}
      $addIps        = @($PublicIp   | Where-Object { $oldIps -notcontains $_ })
      $removeIps     = @($oldIps     | Where-Object { $_ -ne $PublicIp })
      $addDomains    = @($Domains    | Where-Object { $oldDomains -notcontains $_ })
      $removeDomains = @($oldDomains | Where-Object { $Domains -notcontains $_ })
      if ($addIps.Count)        { $changes["AddSenderIpRanges"]    = $addIps }
      if ($removeIps.Count)     { $changes["RemoveSenderIpRanges"] = $removeIps }
      if ($addDomains.Count)    { $changes["Add$suffix"]           = $addDomains }
      if ($removeDomains.Count) { $changes["Remove$suffix"]        = $removeDomains }
      if ($changes.Count) {
        Set-ExoPhishSimOverrideRule -Identity $overrideRule.Identity @changes | Out-Null
      }
    } else {
      New-ExoPhishSimOverrideRule -Name $RuleName -Policy $PolicyName -SenderIpRanges $PublicIp -Domains $Domains | Out-Null
    }
    "IP $PublicIp, domains $($Domains -join ',')"
  } | Out-Null

  # 3. Advanced Delivery Simulation URL
  Write-Host "[3/4] Allowing Simulation URL ($SimUrl)" -ForegroundColor Cyan
  Invoke-AuditedStep "Configure Advanced Delivery URL" {
    $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
    $oldUrls = @($existingUrls | Where-Object { $_.Value -ne $SimUrl } | Select-Object -ExpandProperty Value)
    if ($oldUrls.Count -gt 0) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $oldUrls | Out-Null
    }
    if (-not ($existingUrls | Where-Object { $_.Value -eq $SimUrl })) {
      New-TenantAllowBlockListItems -Allow -ListType Url -ListSubType AdvancedDelivery -Entries $SimUrl -NoExpiration | Out-Null
    }
    "allowed $SimUrl, removed: $($oldUrls -join ',')"
  } | Out-Null

  # 4. Exchange Transport Rule: SCL -1 (bypass spam filter)
  Write-Host "[4/4] Configuring Transport Rule for SCL -1 ($PublicIp)" -ForegroundColor Cyan
  Invoke-AuditedStep "Configure SCL -1 transport rule" {
    if (Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue) {
      Set-TransportRule -Identity $TransportRuleName -SenderIpRanges $PublicIp -SetSCL -1 | Out-Null
    } else {
      New-TransportRule -Name $TransportRuleName -SenderIpRanges $PublicIp -SetSCL -1 -Priority 0 -Enabled $true | Out-Null
    }
    "$TransportRuleName, IP $PublicIp"
  } | Out-Null

  Write-Host "`nDone. Current M365 Configuration:" -ForegroundColor Green
  Get-InboundConnector -Identity $ConnectorName | Format-List Name,Enabled,ConnectorType,SenderIPAddresses,RequireTls
  Get-ExoPhishSimOverrideRule | Format-List Name,Enabled,SenderIpRanges,Domains
  Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery | Format-Table Value,Action,ExpirationDate
  Get-TransportRule -Identity $TransportRuleName | Format-List Name,State,SenderIpRanges,SetSCL
} catch {
  if (-not $script:connected) {
    Write-Host "[M365 LOGIN ERROR] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Hint: Sign in with an account holding Exchange Administrator and Security Administrator (or Global Admin) roles (STEPS.md 1.3)." -ForegroundColor Yellow
  } else {
    Write-Host "[M365 ERROR] $($_.Exception.Message)" -ForegroundColor Red
  }
  throw
} finally {
  if ($script:connected) {
    try {
      Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
    } catch {
      Write-Warning "Could not cleanly disconnect Exchange Online: $($_.Exception.Message)"
    }
  }
}
