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

if ([string]::IsNullOrWhiteSpace($SimUrl)) {
  $SimUrl = "$PublicIp/*"
}

$Domains = @($Domains | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  # 1. Exchange Inbound Connector (Partner -> Office 365, IP-trusted, TLS required)
  Write-Host "[1/4] Configuring Exchange Inbound Connector ($PublicIp)" -ForegroundColor Cyan
  if (Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue) {
    Set-InboundConnector -Identity $ConnectorName -Enabled $true -SenderDomains "*" -SenderIPAddresses $PublicIp -RequireTls $true | Out-Null
  } else {
    New-InboundConnector -Name $ConnectorName -ConnectorType Partner -Enabled $true -SenderDomains "*" -SenderIPAddresses $PublicIp -RequireTls $true | Out-Null
  }

  # 2. Defender Phishing Simulation Override (IP + Domains)
  Write-Host "[2/4] Configuring Defender Phishing Simulation ($PublicIp)" -ForegroundColor Cyan
  if (-not (Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue)) {
    New-PhishSimOverridePolicy -Name $PolicyName | Out-Null
  }

  $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($overrideRule) {
    Set-ExoPhishSimOverrideRule -Identity $overrideRule.Identity -SenderIpRanges $PublicIp -Domains $Domains | Out-Null
  } else {
    New-ExoPhishSimOverrideRule -Name $RuleName -Policy $PolicyName -SenderIpRanges $PublicIp -Domains $Domains | Out-Null
  }

  # 3. Advanced Delivery Simulation URL
  Write-Host "[3/4] Allowing Simulation URL ($SimUrl)" -ForegroundColor Cyan
  $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
  $oldUrls = @($existingUrls | Where-Object { $_.Value -ne $SimUrl } | Select-Object -ExpandProperty Value)
  if ($oldUrls.Count -gt 0) {
    Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $oldUrls | Out-Null
  }
  if (-not ($existingUrls | Where-Object { $_.Value -eq $SimUrl })) {
    New-TenantAllowBlockListItems -Allow -ListType Url -ListSubType AdvancedDelivery -Entries $SimUrl -NoExpiration | Out-Null
  }

  # 4. Exchange Transport Rule: SCL -1 (bypass spam filter)
  Write-Host "[4/4] Configuring Transport Rule for SCL -1 ($PublicIp)" -ForegroundColor Cyan
  if (Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue) {
    Set-TransportRule -Identity $TransportRuleName -SenderIpRanges $PublicIp -SetSCL -1 | Out-Null
  } else {
    New-TransportRule -Name $TransportRuleName -SenderIpRanges $PublicIp -SetSCL -1 -Priority 0 -Enabled $true | Out-Null
  }

  Write-Host "`nDone. Current M365 Configuration:" -ForegroundColor Green
  Get-InboundConnector -Identity $ConnectorName | Format-List Name,Enabled,ConnectorType,SenderIPAddresses,RequireTls
  Get-ExoPhishSimOverrideRule | Format-List Name,Enabled,SenderIpRanges,Domains
  Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery | Format-Table Value,Action,ExpirationDate
  Get-TransportRule -Identity $TransportRuleName | Format-List Name,State,SenderIpRanges,SetSCL
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
