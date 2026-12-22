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

# Handle comma-separated domains passed from bash
$Domains = $Domains | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ }

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  # 1. Exchange Inbound Connector (trust public IP)
  Write-Host "[1/4] Configuring Exchange Inbound Connector: $ConnectorName ($PublicIp)" -ForegroundColor Cyan
  $connector = Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue
  if ($connector) {
    Set-InboundConnector `
      -Identity $ConnectorName `
      -Enabled $true `
      -SenderIPAddresses $PublicIp | Out-Null
  } else {
    try {
      New-InboundConnector `
        -Name $ConnectorName `
        -ConnectorType OnPremises `
        -Enabled $true `
        -SenderIPAddresses $PublicIp `
        -RequireTls $false | Out-Null
    } catch {
      Write-Warning "OnPremises connector failed; retrying as Partner connector..."
      New-InboundConnector `
        -Name $ConnectorName `
        -ConnectorType Partner `
        -Enabled $true `
        -SenderDomains "*" `
        -SenderIPAddresses $PublicIp `
        -RequireTls $false | Out-Null
    }
  }

  # 2. Defender Advanced Delivery: Phishing Simulation Policy & Rule
  Write-Host "[2/4] Configuring Defender Phishing Simulation override ($PublicIp)" -ForegroundColor Cyan
  $policy = Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
  if (-not $policy) {
    New-PhishSimOverridePolicy -Name $PolicyName | Out-Null
  }

  $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($overrideRule) {
    Set-ExoPhishSimOverrideRule `
      -Identity $overrideRule.Identity `
      -SenderIpRanges $PublicIp `
      -Domains $Domains | Out-Null
  } else {
    New-ExoPhishSimOverrideRule `
      -Name $RuleName `
      -Policy $PolicyName `
      -SenderIpRanges $PublicIp `
      -Domains $Domains | Out-Null
  }

  # 3. Advanced Delivery: Simulation URL allow-list
  Write-Host "[3/4] Allowing simulation URL in Advanced Delivery: $SimUrl" -ForegroundColor Cyan
  $existingUrls = Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue
  if ($existingUrls) {
    $toRemove = $existingUrls | Where-Object { $_.Value -ne $SimUrl } | Select-Object -ExpandProperty Value
    if ($toRemove) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $toRemove | Out-Null
    }
  }
  $alreadyPresent = $existingUrls | Where-Object { $_.Value -eq $SimUrl }
  if (-not $alreadyPresent) {
    New-TenantAllowBlockListItems `
      -Allow `
      -ListType Url `
      -ListSubType AdvancedDelivery `
      -Entries $SimUrl `
      -NoExpiration | Out-Null
  }

  # 4. Exchange Mail Flow Transport Rule: SCL -1 (Bypass spam filtering)
  Write-Host "[4/4] Configuring Mail Flow Transport Rule for SCL -1 ($PublicIp)" -ForegroundColor Cyan
  $transportRule = Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue
  if ($transportRule) {
    Set-TransportRule `
      -Identity $TransportRuleName `
      -SenderIpRanges $PublicIp `
      -SetSCL -1 | Out-Null
  } else {
    New-TransportRule `
      -Name $TransportRuleName `
      -SenderIpRanges $PublicIp `
      -SetSCL -1 `
      -Priority 0 `
      -Enabled $true | Out-Null
  }

  Write-Host "`nVerification:" -ForegroundColor Green
  Get-InboundConnector -Identity $ConnectorName | Format-List Name,Enabled,ConnectorType,SenderIPAddresses
  Get-ExoPhishSimOverrideRule | Format-List Name,Enabled,SenderIpRanges,Domains
  Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery | Format-Table Value,Action,ExpirationDate
  Get-TransportRule -Identity $TransportRuleName | Format-List Name,State,SenderIpRanges,SetSCL
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
