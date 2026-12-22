param(
  [string]$SimUrl = "",

  [string]$ConnectorName = "Aptino Phishing Simulation Engine",
  [string]$PolicyName = "PhishSimOverridePolicy",
  [string]$TransportRuleName = "Aptino Phishing Sim - SCL -1"
)

$ErrorActionPreference = "Stop"

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  # 1. Remove Exchange Mail Flow Transport Rule (SCL -1)
  Write-Host "[1/4] Removing Mail Flow Transport Rule: $TransportRuleName" -ForegroundColor Cyan
  $transportRule = Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue
  if ($transportRule) {
    Remove-TransportRule -Identity $TransportRuleName -Confirm:$false
    Write-Host "      Removed." -ForegroundColor Green
  } else {
    Write-Host "      Not found (skipped)." -ForegroundColor Yellow
  }

  # 2. Remove Advanced Delivery Simulation URL allow-list item(s)
  Write-Host "[2/4] Removing Advanced Delivery simulation URL(s)" -ForegroundColor Cyan
  $existingUrls = Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue
  if ($existingUrls) {
    $toRemove = if (-not [string]::IsNullOrWhiteSpace($SimUrl)) {
      $existingUrls | Where-Object { $_.Value -eq $SimUrl } | Select-Object -ExpandProperty Value
    } else {
      $existingUrls | Select-Object -ExpandProperty Value
    }
    if ($toRemove) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $toRemove | Out-Null
      Write-Host "      Removed: $($toRemove -join ', ')" -ForegroundColor Green
    } else {
      Write-Host "      Matching URL not found (skipped)." -ForegroundColor Yellow
    }
  } else {
    Write-Host "      None found (skipped)." -ForegroundColor Yellow
  }

  # 3. Remove Defender Phishing Simulation override rule and policy
  Write-Host "[3/4] Removing Defender Phishing Simulation override rule & policy" -ForegroundColor Cyan
  $overrideRules = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue
  if ($overrideRules) {
    foreach ($rule in $overrideRules) {
      Remove-ExoPhishSimOverrideRule -Identity $rule.Identity -Confirm:$false
      Write-Host "      Removed rule: $($rule.Name)" -ForegroundColor Green
    }
  } else {
    Write-Host "      Rule not found (skipped)." -ForegroundColor Yellow
  }

  $policy = Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
  if ($policy) {
    Remove-PhishSimOverridePolicy -Identity $PolicyName -Confirm:$false
    Write-Host "      Removed policy: $PolicyName" -ForegroundColor Green
  } else {
    Write-Host "      Policy not found (skipped)." -ForegroundColor Yellow
  }

  # 4. Remove Exchange Inbound Connector
  Write-Host "[4/4] Removing Exchange Inbound Connector: $ConnectorName" -ForegroundColor Cyan
  $connector = Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue
  if ($connector) {
    Remove-InboundConnector -Identity $ConnectorName -Confirm:$false
    Write-Host "      Removed." -ForegroundColor Green
  } else {
    Write-Host "      Not found (skipped)." -ForegroundColor Yellow
  }

  Write-Host "`nDone. All phishing simulation M365 settings have been removed." -ForegroundColor Green
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
