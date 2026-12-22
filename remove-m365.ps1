param(
  [string]$ConnectorName = "Aptino Phishing Simulation Engine",
  [string]$PolicyName = "PhishSimOverridePolicy",
  [string]$TransportRuleName = "Aptino Phishing Sim - SCL -1"
)

$ErrorActionPreference = "Stop"

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  # 1. Remove SCL -1 Transport Rule
  Write-Host "[1/4] Removing Transport Rule: $TransportRuleName" -ForegroundColor Cyan
  if (Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue) {
    Remove-TransportRule -Identity $TransportRuleName -Confirm:$false
  }

  # 2. Remove Advanced Delivery Simulation URLs
  Write-Host "[2/4] Removing Advanced Delivery Simulation URLs" -ForegroundColor Cyan
  $urls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Value)
  if ($urls.Count -gt 0) {
    Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $urls | Out-Null
  }

  # 3. Remove Defender Phishing Simulation Rule & Policy
  Write-Host "[3/4] Removing Defender Phishing Simulation Rule & Policy" -ForegroundColor Cyan
  foreach ($rule in @(Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue)) {
    Remove-ExoPhishSimOverrideRule -Identity $rule.Identity -Confirm:$false
  }
  if (Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue) {
    Remove-PhishSimOverridePolicy -Identity $PolicyName -Confirm:$false
  }

  # 4. Remove Exchange Inbound Connector
  Write-Host "[4/4] Removing Inbound Connector: $ConnectorName" -ForegroundColor Cyan
  if (Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue) {
    Remove-InboundConnector -Identity $ConnectorName -Confirm:$false
  }

  Write-Host "`nDone. All phishing simulation M365 settings removed." -ForegroundColor Green
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
