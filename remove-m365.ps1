param(
  [string]$ConnectorName = "Aptino Phishing Simulation Engine",
  [string]$PolicyName = "PhishSimOverridePolicy",
  [string]$TransportRuleName = "Aptino Phishing Sim - SCL -1"
)

$ErrorActionPreference = "Stop"
$AuditOptional = $true
. (Join-Path $PSScriptRoot "audit.ps1")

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

  # 1. Remove SCL -1 Transport Rule
  Write-Host "[1/4] Removing Transport Rule: $TransportRuleName" -ForegroundColor Cyan
  Invoke-AuditedStep "Remove SCL -1 transport rule" {
    $removed = @()
    if (Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue) {
      Remove-TransportRule -Identity $TransportRuleName -Confirm:$false
      $removed += $TransportRuleName
    }
    if ($removed) { "removed: $($removed -join ',')" } else { "nothing found to remove" }
  } | Out-Null

  # 2. Remove Advanced Delivery Simulation URLs
  Write-Host "[2/4] Removing Advanced Delivery Simulation URLs" -ForegroundColor Cyan
  Invoke-AuditedStep "Remove Advanced Delivery URLs" {
    $removed = @()
    $urls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Value)
    if ($urls.Count -gt 0) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $urls | Out-Null
      $removed += $urls
    }
    if ($removed) { "removed: $($removed -join ',')" } else { "nothing found to remove" }
  } | Out-Null

  # 3. Remove Defender Phishing Simulation Rule & Policy
  Write-Host "[3/4] Removing Defender Phishing Simulation Rule & Policy" -ForegroundColor Cyan
  Invoke-AuditedStep "Remove Defender phishing simulation" {
    $removed = @()
    foreach ($rule in @(Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue)) {
      Remove-ExoPhishSimOverrideRule -Identity $rule.Identity -Confirm:$false
      $removed += "$($rule.Identity)"
    }
    if (Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue) {
      Remove-PhishSimOverridePolicy -Identity $PolicyName -Confirm:$false
      $removed += $PolicyName
    }
    if ($removed) { "removed: $($removed -join ',')" } else { "nothing found to remove" }
  } | Out-Null

  # 4. Remove Exchange Inbound Connector
  Write-Host "[4/4] Removing Inbound Connector: $ConnectorName" -ForegroundColor Cyan
  Invoke-AuditedStep "Remove inbound connector" {
    $removed = @()
    if (Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue) {
      Remove-InboundConnector -Identity $ConnectorName -Confirm:$false
      $removed += $ConnectorName
    }
    if ($removed) { "removed: $($removed -join ',')" } else { "nothing found to remove" }
  } | Out-Null

  Write-Host "`nDone. All phishing simulation M365 settings removed." -ForegroundColor Green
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
