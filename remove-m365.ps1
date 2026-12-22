param(
  [string]$PublicIp = "",
  [string]$SimUrl = "",

  [string]$ConnectorName = "Aptino Phishing Simulation Engine",
  [string]$PolicyName = "PhishSimOverridePolicy",
  [string]$TransportRuleName = "Aptino Phishing Sim - SCL -1"
)

$ErrorActionPreference = "Stop"

# Load tracked state from configure-m365.ps1 so removal never wipes unrelated tenant rules
$statePath = Join-Path $PSScriptRoot ".m365-state.json"
$state = $null
if (Test-Path $statePath) {
  $state = Get-Content -Path $statePath -Raw | ConvertFrom-Json
}

$targetIp = if (-not [string]::IsNullOrWhiteSpace($PublicIp)) { $PublicIp } elseif ($state -and $state.PublicIp) { [string]$state.PublicIp } else { "" }
$targetUrl = if (-not [string]::IsNullOrWhiteSpace($SimUrl)) { $SimUrl } elseif ($state -and $state.SimUrl) { [string]$state.SimUrl } elseif (-not [string]::IsNullOrWhiteSpace($targetIp)) { "$targetIp/*" } else { "" }
$createdPolicy = if ($state -and $null -ne $state.CreatedOverridePolicy) { [bool]$state.CreatedOverridePolicy } else { $false }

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

  # 2. Remove ONLY our tracked Advanced Delivery Simulation URL
  Write-Host "[2/4] Removing Advanced Delivery simulation URL" -ForegroundColor Cyan
  if ([string]::IsNullOrWhiteSpace($targetUrl)) {
    Write-Host "      Skipped: no tracked state or -SimUrl provided (won't delete unrelated URLs)." -ForegroundColor Yellow
  } else {
    $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
    $match = $existingUrls | Where-Object { $_.Value -eq $targetUrl }
    if ($match) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $targetUrl | Out-Null
      Write-Host "      Removed: $targetUrl" -ForegroundColor Green
    } else {
      Write-Host "      URL '$targetUrl' not found (skipped)." -ForegroundColor Yellow
    }
  }

  # 3. Remove ONLY our tracked IP from Defender Phishing Simulation override rule
  Write-Host "[3/4] Updating/removing Defender Phishing Simulation override" -ForegroundColor Cyan
  if ([string]::IsNullOrWhiteSpace($targetIp)) {
    Write-Host "      Skipped: no tracked state or -PublicIp provided (won't delete unrelated rules)." -ForegroundColor Yellow
  } else {
    $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($overrideRule) {
      $currentIps = @($overrideRule.SenderIpRanges)
      if ($currentIps -contains $targetIp) {
        $remainingIps = @($currentIps | Where-Object { $_ -ne $targetIp })
        if ($remainingIps.Count -gt 0) {
          Set-ExoPhishSimOverrideRule `
            -Identity $overrideRule.Identity `
            -RemoveSenderIpRanges $targetIp | Out-Null
          Write-Host "      Removed IP '$targetIp' from '$($overrideRule.Name)' (preserved other IPs)." -ForegroundColor Green
        } else {
          Remove-ExoPhishSimOverrideRule -Identity $overrideRule.Identity -Confirm:$false
          Write-Host "      Removed rule '$($overrideRule.Name)' (no remaining IPs)." -ForegroundColor Green
          if ($createdPolicy) {
            $policy = Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
            if ($policy) {
              Remove-PhishSimOverridePolicy -Identity $PolicyName -Confirm:$false
              Write-Host "      Removed policy: $PolicyName" -ForegroundColor Green
            }
          }
        }
      } else {
        Write-Host "      IP '$targetIp' not present in '$($overrideRule.Name)' (skipped)." -ForegroundColor Yellow
      }
    } else {
      Write-Host "      Rule not found (skipped)." -ForegroundColor Yellow
    }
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

  if (Test-Path $statePath) {
    Remove-Item -Path $statePath -Force
  }

  Write-Host "`nDone. Scoped phishing simulation M365 settings have been removed." -ForegroundColor Green
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
