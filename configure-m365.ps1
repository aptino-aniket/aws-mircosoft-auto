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

# Handle comma-separated domains passed from bash or CLI
$Domains = @($Domains | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

# Load previous state (if any) so we only replace entries managed by this script
$statePath = Join-Path $PSScriptRoot ".m365-state.json"
$prevState = $null
if (Test-Path $statePath) {
  $prevState = Get-Content -Path $statePath -Raw | ConvertFrom-Json
}

$createdPolicy = if ($prevState -and $null -ne $prevState.CreatedOverridePolicy) { [bool]$prevState.CreatedOverridePolicy } else { $false }
$createdRule = if ($prevState -and $null -ne $prevState.CreatedOverrideRule) { [bool]$prevState.CreatedOverrideRule } else { $false }

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  # 1. Exchange Inbound Connector (Partner -> Office 365, trust public IP, require TLS)
  Write-Host "[1/4] Configuring Exchange Inbound Connector: $ConnectorName ($PublicIp, TLS required)" -ForegroundColor Cyan
  $connector = Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue
  if ($connector) {
    Set-InboundConnector `
      -Identity $ConnectorName `
      -Enabled $true `
      -SenderDomains "*" `
      -SenderIPAddresses $PublicIp `
      -RequireTls $true | Out-Null
  } else {
    New-InboundConnector `
      -Name $ConnectorName `
      -ConnectorType Partner `
      -Enabled $true `
      -SenderDomains "*" `
      -SenderIPAddresses $PublicIp `
      -RequireTls $true | Out-Null
  }

  # 2. Defender Advanced Delivery: Phishing Simulation Policy & Rule (preserve other entries)
  Write-Host "[2/4] Configuring Defender Phishing Simulation override ($PublicIp)" -ForegroundColor Cyan
  $policy = Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
  if (-not $policy) {
    New-PhishSimOverridePolicy -Name $PolicyName | Out-Null
    $createdPolicy = $true
  }

  $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($overrideRule) {
    $currentIps = @($overrideRule.SenderIpRanges)
    $currentDomains = @($overrideRule.Domains)

    $ipsToAdd = @($PublicIp | Where-Object { $currentIps -notcontains $_ })
    $domainsToAdd = @($Domains | Where-Object { $currentDomains -notcontains $_ })

    if ($ipsToAdd.Count -gt 0 -or $domainsToAdd.Count -gt 0) {
      $setParams = @{ Identity = $overrideRule.Identity }
      if ($ipsToAdd.Count -gt 0) { $setParams.AddSenderIpRanges = $ipsToAdd }
      if ($domainsToAdd.Count -gt 0) { $setParams.AddDomains = $domainsToAdd }
      Set-ExoPhishSimOverrideRule @setParams | Out-Null
    }

    # Remove only the previous IP managed by this script (if it changed)
    if ($prevState -and $prevState.PublicIp -and $prevState.PublicIp -ne $PublicIp -and ($currentIps -contains $prevState.PublicIp)) {
      Set-ExoPhishSimOverrideRule `
        -Identity $overrideRule.Identity `
        -RemoveSenderIpRanges $prevState.PublicIp | Out-Null
    }
  } else {
    New-ExoPhishSimOverrideRule `
      -Name $RuleName `
      -Policy $PolicyName `
      -SenderIpRanges $PublicIp `
      -Domains $Domains | Out-Null
    $createdRule = $true
  }

  # 3. Advanced Delivery: Simulation URL allow-list (only replace our previous URL)
  Write-Host "[3/4] Allowing simulation URL in Advanced Delivery: $SimUrl" -ForegroundColor Cyan
  $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
  if ($prevState -and $prevState.SimUrl -and $prevState.SimUrl -ne $SimUrl) {
    $oldMatch = $existingUrls | Where-Object { $_.Value -eq $prevState.SimUrl }
    if ($oldMatch) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $prevState.SimUrl | Out-Null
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

  # Persist managed state locally for safe updates and scoped removal
  $state = [ordered]@{
    PublicIp              = $PublicIp
    Domains               = $Domains
    SimUrl                = $SimUrl
    ConnectorName         = $ConnectorName
    PolicyName            = $PolicyName
    TransportRuleName     = $TransportRuleName
    CreatedOverrideRule   = $createdRule
    CreatedOverridePolicy = $createdPolicy
    UpdatedAtUtc          = (Get-Date).ToUniversalTime().ToString("o")
  }
  $state | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

  Write-Host "`nVerification:" -ForegroundColor Green
  Get-InboundConnector -Identity $ConnectorName | Format-List Name,Enabled,ConnectorType,SenderIPAddresses,RequireTls
  Get-ExoPhishSimOverrideRule | Format-List Name,Enabled,SenderIpRanges,Domains
  Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery | Format-Table Value,Action,ExpirationDate
  Get-TransportRule -Identity $TransportRuleName | Format-List Name,State,SenderIpRanges,SetSCL
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
