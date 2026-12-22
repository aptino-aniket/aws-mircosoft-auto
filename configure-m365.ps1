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

$statePath = Join-Path $PSScriptRoot ".m365-state.json"

function Save-M365State {
  param([hashtable]$State)
  $State.UpdatedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
  $State | ConvertTo-Json -Depth 4 | Set-Content -Path $statePath -Encoding UTF8
}

function Get-ConnectedTenantId {
  $conn = Get-ConnectionInformation -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($conn -and $conn.TenantId) {
    return [string]$conn.TenantId
  }
  $org = Get-OrganizationConfig -ErrorAction SilentlyContinue
  if ($org -and $org.ExternalDirectoryObjectId) {
    return [string]$org.ExternalDirectoryObjectId
  }
  throw "Could not determine connected Microsoft 365 TenantId."
}

# Load previous state (if any)
$prevState = $null
if (Test-Path $statePath) {
  $prevState = Get-Content -Path $statePath -Raw | ConvertFrom-Json
}

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  $tenantId = Get-ConnectedTenantId

  # Tenant isolation check
  if ($prevState -and $prevState.TenantId -and $prevState.TenantId -ne $tenantId) {
    throw "Tenant mismatch! Local state belongs to tenant '$($prevState.TenantId)', but you are connected to '$tenantId'. Refusing to modify a different tenant."
  }

  # Initialize working state from previous owned state
  $state = [ordered]@{
    TenantId            = $tenantId
    ConnectorName       = $ConnectorName
    PolicyName          = $PolicyName
    TransportRuleName   = $TransportRuleName
    OwnedConnector      = if ($prevState -and $null -ne $prevState.OwnedConnector) { [bool]$prevState.OwnedConnector } else { $false }
    OwnedTransportRule  = if ($prevState -and $null -ne $prevState.OwnedTransportRule) { [bool]$prevState.OwnedTransportRule } else { $false }
    OwnedOverridePolicy = if ($prevState -and $null -ne $prevState.OwnedOverridePolicy) { [bool]$prevState.OwnedOverridePolicy } else { $false }
    OwnedOverrideRule   = if ($prevState -and $null -ne $prevState.OwnedOverrideRule) { [bool]$prevState.OwnedOverrideRule } else { $false }
    OwnedIp             = if ($prevState -and $prevState.OwnedIp) { [string]$prevState.OwnedIp } else { $null }
    OwnedDomains        = if ($prevState -and $prevState.OwnedDomains) { @($prevState.OwnedDomains) } else { @() }
    OwnedSimUrl         = if ($prevState -and $prevState.OwnedSimUrl) { [string]$prevState.OwnedSimUrl } else { $null }
    UpdatedAtUtc        = ""
  }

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
    $state.OwnedConnector = $true
  }
  $state.ConnectorName = $ConnectorName
  Save-M365State -State $state

  # 2. Defender Advanced Delivery: Phishing Simulation Policy & Rule (preserve pre-existing entries)
  Write-Host "[2/4] Configuring Defender Phishing Simulation override ($PublicIp)" -ForegroundColor Cyan
  $policy = Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
  if (-not $policy) {
    New-PhishSimOverridePolicy -Name $PolicyName | Out-Null
    $state.OwnedOverridePolicy = $true
    $state.PolicyName = $PolicyName
    Save-M365State -State $state
  }

  $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($overrideRule) {
    $currentIps = @($overrideRule.SenderIpRanges)
    $currentDomains = @($overrideRule.Domains)

    $ipWasAddedByUs = $false
    $ipsToAdd = @($PublicIp | Where-Object { $currentIps -notcontains $_ })
    $domainsToAdd = @($Domains | Where-Object { $currentDomains -notcontains $_ })

    if ($ipsToAdd.Count -gt 0 -or $domainsToAdd.Count -gt 0) {
      $setParams = @{ Identity = $overrideRule.Identity }
      if ($ipsToAdd.Count -gt 0) {
        $setParams.AddSenderIpRanges = $ipsToAdd
        $ipWasAddedByUs = $true
      }
      if ($domainsToAdd.Count -gt 0) {
        $setParams.AddDomains = $domainsToAdd
      }
      Set-ExoPhishSimOverrideRule @setParams | Out-Null
    }

    # Remove only our previous owned IP if it rotated
    $prevOwnedIp = $state.OwnedIp
    if ($prevOwnedIp -and $prevOwnedIp -ne $PublicIp -and ($currentIps -contains $prevOwnedIp)) {
      Set-ExoPhishSimOverrideRule `
        -Identity $overrideRule.Identity `
        -RemoveSenderIpRanges $prevOwnedIp | Out-Null
    }

    # Ownership tracking: only record $PublicIp as owned if we added it or already owned it
    if ($ipWasAddedByUs -or $prevOwnedIp -eq $PublicIp) {
      $state.OwnedIp = $PublicIp
    } else {
      Write-Warning "IP '$PublicIp' already existed in '$($overrideRule.Name)' before this script; it will NOT be marked as owned."
      $state.OwnedIp = $null
    }

    # Ownership tracking for domains: only record domains actually added by this script
    $state.OwnedDomains = @(@($state.OwnedDomains) + @($domainsToAdd) | Select-Object -Unique)
  } else {
    New-ExoPhishSimOverrideRule `
      -Name $RuleName `
      -Policy $PolicyName `
      -SenderIpRanges $PublicIp `
      -Domains $Domains | Out-Null
    $state.OwnedOverrideRule = $true
    $state.OwnedIp = $PublicIp
    $state.OwnedDomains = @($Domains | Select-Object -Unique)
  }
  Save-M365State -State $state

  # 3. Advanced Delivery: Simulation URL allow-list (only replace our previous owned URL)
  Write-Host "[3/4] Allowing simulation URL in Advanced Delivery: $SimUrl" -ForegroundColor Cyan
  $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
  $prevOwnedUrl = $state.OwnedSimUrl
  if ($prevOwnedUrl -and $prevOwnedUrl -ne $SimUrl) {
    $oldMatch = $existingUrls | Where-Object { $_.Value -eq $prevOwnedUrl }
    if ($oldMatch) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $prevOwnedUrl | Out-Null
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
    $state.OwnedSimUrl = $SimUrl
  } elseif ($prevOwnedUrl -eq $SimUrl) {
    $state.OwnedSimUrl = $SimUrl
  } else {
    Write-Warning "Simulation URL '$SimUrl' already existed in Advanced Delivery before this script; it will NOT be marked as owned."
    $state.OwnedSimUrl = $null
  }
  Save-M365State -State $state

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
    $state.OwnedTransportRule = $true
  }
  $state.TransportRuleName = $TransportRuleName
  Save-M365State -State $state

  Write-Host "`nVerification:" -ForegroundColor Green
  Get-InboundConnector -Identity $ConnectorName | Format-List Name,Enabled,ConnectorType,SenderIPAddresses,RequireTls
  Get-ExoPhishSimOverrideRule | Format-List Name,Enabled,SenderIpRanges,Domains
  Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery | Format-Table Value,Action,ExpirationDate
  Get-TransportRule -Identity $TransportRuleName | Format-List Name,State,SenderIpRanges,SetSCL
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
