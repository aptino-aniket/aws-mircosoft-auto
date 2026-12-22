param(
  [string]$PublicIp = "",
  [string[]]$Domains = @(),
  [string]$SimUrl = "",

  [string]$ConnectorName = "Aptino Phishing Simulation Engine",
  [string]$PolicyName = "PhishSimOverridePolicy",
  [string]$TransportRuleName = "Aptino Phishing Sim - SCL -1"
)

$ErrorActionPreference = "Stop"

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

# Load tracked state from configure-m365.ps1
$stateObj = $null
if (Test-Path $statePath) {
  $stateObj = Get-Content -Path $statePath -Raw | ConvertFrom-Json
}

# Respect custom names saved in state unless explicitly overridden by caller
if (-not $PSBoundParameters.ContainsKey("ConnectorName") -and $stateObj -and $stateObj.ConnectorName) {
  $ConnectorName = [string]$stateObj.ConnectorName
}
if (-not $PSBoundParameters.ContainsKey("PolicyName") -and $stateObj -and $stateObj.PolicyName) {
  $PolicyName = [string]$stateObj.PolicyName
}
if (-not $PSBoundParameters.ContainsKey("TransportRuleName") -and $stateObj -and $stateObj.TransportRuleName) {
  $TransportRuleName = [string]$stateObj.TransportRuleName
}

$targetIp = if ($PSBoundParameters.ContainsKey("PublicIp") -and -not [string]::IsNullOrWhiteSpace($PublicIp)) {
  $PublicIp
} elseif ($stateObj -and $stateObj.OwnedIp) {
  [string]$stateObj.OwnedIp
} else {
  ""
}

$targetDomains = if ($PSBoundParameters.ContainsKey("Domains") -and $Domains.Count -gt 0) {
  @($Domains | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
} elseif ($stateObj -and $stateObj.OwnedDomains) {
  @($stateObj.OwnedDomains)
} else {
  @()
}

$targetUrl = if ($PSBoundParameters.ContainsKey("SimUrl") -and -not [string]::IsNullOrWhiteSpace($SimUrl)) {
  $SimUrl
} elseif ($stateObj -and $stateObj.OwnedSimUrl) {
  [string]$stateObj.OwnedSimUrl
} elseif ($PSBoundParameters.ContainsKey("PublicIp") -and -not [string]::IsNullOrWhiteSpace($PublicIp)) {
  "$PublicIp/*"
} else {
  ""
}

$ownedConnector = if ($stateObj -and $null -ne $stateObj.OwnedConnector) { [bool]$stateObj.OwnedConnector } else { $true }
$ownedTransportRule = if ($stateObj -and $null -ne $stateObj.OwnedTransportRule) { [bool]$stateObj.OwnedTransportRule } else { $true }
$ownedOverrideRule = if ($stateObj -and $null -ne $stateObj.OwnedOverrideRule) { [bool]$stateObj.OwnedOverrideRule } else { $false }
$ownedOverridePolicy = if ($stateObj -and $null -ne $stateObj.OwnedOverridePolicy) { [bool]$stateObj.OwnedOverridePolicy } else { $false }

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

try {
  $tenantId = Get-ConnectedTenantId

  # Tenant isolation check
  if ($stateObj -and $stateObj.TenantId -and $stateObj.TenantId -ne $tenantId) {
    throw "Tenant mismatch! Local state belongs to tenant '$($stateObj.TenantId)', but you are connected to '$tenantId'. Refusing to remove configuration from a different tenant."
  }

  # Mutable state copy for incremental progress persistence
  $workingState = if ($stateObj) {
    [ordered]@{
      TenantId            = [string]$stateObj.TenantId
      ConnectorName       = $ConnectorName
      PolicyName          = $PolicyName
      TransportRuleName   = $TransportRuleName
      OwnedConnector      = $ownedConnector
      OwnedTransportRule  = $ownedTransportRule
      OwnedOverridePolicy = $ownedOverridePolicy
      OwnedOverrideRule   = $ownedOverrideRule
      OwnedIp             = if ($stateObj.OwnedIp) { [string]$stateObj.OwnedIp } else { $null }
      OwnedDomains        = if ($stateObj.OwnedDomains) { @($stateObj.OwnedDomains) } else { @() }
      OwnedSimUrl         = if ($stateObj.OwnedSimUrl) { [string]$stateObj.OwnedSimUrl } else { $null }
      UpdatedAtUtc        = ""
    }
  } else {
    $null
  }

  # 1. Remove Exchange Mail Flow Transport Rule (SCL -1)
  Write-Host "[1/4] Removing Mail Flow Transport Rule: $TransportRuleName" -ForegroundColor Cyan
  if (-not $ownedTransportRule) {
    Write-Host "      Skipped: '$TransportRuleName' pre-existed before this tool." -ForegroundColor Yellow
  } else {
    $transportRule = Get-TransportRule -Identity $TransportRuleName -ErrorAction SilentlyContinue
    if ($transportRule) {
      Remove-TransportRule -Identity $TransportRuleName -Confirm:$false
      Write-Host "      Removed." -ForegroundColor Green
    } else {
      Write-Host "      Not found (skipped)." -ForegroundColor Yellow
    }
    if ($workingState) {
      $workingState.OwnedTransportRule = $false
      Save-M365State -State $workingState
    }
  }

  # 2. Remove ONLY our owned/explicit Advanced Delivery Simulation URL
  Write-Host "[2/4] Removing Advanced Delivery simulation URL" -ForegroundColor Cyan
  if ([string]::IsNullOrWhiteSpace($targetUrl)) {
    Write-Host "      Skipped: no owned URL tracked and no -SimUrl provided." -ForegroundColor Yellow
  } else {
    $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
    $match = $existingUrls | Where-Object { $_.Value -eq $targetUrl }
    if ($match) {
      Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $targetUrl | Out-Null
      Write-Host "      Removed: $targetUrl" -ForegroundColor Green
    } else {
      Write-Host "      URL '$targetUrl' not found (skipped)." -ForegroundColor Yellow
    }
    if ($workingState) {
      $workingState.OwnedSimUrl = $null
      Save-M365State -State $workingState
    }
  }

  # 3. Remove ONLY our owned IP & domains from Defender Phishing Simulation override
  Write-Host "[3/4] Updating/removing Defender Phishing Simulation override" -ForegroundColor Cyan
  if ([string]::IsNullOrWhiteSpace($targetIp) -and $targetDomains.Count -eq 0) {
    Write-Host "      Skipped: no owned IP/domains tracked and none provided." -ForegroundColor Yellow
  } else {
    $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($overrideRule) {
      $currentIps = @($overrideRule.SenderIpRanges)
      $currentDomains = @($overrideRule.Domains)

      $ipPresent = (-not [string]::IsNullOrWhiteSpace($targetIp)) -and ($currentIps -contains $targetIp)
      $domainsPresent = @($targetDomains | Where-Object { $currentDomains -contains $_ })

      $remainingIps = if ($ipPresent) { @($currentIps | Where-Object { $_ -ne $targetIp }) } else { $currentIps }
      $remainingDomains = if ($domainsPresent.Count -gt 0) { @($currentDomains | Where-Object { $domainsPresent -notcontains $_ }) } else { $currentDomains }

      if ($remainingIps.Count -eq 0 -or $remainingDomains.Count -eq 0) {
        if ($ownedOverrideRule) {
          Remove-ExoPhishSimOverrideRule -Identity $overrideRule.Identity -Confirm:$false
          Write-Host "      Removed rule '$($overrideRule.Name)' (created by this tool, no remaining entries)." -ForegroundColor Green
          if ($workingState) {
            $workingState.OwnedOverrideRule = $false
            $workingState.OwnedIp = $null
            $workingState.OwnedDomains = @()
          }
          if ($ownedOverridePolicy) {
            $policy = Get-PhishSimOverridePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
            if ($policy) {
              Remove-PhishSimOverridePolicy -Identity $PolicyName -Confirm:$false
              Write-Host "      Removed policy: $PolicyName" -ForegroundColor Green
            }
            if ($workingState) { $workingState.OwnedOverridePolicy = $false }
          }
          if ($workingState) { Save-M365State -State $workingState }
        } else {
          Write-Warning "Refusing to delete pre-existing rule '$($overrideRule.Name)' because removing our IP/domains would leave it empty. Clean up manually in Microsoft Defender if intended."
        }
      } elseif ($ipPresent -or $domainsPresent.Count -gt 0) {
        $setParams = @{ Identity = $overrideRule.Identity }
        if ($ipPresent) { $setParams.RemoveSenderIpRanges = $targetIp }
        if ($domainsPresent.Count -gt 0) { $setParams.RemoveDomains = $domainsPresent }
        Set-ExoPhishSimOverrideRule @setParams | Out-Null
        Write-Host "      Removed owned entries from '$($overrideRule.Name)' (preserved other tenant entries)." -ForegroundColor Green
        if ($workingState) {
          if ($ipPresent) { $workingState.OwnedIp = $null }
          if ($domainsPresent.Count -gt 0) {
            $workingState.OwnedDomains = @($workingState.OwnedDomains | Where-Object { $domainsPresent -notcontains $_ })
          }
          Save-M365State -State $workingState
        }
      } else {
        Write-Host "      Owned IP/domains not present in '$($overrideRule.Name)' (skipped)." -ForegroundColor Yellow
      }
    } else {
      Write-Host "      Rule not found (skipped)." -ForegroundColor Yellow
    }
  }

  # 4. Remove Exchange Inbound Connector
  Write-Host "[4/4] Removing Exchange Inbound Connector: $ConnectorName" -ForegroundColor Cyan
  if (-not $ownedConnector) {
    Write-Host "      Skipped: '$ConnectorName' pre-existed before this tool." -ForegroundColor Yellow
  } else {
    $connector = Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue
    if ($connector) {
      Remove-InboundConnector -Identity $ConnectorName -Confirm:$false
      Write-Host "      Removed." -ForegroundColor Green
    } else {
      Write-Host "      Not found (skipped)." -ForegroundColor Yellow
    }
    if ($workingState) {
      $workingState.OwnedConnector = $false
      Save-M365State -State $workingState
    }
  }

  # Remove state file only if nothing remains owned
  if ($workingState -and -not $workingState.OwnedConnector -and -not $workingState.OwnedTransportRule -and -not $workingState.OwnedOverrideRule -and -not $workingState.OwnedOverridePolicy -and -not $workingState.OwnedIp -and $workingState.OwnedDomains.Count -eq 0 -and -not $workingState.OwnedSimUrl) {
    Remove-Item -Path $statePath -Force -ErrorAction SilentlyContinue
  }

  Write-Host "`nDone. Scoped phishing simulation M365 settings have been removed." -ForegroundColor Green
}
finally {
  Disconnect-ExchangeOnline -Confirm:$false
}
