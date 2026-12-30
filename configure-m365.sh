#!/usr/bin/env bash
set -euo pipefail

# Cross-platform M365 / Azure Entra ID configuration for phishing simulations.
# Works on Windows (Git Bash / WSL), Linux, and macOS.
#
# Steps performed:
#   - Login to Microsoft 365 / Entra ID (ExchangeOnlineManagement) with exception handling
#   - Step 4: Configure Exchange Inbound Connector (Partner -> Office 365, IP-trusted, TLS required)
#   - Step 5: Configure Defender Phishing Simulation override (IP + Domains)
#   - Step 6: Configure Advanced Delivery Simulation URL
#   - Step 7: Update Transport Rule SCL = -1 (bypass spam filter)
#
# Usage:
#   ./configure-m365.sh <PUBLIC_IP> [SIM_DOMAINS] [SIM_URL]
# Optional env vars:
#   M365_DEVICE_LOGIN=true   Use device-code login (helpful on headless Linux/SSH)
#   PHISH_AUDIT_BUCKET       S3 bucket with COMPLIANCE Object Lock (STEPS.md 1.4)

PUBLIC_IP="${1:-}"
SIM_DOMAINS="${2:-aptino.com}"
SIM_URL="${3:-}"

if [[ -z "$PUBLIC_IP" ]]; then
  echo "Usage: $0 <PUBLIC_IP> [SIM_DOMAINS] [SIM_URL]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

if ! is_ipv4 "$PUBLIC_IP"; then
  echo "[ERROR] '$PUBLIC_IP' is not a valid IPv4 address." >&2
  exit 1
fi

if [[ -z "$SIM_URL" ]]; then
  SIM_URL="${PUBLIC_IP}/*"
fi

# Pre-check PowerShell & ExchangeOnlineManagement module
check_m365_prereqs

# Strict immutable audit check (per STEPS.md 1.4)
audit_init

CONNECTOR_NAME="${PHISH_CONNECTOR_NAME:-Aptino Phishing Simulation Engine}"
POLICY_NAME="${PHISH_POLICY_NAME:-PhishSimOverridePolicy}"
RULE_NAME="${PHISH_RULE_NAME:-PhishSimOverrideRule}"
TRANSPORT_RULE_NAME="${PHISH_TRANSPORT_RULE_NAME:-Aptino Phishing Sim - SCL -1}"
DEVICE_LOGIN="${M365_DEVICE_LOGIN:-false}"

export PHISH_PUBLIC_IP="$PUBLIC_IP"
export PHISH_DOMAINS="$SIM_DOMAINS"
export PHISH_SIM_URL="$SIM_URL"
export PHISH_CONNECTOR_NAME="$CONNECTOR_NAME"
export PHISH_POLICY_NAME="$POLICY_NAME"
export PHISH_RULE_NAME="$RULE_NAME"
export PHISH_TRANSPORT_RULE_NAME="$TRANSPORT_RULE_NAME"
export PHISH_DEVICE_LOGIN="$DEVICE_LOGIN"
export M365_APP_ID="${M365_APP_ID:-}"
export M365_ORG="${M365_ORG:-}"
export M365_CERT_PATH="${M365_CERT_PATH:-}"
export M365_CERT_PASSWORD="${M365_CERT_PASSWORD:-}"

# Pass Exchange Online PowerShell commands through a temp .ps1 so stdin stays free for browser/device login
PS_BODY="$(cat <<'EOF'
$ErrorActionPreference = "Stop"

$PublicIp          = $env:PHISH_PUBLIC_IP
$Domains           = @($env:PHISH_DOMAINS -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$SimUrl            = $env:PHISH_SIM_URL
$ConnectorName     = $env:PHISH_CONNECTOR_NAME
$PolicyName        = $env:PHISH_POLICY_NAME
$RuleName          = $env:PHISH_RULE_NAME
$TransportRuleName = $env:PHISH_TRANSPORT_RULE_NAME
$UseDeviceLogin    = ($env:PHISH_DEVICE_LOGIN -eq "true")

$connected = $false

try {
  Write-Host "Connecting to Microsoft 365 / Entra ID (Exchange Online)..." -ForegroundColor Cyan
  Import-Module ExchangeOnlineManagement -ErrorAction Stop

  $useCertAuth = [bool]($env:M365_APP_ID -and $env:M365_ORG -and $env:M365_CERT_PATH)
  if (-not $useCertAuth -and $UseDeviceLogin -and $PSVersionTable.PSVersion.Major -lt 7) {
    throw "Device-code login needs PowerShell 7 (pwsh). Install it, or unset M365_DEVICE_LOGIN."
  }
  $maxAttempts = 3
  for ($attempt = 1; -not $connected; $attempt++) {
    try {
      $connectParams = @{ ShowBanner = $false; ErrorAction = "Stop" }
      if ($useCertAuth) {
        $connectParams.AppId = $env:M365_APP_ID
        $connectParams.Organization = $env:M365_ORG
        $connectParams.CertificateFilePath = $env:M365_CERT_PATH
        if ($env:M365_CERT_PASSWORD) {
          $connectParams.CertificatePassword = (ConvertTo-SecureString $env:M365_CERT_PASSWORD -AsPlainText -Force)
        }
      } elseif ($UseDeviceLogin) {
        $connectParams.Device = $true
      } elseif ($attempt -gt 1 -and (Get-Command Connect-ExchangeOnline).Parameters.ContainsKey("DisableWAM")) {
        # Retry in the browser in case the Windows sign-in broker is the problem
        $connectParams.DisableWAM = $true
      }
      # Device login prints its code to the output, so do not hide it
      Connect-ExchangeOnline @connectParams | Out-Host
      $connected = $true
    } catch {
      if ($attempt -ge $maxAttempts) { throw }
      Write-Host "Sign-in attempt $attempt of $maxAttempts failed: $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }
  $connInfo = Get-ConnectionInformation | Select-Object -Last 1
  $identity = if ($connInfo.UserPrincipalName) { $connInfo.UserPrincipalName } else { $connInfo.AppId }
  Write-Host "      Signed in as: $identity" -ForegroundColor Green

  # Step 4: Exchange Inbound Connector (Partner -> Office 365, IP-trusted, TLS required)
  Write-Host "[4/7] Configuring Exchange Inbound Connector ($PublicIp, TLS required)..." -ForegroundColor Cyan
  if (Get-InboundConnector -Identity $ConnectorName -ErrorAction SilentlyContinue) {
    Set-InboundConnector -Identity $ConnectorName -Enabled $true -SenderDomains "*" -SenderIPAddresses $PublicIp -RequireTls $true | Out-Null
  } else {
    New-InboundConnector -Name $ConnectorName -ConnectorType Partner -Enabled $true -SenderDomains "*" -SenderIPAddresses $PublicIp -RequireTls $true | Out-Null
  }

  # Step 5: Defender Phishing Simulation Override (IP + Domains)
  Write-Host "[5/7] Configuring Defender Phishing Simulation ($PublicIp)..." -ForegroundColor Cyan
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

  # Step 6: Advanced Delivery Simulation URL
  Write-Host "[6/7] Configuring Advanced Delivery Simulation URL ($SimUrl)..." -ForegroundColor Cyan
  $existingUrls = @(Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -ErrorAction SilentlyContinue)
  $oldUrls = @($existingUrls | Where-Object { $_.Value -ne $SimUrl } | Select-Object -ExpandProperty Value)
  if ($oldUrls.Count -gt 0) {
    Remove-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery -Entries $oldUrls | Out-Null
  }
  if (-not ($existingUrls | Where-Object { $_.Value -eq $SimUrl })) {
    New-TenantAllowBlockListItems -Allow -ListType Url -ListSubType AdvancedDelivery -Entries $SimUrl -NoExpiration | Out-Null
  }

  # Step 7: Exchange Transport Rule SCL = -1 (bypass spam filter)
  Write-Host "[7/7] Updating Transport Rule SCL = -1 ($PublicIp)..." -ForegroundColor Cyan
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
} catch {
  if (-not $connected) {
    Write-Host "[AZURE/M365 LOGIN ERROR] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Hint: Sign in with Exchange Administrator and Security Administrator (or Global Admin) roles (STEPS.md 1.3)." -ForegroundColor Yellow
    Write-Host "Hint: On headless Linux/SSH, run with M365_DEVICE_LOGIN=true." -ForegroundColor Yellow
  } else {
    Write-Host "[AZURE/M365 ERROR] $($_.Exception.Message)" -ForegroundColor Red
  }
  exit 1
} finally {
  if ($connected) {
    try {
      Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
    } catch {
      Write-Warning "Could not cleanly disconnect Exchange Online: $($_.Exception.Message)"
    }
  }
}
EOF
)"

write_audit_log "Configure M365 (Connector, Defender, Adv Delivery, SCL -1)" "STARTED" "IP $PUBLIC_IP, domains $SIM_DOMAINS, url $SIM_URL"
if ! run_temp_ps "$PS_BODY"; then
  write_audit_log "Configure M365 (Connector, Defender, Adv Delivery, SCL -1)" "FAILED" "IP $PUBLIC_IP" || true
  exit 1
fi
write_audit_log "Configure M365 (Connector, Defender, Adv Delivery, SCL -1)" "SUCCESS" "IP $PUBLIC_IP, domains $SIM_DOMAINS, url $SIM_URL"
