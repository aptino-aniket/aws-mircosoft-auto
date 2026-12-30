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

if [[ -z "$SIM_URL" ]]; then
  SIM_URL="${PUBLIC_IP}/*"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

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

  $connectParams = @{ ShowBanner = $false; ErrorAction = "Stop" }
  if ($UseDeviceLogin) { $connectParams.Device = $true }
  Connect-ExchangeOnline @connectParams | Out-Null
  $connected = $true
  $upn = (Get-ConnectionInformation | Select-Object -Last 1).UserPrincipalName
  Write-Host "      Signed in as: $upn" -ForegroundColor Green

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
  $overrideRule = Get-ExoPhishSimOverrideRule -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($overrideRule) {
    Set-ExoPhishSimOverrideRule -Identity $overrideRule.Identity -SenderIpRanges $PublicIp -Domains $Domains | Out-Null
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
