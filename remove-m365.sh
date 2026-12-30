#!/usr/bin/env bash
set -euo pipefail

# Cross-platform undo script for all M365 phishing simulation settings.
# Works on Windows (Git Bash / WSL), Linux, and macOS.
#
# Usage:
#   ./remove-m365.sh
# Optional env vars:
#   M365_DEVICE_LOGIN=true   Use device-code login (helpful on headless Linux/SSH)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_OPTIONAL="true"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

# Pre-check PowerShell & ExchangeOnlineManagement module
check_m365_prereqs

audit_init || true

export PHISH_CONNECTOR_NAME="${PHISH_CONNECTOR_NAME:-Aptino Phishing Simulation Engine}"
export PHISH_POLICY_NAME="${PHISH_POLICY_NAME:-PhishSimOverridePolicy}"
export PHISH_TRANSPORT_RULE_NAME="${PHISH_TRANSPORT_RULE_NAME:-Aptino Phishing Sim - SCL -1}"
export PHISH_DEVICE_LOGIN="${M365_DEVICE_LOGIN:-false}"

PS_BODY="$(cat <<'EOF'
$ErrorActionPreference = "Stop"

$ConnectorName     = $env:PHISH_CONNECTOR_NAME
$PolicyName        = $env:PHISH_POLICY_NAME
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

write_audit_log "Remove M365 settings" "STARTED" || true
if ! run_temp_ps "$PS_BODY"; then
  write_audit_log "Remove M365 settings" "FAILED" || true
  exit 1
fi
write_audit_log "Remove M365 settings" "SUCCESS" || true
