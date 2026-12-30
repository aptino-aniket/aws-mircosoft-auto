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
export M365_APP_ID="${M365_APP_ID:-}"
export M365_ORG="${M365_ORG:-}"
export M365_CERT_PATH="${M365_CERT_PATH:-}"
export M365_CERT_PASSWORD="${M365_CERT_PASSWORD:-}"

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
