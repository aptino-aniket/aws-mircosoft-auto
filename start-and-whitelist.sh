#!/usr/bin/env bash
set -euo pipefail

# Cross-platform EC2 startup + public IP fetch + M365 configuration
# Works on Linux, macOS, WSL, and Git Bash (Windows).
#
# Usage:
#   ./start-and-whitelist.sh <INSTANCE_ID> [SIM_DOMAINS] [AWS_REGION]
# Example:
#   ./start-and-whitelist.sh i-0123456789abcdef0 "aptino.com" ap-south-1

INSTANCE_ID="${1:-}"
SIM_DOMAINS="${2:-aptino.com}"
AWS_REGION_ARG="${3:-${AWS_REGION:-}}"

if [[ -z "$INSTANCE_ID" ]]; then
  echo "Usage: $0 <INSTANCE_ID> [SIM_DOMAINS] [AWS_REGION]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

# Pre-check AWS CLI and login
if ! command -v aws >/dev/null 2>&1; then
  echo "[AWS ERROR] AWS CLI is not installed or not in PATH. Install AWS CLI v2 (STEPS.md 1.1)." >&2
  exit 1
fi

if ! id_err="$(aws sts get-caller-identity --output text 2>&1)"; then
  echo "[AWS ERROR] AWS login failed or credentials expired. Run 'aws configure' or 'aws sso login' (STEPS.md 1.1)." >&2
  echo "Details: $id_err" >&2
  exit 1
fi

# Verify PowerShell is available for the M365 step
if ! PS_BIN="$(find_powershell)"; then
  echo "[M365 ERROR] PowerShell (pwsh or powershell.exe) is not installed." >&2
  echo "Install PowerShell 7 (pwsh) for Linux/macOS: https://learn.microsoft.com/powershell/scripting/install/installing-powershell" >&2
  exit 1
fi

# Strict immutable audit check (blocks if PHISH_AUDIT_BUCKET is not COMPLIANCE locked)
audit_init

AWS_ARGS=()
if [[ -n "$AWS_REGION_ARG" ]]; then
  AWS_ARGS+=(--region "$AWS_REGION_ARG")
fi

# 1. Start the EC2 instance
echo "[1/3] Starting EC2 instance: $INSTANCE_ID ..."
write_audit_log "Start EC2" "STARTED"
if ! out="$(aws ec2 start-instances "${AWS_ARGS[@]}" --instance-ids "$INSTANCE_ID" 2>&1)"; then
  write_audit_log "Start EC2" "FAILED" "$out" || true
  echo "[AWS ERROR] Failed to start EC2 instance '$INSTANCE_ID'. Check Instance ID, Region, and EC2 StartInstances permission." >&2
  echo "Details: $out" >&2
  exit 1
fi
write_audit_log "Start EC2" "SUCCESS" "$INSTANCE_ID"

echo "      Waiting for instance to reach 'running' state ..."
write_audit_log "Wait for EC2 running" "STARTED"
if ! out="$(aws ec2 wait instance-running "${AWS_ARGS[@]}" --instance-ids "$INSTANCE_ID" 2>&1)"; then
  write_audit_log "Wait for EC2 running" "FAILED" "$out" || true
  echo "[AWS ERROR] Timed out waiting for EC2 instance '$INSTANCE_ID' to reach 'running' state." >&2
  echo "Details: $out" >&2
  exit 1
fi
write_audit_log "Wait for EC2 running" "SUCCESS" "$INSTANCE_ID"

# 2. Fetch the public IP
echo "[2/3] Fetching public IP for $INSTANCE_ID ..."
write_audit_log "Fetch public IP" "STARTED"
PUBLIC_IP=""
for _ in $(seq 1 12); do
  if result="$(aws ec2 describe-instances "${AWS_ARGS[@]}" \
    --instance-ids "$INSTANCE_ID" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' \
    --output text 2>&1)"; then
    result="$(printf '%s' "$result" | tr -d '\r' | xargs)"
    if [[ -n "$result" && "$result" != "None" ]]; then
      PUBLIC_IP="$result"
      break
    fi
  fi
  sleep 5
done

if [[ -z "$PUBLIC_IP" ]]; then
  err="Could not fetch a public IP for '$INSTANCE_ID'. Confirm auto-assign public IP is enabled."
  write_audit_log "Fetch public IP" "FAILED" "$err" || true
  echo "[AWS ERROR] $err" >&2
  exit 1
fi
write_audit_log "Fetch public IP" "SUCCESS" "$PUBLIC_IP"
echo "      Public IP: $PUBLIC_IP"

# 3. Configure Microsoft 365 (requires ExchangeOnlineManagement in PowerShell / pwsh)
echo "[3/3] Configuring Microsoft 365 for IP $PUBLIC_IP ..."
M365_PS_PATH="$(to_ps_path "$SCRIPT_DIR/configure-m365.ps1" "$PS_BIN")"

PS_ARGS=(-NoProfile)
if [[ "$PS_BIN" != "pwsh" ]]; then
  PS_ARGS+=(-ExecutionPolicy Bypass)
fi

"$PS_BIN" "${PS_ARGS[@]}" \
  -File "$M365_PS_PATH" \
  -PublicIp "$PUBLIC_IP" \
  -Domains "$SIM_DOMAINS" \
  -SimUrl "${PUBLIC_IP}/*"

echo "Done. EC2 $INSTANCE_ID ($PUBLIC_IP) is running and whitelisted in M365."
