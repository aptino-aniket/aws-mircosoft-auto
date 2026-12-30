#!/usr/bin/env bash
set -euo pipefail

# Cross-platform EC2 startup + public IP fetch + M365 configuration (Steps 1–7).
# Works on Windows (Git Bash / WSL), Linux, and macOS.
#
# Usage:
#   ./start-and-whitelist.sh <INSTANCE_ID> [SIM_DOMAINS] [AWS_REGION] [SIM_URL]
# Example:
#   ./start-and-whitelist.sh i-0123456789abcdef0 "aptino.com" ap-south-1

INSTANCE_ID="${1:-}"
SIM_DOMAINS="${2:-aptino.com}"
AWS_REGION_ARG="${3:-}"
SIM_URL_ARG="${4:-}"

if [[ -z "$INSTANCE_ID" ]]; then
  echo "Usage: $0 <INSTANCE_ID> [SIM_DOMAINS] [AWS_REGION] [SIM_URL]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

# Sign in to AWS and check the Azure/M365 prerequisites BEFORE starting the VM
require_instance_id "$INSTANCE_ID"
check_aws_login
check_m365_prereqs

# Strict immutable audit check (blocks if PHISH_AUDIT_BUCKET is not COMPLIANCE locked)
audit_init

AWS_REGION_ARG="${AWS_REGION_ARG:-${AWS_REGION:-}}"
AWS_ARGS=()
if [[ -n "$AWS_REGION_ARG" ]]; then
  AWS_ARGS+=(--region "$AWS_REGION_ARG")
fi

if [[ "$INSTANCE_ID" == "$SELF_INSTANCE_ID" ]]; then
  # Running on the target server itself: it is already up and knows its own public IP
  echo "[1/7] $INSTANCE_ID is this server, so it is already running."
  echo "[2/7] Reading this server's public IP ..."
  write_audit_log "Fetch public IP" "STARTED"
  PUBLIC_IP="$(ec2_metadata public-ipv4 || true)"
  if ! is_ipv4 "$PUBLIC_IP"; then
    write_audit_log "Fetch public IP" "FAILED" "No public IPv4 address in instance metadata" || true
    echo "[AWS ERROR] This server has no public IPv4 address." >&2
    exit 1
  fi
  write_audit_log "Fetch public IP" "SUCCESS" "$PUBLIC_IP"
  echo "      Public IP: $PUBLIC_IP"
else
  # Step 1: Based on AWS Instance ID, start the VM
  echo "[1/7] Starting EC2 instance: $INSTANCE_ID ..."
  write_audit_log "Start EC2" "STARTED"
  if ! out="$(aws ec2 start-instances ${AWS_ARGS[@]+"${AWS_ARGS[@]}"} --instance-ids "$INSTANCE_ID" 2>&1)"; then
    write_audit_log "Start EC2" "FAILED" "$out" || true
    echo "[AWS ERROR] Failed to start EC2 instance '$INSTANCE_ID'. Check Instance ID, Region, and EC2 StartInstances permission." >&2
    echo "Details: $out" >&2
    exit 1
  fi
  write_audit_log "Start EC2" "SUCCESS" "$INSTANCE_ID"

  echo "      Waiting for instance to reach 'running' state ..."
  write_audit_log "Wait for EC2 running" "STARTED"
  if ! out="$(aws ec2 wait instance-running ${AWS_ARGS[@]+"${AWS_ARGS[@]}"} --instance-ids "$INSTANCE_ID" 2>&1)"; then
    write_audit_log "Wait for EC2 running" "FAILED" "$out" || true
    echo "[AWS ERROR] Timed out waiting for EC2 instance '$INSTANCE_ID' to reach 'running' state." >&2
    echo "Details: $out" >&2
    exit 1
  fi
  write_audit_log "Wait for EC2 running" "SUCCESS" "$INSTANCE_ID"

  # Step 2: Based on AWS Instance ID, fetch the public IP of the VM
  echo "[2/7] Fetching public IP for $INSTANCE_ID ..."
  write_audit_log "Fetch public IP" "STARTED"
  PUBLIC_IP=""
  err_file="$(mktemp)"
  for _ in $(seq 1 12); do
    if result="$(aws ec2 describe-instances ${AWS_ARGS[@]+"${AWS_ARGS[@]}"} \
      --instance-ids "$INSTANCE_ID" \
      --query 'Reservations[0].Instances[0].PublicIpAddress' \
      --output text 2>"$err_file")"; then
      result="$(trim "$result")"
      if is_ipv4 "$result"; then
        PUBLIC_IP="$result"
        break
      fi
    fi
    sleep 5
  done

  aws_err="$(cat "$err_file")"
  rm -f "$err_file"

  if [[ -z "$PUBLIC_IP" ]]; then
    err="Could not fetch a public IP for '$INSTANCE_ID'. Confirm auto-assign public IP is enabled.${aws_err:+ Details: $aws_err}"
    write_audit_log "Fetch public IP" "FAILED" "$err" || true
    echo "[AWS ERROR] $err" >&2
    exit 1
  fi
  write_audit_log "Fetch public IP" "SUCCESS" "$PUBLIC_IP"
  echo "      Public IP: $PUBLIC_IP"
fi

# Step 3: Take the IP from Step 2 and pass it into M365 configuration (Steps 4–7)
SIM_URL="${SIM_URL_ARG:-${PUBLIC_IP}/*}"
echo "[3/7] Passing IP $PUBLIC_IP to whitelist Inbound Connector, Defender, Advanced Delivery ($SIM_URL) & SCL = -1 ..."
if ! bash "$SCRIPT_DIR/configure-m365.sh" "$PUBLIC_IP" "$SIM_DOMAINS" "$SIM_URL"; then
  echo "[ERROR] Microsoft 365 setup did not finish. EC2 $INSTANCE_ID is still RUNNING at $PUBLIC_IP." >&2
  echo "Retry only the M365 part: bash configure-m365.sh $PUBLIC_IP \"$SIM_DOMAINS\" \"$SIM_URL\"" >&2
  echo "Or stop the VM:           bash stop-ec2.sh $INSTANCE_ID $AWS_REGION_ARG" >&2
  exit 1
fi

echo "Done. EC2 $INSTANCE_ID ($PUBLIC_IP) is running and whitelisted in M365."
