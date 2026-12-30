#!/usr/bin/env bash
set -euo pipefail

# Cross-platform EC2 stop script.
# Works on Windows (Git Bash / WSL), Linux, and macOS.
#
# Usage:
#   ./stop-ec2.sh <INSTANCE_ID> [AWS_REGION]

INSTANCE_ID="${1:-}"
AWS_REGION_ARG="${2:-}"

if [[ -z "$INSTANCE_ID" ]]; then
  echo "Usage: $0 <INSTANCE_ID> [AWS_REGION]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_OPTIONAL="true"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

# Pre-check AWS CLI and login
require_instance_id "$INSTANCE_ID"
if [[ "$INSTANCE_ID" == "$SELF_INSTANCE_ID" ]]; then
  echo "[AWS ERROR] $INSTANCE_ID is the server you are on. Stopping it would take down everything it hosts, so this script refuses." >&2
  exit 1
fi
check_aws_login

audit_init || true

AWS_REGION_ARG="${AWS_REGION_ARG:-${AWS_REGION:-}}"
AWS_ARGS=()
if [[ -n "$AWS_REGION_ARG" ]]; then
  AWS_ARGS+=(--region "$AWS_REGION_ARG")
fi

echo "Stopping EC2 instance: $INSTANCE_ID ..."
write_audit_log "Stop EC2" "STARTED" || true
if ! out="$(aws ec2 stop-instances ${AWS_ARGS[@]+"${AWS_ARGS[@]}"} --instance-ids "$INSTANCE_ID" 2>&1)"; then
  write_audit_log "Stop EC2" "FAILED" "$out" || true
  echo "[AWS ERROR] Failed to stop EC2 instance '$INSTANCE_ID'. Check Instance ID, Region, and EC2 StopInstances permission." >&2
  echo "Details: $out" >&2
  exit 1
fi
write_audit_log "Stop EC2" "SUCCESS" "$INSTANCE_ID" || true

echo "Waiting for instance to reach 'stopped' state ..."
write_audit_log "Wait for EC2 stopped" "STARTED" || true
if ! out="$(aws ec2 wait instance-stopped ${AWS_ARGS[@]+"${AWS_ARGS[@]}"} --instance-ids "$INSTANCE_ID" 2>&1)"; then
  write_audit_log "Wait for EC2 stopped" "FAILED" "$out" || true
  echo "[AWS ERROR] Timed out waiting for EC2 instance '$INSTANCE_ID' to reach 'stopped' state." >&2
  echo "Details: $out" >&2
  exit 1
fi
write_audit_log "Wait for EC2 stopped" "SUCCESS" "$INSTANCE_ID" || true

echo "Done. EC2 $INSTANCE_ID is stopped."
