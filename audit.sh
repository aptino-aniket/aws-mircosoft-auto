#!/usr/bin/env bash
# Sourced by the other bash scripts. Every step is saved as its own record in an S3 bucket
# with Object Lock (COMPLIANCE), so it cannot be changed or deleted during retention.
# Bucket name comes from PHISH_AUDIT_BUCKET (see STEPS.md 1.4).
# Scripts that set AUDIT_OPTIONAL=true (stop, undo) warn and continue if S3 is unavailable.

AUDIT_BUCKET="${PHISH_AUDIT_BUCKET:-}"
AUDIT_LOCAL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/AptinoPhishSim"
AUDIT_LOCAL_FILE="$AUDIT_LOCAL_DIR/audit.jsonl"
AUDIT_OPTIONAL="${AUDIT_OPTIONAL:-false}"
AUDIT_READY="false"
AUDIT_AWS_IDENTITY="unknown"

if [[ -z "${AUDIT_RUN_ID:-}" ]]; then
  if command -v uuidgen >/dev/null 2>&1; then
    AUDIT_RUN_ID="$(uuidgen | tr '[:upper:]' '[:lower:]')"
  else
    AUDIT_RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$-$RANDOM"
  fi
fi
export AUDIT_RUN_ID

# Pure bash whitespace/CR trim (safe on Linux, macOS, WSL, Git Bash; preserves quotes)
trim() {
  local s="${1:-}"
  s="${s//$'\r'/}"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

audit_stop_or_warn() {
  local msg="$1"
  if [[ "$AUDIT_OPTIONAL" == "true" ]]; then
    echo "[AUDIT WARNING] $msg Continuing; the record is only in $AUDIT_LOCAL_FILE." >&2
  else
    echo "[AUDIT ERROR] $msg" >&2
    return 1
  fi
}

json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

write_audit_log() {
  local step_name="$1"
  local status="$2"
  local details="${3:-}"

  local time_utc user_name host_name json
  time_utc="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  user_name="${USER:-${USERNAME:-unknown}}"
  host_name="$(hostname 2>/dev/null || echo unknown)"

  json="$(printf '{"timeUtc":"%s","runId":"%s","step":"%s","status":"%s","details":"%s","user":"%s","computer":"%s","awsIdentity":"%s"}' \
    "$(json_escape "$time_utc")" \
    "$(json_escape "$AUDIT_RUN_ID")" \
    "$(json_escape "$step_name")" \
    "$(json_escape "$status")" \
    "$(json_escape "$details")" \
    "$(json_escape "$user_name")" \
    "$(json_escape "$host_name")" \
    "$(json_escape "$AUDIT_AWS_IDENTITY")")"

  mkdir -p "$AUDIT_LOCAL_DIR"
  printf '%s\n' "$json" >> "$AUDIT_LOCAL_FILE"

  if [[ "$AUDIT_READY" != "true" ]]; then
    return 0
  fi

  local tmp_file key saved="false"
  tmp_file="$(mktemp)"
  printf '%s' "$json" > "$tmp_file"
  key="phishing-sim/$(date -u +%Y/%m/%d/%H%M%S)-$$-$RANDOM.json"

  if aws s3api put-object \
    --bucket "$AUDIT_BUCKET" \
    --key "$key" \
    --body "$tmp_file" \
    --content-type application/json \
    --checksum-algorithm SHA256 >/dev/null 2>&1; then
    saved="true"
  fi
  rm -f "$tmp_file"

  if [[ "$saved" != "true" ]]; then
    audit_stop_or_warn "Could not save the audit record for '$step_name' to S3." || return 1
  fi
}

audit_init() {
  if [[ -n "$AUDIT_BUCKET" ]]; then
    local lock_mode id_out
    if lock_mode="$(aws s3api get-object-lock-configuration \
      --bucket "$AUDIT_BUCKET" \
      --query 'ObjectLockConfiguration.Rule.DefaultRetention.Mode' \
      --output text 2>/dev/null)" && [[ "$(trim "$lock_mode")" == "COMPLIANCE" ]]; then
      AUDIT_READY="true"
    fi
    if id_out="$(aws sts get-caller-identity --query Arn --output text 2>/dev/null)"; then
      AUDIT_AWS_IDENTITY="$(trim "$id_out")"
    fi
  fi

  if [[ "$AUDIT_READY" != "true" ]]; then
    audit_stop_or_warn "Immutable audit log is not available. Set PHISH_AUDIT_BUCKET to an S3 bucket with COMPLIANCE Object Lock (STEPS.md 1.4)." || return 1
  fi
}

# Pre-check AWS CLI and login with clear exception handling
check_aws_login() {
  if ! command -v aws >/dev/null 2>&1; then
    echo "[AWS ERROR] AWS CLI is not installed or not in PATH. Install AWS CLI v2 (STEPS.md 1.1)." >&2
    return 1
  fi

  local id_err
  if ! id_err="$(aws sts get-caller-identity --output text 2>&1)"; then
    echo "[AWS ERROR] AWS login failed or credentials expired. Run 'aws configure' or 'aws sso login' (STEPS.md 1.1)." >&2
    echo "Details: $id_err" >&2
    return 1
  fi
}

# Find PowerShell (pwsh on Linux/macOS/Windows, or powershell.exe on Git Bash/WSL)
find_powershell() {
  if command -v pwsh >/dev/null 2>&1; then
    echo "pwsh"
  elif command -v powershell.exe >/dev/null 2>&1; then
    echo "powershell.exe"
  elif command -v powershell >/dev/null 2>&1; then
    echo "powershell"
  else
    return 1
  fi
}

# Convert a POSIX path to a Windows path when invoking powershell.exe from Git Bash or WSL
to_ps_path() {
  local p="$1"
  local ps_bin="$2"
  if [[ "$ps_bin" == "powershell.exe" || "$ps_bin" == "powershell" ]]; then
    if command -v cygpath >/dev/null 2>&1; then
      cygpath -w "$p"
      return
    elif command -v wslpath >/dev/null 2>&1; then
      wslpath -w "$p"
      return
    fi
  fi
  printf '%s' "$p"
}

# Pre-check PowerShell and ExchangeOnlineManagement module before starting EC2
check_m365_prereqs() {
  local ps_bin
  if ! ps_bin="$(find_powershell)"; then
    echo "[AZURE/M365 ERROR] PowerShell (pwsh or powershell.exe) is not installed." >&2
    echo "Install PowerShell 7 (pwsh) for Windows/Linux/macOS: https://learn.microsoft.com/powershell/scripting/install/installing-powershell" >&2
    return 1
  fi

  local ps_args=(-NoProfile)
  if [[ "$ps_bin" != "pwsh" ]]; then
    ps_args+=(-ExecutionPolicy Bypass)
  fi

  if ! "$ps_bin" "${ps_args[@]}" -Command "if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) { exit 1 }" >/dev/null 2>&1; then
    echo "[AZURE/M365 ERROR] ExchangeOnlineManagement module is not installed in '$ps_bin'." >&2
    echo "Run: $ps_bin -Command \"Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force\"" >&2
    return 1
  fi
}

# Run a temporary PowerShell script cleanly (keeps stdin free for interactive Entra ID / M365 login)
run_temp_ps() {
  local ps_body="$1"
  local ps_bin tmp_base tmp_ps ps_path rc=0

  ps_bin="$(find_powershell)"
  tmp_base="$(mktemp)"
  tmp_ps="${tmp_base}.ps1"
  mv "$tmp_base" "$tmp_ps"
  printf '%s\n' "$ps_body" > "$tmp_ps"

  ps_path="$(to_ps_path "$tmp_ps" "$ps_bin")"
  local ps_args=(-NoProfile)
  if [[ "$ps_bin" != "pwsh" ]]; then
    ps_args+=(-ExecutionPolicy Bypass)
  fi

  "$ps_bin" "${ps_args[@]}" -File "$ps_path" || rc=$?
  rm -f "$tmp_ps"
  return "$rc"
}
