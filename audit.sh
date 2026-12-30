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

# Read one value from the EC2 metadata service (IMDSv2). Fails quickly when not on EC2.
ec2_metadata() {
  local base="http://169.254.169.254/latest" token
  token="$(curl -fsS --noproxy '*' --max-time 1 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" "$base/api/token" 2>/dev/null)" || return 1
  curl -fsS --noproxy '*' --max-time 1 -H "X-aws-ec2-metadata-token: $token" "$base/meta-data/$1" 2>/dev/null
}

# When this script itself runs on an EC2 server: its own instance ID and region (otherwise empty)
SELF_INSTANCE_ID=""
IS_WSL="false"
if [[ "$(uname -s)" == "Linux" ]]; then
  if [[ -n "${WSL_DISTRO_NAME:-}" ]]; then
    IS_WSL="true"
  elif command -v curl >/dev/null 2>&1; then
    SELF_INSTANCE_ID="$(ec2_metadata instance-id || true)"
    if [[ -n "$SELF_INSTANCE_ID" && -z "${AWS_REGION:-}${AWS_DEFAULT_REGION:-}" ]]; then
      AWS_REGION="$(ec2_metadata placement/region || true)"
      if [[ -n "$AWS_REGION" ]]; then export AWS_REGION; else unset AWS_REGION; fi
    fi
  fi
  # No screen (SSH session): sign in to Microsoft 365 with a code typed on another device
  if [[ "$IS_WSL" == "false" && -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    M365_DEVICE_LOGIN="${M365_DEVICE_LOGIN:-true}"
  fi
fi

aws_identity() { aws sts get-caller-identity --query Arn --output text 2>&1; }

# Sign in to AWS. Reuses a valid session; otherwise starts the login that fits the profile.
check_aws_login() {
  if ! command -v aws >/dev/null 2>&1; then
    echo "[AWS ERROR] AWS CLI is not installed or not in PATH. Install AWS CLI v2 (STEPS.md 1.1)." >&2
    return 1
  fi

  local out
  if out="$(aws_identity)"; then
    echo "AWS: signed in as $(trim "$out")"
    return 0
  fi

  # Only a credential problem can be fixed by logging in (not a network or permission error)
  case "$out" in
    *[Cc]redentials*|*[Ee]xpired*|*InvalidClientTokenId*|*SignatureDoesNotMatch*|*SSO*|*sso*|*"config profile"*) ;;
    *)
      echo "[AWS ERROR] Could not verify the AWS session. This does not look like a login problem." >&2
      echo "Details: $out" >&2
      return 1
      ;;
  esac

  if [[ -n "${AWS_ACCESS_KEY_ID:-}" ]]; then
    echo "[AWS LOGIN ERROR] The AWS_ACCESS_KEY_ID environment variables are invalid or expired. Refresh or unset them, then retry." >&2
    echo "Details: $out" >&2
    return 1
  fi
  # Personal keys must not be stored on a server, so never start 'aws configure' there
  if [[ -n "$SELF_INSTANCE_ID" ]]; then
    echo "[AWS LOGIN ERROR] This EC2 server has no working AWS credentials. Attach or fix its IAM role (STEPS.md, 'Run on the course server')." >&2
    echo "Details: $out" >&2
    return 1
  fi
  if [[ ! -t 0 ]]; then
    echo "[AWS LOGIN ERROR] Not signed in, and there is no terminal to sign in from. Run 'aws sso login' or 'aws configure' first." >&2
    echo "Details: $out" >&2
    return 1
  fi

  echo "AWS: not signed in, or the session expired. Starting login ..."
  if aws configure get sso_session >/dev/null 2>&1 || aws configure get sso_start_url >/dev/null 2>&1; then
    if ! aws sso login; then
      echo "[AWS LOGIN ERROR] AWS SSO login failed or was cancelled." >&2
      return 1
    fi
  elif ! aws configure; then
    echo "[AWS LOGIN ERROR] 'aws configure' failed or was cancelled." >&2
    return 1
  fi

  if ! out="$(aws_identity)"; then
    echo "[AWS LOGIN ERROR] Still not signed in. Check AWS_PROFILE and your credentials." >&2
    echo "Details: $out" >&2
    return 1
  fi
  echo "AWS: signed in as $(trim "$out")"
}

is_ipv4() {
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ "$1" =~ ^$octet\.$octet\.$octet\.$octet$ ]]
}

require_instance_id() {
  if ! [[ "$1" =~ ^i-([0-9a-f]{8}|[0-9a-f]{17})$ ]]; then
    echo "[AWS ERROR] '$1' is not a valid EC2 instance ID (e.g. i-0123456789abcdef0)." >&2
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

  # WSL passes only the variables named in WSLENV to Windows programs
  local name wsl_env="${WSLENV:-}"
  for name in ${!PHISH_*}; do wsl_env="${wsl_env:+$wsl_env:}$name"; done

  WSLENV="$wsl_env" "$ps_bin" "${ps_args[@]}" -File "$ps_path" || rc=$?
  rm -f "$tmp_ps"
  return "$rc"
}
