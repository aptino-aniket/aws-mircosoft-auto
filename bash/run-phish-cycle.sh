#!/usr/bin/env bash
set -euo pipefail

# One-command EC2 phishing-simulation cycle for a VM whose public IP changes between runs:
#   1. Auto-detect this server's current public IP (IMDSv2, with fallback)
#   2. Pre-flight: check M365 prereqs, audit database, app API login, and /api/admin/phishing/check
#   3. Whitelist in M365 via configure-m365.sh (Connector, Defender, Adv Delivery URL, SCL = -1)
#   4. Wait for Defender propagation (default 3600s = 60 min; M365 needs 15-60 min)
#   5. Trigger the real app send: POST /api/admin/phishing/send (blank emails = canary only)
#   6. Poll GET /api/admin/phishing until sending == false, drain Postfix queue, sync, settle
#   7. ALWAYS revert M365 settings via remove-m365.sh in an EXIT trap (even on failure, timeout, or Ctrl+C)
#   8. Optional --auto-stop: arms 85m script revert watchdog + 90m OS dead-man's switch, stops EC2 after revert
#
# Usage:
#   ./run-phish-cycle.sh [options]
#
# Options:
#   --api-url URL                  App API base URL (default: https://learning.aptino.com)
#   --admin-email EMAIL            Admin email for POST /api/auth/login (or env ADMIN_EMAIL)
#   --emails LIST                  Comma-separated @aptino.com recipients (blank = canary only)
#   --no-canary                    Exclude canary when --emails is given
#   --domain DOMAIN                P1 envelope domain for Defender (default: learning.aptino.com)
#   --sim-url URL                  Simulation URL for Advanced Delivery (default: https://learning.aptino.com/sim/*)
#   --propagate-seconds SEC        Wait after whitelisting before sending (default: 3600 = 60 min)
#   --settle-seconds SEC           Wait after queue drains before reverting M365 (default: 300 = 5 min)
#   --send-timeout SEC             Max wait for app send round & mailq drain (default: 1800 = 30 min)
#   --max-runtime-seconds SEC      Script revert watchdog (default: 5100 = 85 min; 0 to disable)
#   --hard-shutdown-minutes MIN    OS fallback shutdown timer with --auto-stop (default: 90 = 1 hr 30 min)
#   --auto-stop                    Schedule OS fallback shutdown (+90m) and stop this EC2 after revert succeeds
#   --public-ip IP                 Override auto-detected public IP
#   --dry-run                      Run pre-flight checks & print plan without modifying M365 or sending
#
# Environment:
#   ADMIN_PASSWORD            Admin password (prompted silently if unset; never pass as a CLI flag)
#   PHISH_AUDIT_DATABASE_URL  PostgreSQL audit database, or DATABASE_URL (STEPS.md 1.4)
#   M365_APP_ID / M365_ORG / M365_CERT_PATH [/ M365_CERT_PASSWORD]
#                             Unattended Entra ID certificate auth (recommended on EC2)
#   M365_DEVICE_LOGIN=true    Device-code login for interactive headless SSH runs

API_URL="${API_URL:-https://learning.aptino.com}"
ADMIN_EMAIL="${ADMIN_EMAIL:-}"
EMAILS_RAW=""
INCLUDE_CANARY="true"
SIM_DOMAIN="${PHISH_DOMAINS:-learning.aptino.com}"
SIM_URL="${PHISH_SIM_URL:-https://learning.aptino.com/sim/*}"
PROPAGATE_SECONDS="${PROPAGATE_SECONDS:-3600}"
SETTLE_SECONDS="${SETTLE_SECONDS:-300}"
SEND_TIMEOUT="${SEND_TIMEOUT:-1800}"
MAX_RUNTIME_SECONDS="${MAX_RUNTIME_SECONDS:-5100}"
HARD_SHUTDOWN_MINUTES="${HARD_SHUTDOWN_MINUTES:-90}"
AUTO_STOP="false"
PUBLIC_IP="${PUBLIC_IP:-}"
DRY_RUN="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api-url) API_URL="${2%/}"; shift 2 ;;
    --admin-email) ADMIN_EMAIL="$2"; shift 2 ;;
    --emails) EMAILS_RAW="$2"; shift 2 ;;
    --no-canary) INCLUDE_CANARY="false"; shift ;;
    --domain) SIM_DOMAIN="$2"; shift 2 ;;
    --sim-url) SIM_URL="$2"; shift 2 ;;
    --propagate-seconds) PROPAGATE_SECONDS="$2"; shift 2 ;;
    --settle-seconds) SETTLE_SECONDS="$2"; shift 2 ;;
    --send-timeout) SEND_TIMEOUT="$2"; shift 2 ;;
    --max-runtime-seconds) MAX_RUNTIME_SECONDS="$2"; shift 2 ;;
    --hard-shutdown-minutes) HARD_SHUTDOWN_MINUTES="$2"; shift 2 ;;
    --auto-stop) AUTO_STOP="true"; shift ;;
    --public-ip) PUBLIC_IP="$2"; shift 2 ;;
    --dry-run) DRY_RUN="true"; shift ;;
    -h|--help)
      sed -n '3,38p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

# Default connector name matching TASK_02_M365_TRUST.md unless overridden
export PHISH_CONNECTOR_NAME="${PHISH_CONNECTOR_NAME:-GoPhish Phishing Simulation Relay}"

# Temp files, timers & revert state
COOKIE_JAR="$(mktemp)"
chmod 600 "$COOKIE_JAR"
WHITELISTED="false"
CLEANED_UP="false"
REVERT_OK="true"
SHUTDOWN_ARMED="false"
WATCHDOG_PID=""
MAIN_PID="$$"

revert_m365() {
  if [[ "$WHITELISTED" == "true" && "$CLEANED_UP" != "true" ]]; then
    CLEANED_UP="true"
    REVERT_OK="false"
    echo ""
    echo "[CLEANUP] Reverting all M365 whitelisting settings (always runs on exit)..."
    write_audit_log "Cycle cleanup (revert M365)" "STARTED" "IP $PUBLIC_IP" || true
    if bash "$SCRIPT_DIR/remove-m365.sh"; then
      REVERT_OK="true"
      write_audit_log "Cycle cleanup (revert M365)" "SUCCESS" "IP $PUBLIC_IP" || true
      echo "[CLEANUP] M365 reverted cleanly."
    else
      write_audit_log "Cycle cleanup (revert M365)" "FAILED" "IP $PUBLIC_IP" || true
      echo "[CLEANUP ERROR] remove-m365.sh failed! Remove connector/Defender/SCL for IP $PUBLIC_IP manually." >&2
    fi
  fi
}

on_exit() {
  local rc=$?
  # Disable INT/TERM traps during cleanup so the revert isn't interrupted
  trap '' INT TERM
  if [[ -n "$WATCHDOG_PID" ]]; then
    kill "$WATCHDOG_PID" 2>/dev/null || true
    wait "$WATCHDOG_PID" 2>/dev/null || true
  fi
  revert_m365
  rm -f "$COOKIE_JAR"

  if [[ "$AUTO_STOP" == "true" && "$DRY_RUN" != "true" ]]; then
    if [[ "$REVERT_OK" == "true" ]]; then
      if [[ "$SHUTDOWN_ARMED" == "true" ]]; then
        sudo -n shutdown -c 2>/dev/null || true
      fi
      echo "[AUTO-STOP] M365 cleanup confirmed. Stopping this EC2 instance now..."
      write_audit_log "Auto-stop EC2" "SUCCESS" "Stopping after cycle exit (rc=$rc)" || true
      sudo -n shutdown -h now "GoPhish cycle complete; M365 reverted." || \
        echo "[AUTO-STOP WARNING] Could not run 'sudo -n shutdown -h now'. Stop the EC2 manually or wait for fallback timer." >&2
    else
      echo "[AUTO-STOP WARNING] M365 revert failed — NOT stopping immediately so you can inspect. OS fallback timer (+${HARD_SHUTDOWN_MINUTES}m) remains active if armed." >&2
    fi
  elif [[ "$SHUTDOWN_ARMED" == "true" ]]; then
    sudo -n shutdown -c 2>/dev/null || true
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'echo "[SIGNAL] Interrupted (SIGINT) — running guaranteed M365 revert..." >&2; exit 130' INT
trap 'echo "[SIGNAL] Watchdog/SIGTERM received — running guaranteed M365 revert..." >&2; exit 143' TERM

# Require curl and python3 (used for safe JSON encoding/parsing without jq dependency)
for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[ERROR] Required command '$cmd' is not installed." >&2
    exit 1
  fi
done

# Auto-detect EC2 public IP via IMDSv2 (with public-IP fallback)
detect_public_ip() {
  local token ip
  if token="$(curl -fsS --max-time 3 -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null)"; then
    if ip="$(curl -fsS --max-time 3 -H "X-aws-ec2-metadata-token: $token" \
      "http://169.254.169.254/latest/meta-data/public-ipv4" 2>/dev/null)"; then
      ip="$(trim "$ip")"
      if [[ -n "$ip" ]]; then
        printf '%s' "$ip"
        return 0
      fi
    fi
  fi
  if ip="$(curl -4 -fsS --max-time 5 "https://checkip.amazonaws.com" 2>/dev/null)"; then
    ip="$(trim "$ip")"
    if [[ -n "$ip" ]]; then
      printf '%s' "$ip"
      return 0
    fi
  fi
  return 1
}

if [[ -z "$PUBLIC_IP" ]]; then
  echo "[1/7] Detecting current server public IP (IMDSv2)..."
  if ! PUBLIC_IP="$(detect_public_ip)"; then
    echo "[ERROR] Could not auto-detect public IP. Pass --public-ip <IP> explicitly." >&2
    exit 1
  fi
fi
echo "      Public IP:      $PUBLIC_IP"
echo "      P1 Domain:      $SIM_DOMAIN"
echo "      Simulation URL: $SIM_URL"
echo "      API Base URL:   $API_URL"
echo "      Connector:      $PHISH_CONNECTOR_NAME"
echo "      Propagate wait: ${PROPAGATE_SECONDS}s"
echo "      Settle wait:    ${SETTLE_SECONDS}s"
echo "      Watchdog limit: ${MAX_RUNTIME_SECONDS}s ($(( MAX_RUNTIME_SECONDS / 60 ))m)"
echo "      Auto-stop EC2:  $AUTO_STOP (hard fallback: +${HARD_SHUTDOWN_MINUTES}m)"

if [[ -z "$ADMIN_EMAIL" ]]; then
  read -r -p "Admin email (@aptino.com) for $API_URL: " ADMIN_EMAIL
  ADMIN_EMAIL="$(trim "$ADMIN_EMAIL")"
fi
if [[ -z "$ADMIN_EMAIL" ]]; then
  echo "[ERROR] Admin email is required (--admin-email or ADMIN_EMAIL)." >&2
  exit 1
fi
if [[ -z "${ADMIN_PASSWORD:-}" ]]; then
  read -r -s -p "Admin password for $ADMIN_EMAIL: " ADMIN_PASSWORD
  echo ""
fi
if [[ -z "$ADMIN_PASSWORD" ]]; then
  echo "[ERROR] Admin password is required (ADMIN_PASSWORD env var or prompt)." >&2
  exit 1
fi

# Phase 0: Pre-flight checks before touching M365
echo "[2/7] Running pre-flight checks..."
if [[ "$DRY_RUN" != "true" ]]; then
  check_m365_prereqs
  audit_init
else
  echo "      (dry-run) skipping M365 module & audit database checks."
fi

# Login to the app API (sets HTTP session cookie in COOKIE_JAR)
LOGIN_BODY="$(LOGIN_EMAIL="$ADMIN_EMAIL" LOGIN_PASSWORD="$ADMIN_PASSWORD" python3 -c 'import json,os; print(json.dumps({"email": os.environ["LOGIN_EMAIL"], "password": os.environ["LOGIN_PASSWORD"], "account_type": "admin"}))')"
unset ADMIN_PASSWORD

LOGIN_RESP="$(curl -sS -c "$COOKIE_JAR" -w $'\n%{http_code}' \
  -X POST "$API_URL/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "$LOGIN_BODY")"
unset LOGIN_BODY
LOGIN_CODE="$(tail -n1 <<<"$LOGIN_RESP")"
LOGIN_JSON="$(sed '$d' <<<"$LOGIN_RESP")"
if [[ "$LOGIN_CODE" != "200" ]]; then
  echo "[API LOGIN ERROR] HTTP $LOGIN_CODE from $API_URL/api/auth/login: $LOGIN_JSON" >&2
  exit 1
fi
echo "      App admin login OK."

# Check gatekeeper/content/flags before whitelisting anything
CHECK_RESP="$(curl -sS -b "$COOKIE_JAR" -w $'\n%{http_code}' -X POST "$API_URL/api/admin/phishing/check")"
CHECK_CODE="$(tail -n1 <<<"$CHECK_RESP")"
CHECK_JSON="$(sed '$d' <<<"$CHECK_RESP")"
if [[ "$CHECK_CODE" != "200" ]]; then
  echo "[CHECK ERROR] HTTP $CHECK_CODE from /api/admin/phishing/check: $CHECK_JSON" >&2
  exit 1
fi
CHECK_OK="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("true" if d.get("ok") else "false")' "$CHECK_JSON")"
if [[ "$CHECK_OK" != "true" ]]; then
  echo "[CHECK REFUSED] /api/admin/phishing/check refused to send: $CHECK_JSON" >&2
  exit 1
fi
echo "      Gatekeeper check OK: $CHECK_JSON"

if [[ -n "$EMAILS_RAW" ]]; then
  echo "      Target emails:  $EMAILS_RAW (canary=$INCLUDE_CANARY)"
else
  echo "      Target emails:  canary mailbox only"
fi

if [[ "$DRY_RUN" == "true" ]]; then
  echo ""
  echo "[DRY-RUN] Pre-flight passed. Would:"
  echo "  1. Arm ${MAX_RUNTIME_SECONDS}s revert watchdog$([[ "$AUTO_STOP" == "true" ]] && echo " + +${HARD_SHUTDOWN_MINUTES}m OS shutdown timer")"
  echo "  2. Whitelist IP $PUBLIC_IP (domain $SIM_DOMAIN, URL $SIM_URL, SCL = -1)"
  echo "  3. Wait ${PROPAGATE_SECONDS}s for Defender propagation"
  echo "  4. POST $API_URL/api/admin/phishing/send"
  echo "  5. Poll GET $API_URL/api/admin/phishing until sending=false, wait for Postfix queue empty, sync, wait ${SETTLE_SECONDS}s"
  echo "  6. Always run remove-m365.sh on exit$([[ "$AUTO_STOP" == "true" ]] && echo " and then stop this EC2")"
  exit 0
fi

# Arm OS-level dead-man's switch (Layer 2) and script revert watchdog (Layer 1)
if [[ "$AUTO_STOP" == "true" ]] && (( HARD_SHUTDOWN_MINUTES > 0 )); then
  if sudo -n shutdown -h "+${HARD_SHUTDOWN_MINUTES}" "Fallback: GoPhish cycle exceeded ${HARD_SHUTDOWN_MINUTES} min" >/dev/null 2>&1; then
    SHUTDOWN_ARMED="true"
    echo "      Armed OS fallback shutdown in +${HARD_SHUTDOWN_MINUTES} minutes."
  else
    echo "      Warning: 'sudo -n shutdown' not available — OS hard fallback timer was NOT armed." >&2
  fi
fi

if (( MAX_RUNTIME_SECONDS > 0 )); then
  (
    sleep "$MAX_RUNTIME_SECONDS" &
    sleep_pid=$!
    trap 'kill "$sleep_pid" 2>/dev/null || true; exit 0' TERM
    wait "$sleep_pid" || exit 0
    kill -TERM "$MAIN_PID" 2>/dev/null || true
  ) &
  WATCHDOG_PID=$!
fi

# Phase 1: Whitelist in M365 (arm trap BEFORE calling so partial changes still revert)
echo "[3/7] Whitelisting IP $PUBLIC_IP in M365..."
WHITELISTED="true"
bash "$SCRIPT_DIR/configure-m365.sh" "$PUBLIC_IP" "$SIM_DOMAIN" "$SIM_URL"

# Phase 2: Wait for Defender Advanced Delivery propagation
echo "[4/7] Waiting ${PROPAGATE_SECONDS}s for Defender Advanced Delivery propagation..."
write_audit_log "Wait Defender propagation" "STARTED" "${PROPAGATE_SECONDS}s"
if (( PROPAGATE_SECONDS > 0 )); then
  sleep "$PROPAGATE_SECONDS"
fi
write_audit_log "Wait Defender propagation" "SUCCESS" "${PROPAGATE_SECONDS}s"

# Phase 3: Trigger the real app send
SEND_PAYLOAD="$(SEND_EMAILS="$EMAILS_RAW" SEND_CANARY="$INCLUDE_CANARY" python3 -c '
import json, os
raw = os.environ.get("SEND_EMAILS", "")
emails = [e.strip().lower() for e in raw.split(",") if e.strip()]
canary = os.environ.get("SEND_CANARY", "true").lower() == "true"
print(json.dumps({"emails": emails, "canary": canary}))
')"

echo "[5/7] Triggering send via POST $API_URL/api/admin/phishing/send ..."
write_audit_log "Trigger app phishing send" "STARTED" "$SEND_PAYLOAD"
SEND_RESP="$(curl -sS -b "$COOKIE_JAR" -w $'\n%{http_code}' \
  -X POST "$API_URL/api/admin/phishing/send" \
  -H "Content-Type: application/json" \
  -d "$SEND_PAYLOAD")"
SEND_CODE="$(tail -n1 <<<"$SEND_RESP")"
SEND_JSON="$(sed '$d' <<<"$SEND_RESP")"
if [[ "$SEND_CODE" != "200" ]]; then
  write_audit_log "Trigger app phishing send" "FAILED" "HTTP $SEND_CODE: $SEND_JSON" || true
  echo "[SEND ERROR] HTTP $SEND_CODE from /api/admin/phishing/send: $SEND_JSON" >&2
  exit 1
fi
write_audit_log "Trigger app phishing send" "SUCCESS" "$SEND_JSON"
echo "      Send started: $SEND_JSON"

# Phase 4: Wait for background send round to finish, then drain Postfix queue, sync, and settle
echo "[6/7] Waiting for send round to complete and Postfix queue to drain..."
DEADLINE=$(( $(date +%s) + SEND_TIMEOUT ))
sleep 3
while true; do
  STATUS_JSON="$(curl -fsS -b "$COOKIE_JAR" "$API_URL/api/admin/phishing")"
  STILL_SENDING="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("true" if d.get("sending") else "false")' "$STATUS_JSON")"
  if [[ "$STILL_SENDING" != "true" ]]; then
    echo "      App background send round completed."
    break
  fi
  if (( $(date +%s) >= DEADLINE )); then
    echo "[TIMEOUT] Send round still running after ${SEND_TIMEOUT}s; proceeding to cleanup trap." >&2
    exit 1
  fi
  sleep 10
done

if command -v postqueue >/dev/null 2>&1; then
  while true; do
    QUEUE_OUT="$(postqueue -p 2>&1 || true)"
    if grep -qi "Mail queue is empty" <<<"$QUEUE_OUT"; then
      echo "      Postfix queue is empty."
      break
    fi
    if (( $(date +%s) >= DEADLINE )); then
      echo "[TIMEOUT] Postfix queue did not drain within ${SEND_TIMEOUT}s:" >&2
      echo "$QUEUE_OUT" >&2
      exit 1
    fi
    sleep 10
  done
else
  echo "      (postqueue not found on this host — skipping local Postfix queue drain check.)"
fi

# Sync GoPhish + Postfix mail log into the dashboard before reverting
curl -fsS -b "$COOKIE_JAR" -X POST "$API_URL/api/admin/phishing/sync" >/dev/null || \
  echo "      Warning: /api/admin/phishing/sync failed (non-fatal)."

if (( SETTLE_SECONDS > 0 )); then
  echo "      Settling ${SETTLE_SECONDS}s before reverting M365..."
  sleep "$SETTLE_SECONDS"
fi

# Phase 5: Revert runs automatically via EXIT trap
echo "[7/7] Send cycle finished — handing off to guaranteed M365 revert..."
