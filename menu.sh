#!/usr/bin/env bash
set -uo pipefail

# Cross-platform interactive menu for AWS + M365 phishing simulation setup.
# Works on Linux, macOS, WSL, and Git Bash (Windows).
# Note: M365 steps still require PowerShell (pwsh on Linux/macOS, or powershell.exe on Windows)
# because Exchange Online / Defender Advanced Delivery have no bash/az/REST API.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

run_m365_script() {
  local script_name="$1"
  shift
  local ps_bin ps_path
  if ! ps_bin="$(find_powershell)"; then
    echo "[M365 ERROR] PowerShell (pwsh or powershell.exe) is not installed." >&2
    echo "Install PowerShell 7 (pwsh): https://learn.microsoft.com/powershell/scripting/install/installing-powershell" >&2
    return 1
  fi

  ps_path="$(to_ps_path "$SCRIPT_DIR/$script_name" "$ps_bin")"
  local ps_args=(-NoProfile)
  if [[ "$ps_bin" != "pwsh" ]]; then
    ps_args+=(-ExecutionPolicy Bypass)
  fi

  "$ps_bin" "${ps_args[@]}" -File "$ps_path" "$@"
}

while true; do
  echo ""
  echo "=== Phishing Simulation Setup Menu (Bash) ==="
  echo "  1. Start AWS EC2, fetch public IP & configure M365"
  echo "  2. Configure M365 only (using an existing public IP)"
  echo "  3. Undo all M365 changes"
  echo "  4. Stop AWS EC2 (run 3 first)"
  echo "  0. Exit"
  echo ""

  read -r -p "Enter your choice (0-4): " choice
  choice="$(printf '%s' "$choice" | tr -d '\r' | xargs)"

  rc=0
  case "$choice" in
    1)
      read -r -p "AWS EC2 Instance ID (e.g. i-0123456789abcdef0): " instance_id
      instance_id="$(printf '%s' "$instance_id" | tr -d '\r' | xargs)"
      if [[ -z "$instance_id" ]]; then
        echo "Instance ID is required."
        continue
      fi
      read -r -p "AWS Region (optional, press Enter for default): " region
      region="$(printf '%s' "$region" | tr -d '\r' | xargs)"
      read -r -p "Simulation sender domains (comma-separated, Enter for aptino.com): " domains
      domains="$(printf '%s' "$domains" | tr -d '\r' | xargs)"
      domains="${domains:-aptino.com}"

      bash "$SCRIPT_DIR/start-and-whitelist.sh" "$instance_id" "$domains" "$region" || rc=$?
      ;;

    2)
      read -r -p "Public IP to whitelist in M365: " public_ip
      public_ip="$(printf '%s' "$public_ip" | tr -d '\r' | xargs)"
      if [[ -z "$public_ip" ]]; then
        echo "Public IP is required."
        continue
      fi
      read -r -p "Simulation sender domains (comma-separated, Enter for aptino.com): " domains
      domains="$(printf '%s' "$domains" | tr -d '\r' | xargs)"
      domains="${domains:-aptino.com}"

      run_m365_script "configure-m365.ps1" -PublicIp "$public_ip" -Domains "$domains" -SimUrl "${public_ip}/*" || rc=$?
      ;;

    3)
      read -r -p "This will remove all phishing simulation M365 rules. Continue? (y/N): " confirm
      confirm="$(printf '%s' "$confirm" | tr -d '\r' | tr '[:upper:]' '[:lower:]' | xargs)"
      if [[ "$confirm" != "y" && "$confirm" != "yes" ]]; then
        echo "Cancelled."
        continue
      fi
      run_m365_script "remove-m365.ps1" || rc=$?
      ;;

    4)
      read -r -p "AWS EC2 Instance ID to stop: " instance_id
      instance_id="$(printf '%s' "$instance_id" | tr -d '\r' | xargs)"
      if [[ -z "$instance_id" ]]; then
        echo "Instance ID is required."
        continue
      fi
      read -r -p "AWS Region (optional, press Enter for default): " region
      region="$(printf '%s' "$region" | tr -d '\r' | xargs)"
      read -r -p "Have you run option 3, and do you want to stop ${instance_id}? (y/N): " confirm
      confirm="$(printf '%s' "$confirm" | tr -d '\r' | tr '[:upper:]' '[:lower:]' | xargs)"
      if [[ "$confirm" != "y" && "$confirm" != "yes" ]]; then
        echo "Cancelled."
        continue
      fi
      bash "$SCRIPT_DIR/stop-ec2.sh" "$instance_id" "$region" || rc=$?
      ;;

    0)
      echo "Exiting."
      exit 0
      ;;

    *)
      echo "Invalid choice. Please enter 0, 1, 2, 3, or 4."
      ;;
  esac

  if [[ $rc -ne 0 ]]; then
    echo ""
    echo "Action failed (exit code $rc). See error above, fix the issue (STEPS.md), and try again."
  fi
done
