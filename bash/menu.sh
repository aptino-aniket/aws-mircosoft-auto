#!/usr/bin/env bash
set -uo pipefail

# Cross-platform interactive menu for AWS + M365 phishing simulation setup.
# Works on Windows (Git Bash / WSL), Linux, and macOS.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=audit.sh
source "$SCRIPT_DIR/audit.sh"

while true; do
  echo ""
  echo "=== Phishing Simulation Setup Menu (Bash) ==="
  echo "  1. Start AWS EC2, fetch public IP & configure M365 (Steps 1-7)"
  echo "  2. Configure M365 only (using an existing public IP, Steps 4-7)"
  echo "  3. Undo all M365 changes"
  echo "  4. Stop AWS EC2 (run 3 first)"
  echo "  0. Exit"
  echo ""

  read -r -p "Enter your choice (0-4): " choice
  choice="$(trim "$choice")"

  rc=0
  case "$choice" in
    1)
      if [[ -n "$SELF_INSTANCE_ID" ]]; then
        read -r -p "AWS EC2 Instance ID (Enter for this server, $SELF_INSTANCE_ID): " instance_id
      else
        read -r -p "AWS EC2 Instance ID (e.g. i-0123456789abcdef0): " instance_id
      fi
      instance_id="$(trim "$instance_id")"
      instance_id="${instance_id:-$SELF_INSTANCE_ID}"
      if [[ -z "$instance_id" ]]; then
        echo "Instance ID is required."
        continue
      fi
      read -r -p "AWS Region (optional, press Enter for default): " region
      region="$(trim "$region")"
      read -r -p "Simulation sender domains (comma-separated, Enter for aptino.com): " domains
      domains="$(trim "$domains")"
      domains="${domains:-aptino.com}"
      read -r -p "Simulation URL (optional, press Enter for <PUBLIC_IP>/*): " sim_url
      sim_url="$(trim "$sim_url")"

      bash "$SCRIPT_DIR/start-and-whitelist.sh" "$instance_id" "$domains" "$region" "$sim_url" || rc=$?
      ;;

    2)
      read -r -p "Public IP to whitelist in M365: " public_ip
      public_ip="$(trim "$public_ip")"
      if [[ -z "$public_ip" ]]; then
        echo "Public IP is required."
        continue
      fi
      read -r -p "Simulation sender domains (comma-separated, Enter for aptino.com): " domains
      domains="$(trim "$domains")"
      domains="${domains:-aptino.com}"
      read -r -p "Simulation URL (optional, press Enter for ${public_ip}/*): " sim_url
      sim_url="$(trim "$sim_url")"

      bash "$SCRIPT_DIR/configure-m365.sh" "$public_ip" "$domains" "$sim_url" || rc=$?
      ;;

    3)
      read -r -p "This will remove all phishing simulation M365 rules. Continue? (y/N): " confirm
      confirm="$(trim "$confirm" | tr '[:upper:]' '[:lower:]')"
      if [[ "$confirm" != "y" && "$confirm" != "yes" ]]; then
        echo "Cancelled."
        continue
      fi
      bash "$SCRIPT_DIR/remove-m365.sh" || rc=$?
      ;;

    4)
      read -r -p "AWS EC2 Instance ID to stop: " instance_id
      instance_id="$(trim "$instance_id")"
      if [[ -z "$instance_id" ]]; then
        echo "Instance ID is required."
        continue
      fi
      read -r -p "AWS Region (optional, press Enter for default): " region
      region="$(trim "$region")"
      read -r -p "Have you run option 3, and do you want to stop ${instance_id}? (y/N): " confirm
      confirm="$(trim "$confirm" | tr '[:upper:]' '[:lower:]')"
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
