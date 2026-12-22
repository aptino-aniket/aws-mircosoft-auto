# aws-mircosoft-auto

PowerShell automation scripts to start an AWS EC2 instance, fetch its current public IP, and configure (or undo) the Microsoft 365 settings required for internal phishing simulation email delivery.

## Files

| Script | Purpose |
| --- | --- |
| `run-menu.bat` | One-click Windows launcher for `menu.ps1` (double-click in File Explorer) |
| `menu.ps1` | Single interactive entry point (`1`, `2`, `3`, `0`) |
| `start-and-whitelist.ps1` | Starts the EC2 instance, waits until running, fetches its public IP, and runs `configure-m365.ps1` |
| `configure-m365.ps1` | Creates or updates the Exchange Inbound Connector, Defender Phishing Simulation override, Advanced Delivery simulation URL, and `SCL -1` Transport Rule |
| `remove-m365.ps1` | Cleanly removes all M365 rules/policies created by `configure-m365.ps1` |

## Prerequisites

1. **PowerShell** (`powershell.exe` on Windows or `pwsh` on macOS/Linux)
2. **AWS CLI v2** installed and configured with credentials that can start and describe EC2 instances (`ec2:StartInstances`, `ec2:DescribeInstances`):
   ```powershell
   aws configure
   ```
3. **Exchange Online PowerShell module** (one-time install, no admin rights required):
   ```powershell
   Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force
   ```
4. **Microsoft 365 Permissions**
   - **Exchange Administrator** (or Global Admin) — for the Inbound Connector and `SCL -1` Transport Rule
   - **Security Administrator** (or Global Admin) — for Defender Advanced Delivery & Tenant Allow/Block List URLs

## Quick Start (1-Click)

1. Clone or download the repo:
   ```powershell
   git clone https://github.com/aptino-aniket/aws-mircosoft-auto.git
   ```
2. Double-click **`run-menu.bat`** *(or run `.\menu.ps1` in PowerShell)*.

You will see:

```text
=== Phishing Simulation Setup Menu ===
  1. Start AWS EC2, fetch public IP & configure M365
  2. Configure M365 only (using an existing public IP)
  3. Undo all M365 changes
  0. Exit
```

## Steps / What Each Option Does

### Option `1` — Start AWS EC2, fetch public IP & configure M365
Prompts for:
- **AWS EC2 Instance ID** (e.g. `i-0123456789abcdef0`)
- **AWS Region** (optional; uses your default CLI region if left blank)
- **Simulation sender domains** (comma-separated; defaults to `aptino.com`)

Then it automatically:
1. Starts the EC2 instance and waits until it reaches `running`.
2. Polls AWS for the assigned **public IP**.
3. Passes that public IP to `configure-m365.ps1` to apply all M365 rules.

### Option `2` — Configure M365 only
Prompts for an existing **Public IP** and **simulation sender domains**, then idempotently creates or updates:
1. **Exchange Inbound Connector** — `Aptino Phishing Simulation Engine` (`Partner` → Office 365, IP-trusted, TLS required)
2. **Defender Phishing Simulation Override** — `PhishSimOverridePolicy` / `PhishSimOverrideRule` (`-SenderIpRanges` + `-Domains`)
3. **Advanced Delivery Simulation URL** — `<PUBLIC_IP>/*` (Tenant Allow/Block List, `AdvancedDelivery`, no expiration)
4. **Exchange Mail Flow Transport Rule** — `Aptino Phishing Sim - SCL -1` (priority `0`, bypasses spam filtering)

Prints a verification summary before disconnecting.

### Option `3` — Undo M365 changes (scoped)
Asks for confirmation (`y`), then safely removes **only the entries managed by this tool** (using local `.m365-state.json`, or a Public IP you provide):
1. Mail Flow Transport Rule (`Aptino Phishing Sim - SCL -1`)
2. Advanced Delivery Simulation URL — removes **only** this tool's tracked URL (preserves any unrelated URLs)
3. Defender Phishing Simulation Override — removes **only** this tool's tracked IP (preserves other IPs/domains; only deletes the rule/policy if no other IPs remain)
4. Exchange Inbound Connector (`Aptino Phishing Simulation Engine`)

Safe to re-run — anything already deleted is skipped.

## Direct Script Usage

You can also run any script directly without the menu:

```powershell
# Start EC2 + fetch IP + configure M365
.\start-and-whitelist.ps1 -InstanceId "i-0123456789abcdef0" -Domains "aptino.com" -Region "ap-south-1"

# Configure M365 only
.\configure-m365.ps1 -PublicIp "13.235.45.10" -Domains "aptino.com" -SimUrl "13.235.45.10/*"

# Undo M365 changes (reads .m365-state.json automatically, or pass -PublicIp / -SimUrl explicitly)
.\remove-m365.ps1
.\remove-m365.ps1 -PublicIp "13.235.45.10" -SimUrl "13.235.45.10/*"
```

## Notes

- **Dynamic Public IP:** On EC2, a **reboot** keeps the same public IP, while a **stop + start** assigns a new one. Re-run option `1` (or `2`) whenever the IP changes; all commands are idempotent and update existing rules.
- **Partner Connector & TLS:** `configure-m365.ps1` configures a `Partner` inbound connector (`-SenderDomains "*"`) with `-RequireTls $true`. Ensure your Postfix relay uses TLS (`smtp_tls_security_level = encrypt`).
- **Propagation:** After applying Defender Advanced Delivery changes, wait **15–60 minutes** before running a pilot test.
- **Scoped State (`.m365-state.json`):** `configure-m365.ps1` records the managed IP and simulation URL in `.m365-state.json` (gitignored). On IP rotation or undo, only this tool's IP/URL are updated or removed — unrelated Advanced Delivery URLs and Defender override entries created elsewhere in the tenant are never touched.
- **Execution Policy:** If PowerShell blocks script execution, run:
  ```powershell
  Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
  ```
