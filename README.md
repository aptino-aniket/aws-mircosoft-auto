# aws-mircosoft-auto

Simple PowerShell scripts to start an AWS EC2 instance, fetch its public IP, and configure (or undo) Microsoft 365 for internal phishing simulations.

## Files

| File | Purpose |
| --- | --- |
| `run-menu.bat` | One-click Windows launcher for `menu.ps1` (double-click in File Explorer) |
| `menu.ps1` | Interactive PowerShell menu (`1`, `2`, `3`, `4`, `0`) with error handling |
| `menu.sh` | Cross-platform Bash menu (Linux, macOS, WSL, Git Bash) |
| `start-and-whitelist.sh` / `.ps1` | Steps 1–3: starts EC2, fetches public IP, calls `configure-m365` |
| `configure-m365.sh` / `.ps1` | Steps 4–7: Inbound Connector, Defender, Advanced Delivery URL, `SCL = -1` |
| `remove-m365.sh` / `.ps1` | Removes all M365 rules/policies created by `configure-m365` |
| `stop-ec2.sh` / `.ps1` | Stops the EC2 instance after M365 rules are removed |
| `audit.sh` / `.ps1` | Immutable S3 Object Lock (`COMPLIANCE`) + local JSONL audit logging + login/prereq checks |
| `STEPS.md` | Full step-by-step setup & usage guide |
| `commad.md` | Command-by-command reference for all 3 scripts |

## Quick Start (1-Click)

1. Clone or download the repo:
   ```powershell
   git clone https://github.com/aptino-aniket/aws-mircosoft-auto.git
   ```
2. Run the menu:
   - **Windows (Git Bash / WSL) / Linux / macOS (recommended):**
     ```bash
     chmod +x *.sh
     ./menu.sh
     ```
     *(On headless Linux/SSH, set `export M365_DEVICE_LOGIN=true` for device-code login. Exchange Online / Defender still uses `pwsh` on Linux/macOS or `powershell.exe` on Windows with `ExchangeOnlineManagement` installed.)*
   - **Windows (1-click):** Double-click **`run-menu.bat`** *(or run `.\menu.ps1` in PowerShell)*.

```text
=== Phishing Simulation Setup Menu ===
  1. Start AWS EC2, fetch public IP & configure M365
  2. Configure M365 only (using an existing public IP)
  3. Undo all M365 changes
  4. Stop AWS EC2 (run 3 first)
  0. Exit
```

See [STEPS.md](STEPS.md) for prerequisites and full instructions, and [commad.md](commad.md) for what each command does.
