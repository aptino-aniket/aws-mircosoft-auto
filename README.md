# aws-mircosoft-auto

Simple PowerShell scripts to start an AWS EC2 instance, fetch its public IP, and configure (or undo) Microsoft 365 for internal phishing simulations.

## Files

| File | Purpose |
| --- | --- |
| `run-menu.bat` | One-click Windows launcher for `menu.ps1` (double-click in File Explorer) |
| `menu.ps1` | Interactive PowerShell menu (`1`, `2`, `3`, `4`, `0`) with error handling |
| `menu.sh` | Cross-platform Bash menu (Linux, macOS, WSL, Git Bash) |
| `start-and-whitelist.ps1` / `.sh` | Starts EC2 by Instance ID, fetches its public IP, and runs `configure-m365.ps1` |
| `configure-m365.ps1` | Configures Exchange Inbound Connector, Defender Phishing Simulation override, Advanced Delivery simulation URL, and `SCL -1` Transport Rule |
| `remove-m365.ps1` | Removes all M365 rules/policies created by `configure-m365.ps1` |
| `stop-ec2.ps1` / `.sh` | Stops the EC2 instance after M365 rules are removed |
| `audit.ps1` / `.sh` | Immutable S3 Object Lock (`COMPLIANCE`) + local JSONL audit logging helper |
| `STEPS.md` | Full step-by-step setup & usage guide |
| `commad.md` | Command-by-command reference for all 3 scripts |

## Quick Start (1-Click)

1. Clone or download the repo:
   ```powershell
   git clone https://github.com/aptino-aniket/aws-mircosoft-auto.git
   ```
2. Run the menu:
   - **Windows (1-click):** Double-click **`run-menu.bat`** *(or run `.\menu.ps1` in PowerShell)*.
   - **Linux / macOS / WSL / Git Bash:**
     ```bash
     chmod +x *.sh
     ./menu.sh
     ```
     *(M365 steps require PowerShell 7 `pwsh` on Linux/macOS, or `powershell.exe` on Windows, with `ExchangeOnlineManagement` installed.)*

```text
=== Phishing Simulation Setup Menu ===
  1. Start AWS EC2, fetch public IP & configure M365
  2. Configure M365 only (using an existing public IP)
  3. Undo all M365 changes
  4. Stop AWS EC2 (run 3 first)
  0. Exit
```

See [STEPS.md](STEPS.md) for prerequisites and full instructions, and [commad.md](commad.md) for what each command does.
