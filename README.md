# aws-mircosoft-auto

Cross-platform scripts to start an AWS EC2 instance, fetch its public IP, and configure (or undo) Microsoft 365 for internal phishing simulations.

## Folder Structure

```text
.
├── bash/                        # Windows (Git Bash / WSL), Linux, macOS & EC2
│   ├── menu.sh                  # Interactive menu (1-4, 0)
│   ├── start-and-whitelist.sh   # Steps 1-3: start EC2, fetch IP, configure M365
│   ├── configure-m365.sh        # Steps 4-7: Connector, Defender, Adv Delivery, SCL = -1
│   ├── remove-m365.sh           # Undo all M365 settings
│   ├── stop-ec2.sh              # Stop EC2 after M365 settings are removed
│   ├── run-phish-cycle.sh       # End-to-end cycle: whitelist -> wait -> send -> drain -> revert
│   └── audit.sh                 # S3 Object Lock audit log + login/prereq helpers
├── powershell/                  # Windows PowerShell / PowerShell 7
│   ├── run-menu.bat             # One-click Windows launcher for menu.ps1
│   ├── menu.ps1                 # Interactive menu (1-4, 0)
│   ├── start-and-whitelist.ps1  # Start EC2, fetch IP, configure M365
│   ├── configure-m365.ps1       # Configure M365 rules
│   ├── remove-m365.ps1          # Undo all M365 settings
│   ├── stop-ec2.ps1             # Stop EC2
│   └── audit.ps1                # S3 Object Lock audit log helper
├── docs/
│   ├── STEPS.md                 # Full step-by-step setup & usage guide
│   └── commad.md                # Command-by-command reference
└── README.md
```

## Quick Start

1. Clone the repo:
   ```bash
   git clone https://github.com/aptino-aniket/aws-mircosoft-auto.git
   cd aws-mircosoft-auto
   ```
2. Run the menu:
   - **Windows (Git Bash / WSL) / Linux / macOS:**
     ```bash
     ./bash/menu.sh
     ```
     *(On headless Linux/SSH, set `export M365_DEVICE_LOGIN=true` for device-code login. For unattended EC2 runs, set `M365_APP_ID`, `M365_ORG`, and `M365_CERT_PATH`.)*
   - **Windows (1-click):** Double-click **`powershell\run-menu.bat`** *(or run `.\powershell\menu.ps1` in PowerShell)*.

```text
=== Phishing Simulation Setup Menu ===
  1. Start AWS EC2, fetch public IP & configure M365
  2. Configure M365 only (using an existing public IP)
  3. Undo all M365 changes
  4. Stop AWS EC2 (run 3 first)
  0. Exit
```

### End-to-End Automated Cycle (on the GoPhish EC2)
```bash
./bash/run-phish-cycle.sh --admin-email you@aptino.com --dry-run
./bash/run-phish-cycle.sh --admin-email you@aptino.com
```

See [docs/STEPS.md](docs/STEPS.md) for prerequisites and full instructions, and [docs/commad.md](docs/commad.md) for what each command does.
