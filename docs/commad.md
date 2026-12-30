# Script Command Reference

Here is a command-by-command breakdown of the 3 core scripts:

---

### 1. `start-and-whitelist.ps1` — AWS EC2 Startup & IP Fetch

Takes `-InstanceId`, optional `-Domains`, and optional `-Region`.

| Command | What it does |
| :--- | :--- |
| `aws ec2 start-instances --instance-ids $InstanceId` | Starts your AWS EC2 instance. |
| `aws ec2 wait instance-running --instance-ids $InstanceId` | Waits until AWS confirms the VM state is `running`. |
| `aws ec2 describe-instances ... --query "Reservations[0].Instances[0].PublicIpAddress" --output text` | Fetches the current public IPv4 address assigned to that instance. |
| `& $m365Script -PublicIp $publicIp -Domains $Domains -SimUrl "$publicIp/*"` | Passes the fetched public IP, domains, and simulation URL into `configure-m365.ps1`. |

---

### 2. `configure-m365.ps1` — Microsoft 365 & Defender Whitelisting

Takes `-PublicIp`, `-Domains`, and `-SimUrl` (defaults to `<PublicIp>/*`).

| Command | What it does |
| :--- | :--- |
| `Import-Module ExchangeOnlineManagement` / `Connect-ExchangeOnline` | Loads Exchange Online PowerShell and opens the M365 admin login prompt. |
| `New-InboundConnector` / `Set-InboundConnector` | Creates or updates a `Partner` → Office 365 Inbound Connector (`Aptino Phishing Simulation Engine`) trusting `$PublicIp`, accepting all sender domains (`*`), and requiring TLS (`-RequireTls $true`). |
| `New-PhishSimOverridePolicy` | Creates the `PhishSimOverridePolicy` container if it does not exist. |
| `New-ExoPhishSimOverrideRule` / `Set-ExoPhishSimOverrideRule` | Whitelists `$PublicIp` and `$Domains` in Defender Phishing Simulation Advanced Delivery. |
| `New-TenantAllowBlockListItems` (`-ListType Url -ListSubType AdvancedDelivery -NoExpiration`) | Allows `$SimUrl` in Advanced Delivery → Simulation URLs (replaces old simulation URLs). |
| `New-TransportRule` / `Set-TransportRule` (`-SenderIpRanges $PublicIp -SetSCL -1 -Priority 0`) | Creates or updates the Mail Flow rule (`Aptino Phishing Sim - SCL -1`) to bypass spam filtering for `$PublicIp`. |
| `Disconnect-ExchangeOnline -Confirm:$false` | Closes the Exchange Online session cleanly. |

---

### 3. `remove-m365.ps1` — Undo All M365 Changes

Removes all 4 M365 settings in reverse order:

| Command | What it does |
| :--- | :--- |
| `Remove-TransportRule` | Deletes `Aptino Phishing Sim - SCL -1`. |
| `Remove-TenantAllowBlockListItems` | Deletes Advanced Delivery Simulation URLs. |
| `Remove-ExoPhishSimOverrideRule` / `Remove-PhishSimOverridePolicy` | Deletes the Defender Phishing Simulation override rule and policy. |
| `Remove-InboundConnector` | Deletes `Aptino Phishing Simulation Engine`. |
| `Disconnect-ExchangeOnline -Confirm:$false` | Closes the Exchange Online session cleanly. |

*(And `menu.ps1` + `run-menu.bat` are the one-click interactive wrapper that prompts for inputs and calls the 3 scripts above.)*
