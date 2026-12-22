# Script Command Reference

Here is a command-by-command breakdown of the 3 core scripts:

---

### 1. `start-and-whitelist.ps1` — AWS EC2 Startup & IP Fetch

Takes `-InstanceId`, optional `-Domains`, and optional `-Region`.

| Command | What it does |
| :--- | :--- |
| `aws ec2 start-instances --instance-ids $InstanceId` | Sends the start signal to your AWS EC2 instance. |
| `aws ec2 wait instance-running --instance-ids $InstanceId` | Pauses until AWS confirms the VM state is `running`. |
| `aws ec2 describe-instances ... --query "Reservations[0].Instances[0].PublicIpAddress" --output text` | Polls AWS (up to 12 times, 5s apart) to read the current public IPv4 address assigned to that instance. |
| `& $m365Script -PublicIp $publicIp -Domains $Domains -SimUrl "$publicIp/*"` | Passes the fetched public IP, domains, and simulation URL directly into `configure-m365.ps1`. |

---

### 2. `configure-m365.ps1` — Microsoft 365 & Defender Whitelisting

Takes `-PublicIp`, `-Domains`, and `-SimUrl` (defaults to `<PublicIp>/*`). Reads `.m365-state.json` if present so it only replaces its own previous entries.

| Command | What it does |
| :--- | :--- |
| `Import-Module ExchangeOnlineManagement` / `Connect-ExchangeOnline` | Loads the Exchange Online module and opens the M365 admin login prompt. |
| `Get-InboundConnector` → `New-InboundConnector` / `Set-InboundConnector` | Creates (or updates) a `Partner` → Office 365 Inbound Connector (`Aptino Phishing Simulation Engine`) trusting `$PublicIp`, accepting all sender domains (`*`), and requiring TLS (`-RequireTls $true`). |
| `Get-PhishSimOverridePolicy` → `New-PhishSimOverridePolicy` | Ensures the tenant's Defender Phishing Simulation override policy container (`PhishSimOverridePolicy`) exists. |
| `Get-ExoPhishSimOverrideRule` → `New-ExoPhishSimOverrideRule` / `Set-ExoPhishSimOverrideRule` | Registers `$PublicIp` (`-AddSenderIpRanges`) and `$Domains` (`-AddDomains`) in Defender Advanced Delivery. If the IP rotated from a previous run, removes only the old tracked IP (`-RemoveSenderIpRanges`) while preserving any other IPs/domains. |
| `Get-TenantAllowBlockListItems` → `Remove-TenantAllowBlockListItems` / `New-TenantAllowBlockListItems` (`-ListType Url -ListSubType AdvancedDelivery -NoExpiration`) | Allows `$SimUrl` in Defender Advanced Delivery → Simulation URLs (so Safe Links won't rewrite/block clicks). Removes only this script's previous tracked URL if it changed. |
| `Get-TransportRule` → `New-TransportRule` / `Set-TransportRule` (`-SenderIpRanges $PublicIp -SetSCL -1 -Priority 0`) | Creates (or updates) an Exchange Mail Flow rule (`Aptino Phishing Sim - SCL -1`) that sets Spam Confidence Level to `-1` (bypass spam filter) for mail from `$PublicIp`. |
| `ConvertTo-Json \| Set-Content .m365-state.json` | Saves the managed IP, URL, and creation flags locally so future rotations and undo stay scoped. |
| `Get-InboundConnector` / `Get-ExoPhishSimOverrideRule` / `Get-TenantAllowBlockListItems` / `Get-TransportRule` | Prints the final verified configuration to the console. |
| `Disconnect-ExchangeOnline -Confirm:$false` | Closes the Exchange Online session cleanly (even if an error occurred). |

---

### 3. `remove-m365.ps1` — Scoped M365 Teardown (Undo)

Reads `.m365-state.json` automatically (or accepts `-PublicIp` / `-SimUrl` manually) and removes **only** what this tool configured, in reverse order.

| Command | What it does |
| :--- | :--- |
| `Connect-ExchangeOnline` | Signs in to Exchange Online. |
| `Get-TransportRule` → `Remove-TransportRule` | Deletes the `Aptino Phishing Sim - SCL -1` Mail Flow rule (if present). |
| `Get-TenantAllowBlockListItems` → `Remove-TenantAllowBlockListItems` | Deletes **only** this tool's tracked simulation URL from Advanced Delivery (skips if no URL is known so unrelated URLs are never touched). |
| `Get-ExoPhishSimOverrideRule` → `Set-ExoPhishSimOverrideRule -RemoveSenderIpRanges $targetIp` *(or `Remove-ExoPhishSimOverrideRule` + `Remove-PhishSimOverridePolicy`)* | Removes **only** this tool's tracked IP from the Defender override rule. Only deletes the rule/policy if no other IPs remain (and only deletes the policy if this tool created it). |
| `Get-InboundConnector` → `Remove-InboundConnector` | Deletes the `Aptino Phishing Simulation Engine` Inbound Connector (if present). |
| `Remove-Item .m365-state.json` | Cleans up the local state file. |
| `Disconnect-ExchangeOnline -Confirm:$false` | Closes the Exchange Online session cleanly. |

*(And `menu.ps1` + `run-menu.bat` are the one-click interactive wrapper that prompts for inputs and calls the 3 scripts above.)*
