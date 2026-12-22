# Step-by-Step Guide

Follow these steps in order to start your AWS EC2 phishing simulation server, fetch its public IP, and configure (or undo) Microsoft 365.

---

## Step 1: One-Time Prerequisites

### 1.1 Check AWS CLI & Sign In
1. **AWS CLI** is likely already installed on your laptop — check by running:
   ```powershell
   aws --version
   ```
   If it is **not** installed, please install [AWS CLI v2](https://aws.amazon.com/cli/) and restart PowerShell.
2. Configure your credentials (needs `ec2:StartInstances` and `ec2:DescribeInstances` permissions):
   ```powershell
   aws configure
   ```
   Enter your **AWS Access Key ID**, **Secret Access Key**, and **Default region** (e.g. `ap-south-1`).

### 1.2 Install Exchange Online PowerShell Module
Run once in PowerShell (no Windows admin rights required):
```powershell
Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force
```

### 1.3 Allow Local PowerShell Scripts (if blocked)
If Windows PowerShell blocks `.ps1` files, run once:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 1.4 Verify Microsoft 365 Admin Roles
Make sure the M365 account you sign in with has:
- **Exchange Administrator** (or Global Admin) — for the Inbound Connector and `SCL -1` Transport Rule.
- **Security Administrator** (or Global Admin) — for Defender Advanced Delivery and Simulation URLs.

---

## Step 2: Clone the Repository

```powershell
git clone https://github.com/aptino-aniket/aws-mircosoft-auto.git
cd aws-mircosoft-auto
```

---

## Step 3: Run the Menu (1-Click)

Double-click **`run-menu.bat`** in File Explorer (no need to type anything or change execution policy).

*(Or run from PowerShell: `.\menu.ps1`)*

You will see:
```text
=== Phishing Simulation Setup Menu ===
  1. Start AWS EC2, fetch public IP & configure M365
  2. Configure M365 only (using an existing public IP)
  3. Undo all M365 changes
  0. Exit
```

---

## Step 4: Choose Your Action

### Option `1` — Start EC2 + Auto-Fetch Public IP + Configure M365 (Recommended)
1. Type `1` and press **Enter**.
2. Enter your **AWS EC2 Instance ID** (e.g. `i-0123456789abcdef0`).
3. Enter your **AWS Region** (or press **Enter** to use your default region from `aws configure`).
4. Enter **Simulation sender domains** (comma-separated, or press **Enter** for `aptino.com`).
5. Sign in to Microsoft 365 when the browser login popup appears.
6. The script automatically:
   - Starts the EC2 instance and waits until it is `running`.
   - Fetches the instance's current **Public IP**.
   - Creates/updates the **Exchange Inbound Connector** (`Partner` → Office 365, IP-trusted, TLS required).
   - Adds the IP & domain(s) to **Defender Phishing Simulation Override** (preserving any other entries).
   - Allows `<PUBLIC_IP>/*` in **Defender Advanced Delivery → Simulation URLs** (preserving any other URLs).
   - Creates/updates the **Mail Flow Transport Rule** setting **`SCL -1`** (bypass spam filtering).
   - Saves the tracked IP/URL to `.m365-state.json` locally (gitignored).

### Option `2` — Configure M365 Only (if EC2 is already running)
1. Type `2` and press **Enter**.
2. Enter the **Public IP** of your server.
3. Enter **Simulation sender domains** (or press **Enter** for `aptino.com`).
4. Sign in to Microsoft 365 when prompted.

### Option `3` — Undo M365 Changes (Clean Teardown)
1. Type `3` and press **Enter**.
2. Confirm with `y`.
3. If `.m365-state.json` exists, it automatically knows which IP and URL to remove.
   - If you are running from a fresh clone with no state file, enter the **Public IP** when prompted (or press **Enter** to remove only the Inbound Connector and `SCL -1` Transport Rule).
4. Sign in to Microsoft 365 when prompted.
5. The script removes **only** this tool's entries and leaves unrelated tenant rules untouched.

---

## Step 5: Wait & Test

1. **Wait 15–60 minutes** after running Option `1` or `2` so Microsoft Defender Advanced Delivery changes propagate across Microsoft's mail servers.
2. Confirm Postfix on your EC2 server has TLS enabled (`smtp_tls_security_level = encrypt`), because the Inbound Connector enforces `-RequireTls $true`.
3. Send a single pilot simulation email to a test `@aptino.com` inbox and verify:
   - Email arrives in the **Primary Inbox** (not Junk or Quarantine).
   - Simulation link is clickable and not blocked/rewritten by Safe Links.

---

## Whenever the EC2 Public IP Changes

On AWS EC2, a **stop + start** assigns a new public IP. Just re-run:
```powershell
.\menu.ps1
```
Choose **`1`** and enter the same **Instance ID**. The script fetches the new IP, adds it to M365, and automatically cleans up the previous IP/URL tracked in `.m365-state.json`.

---

## Troubleshooting

| Issue | Fix |
| --- | --- |
| `running scripts is disabled on this system` | Run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` |
| `aws : The term 'aws' is not recognized` | Install AWS CLI v2 and restart PowerShell |
| `The term 'Connect-ExchangeOnline' is not recognized` | Run `Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force` |
| `Access Denied` in M365 | Sign in with an account that has **Exchange Administrator** and **Security Administrator** (or Global Admin) roles |
| Pilot email lands in Junk | Wait up to 60 minutes for Defender propagation, and verify your P1 (`MAIL FROM`) domain matches the domain entered in Step 4 |
