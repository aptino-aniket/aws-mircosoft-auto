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
2. Configure your credentials (needs `ec2:StartInstances`, `ec2:StopInstances` and `ec2:DescribeInstances` permissions):
   ```powershell
   aws configure
   ```
   Enter your **AWS Access Key ID**, **Secret Access Key**, and **Default region** (e.g. `ap-south-1`).

### 1.2 Install Exchange Online PowerShell Module
Run once in PowerShell (no Windows admin rights required):
```powershell
Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force
```

### 1.3 Verify Microsoft 365 Admin Roles
Make sure the M365 account you sign in with has:
- **Exchange Administrator** (or Global Admin) — for the Inbound Connector and `SCL -1` Transport Rule.
- **Security Administrator** (or Global Admin) — for Defender Advanced Delivery and Simulation URLs.

### 1.4 Create the Audit Log Bucket (one time, AWS admin)
Each step saves a record to an S3 bucket with **Object Lock (COMPLIANCE)**. Until the retention period ends, **nobody can delete or change a record, not even the AWS root user**, so agree the number of days first (365 below is an example).
```powershell
$bucket = "<your-unique-audit-bucket-name>"
aws s3api create-bucket --bucket $bucket --region ap-south-1 --create-bucket-configuration LocationConstraint=ap-south-1 --object-lock-enabled-for-bucket
aws s3api put-object-lock-configuration --bucket $bucket --object-lock-configuration "ObjectLockEnabled=Enabled,Rule={DefaultRetention={Mode=COMPLIANCE,Days=365}}"
```
On each laptop that runs the menu, set the bucket name once, then open a new window:
```powershell
setx PHISH_AUDIT_BUCKET "<your-unique-audit-bucket-name>"
```
The AWS user running the menu needs `s3:PutObject` and `s3:GetBucketObjectLockConfiguration` on this bucket.

- Options `1` and `2` **do not start** if the audit bucket is unavailable.
- Options `3` and `4` warn and **continue**, so a logging problem never leaves the IP trusted or the VM running. Those records are then only in the local copy, which is not immutable.
- Local copy: `%LOCALAPPDATA%\AptinoPhishSim\audit.jsonl`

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
  4. Stop AWS EC2 (run 3 first)
  0. Exit
```

---

## Step 4: Choose Your Action

### Option `1` — Start EC2 + Auto-Fetch Public IP + Configure M365
1. Type `1` and press **Enter**.
2. Enter your **AWS EC2 Instance ID** (e.g. `i-0123456789abcdef0`).
3. Enter your **AWS Region** (or press **Enter** for default).
4. Enter **Simulation sender domains** (or press **Enter** for `aptino.com`).
5. Sign in to Microsoft 365 when the browser popup appears.
6. The script automatically:
   - Starts the EC2 instance and waits until it is `running`.
   - Fetches its current **Public IP**.
   - Configures the **Exchange Inbound Connector** (`Partner` → Office 365, IP-trusted, TLS required).
   - Configures **Defender Phishing Simulation Override** (IP + domain).
   - Configures **Advanced Delivery Simulation URL** (`<PUBLIC_IP>/*`).
   - Configures the **Mail Flow Transport Rule** setting **`SCL -1`**.

### Option `2` — Configure M365 Only (if EC2 is already running)
1. Type `2` and press **Enter**.
2. Enter the **Public IP** and **Simulation sender domains**.
3. Sign in to Microsoft 365 when prompted.

### Option `3` — Undo All M365 Changes
1. Type `3` and press **Enter**, then confirm with `y`.
2. Sign in to Microsoft 365 when prompted.
3. Removes the `SCL -1` Transport Rule, Advanced Delivery Simulation URLs, Defender Phishing Simulation Rule & Policy, and Exchange Inbound Connector.

### Option `4` — Stop EC2
1. Run Option `3` first, so M365 no longer trusts the IP before AWS releases it.
2. Type `4` and press **Enter**.
3. Enter the **AWS EC2 Instance ID** and **Region**, then confirm with `y`.
4. The script stops the instance and waits until it is `stopped`.

---

## Step 5: Wait & Test

1. **Wait 15–60 minutes** after running Option `1` or `2` for Defender Advanced Delivery to propagate.
2. Confirm Postfix on EC2 has `smtp_tls_security_level = encrypt` (TLS required by the Inbound Connector).
3. Send a test email to a `@aptino.com` inbox and verify it lands in the **Primary Inbox**.

---

## Whenever the EC2 Public IP Changes

Just double-click **`run-menu.bat`** → press **`1`** → enter your **Instance ID**. It fetches the new public IP and updates all M365 rules automatically.
