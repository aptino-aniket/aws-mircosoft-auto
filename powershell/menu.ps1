$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$awsScript = Join-Path $scriptDir "start-and-whitelist.ps1"
$m365Script = Join-Path $scriptDir "configure-m365.ps1"
$undoScript = Join-Path $scriptDir "remove-m365.ps1"
$stopScript = Join-Path $scriptDir "stop-ec2.ps1"

while ($true) {
  Write-Host ""
  Write-Host "=== Phishing Simulation Setup Menu ===" -ForegroundColor Cyan
  Write-Host "  1. Start AWS EC2, fetch public IP & configure M365"
  Write-Host "  2. Configure M365 only (using an existing public IP)"
  Write-Host "  3. Undo all M365 changes"
  Write-Host "  4. Stop AWS EC2 (run 3 first)"
  Write-Host "  0. Exit"
  Write-Host ""

  $choice = (Read-Host "Enter your choice (0-4)").Trim()

  try {
    switch ($choice) {
      "1" {
        $instanceId = (Read-Host "AWS EC2 Instance ID (e.g. i-0123456789abcdef0)").Trim()
        if ([string]::IsNullOrWhiteSpace($instanceId)) {
          Write-Host "Instance ID is required." -ForegroundColor Yellow
          continue
        }
        $region = (Read-Host "AWS Region (optional, press Enter for default)").Trim()
        $domainsInput = (Read-Host "Simulation sender domains (comma-separated, Enter for aptino.com)").Trim()
        $domains = if ([string]::IsNullOrWhiteSpace($domainsInput)) { @("aptino.com") } else { $domainsInput -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ } }

        & $awsScript -InstanceId $instanceId -Domains $domains -Region $region
      }

      "2" {
        $publicIp = (Read-Host "Public IP to whitelist in M365").Trim()
        if ([string]::IsNullOrWhiteSpace($publicIp)) {
          Write-Host "Public IP is required." -ForegroundColor Yellow
          continue
        }
        $domainsInput = (Read-Host "Simulation sender domains (comma-separated, Enter for aptino.com)").Trim()
        $domains = if ([string]::IsNullOrWhiteSpace($domainsInput)) { @("aptino.com") } else { $domainsInput -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ } }

        & $m365Script -PublicIp $publicIp -Domains $domains -SimUrl "$publicIp/*"
      }

      "3" {
        $confirm = (Read-Host "This will remove all phishing simulation M365 rules. Continue? (y/N)").Trim().ToLower()
        if ($confirm -ne "y" -and $confirm -ne "yes") {
          Write-Host "Cancelled." -ForegroundColor Yellow
          continue
        }
        & $undoScript
      }

      "4" {
        $instanceId = (Read-Host "AWS EC2 Instance ID to stop").Trim()
        if ([string]::IsNullOrWhiteSpace($instanceId)) {
          Write-Host "Instance ID is required." -ForegroundColor Yellow
          continue
        }
        $region = (Read-Host "AWS Region (optional, press Enter for default)").Trim()
        $confirm = (Read-Host "Have you run option 3, and do you want to stop ${instanceId}? (y/N)").Trim().ToLower()
        if ($confirm -ne "y" -and $confirm -ne "yes") {
          Write-Host "Cancelled." -ForegroundColor Yellow
          continue
        }
        & $stopScript -InstanceId $instanceId -Region $region
      }

      "0" {
        Write-Host "Exiting." -ForegroundColor Green
        exit 0
      }

      default {
        Write-Host "Invalid choice. Please enter 0, 1, 2, 3, or 4." -ForegroundColor Yellow
      }
    }
  } catch {
    Write-Host ""
    Write-Host "Action failed. See error above, fix the issue (STEPS.md), and try again." -ForegroundColor Yellow
  }
}
