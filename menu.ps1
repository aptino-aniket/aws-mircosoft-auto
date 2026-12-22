$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$awsScript = Join-Path $scriptDir "start-and-whitelist.ps1"
$m365Script = Join-Path $scriptDir "configure-m365.ps1"
$undoScript = Join-Path $scriptDir "remove-m365.ps1"

while ($true) {
  Write-Host ""
  Write-Host "=== Phishing Simulation Setup Menu ===" -ForegroundColor Cyan
  Write-Host "  1. Start AWS EC2, fetch public IP & configure M365"
  Write-Host "  2. Configure M365 only (using an existing public IP)"
  Write-Host "  3. Undo all M365 changes"
  Write-Host "  0. Exit"
  Write-Host ""

  $choice = (Read-Host "Enter your choice (0-3)").Trim()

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
      $confirm = (Read-Host "This will remove this tool's phishing simulation M365 rules. Continue? (y/N)").Trim().ToLower()
      if ($confirm -ne "y" -and $confirm -ne "yes") {
        Write-Host "Cancelled." -ForegroundColor Yellow
        continue
      }
      $statePath = Join-Path $scriptDir ".m365-state.json"
      if (Test-Path $statePath) {
        & $undoScript
      } else {
        $ipToRemove = (Read-Host "No local state found. Enter Public IP to remove from Defender/URL (or press Enter to remove Connector & SCL rule only)").Trim()
        if ([string]::IsNullOrWhiteSpace($ipToRemove)) {
          & $undoScript
        } else {
          & $undoScript -PublicIp $ipToRemove -SimUrl "$ipToRemove/*"
        }
      }
    }

    "0" {
      Write-Host "Exiting." -ForegroundColor Green
      exit 0
    }

    default {
      Write-Host "Invalid choice. Please enter 0, 1, 2, or 3." -ForegroundColor Yellow
    }
  }
}
