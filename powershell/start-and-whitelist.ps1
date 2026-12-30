param(
  [Parameter(Mandatory = $true)]
  [string]$InstanceId,

  [string[]]$Domains = @("aptino.com"),

  [string]$Region = $env:AWS_REGION
)

$ErrorActionPreference = "Stop"

# Pre-check AWS CLI and login before running audited steps
try {
  if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
    throw "AWS CLI is not installed or not in PATH. Install AWS CLI v2 (STEPS.md 1.1) and restart PowerShell."
  }
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $identityOutput = (aws sts get-caller-identity --output text 2>&1 | Out-String).Trim()
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEap
  }
  if ($exitCode -ne 0) {
    throw "AWS login failed or credentials expired. Run 'aws configure' or 'aws sso login' (STEPS.md 1.1). Details: $identityOutput"
  }
} catch {
  Write-Host "[AWS ERROR] $($_.Exception.Message)" -ForegroundColor Red
  throw
}

try {
  . (Join-Path $PSScriptRoot "audit.ps1")
} catch {
  Write-Host "[AUDIT ERROR] $($_.Exception.Message)" -ForegroundColor Red
  throw
}

$awsArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Region)) {
  $awsArgs += @("--region", $Region)
}

try {
  # 1. Start the EC2 instance
  Write-Host "[1/3] Starting EC2 instance: $InstanceId ..." -ForegroundColor Cyan
  Invoke-AuditedStep "Start EC2" {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
      $out = (aws ec2 start-instances @awsArgs --instance-ids $InstanceId 2>&1 | Out-String).Trim()
      $exitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
      throw "Failed to start EC2 instance '$InstanceId'. Check Instance ID, Region, and EC2 StartInstances permission. Details: $out"
    }
    $InstanceId
  } | Out-Null

  Write-Host "      Waiting for instance to reach 'running' state ..." -ForegroundColor Cyan
  Invoke-AuditedStep "Wait for EC2 running" {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
      $out = (aws ec2 wait instance-running @awsArgs --instance-ids $InstanceId 2>&1 | Out-String).Trim()
      $exitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
      throw "Timed out waiting for EC2 instance '$InstanceId' to reach 'running' state. Details: $out"
    }
    $InstanceId
  } | Out-Null

  # 2. Fetch the public IP
  Write-Host "[2/3] Fetching public IP for $InstanceId ..." -ForegroundColor Cyan
  $publicIp = Invoke-AuditedStep "Fetch public IP" {
    $foundIp = ""
    for ($i = 0; $i -lt 12; $i++) {
      $prevEap = $ErrorActionPreference
      $ErrorActionPreference = "Continue"
      try {
        $result = (aws ec2 describe-instances @awsArgs `
          --instance-ids $InstanceId `
          --query "Reservations[0].Instances[0].PublicIpAddress" `
          --output text 2>&1 | Out-String).Trim()
        $exitCode = $LASTEXITCODE
      } finally {
        $ErrorActionPreference = $prevEap
      }
      if ($exitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($result) -and $result -ne "None") {
        $foundIp = $result
        break
      }
      Start-Sleep -Seconds 5
    }

    if ([string]::IsNullOrWhiteSpace($foundIp)) {
      throw "Could not fetch a public IP for '$InstanceId'. Confirm the instance has auto-assign public IP enabled."
    }
    $foundIp
  }

  Write-Host "      Public IP: $publicIp" -ForegroundColor Green

  # 3. Configure Microsoft 365 (Inbound Connector, Defender, Adv Delivery URL, SCL -1)
  Write-Host "[3/3] Configuring Microsoft 365 for IP $publicIp ..." -ForegroundColor Cyan
  $m365Script = Join-Path $PSScriptRoot "configure-m365.ps1"

  & $m365Script -PublicIp $publicIp -Domains $Domains -SimUrl "$publicIp/*"

  Write-Host "Done. EC2 $InstanceId ($publicIp) is running and whitelisted in M365." -ForegroundColor Green
} catch {
  Write-Host "[ERROR] $($_.Exception.Message)" -ForegroundColor Red
  throw
}
