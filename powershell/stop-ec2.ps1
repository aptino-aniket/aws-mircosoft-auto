param(
  [Parameter(Mandatory = $true)]
  [string]$InstanceId,

  [string]$Region = $env:AWS_REGION
)

$ErrorActionPreference = "Stop"

# Pre-check AWS CLI and login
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

$AuditOptional = $true
. (Join-Path $PSScriptRoot "audit.ps1")

$awsArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Region)) {
  $awsArgs += @("--region", $Region)
}

try {
  Write-Host "Stopping EC2 instance: $InstanceId ..." -ForegroundColor Cyan
  Invoke-AuditedStep "Stop EC2" {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
      $out = (aws ec2 stop-instances @awsArgs --instance-ids $InstanceId 2>&1 | Out-String).Trim()
      $exitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
      throw "Failed to stop EC2 instance '$InstanceId'. Check Instance ID, Region, and EC2 StopInstances permission. Details: $out"
    }
    $InstanceId
  } | Out-Null

  Write-Host "Waiting for instance to reach 'stopped' state ..." -ForegroundColor Cyan
  Invoke-AuditedStep "Wait for EC2 stopped" {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
      $out = (aws ec2 wait instance-stopped @awsArgs --instance-ids $InstanceId 2>&1 | Out-String).Trim()
      $exitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
      throw "Timed out waiting for EC2 instance '$InstanceId' to reach 'stopped' state. Details: $out"
    }
    $InstanceId
  } | Out-Null

  Write-Host "Done. EC2 $InstanceId is stopped." -ForegroundColor Green
} catch {
  Write-Host "[AWS ERROR] $($_.Exception.Message)" -ForegroundColor Red
  throw
}
