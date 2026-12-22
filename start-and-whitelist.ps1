param(
  [Parameter(Mandatory = $true)]
  [string]$InstanceId,

  [string[]]$Domains = @("aptino.com"),

  [string]$Region = $env:AWS_REGION
)

$ErrorActionPreference = "Stop"

$awsArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Region)) {
  $awsArgs += @("--region", $Region)
}

# 1. Start the EC2 instance
Write-Host "[1/3] Starting EC2 instance: $InstanceId ..." -ForegroundColor Cyan
aws ec2 start-instances @awsArgs --instance-ids $InstanceId | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Failed to start EC2 instance $InstanceId."
}

Write-Host "      Waiting for instance to reach 'running' state ..." -ForegroundColor Cyan
aws ec2 wait instance-running @awsArgs --instance-ids $InstanceId
if ($LASTEXITCODE -ne 0) {
  throw "Timed out waiting for EC2 instance $InstanceId to run."
}

# 2. Fetch the public IP
Write-Host "[2/3] Fetching public IP for $InstanceId ..." -ForegroundColor Cyan
$publicIp = ""
for ($i = 0; $i -lt 12; $i++) {
  $result = (aws ec2 describe-instances @awsArgs `
    --instance-ids $InstanceId `
    --query "Reservations[0].Instances[0].PublicIpAddress" `
    --output text)
  if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($result) -and $result -ne "None") {
    $publicIp = $result.Trim()
    break
  }
  Start-Sleep -Seconds 5
}

if ([string]::IsNullOrWhiteSpace($publicIp)) {
  throw "Could not fetch a public IP for $InstanceId."
}

Write-Host "      Public IP: $publicIp" -ForegroundColor Green

# 3. Configure Microsoft 365 (Inbound Connector, Defender, Adv Delivery URL, SCL -1)
Write-Host "[3/3] Configuring Microsoft 365 for IP $publicIp ..." -ForegroundColor Cyan
$m365Script = Join-Path $PSScriptRoot "configure-m365.ps1"

& $m365Script -PublicIp $publicIp -Domains $Domains -SimUrl "$publicIp/*"

Write-Host "Done. EC2 $InstanceId ($publicIp) is running and whitelisted in M365." -ForegroundColor Green
