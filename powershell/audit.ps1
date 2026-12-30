# Dot-sourced by the other scripts. Every step is saved as its own record in an S3 bucket
# with Object Lock (COMPLIANCE), so it cannot be changed or deleted during the retention period.
# Bucket name comes from the PHISH_AUDIT_BUCKET environment variable (see STEPS.md 1.4).
# Scripts that set $AuditOptional = $true (undo, stop) warn and continue if S3 is unavailable.

$AuditBucket = $env:PHISH_AUDIT_BUCKET
$AuditBaseDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } elseif ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $HOME ".local/share" }
$AuditLocalFile = Join-Path (Join-Path $AuditBaseDir "AptinoPhishSim") "audit.jsonl"
if (-not $AuditRunId) { $AuditRunId = [guid]::NewGuid().ToString() }

function Stop-OrWarn([string]$Message) {
  if ($AuditOptional) { Write-Warning "$Message Continuing; the record is only in $AuditLocalFile." }
  else { throw $Message }
}

function Write-AuditLog([string]$StepName, [string]$Status, [string]$Details = "") {
  $time = (Get-Date).ToUniversalTime()
  $json = [ordered]@{
    timeUtc     = $time.ToString("o")
    runId       = $AuditRunId
    step        = $StepName
    status      = $Status
    details     = $Details
    windowsUser = "$env:USERDOMAIN\$env:USERNAME"
    computer    = $env:COMPUTERNAME
    awsIdentity = $AuditAwsIdentity
  } | ConvertTo-Json -Compress

  New-Item -ItemType Directory -Force (Split-Path $AuditLocalFile) | Out-Null
  [IO.File]::AppendAllText($AuditLocalFile, "$json`r`n")

  if (-not $AuditReady) { return }
  $bodyFile = [IO.Path]::GetTempFileName()
  $saved = $false
  try {
    [IO.File]::WriteAllText($bodyFile, $json)
    $key = "phishing-sim/{0}-{1}.json" -f $time.ToString("yyyy/MM/dd/HHmmss-fffffff"), [guid]::NewGuid()
    aws s3api put-object --bucket $AuditBucket --key $key --body $bodyFile --content-type application/json --checksum-algorithm SHA256 | Out-Null
    $saved = ($LASTEXITCODE -eq 0)
  } catch {
    Write-Warning $_.Exception.Message
  } finally {
    Remove-Item $bodyFile -ErrorAction SilentlyContinue
  }
  if (-not $saved) { Stop-OrWarn "Could not save the audit record for '$StepName' to S3." }
}

# Records STARTED, runs the step, then records SUCCESS (with the step's output) or FAILED.
function Invoke-AuditedStep([string]$StepName, [scriptblock]$StepAction) {
  Write-AuditLog $StepName "STARTED"
  try {
    $stepOutput = & $StepAction
  } catch {
    $stepError = $_
    try { Write-AuditLog $StepName "FAILED" $stepError.Exception.Message } catch { Write-Warning $_.Exception.Message }
    throw $stepError
  }
  Write-AuditLog $StepName "SUCCESS" ($stepOutput -join "; ")
  $stepOutput
}

# Check the bucket really is locked before anything is changed.
$AuditReady = $false
$AuditAwsIdentity = "unknown"
if ($AuditBucket) {
  try {
    $lockMode = aws s3api get-object-lock-configuration --bucket $AuditBucket --query "ObjectLockConfiguration.Rule.DefaultRetention.Mode" --output text
    $AuditReady = ($LASTEXITCODE -eq 0 -and $lockMode -eq "COMPLIANCE")
    $identity = aws sts get-caller-identity --query Arn --output text
    if ($LASTEXITCODE -eq 0) { $AuditAwsIdentity = $identity }
  } catch {
    Write-Warning $_.Exception.Message
  }
}
if (-not $AuditReady) {
  Stop-OrWarn "Immutable audit log is not available. Set PHISH_AUDIT_BUCKET to an S3 bucket with COMPLIANCE Object Lock (STEPS.md 1.4)."
}
