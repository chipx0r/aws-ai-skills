<#
.SYNOPSIS
aws-security-audit - full run for Windows (PowerShell 5.1 and 7):
connect, collect, analyze, save the report and delete the raw data.

.DESCRIPTION
Same behavior as run.sh. Container: awsaudit-<account> (through
aws-cli-connect\scripts\connect.ps1), data mount
%TEMP%\awsaudit-<account>-data -> /data. collect.sh and analyze.py both run
inside the container, so the host needs no Python and no jq.
Read-only against AWS (see SKILL.md). Exit code 1 on any failure.
Tunables through environment variables: AUDIT_PARALLEL (4), SH_MAX (2000),
S3_MAX (300).

.PARAMETER Account
12-digit AWS account id.
.PARAMETER OutDir
Folder where the report (and its coverage.tsv) is saved. Required. The
extended copy made by enrich.py goes to <OutDir>\ampliados\.
.PARAMETER KeyIdEnv
NAME of the environment variable that holds the Access Key ID.
.PARAMETER SecretEnv
NAME of the environment variable that holds the Secret Access Key.
.PARAMETER Csv
The accessKeys.csv file the AWS console downloads.
.PARAMETER CredentialsFile
INI file with one section per account. -ProfileName defaults to the section
named <account id>. If -Region is not given, the section's `region` is used.
.PARAMETER ProfileName
Section of -CredentialsFile to use.
.PARAMETER Login
Instead of a key, sign in with `aws login --remote` (see aws-cli-connect).
Pass it on every run of that container. When a sign-in is needed, the run
stops with "LOGIN REQUIRED:" unless it is in the user's own terminal.
.PARAMETER Region
Default region. Default: us-east-1.
.PARAMETER Categories
"native fallback" (default) or one of them.
.PARAMETER KeepRaw
Keep the raw JSON (sensitive inventory). Default: deleted.

.EXAMPLE
.\run.ps1 -Account 123456789012 -OutDir C:\reports -KeyIdEnv CLIENTX_AWS_ACCESS_KEY_ID -SecretEnv CLIENTX_AWS_SECRET_ACCESS_KEY

The key parameters can be omitted when the container is already authenticated.
#>
[CmdletBinding()]
param(
    [string]$Account,
    [string]$OutDir,
    [string]$KeyIdEnv,
    [string]$SecretEnv,
    [string]$Csv,
    [string]$CredentialsFile,
    [string]$ProfileName,
    [switch]$Login,
    [string]$Region,
    [string]$Categories = 'native fallback',
    [switch]$KeepRaw
)

function Die([string]$Message) {
    [Console]::Error.WriteLine("aws-security-audit: ERROR: $Message")
    exit 1
}

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Connect = $env:AWS_CLI_CONNECT
if (-not $Connect) { $Connect = Join-Path $Here '..\..\aws-cli-connect\scripts\connect.ps1' }

if ($Account -cnotmatch '^[0-9]{12}$') { Die "-Account must be a 12-digit id" }
if (-not $OutDir) { Die "-OutDir is required (the folder where the report is saved)" }
$catList = @($Categories -split '\s+' | Where-Object { $_ })
foreach ($c in $catList) {
    if ($c -cne 'native' -and $c -cne 'fallback') { Die "invalid category: $c" }
}
if (-not (Test-Path -LiteralPath $Connect -PathType Leaf)) { Die "aws-cli-connect not found at $Connect" }

$connectArgs = @{}
if ($Login) { $connectArgs.Login = $true }
if ($KeyIdEnv) { $connectArgs.KeyIdEnv = $KeyIdEnv }
if ($SecretEnv) { $connectArgs.SecretEnv = $SecretEnv }
if ($Csv) { $connectArgs.Csv = $Csv }
if ($CredentialsFile) {
    if (-not $ProfileName) { $ProfileName = $Account }
    $connectArgs.CredentialsFile = $CredentialsFile
    $connectArgs.ProfileName = $ProfileName
    if (-not $Region -and (Test-Path -LiteralPath $CredentialsFile -PathType Leaf)) {
        # reads ONLY the region key of that section (never the key/secret)
        $section = $null
        foreach ($line in [System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $CredentialsFile).Path)) {
            $l = $line.Trim()
            if ($l -match '^\[(.+)\]$') { $section = $Matches[1].Trim(); continue }
            if ($section -ceq $ProfileName -and $l -match '^region\s*=\s*(.*)$') { $Region = $Matches[1].Trim() }
        }
    }
} elseif ($ProfileName) {
    Die "-ProfileName needs -CredentialsFile"
}
if (-not $Region) { $Region = 'us-east-1' }

$Container = "awsaudit-$Account"
$DataHost = Join-Path $env:TEMP "awsaudit-$Account-data"

# Step 1 - container (key parameters are optional when it is already authenticated)
& $Connect -Container $Container -Region $Region -ExpectedAccount $Account `
    -Mount "${DataHost}:/data" -Packages 'jq findutils python3' @connectArgs
if ($LASTEXITCODE -ne 0) { exit 1 }

# Step 2 - collect + analyze (both inside the container)
$Run = 'run-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
docker exec $Container mkdir -p /opt/awsaudit
docker cp (Join-Path $Here 'collect.sh') "${Container}:/opt/awsaudit/collect.sh" | Out-Null
if ($LASTEXITCODE -ne 0) { Die "could not copy collect.sh into $Container" }
docker cp (Join-Path $Here 'analyze.py') "${Container}:/opt/awsaudit/analyze.py" | Out-Null
if ($LASTEXITCODE -ne 0) { Die "could not copy analyze.py into $Container" }
docker cp (Join-Path $Here 'enrich.py') "${Container}:/opt/awsaudit/enrich.py" | Out-Null
docker exec $Container sh -c "sed -i 's/\r$//' /opt/awsaudit/*"   # CRLF from a Windows checkout

$parallel = if ($env:AUDIT_PARALLEL) { $env:AUDIT_PARALLEL } else { '4' }
$shMax = if ($env:SH_MAX) { $env:SH_MAX } else { '2000' }
$s3Max = if ($env:S3_MAX) { $env:S3_MAX } else { '300' }
Write-Output "[collect] $Run - touches every enabled region, typically 3-10 min"
docker exec -e "AUDIT_PARALLEL=$parallel" -e "SH_MAX=$shMax" -e "S3_MAX=$s3Max" `
    $Container bash /opt/awsaudit/collect.sh "/data/$Run" $Region @catList
if ($LASTEXITCODE -ne 0) { Die "collect.sh failed (exit $LASTEXITCODE)" }
docker exec $Container python3 /opt/awsaudit/analyze.py "/data/$Run"
if ($LASTEXITCODE -ne 0) { Die "analyze.py failed (exit $LASTEXITCODE)" }
# Extended copy (explanation + recommendations per finding); report.md is not touched
docker exec $Container python3 /opt/awsaudit/enrich.py --out-dir "/data/$Run/ampliado" "/data/$Run/report.md" | Out-Null
if ($LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine("aws-security-audit: WARN: enrich.py failed; the plain report is still saved")
}

# Step 3 - save report, clean raw data
$RunHost = Join-Path $DataHost $Run
if (-not (Test-Path -LiteralPath (Join-Path $RunHost 'report.md'))) { Die "report.md was not produced in $RunHost" }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$Dest = Join-Path $OutDir ("aws-security-audit-$Account-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.md')
Copy-Item -LiteralPath (Join-Path $RunHost 'report.md') -Destination $Dest
Copy-Item -LiteralPath (Join-Path $RunHost 'coverage.tsv') -Destination ($Dest -replace '\.md$', '.coverage.tsv')
$Extended = Join-Path $RunHost 'ampliado\report.md'
if (Test-Path -LiteralPath $Extended) {
    $ExtDir = Join-Path $OutDir 'ampliados'
    New-Item -ItemType Directory -Path $ExtDir -Force | Out-Null
    $ExtDest = Join-Path $ExtDir (Split-Path -Leaf $Dest)
    Copy-Item -LiteralPath $Extended -Destination $ExtDest
    Write-Output "[done] extended report: $ExtDest"
}
if ($KeepRaw) {
    Write-Output "[done] raw data kept in $RunHost (contains sensitive inventory)"
} else {
    Remove-Item -LiteralPath $RunHost -Recurse -Force
    Write-Output "[done] raw data deleted (use -KeepRaw to keep it)"
}
Write-Output "[done] report: $Dest"
exit 0
