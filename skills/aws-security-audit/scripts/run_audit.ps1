<#
.SYNOPSIS
aws-security-audit - batch run for Windows (PowerShell 5.1 and 7): audits
every account of one credentials file by calling run.ps1 once per account,
then writes a consolidated summary of the batch.

.DESCRIPTION
Same behavior as run_audit.sh. The one-account-per-run rule is kept: each
account gets its own container (awsaudit-<account>), data folder, report and
log, and a failure in one account does not stop the others. This script reads
only the section NAMES of the credentials file; connect.ps1 reads the keys.
The host needs no Python: the summary runs in a throwaway container with no
network and no credentials. Exit code 1 if any account failed.

.PARAMETER CredentialsFile
INI file with one section per account. Valid section names:
[<12-digit account id>] or [<id>_<suffix>]. Other sections are ignored; if an
account has several sections, the first one is used. The section's `region`
is the default region of that account (else us-east-1).
.PARAMETER OutDir
Folder where the reports are saved. Required. Per-account logs go to
<OutDir>\logs\<timestamp>\.
.PARAMETER Jobs
Accounts in parallel (default 4, 1-99).
.PARAMETER Only
Audit only these accounts, comma-separated (e.g. to repeat the ones that
failed).
.PARAMETER Categories
"native fallback" (default) or one of them.
.PARAMETER KeepRaw
Keep the raw JSON of every account (sensitive inventory). Default: deleted.
.PARAMETER NoSummary
Skip the consolidated RESUMEN-*.md at the end.

.EXAMPLE
.\run_audit.ps1 -CredentialsFile C:\secure\aws-audit-credentials -OutDir C:\reports\clientx -Jobs 4
#>
[CmdletBinding()]
param(
    [string]$CredentialsFile,
    [string]$OutDir,
    [int]$Jobs = 4,
    [string]$Only = '',
    [string]$Categories = '',
    [switch]$KeepRaw,
    [switch]$NoSummary
)

function Die([string]$Message) {
    [Console]::Error.WriteLine("aws-security-audit: ERROR: $Message")
    exit 1
}
function Warn([string]$Message) { [Console]::Error.WriteLine($Message) }

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Run = $env:AWS_AUDIT_RUN
if (-not $Run) { $Run = Join-Path $Here 'run.ps1' }

if (-not $CredentialsFile) { Die "-CredentialsFile is required" }
if (-not (Test-Path -LiteralPath $CredentialsFile -PathType Leaf)) { Die "cannot read $CredentialsFile" }
if (-not $OutDir) { Die "-OutDir is required (the folder where the reports are saved)" }
if ($Jobs -lt 1 -or $Jobs -gt 99) { Die "-Jobs must be 1-99" }
if ($Only -cnotmatch '^[0-9, ]*$') { Die "-Only must be a comma-separated list of account ids" }
if ($Categories -cnotmatch '^[a-z ]*$') { Die "-Categories has invalid characters" }
if (-not (Test-Path -LiteralPath $Run -PathType Leaf)) { Die "run.ps1 not found at $Run" }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Die "docker is not installed" }
docker info *> $null
if ($LASTEXITCODE -ne 0) { Die "cannot reach the Docker daemon (is Docker Desktop running?)" }

$CredPath = (Resolve-Path -LiteralPath $CredentialsFile).Path
if ($CredPath.Contains('"') -or $OutDir.Contains('"')) { Die "paths must not contain double quotes" }

# Section names only, never the keys
$onlySet = @($Only -split '[,\s]+' | Where-Object { $_ })
$pairs = @()
$seen = @{}
foreach ($line in [System.IO.File]::ReadAllLines($CredPath)) {
    $l = $line.Trim()
    if ($l -notmatch '^\[(.+)\]$') { continue }
    $s = $Matches[1].Trim()
    if ($s -cnotmatch '^(\d{12})(_[A-Za-z0-9+=,.@_-]+)?$') {
        Warn "[warn] section [$s] ignored: the name must be <12-digit id> or <id>_<suffix>"
        continue
    }
    $a = $Matches[1]
    if ($seen.ContainsKey($a)) {
        Warn "[warn] section [$s] ignored: account $a already has another section"
        continue
    }
    $seen[$a] = $true
    if ($onlySet.Count -gt 0 -and $onlySet -notcontains $a) { continue }
    $pairs += [pscustomobject]@{ Account = $a; Section = $s; Process = $null; ExitCode = 99 }
}
$missing = @($onlySet | Where-Object { -not $seen.ContainsKey($_) })
if ($missing.Count -gt 0) { Warn "[warn] -Only: no section for $($missing -join ', ')" }
if ($pairs.Count -eq 0) { Die "no account to audit in $CredentialsFile" }

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutPath = (Resolve-Path -LiteralPath $OutDir).Path
$LogDir = Join-Path $OutPath ('logs\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
Write-Output "[batch] $($pairs.Count) account(s), $Jobs in parallel. Logs: $LogDir"
# one download before the parallel runs, only if the image is not there yet
docker image inspect amazon/aws-cli:latest *> $null
if ($LASTEXITCODE -ne 0) { docker pull -q amazon/aws-cli:latest *> $null }

# One child PowerShell per account (same edition as this one), output to its own log
$Shell = (Get-Process -Id $PID).Path
$extra = ''
if ($Categories) { $extra += " -Categories `"$Categories`"" }
if ($KeepRaw) { $extra += ' -KeepRaw' }
foreach ($p in $pairs) {
    while (@($pairs | Where-Object { $_.Process -and -not $_.Process.HasExited }).Count -ge $Jobs) {
        Start-Sleep -Milliseconds 500
    }
    $argLine = "-NoProfile -ExecutionPolicy Bypass -File `"$Run`" -Account $($p.Account) " +
        "-CredentialsFile `"$CredPath`" -ProfileName $($p.Section) -OutDir `"$OutPath`"$extra"
    $p.Process = Start-Process -FilePath $Shell -ArgumentList $argLine -NoNewWindow -PassThru `
        -RedirectStandardOutput (Join-Path $LogDir "$($p.Account).log") `
        -RedirectStandardError (Join-Path $LogDir "$($p.Account).err")
    $null = $p.Process.Handle   # keeps the handle so ExitCode is available after exit
}
foreach ($p in $pairs) {
    $p.Process.WaitForExit()
    $p.ExitCode = $p.Process.ExitCode
    $log = Join-Path $LogDir "$($p.Account).log"
    $err = Join-Path $LogDir "$($p.Account).err"
    if (Test-Path -LiteralPath $err) {
        Get-Content -LiteralPath $err | Add-Content -LiteralPath $log
        Remove-Item -LiteralPath $err -Force
    }
    if ($p.ExitCode -eq 0) { Write-Output "[ok]    $($p.Account)" }
    else { Write-Output "[error] $($p.Account) (exit $($p.ExitCode)) - see $log" }
}

$ok = @($pairs | Where-Object { $_.ExitCode -eq 0 } | ForEach-Object { $_.Account })
$fail = @($pairs | Where-Object { $_.ExitCode -ne 0 } | ForEach-Object { $_.Account })
Write-Output ''
Write-Output "[batch] ok ($($ok.Count)): $(if ($ok.Count) { $ok -join ' ' } else { 'none' })"
Write-Output "[batch] failed ($($fail.Count)): $(if ($fail.Count) { $fail -join ' ' } else { 'none' })"
if ($fail.Count -gt 0) { Write-Output "[batch] to repeat them: add -Only $($fail -join ',') to the same command" }

# Consolidated summary: the latest report of every account found in -OutDir.
# Runs in a throwaway container (no network, no credentials); only -OutDir is writable.
if (-not $NoSummary -and $ok.Count -gt 0) {
    $name = 'RESUMEN-aws-security-audit-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.md'
    docker run --rm --network none --entrypoint python3 -v "${Here}:/skill:ro" -v "${OutPath}:/out" `
        amazon/aws-cli:latest -I /skill/summarize.py /out "/out/$name" | Out-Null
    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $OutPath $name))) {
        Write-Output "[batch] summary: $(Join-Path $OutPath $name)"
        docker run --rm --network none --entrypoint python3 -v "${Here}:/skill:ro" -v "${OutPath}:/out" `
            amazon/aws-cli:latest -I /skill/enrich.py --out-dir /out/ampliados "/out/$name" | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Output "[batch] extended summary: $(Join-Path $OutPath "ampliados\$name")" }
        else { Warn "aws-security-audit: WARN: enrich.py failed on the summary; the plain summary is still saved" }
    } else {
        Warn "aws-security-audit: WARN: summarize.py failed; the per-account reports are still saved"
    }
}
Write-Output "[batch] reports in $OutPath"
if ($fail.Count -gt 0) { exit 1 }
exit 0
