<#
.SYNOPSIS
aws-cli-connect - Step 1 for Windows (PowerShell 5.1 and 7): ensure a
long-running amazon/aws-cli daemon container exists, is authenticated with ONE
long-term IAM access key (AKIA + secret), or with `aws login --remote`
(-Login), and points at the expected account.
Idempotent: cheap when the container is already up and authenticated.

.DESCRIPTION
Same behavior as connect.sh. The secret goes into the container through stdin,
is never printed, never passed as an argument and never written to a host
file. The container runs with --rm: stopping it wipes the credentials.
Output: one line "identity: <arn>" on success. Exit code 1 on any failure.

.PARAMETER Container
Daemon container name, unique per client/account.
.PARAMETER Region
Default region, e.g. us-east-1.
.PARAMETER ExpectedAccount
12-digit account id. The script fails if the key belongs to another account.
.PARAMETER KeyIdEnv
NAME of the environment variable that holds the Access Key ID.
.PARAMETER SecretEnv
NAME of the environment variable that holds the Secret Access Key.
.PARAMETER Csv
The accessKeys.csv file the AWS console downloads.
.PARAMETER CredentialsFile
AWS-style INI credentials file (NOT the host's ~\.aws\credentials). Only the
section given in -ProfileName is read. A section with aws_session_token is
refused.
.PARAMETER ProfileName
Section of -CredentialsFile to use.
.PARAMETER Mount
One or more bind mounts as "HOST_DIR:CONTAINER_DIR", e.g. "C:\data\x:/data".
Only applied when the container is created.
.PARAMETER Packages
rpm packages to install INSIDE the container if missing, e.g. "jq findutils".
.PARAMETER Rotate
Rewrite the credentials of an existing container (same account only). With
-Login: sign in again.
.PARAMETER Login
Instead of an access key, sign in with `aws login --remote` inside the
container (short-term credentials, valid up to 12 hours). Interactive: the
user opens a URL and pastes a code, so the script must run in the user's own
terminal when a sign-in is needed. Cannot be combined with a key source.

.EXAMPLE
.\connect.ps1 -Container awsaudit-123456789012 -Region us-east-1 -ExpectedAccount 123456789012 -KeyIdEnv CLIENTX_AWS_ACCESS_KEY_ID -SecretEnv CLIENTX_AWS_SECRET_ACCESS_KEY -Mount "$env:TEMP\clientx-aws-data:/data"
#>
[CmdletBinding()]
param(
    [string]$Container,
    [string]$Region,
    [string]$ExpectedAccount,
    [string]$KeyIdEnv,
    [string]$SecretEnv,
    [string]$Csv,
    [string]$CredentialsFile,
    [string]$ProfileName,
    [string[]]$Mount = @(),
    [string]$Packages = '',
    [switch]$Rotate,
    [switch]$Login
)

function Die([string]$Message) {
    [Console]::Error.WriteLine("aws-cli-connect: ERROR: $Message")
    exit 1
}

if ($Container -cnotmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]+$') { Die "-Container missing or invalid" }
if ($Region -cnotmatch '^[a-z]{2}(-[a-z]+)+-[0-9]$') { Die "-Region missing or invalid: $Region" }
if ($ExpectedAccount -and $ExpectedAccount -cnotmatch '^[0-9]{12}$') { Die "-ExpectedAccount must be 12 digits" }
if ($Packages -cnotmatch '^[a-zA-Z0-9 ._+-]*$') { Die "-Packages contains invalid characters" }

$sources = 0
if ($Csv) { $sources++ }
if ($KeyIdEnv -or $SecretEnv) { $sources++ }
if ($CredentialsFile -or $ProfileName) { $sources++ }
if ($sources -gt 1) { Die "give only one key source: -Csv, -KeyIdEnv/-SecretEnv or -CredentialsFile/-ProfileName" }
if ($Login -and $sources -gt 0) { Die "-Login cannot be combined with a key source" }
if ($CredentialsFile -or $ProfileName) {
    if (-not ($CredentialsFile -and $ProfileName)) { Die "-CredentialsFile and -ProfileName go together" }
    if ($ProfileName -cnotmatch '^[A-Za-z0-9_.@-]+$') { Die "-ProfileName has invalid characters" }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Die "docker is not installed" }
docker info *> $null
if ($LASTEXITCODE -ne 0) { Die "cannot reach the Docker daemon (is Docker Desktop running?)" }

$mountArgs = @()
foreach ($m in $Mount) {
    $i = $m.LastIndexOf(':')
    if ($i -lt 2) { Die "-Mount must be HOST_DIR:CONTAINER_DIR" }
    $hostDir = $m.Substring(0, $i)
    $ctrDir = $m.Substring($i + 1)
    if ($ctrDir -cnotmatch '^/[A-Za-z0-9_./-]*$') { Die "-Mount must be HOST_DIR:CONTAINER_DIR (container dir must start with /)" }
    New-Item -ItemType Directory -Path $hostDir -Force | Out-Null
    $hostDir = (Resolve-Path -LiteralPath $hostDir).Path
    $mountArgs += @('--mount', "type=bind,source=$hostDir,target=$ctrDir")
}

$needAuth = [bool]$Rotate
$state = docker inspect -f '{{.State.Running}}' $Container 2>$null
if ($LASTEXITCODE -ne 0) {
    # The image ENTRYPOINT is `aws`: it MUST be overridden to keep a daemon alive.
    docker run --rm -d --name $Container --entrypoint sleep @mountArgs amazon/aws-cli:latest infinity | Out-Null
    if ($LASTEXITCODE -ne 0) { Die "could not create container $Container" }
    $needAuth = $true
} elseif ("$state".Trim() -eq 'false') {
    docker start $Container | Out-Null
}
docker exec $Container sh -c 'test -s ~/.aws/credentials'
$hasKey = ($LASTEXITCODE -eq 0)
if ($Login) {
    # One method per container: a key in ~/.aws/credentials would win over the login session.
    if ($hasKey) { Die "container $Container already holds an access key; use another container name for -Login" }
    docker exec $Container sh -c "mkdir -p ~/.aws && touch ~/.aws/.login-mode && aws configure set region $Region && aws configure set output json"
    if ($LASTEXITCODE -ne 0) { Die "could not set the region in $Container" }
    if (-not $needAuth) {
        docker exec $Container aws sts get-caller-identity *> $null   # fails when the session expired (12 h)
        $needAuth = ($LASTEXITCODE -ne 0)
    }
    if ($needAuth) {
        # The user pastes the code from the browser: it needs a real terminal.
        if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) {
            Die "LOGIN REQUIRED: the user must run this in their own terminal, then run this script again: docker exec -it $Container aws login --remote"
        }
        docker exec -it $Container aws login --remote
        if ($LASTEXITCODE -ne 0) { Die "aws login failed in $Container" }
        $needAuth = $false
    }
} else {
    docker exec $Container sh -c 'test -e ~/.aws/.login-mode'
    if ($LASTEXITCODE -eq 0) { Die "container $Container was signed in with -Login; use another container name for an access key" }
    if (-not $hasKey) { $needAuth = $true }
}

if ($needAuth) {
    $keyId = ''
    $secret = ''
    if ($Csv) {
        if (-not (Test-Path -LiteralPath $Csv -PathType Leaf)) { Die "cannot read $Csv" }
        $row = Import-Csv -LiteralPath $Csv | Select-Object -First 1
        $keyId = "$($row.'Access key ID')"
        $secret = "$($row.'Secret access key')"
        Remove-Variable row
    } elseif ($CredentialsFile) {
        if (-not (Test-Path -LiteralPath $CredentialsFile -PathType Leaf)) { Die "cannot read $CredentialsFile" }
        $credPath = (Resolve-Path -LiteralPath $CredentialsFile).Path
        $hostCreds = Join-Path $env:USERPROFILE '.aws\credentials'
        if ($credPath -ieq $hostCreds) {
            Die "do not use the host's ~\.aws\credentials; use a dedicated file such as ~\.aws-audit\credentials"
        }
        # Only the requested section is read.
        $section = $null
        $found = $false
        $vals = @{}
        foreach ($line in [System.IO.File]::ReadAllLines($credPath)) {
            $l = $line.Trim()
            if ($l -match '^\[(.+)\]$') {
                $section = $Matches[1].Trim()
                if ($section -ceq $ProfileName) { $found = $true }
                continue
            }
            if ($section -ceq $ProfileName -and $l -match '^([^=#;\s]+)\s*=\s*(.*)$') {
                $vals[$Matches[1].ToLowerInvariant()] = $Matches[2].Trim()
            }
        }
        if (-not $found) { Die "profile [$ProfileName] not found in $CredentialsFile" }
        if ($vals['aws_session_token']) {
            Die "profile [$ProfileName] has aws_session_token (temporary credentials are not supported)"
        }
        $keyId = "$($vals['aws_access_key_id'])"
        $secret = "$($vals['aws_secret_access_key'])"
        Remove-Variable vals
    } elseif ($KeyIdEnv -and $SecretEnv) {
        $keyId = "$([Environment]::GetEnvironmentVariable($KeyIdEnv))"
        $secret = "$([Environment]::GetEnvironmentVariable($SecretEnv))"
    } else {
        Die "give -Csv FILE, -KeyIdEnv VAR + -SecretEnv VAR, or -CredentialsFile FILE + -ProfileName NAME"
    }
    $keyId = $keyId -replace '\s', ''
    $secret = $secret -replace '\s', ''
    if ($keyId -cnotmatch '^AKIA[A-Z0-9]{16}$') {
        Die "Access Key ID must be a long-term IAM user key (AKIA + 16 chars). ASIA/STS or other formats are not supported."
    }
    if ($secret.Length -ne 40) { Die "Secret Access Key looks malformed (expected 40 chars)" }

    # stdin only. PowerShell adds a CR when it pipes to a native command, and Windows
    # PowerShell 5.1 adds a UTF-8 BOM when the console is UTF-8 (the AWS CLI then fails
    # with "Unable to parse config file"): `tr` and `sed` drop both.
    "[default]`naws_access_key_id = $keyId`naws_secret_access_key = $secret`n" |
        docker exec -i $Container sh -c "umask 077 && mkdir -p ~/.aws && tr -d '\r' | sed '1s/^\xEF\xBB\xBF//' > ~/.aws/credentials"
    $writeRc = $LASTEXITCODE
    Remove-Variable keyId, secret
    if ($writeRc -ne 0) { Die "could not write the credentials into $Container" }
    docker exec $Container sh -c "aws configure set region $Region && aws configure set output json"
    if ($LASTEXITCODE -ne 0) { Die "could not set the region in $Container" }
}

# Identity (Arn/Account are not secrets). get-caller-identity needs no IAM permission.
$acct = docker exec $Container aws sts get-caller-identity --query Account --output text
if ($LASTEXITCODE -ne 0) {
    if ($Login) { Die "AWS rejected the login session (the IAM identity needs the SignInLocalDevelopmentAccess policy; run again with -Rotate to sign in again)" }
    Die "AWS rejected the credentials (InvalidClientTokenId = unknown/inactive key; SignatureDoesNotMatch = wrong secret)"
}
$acct = "$acct".Trim()
if ($ExpectedAccount -and $acct -ne $ExpectedAccount) {
    Die "container $Container is authenticated to account $acct, expected $ExpectedAccount. Refusing to continue."
}

$pkgList = @($Packages -split '\s+' | Where-Object { $_ })
if ($pkgList.Count -gt 0) {
    docker exec $Container rpm -q @pkgList *> $null
    if ($LASTEXITCODE -ne 0) {
        $pk = $pkgList -join ' '
        docker exec $Container sh -c "(command -v dnf >/dev/null && dnf -y -q install $pk) || yum -y -q install $pk" | Out-Null
        if ($LASTEXITCODE -ne 0) { Die "could not install '$pk' inside $Container" }
    }
}

$arn = docker exec $Container aws sts get-caller-identity --query Arn --output text
Write-Output "identity: $("$arn".Trim())"
exit 0
