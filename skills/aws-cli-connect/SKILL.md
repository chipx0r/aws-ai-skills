---
name: aws-cli-connect
description: >
  Layer 1 base skill: generic mechanics for a long-running `amazon/aws-cli`
  Docker daemon container (`sleep infinity`, reused across calls) that runs
  any `aws` command against any account. ONLY auth: IAM access key (AKIA) +
  secret, written once to the container's ~/.aws/credentials via stdin
  (never args, never -e, never printed). No SSO, host profiles, STS tokens
  or roles. Handles create/reuse, identity check, docker exec and an
  optional concurrency semaphore. Layer 2 skills delegate here. Trigger for
  "spin up an AWS docker connector", "aws cli daemon container", or
  "connect to AWS with an access key and secret".
argument-hint: "[ContainerName, AccessKeyIdSource, SecretAccessKeySource, DefaultRegion, optional ExpectedAccountId, optional DataMountPoints]"
license: MIT
---

# AWS CLI Connect (Layer 1 — base mechanics)

Reusable, credential-and-account-agnostic base layer for talking to AWS
through a single persistent `amazon/aws-cli` Docker **daemon container**,
instead of a fresh container per command. It does not know which client,
AWS account, or key to use — callers (Layer 2 skills, one per
client/account) always supply:

1. `ContainerName` — daemon container name, **chosen by the caller** so
   different clients/accounts never share a container.
2. `AccessKeyIdSource` — PowerShell scriptblock yielding the Access Key ID
   (e.g. `{ $env:CLIENTX_AWS_ACCESS_KEY_ID }`).
3. `SecretAccessKeySource` — PowerShell scriptblock yielding the Secret
   Access Key, without printing it (e.g. `{ $env:CLIENTX_AWS_SECRET_ACCESS_KEY }`
   or `{ (Import-Csv $env:CLIENTX_AWS_KEYS_CSV).'Secret access key' }` for
   the CSV the AWS console downloads).
4. `DefaultRegion` — e.g. `us-east-1`. Written to `~/.aws/config`; any
   command can still override it with `--region`.
5. `ExpectedAccountId` — optional but strongly recommended 12-digit account
   id; Step 1 aborts if the key resolves to a different account.
6. `DataMountPoints` — optional array of `{Host, Container}` bind-mount
   pairs for scratch/input/output files.

## Auth policy — access key + secret ONLY

This layer deliberately supports **one** auth method: a long-term IAM user
access key (`AKIA` + 16 chars) and its secret. Reject anything else and
stop to ask the caller:

- `ASIA...` keys (temporary STS credentials needing `AWS_SESSION_TOKEN`) —
  not supported.
- AWS SSO / IAM Identity Center, `aws configure sso`, `aws login`, assumed
  roles via `role_arn`/`source_profile`, credential_process, web identity,
  or mounting the host's `~/.aws` directory — not supported.
- Missing key id or secret — never guess or fall back to another source.

**Isolation rule:** the container bakes in exactly one identity. Never
reuse the same `ContainerName` (or its host mount dirs / lock dir) across
different clients or AWS accounts.

## Why the entrypoint must be overridden

The image's `ENTRYPOINT` is `/usr/local/bin/aws`, so
`docker run amazon/aws-cli sleep infinity` would run `aws sleep infinity`
and fail. Override it (the image does ship `sh`, `bash`, `sleep`, `cat`;
it runs as `root`, `HOME=/root`, workdir `/aws`):

```powershell
docker run --rm -d --name $ContainerName --entrypoint sleep amazon/aws-cli:latest infinity
```

## Why credentials go in via stdin (and never via `-e`)

- `docker run -e AWS_SECRET_ACCESS_KEY=...` / `docker exec -e ...` puts the
  secret on the host command line **and** `docker run -e` stores it
  permanently in `docker inspect` (`.Config.Env`) for anyone with Docker
  access.
- `aws configure set aws_secret_access_key <secret>` puts it on a process
  command line inside the container.
- Piping the credentials file content through `docker exec -i ... cat >`
  keeps it off every command line and out of container metadata; the file
  is created with `umask 077` (mode `0600`). Since the container is started
  with `--rm`, stopping it deletes the credentials with it.

## Prerequisites (check once, don't repeat every call)

- Docker must be available (`docker --version`).
- The caller has supplied both source expressions, a region, and
  (ideally) the expected account id. If not, stop and ask.

## Step 1 — Ensure the daemon container is running and authenticated (idempotent)

Run before every command batch; cheap if the container already exists.

```powershell
# Inputs supplied by the caller:
$ContainerName = "<container name, unique per client/account>"
$AccessKeyIdSource = { <expression yielding the AKIA... key id> }
$SecretAccessKeySource = { <expression yielding the secret, never printed> }
$DefaultRegion = "<e.g. us-east-1>"
$ExpectedAccountId = "<12-digit account id, or $null>"
$DataMountPoints = @(
    # zero or more of these, e.g.:
    @{ Host = "$env:TEMP\<client>-aws-data"; Container = "/data" }
)

$mountArgs = @()
foreach ($m in $DataMountPoints) {
    New-Item -ItemType Directory -Path $m.Host -Force | Out-Null
    $mountArgs += @("--mount", "type=bind,source=$($m.Host),target=$($m.Container)")
}

$needsAuth = $false
$null = docker inspect -f "{{.State.Running}}" $ContainerName 2>$null
if ($LASTEXITCODE -ne 0) {
    # Doesn't exist — create it (entrypoint MUST be overridden, see above).
    docker run --rm -d --name $ContainerName --entrypoint sleep @mountArgs `
      amazon/aws-cli:latest infinity | Out-Null
    $needsAuth = $true
}
if (-not $needsAuth) {
    # Existing container: re-auth only if the credentials file is missing.
    docker exec $ContainerName sh -c 'test -s ~/.aws/credentials'
    $needsAuth = ($LASTEXITCODE -ne 0)
}

if ($needsAuth) {
    $keyId = "$(& $AccessKeyIdSource)".Trim()
    $secret = "$(& $SecretAccessKeySource)".Trim()
    if ($keyId -notmatch '^AKIA[A-Z0-9]{16}$') {
        throw "Access Key ID must be a long-term IAM user key (AKIA + 16 chars). ASIA/STS or other formats are not supported."
    }
    if ($secret.Length -ne 40) { throw "Secret Access Key looks malformed (expected 40 chars)." }

    "[default]`naws_access_key_id = $keyId`naws_secret_access_key = $secret`n" |
      docker exec -i $ContainerName sh -c 'umask 077 && mkdir -p ~/.aws && cat > ~/.aws/credentials'
    Remove-Variable keyId, secret

    docker exec $ContainerName sh -c "aws configure set region $DefaultRegion && aws configure set output json"
}

# Verify identity (Arn/Account/UserId are not secrets; safe to show).
$identity = docker exec $ContainerName aws sts get-caller-identity --output json | ConvertFrom-Json
if (-not $identity) { throw "Credentials rejected by AWS (see error above). Ask the caller to check the key pair." }
if ($ExpectedAccountId -and $identity.Account -ne $ExpectedAccountId) {
    throw "Container $ContainerName is authenticated to account $($identity.Account), expected $ExpectedAccountId. Refusing to continue."
}
```

Notes:
- `InvalidClientTokenId` → key id unknown/deleted/inactive;
  `SignatureDoesNotMatch` → wrong secret. Report plainly; don't retry blindly.
- `aws sts get-caller-identity` needs no IAM permission, so it works even
  for a minimally-privileged key.

## Rotating / replacing the key pair

To rotate (same client/account) without recreating the container, re-run
just the `if ($needsAuth) { ... }` block with `$needsAuth = $true` — it
overwrites `~/.aws/credentials`. Then re-verify identity. Never use this to
switch a container to a **different** client/account — create a separate
container instead.

## Step 2 — Run an aws command

```powershell
docker exec $ContainerName aws <service> <operation> [--region <r>] --output json
```

For shell features (pipes, `&&`, globbing) use `bash -c "..."`. For JSON
inputs, policies, or anything with quotes that break through `bash -c`,
write it to a file inside a mounted `DataMountPoints` directory and use the
CLI's `file://` syntax:

```powershell
$fileName = "input_$([guid]::NewGuid().ToString('N')).json"
$hostPath = Join-Path $DataMountPoints[0].Host $fileName
$containerPath = "$($DataMountPoints[0].Container)/$fileName"
[System.IO.File]::WriteAllText($hostPath, $content, (New-Object System.Text.UTF8Encoding($false)))
try {
    docker exec $ContainerName aws <service> <operation> --cli-input-json "file://$containerPath"
} finally {
    Remove-Item $hostPath -ErrorAction SilentlyContinue
}
```

Tips:
- Add `--no-cli-pager` (or set `AWS_PAGER=""`) if a command ever tries to
  page; under non-TTY `docker exec` it normally doesn't.
- Use `--query` (JMESPath) to trim output before it reaches the host.
- Global services (IAM, Organizations, STS) ignore region; regional ones
  (EC2, Lambda, …) only see `DefaultRegion` unless you pass `--region` or
  loop over `aws ec2 describe-regions --query "Regions[].RegionName" --output text`.

## Optional: concurrency-slot semaphore (for shared-container load)

If a caller expects many concurrent invocations against the same daemon
container and wants to cap its own concurrency (e.g. to leave headroom for
manual `docker exec -it` debug shells or to stay under AWS API throttling),
use this generic lock-file semaphore. The caller chooses `LockDir` (unique
per client) and `MaxSlots`.

```powershell
$LockDir = "<e.g. $env:TEMP\<client>-aws-locks>"
$MaxSlots = <e.g. 8>

New-Item -ItemType Directory -Path $LockDir -Force | Out-Null
$slotPath = $null
$slotHandle = $null
$deadline = (Get-Date).AddSeconds(60)

while (-not $slotHandle) {
    for ($i = 1; $i -le $MaxSlots; $i++) {
        $candidate = Join-Path $LockDir "slot-$i.lock"
        if ((Test-Path $candidate) -and ((Get-Item $candidate).LastWriteTime -lt (Get-Date).AddMinutes(-10))) {
            Remove-Item $candidate -ErrorAction SilentlyContinue  # reclaim stale lock
        }
        try {
            $slotHandle = [System.IO.File]::Open($candidate, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            $slotPath = $candidate
            break
        } catch { }
    }
    if (-not $slotHandle) {
        if ((Get-Date) -gt $deadline) { throw "All $MaxSlots slots for $LockDir are busy. Try again shortly." }
        Start-Sleep -Seconds 2
    }
}

try {
    # ... run the docker exec command(s) here ...
} finally {
    $slotHandle.Close()
    Remove-Item $slotPath -ErrorAction SilentlyContinue
}
```

## Manual debug shells (for the user, not the skill)

Because the container is long-lived and already authenticated, the user
can attach their own shell alongside the skill's automated commands:

```powershell
docker exec -it <ContainerName> bash
```

Manual shells are **not** subject to the concurrency-slot semaphore.

## Safety rules

- Access Key ID + Secret Access Key is the **only** accepted auth method.
  Reject `ASIA`/session-token credentials, SSO, role assumption, and
  mounting the host's `~/.aws` — stop and ask instead.
- Never pass the secret via `docker run -e`, `docker exec -e`,
  `aws configure set aws_secret_access_key`, or any command-line argument —
  only via stdin into `~/.aws/credentials` as in Step 1.
- Never print the secret, the credentials file, `aws configure export-credentials`
  output, or the full Access Key ID to chat or command output
  (`aws configure list` masks both and is fine to show).
- Never write the secret to a host file. If a caller's source is a CSV/file
  on disk, read it in the scriptblock; don't copy it into a mount dir.
- Always verify identity after (re)auth, and enforce `ExpectedAccountId`
  when supplied, so a container never silently points at the wrong account.
- Never mix clients/accounts: unique `ContainerName`, mount dirs, and lock
  dir per client/account.
- Always clean up per-call temp files in `DataMountPoints` directories and
  release any concurrency-slot lock in `finally`.
- Never `docker stop`/`docker rm` a daemon container as part of a routine
  command — only recreate it if `docker inspect` shows it's genuinely gone.
  (Stopping it intentionally is the way to wipe its credentials, since it
  runs with `--rm` — only do that on explicit user request.)
- If Docker isn't running or AWS rejects the key, report that plainly and
  ask the user rather than guessing.
- Read-only by default against whatever AWS resources are queried, unless
  the caller/user explicitly asked for a write — this is a mechanics layer;
  the read/write policy itself is enforced by the Layer 2 skill.

## Contract for higher layers

Any skill that delegates here must supply:
1. `ContainerName` — unique daemon container name for this client/account.
2. `AccessKeyIdSource` and `SecretAccessKeySource` — scriptblocks yielding
   a long-term `AKIA...` key id and its secret, without printing either.
3. `DefaultRegion`.
4. `ExpectedAccountId` — optional (recommended) 12-digit account id guard.
5. `DataMountPoints` — optional array of `{Host, Container}` bind-mount
   pairs (omit if no file exchange is needed).
6. The `aws` command(s) to run.
7. Optionally, `LockDir` and `MaxSlots` for the concurrency-slot semaphore.
