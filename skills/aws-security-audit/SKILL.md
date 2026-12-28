---
name: aws-security-audit
description: >
  Layer 2 skill: account-agnostic AWS security-posture audit using AWS's own
  services as primary source (Security Hub, GuardDuty, IAM Access Analyzer,
  Trusted Advisor, IAM credential report) across all regions, plus CLI
  fallback checks (CloudTrail, S3 public access, open SGs, IMDSv1, root and
  password policy, Budgets). Strictly read-only; disabled services are
  coverage gaps. One account per session. Uses `aws-cli-connect` (key +
  secret, or `aws login`); ships collect.sh + analyze.py, plus run.ps1 (Windows) and
  run.sh (Linux/bash); Spanish markdown report.
  Trigger for "run a security audit on AWS account X", "audita la seguridad
  de AWS", "check AWS security posture", or similar.
argument-hint: "[ExpectedAccountId, AccessKeyIdSource + SecretAccessKeySource or Login, optional DefaultRegion, optional Categories]"
license: MIT
---

# AWS Security Audit (Layer 2 — general-purpose, account-agnostic)

Standing, repeatable security-posture audit for **one AWS account per
session**. The account and key are **session inputs**, never hardcoded.

Strategy: instead of re-implementing dozens of checks, the audit **reads
what AWS's native security services already evaluated**, and only adds a
small set of CLI checks for blind spots and for accounts where those
services are off.

Container mechanics (create/reuse/restart, one-time auth, identity check)
are handled by the **`aws-cli-connect`** base skill, in the
`aws-cli-connect` folder next to this skill's own folder
(`$env:USERPROFILE\.claude\skills\aws-cli-connect\SKILL.md` in a personal
install) — read and follow its Step 1, supplying:

1. `ContainerName` = `awsaudit-<account-id>` — one container per audited
   account, so findings, credentials and mounts never bleed across clients.
2. `AccessKeyIdSource` / `SecretAccessKeySource` — the AKIA key pair; or
   `Login` when the user asks to sign in with `aws login` (see "Signing in
   with `aws login`" below).
3. `ExpectedAccountId` = `<account-id>` — **required here** (abort on mismatch).
4. `DefaultRegion` — default `us-east-1` (Trusted Advisor, Budgets, Cost
   Explorer and the credential report are global/us-east-1).
5. `DataMountPoints` = `@(@{ Host = "$env:TEMP\awsaudit-<account-id>-data"; Container = "/data" })`.

Never reuse another skill's container (e.g. `awsincident-*`) or mount dir.

## Files shipped with this skill

| File | Runs | Purpose |
|---|---|---|
| `scripts/collect.sh` | inside container | All AWS calls (read-only). Writes `raw/**.json`, `coverage.tsv` (check, region, status, detail) and `meta.json`. Regions in parallel. |
| `scripts/analyze.py` | inside container | Offline. Normalizes, de-duplicates and scores → `findings.json` + `report.md` (Spanish). No AWS calls. |
| `scripts/enrich.py` | inside container | Offline. Writes an **extended copy** of `report.md`: a prioritized action plan, and per finding type what it means, why it is a risk, what to do, a read-only check, an example fix and FSBP/CIS references; plus how to close each coverage gap. `report.md` is not modified. No AWS calls. |
| `scripts/summarize.py` | Linux host (`python3 -I`, stdlib only), or a throwaway container on Windows | Offline. Consolidated `RESUMEN-*.md` of several accounts from the reports saved in one folder: findings by severity and account, most repeated High findings, coverage per check. No AWS calls. |
| `scripts/run_audit.sh` | Linux host (bash) | Batch: calls `run.sh` once per account of a credentials file, in parallel, then `summarize.py`. See "Several accounts in one batch". |
| `scripts/run_audit.ps1` | Windows host (PowerShell) | Same batch for Windows: calls `run.ps1` once per account, then runs `summarize.py` in a throwaway container. |
| `scripts/run.ps1` | Windows host (PowerShell) | Steps 1–3 in one command, same flow as `run.sh`. See "Windows script". |
| `scripts/run.sh` | Linux host (bash) | Steps 1–3 in one command: connect → collect → analyze → save the report → delete the raw data. See "Linux / bash". |

They are copied into the container on each run (they're small), so edits
to the skill take effect immediately.

## Step 0 — Gather session inputs (ask, don't guess)

- **Account id** (12 digits) — required. Never reuse a previous session's.
- **Key pair source** (env vars, or the CSV the console downloads). Must be
  `AKIA…`; if the user offers SSO/role/session tokens, stop — not supported.
  If the user prefers `aws login` to a key, use `-Login` instead.
- **Default region** (optional, default `us-east-1`).
- **Categories** (optional): `native`, `fallback` — default both.
- **Report folder** — where to save the final report. Ask; there is no
  default.
- Recommended key permissions: AWS-managed **`SecurityAudit`** +
  **`ViewOnlyAccess`** policies. If something is missing the check is
  reported as `denied` in the gaps table — never ask for or use broader
  write permissions to "fix" it.

## Step 1 — Ensure the per-account container is running

```powershell
$AccountId = "<12-digit account id>"
$ContainerName = "awsaudit-$AccountId"
$ExpectedAccountId = $AccountId
$DefaultRegion = "us-east-1"
$AccessKeyIdSource = { <caller-supplied> }
$SecretAccessKeySource = { <caller-supplied, never printed> }
$DataMountPoints = @(@{ Host = "$env:TEMP\awsaudit-$AccountId-data"; Container = "/data" })
# ...then run aws-cli-connect Step 1 verbatim with these values.
```

## Step 2 — Run the collector and the analyzer

```powershell
$Skill = "$env:USERPROFILE\.claude\skills\aws-security-audit"   # adjust if the skill is installed elsewhere
$Run = "run-" + (Get-Date -Format "yyyyMMdd-HHmmss")
$Categories = "native fallback"   # or a subset
docker exec $ContainerName mkdir -p /opt/awsaudit
docker cp "$Skill\scripts\collect.sh" "${ContainerName}:/opt/awsaudit/collect.sh"
docker cp "$Skill\scripts\analyze.py" "${ContainerName}:/opt/awsaudit/analyze.py"
docker exec $ContainerName sh -c "sed -i 's/\r$//' /opt/awsaudit/*"   # CRLF from Windows
docker exec $ContainerName bash /opt/awsaudit/collect.sh "/data/$Run" $DefaultRegion $Categories.Split(' ')
docker exec $ContainerName python3 /opt/awsaudit/analyze.py "/data/$Run"
# Optional extended copy (explanations + recommendations): /data/$Run/ampliado/report.md
docker cp "$Skill\scripts\enrich.py" "${ContainerName}:/opt/awsaudit/enrich.py"
docker exec $ContainerName sh -c "sed -i 's/\r$//' /opt/awsaudit/enrich.py"
docker exec $ContainerName python3 /opt/awsaudit/enrich.py --out-dir "/data/$Run/ampliado" "/data/$Run/report.md"
```

Give `collect.sh` a command timeout of at least 10 minutes (or run it in
the background): it touches every enabled region (~30+), typically 3–10
minutes. Tunables (pass with `docker exec -e`):
`AUDIT_PARALLEL` (regions in parallel, default 4), `SH_MAX` (max Security
Hub findings per region, default 2000), `S3_MAX` (max buckets inspected,
default 300). A throttled/failed call never aborts the run; it becomes a
row in `coverage.tsv`. `collect.sh` exits 2 only when the identity check
fails; otherwise it exits 0.

### What is collected

**Native (primary)** — per enabled region unless noted:

| Service | Calls | Notes |
|---|---|---|
| Security Hub | `describe-hub`, `get-enabled-standards`, `get-findings` (ACTIVE, NEW/NOTIFIED, CRITICAL/HIGH/MEDIUM; PASSED controls dropped in `analyze.py`) | Main source of control-level findings (FSBP/CIS). |
| GuardDuty | `list-detectors`, `get-detector`, `list-findings` (not archived), `get-findings` | Active threats. |
| IAM Access Analyzer | `list-analyzers`, `list-findings-v2` (ACTIVE) | External/public access to resources. |
| Trusted Advisor | `trustedadvisor list-recommendations --pillar security` (us-east-1) | Needs Business/Enterprise support for full coverage. |
| IAM credential report | `generate-credential-report` + `get-credential-report` (global) | **The single documented exception** to pure read-only: it generates a report and changes no configuration. |
| Organizations | `describe-organization` | Info only; never audits member accounts. |

**Fallback (minimal CLI checks)**: CloudTrail trails + status (multi-region
logging), S3 account and bucket Block Public Access + policy status, security
groups open to `0.0.0.0/0`/`::/0` on sensitive ports (attached vs. unused
ENIs), EC2 IMDSv1 + instance profile, IAM account summary (root keys/MFA) and
password policy, Budgets and Cost Anomaly monitors.

## Step 3 — Report

`analyze.py` writes `/data/<run>/report.md` with: executive summary (counts
by severity and top High risks), a **coverage matrix** per service/region
(✅ ok · ❌ not enabled · 🔒 denied · ⚠️ error · — n/a), findings grouped
by category (A0 services not enabled, A1–A5 native services, B1–B6 CLI
checks, Info), and a **coverage-gaps** table. Severity mapping: Security Hub
label as-is (CRITICAL→High), GuardDuty ≥7 High / ≥4 Medium, CLI checks per
rule. When a CLI finding duplicates a Security Hub control it is marked
`dup_of` and not double-counted.

Save it for the user and clean the raw data:

```powershell
$Host_ = "$env:TEMP\awsaudit-$AccountId-data\$Run"
$Dest = "<report folder the user chose>\aws-security-audit-$AccountId-$(Get-Date -Format yyyyMMdd).md"
Copy-Item "$Host_\report.md" $Dest
if (Test-Path "$Host_\ampliado\report.md") {   # extended copy from enrich.py
    $Ext = New-Item -ItemType Directory (Join-Path (Split-Path $Dest) "ampliados") -Force
    Copy-Item "$Host_\ampliado\report.md" (Join-Path $Ext (Split-Path -Leaf $Dest))
}
Remove-Item $Host_ -Recurse -Force   # raw JSON may contain sensitive inventory; keep only if the user asks
```

The extended report has the same findings as `report.md`, plus generic
explanations and recommendations from a fixed catalog in `enrich.py`. Its
remediation commands are **examples for the account owner**: never run
them. Its notes marked as hypothesis are not verified by the audit; say so
if you quote them. A finding type that is not in the catalog only gets the
remediation text that `analyze.py` already gave it.

Then give the user a short summary (counts, top High items, main gaps) and
the report path. Don't paste raw findings JSON into chat.

## Windows script — `scripts/run.ps1`

`scripts/run.ps1` runs Steps 1–3 in one command (Windows PowerShell 5.1 and
PowerShell 7). Prefer it to pasting the snippets of Steps 1–3. Step 0
(gather the inputs, ask for the report folder) and the safety rules still
apply. It calls `aws-cli-connect`'s `scripts\connect.ps1`, which must be
installed next to this skill (override with the `AWS_CLI_CONNECT` env var).

```powershell
$Skill = "$env:USERPROFILE\.claude\skills\aws-security-audit"   # adjust if installed elsewhere
& "$Skill\scripts\run.ps1" -Account "<12-digit account id>" `
  -KeyIdEnv <VAR_WITH_KEY_ID> -SecretEnv <VAR_WITH_SECRET> `
  -Region us-east-1 -Categories "native fallback" `
  -OutDir "<report folder the user chose>"
if ($LASTEXITCODE -ne 0) { throw "aws-security-audit failed" }
# or -Csv C:\path\accessKeys.csv instead of the two env parameters,
# or -CredentialsFile FILE (section [<account id>]).
# If the container is already authenticated, the key parameters can be omitted.
```

Run it in the background or with a timeout of at least 15 minutes. It
uses the container `awsaudit-<account>` and the data folder
`%TEMP%\awsaudit-<account>-data`, runs `collect.sh` and `analyze.py` inside
the container, saves
`<OutDir>\aws-security-audit-<account>-<timestamp>.md` (plus
`.coverage.tsv`), saves the extended copy from `enrich.py` under
`<OutDir>\ampliados\` with the same file name, and deletes the raw run
folder unless `-KeepRaw`. `-OutDir` is required. The tunables `AUDIT_PARALLEL`, `SH_MAX` and
`S3_MAX` are read from the environment.

## Linux / bash — `scripts/run.sh`

On a Linux host, `scripts/run.sh` runs Steps 1–3 in one command. Step 0
(gather the inputs, ask for the report folder) still applies, and so do
the safety rules. It needs the `aws-cli-connect` skill next to this one
(it calls its `scripts/connect.sh`; override the path with the
`AWS_CLI_CONNECT` env var).

```bash
SKILL="$HOME/.claude/skills/aws-security-audit"   # adjust if installed elsewhere
bash "$SKILL/scripts/run.sh" --account "<12-digit account id>" \
  --key-id-env <VAR_WITH_KEY_ID> --secret-env <VAR_WITH_SECRET> \
  --region us-east-1 --categories "native fallback" \
  --out-dir "<report folder the user chose>"
# or --csv /path/to/accessKeys.csv instead of the two env options,
# or --credentials-file ~/.aws-audit/credentials (section [<account id>]).
# If the container is already authenticated, the key options can be omitted.
```

Run it in the background or with a timeout of at least 15 minutes. What
it does:

1. **Container** — `connect.sh` with `--container awsaudit-<account>`,
   `--expected-account <account>`, `--mount
   ~/.cache/awsaudit-<account>-data:/data` (mode 700) and
   `--packages "jq findutils python3"`.
2. **Collect + analyze** — copies `collect.sh` and `analyze.py` into the
   container and runs both there, like the PowerShell Step 2. Then it
   gives the run folder back to the host user with `chown` (the mount is
   written as root).
3. **Save** — copies the report to
   `<out-dir>/aws-security-audit-<account>-<timestamp>.md` (plus
   `.coverage.tsv`), saves the extended copy from `enrich.py` under
   `<out-dir>/ampliados/` with the same file name, and deletes the raw run
   folder, unless `--keep-raw`.

`--out-dir` is required: there is no default report folder. The tunables
`AUDIT_PARALLEL`, `SH_MAX` and `S3_MAX` are read from the environment. The
host needs `python3` only with `--csv` or `--credentials-file`.

## Signing in with `aws login` (instead of a key)

Only when the user asks for it. Add `-Login` to `run.ps1` (`--login` to
`run.sh`) and give no key parameter:

```powershell
& "$Skill\scripts\run.ps1" -Account "<12-digit account id>" -Login -OutDir "<report folder>"
```

- When a sign-in is needed (first run, or the session ended after its 12
  hours), the run stops with `LOGIN REQUIRED:` and a `docker exec -it
  awsaudit-<account> aws login --remote` command. Ask the user to run it
  in their own terminal, then run the same command again. Never ask for
  the code in the chat. The details are in `aws-cli-connect`.
- Pass `-Login` on **every** run of that container, also when it is
  already signed in: without it the script expects a key and stops.
- The session has the permissions of the person who signed in, usually
  more than `SecurityAudit` + `ViewOnlyAccess`. The audit stays read-only
  because `collect.sh` only reads; this makes the read-only rule below
  more important, not less.
- The batch scripts (`run_audit.*`) do not take it: a sign-in per account
  cannot run unattended. Run the accounts one by one.

## Several accounts in one batch — `scripts/run_audit.sh` / `run_audit.ps1`

Use it only when the user asks to audit several accounts at once and has
one credentials file with a section per account. It keeps the
one-account-per-run rule: `run.sh` (or `run.ps1`) is called once per
account, so each account gets its own container, data folder, report and
log, and a failure in one account does not stop the others.

Windows (PowerShell 5.1 and 7), same behavior and the same rules as the
bash version below:

```powershell
$Skill = "$env:USERPROFILE\.claude\skills\aws-security-audit"   # adjust if installed elsewhere
& "$Skill\scripts\run_audit.ps1" -CredentialsFile "<credentials file>" `
  -OutDir "<report folder the user chose>" -Jobs 4
# -Only "ID,ID"   audit only these accounts (e.g. to repeat the ones that failed)
# -NoSummary      skip the consolidated summary
# -Categories "native fallback" and -KeepRaw are passed to every account
if ($LASTEXITCODE -ne 0) { "at least one account failed: see the list above" }
```

It needs no Python on the host: the summary runs in a throwaway
`amazon/aws-cli` container with no network and no credentials, where only
the report folder is writable. It starts one child PowerShell per account.

Linux (bash):

```bash
SKILL="$HOME/.claude/skills/aws-security-audit"   # adjust if installed elsewhere
bash "$SKILL/scripts/run_audit.sh" --credentials-file ~/.aws-audit/credentials \
  --out-dir "<report folder the user chose>" --jobs 4
# --only ID,ID   audit only these accounts (e.g. to repeat the ones that failed)
# --no-summary   skip the consolidated summary
```

- Section names must be `[<12-digit account id>]` or `[<id>_<suffix>]`;
  other sections are ignored with a warning. The script reads only the
  section **names**; never open or print the file yourself.
- `--account`, `--profile`, `--region` and the other key options are
  refused: they come from each section (`region` key, else `us-east-1`).
- Run it in the background: it takes as long as the slowest account.
  Per-account logs go to `<out-dir>/logs/<timestamp>/<account>.log`. Exit
  code 1 means at least one account failed; the output lists them and the
  `--only` list to repeat them.
- At the end it runs `summarize.py` over `<out-dir>` and writes
  `RESUMEN-aws-security-audit-<timestamp>.md`, plus an extended copy in
  `<out-dir>/ampliados/` with recommendations at organization level. The
  summary uses the **latest report of every account found in the folder**,
  including accounts from earlier runs: use one folder per client.
- The bash version needs `python3` on the host; the PowerShell version
  does not.

To build the summary alone on Linux, over reports that already exist:
`python3 -I "$SKILL/scripts/summarize.py" "<report folder>"`.

## Re-running periodically

No built-in scheduler. The user re-invokes it each time (fresh account + key
per session). A scheduled automation is only set up if the user explicitly
asks for it, since it implies unattended recurring access to the account.

## Safety rules

- **Read-only.** Only `describe`/`list`/`get` calls, plus the documented
  `iam generate-credential-report` exception. Never enable a service
  (Security Hub, GuardDuty, Access Analyzer, Config…), create an analyzer,
  archive/update findings, or change any resource.
- A disabled service or missing permission is a **coverage gap**, never a
  clean bill of health, and never something to self-fix or escalate.
- Credentials only via `aws-cli-connect` (stdin → `~/.aws/credentials`, or
  its `aws login`); never print the secret, the credentials file, or the
  full key id, and never ask for the login code in the chat.
- One container per audited account (`awsaudit-<account-id>`); always pass
  `ExpectedAccountId`.
- Single account per session. If Organizations shows a management account,
  report it as Info — don't pivot into member accounts.
- Delete the raw run directory after saving the report unless the user asks
  to keep it.
- Never `docker stop`/`rm` the container as part of a routine run.

## Contract for higher layers / callers

1. `ExpectedAccountId` — required, no default.
2. `AccessKeyIdSource` + `SecretAccessKeySource` — long-term AKIA key pair;
   or `Login`.
3. Optional `DefaultRegion` (default `us-east-1`).
4. Optional `Categories` subset (`native`, `fallback`) — default both.
5. Report folder — required, no default.
