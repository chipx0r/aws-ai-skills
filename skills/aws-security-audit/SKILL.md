---
name: aws-security-audit
description: >
  Layer 2 skill: account-agnostic AWS security-posture audit using AWS's own
  services as primary source (Security Hub, GuardDuty, IAM Access Analyzer,
  Trusted Advisor, IAM credential report) across all regions, plus CLI
  fallback checks (CloudTrail, S3 public access, open SGs, IMDSv1, root and
  password policy, Budgets). Strictly read-only; disabled services are
  coverage gaps. One account per session. Uses `aws-cli-connect` (key +
  secret only); ships collect.sh + analyze.py; Spanish markdown report.
  Trigger for "run a security audit on AWS account X", "audita la seguridad
  de AWS", "check AWS security posture", or similar.
argument-hint: "[ExpectedAccountId, AccessKeyIdSource, SecretAccessKeySource, optional DefaultRegion, optional Categories]"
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
2. `AccessKeyIdSource` / `SecretAccessKeySource` — the AKIA key pair (the
   only auth method `aws-cli-connect` accepts).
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

They are copied into the container on each run (they're small), so edits
to the skill take effect immediately.

## Step 0 — Gather session inputs (ask, don't guess)

- **Account id** (12 digits) — required. Never reuse a previous session's.
- **Key pair source** (env vars, or the CSV the console downloads). Must be
  `AKIA…`; if the user offers SSO/role/session tokens, stop — not supported.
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
Remove-Item $Host_ -Recurse -Force   # raw JSON may contain sensitive inventory; keep only if the user asks
```

Then give the user a short summary (counts, top High items, main gaps) and
the report path. Don't paste raw findings JSON into chat.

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
- Credentials only via `aws-cli-connect` (stdin → `~/.aws/credentials`);
  never print the secret, the credentials file, or the full key id.
- One container per audited account (`awsaudit-<account-id>`); always pass
  `ExpectedAccountId`.
- Single account per session. If Organizations shows a management account,
  report it as Info — don't pivot into member accounts.
- Delete the raw run directory after saving the report unless the user asks
  to keep it.
- Never `docker stop`/`rm` the container as part of a routine run.

## Contract for higher layers / callers

1. `ExpectedAccountId` — required, no default.
2. `AccessKeyIdSource` + `SecretAccessKeySource` — long-term AKIA key pair.
3. Optional `DefaultRegion` (default `us-east-1`).
4. Optional `Categories` subset (`native`, `fallback`) — default both.
5. Report folder — required, no default.
