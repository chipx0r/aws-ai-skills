---
name: aws-security-incident
description: >
  Layer 2 skill: AWS forensics for an attacker who entered via an EC2 app
  and exfiltrated DB data (RDS/Aurora or DB on EC2), across one or several
  accounts / an Organization. Rebuilds vector, credential theft, DB access,
  exfiltration and timeline using ONLY AWS data: CloudTrail, CloudWatch,
  VPC Flow Logs, ALB/WAF/Resolver, RDS, GuardDuty, SSM. NEVER enters EC2 and
  NEVER modifies AWS (hard read-only guard). Uses `aws-cli-connect`; ships
  ir_collect/ir_analyze/ir_merge; sha256 chain of custody; Spanish report.
  Trigger for "investiga el incidente en AWS", "rastrea al atacante",
  "sacaron datos de la base de datos", "forense AWS", or similar.
argument-hint: "[ExpectedAccountId, AccessKeyIdSource + SecretAccessKeySource or Login, Region, Start, End, App instance ids, DB ids, optional log groups/IOCs]"
license: MIT
---

# AWS Security Incident — EC2 app breach → DB exfiltration (Layer 2)

Investigates **one incident in one AWS account** per case. Container
mechanics come from the **`aws-cli-connect`** base skill, in the
`aws-cli-connect` folder next to this skill's own folder
(`$env:USERPROFILE\.claude\skills\aws-cli-connect\SKILL.md` in a personal
install) — follow its Step 1 with:

1. `ContainerName` = `awsincident-<account-id>` (never share with
   `awsaudit-*` or other clients).
2. `AccessKeyIdSource` / `SecretAccessKeySource` — AKIA key pair; or
   `Login` when the user asks to sign in with `aws login` (read "Signing
   in with `aws login`" below first).
3. `ExpectedAccountId` = `<account-id>` — required.
4. `DefaultRegion` = the region where the app and DB live.
5. `DataMountPoints` = `@(@{ Host = "$env:USERPROFILE\aws-incident-cases\<account-id>"; Container = "/cases" })`
   — a **persistent** evidence folder (one sub-folder per case), never under
   `%TEMP%` and **never deleted** by this skill.

## Hard rules (non-negotiable)

1. **Zero changes to AWS.** No create/put/update/delete/modify/start/stop/
   attach/authorize/tag/enable — not even "to collect better evidence"
   (e.g. enabling flow logs, data events, GuardDuty, creating snapshots or
   Athena tables). Missing sources are reported as **gaps**.
2. **Never enter an instance.** No `ssm start-session`, `ssm send-command`,
   EC2 Instance Connect, SSH/RDP, `get-console-output`/screenshot,
   `get-password-data`. SSM is used only to read *history*
   (`describe-sessions --state History`, `list-commands`).
3. **No secret or data reads.** No `secretsmanager get-secret-value`, `ssm
   get-parameter(s)`, `s3api get-object` of business data, no DB connections.
   The only S3 downloads are log objects (CloudTrail/flow/ALB) into the case
   folder.
4. Every AWS call goes through `ir_collect.py`'s guard: a **closed
   allow-list** (`ALLOW`) of the exact `(service, operation)` pairs the
   collector uses — no prefix rule, because `get-`/`describe-`/`batch-get-`
   also cover data and secret reads (`ssm get-parameter-history`,
   `dynamodb get-item`, `lambda get-function`, `glue get-connection`,
   `ec2 describe-instance-attribute --attribute userData`, …). It also
   refuses `--endpoint-url`, `--profile`, `--cli-input-json`, `--debug` and
   similar options. S3 is limited to `s3 ls s3://…` and exactly
   `s3 cp s3://<bucket>/[prefix/]AWSLogs/[o-…/]<acct>/{CloudTrail|vpcflowlogs|elasticloadbalancing}/… <case>/raw/… --recursive --only-show-errors`.
   An ad-hoc query is allowed only if it is already in `ALLOW` and passes
   the same option checks; otherwise **don't run it** — ask the user to run
   it themselves if they decide to. Adding an operation to `ALLOW` is a code
   change: only with the user's explicit OK, and only read operations that
   return metadata or logs, never data or secrets.
5. Containment is only **recommended** in the report, never executed.
6. Never paste raw evidence (log lines with PII, full request bodies,
   secrets) into chat; summarize and point to files.

Recommended key permissions: AWS-managed **`ReadOnlyAccess`** (plus
`SecurityAudit` if available). Note that `ReadOnlyAccess` can read secrets
and S3 objects — the skill's guard is what prevents that; prefer a key whose
policy additionally **denies** `secretsmanager:GetSecretValue`,
`ssm:GetParameter*`, `ssm:StartSession`, `ssm:SendCommand`,
`ec2-instance-connect:*` and `s3:GetObject` except on the log buckets. Missing
permissions show up as `denied` gaps.

> The investigator's own API calls are recorded in CloudTrail. The analyzer
> excludes them by ARN, and `commands.log` documents each one.

### Signing in with `aws login` (instead of a key)

Only when the user asks for it. Run `aws-cli-connect`'s `connect.ps1` with
`-Login` (`connect.sh --login`) and no key parameter, on every call. When
a sign-in is needed the script stops with `LOGIN REQUIRED:` and a `docker
exec -it awsincident-<account> aws login --remote` command: ask the user
to run it in their own terminal, then run the script again. Never ask for
the code in the chat. The session ends after at most 12 hours.

Tell the user these two things **before** they sign in, and let them
decide between a key and a login:

- **The identity that signs in is excluded from the analysis.** The
  analyzer drops every event of the investigator's ARN, so the attacker's
  activity is hidden if they used that same identity. Sign in with an
  identity made for the investigation, never with a user or role that
  could be part of the incident, and never with root. After `scope`, show
  the user `investigator_arn` from `sources.json`.
- **The session has that person's permissions**, usually more than
  `ReadOnlyAccess`. The collector's allow-list still blocks every write
  and every secret read; the deny policy recommended above cannot be
  attached to a console session the way it is to a dedicated key.

## Files shipped with this skill

| File | Runs | Purpose |
|---|---|---|
| `scripts/ir_collect.py` | inside container | Phases `scope` → `evidence` → `pivot`. Read-only allow-list guard, `commands.log`, `gaps.tsv`, `manifest.sha256`. |
| `scripts/ir_analyze.py` | inside container | Offline correlation → `analysis/{report.md, findings.json, iocs.json, timeline.csv}`. No AWS calls. |
| `scripts/ir_merge.py` | throwaway container (no creds) | Cross-account only: merges the `analysis/` of 2+ cases into one timeline/IOC/finding set. No AWS calls. |

## Step 0 — Case intake (ask, don't guess)

Ask the user for, at minimum:

- **Account id**, **region**, and the key pair source.
- **Time window** (UTC) — from the earliest suspected activity (or a few days
  before) until now/containment. Wider is better; caps protect volume.
- **App EC2 instance id(s)** and the **DB**: RDS/Aurora identifier(s), or the
  EC2 id(s) if the DB runs on EC2.
- Optional but valuable: CloudWatch log groups with the app/web server logs,
  known attacker IPs/indicators, known-legit egress/office IPs, DB IPs if the
  DB is outside the app VPC.

Then write `case.json` in the case folder:

```json
{
  "case_id": "INC-2026-001",
  "region": "us-east-1",
  "start": "2026-10-01T00:00:00Z",
  "end": "2026-10-31T23:59:59Z",
  "instances": ["i-0123456789abcdef0"],
  "db_instances_ec2": [],
  "rds": ["prod-db"],
  "log_groups": ["/app/nginx/access", "/app/api"],
  "known_ips": [],
  "db_ips": [],
  "iocs": {"ips": [], "access_keys": [], "user_agents": [], "domains": [], "strings": []},
  "caps": {"events": 20000, "flow": 300000, "logs": 50000, "s3_mb": 2048, "db_log_mb": 512}
}
```

| Key | Meaning |
|---|---|
| `instances` | App EC2 ids (entry point). Their role credentials are the #1 thing to trace. |
| `rds` / `db_instances_ec2` | DB as RDS/Aurora (instance or cluster id) or as EC2. |
| `log_groups` | App logs. If omitted, `scope` proposes heuristic candidates — **confirm with the user**. |
| `known_ips` | Legit IPs (offices, partners, other NATs) — excluded from IOCs. |
| `db_ips` | Extra DB IPs when RDS ENIs aren't visible (e.g. other VPC/account). |
| `iocs` | Confirmed indicators for the `pivot` phase. |
| `ct_s3` | `true` to force reading trail logs from S3 even inside 90 days. |
| `pivot_start` / `pivot_end` | Optional wider window for the pivot. |
| `caps` | Volume limits; hitting one is reported as a `truncated` gap. |
| `app_ips` | App IPs **as the DB sees them** when the app lives in another account (see *Cross-account*). |
| `linked` | Cross-account link to the other case(s): one object `{"account", "case_id", "instances", "roles"}` or a **list** of them (AWS Organization, N accounts). |
| `known_accounts` | Legit external accounts (partners, vendors) — their CloudTrail calls are Low instead of High. **Don't** list org member accounts here (it would hide lateral movement). |
| `org_accounts` | Extra org member ids when `organizations list-accounts` isn't readable (member key). Calls from them are Medium "otra subcuenta". |
| `org_read` | `true` if the key is a delegated admin for Organizations (lets `scope` list accounts/SCPs from a non-management account). |
| `ct_buckets` / `flow_buckets` | Log-archive mode: `[{"bucket", "prefix", "org_id", "accounts":[…], "regions":[…], "bucket_region"}]` — central CloudTrail / flow-log objects of the listed accounts. |
| `investigator_arns` | ARNs of the investigation keys of the **other** accounts of the case, so they're excluded when they show up in a central/org trail. |

## Step 1 — Container

```powershell
$AccountId = "<12-digit>"; $CaseId = "<INC-...>"
$ContainerName = "awsincident-$AccountId"
$ExpectedAccountId = $AccountId
$DefaultRegion = "<region>"
$AccessKeyIdSource = { <caller-supplied> }
$SecretAccessKeySource = { <caller-supplied, never printed> }
$CasesRoot = "$env:USERPROFILE\aws-incident-cases\$AccountId"
$CaseDir = "$CasesRoot\$CaseId"          # host path
$C = "/cases/$CaseId"                    # same folder inside the container
New-Item -ItemType Directory $CaseDir -Force | Out-Null
$DataMountPoints = @(@{ Host = $CasesRoot; Container = "/cases" })
# ...run aws-cli-connect Step 1 verbatim, or its scripts\connect.ps1 with
# -Container/-Region/-ExpectedAccount, the key parameters (or -Login) and -Mount "${CasesRoot}:/cases".
# Then write $CaseDir\case.json (UTF-8).
$Skill = "$env:USERPROFILE\.claude\skills\aws-security-incident"   # adjust if the skill is installed elsewhere
docker exec $ContainerName mkdir -p /opt/ir
docker cp "$Skill\scripts\ir_collect.py" "${ContainerName}:/opt/ir/"
docker cp "$Skill\scripts\ir_analyze.py" "${ContainerName}:/opt/ir/"
docker exec $ContainerName sh -c "sed -i 's/\r$//' /opt/ir/*.py"
```

One container per account; each case is a sub-folder of the mounted
`$CasesRoot`, so new cases need no container change. All later commands use
`$C` (container path of the case).

## Step 2 — `scope` (map the blast radius and the available evidence)

```powershell
docker exec $ContainerName python3 /opt/ir/ir_collect.py $C scope
```

Collects: identity/regions; instances (ENIs, private/public IPs, SGs,
IMDS mode, instance profile → roles); RDS/Aurora (endpoints, SGs, RDS ENIs
via `requester-id=amazon-rds`, CloudWatch log exports, log files); **role
policies** (what stolen instance credentials could do); NAT gateway EIPs
(legit egress); VPC endpoints; trails (logging, multi-region, data events,
CloudWatch integration); flow logs on VPC/subnets/ENIs (format &
destination); log groups (+ heuristic app-log candidates); ALBs fronting the
instances (access logs, WAF logging); Route 53 Resolver query logs;
GuardDuty detectors per region. Output: `raw/scope/sources.json`.

**Checkpoint with the user:** show the source coverage (what exists / what
doesn't), the IMDS mode and role permissions, and the candidate log groups;
confirm `log_groups` and DB ids in `case.json` before continuing.

## Step 3 — `evidence`

```powershell
docker exec $ContainerName python3 /opt/ir/ir_collect.py $C evidence
```

(Large windows can take 10+ minutes: run it with a long command timeout or in
the background.)

| Source | What |
|---|---|
| CloudTrail Event History | All write events in every region; everything done with the instances' role session (`Username=<instance-id>`) in every region; events on the instances/DB and from `rds`, `secretsmanager`, `ssm`, `signin` (region + us-east-1). 90-day limit → gap if exceeded. |
| Trail logs | CloudWatch group filtered by instance/DB/role names; otherwise S3 objects per day (data events, >90 days, or `ct_s3`). Org trails (`o-…` prefix) handled. |
| VPC Flow Logs | App + DB ENIs (CloudWatch per-ENI stream, or S3 plain-text per day). Parquet/Hive → `unsupported` gap. |
| App logs | Log groups filtered for SQLi/SSRF/IMDS/RCE/LFI/scanner patterns. |
| DB logs | RDS CloudWatch exports or `download-db-log-file-portion` (error/general/slow/audit/postgres). |
| RDS | Events (14-day API limit), manual snapshots + **sharing attributes**, export tasks to S3. |
| Metrics | EC2 NetworkOut/In/CPU, RDS NetworkTransmitThroughput/ReadThroughput/ReadIOPS/Connections/CPU, NAT BytesOut — window **and** 7-day baseline. |
| GuardDuty | Findings updated since `start`, all regions with a detector. |
| SSM | Session and command **history** for the instances. |
| ALB / Resolver / WAF | ALB access logs (S3), DNS queries from the app IPs, WAF BLOCK events. |

## Step 4 — `analyze`, confirm IOCs, `pivot`, re-analyze

```powershell
docker exec $ContainerName python3 /opt/ir/ir_analyze.py $C
```

The analyzer correlates and flags:

- **Credential theft:** calls signed with the instance role from IPs that
  aren't the instance, its NAT EIPs, `known_ips` or AWS-internal → stolen
  IMDS credentials (SSRF/RCE). Lists temp keys (`ASIA…`) and user agents.
- **Sensitive API calls:** RDS snapshot/copy/share/export/restore/replica,
  secret reads, IAM persistence, instance access (SSM, Instance Connect, key
  pairs, user data), S3/EBS exposure, anti-forensics (StopLogging,
  DeleteFlowLogs, GuardDuty changes, log deletion), console logins,
  AccessDenied bursts (enumeration).
- **Entry vector:** attack patterns in app/ALB logs, WAF blocks, public
  clients hitting admin ports.
- **DB access:** DB→app volume spikes (5-min buckets vs median), hosts other
  than the app reaching the DB, dump/recon/auth-failure lines in DB logs.
- **Exfiltration:** app → public IP bytes (≥10 MB Medium, ≥100 MB High),
  shared/exported snapshots, rare DNS domains, metric spikes (>3× baseline).
- Candidate IOC IPs with a score and sources (`analysis/iocs.json`).

Review `analysis/report.md` with the user, **confirm the IOCs** (drop
legit IPs → add them to `known_ips`), put the confirmed ones in
`case.json.iocs` (IPs, stolen `ASIA…` keys, user agents, domains, strings),
then:

```powershell
docker exec $ContainerName python3 /opt/ir/ir_collect.py $C pivot
docker exec $ContainerName python3 /opt/ir/ir_analyze.py $C
```

Each pivot round goes to `raw/pivotN`: everything each stolen key did in
every region, plus IOC searches across trail, app, **all** flow-log
(lateral movement), Resolver, WAF and RDS log groups. Repeat while new
indicators appear.

## Cross-account — app and DB in different AWS accounts (or an AWS Organization)

One case = one account, so a split incident is run as **two linked cases
with the same `CaseId`**, each with its own key, container and folder
(both containers can run at the same time; never point a container at the
other account's folder):

| | App account (A) | DB account (B) |
|---|---|---|
| Container | `awsincident-<A>` | `awsincident-<B>` |
| Folder | `aws-incident-cases\<A>\<CaseId>` | `aws-incident-cases\<B>\<CaseId>` |
| `instances` | app EC2 ids | `[]` |
| `rds` / `db_instances_ec2` | `[]` | DB ids |
| `db_ips` | DB IPs as the app sees them | — (auto from RDS ENIs) |
| `app_ips` | — | app IPs as the DB sees them |
| `linked` | `{"account":"<B>","case_id":…}` | `{"account":"<A>","case_id":…,"instances":[app ids],"roles":[app role names]}` |

1. Run `scope` in **both** accounts (in parallel is fine).
2. Read both `raw/scope/sources.json` (+ `network/peering_*`, `tgw_attachments`,
   `vpc_endpoints`, `endpoint_services`) and fill the IP mapping according to
   the path between accounts:
   - **VPC peering / Transit Gateway:** A.`db_ips` = B's RDS ENI private IPs;
     B.`app_ips` = A's app private IPs.
   - **PrivateLink (NLB in B):** A.`db_ips` = the interface-endpoint ENI IPs in A;
     B.`app_ips` = the NLB's private IPs in B (the DB never sees the app IP —
     state it as a gap).
   - **Public endpoint over Internet:** A.`db_ips` = DB public IP; B.`app_ips` =
     A's NAT EIPs / app public IPs.
   B.`linked.roles` = role names from A's `sources.json.roles`: calls signed by
   A's instance role inside B (direct resource access or AssumeRole chains)
   are then traced as instance-role calls, and calls from any non-declared
   account are flagged High (`known_accounts` lowers legit ones).
3. `evidence` + `ir_analyze.py` in both. Then merge on the host:

   ```powershell
   $Root = "$env:USERPROFILE\aws-incident-cases"
   New-Item -ItemType Directory "$Root\_cross\$CaseId" -Force | Out-Null
   # Throwaway container: no credentials, cases mounted read-only, only _cross is writable.
   docker run --rm --entrypoint python3 `
     -v "${Skill}:/skill:ro" -v "$Root\<A>\${CaseId}:/in/A:ro" -v "$Root\<B>\${CaseId}:/in/B:ro" `
     -v "$Root\_cross\${CaseId}:/out" amazon/aws-cli /skill/scripts/ir_merge.py /out /in/A /in/B
   ```

   `_cross\<CaseId>\report.md` ranks IPs/keys seen in **both** accounts first
   and has the combined timeline (column `account`).
4. Confirmed IOCs go into **both** `case.json` → `pivot` + analyze in both →
   merge again.
5. One final `INFORME-<CaseId>.md` in `_cross\<CaseId>\` (path app → DB across
   accounts), plus each case keeps its own evidence and manifest.

### AWS Organization (N member accounts)

Same model, scaled: **one AKIA key (or one `aws login`) + container + case
folder per account** (no AssumeRole between accounts). Typical case set:

| Case | Account | case.json highlights | Why |
|---|---|---|---|
| App | app member account | `instances`, `db_ips`, `linked:[…]` | entry point, stolen role |
| DB | DB member account | `rds`, `app_ips`, `linked:[{app account, instances, roles}]` | DB access, snapshots |
| Log-archive | log-archive account | no instances/DB; `ct_buckets` (+ `flow_buckets`) with `org_id` and the involved `accounts`; `linked:[…all…]`; `app_ips`/`known_ips` | the **organization trail** usually lives here and member keys can't read it |
| Security (optional) | GuardDuty/Security Hub delegated admin | no instances/DB | GuardDuty findings of **all** members |
| Management (optional) | management account | `org_read` not needed | account list, SCPs, delegated admins, `OrganizationAccountAccessRole` use |

- `scope` records the org (`raw/scope/org/`) and whether
  `OrganizationAccountAccessRole` exists in each account.
- The analyzer compares each event's caller account with its
  `recipientAccountId`. Every cross-account call is grouped as
  caller → target. The severity depends on who the caller is:
  - A linked or org account is Medium, labeled
    "otra subcuenta de la organización — posible movimiento lateral".
  - An account listed in `known_accounts` is Low.
  - Any other account is High.
- These are also flagged as High: cross-account `AssumeRole` calls made by
  an instance role, and any use of `OrganizationAccountAccessRole`.
- Keep central downloads small: list only the **involved** accounts and
  regions in `ct_buckets`/`flow_buckets`; `caps.s3_mb` still applies
  (`truncated` gap if hit). Flow logs in S3 must be plain-text, non-Hive.
- Put every other case's `investigator_arn` (from its `sources.json`) in
  `investigator_arns` of the log-archive case, or our own reads in the other
  accounts show up as foreign activity.
- `ir_merge.py` takes all N cases and de-duplicates events that appear both
  in a member case and in the central trail. Log-archive and
  security/management cases are **observers**: they mark an IOC as
  "trail central: sí" (corroborated) but never count as another account
  or add score twice. Only member cases (app/DB) count toward "seen in >1
  account". IPs seen only in the central trail are listed separately.
- Member keys usually get `denied` on `organizations list-accounts`; that's
  expected (fill `org_accounts` by hand or use the management case).

## Step 5 — Final report

Write the final narrative, **in Spanish**, to `$CaseDir\INFORME-<CaseId>.md`,
building on `analysis/report.md`. Sections:

1. Executive summary (what happened, impact, current status).
2. Initial vector — hypothesis + evidence + confidence level (high/medium/low).
3. Timeline (UTC) of the key milestones.
4. DB access and the data probably extracted (tables/volume), and **which
   way** it left (app→Internet, shared snapshot, export to S3, etc.).
5. Credential use and persistence (keys, roles, users created).
6. Scope: other resources/regions touched.
7. Confirmed IOCs.
8. **Evidence gaps** and how they affect the conclusions.
9. Containment/eradication recommendations — **not executed**.

Give the user a short chat summary (no raw log lines). The case folder (raw
evidence, `manifest.sha256`, `commands.log`) is kept; tell the user where it
is and that it contains sensitive data.

## Linux / bash

On a Linux host the steps, rules and files are the same; only the shell
changes. The container comes from `aws-cli-connect`'s `scripts/connect.sh`:

```bash
ACCOUNT="<12-digit>"; CASE_ID="<INC-...>"; REGION="<region>"
CONTAINER="awsincident-$ACCOUNT"
CASES_ROOT="$HOME/aws-incident-cases/$ACCOUNT"
CASE_DIR="$CASES_ROOT/$CASE_ID"          # host path
C="/cases/$CASE_ID"                      # same folder inside the container
SKILL="$HOME/.claude/skills/aws-security-incident"   # adjust if installed elsewhere
mkdir -p "$CASE_DIR"; chmod 700 "$HOME/aws-incident-cases" "$CASES_ROOT"
bash "$HOME/.claude/skills/aws-cli-connect/scripts/connect.sh" \
  --container "$CONTAINER" --region "$REGION" --expected-account "$ACCOUNT" \
  --key-id-env <VAR_WITH_KEY_ID> --secret-env <VAR_WITH_SECRET> \
  --mount "$CASES_ROOT:/cases" --packages python3
# or --login instead of the two key options (see "Signing in with `aws login`").
# Then write "$CASE_DIR/case.json" (UTF-8).
docker exec "$CONTAINER" mkdir -p /opt/ir
docker cp "$SKILL/scripts/ir_collect.py" "$CONTAINER:/opt/ir/"
docker cp "$SKILL/scripts/ir_analyze.py" "$CONTAINER:/opt/ir/"
docker exec "$CONTAINER" sh -c "sed -i 's/\r\$//' /opt/ir/*.py"
```

The evidence folder is persistent: never under `/tmp` or `~/.cache`, and
never deleted by this skill. Steps 2–4 are the same commands in bash:

```bash
docker exec "$CONTAINER" python3 /opt/ir/ir_collect.py "$C" scope      # Step 2
docker exec "$CONTAINER" python3 /opt/ir/ir_collect.py "$C" evidence   # Step 3
docker exec "$CONTAINER" python3 /opt/ir/ir_analyze.py "$C"            # Step 4
docker exec "$CONTAINER" python3 /opt/ir/ir_collect.py "$C" pivot      # after confirming IOCs
docker exec "$CONTAINER" chown -R "$(id -u):$(id -g)" "$C"             # after EVERY phase
```

The container writes into the bind mount as root, so run the `chown` after
every phase; otherwise the host user can't edit `case.json` or read the
evidence. `chown` changes no file content, so `manifest.sha256` stays valid.

Cross-account merge (throwaway container, no credentials, cases read-only):

```bash
ROOT="$HOME/aws-incident-cases"; A="<account A>"; B="<account B>"
mkdir -p "$ROOT/_cross/$CASE_ID"
docker run --rm --entrypoint sh \
  -v "$SKILL:/skill:ro" -v "$ROOT/$A/$CASE_ID:/in/A:ro" -v "$ROOT/$B/$CASE_ID:/in/B:ro" \
  -v "$ROOT/_cross/$CASE_ID:/out" amazon/aws-cli -c \
  "python3 /skill/scripts/ir_merge.py /out /in/A /in/B && chown -R $(id -u):$(id -g) /out"
# N accounts: add one -v "$ROOT/<X>/$CASE_ID:/in/X:ro" per case and list /in/X at the end.
```

## Limits to state explicitly in the report

- Without CloudTrail **data events**, S3/DynamoDB object reads are invisible.
- Without DB audit/general logs, *which* rows/tables were read can only be
  inferred from volume (flow logs, RDS metrics).
- Without flow logs, exfiltration volume relies on CloudWatch metrics
  (aggregate, no destination IP).
- Event History covers only 90 days and management events; RDS events 14
  days; log-group retention may have already expired data (see
  `sources.json.retention`).
- CloudWatch filter matching is token-based; the analyzer re-checks matches,
  but absence of a hit is not proof of absence.

## Contract for higher layers / callers

1. `ExpectedAccountId`, and `AccessKeyIdSource` + `SecretAccessKeySource`
   (AKIA only) or `Login`.
2. `case.json` with at least `region`, `start`, `end`, and `instances` and/or
   `rds`/`db_instances_ec2` (cross-account: one side may be empty, plus `linked`).
3. A persistent `CaseDir`. The skill never deletes it and never modifies AWS.
