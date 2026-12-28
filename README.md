# aws-ai-skills

Agent skills (Claude Code `SKILL.md` format) for working with Amazon Web
Services. Each skill is a self-contained folder under [skills](skills) and
can be installed on its own.

## Skills

| Skill | What it does |
|---|---|
| [aws-cli-connect](skills/aws-cli-connect) | Runs any `aws` command against any AWS account through one long-running Docker container, authenticated with an IAM access key and secret |
| [aws-security-audit](skills/aws-security-audit) | Runs a read-only security-posture audit of one account from AWS's own security services (Security Hub, GuardDuty, Access Analyzer, Trusted Advisor) plus CLI checks for the blind spots. Writes a report and an extended copy with an action plan; can audit several accounts in one batch with a consolidated summary |
| [aws-security-incident](skills/aws-security-incident) | Read-only forensics for an attacker who entered through an app on EC2 and took data out of its database: entry vector, credential theft, exfiltration and timeline |

More AWS skills will be added here over time. The GCP counterparts are in
[chipx0r/gcp-ai-skills](https://github.com/chipx0r/gcp-ai-skills).

## Requirements

- An agent that loads `SKILL.md` skills, such as Claude Code.
- Docker, with its daemon running.
- A Windows host with PowerShell (Windows PowerShell 5.1 or PowerShell 7),
  or a Linux host with bash. Each skill has its steps for both: PowerShell
  snippets and `.ps1` scripts for Windows, a "Linux / bash" section and
  `.sh` scripts for Linux. The bash scripts use GNU tools and were not
  written for macOS.
- Whatever each skill lists in its own section below.

The scripts for each platform:

| Task | Windows | Linux |
|---|---|---|
| Create or reuse the container and authenticate | `aws-cli-connect/scripts/connect.ps1` | `aws-cli-connect/scripts/connect.sh` |
| Audit one account, start to finish | `aws-security-audit/scripts/run.ps1` | `aws-security-audit/scripts/run.sh` |
| Audit every account of a credentials file | `aws-security-audit/scripts/run_audit.ps1` | `aws-security-audit/scripts/run_audit.sh` |

`aws-security-incident` has no wrapper script: the agent runs its phases
one by one, with the commands of its `SKILL.md`.

## Install

Only the folders under [skills](skills) are skills; the rest of the
repository (this README, the license) is not installed.

With the `skills` CLI, pick one skill by name. `-g` installs it in your
personal skills folder instead of the current project:

```bash
npx skills add chipx0r/aws-ai-skills --skill aws-cli-connect -g
```

To see what the repository offers without installing anything:

```bash
npx skills add chipx0r/aws-ai-skills --list
```

Or by hand: clone the repository anywhere and copy the skill folder you
want into your personal skills folder. Keep the folder name unchanged,
because a skill looks for its helper scripts there. If an older copy is
already installed, delete it first.

Windows (PowerShell):

```powershell
git clone https://github.com/chipx0r/aws-ai-skills.git
Copy-Item aws-ai-skills\skills\aws-cli-connect "$env:USERPROFILE\.claude\skills\" -Recurse
```

macOS or Linux:

```bash
git clone https://github.com/chipx0r/aws-ai-skills.git
cp -R aws-ai-skills/skills/aws-cli-connect "$HOME/.claude/skills/"
```

Start a new agent session afterwards so the skill is picked up.

## aws-cli-connect

Runs any `aws` command against any AWS account through one long-running
Docker container, instead of installing the AWS CLI on the host or starting
a new container per command.

It is a **base layer**: it knows the mechanics, not your clients. It does
not hard-code an account, a key or a container name. You, or a small
"Layer 2" skill you write per client or account, supply those.

### What it does

- Creates or reuses an `amazon/aws-cli` daemon container (entrypoint
  overridden to `sleep infinity`) and runs commands in it with
  `docker exec`.
- Authenticates once per container with one of two methods: a long-term
  IAM user access key (`AKIA...`) and its secret (the default), or an
  interactive `aws login --remote` (short-term credentials, up to 12
  hours; you sign in in your own terminal). Temporary STS keys
  (`ASIA...`), SSO, assumed roles and mounting the host's `~/.aws` are
  rejected on purpose.
- Writes the key pair to the container's `~/.aws/credentials` (mode
  `0600`) through stdin, so the secret never appears on a command line,
  in `docker inspect` or in the output.
- Checks the identity with `aws sts get-caller-identity` and, when you
  give the expected 12-digit account ID, refuses to continue on any other
  account.
- Keeps credentials **ephemeral**: the container is created with `--rm`,
  so stopping it, or restarting Docker or the host, discards the key.
- Keeps clients **isolated**: one container name, one set of mount
  directories and one lock directory per client or account, never shared.
- Passes JSON inputs as files (`file://`) through a mounted folder, and
  optionally caps concurrent commands with a lock-file semaphore.
- Ships the "create, authenticate and check" step as one script per
  platform (`connect.ps1`, `connect.sh`), so the agent runs a tested script
  instead of assembling the step from snippets.

### Requirements

- Docker, with its daemon running.
- Windows with PowerShell 5.1 or 7 (`scripts/connect.ps1`, needs no
  Python), or Linux with bash (`scripts/connect.sh`, needs `python3` only
  to read a CSV or a credentials file).
- An IAM user access key and its secret, in one of these places:
  environment variables, the CSV file the AWS console downloads, or an
  AWS-style credentials file with one section per account. Or, with
  `aws login`, an IAM identity with the `SignInLocalDevelopmentAccess`
  managed policy (not available in the GovCloud and China regions).

### Use

Ask the agent for what you need and say where the key pair is, for example:

- "Spin up an AWS CLI container named `acme-aws` with the access key in
  `$env:ACME_AWS_ACCESS_KEY_ID` and the secret in
  `$env:ACME_AWS_SECRET_ACCESS_KEY`, region `us-east-1`, expected account
  `123456789012`, and list the S3 buckets."
- "Connect to AWS with the access key and secret in the CSV at
  `$env:ACME_AWS_KEYS_CSV` and show who I am."

The skill needs:

| Input | Required | Meaning |
|---|---|---|
| `ContainerName` | yes | Daemon container name, unique per client or account |
| `AccessKeyIdSource`, `SecretAccessKeySource` | yes, unless `Login` | PowerShell script blocks that return the key ID and the secret without printing them |
| `DefaultRegion` | yes | Region written to the container's config; any command can override it with `--region` |
| `ExpectedAccountId` | no, recommended | 12-digit account ID the key must belong to |
| `DataMountPoints` | no | Host/container folder pairs for input and output files |
| `LockDir`, `MaxSlots` | no | Enables the concurrency semaphore |

Those are the inputs of the PowerShell snippets in the skill. The scripts
take the same inputs as parameters:

| Input | `connect.ps1` | `connect.sh` |
|---|---|---|
| Container name | `-Container` | `--container` |
| Key from environment variables (their **names**) | `-KeyIdEnv`, `-SecretEnv` | `--key-id-env`, `--secret-env` |
| Key from the console's CSV | `-Csv` | `--csv` |
| Key from a credentials file, one section | `-CredentialsFile`, `-ProfileName` | `--credentials-file`, `--profile` |
| Sign in with `aws login --remote` instead of a key | `-Login` | `--login` |
| Default region | `-Region` | `--region` |
| Expected account | `-ExpectedAccount` | `--expected-account` |
| Bind mount `HOST_DIR:CONTAINER_DIR`, repeatable | `-Mount` | `--mount` |
| Packages to install inside the container if missing | `-Packages` | `--packages` |
| Replace the key of an existing container | `-Rotate` | `--rotate` |

Both print `identity: <arn>` and exit with code 1 on any failure. Example:

```powershell
& "$env:USERPROFILE\.claude\skills\aws-cli-connect\scripts\connect.ps1" -Container acme-aws `
  -Region us-east-1 -ExpectedAccount 123456789012 `
  -KeyIdEnv ACME_AWS_ACCESS_KEY_ID -SecretEnv ACME_AWS_SECRET_ACCESS_KEY
```

```bash
bash ~/.claude/skills/aws-cli-connect/scripts/connect.sh --container acme-aws \
  --region us-east-1 --expected-account 123456789012 \
  --key-id-env ACME_AWS_ACCESS_KEY_ID --secret-env ACME_AWS_SECRET_ACCESS_KEY
```

A credentials file must not be the host's `~/.aws/credentials`, and a
section with an `aws_session_token` is refused. `connect.sh` also refuses
a file that other users can read (it asks for mode `600`); `connect.ps1`
does not check file permissions.

For an account you work with often, write a Layer 2 skill that fixes these
values (container name, key sources, region, account ID, mounts) and
delegates everything else here. The full contract is in the last section of
[SKILL.md](skills/aws-cli-connect/SKILL.md).

### Files

All under [skills/aws-cli-connect](skills/aws-cli-connect):

| File | Purpose |
|---|---|
| [SKILL.md](skills/aws-cli-connect/SKILL.md) | The whole skill: auth policy, steps, snippets, safety rules, contract |
| [scripts/connect.ps1](skills/aws-cli-connect/scripts/connect.ps1) | Windows: create or reuse the container, write the key through stdin, check the identity and the expected account |
| [scripts/connect.sh](skills/aws-cli-connect/scripts/connect.sh) | Linux: the same step, with the same parameters and checks |

### Security notes

- The skill tells the agent never to print the secret, the credentials
  file or the full access key ID, and never to write the secret to a host
  file.
- The key pair lives only inside the container and is deleted with it. To
  discard it, stop the container.
- With a long-term access key, give that IAM user the least privilege the
  work needs. With `aws login`, the session has the permissions of the
  person who signs in.
- The skill tells the agent to stay read-only unless you explicitly ask for
  a write.

## aws-security-audit

A repeatable, read-only security-posture audit of one AWS account. Instead
of re-implementing dozens of checks, it reads what AWS's own security
services already evaluated, across every enabled region, and adds a small
set of CLI checks for the blind spots. The account and the key pair are
asked at the start of each session; nothing is tied to one client.

It is a **Layer 2** skill: it uses `aws-cli-connect` for the container.

### What it does

- **Native services** (primary source), per enabled region: Security Hub
  findings (critical, high and medium), GuardDuty findings, IAM Access
  Analyzer findings; plus Trusted Advisor security checks and the IAM
  credential report (root keys and MFA, console users without MFA, old or
  unused access keys).
- **CLI checks** (gap fillers): CloudTrail multi-region logging, S3 Block
  Public Access and public bucket policies, security groups open to the
  internet on sensitive ports, EC2 instances with IMDSv1 and an instance
  profile, root and password policy, Budgets and Cost Anomaly Detection.
- Runs `collect.sh` inside the container for all AWS calls, with regions
  in parallel, and then `analyze.py` offline to normalize, de-duplicate
  and score the findings.
- Writes a Markdown report with an executive summary, a coverage matrix
  per service and region, the findings by category, and a coverage-gaps
  table. A CLI finding that Security Hub already reports is marked and not
  counted twice.
- Reports a disabled service or a missing permission as a **coverage
  gap**, not as a clean result. It never enables a service to fill the gap.
  For example, when the key cannot read the status of a CloudTrail trail,
  the report says the logging state could not be verified instead of
  saying that no trail is logging.
- Writes an **extended copy** of the report (`enrich.py`) with a
  prioritized action plan and, for each type of finding, what it means,
  why it is a risk, what to do, a read-only command to verify it, an
  example fix and the FSBP/CIS references. It also says which permission
  is missing for each coverage gap. The original report is not modified.
- Runs the whole audit in **one command** (`run.ps1`, `run.sh`): connect,
  collect, analyze, save the reports and delete the raw data.
- Audits **several accounts in one batch** (`run_audit.ps1`,
  `run_audit.sh`) from one credentials file, and writes a consolidated
  summary of all of them. See "Several accounts in one batch" below.

### Requirements

- The `aws-cli-connect` skill, installed next to this one, and Docker.
- A long-term IAM access key (`AKIA…`) and its secret for the account.
  Recommended policies: AWS-managed `SecurityAudit` and `ViewOnlyAccess`.
  Or `aws login` (`-Login` / `--login` in `run.ps1` / `run.sh`; not in the
  batch scripts).
- The host needs no `jq`, and on Windows no Python: the collector, the
  analyzer and the summary run inside `amazon/aws-cli` containers. On
  Linux, `python3` is needed on the host to read a CSV or a credentials
  file, and for the batch.

### Install

```bash
npx skills add chipx0r/aws-ai-skills --skill aws-cli-connect --skill aws-security-audit -g
```

### Use

Ask the agent, for example:

- "Run a security audit on AWS account `123456789012` with the access key
  in `C:\keys\acme-audit.csv`, and save the report under `C:\cases\acme`."
- "Audita la seguridad de AWS de la cuenta `123456789012`."

The skill needs:

| Input | Required | Meaning |
|---|---|---|
| Account id | yes | 12-digit id; the run aborts if the key belongs to another account |
| Access key id and secret | yes, unless you sign in with `aws login` | Where to read them from: environment variables, the CSV from the console, or a credentials file |
| Report folder | yes | Where the final report is saved; there is no default |
| Default region | no | Defaults to `us-east-1` |
| Categories | no | `native`, `fallback` or both (default) |

A run takes about 3 to 10 minutes.

The same run with the scripts:

```powershell
& "$env:USERPROFILE\.claude\skills\aws-security-audit\scripts\run.ps1" -Account 123456789012 `
  -Csv C:\keys\acme-audit.csv -OutDir C:\cases\acme
```

```bash
bash ~/.claude/skills/aws-security-audit/scripts/run.sh --account 123456789012 \
  --csv ~/keys/acme-audit.csv --out-dir ~/cases/acme
```

The other key sources are `-KeyIdEnv` / `-SecretEnv` (`--key-id-env` /
`--secret-env`) and `-CredentialsFile` (`--credentials-file`), where the
section defaults to the one named after the account id. `-KeepRaw`
(`--keep-raw`) keeps the raw JSON. The tunables `AUDIT_PARALLEL`, `SH_MAX`
and `S3_MAX` are read from the environment.

What a run leaves in the report folder:

| File | Content |
|---|---|
| `aws-security-audit-<account>-<timestamp>.md` | The report |
| `aws-security-audit-<account>-<timestamp>.coverage.tsv` | One row per check and region: ok, denied, not enabled, absent or error |
| `ampliados/aws-security-audit-<account>-<timestamp>.md` | The extended copy, with the action plan and the explanations |

The extended copy takes its explanations from a fixed catalog in
`enrich.py`. Its remediation commands are examples for the account owner:
the audit never runs them. A few of its notes are marked as hypotheses,
because the audit does not verify them. A finding type that is not in the
catalog keeps only the short remediation text of the report.

### Several accounts in one batch

With one credentials file that has a section per account, the batch
scripts audit all of them:

```powershell
& "$env:USERPROFILE\.claude\skills\aws-security-audit\scripts\run_audit.ps1" `
  -CredentialsFile C:\secure\acme-audit-credentials -OutDir C:\cases\acme -Jobs 4
```

```bash
bash ~/.claude/skills/aws-security-audit/scripts/run_audit.sh \
  --credentials-file ~/.aws-audit/credentials --out-dir ~/cases/acme --jobs 4
```

- Section names must be `[<12-digit account id>]` or `[<id>_<suffix>]`;
  other sections are ignored with a warning. The `region` key of a section
  is the default region of that account.
- Each account is still one separate run: its own container, data folder,
  report and log. A failure in one account does not stop the others.
- `-Jobs` (`--jobs`) sets how many accounts run in parallel, 4 by default.
- Logs go to `logs/<timestamp>/<account>.log` in the report folder. The
  exit code is 1 when an account failed; the output lists the failed
  accounts and the `-Only` (`--only`) list to repeat just those.
- At the end, `summarize.py` writes `RESUMEN-aws-security-audit-<timestamp>.md`:
  findings by severity and account, the most repeated High findings and
  the coverage per check. `enrich.py` adds an extended copy in `ampliados/`
  with recommendations at organization level. `-NoSummary` (`--no-summary`)
  skips both.
- The summary takes the latest report of **every account found in the
  folder**, including accounts from earlier runs. Use one report folder
  per client.
- On Windows the summary runs in a throwaway container with no network and
  no credentials, so the host needs no Python.

### Files

All under [skills/aws-security-audit](skills/aws-security-audit):

| File | Purpose |
|---|---|
| [SKILL.md](skills/aws-security-audit/SKILL.md) | The skill: inputs, steps, what is collected, report format, safety rules |
| [scripts/collect.sh](skills/aws-security-audit/scripts/collect.sh) | Collector: every AWS call, raw JSON and one coverage row per call |
| [scripts/analyze.py](skills/aws-security-audit/scripts/analyze.py) | Analyzer, Python standard library only: writes `findings.json` and `report.md` |
| [scripts/enrich.py](skills/aws-security-audit/scripts/enrich.py) | Offline: writes an extended copy of a report, or of a summary, with an action plan and, per finding type, an explanation, recommendations and a read-only check |
| [scripts/summarize.py](skills/aws-security-audit/scripts/summarize.py) | Offline: one consolidated summary of the latest report of every account in a folder |
| [scripts/run.ps1](skills/aws-security-audit/scripts/run.ps1) | Windows: one account in one command (connect, collect, analyze, save the reports, delete the raw data) |
| [scripts/run.sh](skills/aws-security-audit/scripts/run.sh) | Linux: the same run |
| [scripts/run_audit.ps1](skills/aws-security-audit/scripts/run_audit.ps1) | Windows batch: one run per account of a credentials file, in parallel, with a log per account and a summary |
| [scripts/run_audit.sh](skills/aws-security-audit/scripts/run_audit.sh) | Linux batch: the same |

The three Python scripts use the standard library only. The reports, the
summary and the analyzer's messages are in Spanish; the messages of the
`.ps1` and `.sh` scripts are in English.

### Security notes

- Read-only: only `describe`, `list` and `get` calls. The one documented
  exception is `iam generate-credential-report`, which builds a report and
  changes no configuration.
- One container per audited account (`awsaudit-<account-id>`), so
  credentials and findings never mix between accounts.
- The raw JSON may hold a sensitive inventory. The skill tells the agent to
  delete it after saving the report, unless you ask to keep it.
- One account per run. The batch scripts keep that rule: they start one
  separate run per account. In a management account, member accounts are
  not audited unless the credentials file has a section for each.
- The batch scripts read only the section names of the credentials file;
  the keys are read by `connect.ps1` / `connect.sh`, one section at a time.
- The scripts were tested with synthetic data and a simulated `docker`
  command only, not against a live account.

## aws-security-incident

Forensics for one kind of incident: an attacker got in through an
application on EC2 and took data out of its database (RDS, Aurora or a
database on EC2). It rebuilds the entry vector, the credential theft, the
database access, the exfiltration and a timeline, using only data AWS
already keeps. It never enters an instance and never changes anything in
AWS.

It is a **Layer 2** skill: it uses `aws-cli-connect` for the container and
adds a collector, an analyzer and a cross-account merge script.

### What it does

- **Scope**: maps the app instances, their role and what that role can
  do, the database, NAT addresses, and which evidence sources exist
  (trails, VPC Flow Logs, log groups, load balancers, WAF, Route 53
  Resolver, GuardDuty).
- **Evidence**: collects CloudTrail (Event History, trail logs in
  CloudWatch or S3), flow logs of the app and database interfaces, app and
  database logs, RDS events, snapshots and export tasks, CloudWatch
  metrics with a 7-day baseline, GuardDuty findings and SSM history.
- **Analysis**, offline: instance-role credentials used from outside the
  instance, sensitive API calls, attack patterns in app logs, read spikes
  from the database, other hosts reaching the database, large outbound
  transfers, shared or exported snapshots, and candidate attacker IPs with
  a score.
- **Pivot**: once you confirm the indicators, searches everything each
  stolen key and IP did, in every region and log group.
- **Several accounts or an AWS Organization**: one linked case per
  account, including a log-archive account, merged into one timeline.
- **Chain of custody**: every command is logged, every evidence file gets
  a SHA-256, and a source that is missing or denied is reported as a gap.

A read-only guard in the collector refuses any AWS call that is not in a
closed allow-list of the exact operations it uses, so reads of secrets,
parameters and console output are blocked. It also refuses options that
redirect the call, such as `--endpoint-url` and `--profile`. S3 downloads
are limited to AWS-delivered log files (CloudTrail, VPC Flow Logs, load
balancer logs) into the case folder. Adding an operation to the list is a
code change. Containment is only recommended in the report, never
executed.

### Requirements

- The `aws-cli-connect` skill, installed next to this one, and Docker.
- An IAM access key with `ReadOnlyAccess` (plus `SecurityAudit` if
  available) in each account involved. Or `aws login`, with an identity
  made for the investigation: the analysis excludes the events of the
  identity that signs in.
- From you: account ID, region, time window (UTC), the app instance IDs
  and the database identifiers.
- Windows with PowerShell or Linux with bash: the skill has PowerShell
  snippets and a "Linux / bash" section with the same steps. The container
  can be created with `connect.ps1` / `connect.sh`. It was tested on
  Windows only, with synthetic data.

### Install

```bash
npx skills add chipx0r/aws-ai-skills --skill aws-cli-connect --skill aws-security-incident -g
```

### Use

Ask the agent, for example:

- "Investigate the incident in AWS account `123456789012`, region
  `us-east-1`, from 2026-10-01 to 2026-10-31. The app runs on
  `i-0123456789abcdef0` and the database is the RDS instance `prod-db`."
- "Sacaron datos de la base de datos; rastrea al atacante en AWS."

The evidence is kept in a case folder under
`%USERPROFILE%\aws-incident-cases\<account-id>\<case-id>` on Windows, or
`~/aws-incident-cases/<account-id>/<case-id>` on Linux. The skill never
deletes it, and it contains sensitive data.

### Files

All under [skills/aws-security-incident](skills/aws-security-incident):

| File | Purpose |
|---|---|
| [SKILL.md](skills/aws-security-incident/SKILL.md) | The skill: hard rules, case intake, the phases, cross-account cases, final report, limits |
| [scripts/ir_collect.py](skills/aws-security-incident/scripts/ir_collect.py) | Collector with the read-only allow-list guard; phases `scope`, `evidence` and `pivot`; command log, gaps and hash manifest |
| [scripts/ir_analyze.py](skills/aws-security-incident/scripts/ir_analyze.py) | Offline correlation: draft report, findings, indicators and timeline |
| [scripts/ir_merge.py](skills/aws-security-incident/scripts/ir_merge.py) | Merges the analysis of two or more cases of the same incident |

The scripts use the Python standard library only and run with the
`python3` of the `amazon/aws-cli` image, so the host needs no Python.
Their messages and the reports they write are in Spanish.

## License

MIT. See [LICENSE.md](LICENSE.md).
