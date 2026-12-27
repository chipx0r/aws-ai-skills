# aws-ai-skills

Agent skills (Claude Code `SKILL.md` format) for working with Amazon Web
Services. Each skill is a self-contained folder under [skills](skills) and
can be installed on its own.

## Skills

| Skill | What it does |
|---|---|
| [aws-cli-connect](skills/aws-cli-connect) | Runs any `aws` command against any AWS account through one long-running Docker container, authenticated with an IAM access key and secret |
| [aws-security-audit](skills/aws-security-audit) | Runs a read-only security-posture audit of one account from AWS's own security services (Security Hub, GuardDuty, Access Analyzer, Trusted Advisor) plus CLI checks for the blind spots |
| [aws-security-incident](skills/aws-security-incident) | Read-only forensics for an attacker who entered through an app on EC2 and took data out of its database: entry vector, credential theft, exfiltration and timeline |

More AWS skills will be added here over time. The GCP counterparts are in
[chipx0r/gcp-ai-skills](https://github.com/chipx0r/gcp-ai-skills).

## Requirements

- An agent that loads `SKILL.md` skills, such as Claude Code.
- Docker, and a Windows host with PowerShell: the snippets in these skills
  are PowerShell. On a Linux host, each skill has a "Linux / bash" section
  and bash scripts (`connect.sh`, `run.sh`).
- Whatever each skill lists in its own section below.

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
- Authenticates once per container with **one** method only: a long-term
  IAM user access key (`AKIA...`) and its secret. Temporary STS keys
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

### Requirements

- Docker, with its daemon running.
- A Windows host with PowerShell: every snippet in the skill is PowerShell
  (tested with Windows PowerShell 5.1 and PowerShell 7). Or a Linux host
  with bash, using `scripts/connect.sh` (needs `python3` only to read a
  CSV or a credentials file).
- An IAM user access key and its secret, available through an environment
  variable or the CSV file the AWS console downloads.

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
| `AccessKeyIdSource`, `SecretAccessKeySource` | yes | PowerShell script blocks that return the key ID and the secret without printing them |
| `DefaultRegion` | yes | Region written to the container's config; any command can override it with `--region` |
| `ExpectedAccountId` | no, recommended | 12-digit account ID the key must belong to |
| `DataMountPoints` | no | Host/container folder pairs for input and output files |
| `LockDir`, `MaxSlots` | no | Enables the concurrency semaphore |

For an account you work with often, write a Layer 2 skill that fixes these
values (container name, key sources, region, account ID, mounts) and
delegates everything else here. The full contract is in the last section of
[SKILL.md](skills/aws-cli-connect/SKILL.md).

### Files

All under [skills/aws-cli-connect](skills/aws-cli-connect):

| File | Purpose |
|---|---|
| [SKILL.md](skills/aws-cli-connect/SKILL.md) | The whole skill: auth policy, steps, snippets, safety rules, contract |
| [scripts/connect.ps1](skills/aws-cli-connect/scripts/connect.ps1) | Windows/PowerShell version of Step 1, with the same parameters and checks as `connect.sh` |
| [scripts/connect.sh](skills/aws-cli-connect/scripts/connect.sh) | Linux/bash version of Step 1: create or reuse the container, write the key through stdin, check the identity and the expected account |

### Security notes

- The skill tells the agent never to print the secret, the credentials
  file or the full access key ID, and never to write the secret to a host
  file.
- The key pair lives only inside the container and is deleted with it. To
  discard it, stop the container.
- A long-term access key is the only method supported. Give that IAM user
  the least privilege the work needs.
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

### Requirements

- The `aws-cli-connect` skill, installed next to this one, and Docker.
- A long-term IAM access key (`AKIA…`) and its secret for the account.
  Recommended policies: AWS-managed `SecurityAudit` and `ViewOnlyAccess`.
- The host needs no Python and no `jq`: both scripts run inside the
  `amazon/aws-cli` container. The snippets in the skill are PowerShell;
  on Linux, `scripts/run.sh` does the whole run in one command.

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
| Access key id and secret | yes | Where to read them from (environment variables or the CSV from the console) |
| Report folder | yes | Where the final report is saved |
| Default region | no | Defaults to `us-east-1` |
| Categories | no | `native`, `fallback` or both (default) |

A run takes about 3 to 10 minutes.

### Files

All under [skills/aws-security-audit](skills/aws-security-audit):

| File | Purpose |
|---|---|
| [SKILL.md](skills/aws-security-audit/SKILL.md) | The skill: inputs, steps, what is collected, report format, safety rules |
| [scripts/collect.sh](skills/aws-security-audit/scripts/collect.sh) | Collector: every AWS call, raw JSON and one coverage row per call |
| [scripts/analyze.py](skills/aws-security-audit/scripts/analyze.py) | Analyzer, Python standard library only: writes `findings.json` and `report.md` |
| [scripts/enrich.py](skills/aws-security-audit/scripts/enrich.py) | Offline: writes an extended copy of the report with an action plan and, per finding type, an explanation, recommendations and a read-only check |
| [scripts/run.ps1](skills/aws-security-audit/scripts/run.ps1) | Windows/PowerShell: the whole run in one command, same flow as `run.sh` |
| [scripts/run.sh](skills/aws-security-audit/scripts/run.sh) | Linux/bash: connect, collect, analyze, save the report and delete the raw data in one command |

The report and the analyzer's messages are in Spanish.

### Security notes

- Read-only: only `describe`, `list` and `get` calls. The one documented
  exception is `iam generate-credential-report`, which builds a report and
  changes no configuration.
- One container per audited account (`awsaudit-<account-id>`), so
  credentials and findings never mix between accounts.
- The raw JSON may hold a sensitive inventory. The skill tells the agent to
  delete it after saving the report, unless you ask to keep it.
- One account per session. In a management account, member accounts are
  not audited.
- The scripts were tested with synthetic data only, not against a live
  account.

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
parameters and console output are blocked. S3 downloads are limited to
AWS-delivered log files. Containment is only
recommended in the report, never executed.

### Requirements

- The `aws-cli-connect` skill, installed next to this one, and Docker.
- An IAM access key with `ReadOnlyAccess` (plus `SecurityAudit` if
  available) in each account involved.
- From you: account ID, region, time window (UTC), the app instance IDs
  and the database identifiers.
- The snippets in the skill are PowerShell, with a "Linux / bash" section
  for Linux hosts. It was tested on Windows only, with synthetic data.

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
`%USERPROFILE%\aws-incident-cases\<account-id>\<case-id>`. The skill never
deletes it, and it contains sensitive data.

### Files

All under [skills/aws-security-incident](skills/aws-security-incident):

| File | Purpose |
|---|---|
| [SKILL.md](skills/aws-security-incident/SKILL.md) | The skill: hard rules, case intake, the phases, cross-account cases, final report, limits |
| [scripts/ir_collect.py](skills/aws-security-incident/scripts/ir_collect.py) | Collector with the read-only guard; phases `scope`, `evidence` and `pivot`; command log, gaps and hash manifest |
| [scripts/ir_analyze.py](skills/aws-security-incident/scripts/ir_analyze.py) | Offline correlation: draft report, findings, indicators and timeline |
| [scripts/ir_merge.py](skills/aws-security-incident/scripts/ir_merge.py) | Merges the analysis of two or more cases of the same incident |

The scripts use the Python standard library only and run with the
`python3` of the `amazon/aws-cli` image, so the host needs no Python.
Their messages and the reports they write are in Spanish.

## License

MIT. See [LICENSE.md](LICENSE.md).
