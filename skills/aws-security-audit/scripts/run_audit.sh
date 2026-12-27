#!/usr/bin/env bash
# aws-security-audit — batch run for Linux (bash): audits every account of one
# credentials file by calling run.sh once per account, then writes a
# consolidated summary of the batch.
#
# Usage:
#   run_audit.sh --credentials-file FILE --out-dir DIR
#                [--jobs 4] [--only ID,ID,...] [--categories "native fallback"]
#                [--keep-raw] [--no-summary]
#
#   --credentials-file  INI file, mode 600, one section per account. Valid
#               section names: [<12-digit account id>] or [<id>_<suffix>].
#               Other sections are ignored; if an account has several
#               sections, the first one is used. The section's `region` is
#               the default region of that account (else us-east-1).
#   --out-dir   where the reports are saved. Required. Per-account logs go to
#               <out-dir>/logs/<timestamp>/.
#   --jobs N    accounts in parallel (default 4, 1-99).
#   --only      audit only these accounts (e.g. to repeat the ones that failed).
#   --no-summary  skip the consolidated RESUMEN-*.md at the end.
#
# The one-account-per-run rule is kept: each account gets its own container
# (awsaudit-<account>), data folder, report and log, and a failure in one
# account does not stop the others. This script reads only the section NAMES;
# connect.sh reads the keys. Exit code 1 if any account failed.
# Needs python3 on the host (stdlib only). If the user is in the docker group
# but this session does not have it yet, the script re-runs itself with `sg`.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RUN="${AWS_AUDIT_RUN:-$HERE/run.sh}"

die() { echo "aws-security-audit: ERROR: $*" >&2; exit 1; }

if ! docker info >/dev/null 2>&1; then
  if [ -z "${_AUDIT_SG:-}" ] && getent group docker | grep -qE "[:,]$(id -un)(,|$)" && sg docker -c 'docker info' >/dev/null 2>&1; then
    export _AUDIT_SG=1
    exec sg docker -c "$(printf '%q ' bash "$0" "$@")"
  fi
  die "cannot reach the Docker daemon (is this user in the 'docker' group?)"
fi

CRED_FILE="" OUT_DIR="" JOBS=4 ONLY="" SUMMARY=1 PASS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --credentials-file) CRED_FILE="$2"; shift 2 ;;
    --out-dir)    OUT_DIR="$2"; shift 2 ;;
    --jobs)       JOBS="$2"; shift 2 ;;
    --only)       ONLY="$2"; shift 2 ;;
    --categories) PASS+=("$1" "$2"); shift 2 ;;
    --keep-raw)   PASS+=("$1"); shift ;;
    --no-summary) SUMMARY=0; shift ;;
    -h|--help)    sed -n 2,27p "$0"; exit 0 ;;
    --account|--profile|--csv|--key-id-env|--secret-env|--region)
      die "$1 is not used here: account, profile and region come from each section of the credentials file" ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$CRED_FILE" ] || die "--credentials-file is required"
[ -r "$CRED_FILE" ] || die "cannot read $CRED_FILE"
[ -n "$OUT_DIR" ] || die "--out-dir is required (the folder where the reports are saved)"
[[ "$JOBS" =~ ^[1-9][0-9]?$ ]] || die "--jobs must be 1-99"
[[ "$ONLY" =~ ^[0-9,]*$ ]] || die "--only must be a comma-separated list of account ids"
[ -f "$RUN" ] || die "run.sh not found at $RUN"
command -v python3 >/dev/null || die "python3 is required on the host"

# "<account> <section>" per line; section names only, never the keys
mapfile -t PAIRS < <(python3 -I -c '
import configparser, re, sys
c = configparser.RawConfigParser(); c.read(sys.argv[1], encoding="utf-8")
only = set(filter(None, sys.argv[2].split(",")))
seen = set()
for s in c.sections():
    m = re.fullmatch(r"(\d{12})(?:_[A-Za-z0-9+=,.@_-]+)?", s)
    if not m:
        print("[warn] section [%s] ignored: the name must be <12-digit id> or <id>_<suffix>" % s, file=sys.stderr); continue
    a = m.group(1)
    if a in seen:
        print("[warn] section [%s] ignored: account %s already has another section" % (s, a), file=sys.stderr); continue
    seen.add(a)
    if only and a not in only:
        continue
    print(a, s)
missing = only - seen
if missing:
    print("[warn] --only: no section for %s" % ", ".join(sorted(missing)), file=sys.stderr)
' "$CRED_FILE" "$ONLY")
[ ${#PAIRS[@]} -gt 0 ] || die "no account to audit in $CRED_FILE"

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
LOGDIR="$OUT_DIR/logs/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$LOGDIR"
echo "[batch] ${#PAIRS[@]} account(s), $JOBS in parallel. Logs: $LOGDIR"
# one download before the parallel runs, only if the image is not there yet
docker image inspect amazon/aws-cli:latest >/dev/null 2>&1 || docker pull -q amazon/aws-cli:latest >/dev/null 2>&1 || true

audit_one() {
  local acct="$1" sect="$2" rc=0
  bash "$RUN" --account "$acct" --credentials-file "$CRED_FILE" --profile "$sect" \
    --out-dir "$OUT_DIR" "${PASS[@]+"${PASS[@]}"}" >"$LOGDIR/$acct.log" 2>&1 || rc=$?
  echo "$rc" >"$LOGDIR/$acct.rc"
  if [ "$rc" -eq 0 ]; then echo "[ok]    $acct"; else echo "[error] $acct (exit $rc) - see $LOGDIR/$acct.log"; fi
}

for pair in "${PAIRS[@]}"; do
  acct="${pair%% *}"; sect="${pair#* }"
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
  audit_one "$acct" "$sect" &
done
wait || true

OK=() FAIL=()
for pair in "${PAIRS[@]}"; do
  acct="${pair%% *}"; rc=$(cat "$LOGDIR/$acct.rc" 2>/dev/null || echo 99)
  if [ "$rc" = 0 ]; then OK+=("$acct"); else FAIL+=("$acct"); fi
done
echo
echo "[batch] ok (${#OK[@]}): ${OK[*]:-none}"
echo "[batch] failed (${#FAIL[@]}): ${FAIL[*]:-none}"
if [ ${#FAIL[@]} -gt 0 ]; then
  retry=$(printf '%s,' "${FAIL[@]}"); retry="${retry%,}"
  echo "[batch] to repeat them: add --only $retry to the same command"
fi

# Consolidated summary: the latest report of every account found in --out-dir
if [ "$SUMMARY" -eq 1 ] && [ ${#OK[@]} -gt 0 ]; then
  RESUMEN="$OUT_DIR/RESUMEN-aws-security-audit-$(date +%Y%m%d-%H%M%S).md"
  if python3 -I "$HERE/summarize.py" "$OUT_DIR" "$RESUMEN"; then
    python3 -I "$HERE/enrich.py" --out-dir "$OUT_DIR/ampliados" "$RESUMEN" ||
      echo "aws-security-audit: WARN: enrich.py failed on the summary; the plain summary is still saved" >&2
  else
    echo "aws-security-audit: WARN: summarize.py failed; the per-account reports are still saved" >&2
  fi
fi
echo "[batch] reports in $OUT_DIR"
[ ${#FAIL[@]} -eq 0 ]
