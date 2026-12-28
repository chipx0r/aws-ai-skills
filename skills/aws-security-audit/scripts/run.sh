#!/usr/bin/env bash
# aws-security-audit — full run for Linux (bash): connect → collect → analyze → save.
#
# Usage:
#   run.sh --account 123456789012 --out-dir DIR \
#          (--key-id-env VAR --secret-env VAR | --csv FILE |
#           --credentials-file FILE [--profile NAME] | --login) \
#          [--region us-east-1] [--categories "native fallback"] [--keep-raw]
#
#   --out-dir   where the report (+ coverage.tsv) is saved. Required. The
#               extended copy made by enrich.py goes to <out-dir>/ampliados/.
#   --credentials-file  INI file with one section per account (e.g.
#               ~/.aws-audit/credentials, mode 600). --profile defaults to the
#               section named <account id>. If --region is not given, the
#               section's `region` is used (else us-east-1).
#   --login     instead of a key, sign in with `aws login --remote` (see
#               aws-cli-connect). Pass it on every run of that container. When
#               a sign-in is needed, the run stops with "LOGIN REQUIRED:"
#               unless it is in the user's own terminal.
#   --keep-raw  keep the raw JSON (sensitive inventory). Default: deleted.
#   The key options can be omitted when the container is already authenticated.
#   Tunables via env: AUDIT_PARALLEL (4), SH_MAX (2000), S3_MAX (300).
#
# Container: awsaudit-<account> (via aws-cli-connect/scripts/connect.sh), data
# mount ~/.cache/awsaudit-<account>-data -> /data. collect.sh and analyze.py
# both run inside the container, so the host needs no jq and needs python3
# only with --csv or --credentials-file. Read-only against AWS (see SKILL.md).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CONNECT="${AWS_CLI_CONNECT:-$HERE/../../aws-cli-connect/scripts/connect.sh}"

die() { echo "aws-security-audit: ERROR: $*" >&2; exit 1; }

ACCOUNT="" REGION="" CRED_FILE="" PROFILE="" CATEGORIES="native fallback" OUT_DIR="" KEEP_RAW=0
KEY_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --account)    ACCOUNT="$2"; shift 2 ;;
    --key-id-env|--secret-env|--csv) KEY_ARGS+=("$1" "$2"); shift 2 ;;
    --login)      KEY_ARGS+=(--login); shift ;;
    --credentials-file) CRED_FILE="$2"; shift 2 ;;
    --profile)    PROFILE="$2"; shift 2 ;;
    --region)     REGION="$2"; shift 2 ;;
    --categories) CATEGORIES="$2"; shift 2 ;;
    --out-dir)    OUT_DIR="$2"; shift 2 ;;
    --keep-raw)   KEEP_RAW=1; shift ;;
    -h|--help)    sed -n 2,27p "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$ACCOUNT" =~ ^[0-9]{12}$ ]] || die "--account must be a 12-digit id"
[ -n "$OUT_DIR" ] || die "--out-dir is required (the folder where the report is saved)"
for c in $CATEGORIES; do [[ "$c" == native || "$c" == fallback ]] || die "invalid category: $c"; done
[ -f "$CONNECT" ] || die "aws-cli-connect not found at $CONNECT"
if [ -n "$CRED_FILE" ]; then
  PROFILE="${PROFILE:-$ACCOUNT}"
  KEY_ARGS+=(--credentials-file "$CRED_FILE" --profile "$PROFILE")
  if [ -z "$REGION" ] && [ -r "$CRED_FILE" ]; then
    command -v python3 >/dev/null || die "python3 is required on the host with --credentials-file"
    # reads ONLY the region key of that section (never the key/secret)
    REGION=$(python3 -I -c 'import configparser,sys; c=configparser.RawConfigParser(); c.read(sys.argv[1], encoding="utf-8"); print(c.get(sys.argv[2], "region", fallback="").strip() if c.has_section(sys.argv[2]) else "")' "$CRED_FILE" "$PROFILE")
  fi
elif [ -n "$PROFILE" ]; then
  die "--profile needs --credentials-file"
fi
REGION="${REGION:-us-east-1}"

CONTAINER="awsaudit-$ACCOUNT"
DATA_HOST="$HOME/.cache/awsaudit-$ACCOUNT-data"

# Step 1 — container (key args are optional when the container is already authenticated)
bash "$CONNECT" --container "$CONTAINER" --region "$REGION" --expected-account "$ACCOUNT" \
  "${KEY_ARGS[@]+"${KEY_ARGS[@]}"}" --mount "$DATA_HOST:/data" --packages "jq findutils python3"

# Step 2 — collect + analyze (both inside the container)
RUN="run-$(date +%Y%m%d-%H%M%S)"
docker exec "$CONTAINER" mkdir -p /opt/awsaudit
docker cp "$HERE/collect.sh" "$CONTAINER:/opt/awsaudit/collect.sh" >/dev/null
docker cp "$HERE/analyze.py" "$CONTAINER:/opt/awsaudit/analyze.py" >/dev/null
docker cp "$HERE/enrich.py" "$CONTAINER:/opt/awsaudit/enrich.py" >/dev/null
docker exec "$CONTAINER" sh -c "sed -i 's/\r\$//' /opt/awsaudit/*"   # in case the checkout has CRLF
echo "[collect] $RUN — touches every enabled region, typically 3–10 min"
# shellcheck disable=SC2086
docker exec -e AUDIT_PARALLEL="${AUDIT_PARALLEL:-4}" -e SH_MAX="${SH_MAX:-2000}" -e S3_MAX="${S3_MAX:-300}" \
  "$CONTAINER" bash /opt/awsaudit/collect.sh "/data/$RUN" "$REGION" $CATEGORIES
docker exec "$CONTAINER" python3 /opt/awsaudit/analyze.py "/data/$RUN"
# Extended copy (explanation + recommendations per finding); report.md is not touched
docker exec "$CONTAINER" python3 /opt/awsaudit/enrich.py --out-dir "/data/$RUN/ampliado" "/data/$RUN/report.md" >/dev/null \
  || echo "aws-security-audit: WARN: enrich.py failed; the plain report is still saved" >&2
# the bind mount is written as root: give the run back to the host user
docker exec "$CONTAINER" chown -R "$(id -u):$(id -g)" "/data/$RUN"

# Step 3 — save report, clean raw data
mkdir -p "$OUT_DIR"
DEST="$OUT_DIR/aws-security-audit-$ACCOUNT-$(date +%Y%m%d-%H%M%S).md"
cp "$DATA_HOST/$RUN/report.md" "$DEST"
cp "$DATA_HOST/$RUN/coverage.tsv" "${DEST%.md}.coverage.tsv"
if [ -f "$DATA_HOST/$RUN/ampliado/report.md" ]; then
  mkdir -p "$OUT_DIR/ampliados"
  cp "$DATA_HOST/$RUN/ampliado/report.md" "$OUT_DIR/ampliados/$(basename "$DEST")"
  echo "[done] extended report: $OUT_DIR/ampliados/$(basename "$DEST")"
fi
if [ "$KEEP_RAW" -eq 0 ]; then
  rm -rf "${DATA_HOST:?}/$RUN"
  echo "[done] raw data deleted (use --keep-raw to keep it)"
else
  echo "[done] raw data kept in $DATA_HOST/$RUN (contains sensitive inventory)"
fi
echo "[done] report: $DEST"
