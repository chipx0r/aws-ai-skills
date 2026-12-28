#!/usr/bin/env bash
# aws-cli-connect — Step 1 for Linux (bash): ensure a long-running
# amazon/aws-cli daemon container exists, is authenticated with ONE long-term
# IAM access key (AKIA + secret), or with `aws login --remote` (--login), and
# points at the expected account.
# Idempotent: cheap when the container is already up and authenticated.
#
# Usage:
#   connect.sh --container NAME --region REGION [--expected-account ID]
#              (--key-id-env VAR --secret-env VAR | --csv FILE |
#               --credentials-file FILE --profile NAME)
#              [--mount HOST_DIR:CONTAINER_DIR]... [--packages "jq findutils"]
#              [--rotate]
#   connect.sh --container NAME --region REGION [--expected-account ID] --login
#              [--mount ...] [--packages ...] [--rotate]
#
#   --key-id-env/--secret-env  NAMES of env vars holding the key id / secret
#                              (the values are never passed as arguments).
#   --csv                      the accessKeys.csv the AWS console downloads.
#   --credentials-file/--profile  an AWS-style INI credentials file (NOT the
#                              host's ~/.aws/credentials; e.g. ~/.aws-audit/
#                              credentials, mode 600) and the ONE section to
#                              use. Only that section is read. A section with
#                              aws_session_token is refused.
#   --mount                    bind mount (host dir is created, mode 700).
#                              Only applied when the container is created.
#   --packages                 rpm packages to install INSIDE the container
#                              (dnf/yum) if missing; never touches the host.
#   --rotate                   rewrite the credentials of an existing container
#                              (same account only; identity is re-checked).
#                              With --login: sign in again.
#   --login                    instead of an access key, sign in with
#                              `aws login --remote` inside the container
#                              (short-term credentials, up to 12 hours). The
#                              user opens a URL and pastes a code, so a sign-in
#                              needs the user's own terminal.
#
# Output: one line "identity: <arn>" on success. Exit 1 on any failure.
# The secret goes into the container via stdin (printf is a bash builtin, so
# it never appears on a process command line), is never printed and never
# written to a host file. Container runs with --rm: stopping it wipes it.
# Host needs python3 only for --csv or --credentials-file (stdlib).
set -euo pipefail

die() { echo "aws-cli-connect: ERROR: $*" >&2; exit 1; }

CONTAINER="" REGION="" EXPECTED="" KEY_ENV="" SECRET_ENV="" CSV="" CRED_FILE="" PROFILE="" PACKAGES="" ROTATE=0 LOGIN=0
MOUNTS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --container)        CONTAINER="$2"; shift 2 ;;
    --region)           REGION="$2"; shift 2 ;;
    --expected-account) EXPECTED="$2"; shift 2 ;;
    --key-id-env)       KEY_ENV="$2"; shift 2 ;;
    --secret-env)       SECRET_ENV="$2"; shift 2 ;;
    --csv)              CSV="$2"; shift 2 ;;
    --credentials-file) CRED_FILE="$2"; shift 2 ;;
    --profile)          PROFILE="$2"; shift 2 ;;
    --mount)            MOUNTS+=("$2"); shift 2 ;;
    --packages)         PACKAGES="$2"; shift 2 ;;
    --rotate)           ROTATE=1; shift ;;
    --login)            LOGIN=1; shift ;;
    -h|--help)          sed -n 2,42p "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$CONTAINER" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]+$ ]] || die "--container missing or invalid"
[[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || die "--region missing or invalid: $REGION"
[ -z "$EXPECTED" ] || [[ "$EXPECTED" =~ ^[0-9]{12}$ ]] || die "--expected-account must be 12 digits"
[[ "$PACKAGES" =~ ^[a-zA-Z0-9\ ._+-]*$ ]] || die "--packages contains invalid characters"
n_src=0
[ -n "$CSV" ] && n_src=$((n_src + 1))
[ -n "$KEY_ENV$SECRET_ENV" ] && n_src=$((n_src + 1))
[ -n "$CRED_FILE$PROFILE" ] && n_src=$((n_src + 1))
[ "$n_src" -le 1 ] || die "give only one key source: --csv, --key-id-env/--secret-env or --credentials-file/--profile"
[ "$LOGIN" -eq 0 ] || [ "$n_src" -eq 0 ] || die "--login cannot be combined with a key source"
if [ -n "$CRED_FILE$PROFILE" ]; then
  [ -n "$CRED_FILE" ] && [ -n "$PROFILE" ] || die "--credentials-file and --profile go together"
  [[ "$PROFILE" =~ ^[A-Za-z0-9_.@-]+$ ]] || die "--profile has invalid characters"
  [ "$(readlink -f "$CRED_FILE")" != "$(readlink -f "$HOME/.aws/credentials")" ] ||
    die "do not use the host's ~/.aws/credentials; use a dedicated file such as ~/.aws-audit/credentials"
fi
command -v docker >/dev/null || die "docker is not installed"
docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon (is this user in the 'docker' group?)"

mount_args=()
for m in "${MOUNTS[@]+"${MOUNTS[@]}"}"; do
  host="${m%%:*}"; ctr="${m#*:}"
  [ -n "$host" ] && [ -n "$ctr" ] && [ "$host" != "$m" ] || die "--mount must be HOST_DIR:CONTAINER_DIR"
  mkdir -p "$host"; chmod 700 "$host"
  mount_args+=(--mount "type=bind,source=$(cd "$host" && pwd),target=$ctr")
done

need_auth=$ROTATE
if ! state=$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null); then
  # The image ENTRYPOINT is `aws`: it MUST be overridden to keep a daemon alive.
  docker run --rm -d --name "$CONTAINER" --entrypoint sleep \
    "${mount_args[@]+"${mount_args[@]}"}" amazon/aws-cli:latest infinity >/dev/null
  need_auth=1
elif [ "$state" = false ]; then
  docker start "$CONTAINER" >/dev/null
fi
has_key=0
docker exec "$CONTAINER" sh -c 'test -s ~/.aws/credentials' && has_key=1
if [ "$LOGIN" -eq 1 ]; then
  # One method per container: a key in ~/.aws/credentials would win over the login session.
  [ "$has_key" -eq 0 ] || die "container $CONTAINER already holds an access key; use another container name for --login"
  docker exec "$CONTAINER" sh -c "mkdir -p ~/.aws && touch ~/.aws/.login-mode && aws configure set region '$REGION' && aws configure set output json"
  # get-caller-identity fails when the session expired (12 h).
  if [ "$need_auth" -eq 1 ] || ! docker exec "$CONTAINER" aws sts get-caller-identity >/dev/null 2>&1; then
    # The user pastes the code from the browser: it needs a real terminal.
    [ -t 0 ] && [ -t 1 ] ||
      die "LOGIN REQUIRED: the user must run this in their own terminal, then run this script again: docker exec -it $CONTAINER aws login --remote"
    docker exec -it "$CONTAINER" aws login --remote || die "aws login failed in $CONTAINER"
  fi
  need_auth=0
else
  ! docker exec "$CONTAINER" sh -c 'test -e ~/.aws/.login-mode' ||
    die "container $CONTAINER was signed in with --login; use another container name for an access key"
  [ "$has_key" -eq 1 ] || need_auth=1
fi

if [ "$need_auth" -eq 1 ]; then
  key_id="" secret=""
  if [ -n "$CSV" ]; then
    [ -r "$CSV" ] || die "cannot read $CSV"
    IFS=, read -r key_id secret < <(python3 -I -c '
import csv, sys
r = next(csv.DictReader(open(sys.argv[1], encoding="utf-8-sig")))
print(r["Access key ID"].strip() + "," + r["Secret access key"].strip())' "$CSV")
  elif [ -n "$CRED_FILE" ]; then
    [ -r "$CRED_FILE" ] || die "cannot read $CRED_FILE"
    mode=$(stat -c %a "$CRED_FILE")
    [[ "$mode" =~ ^[0-7]00$ ]] || die "$CRED_FILE is readable by other users (mode $mode); run: chmod 600 $CRED_FILE"
    # Only the requested section is read; values go to `read`, never to a command line.
    IFS=, read -r key_id secret < <(python3 -I -c '
import configparser, sys
c = configparser.RawConfigParser()
c.read(sys.argv[1], encoding="utf-8")
if not c.has_section(sys.argv[2]):
    sys.exit("aws-cli-connect: ERROR: profile [%s] not found in %s" % (sys.argv[2], sys.argv[1]))
s = c[sys.argv[2]]
if s.get("aws_session_token", "").strip():
    sys.exit("aws-cli-connect: ERROR: profile [%s] has aws_session_token (temporary credentials are not supported)" % sys.argv[2])
print(",".join([s.get("aws_access_key_id", "").strip(), s.get("aws_secret_access_key", "").strip()]))' "$CRED_FILE" "$PROFILE")
  elif [ -n "$KEY_ENV" ] && [ -n "$SECRET_ENV" ]; then
    key_id="${!KEY_ENV:-}"; secret="${!SECRET_ENV:-}"
  else
    die "give --csv FILE, --key-id-env VAR + --secret-env VAR, or --credentials-file FILE + --profile NAME"
  fi
  key_id="$(printf '%s' "$key_id" | tr -d '[:space:]')"
  secret="$(printf '%s' "$secret" | tr -d '[:space:]')"
  [[ "$key_id" =~ ^AKIA[A-Z0-9]{16}$ ]] ||
    die "Access Key ID must be a long-term IAM user key (AKIA + 16 chars). ASIA/STS or other formats are not supported."
  [ ${#secret} -eq 40 ] || die "Secret Access Key looks malformed (expected 40 chars)"
  printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' "$key_id" "$secret" |
    docker exec -i "$CONTAINER" sh -c 'umask 077 && mkdir -p ~/.aws && cat > ~/.aws/credentials'
  unset key_id secret
  docker exec "$CONTAINER" sh -c "aws configure set region '$REGION' && aws configure set output json"
fi

# Identity (Arn/Account are not secrets). get-caller-identity needs no IAM permission.
if ! acct=$(docker exec "$CONTAINER" aws sts get-caller-identity --query Account --output text); then
  [ "$LOGIN" -eq 0 ] || die "AWS rejected the login session (the IAM identity needs the SignInLocalDevelopmentAccess policy; run again with --rotate to sign in again)"
  die "AWS rejected the credentials (InvalidClientTokenId = unknown/inactive key; SignatureDoesNotMatch = wrong secret)"
fi
if [ -n "$EXPECTED" ] && [ "$acct" != "$EXPECTED" ]; then
  die "container $CONTAINER is authenticated to account $acct, expected $EXPECTED. Refusing to continue."
fi

if [ -n "$PACKAGES" ]; then
  # shellcheck disable=SC2086
  if ! docker exec "$CONTAINER" rpm -q $PACKAGES >/dev/null 2>&1; then
    docker exec "$CONTAINER" sh -c "(command -v dnf >/dev/null && dnf -y -q install $PACKAGES) || yum -y -q install $PACKAGES" >/dev/null ||
      die "could not install '$PACKAGES' inside $CONTAINER"
  fi
fi

echo "identity: $(docker exec "$CONTAINER" aws sts get-caller-identity --query Arn --output text)"
