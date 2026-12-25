#!/usr/bin/env bash
# aws-security-audit collector. Runs INSIDE the aws-cli-connect container.
# READ-ONLY: only describe/list/get calls. Single documented exception:
# `aws iam generate-credential-report` (builds the report, changes no config).
#
# Usage: collect.sh <out_dir> <default_region> [native] [fallback]
#   Writes raw JSON under <out_dir>/raw and one line per call to
#   <out_dir>/coverage.tsv: check<TAB>region<TAB>status<TAB>detail
#   status: ok | absent | not_enabled | denied | unavailable | error
set -u
OUT="$1"; DEF="$2"; shift 2
CATS=" ${*:-native fallback} "
PAR="${AUDIT_PARALLEL:-4}"
export AWS_PAGER="" AWS_RETRY_MODE=adaptive AWS_MAX_ATTEMPTS=8
RAW="$OUT/raw"; COV="$OUT/coverage.tsv"
mkdir -p "$RAW"; : > "$COV"

classify() {
  case "$1" in
    *NoSuchPublicAccessBlockConfiguration*|*NoSuchEntity*|*NoSuchBucketPolicy*|*AWSOrganizationsNotInUseException*|*"(NotFoundException)"*) echo absent ;;
    *AccessDenied*|*UnauthorizedOperation*|*"not authorized"*|*AuthorizationError*) echo denied ;;
    *OptInRequired*|*"Could not connect"*|*UnrecognizedClientException*|*InvalidClientTokenId*|*"security token included"*) echo unavailable ;;
    *InvalidAccessException*|*"not subscribed"*|*SubscriptionRequiredException*|*"is not enabled"*|*ResourceNotFoundException*) echo not_enabled ;;
    *) echo error ;;
  esac
}

# run <check> <region|global> <raw-relative-file> <aws args...>
run() {
  local check="$1" label="$2" file="$RAW/$3"; shift 3
  local region="$label"; [ "$region" = global ] && region="$DEF"
  mkdir -p "$(dirname "$file")"
  local err rc st
  err=$(aws "$@" --region "$region" --output json --cli-connect-timeout 10 --cli-read-timeout 120 2>&1 >"$file"); rc=$?
  if [ $rc -eq 0 ]; then st=ok; err=""
  else
    st=$(classify "$err")
    if [ "$st" = absent ]; then printf '{"__absent__": true}' > "$file"; else rm -f "$file"; fi
  fi
  printf '%s\t%s\t%s\t%s\n' "$check" "$label" "$st" "$(printf '%s' "$err" | tr '\t\r\n' '   ' | cut -c1-300)" >> "$COV"
  [ "$st" = ok ] || [ "$st" = absent ]
}

cat > "$OUT/sh_filters.json" <<'EOF'
{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}],
 "WorkflowStatus":[{"Value":"NEW","Comparison":"EQUALS"},{"Value":"NOTIFIED","Comparison":"EQUALS"}],
 "SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"},{"Value":"HIGH","Comparison":"EQUALS"},{"Value":"MEDIUM","Comparison":"EQUALS"}]}
EOF
cat > "$OUT/gd_criteria.json" <<'EOF'
{"Criterion":{"service.archived":{"Equals":["false"]}}}
EOF
SH_QUERY='Findings[].{Title:Title,Severity:Severity.Label,ControlId:Compliance.SecurityControlId,Status:Compliance.Status,Product:ProductName,Resources:Resources[].Id,Remediation:Remediation.Recommendation.Text}'
GD_QUERY='Findings[].{Type:Type,Title:Title,Severity:Severity,ResourceType:Resource.ResourceType,InstanceId:Resource.InstanceDetails.InstanceId,UserName:Resource.AccessKeyDetails.UserName,Count:Service.Count,UpdatedAt:UpdatedAt}'

# ---------------------------------------------------------------- identity
run identity global identity.json sts get-caller-identity || { echo "[collect] identity check failed; see $COV" >&2; exit 2; }
ACCT=$(jq -r .Account "$RAW/identity.json")

if run regions global regions.json ec2 describe-regions --query 'Regions[].RegionName'; then
  REGIONS=$(jq -r '.[]' "$RAW/regions.json" | sort)
else
  REGIONS="$DEF"
fi
echo "[collect] account=$ACCT regions=$(echo $REGIONS | wc -w) categories=$CATS"

# ---------------------------------------------------------------- native, per region
native_region() {
  local r="$1" d="native/$1" id arn n batch i=0
  if run securityhub "$r" "$d/securityhub_hub.json" securityhub describe-hub; then
    run securityhub "$r" "$d/securityhub_standards.json" securityhub get-enabled-standards --query 'StandardsSubscriptions[].{Arn:StandardsArn,Status:StandardsStatus}'
    run securityhub "$r" "$d/securityhub_findings.json" securityhub get-findings --filters "file://$OUT/sh_filters.json" --max-items "${SH_MAX:-2000}" --query "$SH_QUERY"
  fi
  if run guardduty "$r" "$d/guardduty_detectors.json" guardduty list-detectors; then
    for id in $(jq -r '.DetectorIds[]?' "$RAW/$d/guardduty_detectors.json"); do
      run guardduty "$r" "$d/guardduty_detector_$id.json" guardduty get-detector --detector-id "$id" --query '{Status:Status}'
      if run guardduty "$r" "$d/guardduty_ids_$id.json" guardduty list-findings --detector-id "$id" --finding-criteria "file://$OUT/gd_criteria.json" --max-items 500; then
        jq -r '.FindingIds[]?' "$RAW/$d/guardduty_ids_$id.json" | xargs -r -n 50 echo | while read -r batch; do
          i=$((i+1))
          # shellcheck disable=SC2086
          run guardduty "$r" "$d/guardduty_findings_${id}_$i.json" guardduty get-findings --detector-id "$id" --finding-ids $batch --query "$GD_QUERY"
        done
      fi
    done
  fi
  if run accessanalyzer "$r" "$d/aa_analyzers.json" accessanalyzer list-analyzers --query 'analyzers[].{arn:arn,name:name,type:type,status:status}'; then
    jq -r '.[]? | select(.status=="ACTIVE") | .arn' "$RAW/$d/aa_analyzers.json" | while read -r arn; do
      n=$(basename "$arn")
      run accessanalyzer "$r" "$d/aa_findings_$n.json" accessanalyzer list-findings-v2 --analyzer-arn "$arn" --filter '{"status":{"eq":["ACTIVE"]}}' --max-items 1000 --query 'findings[].{id:id,findingType:findingType,resource:resource,resourceType:resourceType}'
    done
  fi
}

native_global() {
  local i
  for i in $(seq 1 15); do
    run credreport global iam_generate.json iam generate-credential-report || break
    [ "$(jq -r '.State // empty' "$RAW/iam_generate.json")" = COMPLETE ] && break
    sleep 2
  done
  if run credreport global iam_credential_report.json iam get-credential-report; then
    jq -r '.Content // empty' "$RAW/iam_credential_report.json" | base64 -d > "$RAW/iam_credential_report.csv"
    rm -f "$RAW/iam_credential_report.json"
  fi
  run trustedadvisor us-east-1 trustedadvisor.json trustedadvisor list-recommendations --pillar security \
    --query 'recommendationSummaries[].{name:name,status:status,source:source,awsServices:awsServices,agg:resourcesAggregates}'
  run organizations global organizations.json organizations describe-organization --query 'Organization.{Id:Id,MasterAccountId:MasterAccountId}'
}

# ---------------------------------------------------------------- fallback (gap fillers)
fallback_region() {
  local r="$1" d="fallback/$1"
  run securitygroups "$r" "$d/security_groups.json" ec2 describe-security-groups --query 'SecurityGroups[].{GroupId:GroupId,GroupName:GroupName,VpcId:VpcId,IpPermissions:IpPermissions}'
  run securitygroups "$r" "$d/eni_groups.json" ec2 describe-network-interfaces --query 'NetworkInterfaces[].Groups[].GroupId'
  run instances "$r" "$d/instances.json" ec2 describe-instances --query 'Reservations[].Instances[].{Id:InstanceId,State:State.Name,Profile:IamInstanceProfile.Arn,HttpTokens:MetadataOptions.HttpTokens,HttpEndpoint:MetadataOptions.HttpEndpoint,PublicIp:PublicIpAddress}'
}

fallback_global() {
  local d=fallback b i=0 arn home
  if run cloudtrail global "$d/cloudtrail_trails.json" cloudtrail describe-trails --include-shadow-trails \
      --query 'trailList[].{Name:Name,Arn:TrailARN,Home:HomeRegion,MultiRegion:IsMultiRegionTrail,Org:IsOrganizationTrail,Validation:LogFileValidationEnabled,Kms:KmsKeyId}'; then
    jq -r '.[]? | [.Arn, .Home] | @tsv' "$RAW/$d/cloudtrail_trails.json" | while IFS=$'\t' read -r arn home; do
      run cloudtrail "$home" "$d/cloudtrail_status_$i.json" cloudtrail get-trail-status --name "$arn" --query '{IsLogging:IsLogging,LatestDeliveryError:LatestDeliveryError}'
      i=$((i+1))
    done
  fi
  run s3account global "$d/s3_account_pab.json" s3control get-public-access-block --account-id "$ACCT" --query PublicAccessBlockConfiguration
  if run s3buckets global "$d/s3_buckets.json" s3api list-buckets --query 'Buckets[].Name'; then
    jq -r '.[]?' "$RAW/$d/s3_buckets.json" | head -n "${S3_MAX:-300}" | while read -r b; do
      run s3buckets global "$d/s3/$b.pab.json" s3api get-public-access-block --bucket "$b" --query PublicAccessBlockConfiguration
      run s3buckets global "$d/s3/$b.policy_status.json" s3api get-bucket-policy-status --bucket "$b" --query PolicyStatus.IsPublic
    done
  fi
  run iamsummary global "$d/iam_account_summary.json" iam get-account-summary --query SummaryMap
  run passwordpolicy global "$d/iam_password_policy.json" iam get-account-password-policy --query PasswordPolicy
  run budgets global "$d/budgets.json" budgets describe-budgets --account-id "$ACCT" --query 'Budgets[].{Name:BudgetName,Type:BudgetType}'
  run costanomaly us-east-1 "$d/cost_anomaly_monitors.json" ce get-anomaly-monitors --query 'AnomalyMonitors[].MonitorName'
}

# ---------------------------------------------------------------- main
region_all() {
  case "$CATS" in *" native "*) native_region "$1" ;; esac
  case "$CATS" in *" fallback "*) fallback_region "$1" ;; esac
  echo "[collect] region $1 done"
}

case "$CATS" in *" native "*) native_global ;; esac
case "$CATS" in *" fallback "*) fallback_global ;; esac
echo "[collect] global checks done"

for r in $REGIONS; do
  while [ "$(jobs -rp | wc -l)" -ge "$PAR" ]; do wait -n; done
  region_all "$r" &
done
wait

jq -n --arg acct "$ACCT" --arg def "$DEF" --arg cats "$CATS" --arg finished "$(date -u +%FT%TZ)" \
  --argjson regions "$(printf '%s\n' $REGIONS | jq -R . | jq -s .)" \
  '{account:$acct, default_region:$def, categories:($cats|split(" ")|map(select(.!=""))), regions:$regions, finished:$finished}' > "$OUT/meta.json"
echo "[collect] done -> $OUT"
