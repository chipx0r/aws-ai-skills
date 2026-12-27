#!/usr/bin/env python3
"""aws-security-incident collector. Runs INSIDE the aws-cli-connect container.

STRICTLY READ-ONLY: every AWS call goes through aws() -> guard(), a closed
allow-list of the exact (service, operation) pairs this collector uses, plus
`s3 ls` and `s3 cp s3://.../AWSLogs/<acct>/{CloudTrail,vpcflowlogs,
elasticloadbalancing}/... <case dir>/raw/...` downloads of AWS-delivered log
objects. Anything else (secret/data reads, writes, unknown ops) is refused.
Never touches an EC2 instance (no SSM sessions/commands, no Instance Connect).

Usage: ir_collect.py <case_dir> <scope|evidence|pivot>
Reads <case_dir>/case.json, writes <case_dir>/raw/<phase>/..., appends
<case_dir>/commands.log, <case_dir>/gaps.tsv, <case_dir>/manifest.sha256.
"""
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys

CASE, PHASE = sys.argv[1], sys.argv[2]
if PHASE not in ("scope", "evidence", "pivot"):
    sys.exit("phase must be scope|evidence|pivot")
with open(os.path.join(CASE, "case.json"), encoding="utf-8-sig") as _f:
    cfg = json.load(_f)
RAW = os.path.join(CASE, "raw")
CMDLOG = os.path.join(CASE, "commands.log")
GAPS = os.path.join(CASE, "gaps.tsv")
ENV = dict(AWS_RETRY_MODE="adaptive", AWS_MAX_ATTEMPTS="10")
ENV.update(os.environ)
ENV["AWS_PAGER"] = ""
REGION = cfg["region"]


def parse_t(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(dt.timezone.utc)


START, END = parse_t(cfg["start"]), parse_t(cfg["end"])
NOW = dt.datetime.now(dt.timezone.utc)
CAP = dict(dict(events=20000, flow=300000, logs=50000, s3_mb=2048, db_log_mb=512), **cfg.get("caps", {}))


def MS(t):
    return str(int(t.timestamp() * 1000))


def ISO(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ read-only guard
# Closed ALLOW-list: exactly the operations this collector needs, nothing else.
# A prefix rule (describe-/get-/list-/batch-get-) is NOT enough: it would let
# through data/secret reads such as ssm get-parameter-history,
# dynamodb get-item/batch-get-item, lambda get-function (env vars),
# glue get-connection (passwords), kinesis get-records, athena get-query-results.
# Adding an operation here is a deliberate code change, to be reviewed.
ALLOW = {
    "sts": {"get-caller-identity"},
    "ec2": {"describe-regions", "describe-instances", "describe-network-interfaces", "describe-nat-gateways",
            "describe-vpc-endpoints", "describe-vpc-peering-connections", "describe-transit-gateway-attachments",
            "describe-vpc-endpoint-service-configurations", "describe-security-groups", "describe-flow-logs"},
    "iam": {"get-instance-profile", "get-role", "list-attached-role-policies", "get-policy", "get-policy-version",
            "list-role-policies", "get-role-policy"},
    "rds": {"describe-db-clusters", "describe-db-instances", "describe-db-log-files", "download-db-log-file-portion",
            "describe-events", "describe-db-snapshots", "describe-db-snapshot-attributes",
            "describe-db-cluster-snapshots", "describe-db-cluster-snapshot-attributes", "describe-export-tasks"},
    "cloudtrail": {"describe-trails", "get-trail-status", "get-event-selectors", "lookup-events"},
    "logs": {"describe-log-groups", "filter-log-events"},
    "elbv2": {"describe-target-groups", "describe-target-health", "describe-load-balancer-attributes"},
    "wafv2": {"get-web-acl-for-resource", "get-logging-configuration"},
    "route53resolver": {"list-resolver-query-log-config-associations", "get-resolver-query-log-config"},
    "organizations": {"describe-organization", "list-accounts", "list-delegated-administrators", "list-policies"},
    "guardduty": {"list-detectors", "list-findings", "get-findings"},
    "cloudwatch": {"get-metric-statistics"},
    "ssm": {"describe-sessions", "list-commands"},
}
# Global CLI options that could redirect credentials/endpoints or change what runs.
DENY_OPTS = {"--endpoint-url", "--profile", "--ca-bundle", "--no-verify-ssl", "--cli-input-json",
             "--cli-input-yaml", "--generate-cli-skeleton", "--debug"}
# s3: only AWS-delivered log objects (CloudTrail, VPC flow logs, ALB access logs).
S3_LOG_KEY = re.compile(r"^s3://[A-Za-z0-9][A-Za-z0-9._\-]{1,253}/(?:[^\s]*/)?AWSLogs/(?:o-[a-z0-9]{10,32}/)?\d{12}/"
                        r"(?:CloudTrail|vpcflowlogs|elasticloadbalancing)/")
S3_ANY = re.compile(r"^s3://[A-Za-z0-9][A-Za-z0-9._\-]{1,253}/\S*$")


def _blocked(args, why):
    sys.exit("BLOCKED by read-only guard (%s): aws %s" % (why, " ".join(map(str, args[:2]))))


def guard(args):
    if len(args) < 2 or not all(isinstance(a, str) for a in args):
        _blocked(args, "malformed call")
    svc, op = args[0], args[1]
    for a in args[2:]:
        if a.split("=", 1)[0] in DENY_OPTS:
            _blocked(args, "option %s not allowed" % a.split("=", 1)[0])
    if svc == "s3":
        if op == "ls" and len(args) == 3 and S3_ANY.match(args[2]):
            return
        # exactly: s3 cp s3://<log key prefix> <dir under CASE/raw>/ --recursive --only-show-errors
        if op == "cp" and len(args) == 6 and args[4:] == ["--recursive", "--only-show-errors"] \
                and S3_LOG_KEY.match(args[2]) and ".." not in args[2] \
                and os.path.realpath(args[3]).startswith(os.path.realpath(RAW) + os.sep):
            return
        _blocked(args, "s3 call outside the log-download pattern")
    if op in ALLOW.get(svc, ()):
        return
    _blocked(args, "operation not in the allow-list")


def classify(err):
    for st, keys in (("absent", ("NoSuch", "NotFound", "AWSOrganizationsNotInUse")),
                     ("denied", ("AccessDenied", "UnauthorizedOperation", "not authorized", "AuthorizationError")),
                     ("not_enabled", ("InvalidAccessException", "not subscribed", "SubscriptionRequired", "is not enabled")),
                     ("unavailable", ("OptInRequired", "Could not connect", "UnrecognizedClient", "InvalidClientTokenId"))):
        if any(k in err for k in keys):
            return st
    return "error"


def gap(check, region, status, detail):
    with open(GAPS, "a", encoding="utf-8") as f:
        f.write("%s\t%s\t%s\t%s\t%s\n" % (PHASE, check, region or "-", status,
                                          re.sub(r"\s+", " ", str(detail)).strip()[:300]))


def save(rel, data):
    p = os.path.join(RAW, PHASE, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        if isinstance(data, str):
            f.write(data)
        else:
            json.dump(data, f, ensure_ascii=False)
    return p


def aws(args, region=None, out=None, check=None, output="json"):
    guard(args)
    cmd = ["aws"] + args + ["--region", region or REGION, "--cli-connect-timeout", "10", "--cli-read-timeout", "300"]
    if args[0] != "s3":
        cmd += ["--output", output]
    with open(CMDLOG, "a", encoding="utf-8") as f:
        f.write("%s\t%s\t%s\n" % (ISO(dt.datetime.now(dt.timezone.utc)), PHASE, " ".join(cmd)))
    p = subprocess.run(cmd, capture_output=True, text=True, env=ENV)
    if p.returncode != 0:
        # `s3 ls` on an empty prefix exits 1 with no stderr: nothing logged that day
        st = "absent" if (args[0] == "s3" and not p.stderr.strip()) else classify(p.stderr)
        if st != "absent":
            gap(check or "%s:%s" % (args[0], args[1]), region or REGION, st, p.stderr)
        return {"__absent__": True} if st == "absent" else None
    data = p.stdout
    if output == "json" and args[0] != "s3":
        data = json.loads(p.stdout) if p.stdout.strip() else {}
    if out:
        save(out, data)
    return data


def log(msg):
    print("[ir:%s] %s" % (PHASE, msg), flush=True)


def ok(d):
    return d is not None and not (isinstance(d, dict) and d.get("__absent__"))


def days():
    d, out = START.date(), []
    while d <= END.date():
        out.append(d)
        d += dt.timedelta(days=1)
    return out


def load_sources():
    p = os.path.join(RAW, "scope", "sources.json")
    if not os.path.exists(p):
        sys.exit("Run the 'scope' phase first.")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def cw_filter(group, region, rel, pattern=None, stream_prefix=None, cap=None, check="cwlogs", start=None, end=None):
    cap = cap or CAP["logs"]
    args = ["logs", "filter-log-events", "--log-group-name", group,
            "--start-time", MS(start or START), "--end-time", MS(end or END),
            "--max-items", str(cap), "--query", "events[].{t:timestamp,s:logStreamName,m:message}"]
    if pattern:
        args += ["--filter-pattern", pattern]
    if stream_prefix:
        args += ["--log-stream-name-prefix", stream_prefix]
    data = aws(args, region=region, out=rel, check=check)
    if isinstance(data, list) and len(data) >= cap:
        gap(check, region, "truncated", "%s: tope de %d eventos (subir caps o acotar ventana)" % (group, cap))
    return data


def s3_download_days(bucket, base, kind, region, budget):
    """Download s3://bucket/<base>YYYY/MM/DD/ for each day in the window. Returns MB budget left."""
    for d in days():
        prefix = "%s%s/" % (base, d.strftime("%Y/%m/%d"))
        ls = aws(["s3", "ls", "s3://%s/%s" % (bucket, prefix)], region=region, check=kind, output="text")
        if not isinstance(ls, str):
            continue
        size = sum(int(x.split()[2]) for x in ls.splitlines() if len(x.split()) >= 4 and x.split()[2].isdigit())
        if size / 1e6 > budget:
            gap(kind, region, "truncated", "s3://%s/%s: %.0f MB excede el tope restante (%.0f MB)" % (bucket, prefix, size / 1e6, budget))
            return 0
        if size:
            dest = os.path.join(RAW, PHASE, kind, bucket, prefix)
            aws(["s3", "cp", "s3://%s/%s" % (bucket, prefix), dest.rstrip("/") + "/", "--recursive", "--only-show-errors"],
                region=region, check=kind, output="text")
            budget -= size / 1e6
    return budget


def lg_from_arn(arn):
    # arn:aws:logs:<region>:<acct>:log-group:<name>[:*]
    parts = arn.split(":")
    return parts[6], parts[3]


def terms_pattern(terms):
    return " ".join('?"%s"' % t.replace('"', '') for t in terms)


def fname(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s.strip("/"))


def linked_list():
    """case.json 'linked' may be one dict (two-account case) or a list (AWS Organization with N accounts)."""
    ln = cfg.get("linked") or []
    return [ln] if isinstance(ln, dict) else list(ln)


# ------------------------------------------------------------------ SCOPE
def scope():
    ident = aws(["sts", "get-caller-identity"], out="identity.json", check="identity")
    if not ok(ident):
        sys.exit("Identity check failed; see gaps.tsv")
    acct = ident["Account"]
    regs = aws(["ec2", "describe-regions", "--query", "Regions[].RegionName"], out="regions.json") or [REGION]
    S = dict(account=acct, investigator_arn=ident["Arn"], regions=sorted(regs), instances={}, dbs={},
             app_ips=[], db_ips=[], egress_ips=[], app_enis=[], db_enis=[], vpcs=[], subnets=[], roles={}, nat_ids=[],
             trails=[], flowlogs=[], albs=[], waf=[], resolver=[], log_groups_candidates=[], rds_log_groups=[],
             guardduty={}, retention={}, peering=[], linked=linked_list(), org={})

    def add_instance(iid, role_label):
        d = aws(["ec2", "describe-instances", "--instance-ids", iid], out="instances/%s.json" % iid, check="ec2:instance")
        if not ok(d):
            return
        for res in d.get("Reservations", []):
            for i in res.get("Instances", []):
                info = dict(role=role_label, state=i.get("State", {}).get("Name"), vpc=i.get("VpcId"),
                            subnet=i.get("SubnetId"), launch=i.get("LaunchTime"),
                            profile=(i.get("IamInstanceProfile") or {}).get("Arn"),
                            imds=(i.get("MetadataOptions") or {}).get("HttpTokens"),
                            sgs=[g["GroupId"] for g in i.get("SecurityGroups", [])], enis=[], private_ips=[], public_ips=[])
                for ni in i.get("NetworkInterfaces", []):
                    info["enis"].append(ni["NetworkInterfaceId"])
                    for pa in ni.get("PrivateIpAddresses", []):
                        info["private_ips"].append(pa["PrivateIpAddress"])
                        if (pa.get("Association") or {}).get("PublicIp"):
                            info["public_ips"].append(pa["Association"]["PublicIp"])
                if not info["private_ips"] and i.get("PrivateIpAddress"):
                    info["private_ips"].append(i["PrivateIpAddress"])
                if i.get("PublicIpAddress") and i["PublicIpAddress"] not in info["public_ips"]:
                    info["public_ips"].append(i["PublicIpAddress"])
                S["instances"][iid] = info
                tgt_e, tgt_i = ("db_enis", "db_ips") if role_label == "db" else ("app_enis", "app_ips")
                S[tgt_e] += info["enis"]
                S[tgt_i] += info["private_ips"] + info["public_ips"]
                S["vpcs"].append(info["vpc"])
                S["subnets"].append(info["subnet"])
                if info["profile"]:
                    prof = aws(["iam", "get-instance-profile", "--instance-profile-name", info["profile"].split("/")[-1]],
                               out="iam/profile_%s.json" % iid, check="iam:profile")
                    for r in ((prof or {}).get("InstanceProfile") or {}).get("Roles", []):
                        S["roles"].setdefault(r["RoleName"], {"arn": r["Arn"], "instances": []})["instances"].append(iid)

    for iid in cfg.get("instances", []):
        add_instance(iid, "app")
    for iid in cfg.get("db_instances_ec2", []):
        add_instance(iid, "db")
    log("instancias: %d, roles: %s" % (len(S["instances"]), ", ".join(S["roles"]) or "-"))

    # RDS / Aurora
    for db in cfg.get("rds", []):
        members = [db]
        cl = aws(["rds", "describe-db-clusters", "--db-cluster-identifier", db], out="rds/cluster_%s.json" % db, check="rds")
        if ok(cl) and cl.get("DBClusters"):
            c = cl["DBClusters"][0]
            members = [m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", [])]
            S["dbs"][db] = dict(kind="cluster", engine=c.get("Engine"), endpoint=c.get("Endpoint"),
                                cw_exports=c.get("EnabledCloudwatchLogsExports", []), members=members,
                                iam_auth=c.get("IAMDatabaseAuthenticationEnabled"))
            for t in c.get("EnabledCloudwatchLogsExports", []):
                S["rds_log_groups"].append(["/aws/rds/cluster/%s/%s" % (db, t), REGION])
        for m in members:
            di = aws(["rds", "describe-db-instances", "--db-instance-identifier", m], out="rds/instance_%s.json" % m, check="rds")
            if not ok(di) or not di.get("DBInstances"):
                continue
            x = di["DBInstances"][0]
            sgs = [g["VpcSecurityGroupId"] for g in x.get("VpcSecurityGroups", [])]
            S["dbs"].setdefault(m, {}).update(kind="instance", engine=x.get("Engine"),
                                              endpoint=(x.get("Endpoint") or {}).get("Address"), sgs=sgs,
                                              public=x.get("PubliclyAccessible"), vpc=(x.get("DBSubnetGroup") or {}).get("VpcId"),
                                              cw_exports=x.get("EnabledCloudwatchLogsExports", []),
                                              iam_auth=x.get("IAMDatabaseAuthenticationEnabled"))
            for t in x.get("EnabledCloudwatchLogsExports", []):
                S["rds_log_groups"].append(["/aws/rds/instance/%s/%s" % (m, t), REGION])
            if S["dbs"][m]["vpc"]:
                S["vpcs"].append(S["dbs"][m]["vpc"])
            if sgs:
                enis = aws(["ec2", "describe-network-interfaces", "--filters", "Name=group-id,Values=%s" % ",".join(sgs),
                            "Name=requester-id,Values=amazon-rds", "--query",
                            "NetworkInterfaces[].{Id:NetworkInterfaceId,Ip:PrivateIpAddress,Subnet:SubnetId,Pub:Association.PublicIp}"],
                           out="rds/enis_%s.json" % m, check="ec2:eni")
                for e in enis or []:
                    S["db_enis"].append(e["Id"])
                    S["db_ips"] += [e["Ip"]] + ([e["Pub"]] if e.get("Pub") else [])
                    S["subnets"].append(e["Subnet"])
            aws(["rds", "describe-db-log-files", "--db-instance-identifier", m], out="rds/logfiles_%s.json" % m, check="rds:logs")
    log("bases de datos: %s" % (", ".join(S["dbs"]) or "-"))

    # Role blast radius (what stolen instance credentials could do)
    for rn in S["roles"]:
        aws(["iam", "get-role", "--role-name", rn], out="iam/role_%s.json" % rn, check="iam:role")
        att = aws(["iam", "list-attached-role-policies", "--role-name", rn], out="iam/attached_%s.json" % rn, check="iam:role")
        for p in (att or {}).get("AttachedPolicies", []):
            if ":aws:policy/" in p["PolicyArn"]:
                continue  # AWS-managed: name is enough
            pol = aws(["iam", "get-policy", "--policy-arn", p["PolicyArn"]], check="iam:policy")
            if ok(pol):
                aws(["iam", "get-policy-version", "--policy-arn", p["PolicyArn"], "--version-id",
                     pol["Policy"]["DefaultVersionId"]], out="iam/policy_%s.json" % p["PolicyName"], check="iam:policy")
        inl = aws(["iam", "list-role-policies", "--role-name", rn], check="iam:role")
        for pn in (inl or {}).get("PolicyNames", []):
            aws(["iam", "get-role-policy", "--role-name", rn, "--policy-name", pn], out="iam/inline_%s_%s.json" % (rn, pn), check="iam:role")

    S["vpcs"] = sorted({v for v in S["vpcs"] if v})
    S["subnets"] = sorted({v for v in S["subnets"] if v})
    if S["vpcs"]:
        nat = aws(["ec2", "describe-nat-gateways", "--filter", "Name=vpc-id,Values=%s" % ",".join(S["vpcs"])],
                  out="network/nat.json", check="ec2:nat")
        for n in (nat or {}).get("NatGateways", []):
            S["egress_ips"] += [a["PublicIp"] for a in n.get("NatGatewayAddresses", []) if a.get("PublicIp")]
            S["nat_ids"].append(n["NatGatewayId"])
        aws(["ec2", "describe-vpc-endpoints", "--filters", "Name=vpc-id,Values=%s" % ",".join(S["vpcs"])],
            out="network/vpc_endpoints.json", check="ec2:vpce")
        # Cross-account paths (app and DB in different accounts): peering, TGW, PrivateLink services
        vf = ",".join(S["vpcs"])
        for side in ("requester", "accepter"):
            pc = aws(["ec2", "describe-vpc-peering-connections", "--filters", "Name=%s-vpc-info.vpc-id,Values=%s" % (side, vf)],
                     out="network/peering_%s.json" % side, check="ec2:peering")
            for p in (pc or {}).get("VpcPeeringConnections", []):
                r, a = p.get("RequesterVpcInfo") or {}, p.get("AccepterVpcInfo") or {}
                S["peering"].append(dict(id=p["VpcPeeringConnectionId"], status=(p.get("Status") or {}).get("Code"),
                                         requester="%s/%s/%s" % (r.get("OwnerId"), r.get("VpcId"), r.get("CidrBlock")),
                                         accepter="%s/%s/%s" % (a.get("OwnerId"), a.get("VpcId"), a.get("CidrBlock"))))
        tgw = aws(["ec2", "describe-transit-gateway-attachments", "--filters", "Name=resource-id,Values=%s" % vf],
                  out="network/tgw_attachments.json", check="ec2:tgw")
        for t in (tgw or {}).get("TransitGatewayAttachments", []):
            S["peering"].append(dict(id=t["TransitGatewayAttachmentId"], status=t.get("State"),
                                     requester="%s/%s" % (t.get("ResourceOwnerId"), t.get("ResourceId")),
                                     accepter="TGW %s (owner %s)" % (t.get("TransitGatewayId"), t.get("TransitGatewayOwnerId"))))
        aws(["ec2", "describe-vpc-endpoint-service-configurations"], out="network/endpoint_services.json", check="ec2:vpce")
    for iid in S["instances"]:
        for sg in S["instances"][iid]["sgs"]:
            aws(["ec2", "describe-security-groups", "--group-ids", sg], out="network/sg_%s.json" % sg, check="ec2:sg")

    # CloudTrail
    tr = aws(["cloudtrail", "describe-trails", "--include-shadow-trails"], out="cloudtrail/trails.json", check="cloudtrail")
    for t in (tr or {}).get("trailList", []):
        st = aws(["cloudtrail", "get-trail-status", "--name", t["TrailARN"]], region=t["HomeRegion"], check="cloudtrail")
        sel = aws(["cloudtrail", "get-event-selectors", "--trail-name", t["TrailARN"]], region=t["HomeRegion"],
                  out="cloudtrail/selectors_%s.json" % t["Name"], check="cloudtrail") or {}
        data_events = any(s.get("DataResources") for s in sel.get("EventSelectors") or []) or \
            any(any(f.get("Field") == "eventCategory" and "Data" in (f.get("Equals") or []) for f in s.get("FieldSelectors", []))
                for s in sel.get("AdvancedEventSelectors") or [])
        cw = t.get("CloudWatchLogsLogGroupArn")
        S["trails"].append(dict(name=t["Name"], arn=t["TrailARN"], home=t["HomeRegion"], multi=t.get("IsMultiRegionTrail"),
                                org=t.get("IsOrganizationTrail"), bucket=t.get("S3BucketName"), prefix=t.get("S3KeyPrefix") or "",
                                logging=(st or {}).get("IsLogging"), data_events=data_events,
                                cw_group=list(lg_from_arn(cw)) if cw else None))
    if not [t for t in S["trails"] if t["logging"]]:
        gap("cloudtrail", REGION, "missing", "No hay trail registrando: solo queda Event History (90 días, solo management events)")

    # VPC Flow Logs (VPC, subnets, ENIs of app and DB)
    res_ids = S["vpcs"] + S["subnets"] + S["app_enis"] + S["db_enis"]
    if res_ids:
        fl = aws(["ec2", "describe-flow-logs", "--filter", "Name=resource-id,Values=%s" % ",".join(res_ids)],
                 out="network/flowlogs.json", check="vpcflow")
        for f in (fl or {}).get("FlowLogs", []):
            S["flowlogs"].append(dict(id=f["FlowLogId"], resource=f["ResourceId"], traffic=f.get("TrafficType"),
                                      dest_type=f.get("LogDestinationType"), group=f.get("LogGroupName"),
                                      dest=f.get("LogDestination"), fmt=f.get("LogFormat"), status=f.get("FlowLogStatus"),
                                      file_format=(f.get("DestinationOptions") or {}).get("FileFormat", "plain-text"),
                                      hive=(f.get("DestinationOptions") or {}).get("HiveCompatiblePartitions")))
        if not S["flowlogs"]:
            gap("vpcflow", REGION, "missing", "Sin VPC Flow Logs para VPC/subredes/ENIs de la app o la BD")

    # CloudWatch log groups (inventory + candidates for app logs)
    lgs = aws(["logs", "describe-log-groups", "--max-items", "5000", "--query",
               "logGroups[].{n:logGroupName,r:retentionInDays,b:storedBytes}"], out="cloudwatch/log_groups.json", check="cwlogs")
    kw = re.compile(r"(app|web|api|nginx|apache|httpd|php|node|java|tomcat|iis|django|rails|spring|syslog|messages|secure|auth|access|error)", re.I)
    ids = list(S["instances"])
    flow_groups = {f["group"] for f in S["flowlogs"]}
    for g in lgs or []:
        S["retention"][g["n"]] = g.get("r")
        if g["n"] in flow_groups:
            continue
        if any(i in g["n"] for i in ids) or (kw.search(g["n"]) and not g["n"].startswith(("/aws/rds/", "/aws/lambda/", "aws-waf-logs"))):
            S["log_groups_candidates"].append(g["n"])

    # Load balancers fronting the app instances
    tgs = aws(["elbv2", "describe-target-groups"], out="elb/target_groups.json", check="elbv2")
    lb_arns = set()
    for tg in (tgs or {}).get("TargetGroups", []):
        th = aws(["elbv2", "describe-target-health", "--target-group-arn", tg["TargetGroupArn"]], check="elbv2")
        if any(d["Target"]["Id"] in ids or d["Target"]["Id"] in S["app_ips"] for d in (th or {}).get("TargetHealthDescriptions", [])):
            lb_arns.update(tg.get("LoadBalancerArns", []))
    for arn in sorted(lb_arns):
        at = aws(["elbv2", "describe-load-balancer-attributes", "--load-balancer-arn", arn], check="elbv2")
        a = {x["Key"]: x["Value"] for x in (at or {}).get("Attributes", [])}
        S["albs"].append(dict(arn=arn, logs=a.get("access_logs.s3.enabled") == "true",
                              bucket=a.get("access_logs.s3.bucket"), prefix=a.get("access_logs.s3.prefix") or ""))
        if a.get("access_logs.s3.enabled") != "true":
            gap("elb", REGION, "missing", "Access logs deshabilitados en %s" % arn.split("/")[-2])
        acl = aws(["wafv2", "get-web-acl-for-resource", "--resource-arn", arn], check="wafv2")
        if ok(acl) and acl.get("WebACL"):
            lc = aws(["wafv2", "get-logging-configuration", "--resource-arn", acl["WebACL"]["ARN"]], check="wafv2")
            dests = ((lc or {}).get("LoggingConfiguration") or {}).get("LogDestinationConfigs", [])
            S["waf"].append(dict(acl=acl["WebACL"]["Name"], dests=dests))
    if ids and not lb_arns:
        gap("elb", REGION, "missing", "No se encontró ALB/NLB apuntando a las instancias (¿expuestas directo?)")

    # Route 53 Resolver query logs
    if S["vpcs"]:
        asc = aws(["route53resolver", "list-resolver-query-log-config-associations", "--filters",
                   "Name=ResourceId,Values=%s" % ",".join(S["vpcs"])], check="resolver")
        for a in (asc or {}).get("ResolverQueryLogConfigAssociations", []):
            c = aws(["route53resolver", "get-resolver-query-log-config", "--resolver-query-log-config-id",
                     a["ResolverQueryLogConfigId"]], check="resolver")
            if ok(c):
                S["resolver"].append(dict(vpc=a["ResourceId"], dest=c["ResolverQueryLogConfig"]["DestinationArn"]))

    # AWS Organizations context. Listing accounts/SCPs only works from the management account or a
    # delegated admin (set case.json "org_read": true for the latter).
    org = aws(["organizations", "describe-organization"], out="org/organization.json", check="organizations")
    if ok(org) and org.get("Organization"):
        o = org["Organization"]
        S["org"] = dict(id=o.get("Id"), management=o.get("MasterAccountId"), accounts={})
        if acct == o.get("MasterAccountId") or cfg.get("org_read"):
            la = aws(["organizations", "list-accounts"], out="org/accounts.json", check="organizations:admin")
            S["org"]["accounts"] = {a["Id"]: a.get("Name") for a in (la or {}).get("Accounts", [])}
            aws(["organizations", "list-delegated-administrators"], out="org/delegated_admins.json", check="organizations:admin")
            aws(["organizations", "list-policies", "--filter", "SERVICE_CONTROL_POLICY"], out="org/scps.json", check="organizations:admin")
    aws(["iam", "get-role", "--role-name", "OrganizationAccountAccessRole"], out="iam/role_OrganizationAccountAccessRole.json",
        check="iam:orgrole")

    # GuardDuty status per region
    for r in S["regions"]:
        det = aws(["guardduty", "list-detectors"], region=r, check="guardduty")
        S["guardduty"][r] = (det or {}).get("DetectorIds", [])

    S["db_ips"] += cfg.get("db_ips", [])          # manual: when RDS ENIs aren't visible / DB elsewhere
    S["app_ips"] += cfg.get("app_ips", [])        # manual: app IPs as seen by the DB when the app is in another account
    S["egress_ips"] += cfg.get("known_ips", [])   # manual: own/legit IPs (office, partners, other NATs)
    for k in ("app_ips", "db_ips", "egress_ips", "app_enis", "db_enis", "log_groups_candidates"):
        S[k] = sorted(set(S[k]))
    save("sources.json", S)
    log("fuentes: trails=%d flowlogs=%d albs=%d waf=%d resolver=%d candidatos_logs=%d" % (
        len(S["trails"]), len(S["flowlogs"]), len(S["albs"]), len(S["waf"]), len(S["resolver"]), len(S["log_groups_candidates"])))


# ------------------------------------------------------------------ EVIDENCE
APP_TERMS = ["UNION SELECT", "union select", "information_schema", "INFORMATION_SCHEMA", "OR 1=1", "or 1=1", "' OR '",
             "sleep(", "SLEEP(", "pg_sleep", "benchmark(", "xp_cmdshell", "../", "..%2f", "/etc/passwd", "169.254.169.254",
             "latest/meta-data", "/bin/sh", "/bin/bash", "wget ", "curl ", "base64", "<script", "${jndi:", "cmd=",
             "exec(", "eval(", "phpinfo", ".env", ".git/", "sqlmap", "nikto", "nuclei", "Exception", "Traceback"]


def metric(ns, name, dims, rel, region, start, end, stat="Sum"):
    span = (end - start).total_seconds()
    period = max(60, int(-(-span // 1440 // 60) * 60))
    args = ["cloudwatch", "get-metric-statistics", "--namespace", ns, "--metric-name", name,
            "--start-time", ISO(start), "--end-time", ISO(end), "--period", str(period), "--statistics", stat, "Maximum",
            "--dimensions"] + ["Name=%s,Value=%s" % kv for kv in dims]
    aws(args, region=region, out=rel, check="cloudwatch:metrics")


def evidence():
    S = load_sources()
    acct, ids = S["account"], list(S["instances"])
    app_ids = [i for i, v in S["instances"].items() if v["role"] == "app"]
    linked = linked_list()
    linked_ids = [i for ln in linked for i in ln.get("instances", [])]
    linked_roles = [r.split("/")[-1] for ln in linked for r in ln.get("roles", [])]

    # 1. CloudTrail Event History (management events, 90 days)
    if START < NOW - dt.timedelta(days=90):
        gap("cloudtrail:lookup", "-", "limit", "La ventana empieza hace >90 días: Event History no la cubre; se usan logs del trail")
    lookups = [("write", r, None) for r in S["regions"]]
    lookups += [("instance", r, ("Username", i)) for r in S["regions"] for i in app_ids + linked_ids]
    for r in sorted({REGION, "us-east-1"}):
        lookups += [("res", r, ("ResourceName", i)) for i in ids]
        lookups += [("src", r, ("EventSource", s)) for s in ("rds.amazonaws.com", "secretsmanager.amazonaws.com",
                                                             "ssm.amazonaws.com", "signin.amazonaws.com")]
        lookups += [("res", r, ("ResourceName", d)) for d in S["dbs"]]
    for kind, r, attr in lookups:
        la = "AttributeKey=%s,AttributeValue=%s" % attr if attr else "AttributeKey=ReadOnly,AttributeValue=false"
        tag = "%s_%s" % (kind, fname(attr[1]) if attr else "all")
        data = aws(["cloudtrail", "lookup-events", "--start-time", ISO(START), "--end-time", ISO(END),
                    "--max-items", str(CAP["events"]), "--lookup-attributes", la, "--query", "Events[].CloudTrailEvent"],
                   region=r, out="cloudtrail/lookup/%s/%s.json" % (r, tag), check="cloudtrail:lookup")
        if isinstance(data, list) and len(data) >= CAP["events"]:
            gap("cloudtrail:lookup", r, "truncated", "%s: tope de %d eventos" % (tag, CAP["events"]))
    log("CloudTrail Event History: %d consultas" % len(lookups))

    # 2. Trail logs (data events and >90 days): CloudWatch Logs if integrated, else S3
    terms = ids + list(S["dbs"]) + list(S["roles"]) + linked_ids + linked_roles
    budget = CAP["s3_mb"]
    for t in [t for t in S["trails"] if t["logging"]]:
        if t["cw_group"] and terms:
            cw_filter(t["cw_group"][0], t["cw_group"][1], "cloudtrail/cw_%s.json" % fname(t["name"]), terms_pattern(terms),
                      cap=CAP["events"], check="cloudtrail:cw")
        elif t["data_events"] or START < NOW - dt.timedelta(days=90) or cfg.get("ct_s3"):
            base = (t["prefix"] + "/" if t["prefix"] else "") + "AWSLogs/"
            if t["org"]:
                ls = aws(["s3", "ls", "s3://%s/%s" % (t["bucket"], base)], output="text", check="cloudtrail:s3")
                org = [x.split()[-1] for x in ls.splitlines() if x.split() and x.split()[-1].startswith("o-")] if isinstance(ls, str) else []
                base += org[0] if org else ""
            for r in sorted({REGION, "us-east-1"}):
                budget = s3_download_days(t["bucket"], "%s%s/CloudTrail/%s/" % (base, acct, r), "cloudtrail_s3", r, budget)
        if not t["data_events"]:
            gap("cloudtrail:data", "-", "missing", "Trail %s sin data events: no hay registro de lecturas S3/DynamoDB" % t["name"])

    # 2b. Central buckets (log-archive account of an AWS Organization): CloudTrail and flow logs of OTHER accounts
    for kind, svc, key in (("cloudtrail_s3", "CloudTrail", "ct_buckets"), ("flow_s3", "vpcflowlogs", "flow_buckets")):
        for b in cfg.get(key, []):
            base = (b["prefix"].strip("/") + "/" if b.get("prefix") else "") + "AWSLogs/" + (b["org_id"] + "/" if b.get("org_id") else "")
            for a in b.get("accounts", []):
                for r in b.get("regions") or sorted({REGION, "us-east-1"}):
                    budget = s3_download_days(b["bucket"], "%s%s/%s/%s/" % (base, a, svc, r), kind, b.get("bucket_region", REGION), budget)

    # 3. VPC Flow Logs for app + DB ENIs
    enis = S["app_enis"] + S["db_enis"]
    save("flow_formats.json", {f["id"]: f["fmt"] for f in S["flowlogs"]})
    for f in S["flowlogs"]:
        if f["status"] != "ACTIVE":
            gap("vpcflow", REGION, "inactive", "%s en %s" % (f["id"], f["resource"]))
        if f["dest_type"] == "cloud-watch-logs" and f["group"]:
            for e in enis:
                cw_filter(f["group"], REGION, "flow/cw_%s_%s.json" % (f["id"], e), stream_prefix=e, cap=CAP["flow"], check="vpcflow")
        elif f["dest_type"] == "s3" and f["dest"]:
            if f["file_format"] != "plain-text" or f["hive"]:
                gap("vpcflow", REGION, "unsupported", "%s: formato %s/hive=%s no soportado por el analizador" % (f["id"], f["file_format"], f["hive"]))
                continue
            bucket, _, pfx = f["dest"].split(":::", 1)[1].partition("/")
            budget = s3_download_days(bucket, "%sAWSLogs/%s/vpcflowlogs/%s/" % (pfx.rstrip("/") + "/" if pfx else "", acct, REGION),
                                      "flow_s3", REGION, budget)
        else:
            gap("vpcflow", REGION, "unsupported", "%s destino %s" % (f["id"], f["dest_type"]))

    # 4. Application logs (CloudWatch) — suspicious patterns
    groups = cfg.get("log_groups") or S["log_groups_candidates"]
    if not cfg.get("log_groups"):
        gap("applogs", REGION, "assumed", "log_groups no definidos en case.json; candidatos heurísticos: %s" % (", ".join(groups[:10]) or "ninguno"))
    half = len(APP_TERMS) // 2
    for g in groups:
        for n, chunk in enumerate((APP_TERMS[:half], APP_TERMS[half:])):
            cw_filter(g, REGION, "applogs/%s_%d.json" % (fname(g), n), terms_pattern(chunk), check="applogs")

    # 5. Database logs (CloudWatch exports, else RDS log files)
    for g, r in S["rds_log_groups"]:
        cw_filter(g, r, "dblogs/cw_%s.json" % fname(g), check="dblogs")
    db_budget = CAP["db_log_mb"]
    for m, d in S["dbs"].items():
        if d.get("kind") != "instance" or d.get("cw_exports"):
            continue
        p = os.path.join(RAW, "scope", "rds", "logfiles_%s.json" % m)
        files = []
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                files = json.load(fh).get("DescribeDBLogFiles", [])
        for lf in files:
            if lf.get("LastWritten", 0) < int(MS(START)) or lf.get("Size", 0) / 1e6 > db_budget:
                continue
            db_budget -= lf.get("Size", 0) / 1e6
            aws(["rds", "download-db-log-file-portion", "--db-instance-identifier", m, "--log-file-name", lf["LogFileName"],
                 "--starting-token", "0", "--query", "LogFileData"], out="dblogs/rds_%s_%s.log" % (m, fname(lf["LogFileName"])),
                check="dblogs", output="text")
    if S["dbs"] and not S["rds_log_groups"] and not os.path.isdir(os.path.join(RAW, PHASE, "dblogs")):
        gap("dblogs", REGION, "missing", "Sin logs de BD disponibles (ni exportados a CloudWatch ni archivos RDS en la ventana)")

    # 6. RDS events, snapshots (sharing = classic exfil), export tasks
    if S["dbs"]:
        ev_start = max(START, NOW - dt.timedelta(days=14))
        if START < ev_start:
            gap("rds:events", REGION, "limit", "RDS describe-events solo retiene 14 días; lo anterior se ve en CloudTrail")
        aws(["rds", "describe-events", "--start-time", ISO(ev_start), "--end-time", ISO(END), "--max-items", "5000"],
            out="rds/events.json", check="rds:events")
        snaps = aws(["rds", "describe-db-snapshots", "--snapshot-type", "manual"], out="rds/snapshots_db.json", check="rds:snapshots")
        for s in (snaps or {}).get("DBSnapshots", []):
            aws(["rds", "describe-db-snapshot-attributes", "--db-snapshot-identifier", s["DBSnapshotIdentifier"]],
                out="rds/snapattr_%s.json" % fname(s["DBSnapshotIdentifier"]), check="rds:snapshots")
        csn = aws(["rds", "describe-db-cluster-snapshots", "--snapshot-type", "manual"], out="rds/snapshots_cluster.json", check="rds:snapshots")
        for s in (csn or {}).get("DBClusterSnapshots", []):
            aws(["rds", "describe-db-cluster-snapshot-attributes", "--db-cluster-snapshot-identifier", s["DBClusterSnapshotIdentifier"]],
                out="rds/snapattr_%s.json" % fname(s["DBClusterSnapshotIdentifier"]), check="rds:snapshots")
        aws(["rds", "describe-export-tasks"], out="rds/export_tasks.json", check="rds:export")

    # 7. CloudWatch metrics: window + 7-day baseline before it
    base_start = START - dt.timedelta(days=7)
    for iid in S["instances"]:
        for mname in ("NetworkOut", "NetworkIn", "CPUUtilization"):
            stat = "Average" if mname == "CPUUtilization" else "Sum"
            metric("AWS/EC2", mname, [("InstanceId", iid)], "metrics/win/ec2_%s_%s.json" % (iid, mname), REGION, START, END, stat)
            metric("AWS/EC2", mname, [("InstanceId", iid)], "metrics/base/ec2_%s_%s.json" % (iid, mname), REGION, base_start, START, stat)
    for m, d in S["dbs"].items():
        if d.get("kind") != "instance":
            continue
        for mname in ("NetworkTransmitThroughput", "ReadThroughput", "ReadIOPS", "DatabaseConnections", "CPUUtilization"):
            metric("AWS/RDS", mname, [("DBInstanceIdentifier", m)], "metrics/win/rds_%s_%s.json" % (m, mname), REGION, START, END, "Average")
            metric("AWS/RDS", mname, [("DBInstanceIdentifier", m)], "metrics/base/rds_%s_%s.json" % (m, mname), REGION, base_start, START, "Average")
    for nid in S["nat_ids"]:
        metric("AWS/NATGateway", "BytesOutToDestination", [("NatGatewayId", nid)], "metrics/win/nat_%s_BytesOut.json" % nid, REGION, START, END)
        metric("AWS/NATGateway", "BytesOutToDestination", [("NatGatewayId", nid)], "metrics/base/nat_%s_BytesOut.json" % nid, REGION, base_start, START)

    # 8. GuardDuty findings (all regions with a detector)
    crit = json.dumps({"Criterion": {"updatedAt": {"GreaterThanOrEqual": int(MS(START))}}})
    for r, dets in S["guardduty"].items():
        for det in dets:
            idl = aws(["guardduty", "list-findings", "--detector-id", det, "--finding-criteria", crit, "--max-items", "1000"],
                      region=r, check="guardduty")
            fids = (idl or {}).get("FindingIds", [])
            for n in range(0, len(fids), 50):
                aws(["guardduty", "get-findings", "--detector-id", det, "--finding-ids"] + fids[n:n + 50],
                    region=r, out="guardduty/%s_%d.json" % (r, n), check="guardduty")
    if not any(S["guardduty"].values()):
        gap("guardduty", "-", "missing", "GuardDuty no habilitado en ninguna región")

    # 9. SSM history on the instances (read-only history; never start sessions/commands)
    for iid in ids:
        aws(["ssm", "describe-sessions", "--state", "History", "--filters", "key=Target,value=%s" % iid],
            out="ssm/sessions_%s.json" % iid, check="ssm")
        aws(["ssm", "list-commands", "--instance-id", iid, "--max-items", "500"], out="ssm/commands_%s.json" % iid, check="ssm")

    # 10. ALB access logs (S3)
    for a in [a for a in S["albs"] if a["logs"]]:
        base = (a["prefix"] + "/" if a["prefix"] else "") + "AWSLogs/%s/elasticloadbalancing/%s/" % (acct, REGION)
        budget = s3_download_days(a["bucket"], base, "alb_s3", REGION, budget)

    # 11. Route 53 Resolver query logs from the app instances; WAF blocked requests
    for rs in S["resolver"]:
        if ":logs:" in rs["dest"]:
            g, r = lg_from_arn(rs["dest"])
            for ip in [ip for i in app_ids for ip in S["instances"][i]["private_ips"]]:
                cw_filter(g, r, "resolver/%s_%s.json" % (rs["vpc"], ip), '{ $.srcaddr = "%s" }' % ip, check="resolver")
        else:
            gap("resolver", REGION, "skipped", "Resolver logs en %s (no CloudWatch): no descargados" % rs["dest"])
    for w in S["waf"]:
        for dest in w["dests"]:
            if ":logs:" in dest:
                g, r = lg_from_arn(dest)
                cw_filter(g, r, "waf/%s.json" % fname(w["acl"]), '{ $.action = "BLOCK" }', check="waf")
    log("evidencia recolectada")


# ------------------------------------------------------------------ PIVOT
def pivot():
    S = load_sources()
    ioc = cfg.get("iocs", {})
    ips, keys = ioc.get("ips", []), ioc.get("access_keys", [])
    strings = ips + ioc.get("user_agents", []) + ioc.get("domains", []) + ioc.get("strings", [])
    if not (keys or strings):
        sys.exit("case.json.iocs vacío: agrega IPs/llaves/user agents/dominios antes del pivote")
    ps = parse_t(cfg.get("pivot_start", cfg["start"]))
    pe = parse_t(cfg.get("pivot_end", cfg["end"]))
    for k in keys:  # everything the (stolen) key did, every region
        for r in S["regions"]:
            aws(["cloudtrail", "lookup-events", "--start-time", ISO(ps), "--end-time", ISO(pe), "--max-items", str(CAP["events"]),
                 "--lookup-attributes", "AttributeKey=AccessKeyId,AttributeValue=%s" % k, "--query", "Events[].CloudTrailEvent"],
                region=r, out="cloudtrail/lookup/%s/key_%s.json" % (r, k), check="cloudtrail:lookup")
    if strings:
        pat = terms_pattern(strings[:40])
        for t in [t for t in S["trails"] if t["cw_group"]]:
            cw_filter(t["cw_group"][0], t["cw_group"][1], "cloudtrail/cw_%s.json" % fname(t["name"]), pat, cap=CAP["events"],
                      check="cloudtrail:cw", start=ps, end=pe)
        groups = set(cfg.get("log_groups") or S["log_groups_candidates"])
        groups |= {f["group"] for f in S["flowlogs"] if f["group"]}  # whole flow-log group: lateral movement
        groups |= {lg_from_arn(rs["dest"])[0] for rs in S["resolver"] if ":logs:" in rs["dest"]}
        groups |= {lg_from_arn(d)[0] for w in S["waf"] for d in w["dests"] if ":logs:" in d}
        groups |= {g for g, _ in S["rds_log_groups"]}
        flow_groups = {f["group"] for f in S["flowlogs"]}
        for g in sorted(groups):
            sub = "flow" if g in flow_groups else "cw"
            cw_filter(g, REGION, "%s/%s.json" % (sub, fname(g)), pat, check="pivot:cw", start=ps, end=pe,
                      cap=CAP["flow"] if sub == "flow" else None)
    log("pivote: ips=%d llaves=%d cadenas=%d" % (len(ips), len(keys), len(strings)))


# ------------------------------------------------------------------ main
os.makedirs(RAW, exist_ok=True)
if PHASE == "pivot":  # each pivot round in its own folder: pivot1, pivot2...
    PHASE = "pivot%d" % (len([d for d in os.listdir(RAW) if d.startswith("pivot")]) + 1)
os.makedirs(os.path.join(RAW, PHASE), exist_ok=True)
if os.path.exists(GAPS):  # re-running a phase replaces its gap lines (its raw files get overwritten too)
    with open(GAPS, encoding="utf-8") as _f:
        _keep = [ln for ln in _f if not ln.startswith(PHASE + "\t")]
    with open(GAPS, "w", encoding="utf-8") as _f:
        _f.writelines(_keep)
{"scope": scope, "evidence": evidence}.get(PHASE, pivot)()

MANIFEST = os.path.join(CASE, "manifest.sha256")
_prefix = os.path.join("raw", PHASE) + os.sep
_old = []
if os.path.exists(MANIFEST):
    with open(MANIFEST, encoding="utf-8") as mf:
        _old = [l for l in mf if not l.split("  ", 1)[-1].startswith(_prefix)]
with open(MANIFEST, "w", encoding="utf-8") as mf:
    mf.writelines(_old)
    for root, _, fnames in os.walk(os.path.join(RAW, PHASE)):
        for fn in sorted(fnames):
            p = os.path.join(root, fn)
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            mf.write("%s  %s\n" % (h.hexdigest(), os.path.relpath(p, CASE)))
log("listo; hashes en manifest.sha256")
