#!/usr/bin/env python3
"""aws-security-incident analyzer. Offline: reads <case_dir>/raw/** (produced by
ir_collect.py) and writes <case_dir>/analysis/{findings.json,iocs.json,timeline.csv,report.md}.
Makes NO AWS calls.

Usage: ir_analyze.py <case_dir>
"""
import collections
import csv
import datetime as dt
import glob
import gzip
import ipaddress
import json
import os
import re
import statistics
import sys

CASE = sys.argv[1]
RAW = os.path.join(CASE, "raw")
OUT = os.path.join(CASE, "analysis")
os.makedirs(OUT, exist_ok=True)
with open(os.path.join(CASE, "case.json"), encoding="utf-8-sig") as _f:
    cfg = json.load(_f)
with open(os.path.join(RAW, "scope", "sources.json"), encoding="utf-8") as _f:
    S = json.load(_f)


def parse_t(s):
    return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00")).astimezone(dt.timezone.utc)


START, END = parse_t(cfg["start"]), parse_t(cfg["end"])
PSTART = min(START, parse_t(cfg.get("pivot_start", cfg["start"])))
PEND = max(END, parse_t(cfg.get("pivot_end", cfg["end"])))
UTC = dt.timezone.utc
_ln = cfg.get("linked") or S.get("linked") or []
LINKED = [_ln] if isinstance(_ln, dict) else list(_ln)
LINKED_ACCTS = {str(x.get("account", "")) for x in LINKED} - {""}
ORG = S.get("org") or {}
ORG_ACCTS = set(ORG.get("accounts") or {}) | {str(a) for a in cfg.get("org_accounts", [])} | ({ORG["management"]} if ORG.get("management") else set())
OWN_IPS = set(S["app_ips"]) | set(S["db_ips"]) | set(S["egress_ips"]) | set(cfg.get("app_ips", [])) | set(cfg.get("db_ips", [])) | set(cfg.get("known_ips", []))
APP_PRIV = {ip for v in S["instances"].values() if v["role"] == "app" for ip in v["private_ips"]}
APP_IPS = {ip for v in S["instances"].values() if v["role"] == "app" for ip in v["private_ips"] + v["public_ips"]} | set(cfg.get("app_ips", []))
DB_IPS = set(S["db_ips"]) | set(cfg.get("db_ips", []))
INVESTIGATOR = S.get("investigator_arn", "")
# Other investigation keys (one per account of the same case) also show up in org/central trails.
INVESTIGATORS = ({INVESTIGATOR} | set(cfg.get("investigator_arns", []))) - {""}
IOC_CFG = cfg.get("iocs", {})
IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
APP_TERMS = ["UNION SELECT", "information_schema", "OR 1=1", "' OR '", "sleep(", "pg_sleep", "benchmark(",
             "xp_cmdshell", "../", "..%2f", "/etc/passwd", "169.254.169.254", "latest/meta-data", "/bin/sh",
             "/bin/bash", "wget ", "curl ", "base64", "<script", "${jndi:", "cmd=", "exec(", "eval(", "phpinfo",
             ".env", ".git/", "sqlmap", "nikto", "nuclei", "Exception", "Traceback"]
DB_TERMS = {
    "volcado/exportación": ["into outfile", "mysqldump", "pg_dump", "copy (", "copy ", "lo_export", "load_file", "pg_read_file", "select * from"],
    "reconocimiento": ["information_schema", "pg_catalog", "show databases", "show tables", "pg_tables", "sys.tables"],
    "autenticación fallida": ["access denied", "authentication failed", "password authentication failed", "login failed"],
    "conexiones": ["connect", "connection authorized", "connection received"],
}
DB_PORTS = {3306, 5432, 1433, 1521, 27017, 6379, 5439, 9042}
DEFAULT_FLOW = ["version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
                "packets", "bytes", "start", "end", "action", "log-status"]

findings, timeline = [], []
ioc_ips = collections.defaultdict(lambda: {"score": 0, "sources": set(), "first": None, "last": None})


def ts_fmt(t):
    return t.strftime("%Y-%m-%d %H:%M:%SZ") if t else ""


def in_win(t, pivot=True):
    return t is not None and (PSTART <= t <= PEND if pivot else START <= t <= END)


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global
    except ValueError:
        return False


def add_ioc(ip, score, source, t=None):
    if not ip or ip in OWN_IPS:
        return
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return
    d = ioc_ips[ip]
    d["score"] += score
    d["sources"].add(source)
    if t:
        d["first"] = min(d["first"] or t, t)
        d["last"] = max(d["last"] or t, t)


def finding(sev, cat, title, detail, evidence=None):
    findings.append(dict(sev=sev, cat=cat, title=title, detail=detail, evidence=evidence or []))


def tl(t, source, sev, actor, ip, summary):
    if t:
        timeline.append([ts_fmt(t), source, sev, actor or "", ip or "", summary[:300]])


def jload(p):
    try:
        if p.endswith(".gz"):
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                return json.load(f)
        with open(p, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (ValueError, OSError):
        return None


def lines_of(p):
    op = gzip.open if p.endswith(".gz") else open
    with op(p, "rt", encoding="utf-8", errors="replace") as f:
        for ln in f:
            yield ln.rstrip("\n")


def rawglob(*parts):
    return sorted(glob.glob(os.path.join(RAW, *parts), recursive=True))


def cw_events(pattern):
    """Yield (time, stream, message, path) from CloudWatch filter-log-events dumps (deduplicated)."""
    seen = set()
    for p in rawglob(*pattern.split("/")):
        data = jload(p)
        if isinstance(data, list):
            for e in data:
                if isinstance(e, dict) and "m" in e:
                    k = (e.get("t"), e.get("s"), e["m"])
                    if k in seen:
                        continue
                    seen.add(k)
                    yield dt.datetime.fromtimestamp(e["t"] / 1000, UTC), e.get("s", ""), e["m"], p


# ============================================================ CloudTrail
events = {}


def add_ct(ev):
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except ValueError:
            return
    if not isinstance(ev, dict) or "eventName" not in ev:
        return
    arn = (ev.get("userIdentity") or {}).get("arn", "")
    if arn in INVESTIGATORS:
        return
    t = parse_t(ev["eventTime"])
    if not in_win(t):
        return
    events[ev.get("eventID") or json.dumps(ev, sort_keys=True)[:200]] = ev


for p in rawglob("*", "cloudtrail", "lookup", "**", "*.json"):
    for ev in jload(p) or []:
        add_ct(ev)
for t, _, m, _ in cw_events("*/cloudtrail/cw_*.json"):
    add_ct(m)
for p in rawglob("*", "cloudtrail_s3", "**", "*.json.gz"):
    for ev in (jload(p) or {}).get("Records", []):
        add_ct(ev)

ROLE_NAMES = set(S["roles"]) | {r.split("/")[-1] for x in LINKED for r in x.get("roles", [])}
INSTANCE_IDS = set(S["instances"]) | {i for x in LINKED for i in x.get("instances", [])}
SENSITIVE = {
    "High": {
        "rds": ["CreateDBSnapshot", "CreateDBClusterSnapshot", "CopyDBSnapshot", "CopyDBClusterSnapshot",
                "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute", "StartExportTask",
                "RestoreDBInstanceFromDBSnapshot", "RestoreDBClusterFromSnapshot", "RestoreDBInstanceToPointInTime",
                "RestoreDBClusterToPointInTime", "CreateDBInstanceReadReplica", "DeleteDBInstance", "DeleteDBCluster"],
        "persistencia IAM": ["CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "AttachUserPolicy",
                             "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy", "CreateRole", "UpdateAssumeRolePolicy",
                             "AddUserToGroup", "CreatePolicyVersion", "SetDefaultPolicyVersion", "AttachGroupPolicy"],
        "evasión/anti-forense": ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteDetector",
                                 "UpdateDetector", "DisassociateFromMasterAccount", "DeleteFlowLogs", "DeleteLogGroup",
                                 "DeleteLogStream", "PutRetentionPolicy", "ScheduleKeyDeletion", "DisableKey",
                                 "DeleteResolverQueryLogConfig", "DisassociateResolverQueryLogConfig"],
        "acceso a instancia": ["SendSSHPublicKey", "StartSession", "SendCommand", "GetPasswordData", "CreateKeyPair",
                               "ImportKeyPair", "ModifyInstanceAttribute"],
        "exposición S3/EBS": ["PutBucketPolicy", "PutBucketAcl", "DeletePublicAccessBlock", "DeleteBucketPublicAccessBlock",
                              "PutBucketReplication", "ModifySnapshotAttribute", "CreateSnapshot", "ModifyImageAttribute"],
    },
    "Medium": {
        "secretos": ["GetSecretValue", "BatchGetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath", "Decrypt"],
        "red": ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "ModifyDBInstance", "ModifyDBCluster",
                "CreateNetworkAclEntry", "ReplaceRoute", "CreateRoute", "AssociateAddress", "RunInstances"],
        "consola": ["ConsoleLogin", "SwitchRole", "GetFederationToken", "GetSigninToken"],
    },
}
EV_SEV = {n: (sev, cat) for sev, cats in SENSITIVE.items() for cat, names in cats.items() for n in names}


def ct_actor(ev):
    ui = ev.get("userIdentity") or {}
    return ui.get("arn") or ui.get("principalId") or ui.get("type", "")


def instance_role_call(ev):
    arn = (ev.get("userIdentity") or {}).get("arn", "")
    m = re.match(r"arn:aws[\w-]*:sts::\d+:assumed-role/([^/]+)/(.+)$", arn)
    return (m.group(1), m.group(2)) if m and (m.group(1) in ROLE_NAMES or m.group(2) in INSTANCE_IDS) else None


offbox, role_calls, denied = [], collections.Counter(), collections.Counter()
role_uas = collections.Counter()
foreign = collections.defaultdict(list)
for ev in events.values():
    t, name, ip = parse_t(ev["eventTime"]), ev["eventName"], ev.get("sourceIPAddress", "")
    actor, err = ct_actor(ev), ev.get("errorCode", "")
    ev_acct = (ev.get("userIdentity") or {}).get("accountId")
    # recipientAccountId = account that owns the resource; differs from the caller on cross-account calls
    # (works both for a member-account case and for a central log-archive case reading many accounts).
    rcpt = str(ev.get("recipientAccountId") or S["account"])
    if ev_acct and str(ev_acct).isdigit() and str(ev_acct) != rcpt:
        foreign[(str(ev_acct), rcpt)].append(ev)
    arn_ = (ev.get("userIdentity") or {}).get("arn", "")
    if "assumed-role/OrganizationAccountAccessRole/" in arn_:
        tl(t, "CloudTrail", "High", arn_, ip, "Uso de OrganizationAccountAccessRole en %s: %s [movimiento entre cuentas] %s" % (rcpt, name, err))
    if name == "AssumeRole":
        tgt = str((ev.get("requestParameters") or {}).get("roleArn", ""))
        m_ = re.match(r"arn:aws[\w-]*:iam::(\d+):role/(.+)$", tgt)
        if m_ and ev_acct and m_.group(1) != str(ev_acct):
            tl(t, "CloudTrail", "High" if instance_role_call(ev) or m_.group(2).endswith("OrganizationAccountAccessRole") else "Medium",
               arn_ or actor, ip, "AssumeRole entre cuentas %s → %s [movimiento entre cuentas] %s" % (ev_acct, tgt, err))
    rc = instance_role_call(ev)
    aws_internal = "amazonaws.com" in ip or ip == "AWS Internal" or not IPV4.fullmatch(ip or "")
    if rc:
        role_calls[(name, ip, (ev.get("userAgent") or "")[:80], err)] += 1
        role_uas[(ev.get("userAgent") or "")[:120]] += 1
        if not aws_internal and ip not in OWN_IPS and not ev.get("vpcEndpointId"):
            offbox.append(ev)
            add_ioc(ip, 10, "CloudTrail: credenciales del rol %s usadas fuera de la instancia" % rc[0], t)
            ak = (ev.get("userIdentity") or {}).get("accessKeyId")
            tl(t, "CloudTrail", "High", actor, ip, "Rol de instancia fuera de la instancia: %s %s (key %s)" % (name, err, ak))
    if err in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"):
        denied[actor] += 1
    if name in EV_SEV:
        sev, cat = EV_SEV[name]
        if name in ("GetParameter", "GetParameters", "GetParametersByPath") and not (ev.get("requestParameters") or {}).get("withDecryption"):
            continue
        if name == "Decrypt" and not rc:
            continue
        if name == "ConsoleLogin" and (ev.get("responseElements") or {}).get("ConsoleLogin") == "Failure":
            sev = "Medium"
        if name == "ModifyDBInstance" and "masterUserPassword" in json.dumps(ev.get("requestParameters") or {}):
            sev = "High"
        if rc and sev == "Medium":
            sev = "High"
        tl(t, "CloudTrail", sev, actor, ip, "%s [%s]%s %s" % (name, cat, (" ERROR " + err) if err else "",
                                                              json.dumps(ev.get("requestParameters"))[:160]))
        if not aws_internal and sev == "High" and not err:
            add_ioc(ip, 3, "CloudTrail: %s" % name, t)

if offbox:
    keys = sorted({(e.get("userIdentity") or {}).get("accessKeyId") for e in offbox} - {None})
    ips = sorted({e["sourceIPAddress"] for e in offbox})
    finding("High", "Credenciales", "Credenciales del rol de la instancia usadas desde fuera de AWS/la instancia",
            "%d llamadas desde %s. Indica robo de credenciales temporales (IMDS/SSRF/RCE). Llaves temporales: %s" % (
                len(offbox), ", ".join(ips[:10]), ", ".join(keys[:10])),
            ["%s %s %s %s" % (e["eventTime"], e["sourceIPAddress"], e["eventName"], e.get("errorCode", "")) for e in offbox[:30]])
sens = [r for r in timeline if r[1] == "CloudTrail" and "fuera de la instancia" not in r[5]]
for (acct_x, rcpt), evs in sorted(foreign.items()):
    is_linked = acct_x in LINKED_ACCTS
    in_org = acct_x in ORG_ACCTS
    known = acct_x in [str(a) for a in cfg.get("known_accounts", [])]
    writes = [e for e in evs if not e.get("readOnly", False)]
    label = ("cuenta vinculada del caso" if is_linked else "conocida" if known
             else "otra subcuenta de la organización — posible movimiento lateral" if in_org else "cuenta EXTERNA no declarada")
    finding("Low" if known else "Medium" if (is_linked or in_org) else "High", "Cuentas cruzadas",
            "Llamadas desde la cuenta %s hacia %s (%s): %d eventos, %d de escritura" % (
                acct_x, rcpt, label, len(evs), len(writes)),
            "Principales: %s · IPs: %s" % (", ".join(sorted({ct_actor(e) for e in evs})[:6]),
                                           ", ".join(sorted({e.get("sourceIPAddress", "") for e in evs})[:10])),
            ["%s %s %s %s %s" % (e["eventTime"], e.get("sourceIPAddress", ""), ct_actor(e).split("/")[-1], e["eventName"],
                                 e.get("errorCode", "")) for e in sorted(evs, key=lambda e: e["eventTime"])[:30]])
by_cat = collections.defaultdict(list)
for r in sens:
    m = re.search(r"\[([^\]]+)\]", r[5])
    by_cat[(r[2], m.group(1) if m else "?")].append(r)
for (sev, cat), rows in sorted(by_cat.items()):
    finding(sev, "CloudTrail", "Llamadas sensibles: %s (%d)" % (cat, len(rows)),
            "Actores: %s" % ", ".join(sorted({r[3] for r in rows})[:6]),
            ["%s %s %s %s" % (r[0], r[4], r[3].split("/")[-1], r[5][:140]) for r in rows[:25]])
for actor, n in denied.most_common():
    if n >= 10:
        finding("Medium", "CloudTrail", "Ráfaga de AccessDenied (%d) — posible enumeración de permisos" % n, actor)
if len(role_uas) > 1:
    finding("Info", "CloudTrail", "User agents usados con el rol de la instancia (%d distintos)" % len(role_uas),
            "Un SDK/CLI distinto al de la aplicación puede indicar uso manual de credenciales robadas.",
            ["%5d  %s" % (n, ua) for ua, n in role_uas.most_common(15)])

# ============================================================ GuardDuty
gd_rows = []
for p in rawglob("*", "guardduty", "*.json"):
    for f in (jload(p) or {}).get("Findings", []):
        t = parse_t(f.get("UpdatedAt") or f.get("CreatedAt"))
        sev = "High" if f.get("Severity", 0) >= 7 else "Medium" if f.get("Severity", 0) >= 4 else "Low"
        res = f.get("Resource", {})
        rid = (res.get("InstanceDetails") or {}).get("InstanceId") or (res.get("AccessKeyDetails") or {}).get("UserName") or res.get("ResourceType")
        act = (f.get("Service") or {}).get("Action") or {}
        ips = set()
        for k in ("NetworkConnectionAction", "AwsApiCallAction", "PortProbeAction"):
            a = act.get(k) or {}
            if (a.get("RemoteIpDetails") or {}).get("IpAddressV4"):
                ips.add(a["RemoteIpDetails"]["IpAddressV4"])
            for d in a.get("PortProbeDetails", []):
                if (d.get("RemoteIpDetails") or {}).get("IpAddressV4"):
                    ips.add(d["RemoteIpDetails"]["IpAddressV4"])
        for ip in ips:
            add_ioc(ip, 5 if sev == "High" else 2, "GuardDuty: %s" % f["Type"], t)
        gd_rows.append((sev, f["Type"], rid, ",".join(sorted(ips)), ts_fmt(t)))
        tl(t, "GuardDuty", sev, rid, ",".join(sorted(ips)), f["Type"] + " — " + f.get("Title", ""))
for sev in ("High", "Medium", "Low"):
    rows = [r for r in gd_rows if r[0] == sev]
    if rows:
        finding(sev, "GuardDuty", "%d hallazgos GuardDuty %s" % (len(rows), sev), "",
                ["%s %s %s %s" % (r[4], r[1], r[2], r[3]) for r in rows[:25]])

# ============================================================ VPC Flow Logs
fmt_by_fid = {f["id"]: f["fmt"] for f in S["flowlogs"]}
fmt_by_group = {f["group"]: f["fmt"] for f in S["flowlogs"] if f.get("group")}


def fields_of(fmt):
    return re.findall(r"\$\{([^}]+)\}", fmt) if fmt else DEFAULT_FLOW


def flow_records():
    seen = set()
    for t, stream, m, p in cw_events("*/flow/*.json"):
        b = os.path.basename(p)
        fid = next((k for k in fmt_by_fid if b.startswith("cw_%s_" % k)), None)
        fmt = fmt_by_fid.get(fid) if fid else next((v for g, v in fmt_by_group.items() if re.sub(r"[^A-Za-z0-9._-]+", "_", g.strip("/")) + ".json" == b), None)
        if m in seen:
            continue
        seen.add(m)
        yield dict(zip(fields_of(fmt), m.split()))
    for p in rawglob("*", "flow_s3", "**", "*.log.gz"):
        names = None
        for ln in lines_of(p):
            if names is None:
                names = ln.split()
                continue
            if ln not in seen:
                seen.add(ln)
                yield dict(zip(names, ln.split()))


inbound, outbound, db_app = collections.defaultdict(lambda: [0, 0, set(), None, None]), collections.defaultdict(lambda: [0, 0, set(), None, None]), collections.Counter()
db_clients = collections.defaultdict(lambda: [0, 0, set()])
nflow = 0
for r in flow_records():
    try:
        src, dst, by = r["srcaddr"], r["dstaddr"], int(r.get("bytes", "0") or 0)
        st = dt.datetime.fromtimestamp(int(r["start"]), UTC)
    except (KeyError, ValueError):
        continue
    if r.get("action") == "REJECT" or not in_win(st):
        continue
    nflow += 1
    dport = int(r["dstport"]) if r.get("dstport", "-").isdigit() else 0
    if dst in APP_IPS and is_public(src):
        a = inbound[src]
        a[0] += by; a[1] += 1; a[2].add(dport); a[3] = min(a[3] or st, st); a[4] = max(a[4] or st, st)
    elif src in APP_IPS and is_public(dst) and dst not in OWN_IPS:
        a = outbound[dst]
        a[0] += by; a[1] += 1; a[2].add(dport); a[3] = min(a[3] or st, st); a[4] = max(a[4] or st, st)
    if src in DB_IPS and dst in APP_IPS:
        db_app[int(st.timestamp()) // 300 * 300] += by
    if dst in DB_IPS and dport in DB_PORTS | {0} and src not in APP_IPS and src not in DB_IPS:
        c = db_clients[src]
        c[0] += by; c[1] += 1; c[2].add(dport)

MB = 1e6
for ip, (by, n, ports, f, l) in sorted(outbound.items(), key=lambda x: -x[1][0]):
    if by >= 10 * MB:
        sev = "High" if by >= 100 * MB else "Medium"
        add_ioc(ip, 8 if sev == "High" else 4, "Flow: la app envió %.1f MB" % (by / MB), f)
        tl(f, "VPC Flow", sev, "app", ip, "Salida app→%s %.1f MB en %d flujos (puertos %s) hasta %s" % (ip, by / MB, n, sorted(ports)[:5], ts_fmt(l)))
if outbound:
    top = sorted(outbound.items(), key=lambda x: -x[1][0])[:20]
    big = [x for x in top if x[1][0] >= 10 * MB]
    finding("High" if any(x[1][0] >= 100 * MB for x in big) else "Medium" if big else "Info", "Exfiltración",
            "Tráfico de salida de la app hacia IPs públicas (top %d)" % len(top),
            "Destinos con ≥10 MB: %d. Validar contra servicios legítimos (APIs, actualizaciones, CDN)." % len(big),
            ["%-15s %10.2f MB %6d flujos puertos=%s %s→%s" % (ip, v[0] / MB, v[1], sorted(v[2])[:6], ts_fmt(v[3]), ts_fmt(v[4])) for ip, v in top])
if inbound:
    top = sorted(inbound.items(), key=lambda x: -x[1][1])[:20]
    finding("Info", "Vector de entrada", "Clientes públicos hacia la app (top %d por flujos)" % len(top),
            "Cruzar con logs de la app/ALB/WAF. Conexiones directas a puertos de administración son relevantes.",
            ["%-15s %6d flujos %10.2f MB puertos=%s %s→%s" % (ip, v[1], v[0] / MB, sorted(v[2])[:8], ts_fmt(v[3]), ts_fmt(v[4])) for ip, v in top])
    for ip, v in top:
        if v[2] & {22, 3389, 5985, 5986}:
            add_ioc(ip, 3, "Flow: acceso directo a puerto de administración", v[3])
if db_app:
    vals = list(db_app.values())
    med = statistics.median(vals)
    spikes = sorted((k, v) for k, v in db_app.items() if v >= 10 * MB and v > 10 * max(med, 1))
    finding("High" if spikes else "Info", "Acceso a BD", "Volumen BD→app por intervalos de 5 min",
            "Mediana %.2f MB/5min; %d intervalos anómalos (≥10 MB y >10× mediana) — lecturas masivas." % (med / MB, len(spikes)),
            ["%s  %.1f MB" % (ts_fmt(dt.datetime.fromtimestamp(k, UTC)), v / MB) for k, v in spikes[:30]])
    for k, v in spikes:
        tl(dt.datetime.fromtimestamp(k, UTC), "VPC Flow", "High", "BD→app", "", "Pico de lectura BD→app: %.1f MB en 5 min" % (v / MB))
if db_clients:
    finding("High", "Acceso a BD", "Hosts distintos a la app conectando a la BD (%d)" % len(db_clients),
            "Movimiento lateral o acceso directo a la BD desde otro origen.",
            ["%-15s %6d flujos %10.2f MB puertos=%s" % (ip, v[1], v[0] / MB, sorted(v[2])) for ip, v in sorted(db_clients.items(), key=lambda x: -x[1][0])[:20]])
    for ip, v in db_clients.items():
        add_ioc(ip, 6, "Flow: conexión directa a la BD", None)

# ============================================================ App logs, WAF, ALB, Resolver
term_hits, term_ips, samples = collections.Counter(), collections.Counter(), []
for t, stream, m, p in cw_events("*/applogs/*.json"):
    hit = [x for x in APP_TERMS if x.lower() in m.lower()]
    if not hit:
        continue
    for x in hit:
        term_hits[x] += 1
    for ip in set(IPV4.findall(m)):
        if ip not in OWN_IPS and is_public(ip):
            term_ips[ip] += 1
            add_ioc(ip, 1, "Logs app: patrón de ataque", t)
    if len(samples) < 40:
        samples.append("%s %s | %s" % (ts_fmt(t), stream[-30:], m[:220]))
    tl(t, "App log", "Medium", stream[-40:], ",".join(sorted(set(IPV4.findall(m)) - OWN_IPS))[:60], "Patrón %s: %s" % (hit[0], m[:200]))
if term_hits:
    finding("High" if any(term_hits[x] for x in APP_TERMS[:20]) else "Medium", "Vector de entrada",
            "Patrones de ataque en logs de la aplicación", "Términos: " + ", ".join("%s=%d" % kv for kv in term_hits.most_common(12)) +
            ". IPs: " + ", ".join("%s(%d)" % kv for kv in term_ips.most_common(10)), samples)

waf = collections.Counter()
for t, _, m, _ in cw_events("*/waf/*.json"):
    try:
        w = json.loads(m)
    except ValueError:
        continue
    ip = (w.get("httpRequest") or {}).get("clientIp")
    waf[(ip, w.get("terminatingRuleId"))] += 1
    add_ioc(ip, 1, "WAF: bloqueado por %s" % w.get("terminatingRuleId"), t)
if waf:
    finding("Medium", "Vector de entrada", "Solicitudes bloqueadas por WAF (%d)" % sum(waf.values()), "",
            ["%-15s %-40s %d" % (ip, rule, n) for (ip, rule), n in waf.most_common(20)])

alb = collections.defaultdict(lambda: collections.Counter())
TOK = re.compile(r'"[^"]*"|\S+')
for p in rawglob("*", "alb_s3", "**", "*.log.gz"):
    for ln in lines_of(p):
        tk = TOK.findall(ln)
        if len(tk) < 14:
            continue
        try:
            t = parse_t(tk[1])
        except ValueError:
            continue
        if not in_win(t):
            continue
        ip, req, status, sent = tk[3].rsplit(":", 1)[0], tk[12].strip('"'), tk[8], tk[11]
        c = alb[ip]
        c["req"] += 1
        c["bytes"] += int(sent) if sent.isdigit() else 0
        c["5xx"] += status.startswith("5")
        c["4xx"] += status.startswith("4")
        if any(x.lower() in req.lower() for x in APP_TERMS):
            c["susp"] += 1
            tl(t, "ALB", "Medium", "", ip, "Solicitud sospechosa %s → %s" % (req[:180], status))
for ip, c in alb.items():
    if c["susp"]:
        add_ioc(ip, 2, "ALB: %d solicitudes con patrón de ataque" % c["susp"])
if alb:
    top = sorted(alb.items(), key=lambda x: (-x[1]["susp"], -x[1]["req"]))[:20]
    finding("Medium" if any(c["susp"] for _, c in top) else "Info", "Vector de entrada", "Clientes en access logs del ALB",
            "Ordenados por solicitudes sospechosas; 'bytes' = respuesta enviada al cliente (descarga de datos vía la app).",
            ["%-15s req=%d susp=%d 4xx=%d 5xx=%d bytes=%.1fMB" % (ip, c["req"], c["susp"], c["4xx"], c["5xx"], c["bytes"] / MB) for ip, c in top])

dns = collections.Counter()
for t, _, m, _ in cw_events("*/resolver/*.json"):
    try:
        dns[json.loads(m).get("query_name", "?")] += 1
    except ValueError:
        pass
if dns:
    finding("Info", "Exfiltración", "Dominios resueltos por la app (%d distintos)" % len(dns),
            "Buscar dominios raros: paste/file-sharing, túneles DNS (subdominios largos/aleatorios), C2.",
            ["%6d  %s" % (n, d) for d, n in dns.most_common(40)] + ["(menos frecuentes) %s" % d for d, n in dns.most_common()[-15:] if n <= 2])

# ============================================================ Database logs
db_hits, db_ips, db_samples = collections.Counter(), collections.Counter(), []


def db_line(t, ln):
    low = ln.lower()
    for cat, terms in DB_TERMS.items():
        if any(x in low for x in terms):
            db_hits[cat] += 1
            for ip in IPV4.findall(ln):
                db_ips[ip] += 1
            if cat != "conexiones" and len(db_samples) < 40:
                db_samples.append("%s [%s] %s" % (ts_fmt(t) if t else "", cat, ln[:220]))
            if cat in ("volcado/exportación", "autenticación fallida"):
                tl(t, "DB log", "High" if cat == "volcado/exportación" else "Medium", "", ",".join(IPV4.findall(ln))[:40], "[%s] %s" % (cat, ln[:200]))
            return


for t, _, m, _ in cw_events("*/dblogs/*.json"):
    db_line(t, m)
for p in rawglob("*", "dblogs", "*.log"):
    for ln in lines_of(p):
        mt = re.match(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", ln)
        t = parse_t(mt.group(1).replace(" ", "T") + "Z") if mt else None
        if t is None or in_win(t):
            db_line(t, ln)
if db_hits:
    for ip in db_ips:
        if ip not in APP_IPS and ip not in DB_IPS:
            add_ioc(ip, 4, "Logs BD: origen de conexión distinto a la app")
    finding("High" if db_hits["volcado/exportación"] else "Medium" if db_hits["autenticación fallida"] else "Info", "Acceso a BD",
            "Actividad en logs de la BD", ", ".join("%s=%d" % kv for kv in db_hits.items()) +
            ". IPs origen: " + ", ".join("%s(%d)" % kv for kv in db_ips.most_common(10)), db_samples)

# ============================================================ RDS snapshots / exports, SSM
for p in rawglob("*", "rds", "snapattr_*.json"):
    d = jload(p) or {}
    r = d.get("DBSnapshotAttributesResult") or d.get("DBClusterSnapshotAttributesResult") or {}
    for a in r.get("DBSnapshotAttributes", []) + r.get("DBClusterSnapshotAttributes", []):
        if a.get("AttributeName") == "restore" and a.get("AttributeValues"):
            sid = r.get("DBSnapshotIdentifier") or r.get("DBClusterSnapshotIdentifier")
            finding("High", "Exfiltración", "Snapshot RDS compartido con otras cuentas/público: %s" % sid,
                    "restore → %s" % ", ".join(a["AttributeValues"]))
for p in rawglob("*", "rds", "export_tasks.json"):
    for x in (jload(p) or {}).get("ExportTasks", []):
        t = parse_t(x["TaskStartTime"]) if x.get("TaskStartTime") else None
        if t and in_win(t):
            finding("High", "Exfiltración", "Exportación de snapshot RDS a S3 en la ventana: %s" % x["ExportTaskIdentifier"],
                    "%s → s3://%s/%s (%s)" % (x.get("SourceArn"), x.get("S3Bucket"), x.get("S3Prefix", ""), x.get("Status")))
            tl(t, "RDS", "High", "", "", "StartExportTask %s → %s" % (x["ExportTaskIdentifier"], x.get("S3Bucket")))
for p in rawglob("*", "rds", "snapshots_*.json"):
    d = jload(p) or {}
    for s in d.get("DBSnapshots", []) + d.get("DBClusterSnapshots", []):
        t = parse_t(s["SnapshotCreateTime"]) if s.get("SnapshotCreateTime") else None
        if t and in_win(t):
            sid = s.get("DBSnapshotIdentifier") or s.get("DBClusterSnapshotIdentifier")
            finding("Medium", "Exfiltración", "Snapshot manual creado en la ventana: %s" % sid, "Verificar quién lo creó en CloudTrail.")
            tl(t, "RDS", "Medium", "", "", "Snapshot manual creado: %s" % sid)
ssm_rows = []
for p in rawglob("*", "ssm", "*.json"):
    d = jload(p) or {}
    for s in d.get("Sessions", []):
        t = parse_t(s["StartDate"]) if s.get("StartDate") else None
        if in_win(t):
            ssm_rows.append("%s sesión %s por %s" % (ts_fmt(t), s.get("Target"), s.get("Owner")))
            tl(t, "SSM", "Medium", s.get("Owner"), "", "Sesión SSM a %s" % s.get("Target"))
    for c in d.get("Commands", []):
        t = parse_t(c["RequestedDateTime"]) if c.get("RequestedDateTime") else None
        if in_win(t):
            ssm_rows.append("%s %s %s" % (ts_fmt(t), c.get("DocumentName"), json.dumps(c.get("Parameters"))[:150]))
            tl(t, "SSM", "Medium", "", "", "Comando SSM %s" % c.get("DocumentName"))
if ssm_rows:
    finding("Medium", "Acceso a instancia", "Sesiones/comandos SSM en la ventana (%d)" % len(ssm_rows),
            "Validar que correspondan a operación legítima.", ssm_rows[:30])

# ============================================================ Metrics
spikes = []
for p in rawglob("*", "metrics", "win", "*.json"):
    b = jload(p.replace(os.sep + "win" + os.sep, os.sep + "base" + os.sep)) or {}
    w = jload(p) or {}

    def vals(d):
        out = []
        for x in d.get("Datapoints", []):
            v = next((x[k] for k in ("Sum", "Average") if k in x), x.get("Maximum"))
            out.append((parse_t(x["Timestamp"]), v))
        return out

    wv, bv = vals(w), vals(b)
    if not wv:
        continue
    tmax, vmax = max(wv, key=lambda x: x[1])
    bmax = max((v for _, v in bv), default=0)
    name = os.path.basename(p)[:-5]
    if vmax > 0 and (bmax == 0 or vmax > 3 * bmax):
        spikes.append("%-55s ventana máx %.3g @ %s  vs baseline 7d máx %.3g" % (name, vmax, ts_fmt(tmax), bmax))
        tl(tmax, "CloudWatch", "Medium", "", "", "Pico de métrica %s: %.3g (baseline %.3g)" % (name, vmax, bmax))
if spikes:
    finding("Medium", "Métricas", "Picos de métricas vs. baseline de 7 días (>3×)",
            "NetworkOut de la app, NetworkTransmitThroughput/ReadIOPS de la BD o BytesOut del NAT apoyan la hipótesis de exfiltración.", spikes)

# ============================================================ Pivot results
piv = collections.defaultdict(collections.Counter)
ioc_strings = IOC_CFG.get("ips", []) + IOC_CFG.get("user_agents", []) + IOC_CFG.get("domains", []) + IOC_CFG.get("strings", [])
for p in rawglob("pivot*", "**", "*.json"):
    src = os.path.relpath(p, RAW)
    data = jload(p)
    if not isinstance(data, list):
        continue
    for e in data:
        txt = e if isinstance(e, str) else e.get("m", "") if isinstance(e, dict) else ""
        for s in ioc_strings:
            if s in txt:
                piv[s][src.split(os.sep)[1] + "/" + os.path.basename(p)] += 1
    if "key_" in os.path.basename(p) and data:
        piv[os.path.basename(p)[4:-5]][src] += len(data)
if piv:
    finding("Info", "Pivote", "Coincidencias de IOCs en el pivote", "Dónde aparece cada IOC confirmado.",
            ["%s → %s" % (s, ", ".join("%s(%d)" % kv for kv in c.most_common(6))) for s, c in piv.items()])
for s in ioc_strings:
    if s not in piv:
        findings.append(dict(sev="Info", cat="Pivote", title="IOC sin coincidencias: %s" % s, detail="", evidence=[]))

# ============================================================ Gaps & outputs
gaps = []
if os.path.exists(os.path.join(CASE, "gaps.tsv")):
    with open(os.path.join(CASE, "gaps.tsv"), encoding="utf-8") as f:
        gaps = [ln.rstrip("\n").split("\t") for ln in f if ln.strip()]
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
findings.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["cat"]))
timeline.sort(key=lambda r: r[0])
iocs = dict(ips=[dict(ip=ip, score=d["score"], sources=sorted(d["sources"]), first=ts_fmt(d["first"]), last=ts_fmt(d["last"]))
                 for ip, d in sorted(ioc_ips.items(), key=lambda x: -x[1]["score"])],
            access_keys=sorted({(e.get("userIdentity") or {}).get("accessKeyId") for e in offbox} - {None}),
            user_agents=sorted({e.get("userAgent", "") for e in offbox}))
with open(os.path.join(OUT, "findings.json"), "w", encoding="utf-8") as f:
    json.dump(findings, f, ensure_ascii=False, indent=1)
with open(os.path.join(OUT, "iocs.json"), "w", encoding="utf-8") as f:
    json.dump(iocs, f, ensure_ascii=False, indent=1)
with open(os.path.join(OUT, "timeline.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["time_utc", "source", "severity", "actor", "ip", "summary"])
    w.writerows(timeline)

cnt = collections.Counter(f["sev"] for f in findings)
L = []
A = L.append
A("# Investigación de incidente AWS — %s (BORRADOR)" % cfg.get("case_id", os.path.basename(os.path.abspath(CASE))))
A("")
A("- **Cuenta:** %s · **Región:** %s · **Ventana:** %s → %s (pivote %s → %s)" % (S["account"], cfg["region"], ts_fmt(START), ts_fmt(END), ts_fmt(PSTART), ts_fmt(PEND)))
A("- **Instancias app:** %s · **BD:** %s" % (", ".join(i for i, v in S["instances"].items() if v["role"] == "app") or "-",
                                            ", ".join(list(S["dbs"]) + [i for i, v in S["instances"].items() if v["role"] == "db"]) or "-"))
A("- **Roles de instancia:** %s · **IPs de salida (NAT):** %s" % (", ".join(S["roles"]) or "-", ", ".join(S["egress_ips"]) or "-"))
for x in LINKED:
    A("- **Caso vinculado:** cuenta %s, caso %s · instancias %s · roles %s" % (
        x.get("account", "?"), x.get("case_id", "?"), ", ".join(x.get("instances", [])) or "-", ", ".join(x.get("roles", [])) or "-"))
if cfg.get("app_ips") or cfg.get("db_ips"):
    A("- **IPs app vistas por la BD:** %s · **IPs BD (manual):** %s" % (", ".join(cfg.get("app_ips", [])) or "-", ", ".join(cfg.get("db_ips", [])) or "-"))
if ORG:
    A("- **Organización:** %s · administración %s · cuentas conocidas: %d" % (ORG.get("id"), ORG.get("management"), len(ORG_ACCTS)))
if cfg.get("ct_buckets") or cfg.get("flow_buckets"):
    A("- **Buckets centrales leídos:** %s" % "; ".join("%s (%s)" % (b["bucket"], ", ".join(b.get("accounts", [])))
                                                     for b in cfg.get("ct_buckets", []) + cfg.get("flow_buckets", [])))
if S.get("peering"):
    A("- **Rutas entre cuentas:** %s" % "; ".join("%s %s ↔ %s (%s)" % (p["id"], p["requester"], p["accepter"], p["status"]) for p in S["peering"]))
A("- **Generado:** %s · Investigador excluido de CloudTrail: `%s`" % (ts_fmt(dt.datetime.now(UTC)), INVESTIGATOR))
A("- **Eventos CloudTrail analizados:** %d · **Registros de flow:** %d · **Hallazgos:** High=%d Medium=%d Low=%d Info=%d" % (
    len(events), nflow, cnt["High"], cnt["Medium"], cnt["Low"], cnt["Info"]))
A("")
A("> Borrador automático: las conclusiones finales (vector, alcance, datos extraídos) requieren validación humana. "
  "Ninguna acción de contención fue ejecutada.")
A("")
A("## Cobertura de fuentes")
A("")
A("| Fuente | Estado |")
A("|---|---|")
trails = S["trails"]
A("| CloudTrail | %s |" % ("; ".join("%s (%s, %s, data events: %s, CW: %s)" % (t["name"], "registrando" if t["logging"] else "DETENIDO",
                                                                           "multi-región" if t["multi"] else "1 región", "sí" if t["data_events"] else "no",
                                                                           "sí" if t["cw_group"] else "no") for t in trails) or "❌ sin trail (solo Event History 90 días)"))
A("| VPC Flow Logs | %s |" % ("; ".join("%s→%s (%s)" % (f["resource"], f["dest_type"], f["status"]) for f in S["flowlogs"]) or "❌ no habilitado"))
A("| Logs de la app (CloudWatch) | %s |" % (", ".join(cfg.get("log_groups") or S["log_groups_candidates"][:8]) or "❌ ninguno"))
A("| Logs de BD | %s |" % (", ".join(g for g, _ in S["rds_log_groups"]) or ("archivos RDS" if rawglob("*", "dblogs", "*.log") else "❌ ninguno")))
A("| ALB access logs | %s |" % ("; ".join("%s (%s)" % (a["arn"].split("/")[-2], "sí" if a["logs"] else "no") for a in S["albs"]) or "— sin ALB"))
A("| WAF | %s |" % (", ".join(w["acl"] for w in S["waf"]) or "—"))
A("| Route 53 Resolver logs | %s |" % (", ".join(r["vpc"] for r in S["resolver"]) or "❌ no"))
A("| GuardDuty | %s |" % (", ".join(r for r, d in S["guardduty"].items() if d) or "❌ no habilitado"))
A("")
if gaps:
    A("### Brechas")
    A("")
    A("| Fase | Check | Regiones | Estado | Detalle (ejemplo) |")
    A("|---|---|---|---|---|")
    grp = collections.OrderedDict()
    for g in gaps:
        g += [""] * (5 - len(g))
        grp.setdefault((g[0], g[1], g[3], re.sub(r"\d", "#", g[4][:80])), [g[4], []])[1].append(g[2])
    for (ph, chk, st, _), (det, regs) in grp.items():
        rg = regs[0] if len(set(regs)) == 1 else "%d regiones" % len(set(regs))
        A("| %s | %s | %s | %s | %s |" % (ph, chk, rg, st, det[:160].replace("|", "/")))
    A("")
A("## Hallazgos")
A("")
for f in findings:
    A("### [%s] %s — %s" % (f["sev"], f["cat"], f["title"]))
    if f["detail"]:
        A("")
        A(f["detail"])
    if f["evidence"]:
        A("")
        A("```")
        L.extend(e.replace("```", "'''") for e in f["evidence"])
        A("```")
    A("")
A("## IOCs candidatos (confirmar antes de pivotar)")
A("")
A("| IP | Puntaje | Primera | Última | Fuentes |")
A("|---|---|---|---|---|")
for x in iocs["ips"][:40]:
    A("| %s | %d | %s | %s | %s |" % (x["ip"], x["score"], x["first"], x["last"], "; ".join(x["sources"])[:200]))
if iocs["access_keys"]:
    A("")
    A("Llaves temporales usadas fuera de la instancia: `%s`" % "`, `".join(iocs["access_keys"]))
A("")
A("## Línea de tiempo (primeros 80 eventos; completa en `analysis/timeline.csv`)")
A("")
A("| UTC | Fuente | Sev | Actor | IP | Evento |")
A("|---|---|---|---|---|---|")
for r in [r for r in timeline if r[2] in ("High", "Medium")][:80]:
    A("| %s |" % " | ".join(c.replace("|", "/")[:120] for c in [r[0], r[1], r[2], r[3].split("/")[-1], r[4], r[5]]))
A("")
A("## Recomendaciones de contención (NO ejecutadas — decisión del dueño de la cuenta)")
A("")
A("1. Preservar evidencia primero: snapshot EBS de las instancias y de la BD, y copia de logs, antes de cualquier cambio.")
A("2. Revocar sesiones activas del rol de instancia (política `AWSRevokeOlderSessions`) y rotar credenciales de la BD y secretos usados por la app.")
A("3. Aislar la instancia con un SG de cuarentena (sin borrarla) y bloquear las IPs confirmadas en WAF/NACL.")
A("4. Exigir IMDSv2 (HttpTokens=required) y reducir permisos del rol de la instancia al mínimo.")
A("5. Habilitar/ampliar fuentes faltantes listadas en *Brechas* (data events, flow logs, logs de BD/ALB/Resolver, GuardDuty).")
A("6. Evaluar notificación legal/regulatoria según el tipo de datos extraídos.")
A("")
A("## Cadena de custodia")
A("")
A("- Hashes SHA-256 de toda la evidencia cruda: `manifest.sha256`. Comandos ejecutados (solo lectura): `commands.log`.")
A("- Las llamadas del investigador aparecen en CloudTrail bajo `%s` y se excluyeron del análisis." % INVESTIGATOR)
with open(os.path.join(OUT, "report.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")
print("[ir:analyze] hallazgos High=%d Medium=%d Low=%d Info=%d · IOCs IP=%d · timeline=%d -> %s" % (
    cnt["High"], cnt["Medium"], cnt["Low"], cnt["Info"], len(iocs["ips"]), len(timeline), os.path.join(OUT, "report.md")))
