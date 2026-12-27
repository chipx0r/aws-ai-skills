#!/usr/bin/env python3
"""aws-security-audit analyzer: collector output -> findings.json + report.md.

Usage: analyze.py <out_dir>   (same dir passed to collect.sh)
Pure local processing; makes no AWS calls.
"""
import csv
import datetime as dt
import json
import os
import sys
from collections import defaultdict

OUT = sys.argv[1]
RAW = os.path.join(OUT, "raw")
NOW = dt.datetime.now(dt.timezone.utc)
SEVS = ["High", "Medium", "Low", "Info"]
CATS = {
    "A0": "Servicios de seguridad no habilitados",
    "A1": "Security Hub",
    "A2": "GuardDuty",
    "A3": "IAM Access Analyzer",
    "A4": "IAM Credential Report",
    "A5": "Trusted Advisor",
    "B1": "CloudTrail",
    "B2": "S3 acceso público",
    "B3": "Security Groups expuestos a Internet",
    "B4": "Root / MFA / política de contraseñas",
    "B5": "EC2 IMDSv1 + instance profile",
    "B6": "Budgets / anomalías de costo",
    "INFO": "Información",
}
SH_SEV = {"CRITICAL": "High", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFORMATIONAL": "Info"}
PORTS_HIGH = {22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 445: "SMB", 135: "MS-RPC", 139: "NetBIOS",
              3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB",
              6379: "Redis", 11211: "Memcached", 9200: "Elasticsearch", 5601: "Kibana", 2375: "Docker API",
              2379: "etcd", 10250: "Kubelet"}
PORTS_MED = {8888: "Jupyter", 8080: "HTTP-alt", 8088: "YARN RM", 9870: "WebHDFS", 4040: "Spark UI",
             18080: "Spark History", 9090: "Admin/Prometheus", 3000: "Grafana/dev", 5000: "dev", 8000: "dev"}

findings = []


def load(rel):
    p = os.path.join(RAW, rel)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        try:
            return json.load(f)
        except ValueError:
            return None


def absent(d):
    return isinstance(d, dict) and d.get("__absent__")


def subdirs(rel):
    p = os.path.join(RAW, rel)
    return sorted(os.listdir(p)) if os.path.isdir(p) else []


def files(rel, prefix):
    p = os.path.join(RAW, rel)
    return sorted(f for f in os.listdir(p) if f.startswith(prefix)) if os.path.isdir(p) else []


def age_days(s):
    try:
        return (NOW - dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))).days
    except ValueError:
        return None


def add(cat, source, sev, title, region="global", resource="", fix="", control=None, count=1):
    findings.append(dict(cat=cat, source=source, severity=sev, title=title, region=region,
                         resource=resource, fix=fix, control=control, count=count))


# ------------------------------------------------------------------ inputs
meta = load("../meta.json") or {}
ident = load("identity.json") or {}
acct = ident.get("Account") or meta.get("account", "?")
regions = meta.get("regions") or subdirs("native") or subdirs("fallback")

RANK = {"ok": 0, "absent": 0, "error": 1, "unavailable": 2, "denied": 3, "not_enabled": 4}
cov, cov_detail = {}, {}
cov_path = os.path.join(OUT, "coverage.tsv")
if os.path.exists(cov_path):
    with open(cov_path, encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t", 3)
            if len(parts) < 3:
                continue
            check, region, st = parts[:3]
            key = (check, region)
            if RANK.get(st, 1) >= RANK.get(cov.get(key, "ok"), 0):
                cov[key] = st
                if st not in ("ok", "absent"):
                    cov_detail[key] = parts[3] if len(parts) > 3 else ""

# ------------------------------------------------------------------ A: native services
gd_collected, aa_collected = set(), set()
for r in subdirs("native"):
    d = "native/" + r
    # GuardDuty
    det = load(d + "/guardduty_detectors.json")
    if det is not None:
        enabled = [i for i in det.get("DetectorIds", [])
                   if (load("%s/guardduty_detector_%s.json" % (d, i)) or {}).get("Status") == "ENABLED"]
        if not enabled:
            cov[("guardduty", r)] = "not_enabled"
            cov_detail[("guardduty", r)] = "Sin detector habilitado"
        else:
            gd_collected.add(r)
    for fn in files(d, "guardduty_findings_"):
        for g in load(d + "/" + fn) or []:
            sev = g.get("Severity") or 0
            add("A2", "GuardDuty", "High" if sev >= 7 else "Medium" if sev >= 4 else "Low",
                "%s — %s" % (g.get("Type"), g.get("Title")), r,
                g.get("InstanceId") or g.get("UserName") or g.get("ResourceType") or "",
                "Investigar en GuardDuty; aislar el recurso y rotar credenciales si se confirma.")
    # Access Analyzer
    an = load(d + "/aa_analyzers.json")
    if an is not None:
        if not [a for a in an if a.get("status") == "ACTIVE"]:
            cov[("accessanalyzer", r)] = "not_enabled"
            cov_detail[("accessanalyzer", r)] = "Sin analyzer activo"
        else:
            aa_collected.add(r)
    for fn in files(d, "aa_findings_"):
        for a in load(d + "/" + fn) or []:
            ft = a.get("findingType") or "ExternalAccess"
            if ft.startswith("Unused"):
                add("A3", "IAM Access Analyzer", "Low", "Acceso sin uso: %s" % ft, r, a.get("resource", ""),
                    "Eliminar el rol/llave/permiso sin uso.")
            else:
                add("A3", "IAM Access Analyzer", "Medium",
                    "%s en %s" % (ft, a.get("resourceType", "recurso")), r, a.get("resource", ""),
                    "Revisar con `accessanalyzer get-finding-v2`; restringir la política si el acceso no es intencional.")

sh_controls = set()
for r in subdirs("native"):
    for s in load("native/%s/securityhub_findings.json" % r) or []:
        if s.get("Status") == "PASSED":
            continue
        prod = s.get("Product") or "Security Hub"
        if (prod == "GuardDuty" and r in gd_collected) or (prod == "IAM Access Analyzer" and r in aa_collected):
            continue  # already reported directly
        ctl = s.get("ControlId")
        if ctl:
            sh_controls.add(ctl)
        res = s.get("Resources") or [""]
        add("A1", "Security Hub" if prod == "Security Hub" else "Security Hub (%s)" % prod,
            SH_SEV.get(s.get("Severity"), "Info"), s.get("Title") or ctl or "?", r, res[0],
            (s.get("Remediation") or "")[:220], ctl)

# IAM credential report
cred_rows = []
cr = os.path.join(RAW, "iam_credential_report.csv")
if os.path.exists(cr):
    with open(cr, encoding="utf-8") as f:
        cred_rows = list(csv.DictReader(f))
for u in cred_rows:
    name = u.get("user", "?")
    if name == "<root_account>":
        if "true" in (u.get("access_key_1_active"), u.get("access_key_2_active")):
            add("A4", "IAM Credential Report", "High", "La cuenta root tiene access keys activas", resource="root",
                fix="Eliminar las access keys de root.", control="IAM.4")
        if u.get("mfa_active") != "true":
            add("A4", "IAM Credential Report", "High", "La cuenta root no tiene MFA", resource="root",
                fix="Habilitar MFA (de preferencia hardware) en root.", control="IAM.9")
        used = age_days(u.get("password_last_used"))
        if used is not None and used <= 30:
            add("A4", "IAM Credential Report", "Medium", "Root usado en los últimos 30 días",
                resource="root (hace %d días)" % used,
                fix="Usar root solo para tareas que lo exigen; operar con usuarios/roles IAM o SSO.")
        continue
    if u.get("password_enabled") == "true" and u.get("mfa_active") != "true":
        add("A4", "IAM Credential Report", "High", "Usuario con acceso a consola sin MFA", resource=name,
            fix="Exigir MFA a todo usuario con contraseña.", control="IAM.5")
    for k in ("1", "2"):
        if u.get("access_key_%s_active" % k) != "true":
            continue
        rot = age_days(u.get("access_key_%s_last_rotated" % k))
        used = age_days(u.get("access_key_%s_last_used_date" % k))
        if rot is not None and rot > 90:
            add("A4", "IAM Credential Report", "Medium", "Access key activa con más de 90 días",
                resource="%s (key %s, %d días)" % (name, k, rot),
                fix="Rotar la llave o migrar a roles/credenciales temporales.", control="IAM.3")
        if (used is None and rot is not None and rot >= 90) or (used is not None and used > 90):
            add("A4", "IAM Credential Report", "Low", "Access key activa sin uso en 90+ días",
                resource="%s (key %s)" % (name, k), fix="Desactivar y eliminar la llave sin uso.", control="IAM.22")
    if u.get("password_enabled") == "true":
        last = age_days(u.get("password_last_used"))
        if last is None:
            last = age_days(u.get("user_creation_time"))
        if last is not None and last > 90:
            add("A4", "IAM Credential Report", "Low", "Usuario de consola inactivo 90+ días", resource=name,
                fix="Deshabilitar la contraseña o eliminar el usuario.", control="IAM.22")

# Trusted Advisor
for rec in load("trustedadvisor.json") or []:
    st = rec.get("status")
    if st in ("warning", "error"):
        agg = rec.get("agg") or {}
        n = (agg.get("warningCount") or 0) + (agg.get("errorCount") or 0)
        add("A5", "Trusted Advisor", "High" if st == "error" else "Medium", rec.get("name", "?"),
            "us-east-1", "%d recursos" % n, "Ver el detalle del check en Trusted Advisor.", count=max(n, 1))

# Services not enabled
for svc, label in (("securityhub", "Security Hub"), ("guardduty", "GuardDuty"), ("accessanalyzer", "IAM Access Analyzer")):
    ne = [r for r in regions if cov.get((svc, r)) == "not_enabled"]
    if ne:
        all_off = len(ne) == len(regions)
        add("A0", label, "High" if all_off and svc == "guardduty" else "Medium",
            "%s no habilitado en %d/%d regiones" % (label, len(ne), len(regions)),
            resource=", ".join(ne[:6]) + (" (+%d)" % (len(ne) - 6) if len(ne) > 6 else ""),
            fix="Habilitar %s en todas las regiones en uso (y delegar administración si hay Organizations)." % label)
if cov.get(("trustedadvisor", "us-east-1")) == "not_enabled":
    add("INFO", "Trusted Advisor", "Info", "Trusted Advisor (checks de seguridad completos) requiere plan de soporte Business o superior",
        fix="Opcional: evaluar plan de soporte; Security Hub cubre la mayoría de estos controles.")

org = load("organizations.json")
if org and not absent(org) and org.get("MasterAccountId") == acct:
    add("INFO", "Organizations", "Info", "La cuenta es management account de AWS Organizations",
        fix="Minimizar cargas de trabajo aquí; auditar cada cuenta miembro por separado.")

# ------------------------------------------------------------------ B: fallback checks
trails = load("fallback/cloudtrail_trails.json")
if trails is not None and not absent(trails):
    good, unknown = [], []
    for i, t in enumerate(trails):
        st = load("fallback/cloudtrail_status_%d.json" % i)
        if st is None or absent(st):
            # get-trail-status denied/failed: logging state UNKNOWN, not "off"
            unknown.append(t)
            continue
        if st.get("IsLogging"):
            good.append(t)
            if not t.get("Validation"):
                add("B1", "CLI", "Low", "Trail sin validación de integridad de logs", t.get("Home", "global"),
                    t.get("Name", ""), "Habilitar log file validation.", "CloudTrail.4")
            if not t.get("Kms"):
                add("B1", "CLI", "Low", "Trail sin cifrado KMS", t.get("Home", "global"), t.get("Name", ""),
                    "Cifrar los logs con una CMK de KMS.", "CloudTrail.2")
    unknown_mr = [t for t in unknown if t.get("MultiRegion")]
    if not [t for t in good if t.get("MultiRegion")] and unknown_mr:
        add("B1", "CLI", "Info", "No se pudo verificar si el trail multi-región registra (GetTrailStatus sin permiso)",
            "global", ", ".join(t.get("Name", "") for t in unknown_mr),
            "Verificar desde la cuenta dueña del trail (p. ej. trail de organización en la cuenta de gestión).",
            "CloudTrail.1")
    elif not [t for t in good if t.get("MultiRegion")]:
        add("B1", "CLI", "High", "No hay un trail multi-región de CloudTrail registrando",
            fix="Crear un trail multi-región (management events read/write) hacia un bucket protegido.",
            control="CloudTrail.1")

FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
acct_pab = load("fallback/s3_account_pab.json")
acct_pab_ok = bool(acct_pab) and not absent(acct_pab) and all(acct_pab.get(k) for k in FLAGS)
if acct_pab is not None and not acct_pab_ok:
    add("B2", "CLI", "Medium", "S3 Block Public Access a nivel cuenta no está completo",
        fix="Activar las 4 opciones de Block Public Access a nivel cuenta.", control="S3.1")
for b in load("fallback/s3_buckets.json") or []:
    if load("fallback/s3/%s.policy_status.json" % b) is True:
        add("B2", "CLI", "High", "Bucket S3 público por política", resource=b,
            fix="Quitar el acceso público de la bucket policy (usar CloudFront/OAC o URLs prefirmadas).")
    pab = load("fallback/s3/%s.pab.json" % b)
    if not acct_pab_ok and pab is not None and (absent(pab) or not all(pab.get(k) for k in FLAGS)):
        add("B2", "CLI", "Low", "Bucket sin Block Public Access completo (y la cuenta tampoco lo impone)", resource=b,
            fix="Activar Block Public Access en el bucket o a nivel cuenta.", control="S3.8")

for r in subdirs("fallback"):
    d = "fallback/" + r
    in_use = set(load(d + "/eni_groups.json") or [])
    for sg in load(d + "/security_groups.json") or []:
        sgid = "%s (%s)" % (sg.get("GroupId"), sg.get("GroupName"))
        attached = sg.get("GroupId") in in_use
        for p in sg.get("IpPermissions") or []:
            public = any(x.get("CidrIp") == "0.0.0.0/0" for x in p.get("IpRanges") or []) or \
                any(x.get("CidrIpv6") == "::/0" for x in p.get("Ipv6Ranges") or [])
            if not public:
                continue
            proto = str(p.get("IpProtocol"))
            if proto == "-1":
                sev, title, ctl = "High", "Security group permite TODO el tráfico desde Internet", "EC2.19"
            elif proto in ("tcp", "udp", "6", "17"):
                fp, tp = p.get("FromPort", 0), p.get("ToPort", 65535)
                hi = ["%s/%d" % (v, k) for k, v in sorted(PORTS_HIGH.items()) if fp <= k <= tp]
                med = ["%s/%d" % (v, k) for k, v in sorted(PORTS_MED.items()) if fp <= k <= tp]
                if hi:
                    sev, title, ctl = "High", "Security group expone a Internet: " + ", ".join(hi[:4]), "EC2.19"
                elif med:
                    sev, title, ctl = "Medium", "Security group expone a Internet: " + ", ".join(med[:4]), None
                elif tp - fp >= 100:
                    sev, title, ctl = "Medium", "Security group abre un rango amplio de puertos (%s-%s) a Internet" % (fp, tp), None
                else:
                    continue
            else:
                continue
            if not attached:
                sev, title = "Low", title + " (SG no asociado a ninguna ENI)"
            add("B3", "CLI", sev, title, r, sgid,
                "Restringir el origen a rangos confiables o usar SSM Session Manager / VPN.", ctl)
    for inst in load(d + "/instances.json") or []:
        if inst.get("State") in ("terminated", "shutting-down") or inst.get("HttpEndpoint") == "disabled":
            continue
        if inst.get("HttpTokens") == "optional":
            if inst.get("Profile"):
                add("B5", "CLI", "High",
                    "EC2 con IMDSv1 habilitado e instance profile (credenciales robables vía metadata/SSRF)", r,
                    "%s → %s" % (inst.get("Id"), inst.get("Profile", "").split("/")[-1]),
                    "Exigir IMDSv2 (HttpTokens=required) y reducir permisos del rol de la instancia.")
            else:
                add("B5", "CLI", "Low", "EC2 con IMDSv1 habilitado (sin instance profile)", r, inst.get("Id", ""),
                    "Exigir IMDSv2 (HttpTokens=required).", "EC2.8")

summ = load("fallback/iam_account_summary.json")
if summ and not cred_rows:
    if summ.get("AccountMFAEnabled") == 0:
        add("B4", "CLI", "High", "La cuenta root no tiene MFA", resource="root",
            fix="Habilitar MFA en root.", control="IAM.9")
    if summ.get("AccountAccessKeysPresent") == 1:
        add("B4", "CLI", "High", "La cuenta root tiene access keys", resource="root",
            fix="Eliminar las access keys de root.", control="IAM.4")
pp = load("fallback/iam_password_policy.json")
if pp is not None:
    if absent(pp):
        add("B4", "CLI", "Medium", "No hay política de contraseñas IAM",
            fix="Definir política: longitud ≥14, complejidad, sin reutilización.", control="IAM.7")
    elif (pp.get("MinimumPasswordLength") or 0) < 14:
        add("B4", "CLI", "Low", "Política de contraseñas con longitud mínima < 14",
            resource=str(pp.get("MinimumPasswordLength")), fix="Subir la longitud mínima a 14+.", control="IAM.15")

budgets = load("fallback/budgets.json")
if budgets is None and cov.get(("budgets", "global")) == "ok":
    budgets = []  # the call succeeded and returned null: no budgets
if budgets is not None and (absent(budgets) or not budgets):
    add("B6", "CLI", "Medium", "No hay AWS Budgets configurados",
        fix="Crear al menos un presupuesto de costo con alertas por correo/SNS.")
monitors = load("fallback/cost_anomaly_monitors.json")
if monitors is not None and (absent(monitors) or not monitors):
    add("B6", "CLI", "Medium", "Cost Anomaly Detection sin monitores (picos de gasto, p. ej. cryptominería, pasarían desapercibidos)",
        fix="Crear un monitor de servicios AWS con suscripción de alertas.")

# ------------------------------------------------------------------ merge + dedupe
merged = {}
for f in findings:
    key = (f["cat"], f["source"], f["severity"], f["title"], f["control"])
    m = merged.setdefault(key, dict(f, regions=set(), resources=[], count=0))
    m["regions"].add(f["region"])
    if f["resource"] and f["resource"] not in m["resources"]:
        m["resources"].append(f["resource"])
    m["count"] += f["count"]
result = []
for m in merged.values():
    m.pop("region", None)
    m.pop("resource", None)
    m["regions"] = sorted(m["regions"])
    m["dup_of"] = ("Security Hub " + m["control"]) if (
        m["control"] and not m["source"].startswith("Security Hub") and m["control"] in sh_controls) else None
    result.append(m)
result.sort(key=lambda m: (SEVS.index(m["severity"]), m["cat"], -m["count"]))

with open(os.path.join(OUT, "findings.json"), "w", encoding="utf-8") as f:
    json.dump(dict(account=acct, generated=NOW.isoformat(), findings=result), f, ensure_ascii=False, indent=1)


# ------------------------------------------------------------------ report
def esc(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def fmt_regions(rs):
    return ", ".join(rs) if len(rs) <= 3 else "%d regiones" % len(rs)


def fmt_res(rs):
    return esc(", ".join(rs[:3]) + (" (+%d)" % (len(rs) - 3) if len(rs) > 3 else ""))


ICON = {"ok": "✅", "absent": "✅", "not_enabled": "❌", "denied": "🔒", "unavailable": "⚠️", "error": "⚠️"}


def cell(check, region):
    return ICON.get(cov.get((check, region)), "—")


counted = [m for m in result if not m["dup_of"]]
L = []
L.append("# Auditoría de seguridad AWS — cuenta %s\n" % acct)
L.append("- **Generado:** %s" % NOW.strftime("%Y-%m-%d %H:%M UTC"))
L.append("- **Identidad:** `%s`" % ident.get("Arn", "?"))
L.append("- **Región por defecto:** %s · **Regiones auditadas:** %d" % (meta.get("default_region", "?"), len(regions)))
L.append("- **Categorías:** %s\n" % ", ".join(meta.get("categories", [])))
L.append("## Resumen ejecutivo\n")
L.append("| Severidad | Hallazgos | Instancias |")
L.append("|---|---|---|")
for s in SEVS:
    ms = [m for m in counted if m["severity"] == s]
    L.append("| %s | %d | %d |" % (s, len(ms), sum(m["count"] for m in ms)))
dups = len(result) - len(counted)
if dups:
    L.append("\n_%d hallazgo(s) de checks CLI ya reportados por Security Hub se listan marcados y no se cuentan._" % dups)
top = [m for m in counted if m["severity"] == "High"][:8]
if top:
    L.append("\n**Principales riesgos (High):**\n")
    for m in top:
        L.append("- %s — %s (%s)" % (esc(m["title"]), fmt_res(m["resources"]) or "cuenta", fmt_regions(m["regions"])))

L.append("\n## Matriz de cobertura\n")
L.append("✅ ok · ❌ no habilitado · 🔒 sin permiso · ⚠️ no disponible/error · — no ejecutado\n")
L.append("| Región | Security Hub | GuardDuty | Access Analyzer | Security Groups | EC2/IMDS |")
L.append("|---|---|---|---|---|---|")
for r in regions:
    L.append("| %s | %s | %s | %s | %s | %s |" % (r, cell("securityhub", r), cell("guardduty", r),
                                               cell("accessanalyzer", r), cell("securitygroups", r), cell("instances", r)))
L.append("\n| Global | Estado |")
L.append("|---|---|")
for check, label, reg in (("credreport", "IAM Credential Report", "global"), ("trustedadvisor", "Trusted Advisor", "us-east-1"),
                          ("organizations", "Organizations", "global"), ("cloudtrail", "CloudTrail", "global"),
                          ("s3account", "S3 Block Public Access (cuenta)", "global"), ("s3buckets", "S3 buckets", "global"),
                          ("iamsummary", "IAM account summary", "global"), ("passwordpolicy", "IAM password policy", "global"),
                          ("budgets", "Budgets", "global"), ("costanomaly", "Cost Anomaly Detection", "us-east-1")):
    L.append("| %s | %s |" % (label, cell(check, reg)))

sections = (("A. Servicios nativos de AWS (fuente principal)", ("A0", "A1", "A2", "A3", "A4", "A5")),
            ("B. Checks directos por CLI (complemento)", ("B1", "B2", "B3", "B4", "B5", "B6")),
            ("Información", ("INFO",)))
for head, cats in sections:
    L.append("\n## %s\n" % head)
    for c in cats:
        ms = [m for m in result if m["cat"] == c]
        L.append("### %s %s\n" % (c if c != "INFO" else "", CATS[c]))
        if not ms:
            L.append("_Sin hallazgos (revisar la matriz de cobertura: sin datos ≠ limpio)._\n")
            continue
        L.append("| Sev | Hallazgo | Control | Regiones | Recursos (n) | Remediación |")
        L.append("|---|---|---|---|---|---|")
        for m in ms:
            title = esc(m["title"]) + (" _(también en %s)_" % m["dup_of"] if m["dup_of"] else "")
            L.append("| %s | %s | %s | %s | %s (%d) | %s |" % (m["severity"], title, m["control"] or "", fmt_regions(m["regions"]),
                                                         fmt_res(m["resources"]), m["count"], esc(m["fix"])))
        L.append("")

L.append("\n## Brechas de cobertura\n")
gaps = defaultdict(list)
for (check, region), st in sorted(cov.items()):
    if st not in ("ok", "absent"):
        gaps[(check, st)].append(region)
if not gaps:
    L.append("_Ninguna._")
else:
    L.append("| Check | Estado | Regiones | Detalle (ejemplo) |")
    L.append("|---|---|---|---|")
    for (check, st), rs in sorted(gaps.items()):
        L.append("| %s | %s %s | %s | %s |" % (check, ICON[st], st, fmt_regions(rs), esc(cov_detail.get((check, rs[0]), ""))[:160]))
    L.append("\n_Brecha = el check no pudo evaluarse; no equivale a “sin hallazgos”. No se habilitó ni escaló nada._")

with open(os.path.join(OUT, "report.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")
print("[analyze] %d hallazgos (%s) -> %s" % (
    len(counted), ", ".join("%s=%d" % (s, len([m for m in counted if m["severity"] == s])) for s in SEVS),
    os.path.join(OUT, "report.md")))
