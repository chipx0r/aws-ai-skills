#!/usr/bin/env python3
"""Cross-account merge for aws-security-incident (offline, no AWS calls).

Usage: python ir_merge.py <out_dir> <case_dir_A> <case_dir_B> [...]
Each case_dir must already contain analysis/ from ir_analyze.py. Writes
<out_dir>/{timeline.csv, iocs.json, findings.json, report.md}. Never touches
the input cases.
"""
import collections
import csv
import json
import os
import sys

if len(sys.argv) < 4:
    sys.exit("uso: ir_merge.py <out_dir> <case_dir_A> <case_dir_B> [...]")
OUT, CASES = sys.argv[1], sys.argv[2:]
os.makedirs(OUT, exist_ok=True)


def jl(p, default):
    try:
        with open(p, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


cases, timeline, findings, gaps, seen_tl, observed = [], [], [], [], set(), []
ips = collections.defaultdict(lambda: {"score": 0, "accounts": set(), "sources": set(), "first": "", "last": "", "central": False})
keys, uas = collections.defaultdict(set), collections.defaultdict(set)
CENTRAL = "trail central"


def add_ip(d, acct, observer):
    x = ips[d["ip"]]
    # An observer case (log-archive / security) re-reads the members' events: it corroborates, it is not another victim account.
    if observer:
        x["central"] = True
        if x["accounts"]:
            x["sources"].update(d.get("sources", []))
            return
    else:
        x["accounts"].add(acct)
    x["score"] += d.get("score", 0)
    x["sources"].update(d.get("sources", []))
    x["first"] = min([v for v in (x["first"], d.get("first", "")) if v] or [""])
    x["last"] = max(x["last"], d.get("last", ""))
for c in CASES:
    cfg = jl(os.path.join(c, "case.json"), {})
    src = jl(os.path.join(c, "raw", "scope", "sources.json"), {})
    acct = src.get("account", "?")
    an = os.path.join(c, "analysis")
    if not os.path.isfile(os.path.join(an, "timeline.csv")):
        sys.exit("%s: falta analysis/ — corre ir_analyze.py primero" % c)
    role = "app" if any(v.get("role") == "app" for v in src.get("instances", {}).values()) else ""
    role += ("+" if role else "") + "bd" if (src.get("dbs") or any(v.get("role") == "db" for v in src.get("instances", {}).values())) else ""
    if not role and (cfg.get("ct_buckets") or cfg.get("flow_buckets")):
        role = "logs centrales"
    elif not role:
        role = "seguridad/org"
    cases.append(dict(dir=c, account=acct, case_id=cfg.get("case_id", os.path.basename(os.path.abspath(c))), role=role))
    with open(os.path.join(an, "timeline.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            k = (r["time_utc"], r["source"], r["actor"], r["ip"], r["summary"])
            if k in seen_tl:  # same CloudTrail event seen from a member case and from the central trail
                continue
            seen_tl.add(k)
            timeline.append([r["time_utc"], acct, r["source"], r["severity"], r["actor"], r["ip"], r["summary"]])
    for fd in jl(os.path.join(an, "findings.json"), []):
        findings.append(dict(fd, account=acct))
    io = jl(os.path.join(an, "iocs.json"), {})
    observer = role in ("logs centrales", "seguridad/org")
    if observer:
        observed.append((acct, io))
    else:
        for d in io.get("ips", []):
            add_ip(d, acct, False)
    for k in io.get("access_keys", []):
        keys[k].add(CENTRAL if observer else acct)
    for u in io.get("user_agents", []):
        uas[u].add(CENTRAL if observer else acct)
    gp = os.path.join(c, "gaps.tsv")
    if os.path.isfile(gp):
        with open(gp, encoding="utf-8") as f:
            gaps += [[acct] + ln.rstrip("\n").split("\t") for ln in f if ln.strip()]

for acct, io in observed:  # after all member cases, so corroboration never double-counts
    for d in io.get("ips", []):
        add_ip(d, acct, True)
timeline.sort(key=lambda r: r[0])
SEV = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
findings.sort(key=lambda f: (SEV.get(f["sev"], 9), f["account"], f["cat"]))
ioc_list = sorted(({"ip": ip, "score": d["score"] * (2 if len(d["accounts"]) > 1 else 1), "accounts": sorted(d["accounts"]),
                    "sources": sorted(d["sources"]), "first": d["first"], "last": d["last"], "central": d["central"]} for ip, d in ips.items()),
                  key=lambda d: (-len(d["accounts"]), -d["score"]))

with open(os.path.join(OUT, "timeline.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["time_utc", "account", "source", "severity", "actor", "ip", "summary"])
    w.writerows(timeline)
with open(os.path.join(OUT, "findings.json"), "w", encoding="utf-8") as f:
    json.dump(findings, f, ensure_ascii=False, indent=1)
with open(os.path.join(OUT, "iocs.json"), "w", encoding="utf-8") as f:
    json.dump(dict(ips=ioc_list, access_keys={k: sorted(v) for k, v in keys.items()},
                   user_agents={u: sorted(v) for u, v in uas.items()}), f, ensure_ascii=False, indent=1)

L = []
A = L.append
A("# Correlación entre cuentas (BORRADOR)")
A("")
A("| Cuenta | Caso | Contiene | Carpeta |")
A("|---|---|---|---|")
for c in cases:
    A("| %s | %s | %s | `%s` |" % (c["account"], c["case_id"], c["role"], c["dir"]))
A("")
cnt = collections.Counter(f["sev"] for f in findings)
A("**Hallazgos combinados:** High=%d Medium=%d Low=%d Info=%d · **Eventos en línea de tiempo:** %d" % (
    cnt["High"], cnt["Medium"], cnt["Low"], cnt["Info"], len(timeline)))
A("")
A("## IOCs vistos en más de una cuenta (señal más fuerte)")
A("")
multi = [d for d in ioc_list if len(d["accounts"]) > 1]
if multi:
    A("| IP | Puntaje | Cuentas | Trail central | Primera | Última | Fuentes |")
    A("|---|---|---|---|---|---|---|")
    for d in multi[:40]:
        A("| %s | %d | %s | %s | %s | %s | %s |" % (d["ip"], d["score"], ", ".join(d["accounts"]), "sí" if d["central"] else "-",
                                                  d["first"], d["last"], "; ".join(d["sources"])[:200]))
else:
    A("_Ninguna IP candidata aparece en más de una cuenta miembro._")
only_central = [d for d in ioc_list if not d["accounts"]]
if only_central:
    A("")
    A("**IPs vistas solo en el trail central (sin caso miembro que las confirme):** " +
      ", ".join("%s (%d)" % (d["ip"], d["score"]) for d in only_central[:30]))
xkeys = {k: v for k, v in keys.items() if len(v - {CENTRAL}) > 1}
if xkeys:
    A("")
    A("**Llaves temporales usadas en más de una cuenta:** " + ", ".join("%s (%s)" % (k, ", ".join(sorted(v))) for k, v in xkeys.items()))
A("")
A("## Hallazgos High por cuenta")
A("")
for fd in [f for f in findings if f["sev"] == "High"]:
    A("- **[%s] %s — %s**: %s" % (fd["account"], fd["cat"], fd["title"], fd["detail"][:300]))
A("")
A("## Línea de tiempo combinada (primeros 150 eventos High/Medium; completa en `timeline.csv`)")
A("")
A("| UTC | Cuenta | Fuente | Sev | Actor | IP | Evento |")
A("|---|---|---|---|---|---|---|")
for r in [r for r in timeline if r[3] in ("High", "Medium")][:150]:
    A("| %s |" % " | ".join(x.replace("|", "/")[:160] for x in r))
A("")
A("## Brechas por cuenta")
A("")
for g in gaps:
    A("- [%s] %s" % (g[0], " · ".join(g[1:])))
with open(os.path.join(OUT, "report.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")
print("merge: %d casos, %d eventos, %d hallazgos, %d IOCs (%d en >1 cuenta) -> %s" % (
    len(cases), len(timeline), len(findings), len(ioc_list), len(multi), OUT))
