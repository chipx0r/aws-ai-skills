#!/usr/bin/env python3
"""Resumen consolidado de los informes de aws-security-audit de varias cuentas.

Uso: python3 -I summarize.py <reports_dir> [salida.md]

Lee solo lo que run.sh / run.ps1 guardan por cuenta en <reports_dir>
(aws-security-audit-<cuenta>-<fecha>.md + .coverage.tsv, el más reciente de
cada cuenta; no recorre subcarpetas) y escribe un markdown con:
  - hallazgos por severidad y cuenta,
  - los hallazgos High más repetidos entre cuentas,
  - cobertura (ok / denegado / no habilitado / error) por comprobación.
Sin [salida.md] escribe <reports_dir>/RESUMEN-aws-security-audit-<fecha>.md.
No hace llamadas a AWS. Solo biblioteca estándar.
"""
import collections
import csv
import datetime as dt
import glob
import os
import re
import sys

if len(sys.argv) < 2:
    sys.exit(__doc__)
RDIR = sys.argv[1]
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    RDIR, "RESUMEN-aws-security-audit-%s.md" % dt.datetime.now().strftime("%Y%m%d-%H%M"))

NAME = re.compile(r"aws-security-audit-(\d{12})-(\d{8}-\d{6})\.md$")
latest = {}
for p in glob.glob(os.path.join(RDIR, "aws-security-audit-*.md")):
    m = NAME.search(os.path.basename(p))
    if m and (m.group(1) not in latest or m.group(2) > latest[m.group(1)][0]):
        latest[m.group(1)] = (m.group(2), p)

SEV = ["High", "Medium", "Low", "Info"]
per_acct = {}
high_titles = collections.Counter()
high_accts = collections.defaultdict(set)
cov = collections.defaultdict(collections.Counter)
cov_accts_denied = collections.defaultdict(set)

for acct, (_, p) in sorted(latest.items()):
    txt = open(p, encoding="utf-8").read()
    counts = {}
    for s in SEV:
        m = re.search(r"^\| %s \| (\d+) \| (\d+) \|" % s, txt, re.M)
        counts[s] = int(m.group(1)) if m else 0
    per_acct[acct] = counts
    # findings tables: | Sev | Title | control | region | resources |
    for m in re.finditer(r"^\| High \| ([^|]+?) \|", txt, re.M):
        t = m.group(1).strip()
        if t.isdigit():
            continue
        # un check CLI que duplica un control de Security Hub ya está contado por ese control
        if re.search(r"_\(también en .*\)_$", t):
            continue
        high_titles[t] += 1
        high_accts[t].add(acct)
    tsv = p[:-3] + ".coverage.tsv"
    if os.path.exists(tsv):
        with open(tsv, encoding="utf-8") as f:
            for row in csv.reader(f, delimiter="\t"):
                if len(row) >= 3:
                    cov[row[0]][row[2]] += 1
                    if row[2] == "denied":
                        cov_accts_denied[row[0]].add(acct)

L = ["# Resumen auditoría de seguridad AWS — %d cuentas\n" % len(per_acct),
     "- **Generado:** %s" % dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
     "- **Fuente:** el informe más reciente de cada cuenta en la carpeta de informes\n",
     "## Hallazgos por severidad\n",
     "| Severidad | Total | Cuentas con ≥1 |", "|---|---|---|"]
for s in SEV:
    L.append("| %s | %d | %d |" % (s, sum(c[s] for c in per_acct.values()),
                                  sum(1 for c in per_acct.values() if c[s])))
L += ["", "## Hallazgos High más repetidos\n", "| Hallazgo | Cuentas |", "|---|---|"]
for t, n in high_titles.most_common(25):
    L.append("| %s | %d |" % (t.replace("|", "\\|"), len(high_accts[t])))
if not high_titles:
    L.append("| (ninguno) | 0 |")
L += ["", "## Cuentas (ordenadas por High)\n", "| Cuenta | High | Medium | Low | Info |", "|---|---|---|---|---|"]
for acct, c in sorted(per_acct.items(), key=lambda kv: (-kv[1]["High"], -kv[1]["Medium"], kv[0])):
    L.append("| %s | %d | %d | %d | %d |" % (acct, c["High"], c["Medium"], c["Low"], c["Info"]))
L += ["", "## Cobertura por comprobación (todas las cuentas y regiones)\n",
      "Una comprobación denegada **no** es un resultado limpio: es un hueco de visibilidad.\n",
      "| Comprobación | ok | denegado | no habilitado | ausente | error/no disp. | Cuentas con denegado |",
      "|---|---|---|---|---|---|---|"]
for chk in sorted(cov):
    c = cov[chk]
    L.append("| %s | %d | %d | %d | %d | %d | %d |" % (chk, c["ok"], c["denied"], c["not_enabled"], c["absent"],
                                                     c["error"] + c["unavailable"], len(cov_accts_denied[chk])))
with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")
print("[resumen] %d cuentas -> %s" % (len(per_acct), OUT))
