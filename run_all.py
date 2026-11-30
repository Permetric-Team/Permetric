#!/usr/bin/env python3
"""모든 test-repo 분석 → reports/*.json + dashboards/*.html 생성."""
import os, sys, subprocess, glob
from analyzer.core.engine import analyze
from analyzer.evidence.attach import attach_evidence
from analyzer.report import to_json
sys.path.insert(0, os.path.dirname(__file__))

repos = sorted(glob.glob("test-repos/*/"))
os.makedirs("reports", exist_ok=True); os.makedirs("dashboards", exist_ok=True)
summary=[]
for r in repos:
    name = os.path.basename(os.path.normpath(r))
    rep = analyze(r, name); attach_evidence(rep)
    rp = f"reports/{name}.json"
    open(rp,"w",encoding="utf-8").write(to_json(rep))
    subprocess.run([sys.executable,"dashboard/generate.py",rp,f"dashboards/{name}.html"],check=True,capture_output=True)
    s=rep.stats
    summary.append((name,s['findings_total'],s['confirmed'],s['potential']))
    print(f"  {name:22} findings={s['findings_total']:2} (C={s['confirmed']} P={s['potential']})  "
          f"rules={sorted(set(f.rule for f in rep.findings))}")
print("\n요약:", summary)
