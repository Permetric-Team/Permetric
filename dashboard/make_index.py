import json, glob, os
rows=[]
tot={'f':0,'c':0,'p':0}
for rp in sorted(glob.glob("reports/*.json")):
    d=json.load(open(rp,encoding="utf-8"))
    if not isinstance(d,dict) or 'stats' not in d or 'repo' not in d:
        continue  # 분석 리포트가 아닌 JSON(벤치마크 등)은 스킵
    s=d['stats']; name=d['repo']
    tot['f']+=s['findings_total']; tot['c']+=s['confirmed']; tot['p']+=s['potential']
    rules=sorted({f['rule'] for f in d['findings']})
    rows.append((name,s,rules))
cards="".join(f'''
  <a class="repo" href="{n}.html">
    <div class="rn">{n}</div>
    <div class="badges">
      <span class="b tot">{s['findings_total']} findings</span>
      <span class="b c">{s['confirmed']} CONFIRMED</span>
      <span class="b p">{s['potential']} POTENTIAL</span>
      {'<span class="b crit">'+str(s['critical'])+' critical</span>' if s['critical'] else ''}
    </div>
    <div class="rules">{' · '.join(r for r in rules) or '탐지 없음(안전)'}</div>
  </a>''' for n,s,rules in rows)
html=f'''<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>IaC 보안 분석 — 개요</title>
<style>
body{{font-family:'Malgun Gothic','Segoe UI',system-ui,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:28px}}
h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#64748b;font-size:13px;margin-bottom:20px}}
.kpi{{display:inline-block;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:10px 18px;margin-right:10px;text-align:center}}
.kpi b{{display:block;font-size:22px}} .kpi span{{font-size:11px;color:#64748b}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:14px;margin-top:20px}}
.repo{{display:block;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px;text-decoration:none;color:inherit;transition:.12s}}
.repo:hover{{box-shadow:0 6px 20px rgba(15,23,42,.1);transform:translateY(-2px);border-color:#4f46e5}}
.rn{{font-weight:700;font-size:15px;margin-bottom:8px}}
.badges{{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px}}
.b{{font-size:11px;font-weight:700;padding:3px 8px;border-radius:6px}}
.b.tot{{background:#f1f5f9;color:#334155}} .b.c{{background:#dcfce7;color:#065f46}}
.b.p{{background:#fef3c7;color:#92400e}} .b.crit{{background:#b91c1c;color:#fff}}
.rules{{font-size:11px;color:#64748b;line-height:1.5}}
</style></head><body>
<h1>Permetric — 분석 개요</h1>
<div class="sub">결정론 판정 엔진 + 정적 KB 근거 · {len(rows)}개 레포 분석 · 각 카드를 클릭하면 상세 대시보드</div>
<div>
  <div class="kpi"><b>{len(rows)}</b><span>분석 레포</span></div>
  <div class="kpi"><b>{tot['f']}</b><span>총 findings</span></div>
  <div class="kpi"><b style="color:#065f46">{tot['c']}</b><span>CONFIRMED</span></div>
  <div class="kpi"><b style="color:#b45309">{tot['p']}</b><span>POTENTIAL</span></div>
</div>
<div class="grid">{cards}</div>
</body></html>'''
open("dashboards/index.html","w",encoding="utf-8").write(html)
print("index.html 생성:", len(rows), "repos")
