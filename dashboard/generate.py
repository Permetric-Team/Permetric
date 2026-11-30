"""대시보드 생성 — 리포트 JSON을 소비하는 자체완결 HTML을 만든다.

라이브러리(vendor.js)·등록(register.js)·리포트 데이터를 인라인해 단일 파일로 출력.
2-plane: 판정면(그래프·티어·decisionTrace) + 근거면(설명·권장).
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(__file__)


def _read(p):
    with open(os.path.join(HERE, p), encoding="utf-8") as f:
        return f.read()


TEMPLATE = r"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IaC 보안 분석 — __REPO__</title>
<style>
  :root{
    --bg:#f1f5f9; --surface:#ffffff; --ink:#0f172a; --muted:#64748b; --line:#e2e8f0;
    --crit:#b91c1c; --high:#c2410c; --med:#a16207; --low:#4d7c0f;
    --principal:#4f46e5; --resource:#0f766e; --service:#475569; --choke:#db2777;
    --confirmed:#0f172a; --potential:#94a3b8;
  }
  *{box-sizing:border-box}
  body{margin:0;font-family:'Malgun Gothic','Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--ink);font-size:13px}
  header{background:var(--surface);border-bottom:1px solid var(--line);padding:14px 20px;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
  header h1{font-size:16px;margin:0;font-weight:700}
  header .repo{color:var(--muted);font-size:12px}
  .kpis{display:flex;gap:10px;margin-left:auto;flex-wrap:wrap}
  .kpi{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:6px 12px;text-align:center;min-width:74px}
  .kpi b{display:block;font-size:18px;line-height:1.1}
  .kpi span{font-size:10px;color:var(--muted)}
  .kpi.crit b{color:var(--crit)} .kpi.conf b{color:#065f46} .kpi.pot b{color:#b45309}
  main{display:grid;grid-template-columns:340px 1fr 360px;gap:0;height:calc(100vh - 58px)}
  .col{overflow:auto;padding:14px}
  .col.left{border-right:1px solid var(--line);background:var(--surface)}
  .col.right{border-left:1px solid var(--line);background:var(--surface)}
  #cy{width:100%;height:100%}
  .center{position:relative;background:
     radial-gradient(circle at 1px 1px, #dbe3ec 1px, transparent 0) 0 0/22px 22px, var(--bg)}
  h2{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 10px}
  .card{border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:10px 11px;margin-bottom:9px;cursor:pointer;background:var(--surface);transition:.12s}
  .card:hover{box-shadow:0 2px 10px rgba(15,23,42,.08);transform:translateY(-1px)}
  .card.sel{outline:2px solid var(--principal);outline-offset:1px}
  .card.sev-critical{border-left-color:var(--crit)}
  .card.sev-high{border-left-color:var(--high)}
  .card.sev-medium{border-left-color:var(--med)}
  .card .top{display:flex;align-items:center;gap:6px;margin-bottom:3px}
  .badge{font-size:9.5px;font-weight:700;padding:2px 6px;border-radius:5px;white-space:nowrap}
  .b-conf{background:#dcfce7;color:#065f46} .b-pot{background:#fef3c7;color:#92400e;border:1px dashed #d1a145}
  .b-sev{color:#fff}
  .sev-critical .b-sev,.b-sev.critical{background:var(--crit)}
  .sev-high .b-sev,.b-sev.high{background:var(--high)}
  .sev-medium .b-sev,.b-sev.medium{background:var(--med)}
  .card .title{font-weight:600;font-size:12.5px}
  .card .who{color:var(--muted);font-size:11px;margin-top:2px}
  .choke{color:var(--choke);font-weight:700;font-size:10px}
  .trace{list-style:none;padding:0;margin:0}
  .trace li{display:flex;gap:8px;padding:6px 0;border-bottom:1px dashed var(--line);font-size:12px}
  .tick{font-weight:700;width:16px;text-align:center}
  .ok{color:#059669} .no{color:#b45309}
  .trace .detail{color:var(--muted);font-size:11px}
  .evidence{margin-top:14px;padding:12px;background:#f8fafc;border:1px solid var(--line);border-radius:8px}
  .evidence .lab{font-size:10px;text-transform:uppercase;color:var(--muted);letter-spacing:.05em;margin-top:8px}
  .evidence .lab:first-child{margin-top:0}
  .pill{display:inline-block;background:#eef2ff;color:#3730a3;border-radius:5px;padding:2px 7px;font-size:11px;margin:2px 3px 2px 0}
  .hint{color:var(--muted);font-size:12px;line-height:1.6}
  .legend{display:flex;flex-wrap:wrap;gap:10px;margin-top:8px;font-size:11px;color:var(--muted)}
  .legend .it{display:flex;align-items:center;gap:5px}
  .dot{width:10px;height:10px;border-radius:50%}
  .ln{width:18px;height:0;border-top:3px solid}
  .filters{display:flex;gap:6px;margin-bottom:10px}
  .filters button{flex:1;border:1px solid var(--line);background:var(--surface);border-radius:6px;padding:5px;cursor:pointer;font-size:11px;color:var(--muted)}
  .filters button.on{background:var(--principal);color:#fff;border-color:var(--principal)}
  .subtle{color:var(--muted);font-size:11px;margin-top:6px;line-height:1.5}
</style>
</head>
<body>
<header>
  <div>
    <h1>IaC 보안 분석 대시보드</h1>
    <div class="repo">레포: <b id="repoName"></b> · 판정=결정론 엔진 · 근거=정적 KB</div>
  </div>
  <div class="kpis" id="kpis"></div>
</header>
<main>
  <div class="col left">
    <h2>탐지 결과 (Findings)</h2>
    <div class="filters">
      <button data-f="all" class="on">전체</button>
      <button data-f="CONFIRMED">CONFIRMED</button>
      <button data-f="POTENTIAL">POTENTIAL</button>
    </div>
    <div id="findings"></div>
  </div>
  <div class="col center" style="padding:0">
    <div id="cy"></div>
  </div>
  <div class="col right">
    <h2>판단 근거 (2-plane)</h2>
    <div id="detail"><div class="hint">왼쪽 findings 카드나 그래프 노드를 클릭하면<br>판정면(decisionTrace)과 근거면(설명·권장)이 여기 표시됩니다.</div></div>
    <div class="legend" id="legend"></div>
  </div>
</main>

<script>__VENDOR__</script>
<script>__REGISTER__</script>
<script>window.__REPORT__ = __REPORT_JSON__;</script>
<script>
(function(){
  const R = window.__REPORT__;
  const SEV = {critical:'critical',high:'high',medium:'medium',low:'low'};
  document.getElementById('repoName').textContent = R.repo;

  // KPIs
  const s = R.stats;
  const kpis = [
    ['findings_total','총 findings',''],['confirmed','CONFIRMED','conf'],
    ['potential','POTENTIAL','pot'],['critical','critical','crit'],['principals','주체','']
  ];
  document.getElementById('kpis').innerHTML = kpis.map(([k,l,c])=>
    `<div class="kpi ${c}"><b>${s[k]??0}</b><span>${l}</span></div>`).join('');

  // findings 카드
  const fc = document.getElementById('findings');
  function severityClass(f){return 'sev-'+f.severity;}
  function render(filter){
    const items = R.findings.filter(f=> filter==='all' || f.tier===filter);
    fc.innerHTML = items.map(f=>`
      <div class="card ${severityClass(f)}" data-id="${f.id}" data-pr="${f.principal}">
        <div class="top">
          <span class="badge ${f.tier==='CONFIRMED'?'b-conf':'b-pot'}">${f.tier}</span>
          <span class="badge b-sev ${f.severity}">${f.severity}</span>
          ${f.chokepoint?'<span class="choke">◆ 초크포인트</span>':''}
        </div>
        <div class="title">${f.title}</div>
        <div class="who">${f.principal} · ${f.rule}</div>
      </div>`).join('') || '<div class="hint">해당 티어 findings 없음</div>';
    [...fc.querySelectorAll('.card')].forEach(c=>c.onclick=()=>select(c.dataset.id));
  }
  document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{
    document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));
    b.classList.add('on'); render(b.dataset.f);
  });

  // ---- 그래프 ----
  const worst = {}; // principal -> {sev,tier}
  const sevRank={critical:3,high:2,medium:1,low:0};
  R.findings.forEach(f=>{
    const cur=worst[f.principal];
    if(!cur || sevRank[f.severity]>sevRank[cur.sev]) worst[f.principal]={sev:f.severity,tier:f.tier,choke:f.chokepoint};
  });
  const SEVCOL={critical:'#b91c1c',high:'#c2410c',medium:'#a16207',low:'#4d7c0f'};
  const els=[];
  R.graph.nodes.forEach(n=>{
    let color = n.kind==='principal'?'#4f46e5':n.kind==='resource'?'#0f766e':'#475569';
    const w = worst[n.id];
    if(n.kind==='principal' && w) color = SEVCOL[w.sev]||color;
    els.push({data:{id:n.id,label:n.label,kind:n.kind,
      choke: (w&&w.choke)?1:0, tier:(w&&w.tier)||'', color}});
  });
  const nodeIds=new Set(R.graph.nodes.map(n=>n.id));
  R.graph.edges.forEach((e,i)=>{
    if(!nodeIds.has(e.src)||!nodeIds.has(e.dst))return;
    els.push({data:{id:'e'+i,source:e.src,target:e.dst,kind:e.kind,just:e.justification,
      dashed: e.justification.includes('POTENTIAL')?1:0}});
  });

  const cy = cytoscape({
    container:document.getElementById('cy'),
    elements:els,
    style:[
      {selector:'node',style:{
        'label':'data(label)','font-size':11,'color':'#0f172a','text-valign':'bottom','text-margin-y':4,
        'background-color':'data(color)','width':30,'height':30,'border-width':2,'border-color':'#fff',
        'text-background-color':'#fff','text-background-opacity':.85,'text-background-padding':2}},
      {selector:'node[kind="resource"]',style:{'shape':'round-rectangle','width':26,'height':20}},
      {selector:'node[kind="service"]',style:{'shape':'diamond','width':24,'height':24}},
      {selector:'node[choke=1]',style:{'border-width':4,'border-color':'#db2777'}},
      {selector:'edge',style:{
        'width':2,'line-color':'#94a3b8','target-arrow-color':'#94a3b8','target-arrow-shape':'triangle',
        'curve-style':'bezier','arrow-scale':.9}},
      {selector:'edge[kind="ESCALATES_TO"]',style:{'line-color':'#db2777','target-arrow-color':'#db2777','width':3}},
      {selector:'edge[kind="CAN_ASSUME"]',style:{'line-color':'#7c3aed','target-arrow-color':'#7c3aed','line-style':'dashed','width':3}},
      {selector:'edge[dashed=1]',style:{'line-style':'dashed','opacity':.7}},
      {selector:'.dim',style:{'opacity':.15}},
      {selector:'.hl',style:{'opacity':1}},
      {selector:'node.focus',style:{'border-color':'#4f46e5','border-width':4}}
    ],
    layout:{name:'dagre',rankDir:'LR',nodeSep:26,rankSep:70,padding:24},
    minZoom:0.2, maxZoom:1.6, wheelSensitivity:0.2
  });

  function select(id){
    const f = R.findings.find(x=>x.id===id); if(!f) return;
    document.querySelectorAll('.card').forEach(c=>c.classList.toggle('sel',c.dataset.id===id));
    // 그래프 포커스
    cy.elements().removeClass('focus').addClass('dim');
    const node = cy.getElementById(f.principal);
    if(node){ const nb=node.closedNeighborhood(); nb.removeClass('dim'); node.addClass('focus'); cy.animate({fit:{eles:nb,padding:60}},{duration:250}); }
    // decisionTrace + evidence (2-plane)
    const tr = f.decision_trace.map(t=>`<li><span class="tick ${t.passed?'ok':'no'}">${t.passed?'✓':'!'}</span>
       <div><div>${t.check}</div>${t.detail?`<div class="detail">${t.detail}</div>`:''}</div></li>`).join('');
    const ev=f.evidence||{};
    document.getElementById('detail').innerHTML=`
      <div class="card ${severityClass(f)}" style="cursor:default">
        <div class="top"><span class="badge ${f.tier==='CONFIRMED'?'b-conf':'b-pot'}">${f.tier}</span>
        <span class="badge b-sev ${f.severity}">${f.severity}</span>
        ${f.chokepoint?'<span class="choke">◆ 초크포인트</span>':''}</div>
        <div class="title">${f.title}</div><div class="who">${f.principal}</div>
      </div>
      <div class="lab" style="margin-top:12px;font-size:10px;text-transform:uppercase;color:#64748b">판정면 · decisionTrace</div>
      <ul class="trace">${tr}</ul>
      ${f.reason_potential?`<div class="subtle">⚠ POTENTIAL 사유: ${f.reason_potential}</div>`:''}
      <div class="evidence">
        <div class="lab">근거면 · 표준</div><div>${ev.standard||'-'}</div>
        <div class="lab">기법</div><div>${ev.technique||'-'}</div>
        <div class="lab">설명</div><div>${ev.explain_ko||'-'}</div>
        <div class="lab">권장(읽기전용)</div><div>${ev.remediation_ko||'-'}</div>
        <div class="lab">대상 액션</div><div>${(f.actions||[]).map(a=>`<span class="pill">${a}</span>`).join('')}</div>
      </div>`;
  }
  cy.on('tap','node',evt=>{
    const pid=evt.target.id();
    const f=R.findings.find(x=>x.principal===pid);
    if(f) select(f.id);
  });
  cy.on('tap',evt=>{ if(evt.target===cy){ cy.elements().removeClass('dim focus'); }});

  // legend
  document.getElementById('legend').innerHTML=`
    <div class="it"><span class="dot" style="background:#4f46e5"></span>주체(role/user)</div>
    <div class="it"><span class="dot" style="background:#0f766e"></span>리소스</div>
    <div class="it"><span class="dot" style="background:#475569"></span>서비스</div>
    <div class="it"><span class="dot" style="background:#db2777;border-radius:0"></span>초크포인트(테두리)</div>
    <div class="it"><span class="ln" style="border-color:#db2777"></span>권한상승</div>
    <div class="it"><span class="ln" style="border-color:#7c3aed;border-style:dashed"></span>AssumeRole</div>
    <div class="subtle">노드 색 = 주체의 최고 심각도. 점선 = POTENTIAL(판정 불가·완전성).</div>`;

  render('all');
  cy.ready(()=>{
    cy.fit(undefined,40);
    if(cy.zoom()>1.6){ cy.zoom(1.6); cy.center(); }   // 소규모 그래프 과확대 방지
    window.__ready=true;
  });
})();
</script>
</body>
</html>"""


def generate(report_path: str, out_path: str) -> None:
    report = json.load(open(report_path, encoding="utf-8"))
    vendor = _read("libs/vendor.js")
    register = _read("libs/register.js")
    html = (TEMPLATE
            .replace("__VENDOR__", vendor)
            .replace("__REGISTER__", register)
            .replace("__REPORT_JSON__", json.dumps(report, ensure_ascii=False))
            .replace("__REPO__", str(report.get("repo", "")))
            )
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"대시보드 생성: {out_path} ({len(html)//1024} KB)")


if __name__ == "__main__":
    generate(sys.argv[1], sys.argv[2])
