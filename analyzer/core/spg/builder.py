"""SPG(Security Property Graph) 빌더 — 판정 결과를 그래프로.

노드: principal/policy/statement/action/resource/service. 엣지: 구조/능력(justification 포함).
결정론: 노드·엣지 정렬.
"""
from __future__ import annotations

from ..model import Edge, Finding, Node


def build_graph(principal_statements: dict[str, list], findings: list[Finding]) -> tuple[list[Node], list[Edge]]:
    nodes: dict[str, Node] = {}
    edges: list[Edge] = []

    def add(nid, kind, label, **meta):
        if nid not in nodes:
            nodes[nid] = Node(id=nid, kind=kind, label=label, meta=meta)
        return nid

    # 주체 노드
    for p in principal_statements:
        kind = "principal"
        add(p, kind, p.split(".")[-1], addr=p)

    # 발견 기반 능력 엣지 + 리소스/서비스 노드
    for f in findings:
        add(f.principal, "principal", f.principal.split(".")[-1], addr=f.principal)
        if f.rule == "REACH-ASSUME-ADMIN":
            continue  # 도달성은 아래 CAN_ASSUME로만(리소스 노드 중복 생성 방지)
        for res in (f.resources or ("*",)):
            rid = f"res:{res}"
            add(rid, "resource", res)
            svc = "*"
            if f.actions:
                a0 = f.actions[0]
                svc = a0.split(":")[0] if ":" in a0 else "*"
            sid = f"svc:{svc}"
            add(sid, "service", svc)
            edges.append(Edge(f.principal, rid, "ESCALATES_TO" if f.chokepoint else "ALLOWS",
                              justification=f"{f.rule}:{f.tier}"))
            edges.append(Edge(rid, sid, "ON", justification=svc))

    # 도달성(assume) 엣지는 findings의 REACH 규칙에서 메타로 전달
    for f in findings:
        if f.rule == "REACH-ASSUME-ADMIN":
            target = (f.evidence or {}).get("target") or (f.resources[0] if f.resources else None)
            if target:
                add(target, "principal", str(target).split(".")[-1], addr=target)
                just = "sts:AssumeRole → 관리자 역할 도달" + (":POTENTIAL" if f.tier == "POTENTIAL" else "")
                edges.append(Edge(f.principal, target, "CAN_ASSUME", justification=just))

    node_list = sorted(nodes.values(), key=lambda n: (n.kind, n.id))
    # 엣지 중복 제거 + 정렬
    seen = set()
    uniq = []
    for e in sorted(edges, key=lambda e: (e.src, e.dst, e.kind)):
        k = (e.src, e.dst, e.kind)
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    return node_list, uniq
