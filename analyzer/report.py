"""리포트 직렬화 — Report 객체를 대시보드가 소비하는 JSON으로.

2-plane: judgment(판정면: 그래프·티어·decisionTrace) + evidence(근거면: 설명·권장).
"""
from __future__ import annotations

import dataclasses
import json

from .core.model import Report
from .evidence.usage import compute_unused, usage_manifest
from .verify import verify_findings


def to_dict(report: Report, usage: dict | None = None) -> dict:
    def node(n):
        return {"id": n.id, "kind": n.kind, "label": n.label, "meta": n.meta}

    def edge(e):
        return {"src": e.src, "dst": e.dst, "kind": e.kind, "justification": e.justification}

    def trace(t):
        return {"check": t.check, "passed": t.passed, "detail": t.detail}

    def finding(f):
        return {
            "id": f.id, "rule": f.rule, "title": f.title, "tier": f.tier,
            "severity": f.severity, "principal": f.principal,
            "resources": list(f.resources), "actions": list(f.actions),
            "chokepoint": f.chokepoint,
            "reason_potential": f.reason_potential,
            "source_file": f.source_file,
            "source_line": f.source_line,
            "source_snippet": f.source_snippet,
            "decision_trace": [trace(t) for t in f.decision_trace],   # 판정면
            "evidence": f.evidence,                                    # 근거면
        }

    findings_ser = [finding(f) for f in report.findings]
    # 독립 검증(D-24): 판정과 분리된 경로로 CONFIRMED 재검증 → finding별 verification 부착.
    verification_summary = verify_findings(findings_ser, report.inventory)
    return {
        "schema": "iacsec.report/v1",
        "repo": report.repo,
        "stats": report.stats,
        "ingestion_manifest": report.ingestion_manifest,
        "graph": {
            "nodes": [node(n) for n in report.graph_nodes],
            "edges": [edge(e) for e in report.graph_edges],
        },
        "findings": findings_ser,
        "verification_summary": verification_summary,
        "inventory": report.inventory,
        "unused_permissions": compute_unused(report.inventory, usage, findings_ser),
        "usage_manifest": usage_manifest(report.inventory, usage),
    }


def to_json(report: Report, usage: dict | None = None, indent: int = 2) -> str:
    return json.dumps(to_dict(report, usage), ensure_ascii=False, indent=indent, sort_keys=False)
