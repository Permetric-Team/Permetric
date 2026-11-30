"""검색 코퍼스 구축 — 분석 결과 + 정적 지식베이스(ADR D-28 v5 §2, §3).

v1이 놓친 것:
  분석 결과(threats/evidence/graph/unused/ismsp 판정)만 검색 대상이었고,
  `isms_p_2023.yaml`(통제 정의)·`controls_101.py`(101개 통제명)·
  `evidence/attach.py`(규칙 8종 표준·설명·권고)는 색인에서 빠져 있었다.
  그래서 "ISMS-P가 뭐야", "2.5.5 알려줘" 같은 정의형 질문이 구조적으로
  답할 수 없었다 — 답이 저장소 안에 있는데도.

v5의 코퍼스:
  E1 분석 결과   threats · graph · ismsp-result · unused-permission
  E2 정적 KB     ismsp-kb · controls-101 · rule-kb

정적 KB는 분석과 무관하므로 프로세스 기동 시 1회 만들어 재사용한다.

불변식:
  - 판정 필드를 읽기만 한다. 수정·재계산하지 않는다.
  - 네트워크·random·현재시각 미사용.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import yaml

# 계층 방향: ismsp(소비) → evidence(제공). core → evidence 금지 규칙과 무관.
from ..evidence.attach import KB as RULE_KB
from .controls_101 import CONTROLS_101
from .chat_normalize import norm_key

_YAML_PATH = os.path.join(os.path.dirname(__file__), "isms_p_2023.yaml")


@dataclass(frozen=True)
class Doc:
    """검색 단위이자 인용 단위.

    doc_id는 인용 식별자로 그대로 노출되므로 안정적이어야 한다.
    """

    doc_id: str
    source: str
    ref_id: str
    title: str
    body: str
    ids: tuple[str, ...] = ()      # 정확 일치 매칭용(규칙·통제·finding ID)
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def search_text(self) -> str:
        """BM25 색인 대상. 제목을 두 번 넣어 가중한다."""
        return " ".join((self.title, self.title, self.body, " ".join(self.ids)))


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " ".join(_text(v) for v in value)
    if isinstance(value, dict):
        return " ".join(f"{k} {_text(v)}" for k, v in value.items())
    return str(value)


def _listed(value: Any) -> list:
    return value if isinstance(value, list) else []


def _dicted(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


# ─────────────────────────────────────────────────────────────
# E2 — 정적 지식베이스
# ─────────────────────────────────────────────────────────────


def build_static_docs() -> list[Doc]:
    """분석과 무관한 정적 KB. 기동 시 1회 구축해 재사용한다."""
    docs: list[Doc] = []
    docs.extend(_ismsp_kb_docs())
    docs.extend(_controls_101_docs())
    docs.extend(_rule_kb_docs())
    return docs


def _ismsp_kb_docs() -> list[Doc]:
    """isms_p_2023.yaml — 통제 정의·체크리스트·관련법규·요구증적."""
    try:
        with open(_YAML_PATH, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return []

    framework = _text(doc.get("framework"))       # "ISMS-P"
    version = _text(doc.get("version"))           # "2023"
    out: list[Doc] = []

    for control in _listed(doc.get("controls")):
        if not isinstance(control, dict):
            continue
        control_id = _text(control.get("controlId"))
        if not control_id:
            continue

        name = _text(control.get("controlNameKo"))
        rules = tuple(
            _text(r.get("id"))
            for r in _listed(control.get("rules"))
            if isinstance(r, dict) and r.get("id")
        )

        body_parts = [
            f"{framework} {version} 인증기준 통제항목 {control_id} {name}",
            f"자동점검 범위 {_text(control.get('coverageLevel'))}",
            _text(control.get("remediationKo")),
            " ".join(_text(x) for x in _listed(control.get("manualCheckpoints"))),
            " ".join(_text(x) for x in _listed(control.get("requiredEvidence"))),
            " ".join(_text(x) for x in _listed(control.get("relatedRegulations"))),
        ]

        out.append(
            Doc(
                doc_id=f"ismsp-kb:{control_id}",
                source="ismsp-kb",
                ref_id=control_id,
                title=f"ISMS-P {control_id} {name}",
                body=" ".join(p for p in body_parts if p),
                # framework("ISMS-P")를 통제마다 넣으면 프레임워크 자체를 묻는
                # 질의가 14개 통제로 흩어진다. 정식 ID만 등록한다.
                ids=(control_id, *rules),
                meta={
                    "controlId": control_id,
                    "controlNameKo": name,
                    "coverageLevel": control.get("coverageLevel"),
                    "mappedRules": list(rules),
                    "relatedRegulations": control.get("relatedRegulations"),
                    "manualCheckpoints": control.get("manualCheckpoints"),
                    "requiredEvidence": control.get("requiredEvidence"),
                    "remediationKo": control.get("remediationKo"),
                },
            )
        )

    # 프레임워크 자체에 대한 정의형 질문("ISMS-P가 뭐야")을 받는 문서.
    if framework:
        covered = len(out)
        out.append(
            Doc(
                doc_id="ismsp-kb:framework",
                source="ismsp-kb",
                ref_id=framework,
                title=f"{framework} 인증기준 개요",
                body=(
                    f"{framework}는 정보보호 및 개인정보보호 관리체계 인증기준이다. "
                    f"버전 {version}. 전체 통제항목 {len(CONTROLS_101)}개 중 "
                    f"이 도구가 매핑한 항목은 {covered}개이며, 나머지는 자동 점검 "
                    f"대상이 아니다. {_text(doc.get('sourceNote'))}"
                ),
                ids=(framework, "ISMSP", "ISMS"),
                meta={
                    "framework": framework,
                    "version": version,
                    "kbCoverage": {"defined": covered, "total101": len(CONTROLS_101)},
                },
            )
        )

    return out


def _controls_101_docs() -> list[Doc]:
    """별표7 101개 통제명 — 매핑되지 않은 항목도 '이름은 안다'."""
    return [
        Doc(
            doc_id=f"controls-101:{control_id}",
            source="controls-101",
            ref_id=control_id,
            title=f"ISMS-P {control_id} {name}",
            body=f"ISMS-P 인증기준 별표7 통제항목 {control_id} {name}",
            ids=(control_id,),
            meta={"controlId": control_id, "controlNameKo": name},
        )
        for control_id, name in CONTROLS_101
    ]


def _rule_kb_docs() -> list[Doc]:
    """evidence/attach.py — 규칙별 표준·기법·설명·권고·수정 템플릿."""
    out: list[Doc] = []
    for rule_id, kb in RULE_KB.items():
        if not isinstance(kb, dict):
            continue
        body_parts = [
            _text(kb.get("technique")),
            _text(kb.get("explain")),
            _text(kb.get("remediation")),
            _text(kb.get("standard")),
        ]
        out.append(
            Doc(
                doc_id=f"rule-kb:{rule_id}",
                source="rule-kb",
                ref_id=rule_id,
                title=f"{rule_id} {_text(kb.get('technique'))}",
                body=" ".join(p for p in body_parts if p),
                ids=(rule_id,),
                meta={
                    "rule": rule_id,
                    "standard": kb.get("standard"),
                    "technique": kb.get("technique"),
                    "explainKo": kb.get("explain"),
                    "remediationKo": kb.get("remediation"),
                    "suggestedFix": kb.get("suggested_fix"),
                    "refs": kb.get("refs"),
                },
            )
        )
    return out


# ─────────────────────────────────────────────────────────────
# E1 — 분석 결과
# ─────────────────────────────────────────────────────────────


def build_analysis_docs(analysis: dict[str, Any]) -> list[Doc]:
    """분석 결과를 검색 문서로 변환한다.

    두 형식을 모두 받는다:
      - Python analyzer 원본 report (findings[].evidence.explain_ko)
      - NestJS listFindings()/getEvidence() 응답 (titleKo/descriptionKo)
    """
    if not isinstance(analysis, dict):
        return []

    docs: list[Doc] = []
    docs.extend(_finding_docs(_listed(analysis.get("findings")) or _listed(analysis.get("threats"))))
    docs.extend(_evidence_docs(_listed(analysis.get("evidence"))))
    docs.extend(_graph_docs(analysis.get("graph")))
    docs.extend(_unused_docs(_listed(analysis.get("unusedPermissions"))))
    docs.extend(_ismsp_result_docs(_dicted(analysis.get("ismsp"))))
    return docs


def _finding_docs(findings: list) -> list[Doc]:
    out: list[Doc] = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue

        rule = _text(
            finding.get("rule")
            or finding.get("ruleId")
            or finding.get("riskType")
            or finding.get("techniqueId")
        )
        finding_id = _text(
            finding.get("id") or finding.get("findingId") or f"finding-{index}"
        )
        title = _text(
            finding.get("titleKo")
            or finding.get("title")
            or finding.get("summary")
            or rule
            or "위협 분석 결과"
        )
        evidence = _dicted(finding.get("evidence"))
        body_parts = [
            _text(finding.get("descriptionKo") or finding.get("description")),
            _text(evidence.get("explain_ko") or evidence.get("explanationKo")),
            _text(evidence.get("remediation_ko") or evidence.get("remediationKo")),
            _text(evidence.get("technique")),
            _text(evidence.get("standard")),
            _text(finding.get("reason_potential")),
            f"주체 {_text(finding.get('principal'))}",
            f"액션 {_text(finding.get('actions'))}",
            f"리소스 {_text(finding.get('resources'))}",
            f"파일 {_text(finding.get('source_file') or finding.get('file'))}",
        ]

        out.append(
            Doc(
                doc_id=f"finding:{finding_id}",
                source="threats",
                ref_id=finding_id,
                title=title,
                body=" ".join(p for p in body_parts if p.strip()),
                ids=tuple(x for x in (finding_id, rule) if x),
                meta={
                    "findingId": finding_id,
                    "rule": rule,
                    "severity": finding.get("severity") or finding.get("riskLevel"),
                    "tier": finding.get("tier"),
                    "principal": finding.get("principal"),
                    "file": finding.get("source_file") or finding.get("file"),
                    "line": finding.get("source_line") or finding.get("lineNo"),
                    "chokepoint": finding.get("chokepoint"),
                    "actions": finding.get("actions"),
                    "resources": finding.get("resources"),
                },
            )
        )
    return out


def _evidence_docs(items: list) -> list[Doc]:
    out: list[Doc] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        ref = _text(
            item.get("id") or item.get("findingId") or f"evidence-{index}"
        )
        remediation = _dicted(item.get("remediation"))
        body_parts = [
            _text(item.get("explanationKo") or item.get("description")),
            _text(remediation.get("mitigation")),
            _text(remediation.get("suggestedFix")),
            _text(item.get("verification")),
        ]
        out.append(
            Doc(
                doc_id=f"evidence:{ref}",
                source="evidence",
                ref_id=ref,
                title=_text(item.get("titleKo") or item.get("title") or "분석 근거"),
                body=" ".join(p for p in body_parts if p.strip()),
                ids=tuple(
                    x for x in (ref, _text(item.get("techniqueId"))) if x
                ),
                meta={k: item.get(k) for k in ("findingId", "techniqueId", "tier", "sources", "citations")},
            )
        )
    return out


def _graph_docs(graph: Any) -> list[Doc]:
    if not isinstance(graph, dict):
        return []

    out: list[Doc] = []

    for index, path in enumerate(_listed(graph.get("paths"))):
        if not isinstance(path, dict):
            continue
        path_id = _text(path.get("pathId") or f"path-{index}")
        sequence = " → ".join(_text(s) for s in _listed(path.get("sequence")))
        body = " ".join(
            p
            for p in (
                f"권한 경로 {sequence}",
                f"차단 지점 chokePoint {_text(path.get('chokePoint'))}",
                f"판정 등급 tier {_text(path.get('tier'))}",
                _text(path.get("tierBasis")),
                _text(path.get("verification")),
            )
            if p.strip()
        )
        out.append(
            Doc(
                doc_id=f"graph-path:{path_id}",
                source="graph",
                ref_id=path_id,
                title="권한 상승 및 접근 경로",
                body=body,
                ids=(path_id,),
                meta={k: path.get(k) for k in
                      ("pathId", "tier", "tierBasis", "sequence", "chokePoint",
                       "chokePointLeverage", "blastRadius", "verification")},
            )
        )

    for index, edge in enumerate(_listed(graph.get("edges"))):
        if not isinstance(edge, dict):
            continue
        src = _text(edge.get("src") or edge.get("from"))
        dst = _text(edge.get("dst") or edge.get("to"))
        kind = _text(edge.get("kind") or edge.get("capability"))
        out.append(
            Doc(
                doc_id=f"graph-edge:{_text(edge.get('id') or f'edge-{index}')}",
                source="graph",
                ref_id=_text(edge.get("id") or f"edge-{index}"),
                title=kind or "권한 관계",
                body=f"{src} 에서 {dst} 로 {kind} 관계 {_text(edge.get('justification'))}",
                ids=tuple(x for x in (kind,) if x),
                meta={"src": src, "dst": dst, "kind": kind},
            )
        )

    for index, node in enumerate(_listed(graph.get("nodes"))):
        if not isinstance(node, dict):
            continue
        label = _text(node.get("label") or node.get("id"))
        kind = _text(node.get("kind"))
        node_id = _text(node.get("id") or f"node-{index}")
        out.append(
            Doc(
                doc_id=f"graph-node:{node_id}",
                source="graph",
                ref_id=node_id,
                title=label or "그래프 노드",
                body=f"{kind} 유형 노드 {label} {_text(node.get('meta'))}",
                ids=(node_id,),
                meta={"kind": kind, "label": label},
            )
        )

    return out


def _unused_docs(items: list) -> list[Doc]:
    out: list[Doc] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        ref = _text(item.get("id") or f"unused-{index}")
        principal = _text(item.get("principal") or item.get("role"))
        permission = _text(item.get("permission") or item.get("action"))
        out.append(
            Doc(
                doc_id=f"unused:{ref}",
                source="unused-permission",
                ref_id=ref,
                title=_text(item.get("titleKo") or item.get("title") or "미사용 또는 과도 권한"),
                body=(
                    f"주체 {principal} 권한 {permission} 서비스 {_text(item.get('service'))} "
                    f"상태 {_text(item.get('state'))} 등급 {_text(item.get('grade'))} "
                    f"제거 우선순위 {_text(item.get('removalPriority'))} "
                    f"미사용 최소권한 검토"
                ),
                ids=tuple(x for x in (ref, permission) if x),
                meta={k: item.get(k) for k in
                      ("principal", "permission", "service", "state", "grade",
                       "removalPriority", "lastUsed", "usageCount")},
            )
        )
    return out


def _ismsp_result_docs(ismsp: dict) -> list[Doc]:
    out: list[Doc] = []
    for control in _listed(ismsp.get("controls")):
        if not isinstance(control, dict):
            continue
        control_id = _text(control.get("controlId"))
        if not control_id:
            continue
        name = _text(control.get("controlNameKo") or control.get("titleKo"))
        out.append(
            Doc(
                doc_id=f"ismsp-result:{control_id}",
                source="ismsp-result",
                ref_id=control_id,
                title=f"ISMS-P {control_id} {name} 판정 결과",
                body=" ".join(
                    p
                    for p in (
                        f"판정 status {_text(control.get('status'))}",
                        f"자동점검 범위 {_text(control.get('coverageLevel'))}",
                        _text(control.get("explanationKo")),
                        _text(control.get("judgmentReasonKo")),
                    )
                    if p.strip()
                ),
                ids=(control_id,),
                meta={k: control.get(k) for k in
                      ("controlId", "status", "coverageLevel",
                       "relatedRiskDetected", "riskCount", "findings")},
            )
        )
    return out


# ─────────────────────────────────────────────────────────────
# 통합
# ─────────────────────────────────────────────────────────────


def build_corpus(analysis: dict[str, Any] | None = None) -> list[Doc]:
    """정적 KB + 분석 결과를 합친 전체 코퍼스.

    doc_id 중복은 뒤에 오는 것이 이긴다(분석 결과가 정적 KB를 덮지 않도록
    접두사가 다르게 설계되어 있어 실제 충돌은 발생하지 않는다).
    """
    docs = build_static_docs()
    if analysis:
        docs.extend(build_analysis_docs(analysis))

    seen: dict[str, Doc] = {}
    for doc in docs:
        seen[doc.doc_id] = doc
    return list(seen.values())


def id_lookup(docs: list[Doc]) -> dict[str, list[str]]:
    """정확 일치 조회용 역인덱스: 정규화된 ID → doc_id 목록."""
    table: dict[str, list[str]] = {}
    for doc in docs:
        for raw in doc.ids:
            key = norm_key(raw)
            if not key:
                continue
            bucket = table.setdefault(key, [])
            if doc.doc_id not in bucket:
                bucket.append(doc.doc_id)
    return table
