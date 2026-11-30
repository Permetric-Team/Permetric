"""결정론 판정 코어 — 데이터 모델(순수 함수형, 외부 의존 없음).

여기의 어떤 것도 네트워크·LLM·random·현재시각을 사용하지 않는다(재현성).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Tier = Literal["CONFIRMED", "POTENTIAL"]
Severity = Literal["critical", "high", "medium", "low"]


@dataclass(frozen=True)
class Statement:
    """IAM 정책 문장(정규화됨)."""
    effect: str                       # "Allow" | "Deny"
    actions: tuple[str, ...]          # NotAction이면 not_action=True
    resources: tuple[str, ...]
    principals: tuple[str, ...] = ()  # 신뢰정책/버킷정책용
    has_condition: bool = False
    not_action: bool = False
    not_principal: bool = False
    not_resource: bool = False
    sid: str = ""
    # None supports legacy untyped statements; the loader preserves Service vs
    # AWS/Federated principals so account trusts cannot authorize a service.
    service_principals: tuple[str, ...] | None = None

    @property
    def unevaluable(self) -> bool:
        """판정 불가 요소(완전성: 미결은 숨기지 않고 POTENTIAL로)."""
        return self.has_condition or self.not_action or self.not_principal or self.not_resource


@dataclass
class PolicyDoc:
    statements: list[Statement] = field(default_factory=list)
    raw_ok: bool = True               # 파싱 성공 여부
    source: str = ""


@dataclass
class IamEntity:
    """Principal(role/user) 또는 정책 리소스."""
    kind: str                         # role | user | policy | group | s3_bucket_policy | instance_profile
    name: str                         # terraform 주소(예: aws_iam_role.app)
    logical: str = ""                 # 리소스 이름 속성
    inline_policies: list[PolicyDoc] = field(default_factory=list)
    attached: list[str] = field(default_factory=list)  # 연결된 정책 주소
    assume_role: PolicyDoc | None = None               # 신뢰정책(role)
    file: str = ""
    line: int = 0                                      # 선언부 시작 라인(1-based, 0=미상)
    source_snippet: list = field(default_factory=list)  # [{line, text}] 선언부(마스킹됨)


@dataclass
class Node:
    id: str
    kind: str                         # principal | policy | statement | action | resource | service | boundary
    label: str
    meta: dict = field(default_factory=dict)


@dataclass
class Edge:
    src: str
    dst: str
    kind: str                         # HAS_POLICY | DECLARES | ALLOWS | ON | CAN_ASSUME | CAN_PASS_ROLE | ESCALATES_TO
    justification: str = ""


@dataclass
class TraceStep:
    check: str
    passed: bool
    detail: str


@dataclass
class Finding:
    id: str
    rule: str                         # 규칙 ID(예: PRIVESC-PASSROLE)
    title: str
    tier: Tier                        # CONFIRMED | POTENTIAL
    severity: Severity
    principal: str                    # 관련 주체(terraform 주소)
    resources: tuple[str, ...]
    actions: tuple[str, ...]
    decision_trace: list[TraceStep] = field(default_factory=list)
    reason_potential: str = ""        # POTENTIAL인 이유(불가 요소)
    chokepoint: bool = False
    # 소스 위치(결정론 입력 — 주체 선언부):
    source_file: str = ""
    source_line: int = 0
    source_snippet: list = field(default_factory=list)  # [{line, text}] 마스킹됨
    # 증거 계층에서 채움(판정에 개입 금지):
    evidence: dict = field(default_factory=dict)


@dataclass
class Report:
    repo: str
    graph_nodes: list[Node] = field(default_factory=list)
    graph_edges: list[Edge] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    ingestion_manifest: dict = field(default_factory=dict)
    inventory: dict = field(default_factory=dict)
