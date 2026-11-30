"""미사용 권한 산출(evidence 계층) — 부여 인벤토리 vs 실사용 근거(다중 소스).

판정(CONFIRMED/POTENTIAL)에는 개입하지 않는다. 부여된 권한에 '실사용' 오버레이를
붙여 미사용/과다권한을 드러내고, 정적 CONFIRMED 위험과 조인해 제거 우선순위를 낸다
(읽기전용 표시 파생 — 판정 불변). 결정론: 현재시각·random 미사용, 최근성은 입력 asOf 기준.

usage 정규화(UsageEvidence) 형식:
  { "asOf": iso, "source": CLOUDTRAIL|ACCESS_ADVISOR|ACCESS_ANALYZER,
    "signalType": FREQUENCY|RECENCY|PRESENCE, "window": {"days": int|null},
    "gradeVer": "usage-grade/1",
    "principals": { "<key>": { "services": {svc: Entry}, "actions": {svc:action: Entry} } } }
  Entry = {"state": USED|UNUSED, "count": int|null, "lastUsed": iso|null}
  하위호환: signalType 부재 시 FREQUENCY, Entry가 {count,lastUsed}면 count>0 → USED.
"""
from __future__ import annotations

from datetime import datetime

GRADE_ORDER = {"Unused": 0, "Low": 1, "Medium": 2, "High": 3}
PRIORITY_ORDER = {"CRITICAL_REMOVE": 0, "SCOPE_DOWN": 1, "REVIEW": 2, "KEEP": 3}


def _norm(x: str) -> str:
    return x.lower().replace("-", "_")


def _match_principal(principals_usage: dict, principal: str, role_name: str):
    """반환 (usage_dict, confidence: EXACT|NAME|NONE)."""
    if principal in principals_usage:
        return principals_usage[principal], "EXACT"
    cands = {_norm(principal.split(".")[-1])}
    if role_name:
        cands.add(_norm(role_name))
    for k, v in principals_usage.items():
        kn = _norm(k.split(".")[-1].split("/")[-1])
        if kn in cands or _norm(k) in cands:
            return v, "NAME"
    return {}, "NONE"


def _services_map(pu: dict) -> dict:
    """매칭된 주체 usage에서 서비스 맵 추출(신구 형식 모두)."""
    if isinstance(pu, dict) and "services" in pu and isinstance(pu["services"], dict):
        return pu["services"]
    return pu if isinstance(pu, dict) else {}


def _parse_iso(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None


def _days_since(last_used, as_of):
    a, b = _parse_iso(as_of), _parse_iso(last_used)
    if not a or not b:
        return None
    return (a - b).days


def _entry_state(entry: dict) -> str:
    st = entry.get("state")
    if st in ("USED", "UNUSED"):
        return st
    return "USED" if (entry.get("count") or 0) > 0 else "UNUSED"


def _absent_state(signal: str) -> str:
    # 부여됐으나 usage에 없음: Analyzer(PRESENCE)는 미사용만 나열 → 나머지는 사용.
    return "USED" if signal == "PRESENCE" else "UNUSED"


def _grade(state, count, last_used, as_of, signal) -> str:
    if state == "UNUSED":
        return "Unused"
    if signal == "FREQUENCY":
        c = count or 0
        return "Low" if c < 10 else "Medium" if c < 100 else "High"
    if signal == "RECENCY":
        d = _days_since(last_used, as_of)
        if d is None:
            return "High"
        return "Low" if d > 180 else "Medium" if d > 30 else "High"
    return "High"  # PRESENCE: 사용 중 → 유지


def _service_of(action: str) -> str:
    if action == "*":
        return "*"
    return action.split(":", 1)[0] if ":" in action else action


def _describe(svc, state, count, grade, signal, last_used, as_of) -> str:
    if state == "UNUSED":
        return f"{svc} 권한이 추적 기간 내 미사용 — 최소권한 원칙상 제거 권장"
    if signal == "FREQUENCY":
        return f"{svc} 호출 {count}회 · 사용도 {grade}"
    if signal == "RECENCY":
        d = _days_since(last_used, as_of)
        return f"{svc} 최근 사용 {d}일 전 · {grade}" if d is not None else f"{svc} 사용됨"
    return f"{svc} 사용 중(Access Analyzer 추적 기간 내)"


def _risk_index(findings):
    """principal -> [(service_set, wildcard, finding_summary)] — CONFIRMED만."""
    idx: dict = {}
    for f in findings or []:
        if f.get("tier") != "CONFIRMED":
            continue
        svcs, wild = set(), False
        for a in f.get("actions", []) or []:
            s = _service_of(a)
            if s == "*":
                wild = True
            else:
                svcs.add(s)
        idx.setdefault(f.get("principal", ""), []).append((svcs, wild, f))
    return idx


def _match_risk(risk_index, principal, service):
    for svcs, wild, f in risk_index.get(principal, []):
        if wild or service in svcs or service == "*":
            return {"rule": f.get("rule"), "tier": f.get("tier"), "severity": f.get("severity")}
    return None


def compute_unused(inventory: dict, usage: dict | None, findings=None) -> list[dict]:
    """부여 인벤토리 × 사용 근거 → 항목별 미사용/사용 + 등급 + 위험융합."""
    if not usage:
        return []
    principals_usage = usage.get("principals", {})
    signal = usage.get("signalType", "FREQUENCY")
    as_of = usage.get("asOf")
    source = usage.get("source", "CLOUDTRAIL")
    risk_index = _risk_index(findings)

    out: list[dict] = []
    for principal in sorted(inventory):
        inv = inventory[principal]
        pu, conf = _match_principal(principals_usage, principal, inv.get("roleName", ""))
        if conf == "NONE":
            continue  # 미매칭 주체는 판정 유보(매니페스트 unmatched)
        smap = _services_map(pu)
        role_unused = isinstance(pu, dict) and bool(pu.get("allUnused"))
        services = set(inv.get("services", []))
        if inv.get("allServices"):
            services |= set(smap.keys()) | {"*"}
        resources = inv.get("resources") or ["*"]
        resource = resources[0] if resources else "*"
        for svc in sorted(services):
            entry = smap.get(svc)
            if entry is None:
                state = _absent_state(signal)
                count = 0 if state == "UNUSED" else None
                last = None
            else:
                state = _entry_state(entry)
                count = entry.get("count")
                last = entry.get("lastUsed")
            if role_unused:
                state = "UNUSED"  # Access Analyzer UnusedIAMRole: 역할 전체 미사용
            grade = _grade(state, count, last, as_of, signal)
            risk = _match_risk(risk_index, principal, svc)
            if state == "UNUSED" and risk:
                priority = "CRITICAL_REMOVE"
            elif state == "UNUSED":
                priority = "REVIEW"
            elif risk:
                priority = "SCOPE_DOWN"  # 사용 중 + CONFIRMED 위험 → 제거 말고 범위 축소
            else:
                priority = "KEEP"
            out.append({
                "principal": principal, "service": svc, "action": None,
                "resource": resource, "state": state,
                "usageCount": count, "lastUsed": last,
                "grade": grade, "signalType": signal, "source": source,
                "matchConfidence": conf, "removalPriority": priority,
                "riskFinding": risk, "usageMatched": conf != "NONE",
                "description": _describe(svc, state, count, grade, signal, last, as_of),
            })
    out.sort(key=lambda x: (
        PRIORITY_ORDER[x["removalPriority"]], GRADE_ORDER[x["grade"]],
        x["usageCount"] if x["usageCount"] is not None else 0,
        x["principal"], x["service"],
    ))
    return out


def usage_manifest(inventory: dict, usage: dict | None) -> dict | None:
    """커버리지 투명성: 어떤 주체가 매칭/미매칭인지, 출처·기간·신호."""
    if not usage:
        return None
    principals_usage = usage.get("principals", {})
    matched, unmatched = [], []
    for principal in sorted(inventory):
        _, conf = _match_principal(
            principals_usage, principal, inventory[principal].get("roleName", "")
        )
        (matched if conf != "NONE" else unmatched).append(principal)
    return {
        "source": usage.get("source", "CLOUDTRAIL"),
        "signalType": usage.get("signalType", "FREQUENCY"),
        "asOf": usage.get("asOf"),
        "window": usage.get("window"),
        "gradeVer": usage.get("gradeVer", "usage-grade/1"),
        "matched": matched,
        "unmatched": unmatched,
    }
