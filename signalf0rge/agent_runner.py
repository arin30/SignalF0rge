"""Auditable deterministic and LLM-planned investigation runners."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from typing import Any

from .agent import Investigation
from .models import Event, Finding
from .investigation_tools import get_entity_links, get_related_findings, map_attack, search_events


@dataclass
class AgentStep:
    tool: str
    reason: str
    result_count: int
    evidence: list[dict[str, Any]]


@dataclass
class AgentReport:
    entity: str
    verdict: str
    severity: str
    confidence: str
    steps: list[AgentStep]
    evidence_summary: str
    recommended_actions: list[str]
    status: str = "completed"
    stop_reason: str = "plan_complete"
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_llm_investigation(
    case: Investigation,
    events: list[Event],
    findings: list[Finding],
    api_key: str,
    model: str,
    max_steps: int = 5,
    case_history: list[dict[str, Any]] | None = None,
    max_evidence_per_step: int = 50,
) -> AgentReport:
    """Let an LLM choose read-only evidence pivots within strict guardrails."""
    from .llm_agent import choose_tool, execute_decision
    from .case_memory import prior_cases

    if type(max_steps) is not int or max_steps < 1 or max_steps > 10:
        raise ValueError("max_steps must be between 1 and 10")

    if type(max_evidence_per_step) is not int or not 1 <= max_evidence_per_step <= 500:
        raise ValueError("max_evidence_per_step must be between 1 and 500")
    status, stop_reason = "partial", "step_budget"
    errors = []
    steps: list[AgentStep] = []
    memory = prior_cases(case_history or [], case.entity, limit=5)
    seen_calls: set[str] = set()
    for _ in range(max_steps):
        previous = [asdict(step) for step in steps]
        try:
            decision = choose_tool(case, previous, api_key, model, prior_cases=memory)
        except RuntimeError:
            status, stop_reason = "partial", "planner_error"
            errors.append("Planner failed; completed evidence pivots are preserved.")
            break
        if decision is None:
            status, stop_reason = "completed", "planner_done"
            break
        arguments = decision.arguments if decision.tool == "search_events" else {"entity": case.entity}
        call_key = f"{decision.tool}:{json.dumps(arguments, sort_keys=True, default=str).lower()}"
        if call_key in seen_calls:
            stop_reason = "repeated_tool"
            steps.append(AgentStep(
                tool=decision.tool,
                reason="Stopped repeated tool request to avoid an investigation loop.",
                result_count=0,
                evidence=[],
            ))
            break
        seen_calls.add(call_key)
        try:
            result = execute_decision(decision, events, findings, case.entity)
        except RuntimeError:
            stop_reason = "tool_error"
            errors.append("Tool request rejected; completed evidence pivots are preserved.")
            break
        steps.append(
            AgentStep(
                tool=result.tool,
                reason=decision.reason,
                result_count=len(result.results),
                evidence=result.results[:max_evidence_per_step],
            )
        )

    evidence_items = sum(step.result_count for step in steps)
    verdict = "escalate" if case.severity in {"critical", "high"} else "review"
    return AgentReport(
        entity=case.entity,
        verdict=verdict,
        severity=case.severity,
        confidence=case.confidence,
        steps=steps,
        evidence_summary=(
            f"LLM investigation status: {status} ({stop_reason}). Planner recorded {len(steps)} step(s) returning "
            f"{evidence_items} matching evidence item(s); at most {max_evidence_per_step} rows per step are retained. "
            f"{len(memory)} bounded prior case(s) were available as context. The model cannot execute tools "
            "outside the read-only allowlist."
        ),
        recommended_actions=case.recommended_actions,
        status=status, stop_reason=stop_reason, errors=errors,
    )


def run_investigation(
    case: Investigation,
    events: list[Event],
    findings: list[Finding],
) -> AgentReport:
    """Run an auditable investigation plan using read-only evidence tools."""
    steps: list[AgentStep] = []

    related = get_related_findings(findings, case.entity)
    steps.append(AgentStep(
        tool=related.tool,
        reason="Establish which deterministic detections belong to this entity.",
        result_count=len(related.results),
        evidence=related.results,
    ))

    links = get_entity_links(events, case.entity)
    if links.results:
        steps.append(AgentStep(
            tool=links.tool,
            reason="Discover users, hosts, and IP addresses directly connected in telemetry.",
            result_count=len(links.results),
            evidence=links.results,
        ))

    attack = map_attack(findings, case.entity)
    steps.append(AgentStep(
        tool=attack.tool,
        reason="Identify ATT&CK techniques already supported by detection evidence.",
        result_count=len(attack.results),
        evidence=attack.results,
    ))

    for field in ("user", "host"):
        event_result = search_events(events, **{field: case.entity})
        if event_result.results:
            steps.append(AgentStep(
                tool=event_result.tool,
                reason=f"Pivot through telemetry where {field} matches the case entity.",
                result_count=len(event_result.results),
                evidence=event_result.results,
            ))

    evidence_items = sum(step.result_count for step in steps)
    verdict = "escalate" if case.severity in {"critical", "high"} else "review"
    return AgentReport(
        entity=case.entity,
        verdict=verdict,
        severity=case.severity,
        confidence=case.confidence,
        steps=steps,
        evidence_summary=(
            f"Investigation used {len(steps)} tool call(s) and returned "
            f"{evidence_items} evidence item(s). Conclusions are limited to "
            "SignalF0rge detections and matching local telemetry."
        ),
        recommended_actions=case.recommended_actions,
    )
