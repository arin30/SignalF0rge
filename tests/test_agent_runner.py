from datetime import datetime

from signalf0rge.agent import investigate
from signalf0rge.agent_runner import run_investigation, run_llm_investigation
from signalf0rge.investigation_tools import search_events
from signalf0rge.models import Event, Finding


def _finding(entity="alice", severity="high"):
    return Finding(
        rule_id="PS-1",
        title="Suspicious PowerShell",
        description="test",
        severity=severity,
        entity=entity,
        mitre=["T1059.001"],
        first_seen="2026-10-20T10:00:00",
        last_seen="2026-10-20T10:01:00",
        evidence_count=1,
        evidence=[{"event": "test"}],
        score=80,
    )


def test_search_events_matches_requested_field():
    events = [
        Event(datetime(2026, 10, 20, 10), "auth", user="alice", host="ws-1"),
        Event(datetime(2026, 10, 20, 11), "auth", user="bob", host="ws-2"),
    ]

    result = search_events(events, user="alice")

    assert result.tool == "search_events"
    assert len(result.results) == 1
    assert result.results[0]["host"] == "ws-1"


def test_agent_runs_evidence_tools_and_escalates_high_case():
    findings = [_finding()]
    events = [Event(datetime(2026, 10, 20, 10), "endpoint", user="alice", host="ws-1")]
    case = investigate(findings)[0]

    report = run_investigation(case, events, findings)

    assert report.verdict == "escalate"
    assert report.entity == "alice"
    assert [step.tool for step in report.steps] == [
        "get_related_findings",
        "get_entity_links",
        "map_attack",
        "search_events",
    ]
    assert "Conclusions are limited" in report.evidence_summary


def test_llm_runner_stops_repeated_tool_calls(monkeypatch):
    findings = [_finding()]
    events = [Event(datetime(2026, 10, 20, 10), "endpoint", user="alice", host="ws-1")]
    case = investigate(findings)[0]

    from signalf0rge.llm_agent import LLMDecision
    monkeypatch.setattr(
        "signalf0rge.llm_agent.choose_tool",
        lambda *args, **kwargs: LLMDecision("get_related_findings", {}, "repeat"),
    )

    report = run_llm_investigation(case, events, findings, "test-key", "test-model")

    assert len(report.steps) == 2
    assert report.steps[-1].result_count == 0
    assert "repeated tool request" in report.steps[-1].reason


def test_llm_runner_rejects_excessive_step_budget():
    findings = [_finding()]
    case = investigate(findings)[0]

    try:
        run_llm_investigation(case, [], findings, "test-key", "test-model", max_steps=100)
    except ValueError as exc:
        assert "max_steps" in str(exc)
    else:
        raise AssertionError("expected max_steps validation")


def test_llm_runner_passes_only_matching_entity_history(monkeypatch):
    findings = [_finding()]
    case = investigate(findings)[0]
    captured = {}

    def fake_choose(case, previous, api_key, model, prior_cases=None, **kwargs):
        captured["prior_cases"] = prior_cases
        return None

    monkeypatch.setattr("signalf0rge.llm_agent.choose_tool", fake_choose)
    history = [
        {"entity": "bob", "verdict": "escalate"},
        {"entity": "alice", "verdict": "review"},
    ]

    report = run_llm_investigation(
        case, [], findings, "test-key", "test-model", case_history=history
    )

    assert captured["prior_cases"] == [{"entity": "alice", "verdict": "review"}]
    assert report.verdict == "escalate"
    assert report.severity == "high"
    assert "1 bounded prior case" in report.evidence_summary


def test_prior_verdict_does_not_override_current_deterministic_verdict(monkeypatch):
    findings = [_finding(severity="medium")]
    case = investigate(findings)[0]
    monkeypatch.setattr("signalf0rge.llm_agent.choose_tool", lambda *args, **kwargs: None)

    report = run_llm_investigation(
        case,
        [],
        findings,
        "test-key",
        "test-model",
        case_history=[{"entity": "alice", "verdict": "escalate", "severity": "critical"}],
    )

    assert report.verdict == "review"
    assert report.severity == "medium"


def test_llm_partial_report_preserves_evidence_after_planner_failure(monkeypatch):
    from signalf0rge.llm_agent import LLMDecision
    calls = iter([LLMDecision("get_related_findings", {}, "establish evidence"), RuntimeError("secret")])
    def choose(*args, **kwargs):
        result = next(calls)
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr("signalf0rge.llm_agent.choose_tool", choose)
    findings = [_finding()]
    report = run_llm_investigation(investigate(findings)[0], [], findings, "key", "model")
    assert report.status == "partial"
    assert report.stop_reason == "planner_error"
    assert report.steps[0].result_count == 1
    assert "secret" not in str(report.to_dict())


def test_llm_evidence_budget_bounds_next_planner_context(monkeypatch):
    from signalf0rge.llm_agent import LLMDecision
    contexts = []
    def choose(case, previous, *args, **kwargs):
        contexts.append(previous)
        return LLMDecision("search_events", {"field": "user", "value": "alice"}, "pivot") if not previous else None
    monkeypatch.setattr("signalf0rge.llm_agent.choose_tool", choose)
    findings = [_finding()]
    events = [Event(datetime(2026, 10, 20, 10), "auth", user="alice") for _ in range(20)]
    report = run_llm_investigation(investigate(findings)[0], events, findings, "key", "model", max_evidence_per_step=3)
    assert report.status == "completed"
    assert report.steps[0].result_count == 20
    assert len(report.steps[0].evidence) == 3
    assert len(contexts[1][0]["evidence"]) == 3


def test_llm_stops_equivalent_entity_tools_with_different_arguments(monkeypatch):
    from signalf0rge.llm_agent import LLMDecision
    decisions = iter([LLMDecision("map_attack", {"ignored": n}, "pivot") for n in range(5)])
    monkeypatch.setattr("signalf0rge.llm_agent.choose_tool", lambda *a, **kw: next(decisions))
    findings = [_finding()]
    report = run_llm_investigation(investigate(findings)[0], [], findings, "key", "model")
    assert report.stop_reason == "repeated_tool"
    assert len(report.steps) == 2


def test_llm_budget_exhaustion_is_explicit(monkeypatch):
    from signalf0rge.llm_agent import LLMDecision
    monkeypatch.setattr("signalf0rge.llm_agent.choose_tool", lambda *a, **kw: LLMDecision("map_attack", {}, "pivot"))
    findings = [_finding()]
    report = run_llm_investigation(investigate(findings)[0], [], findings, "key", "model", max_steps=1)
    assert report.status == "partial"
    assert report.stop_reason == "step_budget"
