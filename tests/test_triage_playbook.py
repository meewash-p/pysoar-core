import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from opensoar.config import settings
from opensoar.core.decorators import ExecutionContext, set_execution_context
from opensoar.integrations.ai_triage_provider import AiTriageProvider
from opensoar.models.activity import Activity
from opensoar.models.alert import Alert
from opensoar.models.analyst import Analyst
from opensoar.models.incident import Incident
from opensoar.models.incident_alert import IncidentAlert
from opensoar.models.observable import Observable
from opensoar.triage import agent, config
from opensoar.triage.contracts import TriageInput
from opensoar.triage.playbook import run_triage
from opensoar.triage.policy import TriagePolicy


def test_untrusted_agent_path_is_rejected():
    with pytest.raises(ValidationError):
        TriageInput(incident_id=uuid.uuid4(), requester_id=uuid.uuid4(), agent_id="../private")


@pytest.fixture
async def triage_target(session, monkeypatch, tmp_path):
    profile = config.AgentProfile("soc", "Triage", "openai:original", "Review evidence", (), (), "fixture-digest")
    monkeypatch.setattr(settings, "triage_agent_dir", str(tmp_path))
    monkeypatch.setattr(settings, "openai_api_key", "test-key")
    monkeypatch.setattr(config, "load_profiles", lambda *args, **kwargs: {"soc": profile})
    incident = Incident(title="Possible authentication incident", severity="medium")
    alert = Alert(
        title="Authentication anomaly",
        source="test",
        source_ip="203.0.113.8",
        raw_payload={"secret": "never send this private payload"},
    )
    analyst = Analyst(username=f"triage-{uuid.uuid4()}", display_name="Analyst", role="analyst")
    session.add_all([incident, alert, analyst])
    await session.flush()
    session.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))
    await session.commit()

    ctx = ExecutionContext(run_id=uuid.uuid4(), session=session)
    set_execution_context(ctx)
    try:
        yield (
            incident.id,
            TriageInput(
                incident_id=incident.id, requester_id=analyst.id, agent_id="soc"
            ).model_dump(mode="json"),
        )
    finally:
        set_execution_context(None)


def assessment(*, incomplete=False):
    return SimpleNamespace(
        assessment=SimpleNamespace(
            summary="The authentication anomaly warrants investigation.",
            severity="high",
            evidence_refs=["alert-1"],
            gaps=[],
            next_steps=["Review related authentication history."],
        ),
        sources={"alert-1": "Linked alert 1"},
        incomplete=incomplete,
    )


async def incident_activities(session, incident_id):
    result = await session.scalars(select(Activity).where(Activity.incident_id == incident_id))
    return list(result)


@pytest.mark.parametrize("model", [None, "deep-model"])
async def test_triage_applies_one_audited_severity_change_and_comment(
    session, triage_target, monkeypatch, model
):
    incident_id, payload = triage_target
    expected_model = model or "original"
    if model is not None:
        payload["model"] = model
        provider = AiTriageProvider({"api_key": "test-key", "models": ["fast-model", "deep-model"]})
        monkeypatch.setattr(
            "opensoar.triage.config.load_ai_triage_provider", AsyncMock(return_value=provider),
        )

    async def investigate(profile, evidence, *, indicators, assets, provider=None, trace=None):
        assert profile.model == f"openai:{expected_model}"
        assert not session.in_transaction()
        assert "203.0.113.8" in indicators
        assert "never send this private payload" not in repr(evidence)
        return assessment()

    mock = AsyncMock(side_effect=investigate)
    monkeypatch.setattr(agent, "investigate", mock)
    result = await run_triage(payload)
    await session.commit()
    await run_triage(payload)
    await session.commit()

    assert (await session.get(Incident, incident_id)).severity == "high"
    activities = await incident_activities(session, incident_id)
    assert {activity.action for activity in activities} == {"comment", "severity_change"}
    assert len(activities) == 2
    comment = next(activity for activity in activities if activity.action == "comment")
    assert comment.metadata_json["profile_digest"] == "fixture-digest"
    assert comment.metadata_json["model"] == expected_model
    assert comment.metadata_json["requester_id"] == payload["requester_id"]
    assert "warrants investigation" in comment.detail
    assert "warrants investigation" not in repr(result)
    mock.assert_awaited_once()


@pytest.mark.parametrize("reason", ["incomplete", "stale", "incident_description"])
async def test_triage_only_comments_when_it_cannot_safely_update_severity(
    session, db_session_factory, triage_target, monkeypatch, reason
):
    incident_id, payload = triage_target

    async def investigate(*args, **kwargs):
        if reason == "stale":
            async with db_session_factory() as edit:
                incident = await edit.get(Incident, incident_id)
                incident.severity = "critical"
                await edit.commit()
        report = assessment(incomplete=reason == "incomplete")
        if reason == "incident_description":
            report.assessment.severity = "low"
            report.assessment.evidence_refs = ["incident"]
            report.sources = {"incident": "Incident details"}
        return report

    monkeypatch.setattr(agent, "investigate", investigate)
    await run_triage(payload)
    await session.commit()
    incident = await session.get(Incident, incident_id)
    assert incident.severity == ("critical" if reason == "stale" else "medium")
    [comment] = await incident_activities(session, incident_id)
    assert comment.action == "comment"
    assert "Severity unchanged" in comment.detail


async def test_model_failure_leaves_incident_untouched(session, triage_target, monkeypatch):
    incident_id, payload = triage_target
    monkeypatch.setattr(
        agent, "investigate", AsyncMock(side_effect=RuntimeError("PRIVATE_PROVIDER_PAYLOAD"))
    )
    with pytest.raises(
        RuntimeError, match="AI triage could not complete its investigation"
    ) as error:
        await run_triage(payload)
    assert "PRIVATE_PROVIDER_PAYLOAD" not in str(error.value)
    assert (await session.get(Incident, incident_id)).severity == "medium"
    assert await incident_activities(session, incident_id) == []


async def test_worker_respects_policy_for_queued_run(session, triage_target, monkeypatch):
    incident_id, payload = triage_target
    investigate = AsyncMock(return_value=assessment())
    monkeypatch.setattr(agent, "investigate", investigate)
    monkeypatch.setattr(
        "opensoar.triage.playbook.load_policy",
        AsyncMock(return_value=TriagePolicy(severity_updates=False)),
    )
    requester = await session.get(Analyst, uuid.UUID(payload["requester_id"]))
    requester.role = "viewer"
    await session.commit()

    with pytest.raises(RuntimeError, match="no longer has permission"):
        await run_triage(payload)
    investigate.assert_not_awaited()

    requester.role = "analyst"
    await session.commit()
    result = await run_triage(payload)
    await session.commit()
    assert result == {"outcome": "comment_only"}
    assert (await session.get(Incident, incident_id)).severity == "medium"


async def test_closed_case_can_review_all_linked_records_without_changing_severity(
    session, triage_target, monkeypatch,
):
    incident_id, payload = triage_target
    incident = await session.get(Incident, incident_id)
    incident.status = "closed"
    alerts = [Alert(title=f"Additional alert {n}", source="test") for n in range(21)]
    session.add_all(alerts)
    await session.flush()
    session.add_all([IncidentAlert(incident_id=incident_id, alert_id=alert.id) for alert in alerts])
    session.add(Observable(incident_id=incident_id, type="email", value="test@example.net"))
    session.add(Activity(incident_id=incident_id, action="comment", detail="Analyst note"))
    await session.commit()

    async def investigate(_profile, evidence, **kwargs):
        assert sum(ref.startswith("alert-") for ref in evidence) == 22
        assert "test@example.net" in evidence["observable-1"]
        assert "Analyst note" in evidence["timeline-1"]
        return assessment()

    monkeypatch.setattr(agent, "investigate", investigate)
    assert await run_triage(payload) == {"outcome": "comment_only"}
    await session.commit()
    assert incident.severity == "medium"
