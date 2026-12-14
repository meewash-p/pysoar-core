from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from pydantic import ValidationError
from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import load_only

from opensoar.core.decorators import PlaybookMeta, RegisteredPlaybook, action, get_execution_context
from opensoar.models.activity import Activity
from opensoar.models.alert import Alert
from opensoar.models.analyst import Analyst
from opensoar.models.incident import Incident
from opensoar.models.incident_alert import IncidentAlert
from opensoar.models.observable import Observable
from opensoar.triage.config import load_catalog
from opensoar.triage.contracts import (
    TRIAGE_TRIGGER,
    TriageInput,
    has_triage_permissions,
    triage_plugins_supported,
)
from opensoar.triage.policy import load_policy

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from opensoar.triage.agent import AgentReport
    from opensoar.triage.config import AgentProfile

SEVERITIES = ("low", "medium", "high", "critical")
_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)


@dataclass(frozen=True)
class _Snapshot:
    revision: tuple
    evidence: dict[str, str]
    labels: dict[str, str]
    indicators: frozenset[str]
    assets: frozenset[str]


def _text(value: str | None, limit: int = 480) -> str:
    return " ".join((value or "")[:limit].split())


def _indicator(kind: str, value: str | None) -> str | None:
    if not value or len(value) > 253:
        return None
    if kind == "ip" and "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    if kind in {"domain", "hostname"} and _HOST.fullmatch(value.lower()):
        return value.lower()
    if kind == "hash" and len(value) in {32, 40, 64} and re.fullmatch(r"[a-fA-F0-9]+", value):
        return value.lower()
    return None


async def _target(
    session: AsyncSession, request: TriageInput, *, lock: bool = False,
) -> Incident:
    if not triage_plugins_supported():
        raise RuntimeError("AI triage requires a core deployment without optional plugins.")
    actor = await session.get(Analyst, request.requester_id, populate_existing=True)
    if actor is None or not actor.is_active or not has_triage_permissions(actor.role):
        raise RuntimeError("The requester no longer has permission to run AI triage.")
    incident = await session.get(
        Incident, request.incident_id, populate_existing=True, with_for_update=lock
    )
    if incident is None or incident.archived_at is not None:
        raise RuntimeError("AI triage requires an unarchived incident.")
    return incident


async def _snapshot(session: AsyncSession, incident: Incident, *, lock: bool = False) -> _Snapshot:
    alerts_query = (
        select(IncidentAlert.id, Alert)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .options(load_only(
            Alert.id, Alert.created_at, Alert.updated_at, Alert.title, Alert.description,
            Alert.source, Alert.source_id, Alert.severity, Alert.status, Alert.determination,
            Alert.source_ip, Alert.dest_ip, Alert.hostname, Alert.rule_name, Alert.tags,
            Alert.assigned_username, Alert.duplicate_count,
        ))
        .where(IncidentAlert.incident_id == incident.id, Alert.archived_at.is_(None))
        .order_by(Alert.created_at.desc(), IncidentAlert.id)
    )
    if lock:
        alerts_query = alerts_query.with_for_update(read=True, of=(IncidentAlert, Alert))
    links = (await session.execute(alerts_query)).all()
    alerts = [alert for _, alert in links]
    linked_alert_ids = (
        select(IncidentAlert.alert_id)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .where(IncidentAlert.incident_id == incident.id, Alert.archived_at.is_(None))
    )
    observable_query = (
        select(Observable)
        .where(
            or_(
                Observable.incident_id == incident.id,
                Observable.alert_id.in_(linked_alert_ids),
            )
        )
        .order_by(Observable.created_at.desc(), Observable.id)
    )
    if lock:
        observable_query = observable_query.with_for_update(read=True)
    observables = (await session.scalars(observable_query)).all()
    timeline_query = (
        select(Activity.id, Activity.updated_at, Activity.created_at, Activity.action, Activity.detail)
        .where(Activity.incident_id == incident.id, Activity.archived_at.is_(None))
        .order_by(Activity.created_at.desc(), Activity.id)
    )
    if lock:
        timeline_query = timeline_query.with_for_update(read=True)
    timeline = (await session.execute(timeline_query)).all()
    evidence = {
        "incident": (
            f"{incident.title} | ID: {incident.id}. Opened: {incident.created_at}. "
            f"Status: {incident.status}. Severity: {incident.severity}. "
            f"Assigned to: {incident.assigned_username or 'none'}. "
            f"Tags: {', '.join(incident.tags or []) or 'none'}.\n"
            f"{incident.description or ''}"
        ),
    }
    indicators: set[str] = set()
    assets: set[str] = set()
    labels = {"incident": "Incident details"}
    for index, alert in enumerate(alerts, 1):
        ips = {ip for value in (alert.source_ip, alert.dest_ip) if (ip := _indicator("ip", value))}
        host = _indicator("hostname", alert.hostname)
        indicators.update(ips)
        assets.update(ips)
        if host:
            assets.add(host)
        evidence[f"alert-{index}"] = (
            f"{alert.title} | Source: {alert.source}. Source ID: {alert.source_id or 'none'}. "
            f"Received: {alert.created_at}. Rule: {alert.rule_name or 'none'}. "
            f"Severity: {alert.severity}. Status: {alert.status}. Determination: {alert.determination}. "
            f"Source IP: {alert.source_ip or 'none'}. Destination IP: {alert.dest_ip or 'none'}. "
            f"Host: {host or 'none'}. Assigned to: {alert.assigned_username or 'none'}. "
            f"Occurrences: {alert.duplicate_count}. Tags: {', '.join(alert.tags or []) or 'none'}.\n"
            f"{alert.description or ''}"
        )
        labels[f"alert-{index}"] = f"Alert {alert.id}"
    for index, observable in enumerate(observables, 1):
        value = _indicator(observable.type, observable.value)
        if value:
            if observable.type == "hostname":
                assets.add(value)
            else:
                indicators.add(value)
        evidence[f"observable-{index}"] = (
            f"{observable.type}: {observable.value}. Source: {observable.source or 'none'}. "
            f"Enrichment status: {observable.enrichment_status}. "
            f"Tags: {', '.join(observable.tags or []) or 'none'}."
        )
        labels[f"observable-{index}"] = f"Observable {observable.id}"
    for index, entry in enumerate(timeline, 1):
        evidence[f"timeline-{index}"] = f"{entry.created_at} | {entry.action}\n{entry.detail or ''}"
        labels[f"timeline-{index}"] = f"Timeline entry {entry.id}"
    return _Snapshot(
        revision=(
            incident.updated_at,
            incident.status,
            incident.severity,
            tuple((link_id, alert.id, alert.updated_at) for link_id, alert in links),
            tuple((observable.id, observable.updated_at) for observable in observables),
            tuple((entry.id, entry.updated_at) for entry in timeline),
        ),
        evidence=evidence,
        labels=labels,
        indicators=frozenset(indicators),
        assets=frozenset(assets),
    )


async def _write_outcome(
    session: AsyncSession,
    request: TriageInput,
    run_id: uuid.UUID,
    comment_id: uuid.UUID,
    profile: AgentProfile,
    snapshot: _Snapshot,
    report: AgentReport,
) -> dict[str, str]:
    async with session.begin_nested():
        policy = await load_policy(session)
        incident = await _target(session, request, lock=True)
        if await session.get(Activity, comment_id) is not None:
            return {"outcome": "already_recorded"}
        current = await _snapshot(session, incident, lock=True)
        assessment = report.assessment
        proposed = assessment.severity if assessment.severity in SEVERITIES else None
        refs = tuple(ref for ref in assessment.evidence_refs if ref in report.sources)
        stale = current.revision != snapshot.revision
        corroborated = any(
            ref.startswith(("alert-", "observable-", "mcp:"))
            for ref in refs
        )
        enough_evidence = corroborated and set(refs) == set(assessment.evidence_refs)
        if stale:
            outcome = "stale"
            note = "Severity unchanged because the case changed during triage. Run triage again."
        elif incident.status == "closed":
            outcome = "comment_only"
            note = "Severity unchanged because this incident is closed."
        elif report.incomplete or not enough_evidence or proposed is None:
            outcome = "incomplete"
            note = "Severity unchanged because the evidence or assessment was incomplete."
        elif not policy.severity_updates:
            outcome = "comment_only"
            note = "Severity unchanged because AI severity updates are disabled."
        elif proposed == incident.severity:
            outcome = "confirmed"
            note = f"Severity confirmed as {proposed}."
        else:
            outcome = "updated"
            old_severity = incident.severity
            incident.severity = proposed
            note = f"Severity changed from {old_severity} to {proposed}."
            session.add(
                Activity(
                    incident_id=incident.id,
                    action="severity_change",
                    detail=note,
                    metadata_json={"old": old_severity, "new": proposed, "run_id": str(run_id)},
                )
            )

        details = [f"AI triage ({request.agent_id})", _text(assessment.summary, 1800), note]
        if refs:
            details.append(
                "Evidence: "
                + "; ".join(
                    _text(snapshot.labels.get(ref, report.sources[ref]), 100) for ref in refs[:12]
                )
            )
        for label, items in (("Gaps", assessment.gaps), ("Next steps", assessment.next_steps)):
            if items:
                details.append(label + ": " + "; ".join(_text(item, 240) for item in items[:6]))
        session.add(
            Activity(
                id=comment_id,
                incident_id=incident.id,
                action="comment",
                detail="\n\n".join(details),
                analyst_username="AI triage",
                metadata_json={
                    "source": "agent_triage",
                    "run_id": str(run_id),
                    "requester_id": str(request.requester_id),
                    "agent_id": request.agent_id,
                    "profile_digest": profile.digest,
                    "model": profile.model.removeprefix("openai:"),
                    "outcome": outcome,
                },
            )
        )
        await session.flush()
    return {"outcome": outcome}


@action(name="Investigate incident", timeout=100, retries=0)
async def run_triage(input_data: object) -> dict[str, str]:
    from opensoar.triage.agent import TriageTrace, investigate

    ctx = get_execution_context()
    if ctx is None or ctx.session is None or ctx.alert_id is not None:
        raise RuntimeError("AI triage requires a trusted incident playbook context.")
    try:
        request = TriageInput.model_validate(input_data)
    except ValidationError:
        raise RuntimeError("AI triage requires a trusted incident request.") from None
    session = ctx.session
    run_id = uuid.UUID(str(ctx.run_id))
    comment_id = uuid.uuid5(run_id, "incident-triage-comment")
    try:
        async with session.begin_nested():
            incident = await _target(session, request)
            if await session.get(Activity, comment_id) is not None:
                return {"outcome": "already_recorded"}
            try:
                catalog = await load_catalog(session)
                profile = catalog.profiles[request.agent_id]
            except (OSError, ValueError, KeyError):
                raise RuntimeError("The configured AI triage agent could not be loaded.") from None
            if not catalog.provider_source:
                raise RuntimeError("AI triage is no longer configured.")
            if request.model is not None and request.model not in catalog.models:
                raise RuntimeError("The selected AI triage model is no longer configured.")
            if catalog.models:
                profile = replace(profile, model=f"openai:{request.model or catalog.models[0]}")
            snapshot = await _snapshot(session, incident)
        # The executor already created the run. Release the read transaction before network work.
        await session.commit()
    except SQLAlchemyError:
        raise RuntimeError("AI triage could not read incident evidence.") from None
    trace = TriageTrace()
    try:
        report = await investigate(
            profile, snapshot.evidence, indicators=snapshot.indicators, assets=snapshot.assets,
            provider=catalog.provider, trace=trace,
        )
    except Exception:  # noqa: BLE001 - Do not persist provider payloads on failed runs.
        raise RuntimeError("AI triage could not complete its investigation.") from None
    finally:
        if ctx.record_action:
            for step in trace.steps:
                await ctx.record_action(**step)
    try:
        return await _write_outcome(
            session, request, run_id, comment_id, profile, snapshot, report
        )
    except SQLAlchemyError:
        raise RuntimeError("AI triage could not record the incident outcome.") from None


TRIAGE_PLAYBOOK = RegisteredPlaybook(
    meta=PlaybookMeta(
        name="opensoar.triage:run_triage",
        trigger=TRIAGE_TRIGGER,
        priority="low",
        description="Investigate an incident using a configured AI agent and record its assessment.",
    ),
    func=run_triage,
    module=__name__,
)
