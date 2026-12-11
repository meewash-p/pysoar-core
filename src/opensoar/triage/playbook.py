from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError
from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError

from opensoar.config import settings
from opensoar.core.decorators import PlaybookMeta, RegisteredPlaybook, action, get_execution_context
from opensoar.models.activity import Activity
from opensoar.models.alert import Alert
from opensoar.models.analyst import Analyst
from opensoar.models.incident import Incident
from opensoar.models.incident_alert import IncidentAlert
from opensoar.models.observable import Observable
from opensoar.triage.contracts import (
    TRIAGE_TRIGGER,
    TriageInput,
    has_triage_permissions,
    triage_plugins_supported,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from opensoar.triage.agent import AgentReport

MAX_ALERTS = 20
MAX_OBSERVABLES = 40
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
    truncated: bool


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


async def _target(session: AsyncSession, request: TriageInput, *, lock: bool = False) -> Incident:
    if not triage_plugins_supported():
        raise RuntimeError("AI triage requires a core deployment without optional plugins.")
    actor = await session.get(Analyst, request.requester_id, populate_existing=True)
    if actor is None or not actor.is_active or not has_triage_permissions(actor.role):
        raise RuntimeError("The requester no longer has permission to run AI triage.")
    incident = await session.get(
        Incident, request.incident_id, populate_existing=True, with_for_update=lock
    )
    if incident is None or incident.status == "closed" or incident.archived_at is not None:
        raise RuntimeError("AI triage requires an open, unarchived incident.")
    return incident


async def _snapshot(session: AsyncSession, incident: Incident, *, lock: bool = False) -> _Snapshot:
    alerts_query = (
        select(IncidentAlert.id, Alert)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .where(IncidentAlert.incident_id == incident.id, Alert.archived_at.is_(None))
        .order_by(Alert.created_at.desc(), IncidentAlert.id)
        .limit(MAX_ALERTS + 1)
    )
    if lock:
        alerts_query = alerts_query.with_for_update(read=True, of=(IncidentAlert, Alert))
    links = (await session.execute(alerts_query)).all()
    alerts = [alert for _, alert in links[:MAX_ALERTS]]
    observable_query = (
        select(Observable)
        .where(
            or_(
                Observable.incident_id == incident.id,
                Observable.alert_id.in_([alert.id for alert in alerts]),
            )
        )
        .order_by(Observable.created_at.desc(), Observable.id)
        .limit(MAX_OBSERVABLES + 1)
    )
    if lock:
        observable_query = observable_query.with_for_update(read=True)
    observables = (await session.scalars(observable_query)).all()
    evidence = {
        "incident": (
            f"{_text(incident.title)} | Severity: {_text(incident.severity, 20)}. "
            f"{_text(incident.description, 1200)}"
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
            f"{_text(alert.title)} | Source: {_text(alert.source, 50)}. "
            f"Severity: {_text(alert.severity, 20)}. Status: {_text(alert.status, 20)}. "
            f"Determination: {_text(alert.determination, 30)}. "
            f"IPs: {', '.join(sorted(ips)) or 'none'}. Host: {host or 'none'}."
        )
        labels[f"alert-{index}"] = f"Alert {alert.id}"
    for index, observable in enumerate(observables[:MAX_OBSERVABLES], 1):
        value = _indicator(observable.type, observable.value)
        if value:
            if observable.type == "hostname":
                assets.add(value)
            else:
                indicators.add(value)
            evidence[f"observable-{index}"] = f"{observable.type}: {value}"
            labels[f"observable-{index}"] = f"Observable {observable.id}"
    return _Snapshot(
        revision=(
            incident.updated_at,
            incident.status,
            incident.severity,
            tuple((link_id, alert.id, alert.updated_at) for link_id, alert in links),
            tuple((observable.id, observable.updated_at) for observable in observables),
        ),
        evidence=evidence,
        labels=labels,
        indicators=frozenset(indicators),
        assets=frozenset(assets),
        truncated=(
            len(links) > MAX_ALERTS
            or len(observables) > MAX_OBSERVABLES
            or len(incident.title) > 480
            or len(incident.description or "") > 1200
            or any(len(alert.title) > 480 or len(alert.source) > 50 for alert in alerts)
        ),
    )


async def _write_outcome(
    session: AsyncSession,
    request: TriageInput,
    run_id: uuid.UUID,
    comment_id: uuid.UUID,
    profile_digest: str,
    snapshot: _Snapshot,
    report: AgentReport,
) -> dict[str, str]:
    async with session.begin_nested():
        incident = await _target(session, request, lock=True)
        if await session.get(Activity, comment_id) is not None:
            return {"outcome": "already_recorded"}
        current = await _snapshot(session, incident, lock=True)
        assessment = report.assessment
        proposed = assessment.severity if assessment.severity in SEVERITIES else None
        refs = tuple(ref for ref in assessment.evidence_refs if ref in report.sources)
        stale = current.revision != snapshot.revision
        corroborated = any(
            ref != "incident" and (ref in snapshot.evidence or ref.startswith("mcp:"))
            for ref in refs
        )
        enough_evidence = corroborated and set(refs) == set(assessment.evidence_refs)
        if stale:
            outcome = "stale"
            note = "Severity unchanged because the case changed during triage. Run triage again."
        elif report.incomplete or snapshot.truncated or not enough_evidence or proposed is None:
            outcome = "incomplete"
            note = "Severity unchanged because the evidence or assessment was incomplete."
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
                    "profile_digest": profile_digest,
                    "outcome": outcome,
                },
            )
        )
        await session.flush()
    return {"outcome": outcome}


@action(name="Investigate incident", timeout=100, retries=0)
async def run_triage(input_data: object) -> dict[str, str]:
    from opensoar.triage.agent import investigate
    from opensoar.triage.config import load_profiles

    ctx = get_execution_context()
    if ctx is None or ctx.session is None or ctx.alert_id is not None:
        raise RuntimeError("AI triage requires a trusted incident playbook context.")
    try:
        request = TriageInput.model_validate(input_data)
    except ValidationError:
        raise RuntimeError("AI triage requires a trusted incident request.") from None
    if not settings.triage_agent_dir:
        raise RuntimeError("AI triage is not configured.")
    try:
        profile = load_profiles(Path(settings.triage_agent_dir))[request.agent_id]
    except (OSError, ValueError, KeyError):
        raise RuntimeError("The configured AI triage agent could not be loaded.") from None

    session = ctx.session
    run_id = uuid.UUID(str(ctx.run_id))
    comment_id = uuid.uuid5(run_id, "incident-triage-comment")
    try:
        async with session.begin_nested():
            incident = await _target(session, request)
            if await session.get(Activity, comment_id) is not None:
                return {"outcome": "already_recorded"}
            snapshot = await _snapshot(session, incident)
        # The executor already created the run. Release the read transaction before network work.
        await session.commit()
    except SQLAlchemyError:
        raise RuntimeError("AI triage could not read incident evidence.") from None
    try:
        report = await investigate(
            profile, snapshot.evidence, indicators=snapshot.indicators, assets=snapshot.assets
        )
    except Exception:  # noqa: BLE001 - Do not persist provider payloads on failed runs.
        raise RuntimeError("AI triage could not complete its investigation.") from None
    try:
        return await _write_outcome(
            session, request, run_id, comment_id, profile.digest, snapshot, report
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
