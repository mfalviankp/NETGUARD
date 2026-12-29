import hashlib
import json

from sqlalchemy import func, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session

from app.models.incident import Incident

from app.models.foundation import add_audit

from app.models.incident_risk_assessment import (
    IncidentRiskAssessmentSnapshot,
)

from app.incidents.risk_assessment import (
    assess_incident_risk,
    unique_events,
)


def build_evidence_snapshot(
    incident: Incident,
) -> list[dict]:

    return [
        {
            "event_id": event.id,

            "severity": event.severity,

            "source": event.source,

            "event_type": event.event_type,

            "source_ip": event.source_ip,
        }

        for event in unique_events(
            incident.events
        )
    ]


def build_assessment_fingerprint(
    assessment: dict,
    evidence: list[dict],
) -> str:

    payload = {
        "assessment": assessment,
        "evidence": evidence,
    }

    canonical_payload = json.dumps(
        payload,

        sort_keys=True,

        separators=(",", ":"),

        ensure_ascii=True,

        allow_nan=False,
    )

    return hashlib.sha256(
        canonical_payload.encode("utf-8")
    ).hexdigest()


def save_incident_risk_assessment(
    db: Session,
    incident: Incident,
) -> tuple[
    bool,
    IncidentRiskAssessmentSnapshot,
]:

    assessment = assess_incident_risk(
        incident
    )

    if assessment["assessment_status"] != "ready":

        raise ValueError(
            "Cannot save assessment without "
            "sufficient linked evidence"
        )

    evidence = build_evidence_snapshot(
        incident
    )

    fingerprint = build_assessment_fingerprint(
        assessment,
        evidence,
    )

    snapshot_model = (
        IncidentRiskAssessmentSnapshot
    )

    # SQLite atomic duplicate prevention.
    # Transaction remains controlled by the API.

    statement = (
        insert(snapshot_model)

        .values(
            incident_id=incident.id,

            fingerprint=fingerprint,

            assessment=assessment,

            evidence=evidence,
        )

        .on_conflict_do_nothing(
            index_elements=[
                snapshot_model.incident_id,
                snapshot_model.fingerprint,
            ]
        )

        .returning(
            snapshot_model.id
        )
    )

    snapshot_id = db.execute(
        statement
    ).scalar_one_or_none()

    # Existing snapshot — no duplicate audit log.

    if snapshot_id is None:

        existing = db.scalar(
            select(snapshot_model)
            .where(
                snapshot_model.incident_id
                == incident.id,

                snapshot_model.fingerprint
                == fingerprint,
            )
        )

        if existing is None:

            raise ValueError(
                "Existing risk assessment "
                "snapshot could not be retrieved"
            )

        return False, existing

    snapshot = db.get(
        snapshot_model,
        snapshot_id,
    )

    if snapshot is None:

        raise ValueError(
            "Risk assessment snapshot "
            "could not be retrieved"
        )

    # Audit record in the same transaction.

    add_audit(
        db,

        action="incident.risk_assessment.saved",

        resource_type="incident_risk_assessment",

        resource_id=snapshot.id,

        details={
            "incident_id": incident.id,

            "fingerprint": fingerprint,

            "recommended_risk_score": (
                assessment["recommended_risk_score"]
            ),

            "recommended_risk_level": (
                assessment["recommended_risk_level"]
            ),

            "assessment_scope": (
                assessment["assessment_scope"]
            ),

            "evidence_count": (
                assessment["evidence_count"]
            ),

            "automatic_response_allowed": False,
        },
    )

    db.flush()

    return True, snapshot


def get_incident_risk_history(
    db: Session,
    *,
    incident_id: int,
    offset: int = 0,
    limit: int = 50,
) -> dict:

    if type(offset) is not int or offset < 0:

        raise ValueError(
            "Offset must be non-negative"
        )

    if type(limit) is not int or not 1 <= limit <= 200:

        raise ValueError(
            "Limit must be between 1 and 200"
        )

    snapshot_model = (
        IncidentRiskAssessmentSnapshot
    )

    condition = (
        snapshot_model.incident_id
        == incident_id
    )

    total = db.scalar(
        select(func.count())
        .select_from(snapshot_model)
        .where(condition)
    ) or 0

    statement = (
        select(snapshot_model)
        .where(condition)
        .order_by(
            snapshot_model.created_at.desc(),
            snapshot_model.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    items = db.scalars(
        statement
    ).all()

    return {
        "incident_id": incident_id,

        "total": total,

        "offset": offset,

        "limit": limit,

        "items": items,
    }