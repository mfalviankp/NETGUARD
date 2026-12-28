from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models.incident import Incident

from app.models.foundation import add_audit

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)


VALID_STATUSES = frozenset({
    "open",
    "investigating",
    "resolved",
    "false_positive",
})


CLOSED_STATUSES = frozenset({
    "resolved",
    "false_positive",
})


ALLOWED_TRANSITIONS = {
    "open": frozenset({
        "investigating",
        "resolved",
        "false_positive",
    }),

    "investigating": frozenset({
        "open",
        "resolved",
        "false_positive",
    }),

    "resolved": frozenset({
        "open",
        "investigating",
    }),

    "false_positive": frozenset({
        "open",
        "investigating",
    }),
}


class IncidentLifecycleError(Exception):

    def __init__(
        self,
        code: str,
        message: str,
    ):

        self.code = code

        super().__init__(message)


@dataclass
class LifecycleResult:

    incident: Incident

    history: IncidentStatusHistory | None

    changed: bool


def get_allowed_transitions(
    current_status: str,
) -> list[str]:

    if current_status not in VALID_STATUSES:

        raise IncidentLifecycleError(
            "invalid_status",
            "Unsupported incident status.",
        )

    return sorted(
        ALLOWED_TRANSITIONS[current_status]
    )


def normalize_reason(
    reason: str | None,
) -> str | None:

    if reason is None:

        return None

    if not isinstance(reason, str):

        raise IncidentLifecycleError(
            "invalid_reason",
            "Transition reason must be text.",
        )

    reason = reason.strip()

    if not reason:

        return None

    if len(reason) > 1000:

        raise IncidentLifecycleError(
            "invalid_reason",
            "Transition reason must not exceed 1000 characters.",
        )

    return reason


def classify_transition(
    current_status: str,
    target_status: str,
) -> str:

    if current_status in CLOSED_STATUSES:

        return "reopen"

    if target_status == "resolved":

        return "resolve"

    if target_status == "false_positive":

        return "dismiss"

    if target_status == "open":

        return "return_to_open"

    return "triage"


def transition_incident(
    db: Session,
    *,
    incident_id: int,
    target_status: str,
    reason: str | None = None,
    expected_status: str | None = None,
) -> LifecycleResult:

    if target_status not in VALID_STATUSES:

        raise IncidentLifecycleError(
            "invalid_status",
            "Unsupported target incident status.",
        )

    if (
        expected_status is not None
        and expected_status not in VALID_STATUSES
    ):

        raise IncidentLifecycleError(
            "invalid_status",
            "Unsupported expected incident status.",
        )

    reason = normalize_reason(reason)

    incident = db.get(
        Incident,
        incident_id,
    )

    if incident is None:

        raise IncidentLifecycleError(
            "not_found",
            "Incident not found.",
        )

    db.refresh(incident)

    current_status = incident.status

    if current_status not in VALID_STATUSES:

        raise IncidentLifecycleError(
            "invalid_status",
            "Stored incident status is unsupported.",
        )

    if (
        expected_status is not None
        and current_status != expected_status
    ):

        raise IncidentLifecycleError(
            "stale_status",
            "Incident status has changed. Refresh before retrying.",
        )

    if current_status == target_status:

        return LifecycleResult(
            incident=incident,
            history=None,
            changed=False,
        )

    if (
        target_status
        not in ALLOWED_TRANSITIONS[current_status]
    ):

        raise IncidentLifecycleError(
            "invalid_transition",
            f"Cannot transition from {current_status} to {target_status}.",
        )

    transition_type = classify_transition(
        current_status,
        target_status,
    )

    if (
        transition_type in {
            "resolve",
            "dismiss",
            "reopen",
        }
        and reason is None
    ):

        raise IncidentLifecycleError(
            "reason_required",
            "Closing or reopening an incident requires a reason.",
        )

    previous_updated_at = incident.updated_at

    now = datetime.now(timezone.utc)

    resolved_at = (
        now
        if target_status in CLOSED_STATUSES
        else None
    )

    statement = (
        update(Incident)
        .where(
            Incident.id == incident_id,
            Incident.status == current_status,
            Incident.updated_at == previous_updated_at,
        )
        .values(
            status=target_status,
            updated_at=now,
            resolved_at=resolved_at,
        )
        .execution_options(
            synchronize_session=False,
        )
    )

    result = db.execute(statement)

    if result.rowcount != 1:

        raise IncidentLifecycleError(
            "stale_status",
            "Incident changed during the transition.",
        )

    db.refresh(incident)

    history = IncidentStatusHistory(
        incident_id=incident_id,
        from_status=current_status,
        to_status=target_status,
        transition_type=transition_type,
        reason=reason,
        actor="local",
        created_at=now,
    )

    db.add(history)

    add_audit(
        db,
        action="incident.updated",
        resource_type="incident",
        resource_id=incident_id,
        details={
            "previous_status": current_status,
            "status": target_status,
            "transition_type": transition_type,
            "reason": reason,
        },
    )

    db.flush()

    return LifecycleResult(
        incident=incident,
        history=history,
        changed=True,
    )
