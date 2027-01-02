from sqlalchemy import (
    case,
    func,
    or_,
    select,
)

from sqlalchemy.orm import Session

from app.models.incident import Incident


SUPPORTED_STATUSES = frozenset({
    "open",
    "investigating",
    "resolved",
    "false_positive",
})


SUPPORTED_SEVERITIES = frozenset({
    "critical",
    "high",
    "medium",
    "low",
    "info",
})


SUPPORTED_SORTS = frozenset({
    "priority",
    "risk_desc",
    "severity_desc",
    "newest",
    "oldest",
})


# ==========================================
# Query validation
# ==========================================

def validate_queue_parameters(
    *,
    q,
    status,
    severity,
    min_risk_score,
    max_risk_score,
    sort,
    offset,
    limit,
):

    if q is not None:

        if not isinstance(q, str):

            raise ValueError(
                "Search query must be a string."
            )

        if len(q) > 100:

            raise ValueError(
                "Search query cannot exceed 100 characters."
            )

    if (
        status is not None
        and status not in SUPPORTED_STATUSES
    ):

        raise ValueError(
            "Unsupported incident status."
        )

    if (
        severity is not None
        and severity not in SUPPORTED_SEVERITIES
    ):

        raise ValueError(
            "Unsupported incident severity."
        )

    for score in (
        min_risk_score,
        max_risk_score,
    ):

        if score is not None:

            if (
                type(score) is not int
                or not 0 <= score <= 100
            ):

                raise ValueError(
                    "Risk score must be between 0 and 100."
                )

    if (
        min_risk_score is not None
        and max_risk_score is not None
        and min_risk_score > max_risk_score
    ):

        raise ValueError(
            "Minimum risk score cannot exceed maximum risk score."
        )

    if sort not in SUPPORTED_SORTS:

        raise ValueError(
            "Unsupported sorting mode."
        )

    if (
        type(offset) is not int
        or offset < 0
    ):

        raise ValueError(
            "Offset must be a non-negative integer."
        )

    if (
        type(limit) is not int
        or not 1 <= limit <= 100
    ):

        raise ValueError(
            "Limit must be between 1 and 100."
        )


# ==========================================
# Literal search escaping
# ==========================================

def escape_search_query(
    value: str,
) -> str:

    return (

        value

        .replace("\\", "\\\\")

        .replace("%", "\\%")

        .replace("_", "\\_")

    )


# ==========================================
# Search condition
# ==========================================

def build_search_condition(
    query: str,
):

    escaped = escape_search_query(
        query
    )

    pattern = f"%{escaped}%"

    conditions = [

        Incident.title.ilike(
            pattern,
            escape="\\",
        ),

        Incident.description.ilike(
            pattern,
            escape="\\",
        ),

        Incident.source_ip.ilike(
            pattern,
            escape="\\",
        ),

        Incident.destination_ip.ilike(
            pattern,
            escape="\\",
        ),

    ]

    # Support exact incident ID searches,
    # such as "#12" or "12".

    candidate = query.removeprefix("#")

    if (
        candidate.isascii()
        and candidate.isdigit()
        and len(candidate) <= 19
    ):

        incident_id = int(candidate)

        if (
            0 < incident_id
            <= 9223372036854775807
        ):

            conditions.append(

                Incident.id == incident_id

            )

    return or_(
        *conditions
    )


# ==========================================
# Incident sorting
# ==========================================

def get_queue_ordering(
    sort: str,
):

    severity_rank = case(

        {
            "critical": 5,

            "high": 4,

            "medium": 3,

            "low": 2,

            "info": 1,
        },

        value=Incident.severity,

        else_=0,

    )

    active_rank = case(

        (

            Incident.status.in_([
                "open",
                "investigating",
            ]),

            0,

        ),

        else_=1,

    )

    if sort == "priority":

        return (

            active_rank.asc(),

            Incident.risk_score.desc(),

            severity_rank.desc(),

            Incident.created_at.desc(),

            Incident.id.desc(),

        )

    if sort == "risk_desc":

        return (

            Incident.risk_score.desc(),

            severity_rank.desc(),

            Incident.created_at.desc(),

            Incident.id.desc(),

        )

    if sort == "severity_desc":

        return (

            severity_rank.desc(),

            Incident.risk_score.desc(),

            Incident.created_at.desc(),

            Incident.id.desc(),

        )

    if sort == "oldest":

        return (

            Incident.created_at.asc(),

            Incident.id.asc(),

        )

    return (

        Incident.created_at.desc(),

        Incident.id.desc(),

    )


# ==========================================
# Main incident queue service
# ==========================================

def build_incident_queue(
    db: Session,
    *,
    q: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    min_risk_score: int | None = None,
    max_risk_score: int | None = None,
    sort: str = "priority",
    offset: int = 0,
    limit: int = 20,
) -> dict:

    validate_queue_parameters(

        q=q,

        status=status,

        severity=severity,

        min_risk_score=min_risk_score,

        max_risk_score=max_risk_score,

        sort=sort,

        offset=offset,

        limit=limit,

    )

    normalized_query = (

        q.strip() or None

        if q is not None

        else None

    )

    conditions = []


    # Search filter

    if normalized_query is not None:

        conditions.append(

            build_search_condition(
                normalized_query
            )

        )


    # Incident status

    if status is not None:

        conditions.append(

            Incident.status == status

        )


    # Assigned severity

    if severity is not None:

        conditions.append(

            Incident.severity == severity

        )


    # Minimum stored risk

    if min_risk_score is not None:

        conditions.append(

            Incident.risk_score >= min_risk_score

        )


    # Maximum stored risk

    if max_risk_score is not None:

        conditions.append(

            Incident.risk_score <= max_risk_score

        )


    # Count all matching incidents

    total = db.scalar(

        select(func.count())

        .select_from(Incident)

        .where(*conditions)

    ) or 0


    # Configure stable ordering

    ordering = get_queue_ordering(
        sort
    )


    # Load current page

    statement = (

        select(Incident)

        .where(*conditions)

        .order_by(*ordering)

        .offset(offset)

        .limit(limit)

    )

    items = db.scalars(
        statement
    ).all()


    return {

        "total": total,

        "offset": offset,

        "limit": limit,

        "sort": sort,

        "filters": {

            "q": normalized_query,

            "status": status,

            "severity": severity,

            "min_risk_score": min_risk_score,

            "max_risk_score": max_risk_score,

        },

        "items": items,

    }