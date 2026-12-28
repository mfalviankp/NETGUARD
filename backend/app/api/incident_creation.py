from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Path,
    Response,
    status,
)

from sqlalchemy import select

from sqlalchemy.exc import (
    IntegrityError,
    OperationalError,
    SQLAlchemyError,
)

from sqlalchemy.orm import Session

from app.database.session import get_db

from app.models.correlation import CorrelationRecord

from app.models.incident import Incident

from app.models.foundation import add_audit

from app.models.incident_correlation import (
    IncidentCorrelationLink,
)

from app.incidents.correlation_incident import (
    IncidentCreationError,
    create_incident_from_recommendation,
)

from app.schemas.incident import IncidentResponse

from app.schemas.incident_creation import (
    IncidentFromRecommendationRequest,
    IncidentCorrelationProvenance,
    IncidentCreationResponse,
    IncidentProvenanceResponse,
)


router = APIRouter(
    prefix="/api/incidents",
    tags=["Incident Creation"],
)


def build_response(
    *,
    incident,
    link,
    snapshot_id,
    created,
):

    return IncidentCreationResponse(
        created=created,
        requested_snapshot_id=snapshot_id,
        incident=IncidentResponse.model_validate(
            incident
        ),
        provenance=(
            IncidentCorrelationProvenance.model_validate(
                link
            )
        ),
        automatic_response_allowed=False,
    )


@router.post(
    "/from-recommendation/{snapshot_id}",
    response_model=IncidentCreationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_recommended_incident(
    data: IncidentFromRecommendationRequest,
    response: Response,
    snapshot_id: str = Path(
        pattern=r"^[a-f0-9]{64}$",
    ),
    db: Session = Depends(get_db),
):

    try:

        result = create_incident_from_recommendation(
            db,
            snapshot_id=snapshot_id,
        )

        if result.created:

            add_audit(
                db,
                action="incident.created_from_recommendation",
                resource_type="incident",
                resource_id=result.incident.id,
                details={
                    "correlation_snapshot_id": (
                        result.link.correlation_snapshot_id
                    ),
                    "correlation_fingerprint": (
                        result.link.correlation_fingerprint
                    ),
                    "recommendation_id": (
                        result.link.recommendation_id
                    ),
                    "recommendation_type": (
                        result.link.recommendation_type
                    ),
                    "assessment_scope": (
                        result.link.assessment_scope
                    ),
                    "is_test_data": (
                        result.link.is_test_data
                    ),
                    "risk_score": (
                        result.incident.risk_score
                    ),
                    "event_ids": (
                        result.incident.event_ids
                    ),
                    "explicit_confirmation": data.confirm,
                    "automatic_response_allowed": False,
                },
            )

            payload = build_response(
                incident=result.incident,
                link=result.link,
                snapshot_id=snapshot_id,
                created=True,
            )

            db.commit()

            return payload

        response.status_code = status.HTTP_200_OK

        return build_response(
            incident=result.incident,
            link=result.link,
            snapshot_id=snapshot_id,
            created=False,
        )

    except IncidentCreationError as exc:

        db.rollback()

        raise HTTPException(
            status_code=(
                404
                if exc.code == "not_found"
                else 409
            ),
            detail={
                "code": exc.code,
                "message": str(exc),
            },
        ) from exc

    except IntegrityError as exc:

        db.rollback()

        group = db.get(
            CorrelationRecord,
            snapshot_id,
        )

        if group is not None:

            link = db.scalar(
                select(IncidentCorrelationLink)
                .where(
                    IncidentCorrelationLink.correlation_fingerprint
                    == group.fingerprint
                )
            )

            if link is not None:

                incident = db.get(
                    Incident,
                    link.incident_id,
                )

                if incident is not None:

                    response.status_code = status.HTTP_200_OK

                    return build_response(
                        incident=incident,
                        link=link,
                        snapshot_id=snapshot_id,
                        created=False,
                    )

        raise HTTPException(
            status_code=409,
            detail="Incident creation conflicted with stored data.",
        ) from exc

    except OperationalError as exc:

        db.rollback()

        raise HTTPException(
            status_code=503,
            detail="Incident database is temporarily unavailable.",
        ) from exc

    except SQLAlchemyError as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Incident creation transaction failed.",
        ) from exc


@router.get(
    "/{incident_id}/provenance",
    response_model=IncidentProvenanceResponse,
)
def get_incident_provenance(
    incident_id: int = Path(gt=0),
    db: Session = Depends(get_db),
):

    incident = db.get(
        Incident,
        incident_id,
    )

    if incident is None:

        raise HTTPException(
            status_code=404,
            detail="Incident not found.",
        )

    link = db.get(
        IncidentCorrelationLink,
        incident_id,
    )

    if link is None:

        return IncidentProvenanceResponse(
            incident_id=incident_id,
            origin="manual",
            provenance=None,
        )

    return IncidentProvenanceResponse(
        incident_id=incident_id,
        origin="correlation_recommendation",
        provenance=(
            IncidentCorrelationProvenance.model_validate(
                link
            )
        ),
    )
