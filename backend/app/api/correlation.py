from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.session import get_db

from app.schemas.correlation import (
    CorrelationAnalysisRequest,
)

from app.correlation.database_correlation import (
    correlate_security_events,
    CorrelationQueryLimitError,
)

from app.correlation.incident_recommendations import (
    generate_incident_recommendations,
)

from app.correlation.correlation_persistence import (
    persist_correlation_results,
)


MAX_PREVIEW_GROUPS = 100


router = APIRouter(
    prefix="/api/correlation",
    tags=["Security Event Correlation"],
)


@router.post("/analyze")
def analyze_correlation(
    request: CorrelationAnalysisRequest,
    db: Session = Depends(get_db),
):

    try:

        analysis = correlate_security_events(
            db,
            start_at=request.start_at,
            end_at=request.end_at,
            source=request.source,
            window_seconds=request.window_seconds,
            min_events=request.min_events,
        )

        groups = analysis["groups"]

        recommendation_result = (
            generate_incident_recommendations(
                groups
            )
        )

        recommendations = recommendation_result[
            "recommendations"
        ]

        persistence = None

        if request.persist:

            persistence = persist_correlation_results(
                db,
                analysis,
            )

        return {
            **analysis,
            "mode": (
                "persist"
                if request.persist
                else "preview"
            ),
            "groups": groups[:MAX_PREVIEW_GROUPS],
            "group_preview_truncated": (
                len(groups) > MAX_PREVIEW_GROUPS
            ),
            "incident_recommendations": {
                **recommendation_result,
                "recommendations": (
                    recommendations[:MAX_PREVIEW_GROUPS]
                ),
                "preview_truncated": (
                    len(recommendations)
                    > MAX_PREVIEW_GROUPS
                ),
            },
            "persistence": persistence,
        }

    except CorrelationQueryLimitError as exc:

        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except ValueError as exc:

        raise HTTPException(
            status_code=409,
            detail=(
                "Correlation could not be completed "
                "because stored event data is inconsistent."
            ),
        ) from exc

    except IntegrityError as exc:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail=(
                "A database conflict prevented persistence. "
                "Refresh the stored correlation history before retrying."
            ),
        ) from exc
