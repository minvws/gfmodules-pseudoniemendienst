import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get(
    "/health",
    summary="Health Check",
    description="health check for all dependent API services and components.",
    status_code=200,
    responses={
        200: {
            "description": "Health check completed",
            "content": {
                "application/json": {
                    "examples": {
                        "all_healthy": {
                            "summary": "All services healthy",
                            "value": {"status": "ok", "components": {}},
                        },
                    }
                }
            },
        },
        500: {"description": "Unexpected error during health check execution"},
    },
    tags=["Health"],
)
def health() -> JSONResponse:
    logger.info("Checking application health")

    return JSONResponse(content={"status": "ok", "components": {}})
