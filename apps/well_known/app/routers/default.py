from fastapi import APIRouter, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from app.utils.version import load_version_json

router = APIRouter()

# https://www.patorjk.com/software/taag/#p=display&f=Doom&t=Skeleton
LOGO = r"""
____________  _____   _    _      _ _        _   __
| ___ \ ___ \/  ___| | |  | |    | | |      | | / /
| |_/ / |_/ /\ `--.  | |  | | ___| | |______| |/ / _ __   _____      ___ __
|  __/|    /  `--. \ | |/\| |/ _ \ | |______|    \| '_ \ / _ \ \ /\ / / '_ \
| |   | |\ \ /\__/ / \  /\  /  __/ | |      | |\  \ | | | (_) \ V  V /| | | |
\_|   \_| \_|\____/   \/  \/ \___|_|_|      \_| \_/_| |_|\___/ \_/\_/ |_| |_|
"""


@router.get(
    "/",
    summary="Well-known service banner and version information",
    tags=["Service Information"],
)
def index() -> Response:
    content = LOGO

    data = load_version_json()
    if data and "version" in data and "git_ref" in data:
        content += "\nVersion: {}\nCommit: {}".format(data["version"], data["git_ref"])
    else:
        content += "\nNo version information found"

    return PlainTextResponse(content)


@router.get(
    "/version.json",
    summary="Service version as JSON",
    description=(
        "Returns the build version information of the Pseudoniemendienst "
        "release this service is part of."
    ),
    tags=["Service Information"],
)
def version_json() -> Response:
    content = load_version_json()
    if content is None:
        return Response(status_code=404)
    return JSONResponse(content)
