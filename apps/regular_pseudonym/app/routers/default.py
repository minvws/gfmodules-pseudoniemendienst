from fastapi import APIRouter, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from app.utils.version import load_version_json

router = APIRouter()

# https://www.patorjk.com/software/taag/#p=display&f=Doom&t=Skeleton
LOGO = r"""
____________  _____  ______                 _             ______                   _
| ___ \ ___ \/  ___| | ___ \               | |            | ___ \                 | |
| |_/ / |_/ /\ `--.  | |_/ /___  __ _ _   _| | __ _ _ __  | |_/ /__  ___ _   _  __| | ___  _ __  _   _ _ __ ___
|  __/|    /  `--. \ |    // _ \/ _` | | | | |/ _` | '__| |  __/ __|/ _ \ | | |/ _` |/ _ \| '_ \| | | | '_ ` _ \
| |   | |\ \ /\__/ / | |\ \  __/ (_| | |_| | | (_| | |    | |  \__ \  __/ |_| | (_| | (_) | | | | |_| | | | | | |
\_|   \_| \_|\____/  \_| \_\___|\__, |\__,_|_|\__,_|_|    \_|  |___/\___|\__,_|\__,_|\___/|_| |_|\__, |_| |_| |_|
                                 __/ |                                                            __/ |
                                |___/                                                            |___/
"""


@router.get(
    "/",
    summary="Regular pseudonym service banner and version information",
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
