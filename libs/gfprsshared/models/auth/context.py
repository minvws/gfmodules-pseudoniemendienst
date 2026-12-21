from dataclasses import dataclass

from gfprsshared.models.auth.data import AuthorizationScope
from gfprsshared.models.external_id import ExternalId


@dataclass(frozen=True)
class AuthenticationClaims:
    organization_id: ExternalId
    client_organization_id: ExternalId
    client_common_name: str


@dataclass(frozen=True)
class AuthContext:
    """
    Authentication context extracted from the bearer token. This can be used in the route handlers
    """

    # List of claims from the token
    claims: AuthenticationClaims
    # audience intended for
    audience: str
    # authorization scopes granted by the token
    scope: list[AuthorizationScope]
