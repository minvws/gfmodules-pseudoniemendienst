from typing import Any

from gfprsshared.models.external_id import ExternalId
from sqlalchemy import String
from sqlalchemy.types import TypeDecorator


class ExternalIdType(TypeDecorator[ExternalId]):
    """
    Stores an organization identifier as `<type>:<identifier>`. Only an ExternalId is bound: a bare value is given its
    type where the input is received, so nothing below that turns it into an OIN unseen.
    """

    impl = String
    cache_ok = True
    python_type = ExternalId

    def process_bind_param(self, value: Any, _dialect: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, ExternalId):
            raise TypeError(
                f"an external id column binds an ExternalId, not {type(value).__name__}"
            )
        return value.value

    def process_result_value(self, value: Any, _dialect: Any) -> ExternalId | None:
        if value is None:
            return None
        return ExternalId(value)
