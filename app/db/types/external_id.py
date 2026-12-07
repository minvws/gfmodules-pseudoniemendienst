from typing import Any

from sqlalchemy import String
from sqlalchemy.types import TypeDecorator

from app.models.external_id import ExternalId


class ExternalIdType(TypeDecorator[ExternalId]):
    """
    Stores an organization identifier as `<type>:<identifier>`. An Oin or a value bound without a type is an OIN,
    like the identifiers that were stored before (gfmodules-coordination-private#1218).
    """

    impl = String
    cache_ok = True
    python_type = ExternalId

    def process_bind_param(self, value: Any, _dialect: Any) -> str | None:
        if value is None:
            return None
        return ExternalId.with_oin_fallback(value).value

    def process_result_value(self, value: Any, _dialect: Any) -> ExternalId | None:
        if value is None:
            return None
        return ExternalId(value)
