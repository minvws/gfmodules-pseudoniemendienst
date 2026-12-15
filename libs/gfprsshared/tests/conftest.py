import pytest

from gfprsshared.models.external_id import ExternalId
from gfprsshared.models.personal_id import PersonalId


@pytest.fixture(scope="session")
def valid_organization_id() -> ExternalId:
    return ExternalId("oin:00000099000000002000")


@pytest.fixture(scope="session")
def valid_organization_id_2() -> ExternalId:
    return ExternalId("oin:00000099000000003000")


@pytest.fixture(scope="session")
def valid_client_organization_id() -> ExternalId:
    return ExternalId("oin:00000099000000001000")


@pytest.fixture(scope="session")
def valid_client_common_name() -> str:
    return "client_common_name"


@pytest.fixture(scope="session")
def mock_personal_id() -> PersonalId:
    return PersonalId("NL", "bsn", "999990007")


@pytest.fixture(scope="session")
def mock_personal_id_2() -> PersonalId:
    return PersonalId("NL", "bsn", "999990019")
