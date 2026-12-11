from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr

from app.config import Config, ConfigHsm, ConfigLocalKeys
from app.services.hsm_key_version_service import HsmKeyVersionService
from app.services.irreversible.keys import (
    HsmIrreversibleKeyOperations,
    LocalIrreversibleKeyOperations,
)
from app.services.key_operations import KeyOperations
from app.services.reversible.keys import (
    HsmReversibleKeyOperations,
    LocalReversibleKeyOperations,
)


def test_from_config_should_return_hsm_operations_when_url_is_set(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    config = MagicMock(spec=Config)
    config.hsm = MagicMock(spec=ConfigHsm)
    config.hsm.url = "http://example.com"
    config.hsm.module = "some_module"
    config.hsm.slot = "some_slot"
    config.hsm.timeout = 10.0
    config.hsm.cert_file = "/path/to/cert"
    config.hsm.key_file = "/path/to/key"
    config.hsm.ca_cert_file = None

    result = KeyOperations.from_config(config, hsm_key_version_service)

    assert isinstance(result, KeyOperations)
    assert isinstance(result.reversible_keys, HsmReversibleKeyOperations)
    assert isinstance(result.irreversible_keys, HsmIrreversibleKeyOperations)


def test_from_config_should_return_local_operations_when_url_is_not_set(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    config = MagicMock(spec=Config)
    config.hsm = MagicMock(spec=ConfigHsm)
    config.hsm.url = None
    config.local_keys = MagicMock(spec=ConfigLocalKeys)
    config.local_keys.enabled = True
    config.local_keys.master_key = MagicMock()
    config.local_keys.master_key.get_secret_value.return_value = "valid_base64_key"

    with (
        patch(
            "app.services.key_operations._load_master_key",
            return_value=b"valid_master_key_bytes",
        ),
    ):
        result = KeyOperations.from_config(config, hsm_key_version_service)

    assert isinstance(result, KeyOperations)
    assert isinstance(result.reversible_keys, LocalReversibleKeyOperations)
    assert isinstance(result.irreversible_keys, LocalIrreversibleKeyOperations)


def test_from_config_should_raise_value_error_when_master_key_is_empty(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    config = MagicMock(spec=Config)
    config.hsm = MagicMock(spec=ConfigHsm)
    config.hsm.url = None
    config.local_keys = MagicMock(spec=ConfigLocalKeys)
    config.local_keys.enabled = True
    config.local_keys.master_key = MagicMock()
    config.local_keys.master_key.get_secret_value.return_value = ""

    with pytest.raises(ValueError, match="local_keys.master_key is not configured"):
        KeyOperations.from_config(config, hsm_key_version_service)


def test_from_config_should_raise_value_error_when_master_key_is_too_short(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    config = MagicMock(spec=Config)
    config.hsm = MagicMock(spec=ConfigHsm)
    config.hsm.url = None
    config.local_keys = MagicMock(spec=ConfigLocalKeys)
    config.local_keys.enabled = True
    config.local_keys.master_key = MagicMock()
    # "test" in base64 (4 bytes when decoded, which is < 32 bytes)
    config.local_keys.master_key.get_secret_value.return_value = "dGVzdA=="

    with pytest.raises(ValueError, match="local_keys.master_key is too short"):
        KeyOperations.from_config(config, hsm_key_version_service)


def test_from_config_should_refuse_local_keys_when_not_enabled(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    config = MagicMock(spec=Config)
    config.hsm = MagicMock(spec=ConfigHsm)
    config.hsm.url = None
    config.local_keys = ConfigLocalKeys(
        master_key=SecretStr("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    )

    with (
        patch("app.services.key_operations._load_master_key") as load_master_key,
        pytest.raises(ValueError, match="No key backend configured"),
    ):
        KeyOperations.from_config(config, hsm_key_version_service)

    load_master_key.assert_not_called()


def test_local_keys_are_disabled_by_default() -> None:
    assert ConfigLocalKeys().enabled is False
