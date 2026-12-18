import configparser
import os
from enum import Enum
from typing import Any

from gfmodules.logging import ConfigLogging as GFConfigLogging
from gfmodules.logging.ini import split_comma_separated
from pydantic import BaseModel, ConfigDict, Field, field_validator

_PATH = "app.conf"
_ENVIRONMENT_CONFIG_PATH_NAME = "FASTAPI_CONFIG_PATH"
_CONFIG: "Config | None" = None


class LogLevel(str, Enum):
    debug = "debug"
    info = "info"
    warning = "warning"
    error = "error"
    critical = "critical"


class ConfigApp(BaseModel):
    loglevel: LogLevel = Field(default=LogLevel.info)


class ConfigUvicorn(BaseModel):
    swagger_enabled: bool = Field(default=False)
    document_gf_headers: bool = Field(default=False)
    docs_url: str = Field(default="/docs")
    redoc_url: str = Field(default="/redoc")
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8502, gt=0, lt=65535)
    root_path: str = Field(default="")
    use_ssl: bool = Field(default=False)
    ssl_base_dir: str | None = Field(default=None)
    ssl_cert_file: str | None = Field(default=None)
    ssl_key_file: str | None = Field(default=None)


class ConfigHsm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str | None = Field(default=None)
    module: str = Field(default="softhsm")
    slot: str = Field(default="SoftHSMLabel")
    timeout: float = Field(default=10.0, gt=0)
    cert_file: str | None = Field(default=None)
    key_file: str | None = Field(default=None)
    ca_cert_file: str | None = Field(default=None)


class ConfigJwtSigning(BaseModel):
    # The `iss` claim in signed pseudonym JWTs. Receivers map it to the PRS
    # JWKS URL in their own configuration. Required.
    issuer: str = Field(default="")
    # Signing keys: PEM files with RSA private keys and/or labels of RSA key
    # pairs in the HSM. key_files and hsm_key_labels are comma separated lists
    # in the conf file. All keys are published for verification; only the one
    # named by active_key_file or active_key_label (a single entry from its
    # list) signs. At least one key is required.
    key_files: list[str] = Field(default=[])
    active_key_file: str = Field(default="")
    hsm_key_labels: list[str] = Field(default=[])
    active_key_label: str = Field(default="")

    _split_key_files = field_validator("key_files", mode="before")(
        split_comma_separated()
    )
    _split_hsm_key_labels = field_validator("hsm_key_labels", mode="before")(
        split_comma_separated()
    )


class ConfigLogging(GFConfigLogging):
    _split_console_streams = field_validator("console_streams", mode="before")(
        split_comma_separated()
    )
    _split_syslog_streams = field_validator("syslog_streams", mode="before")(
        split_comma_separated()
    )


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app: ConfigApp = Field(default_factory=ConfigApp)
    logging: ConfigLogging = Field(default_factory=ConfigLogging)
    uvicorn: ConfigUvicorn = Field(default_factory=ConfigUvicorn)
    hsm: ConfigHsm = Field(default_factory=ConfigHsm)
    jwt_signing: ConfigJwtSigning = Field(default_factory=ConfigJwtSigning)


def read_ini_file(path: str) -> Any:
    ini_data = configparser.ConfigParser()
    ini_data.read(path)

    ret = {}
    for section in ini_data.sections():
        ret[section] = dict(ini_data[section])
        remove_empty_values(ret[section])
    return ret


def remove_empty_values(section: dict[str, Any]) -> None:
    for key in list(section.keys()):
        if section[key] == "":
            del section[key]


def set_config(config: Config) -> None:
    global _CONFIG
    _CONFIG = config


def get_config(path: str | None = None) -> Config:
    global _CONFIG

    if _CONFIG is not None:
        return _CONFIG

    if path is None:
        path = os.environ.get(_ENVIRONMENT_CONFIG_PATH_NAME) or _PATH

    ini_data = read_ini_file(path)
    _CONFIG = Config.model_validate(ini_data)
    return _CONFIG
