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


class ConfigSamlService(BaseModel):
    # Base URL of the internal PRS-SAML service (the SAML-ontvanger). Required.
    url: str | None = Field(default=None)
    timeout: float = Field(default=5.0, gt=0)
    # mTLS towards the PRS-SAML service.
    # Leave unset for plain HTTP in local development.
    cert_file: str | None = Field(default=None)
    key_file: str | None = Field(default=None)
    ca_cert_file: str | None = Field(default=None)


class ConfigAuthorizationHeaders(BaseModel):
    expected_audiences: list[str]

    @field_validator("expected_audiences", mode="before")
    @classmethod
    def validate_aud(cls, data: Any) -> list[str]:
        if isinstance(data, str):
            return data.split()

        if isinstance(data, list):
            return data

        raise ValueError("Invalid input on `expected_audience`, please check config")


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
    authorization_headers: ConfigAuthorizationHeaders
    saml_service: ConfigSamlService = Field(default_factory=ConfigSamlService)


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
