from app.config import (
    Config,
    ConfigApp,
    ConfigAuthorizationHeaders,
    ConfigSamlService,
    ConfigUvicorn,
    LogLevel,
)


def get_test_config() -> Config:
    return Config(
        app=ConfigApp(
            loglevel=LogLevel.debug,
        ),
        uvicorn=ConfigUvicorn(
            swagger_enabled=False,
            docs_url="/docs",
            redoc_url="/redocs",
        ),
        authorization_headers=ConfigAuthorizationHeaders(
            expected_audiences=["prs.service"]
        ),
        saml_service=ConfigSamlService(url="http://example.com", timeout=1),
    )
