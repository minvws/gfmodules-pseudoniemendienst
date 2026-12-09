from app.config import Config, ConfigApp, ConfigJwtSigning, ConfigUvicorn, LogLevel

JWT_ISSUER = "https://prs.test"


def get_test_config(key_file: str = "") -> Config:
    return Config(
        app=ConfigApp(loglevel=LogLevel.debug),
        uvicorn=ConfigUvicorn(
            swagger_enabled=False,
            docs_url="/docs",
            redoc_url="/redocs",
        ),
        jwt_signing=ConfigJwtSigning(
            issuer=JWT_ISSUER,
            key_files=[key_file] if key_file else [],
            active_key_file=key_file,
        ),
    )
