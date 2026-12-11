from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Bulkhead"
    app_env: str = "development"
    database_url: str = "sqlite:///./bulkhead.db"
    jwt_secret: str = "development-only-change-me"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 30
    allow_private_mcp_development: bool = False
    opa_url: str = "http://127.0.0.1:8181"
    approval_minutes: int = 15

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
