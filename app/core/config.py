from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://cloudguard:cloudguard@localhost:5432/cloudguard"
    REDIS_URL: str = "redis://localhost:6379"
    SECRET_KEY: str = "dev-secret-key"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ANTHROPIC_API_KEY: str = ""
    AWS_ACCESS_KEY_ID: str = ""
    AWS_SECRET_ACCESS_KEY: str = ""
    AWS_DEFAULT_REGION: str = "us-east-1"

    CRITICAL_SCORE_WEIGHT: float = 20.0
    HIGH_SCORE_WEIGHT: float = 10.0
    MEDIUM_SCORE_WEIGHT: float = 5.0

    class Config:
        env_file = ".env"


settings = Settings()
