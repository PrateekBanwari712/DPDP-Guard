import os
from dotenv import load_dotenv
from dataclasses import dataclass

load_dotenv()


@dataclass(frozen=True)
class Settings:
    upstream_llm_url: str = os.getenv("UPSTREAM_LLM_URL")
    upstream_llm_api_key: str = os.getenv("UPSTREAM_LLM_API_KEY")
    redis_url: str = os.getenv("REDIS_URL")
    postgres_url: str = os.getenv("POSTGRES_URL")
    sqlite_path: str = os.getenv("DPDP_SQLITE_PATH")
    fail_closed: bool = os.getenv("DPDP_FAIL_CLOSED", "true").lower() in {"1", "true", "yes"}
    vault_ttl_seconds: int = int(os.getenv("VAULT_TTL_SECONDS", "900"))


settings = Settings()
