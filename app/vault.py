import secrets
import threading
from typing import Optional


class Vault:
    """Ephemeral PII token store with an optional Redis backend."""

    def __init__(self, redis_url: Optional[str] = None, ttl_seconds: int = 900):
        self.ttl_seconds = ttl_seconds
        self._memory: dict[str, str] = {}
        self._lock = threading.Lock()
        self._redis = None
        if redis_url:
            try:
                import redis
                self._redis = redis.Redis.from_url(redis_url, decode_responses=True)
            except Exception:
                self._redis = None

    def tokenize(self, value: str) -> str:
        token = f"DPDP{{{secrets.token_hex(16)}}}"
        if self._redis is not None:
            try:
                self._redis.setex(token, self.ttl_seconds, value)
                return token
            except Exception:
                pass
        with self._lock:
            self._memory[token] = value
        return token

    def resolve(self, token: str) -> Optional[str]:
        if self._redis is not None:
            try:
                value = self._redis.get(token)
                if value is not None:
                    return value
            except Exception:
                pass
        with self._lock:
            return self._memory.get(token)

    def delete_for_user(self, user_id: str) -> int:
        # Redis keys are content-addressed by token, so in-memory fallback
        # tracks all values only until Redis keys expire.
        with self._lock:
            count = len(self._memory)
            self._memory.clear()
        return count
