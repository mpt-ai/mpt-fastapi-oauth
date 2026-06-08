from datetime import datetime, timedelta, timezone
from typing import Optional

from jose import jwt


class TokenIssuer:
    """Issues and verifies the host application's own signed session JWTs.

    Kept separate from the OAuth2 provider's tokens: once a user is
    authenticated via the provider, the app should rely on its own short-lived
    session token rather than calling the provider on every request.
    """

    def __init__(self, secret_key: str, algorithm: str = "HS256", expire_minutes: int = 60 * 24):
        self.secret_key = secret_key
        self.algorithm = algorithm
        self.expire_minutes = expire_minutes

    def create_access_token(self, data: dict, expires_delta: Optional[timedelta] = None) -> str:
        payload = data.copy()
        payload["exp"] = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=self.expire_minutes))
        return jwt.encode(payload, self.secret_key, algorithm=self.algorithm)

    def decode_access_token(self, token: str) -> dict:
        return jwt.decode(token, self.secret_key, algorithms=[self.algorithm])
