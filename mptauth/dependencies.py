from typing import Callable, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError

from .tokens import TokenIssuer


def build_current_user_dependency(issuer: TokenIssuer) -> Callable[..., dict]:
    """Build a `Depends()`-able that decodes the bearer session token issued by `issuer`.

    Returns the decoded JWT payload (whatever claims `resolve_user` placed on it
    at login time, e.g. `sub`, `email`, `name`).
    """
    bearer_scheme = HTTPBearer(auto_error=False)

    def get_current_user(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    ) -> dict:
        unauthorized = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
        if credentials is None:
            raise unauthorized
        try:
            return issuer.decode_access_token(credentials.credentials)
        except JWTError:
            raise unauthorized

    return get_current_user
