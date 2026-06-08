import inspect
import secrets
from typing import Awaitable, Callable, Optional, Union

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse

from .client import OAuth2Client
from .tokens import TokenIssuer

UserResolver = Callable[[dict], Union[dict, Awaitable[dict]]]
"""Maps a provider userinfo profile to the local user claims stored in the session JWT.

The returned dict must contain a `sub` claim identifying the user. Use this hook
to look up or create a local user record from the provider's profile - mptauth
does not dictate how/where users are stored.
"""

_STATE_COOKIE = "mptauth_state"


def build_oauth_router(
    *,
    client: OAuth2Client,
    issuer: TokenIssuer,
    resolve_user: UserResolver,
    prefix: str = "/auth",
    success_redirect: Optional[str] = None,
) -> APIRouter:
    """Build login/callback routes implementing the OAuth2 authorization-code flow.

    `GET {prefix}/login` redirects the browser to the provider's authorize endpoint.
    `GET {prefix}/callback` exchanges the returned code, resolves the local user via
    `resolve_user`, and issues a session JWT via `issuer`.

    If `success_redirect` is set, the callback redirects there with `?token=...`;
    otherwise it returns `{"access_token": ..., "token_type": "bearer"}` as JSON.
    """
    router = APIRouter(prefix=prefix, tags=["auth"])

    @router.get("/login")
    def login() -> RedirectResponse:
        url, state = client.build_authorize_url()
        response = RedirectResponse(url)
        response.set_cookie(_STATE_COOKIE, state, httponly=True, max_age=600, samesite="lax")
        return response

    @router.get("/callback")
    @router.get("/callback/")
    async def callback(request: Request, code: str, state: str):
        expected_state = request.cookies.get(_STATE_COOKIE)
        if not expected_state or not secrets.compare_digest(state, expected_state):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid OAuth state")

        token = await client.fetch_token(code)
        provider_access_token = token.get("access_token")
        if not provider_access_token:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Provider did not return an access token")

        profile = await client.fetch_userinfo(provider_access_token)

        user = resolve_user(profile)
        if inspect.isawaitable(user):
            user = await user
        if "sub" not in user:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "resolve_user must return a 'sub' claim")

        session_token = issuer.create_access_token(user)

        if success_redirect:
            response = RedirectResponse(f"{success_redirect}?token={session_token}")
        else:
            response = JSONResponse({"access_token": session_token, "token_type": "bearer"})
        response.delete_cookie(_STATE_COOKIE)
        return response

    return router
