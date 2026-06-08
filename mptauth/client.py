import secrets
from urllib.parse import urlencode

import httpx

from .config import OAuth2ProviderConfig


class OAuth2Client:
    """Minimal OAuth2 authorization-code flow client driven by `OAuth2ProviderConfig`."""

    def __init__(self, config: OAuth2ProviderConfig):
        self.config = config

    def build_authorize_url(self, state: str | None = None) -> tuple[str, str]:
        """Return `(authorize_url, state)`. Generates a random `state` if none is given."""
        state = state or secrets.token_urlsafe(24)
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "scope": " ".join(self.config.scopes),
            "state": state,
        }
        return f"{self.config.authorize_url}?{urlencode(params)}", state

    async def fetch_token(self, code: str) -> dict:
        """Exchange an authorization `code` for a token response from the provider."""
        async with httpx.AsyncClient(verify=self.config.verify_ssl) as http:
            response = await http.post(
                self.config.token_url,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.config.redirect_uri,
                    "client_id": self.config.client_id,
                    "client_secret": self.config.client_secret,
                },
                headers={"Accept": "application/json"},
            )
            if response.is_error:
                raise httpx.HTTPStatusError(
                    f"Token exchange failed ({response.status_code}): {response.text}",
                    request=response.request,
                    response=response,
                )
            return response.json()

    async def fetch_userinfo(self, access_token: str) -> dict:
        """Fetch the authenticated user's profile from the provider's userinfo endpoint."""
        async with httpx.AsyncClient(verify=self.config.verify_ssl) as http:
            response = await http.get(
                self.config.userinfo_url,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            response.raise_for_status()
            return response.json()
