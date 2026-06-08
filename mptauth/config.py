from dataclasses import dataclass, field
from typing import Sequence


@dataclass(frozen=True)
class OAuth2ProviderConfig:
    """Endpoints and credentials for an OAuth2 authorization-code provider.

    Works with any spec-compliant provider (Google, GitHub, Keycloak, Auth0, a
    custom in-house IdP, ...): the authorize/token/userinfo endpoints are
    derived as `base_url + path`, so a host app only needs to supply the
    provider's `base_url` and override the `*_path` fields when the provider
    doesn't match the (Django OAuth Toolkit-style) defaults below.
    """

    client_id: str
    client_secret: str
    base_url: str
    redirect_uri: str
    authorize_path: str = "/o/authorize"
    token_path: str = "/o/token/"
    userinfo_path: str = "/api/v1/account/me/"
    scopes: Sequence[str] = field(default_factory=lambda: ("openid", "profile", "email"))
    verify_ssl: bool = True

    @property
    def authorize_url(self) -> str:
        return self.base_url.rstrip("/") + self.authorize_path

    @property
    def token_url(self) -> str:
        return self.base_url.rstrip("/") + self.token_path

    @property
    def userinfo_url(self) -> str:
        return self.base_url.rstrip("/") + self.userinfo_path
