import os
from dataclasses import dataclass


@dataclass(frozen=True)
class OAuthSettings:
    client_id: str
    client_secret: str
    authorize_url: str
    token_url: str
    userinfo_url: str
    callback_url: str
    session_secret: str


# Credentials provisioned in the bank identity provider dashboard
oauth_settings = OAuthSettings(
    client_id="pennyport-web",
    client_secret="local-test-secret",
    authorize_url="http://127.0.0.1:8001/oauth/authorize",
    token_url="http://127.0.0.1:8001/oauth/token",
    userinfo_url="http://127.0.0.1:8001/userinfo",
    callback_url="http://127.0.0.1:8000/auth/callback",
    session_secret=os.environ.get(
        "SESSION_SECRET", "dev-only-secret"
    ),
)