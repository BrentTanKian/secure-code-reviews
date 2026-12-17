import secrets
import requests
from flask import Blueprint, request, redirect, session, abort
from oauth.client import oauth_settings

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login")
def login():
    # CSRF protection for the OAuth handshake
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    params = {
        "client_id": oauth_settings.client_id,
        "redirect_uri": oauth_settings.callback_url,
        "response_type": "code",
        "scope": "openid profile accounts.read",
        "state": state,
    }
    query = "&".join(f"{k}={v}" for k, v in params.items())
    return redirect(f"{oauth_settings.authorize_url}?{query}")


@auth_bp.route("/callback")
def callback():
    if request.args.get("state") != session.pop("oauth_state", None):
        abort(400, "state mismatch")
    code = request.args.get("code")
    token = exchange_code(code)
    session["access_token"] = token["access_token"]
    # Send the user back to where they originally wanted to go
    # Original insecure code:
    # return redirect(request.args.get("next", "/dashboard"))
    # Corrected secure code which removes the editable next parameter:
    return redirect("/dashboard")


def exchange_code(code):
    resp = requests.post(
        oauth_settings.token_url,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": oauth_settings.callback_url,
            "client_id": oauth_settings.client_id,
            "client_secret": oauth_settings.client_secret,
        },
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()