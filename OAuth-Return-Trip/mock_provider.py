import secrets
from urllib.parse import urlencode

from flask import Flask, request, redirect, jsonify, abort

app = Flask(__name__)

authorization_codes = {}

CLIENT_ID = "pennyport-web"
CLIENT_SECRET = "local-test-secret"
CALLBACK_URL = "http://127.0.0.1:8000/auth/callback"


@app.route("/oauth/authorize")
def authorize():
    client_id = request.args.get("client_id")
    redirect_uri = request.args.get("redirect_uri")
    state = request.args.get("state")

    if client_id != CLIENT_ID:
        abort(400, "Invalid client ID")

    if redirect_uri != CALLBACK_URL:
        abort(400, "Invalid redirect URI")

    code = secrets.token_urlsafe(24)

    authorization_codes[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
    }

    query = urlencode({
        "code": code,
        "state": state,
    })

    return redirect(f"{redirect_uri}?{query}")


@app.route("/oauth/token", methods=["POST"])
def token():
    code = request.form.get("code")
    grant_type = request.form.get("grant_type")
    client_id = request.form.get("client_id")
    client_secret = request.form.get("client_secret")
    redirect_uri = request.form.get("redirect_uri")

    if grant_type != "authorization_code":
        abort(400, "Invalid grant type")

    if client_id != CLIENT_ID or client_secret != CLIENT_SECRET:
        abort(401, "Invalid client credentials")

    record = authorization_codes.get(code)

    if not record:
        abort(400, "Invalid authorization code")

    if redirect_uri != record["redirect_uri"]:
        abort(400, "Invalid redirect URI")

    authorization_codes.pop(code)

    return jsonify({
        "access_token": secrets.token_urlsafe(32),
        "token_type": "Bearer",
        "expires_in": 3600,
    })


@app.route("/external-demo")
def external_demo():
    return "<h1>Unintended redirect destination</h1>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8001)