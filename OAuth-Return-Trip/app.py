from flask import Flask, redirect, url_for, session
from auth.routes import auth_bp
from oauth.client import oauth_settings

app = Flask(__name__)
app.config["SECRET_KEY"] = oauth_settings.session_secret
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.register_blueprint(auth_bp, url_prefix="/auth")


@app.route("/")
def index():
    # Anonymous landing page; real dashboard lives behind login
    return redirect(url_for("auth.login"))

@app.route("/dashboard")
def dashboard():
    if "access_token" not in session:
        return redirect(url_for("auth.login"))

    return "<h1>Welcome to PennyPort Dashboard</h1>"


if __name__ == "__main__":
    app.run(port=8000)