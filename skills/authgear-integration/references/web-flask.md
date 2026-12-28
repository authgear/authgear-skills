# Python Flask

Server-side OIDC authorization code flow with a client secret, using Authlib's Flask client. Tokens are kept in the
Flask session; Authlib refreshes the access token with the refresh token.

## Requirements

- Python 3.11 or later
- Flask 3.1, Authlib 1.10, python-dotenv 1.2, requests 2 (the starter pins flask==3.1.3, authlib==1.10.0,
  python-dotenv==1.2.4, requests==2.34.2)
- Authgear application of type **Regular web app** (Portal card **Python (Flask)**, **OIDC tokens**)

## Install

```sh
pip install flask==3.1.3 authlib==1.10.0 python-dotenv==1.2.4 requests==2.34.2
```

Authlib's Flask client needs `requests`; it is not installed with Authlib.

## Configure

`.env` (names from the starter's `.env.example`):

```sh
AUTHGEAR_CLIENT_ID=<client id>
AUTHGEAR_CLIENT_SECRET=<client secret>
AUTHGEAR_DOMAIN=https://myapp.authgear.cloud
APP_SECRET_KEY=<random string>
```

- `AUTHGEAR_DOMAIN` is the project endpoint including `https://`, no trailing slash.
- Endpoint, client ID and client secret: the application's **Settings** tab ([setup-portal.md](setup-portal.md)),
  created in the Portal because it has a client secret. Its URIs can be changed later through
  [setup-mcp.md](setup-mcp.md).
- Register `http://localhost:3000/callback` under **Authorized Redirect URIs** and `http://localhost:3000/` under
  **Post Logout Redirect URIs**.
- `APP_SECRET_KEY` signs the session cookie: `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

Register the client. `fetch_token` / `update_token` let Authlib read the stored token and save a refreshed one:

```python
from os import environ as env
from urllib.parse import urlencode

from authlib.integrations.base_client import OAuthError
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, redirect, render_template_string, session, url_for

load_dotenv()

app = Flask(__name__)
app.secret_key = env["APP_SECRET_KEY"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

TOKEN_KEYS = ("access_token", "refresh_token", "token_type", "expires_at")


def save_token(token, refresh_token=None, access_token=None):
    # Keep only what is needed: Flask's default session is a 4 KB cookie.
    session["token"] = {k: token[k] for k in TOKEN_KEYS if k in token}


oauth = OAuth(app)
oauth.register(
    "authgear",
    client_id=env["AUTHGEAR_CLIENT_ID"],
    client_secret=env["AUTHGEAR_CLIENT_SECRET"],
    server_metadata_url=f'{env["AUTHGEAR_DOMAIN"]}/.well-known/openid-configuration',
    client_kwargs={"scope": "openid offline_access"},
    fetch_token=lambda: session.get("token"),
    update_token=save_token,
)
```

Flask's default session is a signed, not encrypted, cookie: the browser can read the tokens in it. For production,
move the session server-side (for example Flask-Session with Redis) so tokens stay on the server.

## Log in

Authlib generates and checks `state` and `nonce`, exchanges the code, and validates the ID token against the
project's JWKS.

```python
@app.route("/login")
def login():
    return oauth.authgear.authorize_redirect(redirect_uri=url_for("callback", _external=True))


@app.route("/callback")
def callback():
    try:
        token = oauth.authgear.authorize_access_token()
    except OAuthError as e:
        # Bad state, denied consent, or failed code exchange.
        app.logger.warning("Login failed: %s", e)
        return "Login failed", 400
    session.clear()
    save_token(token)
    session["id_token"] = token.get("id_token")
    session["user"] = oauth.authgear.userinfo(token=token)
    return redirect("/")
```

`url_for(..., _external=True)` builds the redirect URI from the request host. Open the app on the same host you
registered (`localhost`, not `127.0.0.1`). Behind a TLS-terminating proxy, wrap the app with
`werkzeug.middleware.proxy_fix.ProxyFix` so it builds `https://` URLs.

## Logged-in state and user info

The user is logged in when `session["user"]` is set. It holds the UserInfo claims fetched at login:

```python
@app.route("/")
def home():
    return render_template_string(
        """{% if user %}
  <p>Signed in as <code>{{ user.sub }}</code> {{ user.email or "" }}</p>
  <p><a href="{{ settings_url }}">Account settings</a></p>
  <p><a href="/orders">Call API</a> · <a href="/logout">Log out</a></p>
{% else %}<p><a href="/login">Log in</a></p>{% endif %}""",
        user=session.get("user"),
        settings_url=env["AUTHGEAR_DOMAIN"] + "/settings",
    )
```

`sub` is always present; `email`, `phone_number` and others only when the user has them. Call
`oauth.authgear.userinfo()` again to get fresh claims (it uses the stored token).

## Log out

Clear the Flask session, then redirect to the end-session endpoint from the discovery document. `id_token_hint` lets
Authgear log out without a confirmation page; `post_logout_redirect_uri` must be registered.

```python
@app.route("/logout")
def logout():
    id_token = session.get("id_token")
    session.clear()
    params = {"post_logout_redirect_uri": url_for("home", _external=True)}
    if id_token:
        params["id_token_hint"] = id_token
    end_session = oauth.authgear.load_server_metadata()["end_session_endpoint"]
    return redirect(f"{end_session}?{urlencode(params)}")
```

## Settings page

Link to `AUTHGEAR_DOMAIN + "/settings"` (Authgear's hosted account settings: profile, password, MFA, sessions). It
uses the user's Authgear browser session; if that has ended, Authgear asks them to sign in.

## Call your API

`oauth.authgear.get/post/...` attach the stored access token as `Authorization: Bearer`. When the token expires
within 60 seconds, Authlib refreshes it with the refresh token first and calls `update_token`, which saves it.

```python
@app.route("/orders")
def orders():
    if "token" not in session:
        return redirect("/login")
    # Uses session["token"]; refreshes it first when it is about to expire.
    resp = oauth.authgear.get("https://api.example.com/orders")
    resp.raise_for_status()
    return resp.json()
```

- If the refresh fails (`invalid_grant`), the refresh token was revoked or expired: clear the session and redirect
  to `/login`.
- Without `offline_access` there is no refresh token and calls fail once the access token expires.
- The API validates the token as in [backend-jwt.md](backend-jwt.md). Keep **Issue JWT as access token** on for this
  application.

## Platform setup

| Setting | Value (starter defaults) |
|---|---|
| Authorized Redirect URI | `http://localhost:3000/callback` |
| Post Logout Redirect URI | `http://localhost:3000/` |

The starter runs on port 3000 (`app.run(host="0.0.0.0", port=env.get("PORT", 3000))`). Use HTTPS URIs and
`SESSION_COOKIE_SECURE=True` in production.

## Common errors

| Symptom | Cause |
|---|---|
| `mismatching_state: CSRF Warning! State not equal in request and response.` | Session cookie lost between `/login` and `/callback`: different host (`127.0.0.1` vs `localhost`), changed `APP_SECRET_KEY`, or a `Secure` cookie over HTTP. |
| Authgear shows "redirect URI is not allowed" | The URI from `url_for("callback", _external=True)` is not in **Authorized Redirect URIs** exactly. |
| `invalid_client` on the token request | Wrong client secret, or the application is not a Regular web app. |
| Logout lands on Authgear's settings page | `post_logout_redirect_uri` is not in **Post Logout Redirect URIs**. |
| Session silently empty after login | Session cookie over 4 KB was dropped by the browser; store less or use a server-side session. |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/python-flask-app
- https://github.com/authgear/authgear-example-python-flask
