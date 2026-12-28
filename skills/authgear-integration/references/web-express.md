# Express

Server-side OIDC authorization code flow with a client secret, called directly with `axios`. Tokens live in an
`express-session` server session; the browser only holds the session cookie.

## Requirements

- Node.js 20 or later
- express 5, express-session 1.19, axios 1, dotenv (the starter pins express ^5.3.0, express-session ^1.19.0,
  axios ^1.22.0, dotenv ^18.0.10)
- Authgear application of type **Regular web app** (Portal card **Express.js**, **OIDC tokens**)

## Install

```sh
npm install express express-session axios dotenv
```

## Configure

`.env` (names from the starter's `.env_template`; add `SESSION_SECRET`):

```sh
AUTHGEAR_ENDPOINT=https://myapp.authgear.cloud
AUTHGEAR_CLIENT_ID=<client id>
AUTHGEAR_CLIENT_SECRET=<client secret>
AUTHGEAR_REDIRECT_URL=http://localhost:3000/auth-redirect
AUTHGEAR_POST_LOGOUT_REDIRECT_URL=http://localhost:3000
SESSION_SECRET=<random string, 32+ characters>
```

- Endpoint, client ID and client secret: the application's **Settings** tab ([setup-portal.md](setup-portal.md)),
  created in the Portal because it has a client secret. Its URIs can be changed later through
  [setup-mcp.md](setup-mcp.md).
- Register `AUTHGEAR_REDIRECT_URL` under **Authorized Redirect URIs** and `AUTHGEAR_POST_LOGOUT_REDIRECT_URL` under
  **Post Logout Redirect URIs**.
- Never commit `.env`: add it to `.gitignore`. Generate the session secret with `openssl rand -base64 32`.
- The app must listen on the port in `AUTHGEAR_REDIRECT_URL` (3000 here), or the callback after login won't reach it.

All the snippets below go in one file, e.g. `server.js`, in the order shown; [Start the server](#start-the-server)
comes last.

Setup and session middleware:

```js
const crypto = require("node:crypto");
const express = require("express");
const axios = require("axios");
const session = require("express-session");
require("dotenv").config({ quiet: true });

const {
  AUTHGEAR_ENDPOINT,
  AUTHGEAR_CLIENT_ID,
  AUTHGEAR_CLIENT_SECRET,
  AUTHGEAR_REDIRECT_URL,
  AUTHGEAR_POST_LOGOUT_REDIRECT_URL,
  SESSION_SECRET,
} = process.env;

const app = express();
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" },
  })
);
```

The default `MemoryStore` is for development only. In production use a persistent store (for example
`connect-redis`) so sessions survive restarts and work across instances.

## Log in

`/login` redirects to Authgear with a random `state`; `/auth-redirect` checks it and exchanges the code.
`offline_access` returns a refresh token.

```js
app.get("/login", (req, res) => {
  const state = crypto.randomBytes(16).toString("base64url");
  req.session.oauthState = state;

  const url = new URL("/oauth2/authorize", AUTHGEAR_ENDPOINT);
  url.searchParams.set("client_id", AUTHGEAR_CLIENT_ID);
  url.searchParams.set("redirect_uri", AUTHGEAR_REDIRECT_URL);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid offline_access");
  url.searchParams.set("state", state);
  res.redirect(url.toString());
});

async function requestToken(params) {
  const { data } = await axios.post(
    new URL("/oauth2/token", AUTHGEAR_ENDPOINT).toString(),
    new URLSearchParams({
      client_id: AUTHGEAR_CLIENT_ID,
      client_secret: AUTHGEAR_CLIENT_SECRET,
      ...params,
    })
  );
  return data;
}

function storeTokens(req, data) {
  req.session.accessToken = data.access_token;
  req.session.expiresAt = Date.now() + data.expires_in * 1000;
  if (data.refresh_token) req.session.refreshToken = data.refresh_token;
  if (data.id_token) req.session.idToken = data.id_token;
}

app.get("/auth-redirect", async (req, res) => {
  const { code, state, error } = req.query;
  const expectedState = req.session.oauthState;
  delete req.session.oauthState;
  if (error) return res.status(400).send(`Login failed: ${error}`);
  if (!code || !state || state !== expectedState) {
    return res.status(400).send("Invalid login callback");
  }

  try {
    const data = await requestToken({
      grant_type: "authorization_code",
      code,
      redirect_uri: AUTHGEAR_REDIRECT_URL,
    });
    // New session ID after login (prevents session fixation).
    req.session.regenerate((err) => {
      if (err) return res.status(500).send("Session error");
      storeTokens(req, data);
      res.redirect("/");
    });
  } catch (err) {
    console.error("Token exchange failed", err.response?.data ?? err.message);
    res.status(502).send("Login could not complete");
  }
});
```

`redirect_uri` in the token request must equal the one sent to `/oauth2/authorize`.

## Logged-in state and user info

A user is logged in when the session holds an access token. Get a valid token with `getAccessToken` (defined under
[Call your API](#call-your-api); place it before these routes) and call the UserInfo endpoint:

```js
function requireLogin(req, res, next) {
  if (!req.session.accessToken) return res.redirect("/login");
  next();
}

app.get("/", async (req, res, next) => {
  try {
    const accessToken = await getAccessToken(req);
    if (!accessToken) return res.send('<a href="/login">Log in</a>');
    const { data: user } = await axios.get(
      new URL("/oauth2/userinfo", AUTHGEAR_ENDPOINT).toString(),
      { headers: { Authorization: `Bearer ${accessToken}` } }
    );
    res.type("html").send(`
      <p>Signed in as <code>${escapeHtml(user.sub)}</code></p>
      <p><a href="${new URL("/settings", AUTHGEAR_ENDPOINT)}">Account settings</a></p>
      <p><a href="/logout">Log out</a></p>`);
  } catch (err) {
    next(err);
  }
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
```

`sub` is always present. `email`, `phone_number`, `preferred_username` appear only when the user has them. Escape
any user value you put into HTML.

## Log out

Destroy the local session, then send the browser to Authgear's end-session endpoint so the Authgear session ends too.
`id_token_hint` lets Authgear log out without a confirmation page; `post_logout_redirect_uri` must be registered.

```js
app.get("/logout", (req, res) => {
  const url = new URL("/oauth2/end_session", AUTHGEAR_ENDPOINT);
  if (req.session.idToken) url.searchParams.set("id_token_hint", req.session.idToken);
  url.searchParams.set("post_logout_redirect_uri", AUTHGEAR_POST_LOGOUT_REDIRECT_URL);
  req.session.destroy(() => res.redirect(url.toString()));
});
```

## Settings page

Link to `<AUTHGEAR_ENDPOINT>/settings` (Authgear's hosted account settings: profile, password, MFA, sessions). The
user's Authgear browser session is used; if it has ended, Authgear asks them to sign in.

```js
const settingsURL = new URL("/settings", AUTHGEAR_ENDPOINT).toString();
```

## Call your API

Use the session's access token as a Bearer token. Refresh with the refresh token shortly before it expires:

```js
async function getAccessToken(req) {
  if (!req.session.accessToken) return null;
  // Refresh 30 s early so the token does not expire in flight.
  if (Date.now() < req.session.expiresAt - 30_000) return req.session.accessToken;
  if (!req.session.refreshToken) return null;
  try {
    const data = await requestToken({
      grant_type: "refresh_token",
      refresh_token: req.session.refreshToken,
    });
    storeTokens(req, data);
    return data.access_token;
  } catch (err) {
    // The refresh token was revoked or expired: treat the user as logged out.
    if (err.response?.data?.error === "invalid_grant") {
      delete req.session.accessToken;
      delete req.session.refreshToken;
      return null;
    }
    throw err;
  }
}

app.get("/orders", requireLogin, async (req, res, next) => {
  try {
    const accessToken = await getAccessToken(req);
    if (!accessToken) return res.redirect("/login");
    const { data } = await axios.get("https://api.example.com/orders", {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    res.json(data);
  } catch (err) {
    next(err);
  }
});
```

- If the refresh fails with `invalid_grant`, `getAccessToken` clears the tokens and returns `null`, and the route
  sends the user to log in again. Other errors go to Express's error handler.
- `storeTokens` keeps a new refresh token when Authgear returns one.
- The API validates the token as in [backend-jwt.md](backend-jwt.md). It must be a JWT: keep **Issue JWT as access
  token** on for this application.

## Start the server

At the end of `server.js`:

```js
app.listen(3000, () => console.log("Listening on http://localhost:3000"));
```

Then `node server.js` and open http://localhost:3000.

## Platform setup

| Setting | Value (starter defaults) |
|---|---|
| Authorized Redirect URI | `http://localhost:3000/auth-redirect` |
| Post Logout Redirect URI | `http://localhost:3000` |

Use HTTPS URIs in production and set `NODE_ENV=production` so the session cookie is `Secure`. Behind a proxy that
terminates TLS, add `app.set("trust proxy", 1)`.

## Common errors

| Symptom | Cause |
|---|---|
| Authgear shows "redirect URI is not allowed" | `AUTHGEAR_REDIRECT_URL` is not in **Authorized Redirect URIs** exactly (scheme, port, path). |
| Token request returns `invalid_client` | Wrong client secret, or the application is not a Regular web app (no secret). |
| Token request returns `invalid_grant` | Code already used or expired, or `redirect_uri` differs from the authorize request. |
| "Invalid login callback" on every login | Session cookie lost between `/login` and `/auth-redirect` (different host, e.g. `127.0.0.1` vs `localhost`, or `secure: true` on plain HTTP). |
| Logout lands on Authgear's settings page | `post_logout_redirect_uri` is not in **Post Logout Redirect URIs**. |
| No `refresh_token` in the token response | `offline_access` missing from `scope`. |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/express
- https://github.com/authgear/authgear-example-express
