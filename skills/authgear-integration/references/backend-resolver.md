# Backend behind a reverse proxy: Authgear resolver (forward auth)

A reverse proxy (nginx `auth_request`, Traefik `ForwardAuth`, API gateways) sends each request's headers to the
Authgear resolver endpoint, which checks the session cookie or the access token and answers with `x-authgear-*`
headers. The proxy forwards those headers to your app, which trusts them. Use this for cookie sessions (they can't be
validated as JWTs), or when you need near-real-time session state (a disabled user or a logout takes effect on the
next request, instead of when a JWT expires).

## Requirements

- nginx built with `ngx_http_auth_request_module` (the official `nginx` Docker image has it; tested on 1.30):
  `nginx -V 2>&1 | grep -- --with-http_auth_request_module`.
- Your app reachable only through the proxy. If clients can reach it directly they can send forged `x-authgear-*`
  headers.
- Cookie sessions: Authgear on a custom domain under your site's root domain (e.g. `auth.example.com` for
  `www.example.com`), so the browser sends the Authgear `session` cookie to your app. The frontend uses
  `@authgear/web` with `sessionType: "cookie"`, or the app is a regular web app created with
  **Cookie session via reverse proxy**.

## Prerequisites in the Portal

- Regular web app with cookie sessions: create the application with **Cookie session via reverse proxy** under
  **How does your backend authenticate users with Authgear?** ([setup-portal.md](setup-portal.md)).
- Custom domain for Authgear: **Branding** → **Custom Domains** (needed for cookie sessions).
- Access tokens also work: the resolver accepts the access token of any first-party application (SPA, mobile,
  regular web app), opaque or JWT. Tokens of third-party applications are rejected.

## Resolver endpoint

`GET <endpoint>/_resolver/resolve` (e.g. `https://myapp.authgear.cloud/_resolver/resolve`; self-hosted Authgear serves
it on the resolver listener, default port 3001, at `/resolve` and `/_resolver/resolve`). It accepts only `GET` and `HEAD` (`POST` → 405), reads
`Cookie` and `Authorization`, and always answers `200` with an empty body:

| Request has | Response headers |
|---|---|
| No session cookie and no `Authorization` | No `x-authgear-*` headers |
| An invalid or expired session/token | `x-authgear-session-valid: false` (may be absent for a malformed token) |
| A valid session/token | `x-authgear-session-valid: true` and the headers below |

| Header | Value |
|---|---|
| `x-authgear-user-id` | User ID |
| `x-authgear-user-anonymous` | `true` / `false` |
| `x-authgear-user-verified` | `true` / `false` |
| `x-authgear-user-can-reauthenticate` | `true` / `false` |
| `x-authgear-user-roles` | Comma-separated role keys, e.g. `admin,editor`; absent when the user has no roles |
| `x-authgear-session-amr` | Space-separated authentication methods, e.g. `pwd otp` |
| `x-authgear-session-authenticated-at` | Unix seconds of the last authentication |

Because the answer is always 200, the proxy lets every request through. **Your app must reject requests where
`x-authgear-session-valid` is not exactly `true`.**

## Configure nginx

```nginx
server {
  listen 80;
  # Re-resolve the Authgear host per its DNS TTL (needed when proxy_pass uses a variable).
  resolver 8.8.8.8 valid=300s;

  location /api/ {
    auth_request /_authgear_resolve;

    # Copy the resolver's response headers into variables...
    auth_request_set $ag_session_valid       $upstream_http_x_authgear_session_valid;
    auth_request_set $ag_user_id             $upstream_http_x_authgear_user_id;
    auth_request_set $ag_user_anonymous      $upstream_http_x_authgear_user_anonymous;
    auth_request_set $ag_user_verified       $upstream_http_x_authgear_user_verified;
    auth_request_set $ag_user_roles          $upstream_http_x_authgear_user_roles;
    auth_request_set $ag_user_can_reauth     $upstream_http_x_authgear_user_can_reauthenticate;
    auth_request_set $ag_session_amr         $upstream_http_x_authgear_session_amr;
    auth_request_set $ag_session_auth_at     $upstream_http_x_authgear_session_authenticated_at;

    # ...and overwrite any client-sent copies before proxying to your app.
    # An empty value removes the header, so a client cannot forge one.
    proxy_set_header x-authgear-session-valid            $ag_session_valid;
    proxy_set_header x-authgear-user-id                  $ag_user_id;
    proxy_set_header x-authgear-user-anonymous           $ag_user_anonymous;
    proxy_set_header x-authgear-user-verified            $ag_user_verified;
    proxy_set_header x-authgear-user-roles               $ag_user_roles;
    proxy_set_header x-authgear-user-can-reauthenticate  $ag_user_can_reauth;
    proxy_set_header x-authgear-session-amr              $ag_session_amr;
    proxy_set_header x-authgear-session-authenticated-at $ag_session_auth_at;

    proxy_set_header Host $host;
    proxy_pass http://127.0.0.1:3000;   # your app
  }

  location = /_authgear_resolve {
    internal;
    set $authgear_resolver https://myapp.authgear.cloud/_resolver/resolve;
    proxy_pass $authgear_resolver;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host myapp.authgear.cloud;  # your Authgear endpoint's host
    proxy_ssl_server_name on;                    # send SNI for https endpoints
  }
}
```

Set **every** `x-authgear-*` header your app reads with `proxy_set_header`. A header you don't set passes through
from the client unchanged: if the app reads `x-authgear-user-roles` and nginx doesn't set it, any client can send
`x-authgear-user-roles: admin`.

nginx's auth subrequest is a `GET` even when the client sends `POST`/`PUT`/`DELETE`, so non-GET API calls work.

Optional cache (fewer resolver calls; a logout or disabled user takes effect only after the cache entry expires).
`proxy_cache_path` goes in the `http` block, the rest in `location = /_authgear_resolve`:

```nginx
proxy_cache_path /var/cache/nginx/authgear keys_zone=authgear_cache:10m;
# in location = /_authgear_resolve:
proxy_cache authgear_cache;
proxy_cache_key "$cookie_session|$http_authorization";
proxy_cache_valid 200 1m;
```

The session cookie is named `session` (with your `http.cookie_prefix` in front, if you set one).

Traefik: a `ForwardAuth` middleware with `address: https://myapp.authgear.cloud/_resolver/resolve` and every header
above in `authResponseHeaders` works the same way (not tested here).

## Protect a route

Your app reads the headers. Express 5 middleware:

```js
// Trust these headers only when every request reaches this server through the proxy,
// and the proxy sets every x-authgear-* header you read (so clients cannot forge them).
export function requireAuthgearSession(req, res, next) {
  if (req.get("x-authgear-session-valid") !== "true") {
    res.sendStatus(401);
    return;
  }
  req.user = {
    id: req.get("x-authgear-user-id"),
    isAnonymous: req.get("x-authgear-user-anonymous") === "true",
    isVerified: req.get("x-authgear-user-verified") === "true",
    roles: (req.get("x-authgear-user-roles") ?? "").split(",").filter(Boolean),
    // Space-separated, e.g. "pwd otp"
    amr: (req.get("x-authgear-session-amr") ?? "").split(" ").filter(Boolean),
    authenticatedAt: Number(req.get("x-authgear-session-authenticated-at")) || undefined,
  };
  next();
}
```

```js
import express from "express";
import { requireAuthgearSession } from "./authgear-headers.js";

const app = express();
app.all("/api/me", requireAuthgearSession, (req, res) => res.json(req.user));
app.listen(3000);
```

Any language works the same way: `401` unless `x-authgear-session-valid == "true"`, user ID from
`x-authgear-user-id`, roles = `x-authgear-user-roles` split on `,`.

## Read claims and roles

- Roles: `x-authgear-user-roles`, comma-separated. Absent (not empty) when the user has none.
- Email, name and other profile fields are not in the headers. Fetch them with the Admin API, or from the frontend
  (`fetchUserInfo()`).
- `x-authgear-session-authenticated-at` + `x-authgear-user-can-reauthenticate`: require a recent login for sensitive
  actions (see https://docs.authgear.com/authentication-and-access/authentication/reauthentication).

## Common errors

| Symptom | Cause / fix |
|---|---|
| App receives no `x-authgear-*` headers for a logged-in browser | Cookie not sent: Authgear is not on a custom domain under your root domain, or the frontend uses token sessions (send `Authorization: Bearer` instead) |
| Every request is let through, even without login | The app doesn't check `x-authgear-session-valid`; the resolver always answers 200 |
| App sees roles the user doesn't have | nginx doesn't `proxy_set_header x-authgear-user-roles`, so a client-sent header passed through |
| `x-authgear-session-valid: false` for a valid token | The token belongs to a third-party application; the resolver accepts first-party tokens only |

## Sources

- https://docs.authgear.com/get-started/backend-api/nginx
- https://docs.authgear.com/get-started/backend-api
- https://docs.authgear.com/get-started/authentication-approach
- Header reference: https://github.com/authgear/authgear-server/blob/main/docs/specs/api-resolver.md
