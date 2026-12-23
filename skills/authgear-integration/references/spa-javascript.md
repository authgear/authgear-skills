# JavaScript (plain web page)

`@authgear/web` loaded from the unpkg CDN (or npm with any bundler). Token session (`sessionType: "refresh_token"`):
the SDK keeps a refresh token in `localStorage` and sends access tokens to your API.

For React, Vue or Angular, use `spa-react.md`, `spa-vue.md` or `spa-angular.md` instead. They share the SDK and
everything in "Session type" below.

## Requirements

- `@authgear/web` 7.3.0.
- Browsers: last 2 Chrome, Firefox and Edge majors, last 3 Safari majors.
- Any static server. The starter uses Express 5 on port 3000 (`node server.js`).

## Install

CDN (no build step). Load the SDK before your own script:

```html
<script src="https://unpkg.com/@authgear/web@7.3.0/dist/authgear-web.iife.js"></script>
<script src="/js/app.js"></script>
```

The IIFE bundle sets `window.authgear` to the module: `window.authgear.default` is the SDK container, and the enums
(`PromptOption`, `Page`, `SessionState`) are siblings of it.

npm (Vite, webpack, etc.):

```bash
npm install --save --save-exact @authgear/web
```

```js
import authgear, { Page, PromptOption, SessionState } from "@authgear/web";
```

## Configure

Values come from the Portal: **Applications → the app (Other SPAs card) → Quick Start**, step
**Configure the application** (or `setup-mcp.md`):

| Constant | Value |
|---|---|
| `AUTHGEAR_ENDPOINT` | Authgear endpoint, e.g. `https://myapp.authgear.cloud` |
| `AUTHGEAR_CLIENT_ID` | Client ID |
| `AUTHGEAR_REDIRECT_URI` | The page that finishes login. Register it under **Authorized Redirect URIs**, trailing `/` included: `http://localhost:3000/` for the starter |

A page without a build step has no env vars; keep the values as constants at the top of the script. With a bundler,
read them from its env mechanism instead (Vite: `import.meta.env.VITE_*`, see `spa-react.md`).

Call `configure()` once on page load, before any other SDK call.

### Session type

| `sessionType` | Use when | What the browser holds | Backend validates with |
|---|---|---|---|
| `"refresh_token"` (default) | SPAs and any site calling an API with a bearer token. Works with the default `*.authgear.cloud` domain | Refresh token in `localStorage`; access token in memory | JWT (`backend-jwt.md`) or the resolver (`backend-resolver.md`) |
| `"cookie"` | Websites on the same root domain as Authgear, e.g. `app.example.com` + `auth.example.com`. Needs an Authgear custom domain | An HTTP-only Authgear session cookie | Resolver only (`backend-resolver.md`) |

With `"cookie"`: no access token is issued (`accessToken` is `undefined`), `finishAuthentication()` needs no `code`,
`logout()` navigates to Authgear's end-session endpoint and back to `redirectURI` (register it under
**Post Logout Redirect URIs**), and SSO is always on. Everything else on this page assumes `"refresh_token"`.

## Log in

`public/js/app.js` from the starter (`authgear-example-spa-js`), with error handling and user info added:

```js
// From the Portal: Applications > your app > Quick Start.
const AUTHGEAR_ENDPOINT = "https://myapp.authgear.cloud";
const AUTHGEAR_CLIENT_ID = "<CLIENT_ID>";
// Must be in the app's Authorized Redirect URIs, trailing "/" included.
const AUTHGEAR_REDIRECT_URI = window.location.origin + "/";

// The IIFE bundle exposes the SDK module as window.authgear.
const { default: authgearClient, Page, PromptOption, SessionState } =
  window.authgear;

async function login() {
  try {
    await authgearClient.startAuthentication({
      redirectURI: AUTHGEAR_REDIRECT_URI,
      prompt: PromptOption.Login,
    });
  } catch (e) {
    console.error("Failed to start login", e);
  }
}

window.addEventListener("load", async () => {
  try {
    await authgearClient.configure({
      endpoint: AUTHGEAR_ENDPOINT,
      clientID: AUTHGEAR_CLIENT_ID,
      sessionType: "refresh_token",
    });
  } catch (e) {
    console.error("Failed to configure Authgear", e);
  }

  // Back from Authgear: ?code=... on success, ?error=... on cancel/failure.
  const params = new URLSearchParams(window.location.search);
  if (params.has("code") || params.has("error")) {
    try {
      await authgearClient.finishAuthentication();
    } catch (e) {
      console.error("Login failed", e);
    }
    // Drop the one-time code from the URL.
    window.history.replaceState({}, document.title, "/");
  }

  await updateUI();
});
```

- `startAuthentication()` navigates the browser to Authgear's login page. `PromptOption.Login` always shows the login
  page instead of silently reusing an Authgear session.
- `finishAuthentication()` exchanges the code for tokens. A code works once; don't call it twice for the same URL.
- The redirect URI can be any page of yours that runs `finishAuthentication()`; the starter uses `/`.

## Logged-in state and user info

`sessionState` is `UNKNOWN` before `configure()`, then `AUTHENTICATED` (a refresh token is stored) or `NO_SESSION`.
It is local state only: a session revoked on the server still reads `AUTHENTICATED` until the next network call.
`fetchUserInfo()` refreshes the token if needed, returns the user, and switches the state to `NO_SESSION` when the
session is no longer valid.

```js
function isLoggedIn() {
  return authgearClient.sessionState === SessionState.Authenticated;
}

async function updateUI() {
  let userText = "";
  if (isLoggedIn()) {
    try {
      const userInfo = await authgearClient.fetchUserInfo();
      userText = `Signed in as ${userInfo.email ?? userInfo.sub}`;
    } catch (e) {
      // A revoked session switches sessionState to NO_SESSION.
      console.error(e);
    }
  }
  const loggedIn = isLoggedIn();
  document.getElementById("user").textContent = userText;
  document.getElementById("btn-login").disabled = loggedIn;
  document.getElementById("btn-logout").disabled = !loggedIn;
  document.getElementById("btn-settings").disabled = !loggedIn;
}
```

`UserInfo` fields: `sub`, `email`, `emailVerified`, `phoneNumber`, `preferredUsername`, `name`, `givenName`,
`familyName`, `picture`, `roles`, `customAttributes`, `isAnonymous`, `isVerified`, and `raw` (the full OIDC
userinfo response).

To react to every state change (login, logout, revoked session) set a delegate **before** `configure()`, because
`configure()` reports the stored session through it:

```js
authgearClient.delegate = {
  onSessionStateChange: (container, reason) => {
    // container.sessionState: "AUTHENTICATED" | "NO_SESSION"
    // reason: "FOUND_TOKEN" | "NO_TOKEN" | "AUTHENTICATED" | "LOGOUT" | "INVALID" | "CLEAR"
    updateUI();
  },
};
```

Protect a page: check after `configure()` and send logged-out users to login.

```js
async function requireLogin() {
  if (!isLoggedIn()) {
    await login();
    return false;
  }
  return true;
}
```

## Log out

```js
async function logout() {
  try {
    // force: clear the local session even if revoking the token fails.
    await authgearClient.logout({ force: true, redirectURI: AUTHGEAR_REDIRECT_URI });
  } catch (e) {
    console.error("Failed to log out", e);
  } finally {
    // Logout never navigates. Reload so the page starts logged out.
    window.location.replace("/");
  }
}
```

With `"refresh_token"`, `logout()` never navigates, and the page can look stuck afterwards:

- If revoking the token fails (offline, token already expired), `logout()` throws **before** clearing the session.
  `force: true` clears it anyway.
- If no refresh token is stored, it clears nothing and fires no session event, so UI waiting for the delegate never
  updates.

So don't rely on the delegate or a redirect to leave the logged-in screen: always reload at `/` in `finally`, as
above. It also drops user info cached in components. `redirectURI` is required (the call throws
`missing redirect uri` without it) but unused: pass the login redirect URI you already have. Don't register
anything under **Post Logout Redirect URIs**; Authgear doesn't use that list here.

## Settings page

```js
function openUserSettings() {
  authgearClient.open(Page.Settings).catch((e) => console.error(e));
}
```

`Page.Settings` (`/settings`) opens Authgear's account settings in a new tab, already signed in. Pass
`{ openInSameTab: true }` to navigate the current tab, or `{ uiLocales: ["fr"] }` to pick the language.

## Call your API

`authgearClient.fetch()` has the `fetch()` signature, adds `Authorization: Bearer <access token>` and refreshes the
token when it has expired:

```js
const res = await authgearClient.fetch("https://api.example.com/api/profile");
```

For other HTTP clients, refresh first and read the token:

```js
await authgearClient.refreshAccessTokenIfNeeded();
const token = authgearClient.accessToken; // undefined when logged out
const headers = token ? { Authorization: `Bearer ${token}` } : {};
```

Send the token only to your own API. The API validates it as in `backend-jwt.md`; turn on
**Issue JWT as access token** for this app first (`setup-portal.md`).

## Platform setup

- Register every redirect URI exactly (scheme, host, port, path, trailing slash) under **Authorized Redirect URIs**.
  Add the production URL alongside `http://localhost:3000/`.
- Serve the page over `http://localhost` or HTTPS. The SDK uses Web Crypto for PKCE, which needs a secure context.
- If the server routes all paths to `index.html` (as the starter does with `app.get("/{*splat}", ...)` in Express 5),
  any path can be the redirect URI.

## Common errors

| Symptom | Cause / fix |
|---|---|
| Browser console: CORS error on `/.well-known/openid-configuration` or `/oauth2/token` | Wrong `AUTHGEAR_ENDPOINT`, or the page's origin isn't registered: add the exact redirect URI to **Authorized Redirect URIs** |
| `TypeError` reading or destructuring `window.authgear` (undefined) | The app script ran before the SDK `<script>`; load the CDN script first |
| `TypeError` on `crypto.subtle` when starting login | Page served over plain HTTP on a non-localhost host; use HTTPS |
| `invalid_grant` from `finishAuthentication()` | The code was already used (page reloaded on `?code=`, or the handler ran twice). Remove the query with `history.replaceState` |
| Page stays on the logged-in view after Log out | `logout()` threw before clearing (revoke failed) or had no token to clear. Use `force: true` and reload in `finally` |
| `AuthgearError: missing redirect uri` | `logout()` called without `redirectURI` |
| `AuthgearError: refresh token not found` from `open(Page.Settings)` | Not logged in |

## Sources

- https://docs.authgear.com/get-started/single-page-app/website
- https://docs.authgear.com/get-started/authentication-approach
- https://github.com/authgear/authgear-example-spa-js
- SDK reference: https://authgear.github.io/authgear-sdk-js/docs/web/
