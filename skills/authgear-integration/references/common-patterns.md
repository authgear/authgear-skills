# Patterns across frameworks

Each framework reference shows its own code for login, protected routes, user info, the settings page and calling
an API. This page covers what is the same everywhere, and how the pieces fit when a project has both a frontend and
a backend.

## Frontend + backend in one project

Typical setup: a SPA or mobile app signs the user in, and calls the project's own API with the access token.

1. Frontend: follow its reference. Its application in Authgear must have **Issue JWT as access token** on (default for
   new applications).
2. Frontend: send the access token on every API call, through the SDK's helper where there is one:

   | SDK | Helper |
   |---|---|
   | `@authgear/web`, `@authgear/react-native`, `@authgear/capacitor` | `authgear.fetch(url, init)` |
   | Flutter | `authgear.wrapHttpClient(http.Client())` |
   | iOS, Android | Call `refreshAccessTokenIfNeeded` (Android: off the main thread), then set `Authorization: Bearer <accessToken>` |

3. Backend: validate the token with [backend-jwt.md](backend-jwt.md) (or [backend-nestjs.md](backend-nestjs.md)). It
   needs only the endpoint. It does not need the frontend's client ID or an application of its own.
4. Check `aud` against the endpoint. If the frontend requests a `resource` (an API resource registered in Authgear),
   `aud` is that resource URI instead, and the backend checks against it.

A regular web app (Express, Flask, Laravel, …) that renders its own pages keeps the tokens in its server-side session
and doesn't need this split.

## Protected routes

- Decide from the SDK's session state (`sessionState`, or the session the server library stores), not from a flag
  you keep yourself. On app start, wait for `configure()` to finish before deciding.
- Set the session-state listener (`delegate`, `onSessionStateChange`) before calling `configure()`, or read the
  session state right after it, so a user who is already signed in isn't shown as signed out.
- Redirect unauthenticated users to a route that exists (home, or a page with a Log in button), or start login
  directly. Don't redirect to a `/login` route unless the app has one.
- On a 401 from your API, treat the session as ended: clear the user state and show the logged-out UI.

## User info and roles

- Get the user with the SDK's `fetchUserInfo()` (`getUserInfo` in Flutter), or the OIDC userinfo response on the
  server. Use `sub` as the user ID.
- Email and phone may be missing (users can sign up with a username, phone or social login). Don't require them.
- Roles: `roles` in the SDK's `UserInfo`; in an access token, the claim `https://authgear.com/claims/user/roles`.
  Check roles on the backend for anything that matters; hiding a button in the UI is not access control.

## Settings page

Authgear hosts the user settings page (profile, password, MFA, sessions, delete account). Open it with the SDK:
`authgear.open(Page.Settings)` (JS SDKs), `open(page: SettingsPage.settings)` (iOS, Flutter), `open(Page.SETTINGS)`
(Android). Regular web apps link to `<endpoint>/settings`.

## Log out

- Refresh-token sessions (SPA, mobile): `logout()` revokes the refresh token and clears the session. It doesn't
  navigate, and if the revoke fails it throws before clearing. Call it with `force: true`, then always leave the
  logged-in screen yourself (SPA: `window.location.replace("/")` in `finally`; mobile: reset the user state).
- Regular web apps: clear the local session, then redirect to the end-session endpoint with
  `post_logout_redirect_uri` (registered under **Post Logout Redirect URIs**) so the Authgear session ends too.

## Before production

- Add the production redirect URIs (and post-logout URIs for web apps) to the application; keep localhost ones only
  in a development project or remove them.
- Serve everything over HTTPS; mobile redirect URIs use the app's own scheme or verified app links.
- Keep client secrets in the server's environment or secret store, never in the frontend or the repository.
- Point the frontend and backend at the same endpoint (custom domain if the project has one).
