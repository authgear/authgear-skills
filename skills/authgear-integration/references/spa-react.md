# React

`@authgear/web` in a Vite + React + TypeScript app with React Router. Token session
(`sessionType: "refresh_token"`); see `spa-javascript.md` → "Session type" for when to use `"cookie"` instead.

## Requirements

- `@authgear/web` 7.3.0.
- Vite (the starter: Vite 8, React 19.2, TypeScript 6+, `react-router-dom` 7.18). Create React App is not supported
  here: env vars are `VITE_*` read from `import.meta.env`, not `process.env.REACT_APP_*`.
- Dev server on port 4000 (`"dev": "vite --port 4000"`), matching the registered redirect URI.

New project: `npm create vite@latest my-app -- --template react-ts`.

## Install

```bash
npm install --save-exact @authgear/web react-router-dom
```

## Configure

`.env` (copy the starter's `.env.template`). Client ID and endpoint come from the Portal: **Applications → the app
(React card) → Quick Start → Update Environment Variables** (or `setup-mcp.md`):

```properties
VITE_AUTHGEAR_CLIENT_ID=<CLIENT_ID>
VITE_AUTHGEAR_ENDPOINT=https://myapp.authgear.cloud
VITE_AUTHGEAR_REDIRECT_URL=http://localhost:4000/auth-redirect
```

Register `VITE_AUTHGEAR_REDIRECT_URL` under **Authorized Redirect URIs** (Quick Start → Set Authorized Redirect URI).
Restart `npm run dev` after editing `.env`.

Type the env vars. Put this in `src/vite-env.d.ts` (create it if the project has none; current Vite templates load
`vite/client` types from `tsconfig.app.json` instead, and the declaration still merges):

```ts
/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_AUTHGEAR_CLIENT_ID: string;
  readonly VITE_AUTHGEAR_ENDPOINT: string;
  readonly VITE_AUTHGEAR_REDIRECT_URL: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
```

`src/main.tsx`: configure once, then render, so the first render already knows whether the user is logged in.

Keep what the project's `main.tsx` already has (`StrictMode`, CSS imports); only move rendering after `configure()`.

```tsx
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import authgear from "@authgear/web";
import "./index.css";
import App from "./App.tsx";

async function init() {
  try {
    await authgear.configure({
      endpoint: import.meta.env.VITE_AUTHGEAR_ENDPOINT,
      clientID: import.meta.env.VITE_AUTHGEAR_CLIENT_ID,
      sessionType: "refresh_token",
    });
  } finally {
    // Render after configure() so sessionState is known on the first render.
    createRoot(document.getElementById("root")!).render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
  }
}

init().catch((e) => console.error(e));
```

## Logged-in state and user info

A context holds `isLoggedIn` and `userInfo`; any component reads them with `useUser()`.

`src/auth/UserContext.ts` (kept apart from the provider so Vite fast refresh works):

```ts
import { createContext, useContext } from "react";
import type { UserInfo } from "@authgear/web";

export interface UserContextValue {
  isLoggedIn: boolean;
  // null while logged out, or until fetchUserInfo() resolves.
  userInfo: UserInfo | null;
}

export const UserContext = createContext<UserContextValue>({
  isLoggedIn: false,
  userInfo: null,
});

export function useUser(): UserContextValue {
  return useContext(UserContext);
}
```

`src/auth/UserProvider.tsx`:

```tsx
import { useEffect, useMemo, useState, type ReactNode } from "react";
import authgear, { SessionState, type UserInfo } from "@authgear/web";
import { UserContext, type UserContextValue } from "./UserContext";

export function UserProvider({ children }: { children: ReactNode }) {
  // configure() resolved before the first render, so read the current state
  // here: the delegate below is set too late to see the initial change.
  const [isLoggedIn, setIsLoggedIn] = useState<boolean>(
    authgear.sessionState === SessionState.Authenticated
  );
  const [userInfo, setUserInfo] = useState<UserInfo | null>(null);

  useEffect(() => {
    authgear.delegate = {
      onSessionStateChange: (container) => {
        setIsLoggedIn(container.sessionState === SessionState.Authenticated);
      },
    };
    return () => {
      authgear.delegate = undefined;
    };
  }, []);

  useEffect(() => {
    if (!isLoggedIn) {
      return;
    }
    let cancelled = false;
    authgear.fetchUserInfo().then(
      (info) => {
        if (!cancelled) setUserInfo(info);
      },
      // A revoked session makes the SDK switch to NO_SESSION, which the
      // delegate above picks up.
      (err) => console.error(err)
    );
    return () => {
      cancelled = true;
    };
  }, [isLoggedIn]);

  const value = useMemo<UserContextValue>(
    () => ({ isLoggedIn, userInfo: isLoggedIn ? userInfo : null }),
    [isLoggedIn, userInfo]
  );

  return <UserContext.Provider value={value}>{children}</UserContext.Provider>;
}
```

- Initialise `isLoggedIn` from `authgear.sessionState`. `configure()` reports a stored session through the delegate
  before React renders, so a provider that starts at `false` and waits for the delegate shows a returning user as
  logged out.
- `sessionState` is local: a revoked session reads `AUTHENTICATED` until `fetchUserInfo()` (or any token refresh)
  fails, which then switches it to `NO_SESSION`.
- `UserInfo` fields: `sub`, `email`, `emailVerified`, `phoneNumber`, `preferredUsername`, `name`, `picture`, `roles`,
  `customAttributes`, `isAnonymous`, `raw`, and more.

Protected route, `src/RequireAuth.tsx`:

```tsx
import type { ReactNode } from "react";
import { Navigate } from "react-router-dom";
import { useUser } from "./auth/UserContext";

export default function RequireAuth({ children }: { children: ReactNode }) {
  const { isLoggedIn } = useUser();
  if (!isLoggedIn) {
    // "/" shows the Login button. Use any route that exists in your app.
    return <Navigate to="/" replace />;
  }
  return children;
}
```

Profile page, `src/Profile.tsx`:

```tsx
import { useUser } from "./auth/UserContext";

export default function Profile() {
  const { userInfo } = useUser();
  if (userInfo == null) return <p>Loading…</p>;
  return (
    <dl>
      <dt>User ID</dt>
      <dd>{userInfo.sub}</dd>
      <dt>Email</dt>
      <dd>{userInfo.email ?? "-"}</dd>
    </dl>
  );
}
```

Routes, `src/App.tsx`. The provider wraps the router so the redirect page updates the same state:

```tsx
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { UserProvider } from "./auth/UserProvider";
import AuthRedirect from "./AuthRedirect";
import Home from "./Home";
import Profile from "./Profile";
import RequireAuth from "./RequireAuth";

export default function App() {
  return (
    <UserProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/auth-redirect" element={<AuthRedirect />} />
          <Route
            path="/profile"
            element={
              <RequireAuth>
                <Profile />
              </RequireAuth>
            }
          />
        </Routes>
      </BrowserRouter>
    </UserProvider>
  );
}
```

## Log in

The redirect page, `src/AuthRedirect.tsx`, at the path of `VITE_AUTHGEAR_REDIRECT_URL`:

```tsx
import { useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import authgear from "@authgear/web";

export default function AuthRedirect() {
  const navigate = useNavigate();
  // The authorization code can be exchanged once; StrictMode runs effects twice.
  const handled = useRef(false);

  useEffect(() => {
    if (handled.current) return;
    handled.current = true;
    authgear
      .finishAuthentication()
      .catch((e) => console.error(e))
      .finally(() => navigate("/", { replace: true }));
  }, [navigate]);

  return null;
}
```

Login, logout and settings, `src/Home.tsx`:

```tsx
import { useCallback, type MouseEvent } from "react";
import { Link } from "react-router-dom";
import authgear, { Page, PromptOption } from "@authgear/web";
import { useUser } from "./auth/UserContext";

export default function Home() {
  const { isLoggedIn, userInfo } = useUser();

  const login = useCallback(() => {
    authgear
      .startAuthentication({
        redirectURI: import.meta.env.VITE_AUTHGEAR_REDIRECT_URL,
        prompt: PromptOption.Login,
      })
      .catch((e) => console.error(e));
  }, []);

  const logout = useCallback(async () => {
    try {
      // force: clear the local session even if revoking the token fails.
      await authgear.logout({ force: true, redirectURI: window.location.origin + "/" });
    } catch (e) {
      console.error(e);
    } finally {
      // Logout never navigates. Reload at "/" so every component starts logged out.
      window.location.replace("/");
    }
  }, []);

  const openSettings = useCallback((e: MouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    authgear.open(Page.Settings).catch((err) => console.error(err));
  }, []);

  if (!isLoggedIn) {
    return <button type="button" onClick={login}>Log in</button>;
  }
  return (
    <div>
      <p>Signed in as {userInfo?.email ?? userInfo?.sub ?? "…"}</p>
      <Link to="/profile">Profile</Link>{" "}
      <a href="#" onClick={openSettings}>User settings</a>{" "}
      <button type="button" onClick={logout}>Log out</button>
    </div>
  );
}
```

`prompt` takes the `PromptOption` enum, not the string `"login"`.

## Log out

In `Home.tsx` above. With `"refresh_token"`, `logout()` never navigates, and the page can look stuck afterwards:

- If revoking the token fails (offline, token already expired), `logout()` throws **before** clearing the session.
  `force: true` clears it anyway.
- If no refresh token is stored, it clears nothing and fires no session event, so UI waiting for the delegate never
  updates.

So don't rely on the delegate or a redirect to leave the logged-in screen: always reload at `/` in `finally`, as
above. It also drops user info cached in components. `redirectURI` is required (the call throws `missing redirect uri`
without it) but unused. Don't register anything under **Post Logout Redirect URIs** for it: refresh-token logout never
redirects, so Authgear doesn't use that list. Pass the login redirect URI you already have.

## Settings page

`authgear.open(Page.Settings)` in `Home.tsx` opens Authgear's account settings in a new tab, already signed in.
Options: `{ openInSameTab: true }`, `{ uiLocales: ["fr"] }`.

## Call your API

```ts
import authgear from "@authgear/web";

// Option 1: authgear.fetch adds "Authorization: Bearer <token>" and refreshes
// the access token when it has expired.
export async function getProfile(apiBase: string): Promise<unknown> {
  const res = await authgear.fetch(`${apiBase}/api/profile`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

// Option 2: attach the token yourself (axios, a GraphQL client, ...).
export async function authHeaders(): Promise<Record<string, string>> {
  await authgear.refreshAccessTokenIfNeeded();
  const token = authgear.accessToken;
  return token ? { Authorization: `Bearer ${token}` } : {};
}
```

Send the token only to your own API. The API validates it as in `backend-jwt.md`; turn on
**Issue JWT as access token** for this app first (`setup-portal.md`).

## Platform setup

- Register each redirect URI exactly: `http://localhost:4000/auth-redirect` for dev, plus the production URL.
- The production host must serve `index.html` for `/auth-redirect` (SPA fallback), or the redirect 404s.
- The port in `package.json` (`vite --port 4000`) must match the redirect URI.

## Common errors

| Symptom | Cause / fix |
|---|---|
| CORS error in the console when Login is clicked | Wrong `VITE_AUTHGEAR_ENDPOINT`, or the redirect URI isn't under **Authorized Redirect URIs** |
| `invalid_grant` / "Invalid Token" from `finishAuthentication()` | The code was exchanged twice (effect ran twice, or a reload on `/auth-redirect?code=...`). Keep the `useRef` guard and navigate away with `replace` |
| Returning user shows as logged out after a reload | `isLoggedIn` started at `false` and relied on the delegate; initialise it from `authgear.sessionState` |
| `undefined` endpoint / client ID | `.env` missing, a name without the `VITE_` prefix, or the dev server not restarted |
| Page stays on the logged-in view after Log out | `logout()` threw before clearing (revoke failed) or had no token to clear. Use `force: true` and reload at `/` in `finally` |
| `AuthgearError: missing redirect uri` | `logout()` called without `redirectURI` |

## Sources

- https://docs.authgear.com/get-started/single-page-app/react
- https://github.com/authgear/authgear-example-react
- SDK reference: https://authgear.github.io/authgear-sdk-js/docs/web/
