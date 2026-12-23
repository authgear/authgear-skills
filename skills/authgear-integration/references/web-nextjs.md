# Next.js

`@authgear/nextjs` for the App Router: authorization code flow with PKCE run on the server (public client, no client
secret). Tokens live in an encrypted, HTTP-only session cookie sealed with `SESSION_SECRET`; the browser never sees
them.

## Requirements

- `@authgear/nextjs` 0.4.1 (pre-1.0: pin the minor version)
- Next.js 16 or later, React 19 (peer dependencies; the starter uses next 16.3.0, react 19.2.7), App Router
- Node.js 20.9 or later (Next.js 16 minimum)
- Authgear application of type **Single-page app**: Portal card **Next.js** under **Website** (it creates an SPA
  client; there is no client secret)

## Install

```sh
npm install @authgear/nextjs
```

## Configure

`.env.local` (names from the starter's `.env.local.dist` and the Portal Quick Start):

```sh
AUTHGEAR_ENDPOINT=https://myapp.authgear.cloud
AUTHGEAR_CLIENT_ID=<client id>
AUTHGEAR_REDIRECT_URI=http://localhost:3000/api/auth/callback
SESSION_SECRET=<random string, at least 32 characters>
```

- Client ID and endpoint: the Portal Quick Start ([setup-portal.md](setup-portal.md)) or [setup-mcp.md](setup-mcp.md).
- Register `AUTHGEAR_REDIRECT_URI` under **Authorized Redirect URIs** (the Quick Start's **Add to Authorized
  Redirect URIs** does it for the starter's default).
- `SESSION_SECRET` encrypts the session cookie; the SDK throws if it is shorter than 32 characters. Generate it with
  `openssl rand -base64 32` and keep it out of source control. Changing it logs everyone out.

`src/lib/authgear.ts`, shared by server and client code:

```ts
import type { AuthgearConfig } from "@authgear/nextjs";

export const authgearConfig: AuthgearConfig = {
  endpoint: process.env.AUTHGEAR_ENDPOINT!,
  clientID: process.env.AUTHGEAR_CLIENT_ID!,
  redirectURI: process.env.AUTHGEAR_REDIRECT_URI!,
  sessionSecret: process.env.SESSION_SECRET!,
};
```

Optional fields: `postLogoutRedirectURI` (default `/`), `scopes` (default `openid`, `offline_access`,
`https://authgear.com/scopes/full-userinfo`, `https://authgear.com/scopes/full-access`; keep `full-access` or the
settings button fails), `cookieName` (default `authgear.session`), `isSSOEnabled` (default `true`).

`src/app/api/auth/[...authgear]/route.ts`, the catch-all auth route:

```ts
import { createAuthgearHandlers } from "@authgear/nextjs";
import { authgearConfig } from "@/lib/authgear";

export const { GET, POST } = createAuthgearHandlers(authgearConfig);
```

It serves `GET /api/auth/login`, `/callback`, `/logout`, `/userinfo`, `/open` and `POST /api/auth/refresh`.

`src/app/providers.tsx`, wrapped around `{children}` in `src/app/layout.tsx` (`<Providers>{children}</Providers>`):

```tsx
"use client";

import { AuthgearProvider } from "@authgear/nextjs/client";

export default function Providers({ children }: { children: React.ReactNode }) {
  return <AuthgearProvider>{children}</AuthgearProvider>;
}
```

## Log in

`<SignInButton>` (or `signIn()` from `useAuthgear()`) navigates to `/api/auth/login`, which fetches the discovery
document, redirects to Authgear with PKCE and `state`, and on `/api/auth/callback` sets the session cookie.

```tsx
"use client";

import { useAuthgear, SignInButton, SignOutButton, UserSettingsButton } from "@authgear/nextjs/client";

export default function Home() {
  const { isLoaded, isAuthenticated, user } = useAuthgear();
  if (!isLoaded) return <p>Loading…</p>;

  return isAuthenticated ? (
    <>
      <p>Logged in as {user?.email ?? user?.phoneNumber ?? user?.sub}</p>
      <UserSettingsButton>Settings</UserSettingsButton>
      <SignOutButton>Logout</SignOutButton>
    </>
  ) : (
    <SignInButton>Login</SignInButton>
  );
}
```

Always show the login form instead of reusing the Authgear session: `signIn({ prompt: PromptOption.Login })` (import
`PromptOption` from `@authgear/nextjs/client`), or `isSSOEnabled: false` in the config.

Protect pages before they render with `src/proxy.ts` (Next.js 16's renamed middleware). It redirects signed-out users
to `/api/auth/login?returnTo=<path>` and refreshes and saves an expired session:

```ts
import { createAuthgearProxy } from "@authgear/nextjs/proxy";
import { authgearConfig } from "@/lib/authgear";

export const proxy = createAuthgearProxy({
  ...authgearConfig,
  protectedPaths: ["/orders", "/orders/*"],
});

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
```

## Logged-in state and user info

- Client Components: `useAuthgear()` returns `{ state, user, isLoaded, isAuthenticated, signIn, signOut, openPage }`;
  `useUser()` returns just `user`. `AuthgearProvider` loads it from `/api/auth/userinfo` on mount.
- Server Components and Route Handlers (`@authgear/nextjs/server`):
  - `currentUser(authgearConfig)` → `UserInfo | null` (calls the UserInfo endpoint, refreshes if needed).
  - `auth(authgearConfig)` → `Session` (`state`, `accessToken`, `refreshToken`, `idToken`, `expiresAt`), no
    UserInfo request.

```ts
// src/app/api/me/route.ts
import { currentUser } from "@authgear/nextjs/server";
import { authgearConfig } from "@/lib/authgear";
import { NextResponse } from "next/server";

export async function GET() {
  const user = await currentUser(authgearConfig);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return NextResponse.json({ user });
}
```

`UserInfo` is camelCase: `sub`, `email`, `emailVerified`, `phoneNumber`, `preferredUsername`, `roles`,
`customAttributes`, and `raw` with the original claims.

## Log out

`<SignOutButton>` or `signOut()` navigates to `/api/auth/logout`. It revokes the refresh token, clears the session
cookie and redirects to `postLogoutRedirectURI` (default `/`). That redirect happens in your app, not at Authgear, so don't add
it to **Post Logout Redirect URIs**. It does not call Authgear's end-session endpoint, so
the Authgear browser session stays: with SSO on, the next login can complete without a password. Set
`isSSOEnabled: false` (or sign in with `PromptOption.Login`) when that is not wanted.

## Settings page

`<UserSettingsButton>` (or `openPage(Page.Settings)` from `useAuthgear()`) opens Authgear's settings page in a new
tab with the user already signed in. It calls `/api/auth/open?page=/settings`, which exchanges the refresh token for
an `app_session_token`. It needs a refresh token (`offline_access`) and the `full-access` scope (both in the default
scopes). On the server, `getOpenURL(Page.Settings, authgearConfig)` returns the URL.

## Call your API

On the server, `auth()` returns a valid access token (it refreshes an expired one first). Forward it as a Bearer
token; never send the refresh token to the browser.

```tsx
// src/app/orders/page.tsx
import { auth, SessionState } from "@authgear/nextjs/server";
import { authgearConfig } from "@/lib/authgear";
import { redirect } from "next/navigation";

export default async function OrdersPage() {
  // auth() refreshes an expired access token before returning it.
  const session = await auth(authgearConfig);
  if (session.state !== SessionState.Authenticated || !session.accessToken) {
    redirect("/api/auth/login?returnTo=/orders");
  }

  const res = await fetch("https://api.example.com/orders", {
    headers: { Authorization: `Bearer ${session.accessToken}` },
    cache: "no-store",
  });
  const orders = await res.json();

  return <pre>{JSON.stringify(orders, null, 2)}</pre>;
}
```

- Server Components cannot write cookies, so a token refreshed there is not saved. Match the page in `proxy.ts`
  (above) so the proxy refreshes and saves the session first, or call the API from a Route Handler or Server Action.
- Client Components call your own Route Handler (as `/api/me` above), which calls the API with `auth()`.
- A separate backend validates the token as in [backend-jwt.md](backend-jwt.md); inside this Next.js app,
  `verifyAccessToken(token, authgearConfig)` from `@authgear/nextjs/server` checks a Bearer JWT from another client.
  Keep **Issue JWT as access token** on.

## Platform setup

| Setting | Value (starter defaults) |
|---|---|
| Authorized Redirect URI | `http://localhost:3000/api/auth/callback` |
| `.env.local` | `AUTHGEAR_ENDPOINT`, `AUTHGEAR_CLIENT_ID`, `AUTHGEAR_REDIRECT_URI`, `SESSION_SECRET` |

In production set `AUTHGEAR_REDIRECT_URI` to the deployed `https://…/api/auth/callback` and register it too.

## Common errors

| Symptom | Cause |
|---|---|
| `AuthgearConfig: sessionSecret must be at least 32 characters` | `SESSION_SECRET` missing or short. |
| `AuthgearConfig: endpoint is required` (or `clientID`, `redirectURI`) | Env var not set; `.env.local` is read at start, restart `next dev`. |
| Authgear shows "redirect URI is not allowed" | `AUTHGEAR_REDIRECT_URI` is not in **Authorized Redirect URIs** exactly. |
| `useAuthgear` throws outside a provider | Component not under `<AuthgearProvider>`. |
| Settings tab shows an error | Not signed in, or the session has no refresh token (`offline_access` or `full-access` removed from `scopes`). |
| User is signed straight back in after logout | Expected with SSO on; see [Log out](#log-out). |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/nextjs
- https://github.com/authgear/authgear-example-nextjs
- https://github.com/authgear/authgear-sdk-nextjs
