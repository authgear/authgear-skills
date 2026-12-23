# Vue

`@authgear/web` in a Vite + Vue 3 + TypeScript app with Vue Router. Token session
(`sessionType: "refresh_token"`); see `spa-javascript.md` → "Session type" for when to use `"cookie"` instead.

## Requirements

- `@authgear/web` 7.3.0.
- Vue 3 with Vite (the starter: Vue 3.5, `vue-router` 5.2, Vite 8, TypeScript 6, `vue-tsc` 3).
- Dev server on port 4000, set in `vite.config.ts` (`server: { port: 4000 }`), matching the registered redirect URI.

New project: `npm create vite@latest my-app -- --template vue-ts`.

## Install

```bash
npm install --save-exact @authgear/web vue-router
```

## Configure

`.env` (copy the starter's `.env.template`). Client ID and endpoint come from the Portal: **Applications → the app
(Vue card) → Quick Start → Update Environment Variables** (or `setup-mcp.md`):

```properties
VITE_AUTHGEAR_CLIENT_ID=<CLIENT_ID>
VITE_AUTHGEAR_ENDPOINT=https://myapp.authgear.cloud
VITE_AUTHGEAR_REDIRECT_URL=http://localhost:4000/auth-redirect
```

Register `VITE_AUTHGEAR_REDIRECT_URL` under **Authorized Redirect URIs**. Restart `npm run dev` after editing `.env`.

`vite.config.ts`:

```ts
import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

export default defineConfig({
  plugins: [vue()],
  server: { port: 4000 },
});
```

Type the env vars, `src/vite-env.d.ts`:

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

declare module "*.vue" {
  import type { DefineComponent } from "vue";
  const component: DefineComponent<{}, {}, any>;
  export default component;
}
```

`src/main.ts`: set up the user state (which sets the delegate), then configure, then mount.

```ts
import { createApp } from "vue";
import authgear from "@authgear/web";
import "./style.css";
import App from "./App.vue";
import { router } from "./router";
import { createUserState, UserKey } from "./auth/user";

async function init() {
  const user = createUserState();
  try {
    await authgear.configure({
      endpoint: import.meta.env.VITE_AUTHGEAR_ENDPOINT,
      clientID: import.meta.env.VITE_AUTHGEAR_CLIENT_ID,
      sessionType: "refresh_token",
    });
  } finally {
    // Mount after configure() so the router guard sees the real session state.
    const app = createApp(App);
    app.provide(UserKey, user);
    app.use(router);
    app.mount("#app");
  }
}

init().catch((e) => console.error(e));
```

## Logged-in state and user info

Reactive state created once, provided to the app, read with the `useUser()` composable. `src/auth/user.ts`:

```ts
import { computed, inject, ref, watch, type ComputedRef, type InjectionKey } from "vue";
import authgear, { SessionState, type UserInfo } from "@authgear/web";

export interface UserState {
  isLoggedIn: ComputedRef<boolean>;
  // null while logged out, or until fetchUserInfo() resolves.
  userInfo: ComputedRef<UserInfo | null>;
}

export const UserKey: InjectionKey<UserState> = Symbol("UserState");

// Call before authgear.configure(): configure() reports the stored session
// through the delegate, so the delegate must already be set.
export function createUserState(): UserState {
  const isLoggedIn = ref(false);
  const userInfo = ref<UserInfo | null>(null);

  authgear.delegate = {
    onSessionStateChange: (container) => {
      isLoggedIn.value = container.sessionState === SessionState.Authenticated;
    },
  };

  watch(isLoggedIn, async (loggedIn) => {
    userInfo.value = null;
    if (!loggedIn) return;
    try {
      userInfo.value = await authgear.fetchUserInfo();
    } catch (e) {
      // A revoked session makes the SDK switch to NO_SESSION via the delegate.
      console.error(e);
    }
  });

  return {
    isLoggedIn: computed(() => isLoggedIn.value),
    userInfo: computed(() => userInfo.value),
  };
}

export function useUser(): UserState {
  const state = inject(UserKey);
  if (!state) throw new Error("useUser() needs app.provide(UserKey, ...)");
  return state;
}
```

- The delegate must be set before `configure()`. A provider component that sets it in `setup()` runs after
  `configure()` and shows a returning user as logged out.
- `sessionState` is local: a revoked session reads `AUTHENTICATED` until `fetchUserInfo()` (or any token refresh)
  fails, which then switches it to `NO_SESSION`.
- `UserInfo` fields: `sub`, `email`, `emailVerified`, `phoneNumber`, `preferredUsername`, `name`, `picture`, `roles`,
  `customAttributes`, `isAnonymous`, `raw`, and more.

Routes and the protected-route guard, `src/router.ts`:

```ts
import { createRouter, createWebHistory } from "vue-router";
import authgear, { SessionState } from "@authgear/web";

declare module "vue-router" {
  interface RouteMeta {
    requiresAuth?: boolean;
  }
}

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/", component: () => import("./components/Home.vue") },
    {
      path: "/auth-redirect",
      component: () => import("./components/AuthRedirect.vue"),
    },
    {
      path: "/profile",
      component: () => import("./components/Profile.vue"),
      meta: { requiresAuth: true },
    },
  ],
});

router.beforeEach((to) => {
  if (
    to.meta.requiresAuth &&
    authgear.sessionState !== SessionState.Authenticated
  ) {
    // "/" shows the Login button. Use any route that exists in your app.
    return { path: "/" };
  }
});
```

`src/App.vue`:

```vue
<template>
  <router-view />
</template>
```

Profile page, `src/components/Profile.vue`:

```vue
<script setup lang="ts">
import { useUser } from "../auth/user";

const { userInfo } = useUser();
</script>

<template>
  <p v-if="!userInfo">Loading…</p>
  <dl v-else>
    <dt>User ID</dt>
    <dd>{{ userInfo.sub }}</dd>
    <dt>Email</dt>
    <dd>{{ userInfo.email ?? "-" }}</dd>
  </dl>
</template>
```

## Log in

The redirect page, `src/components/AuthRedirect.vue`, at the path of `VITE_AUTHGEAR_REDIRECT_URL`:

```vue
<script setup lang="ts">
import { onMounted } from "vue";
import { useRouter } from "vue-router";
import authgear from "@authgear/web";

const router = useRouter();

onMounted(async () => {
  try {
    await authgear.finishAuthentication();
  } catch (e) {
    console.error(e);
  } finally {
    await router.replace({ path: "/" });
  }
});
</script>

<template><p>Signing in…</p></template>
```

Login, logout and settings, `src/components/Home.vue`:

```vue
<script setup lang="ts">
import authgear, { Page, PromptOption } from "@authgear/web";
import { useUser } from "../auth/user";

const { isLoggedIn, userInfo } = useUser();

function login() {
  authgear
    .startAuthentication({
      redirectURI: import.meta.env.VITE_AUTHGEAR_REDIRECT_URL,
      prompt: PromptOption.Login,
    })
    .catch((e) => console.error(e));
}

async function logout() {
  try {
    // force: clear the local session even if revoking the token fails.
    await authgear.logout({ force: true, redirectURI: window.location.origin + "/" });
  } catch (e) {
    console.error(e);
  } finally {
    // Logout never navigates. Reload at "/" so every component starts logged out.
    window.location.replace("/");
  }
}

function openSettings() {
  authgear.open(Page.Settings).catch((e) => console.error(e));
}
</script>

<template>
  <button v-if="!isLoggedIn" type="button" @click="login">Log in</button>
  <div v-else>
    <p>Signed in as {{ userInfo?.email ?? userInfo?.sub ?? "…" }}</p>
    <router-link to="/profile">Profile</router-link>
    <a href="#" @click.prevent="openSettings">User settings</a>
    <button type="button" @click="logout">Log out</button>
  </div>
</template>
```

`prompt` takes the `PromptOption` enum, not the string `"login"`.

## Log out

In `Home.vue` above. With `"refresh_token"`, `logout()` never navigates, and the page can look stuck afterwards:

- If revoking the token fails (offline, token already expired), `logout()` throws **before** clearing the session.
  `force: true` clears it anyway.
- If no refresh token is stored, it clears nothing and fires no session event, so UI waiting for the delegate never
  updates.

So don't rely on the delegate or a redirect to leave the logged-in screen: always reload at `/` in `finally`, as
above. It also drops user info cached in components. `redirectURI` is required (the call throws `missing redirect uri`
without it) but unused. Don't register anything under **Post Logout Redirect URIs** for it: refresh-token logout never
redirects, so Authgear doesn't use that list. Pass the login redirect URI you already have.

## Settings page

`authgear.open(Page.Settings)` opens Authgear's account settings in a new tab, already signed in. Options:
`{ openInSameTab: true }`, `{ uiLocales: ["fr"] }`.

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
- The production host must serve `index.html` for `/auth-redirect` (history-mode fallback), or the redirect 404s.

## Common errors

| Symptom | Cause / fix |
|---|---|
| CORS error in the console when Login is clicked | Wrong `VITE_AUTHGEAR_ENDPOINT`, or the redirect URI isn't under **Authorized Redirect URIs** |
| `invalid_grant` from `finishAuthentication()` | The code was exchanged twice, e.g. a reload on `/auth-redirect?code=...`. Navigate away with `router.replace` |
| Returning user shows as logged out after a reload | The delegate was set after `configure()`; create the user state before `configure()` |
| `undefined` endpoint / client ID | `.env` missing, a name without the `VITE_` prefix, or the dev server not restarted |
| Page stays on the logged-in view after Log out | `logout()` threw before clearing (revoke failed) or had no token to clear. Use `force: true` and reload at `/` in `finally` |
| `AuthgearError: missing redirect uri` | `logout()` called without `redirectURI` |

## Sources

- https://docs.authgear.com/get-started/single-page-app/vue
- https://github.com/authgear/authgear-example-vue
- SDK reference: https://authgear.github.io/authgear-sdk-js/docs/web/
