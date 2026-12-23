# Angular

`@authgear/web` in a standalone Angular app (no `NgModule`), signals for state. Token session
(`sessionType: "refresh_token"`); see `spa-javascript.md` → "Session type" for when to use `"cookie"` instead.

## Requirements

- `@authgear/web` 7.3.0.
- Angular 20+ (`provideBrowserGlobalErrorListeners()` needs 20, `provideAppInitializer()` needs 19). The starter is
  Angular 22, standalone components, zoneless change detection, TypeScript 6, Node 24.
- Dev server on port 4000 (`"start": "ng serve --port 4000"`), matching the registered redirect URI.

New project: `npm install -g @angular/cli && ng new my-app --routing --defaults`. Newer CLIs name files `home.ts` /
class `Home` instead of `home.component.ts` / `HomeComponent`; the code is the same, match your names.

## Install

```bash
npm install --save-exact @authgear/web
```

## Configure

Values come from the Portal: **Applications → the app (Angular card) → Quick Start → Update Environment Variables**
(or `setup-mcp.md`). Register the redirect URI (`http://localhost:4000/auth-redirect` in dev) under
**Authorized Redirect URIs**.

Angular has no runtime env vars; the values are inlined at build time from `src/environments/environment.ts`:

```ts
export const environment = {
  authgearEndpoint: "https://myapp.authgear.cloud",
  authgearClientID: "<CLIENT_ID>",
  authgearRedirectURI: "http://localhost:4000/auth-redirect",
};
```

The starter generates this file from `.env` with `scripts/generate-env.mjs`, which runs before `npm start`,
`npm run build` and `npm test` (`prestart` / `prebuild` / `pretest`), and ignores the generated file in git. Its
`.env.template` has `NG_APP_AUTHGEAR_ENDPOINT` and `NG_APP_AUTHGEAR_CLIENT_ID`; add
`NG_APP_AUTHGEAR_REDIRECT_URL` (read it in the script as `authgearRedirectURI`) instead of hard-coding the redirect
URI. In an existing project, use its own environment files (`ng generate environments`) with the same three fields.
These values are public; never put secrets there.

`src/app/app.config.ts`: configure in an app initializer, so no route renders before the SDK is ready.

```ts
import {
  ApplicationConfig,
  inject,
  provideAppInitializer,
  provideBrowserGlobalErrorListeners,
} from '@angular/core';
import { provideRouter } from '@angular/router';
import authgear from '@authgear/web';

import { routes } from './app.routes';
import { environment } from '../environments/environment';
import { UserService } from './services/user.service';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideRouter(routes),
    // Routes render only after configure() resolves.
    provideAppInitializer(async () => {
      inject(UserService); // sets the delegate before configure()
      try {
        await authgear.configure({
          endpoint: environment.authgearEndpoint,
          clientID: environment.authgearClientID,
          sessionType: 'refresh_token',
        });
      } catch (e) {
        // Render logged out instead of blocking bootstrap.
        console.error('Authgear configure() failed', e);
      }
    }),
  ],
};
```

## Logged-in state and user info

`src/app/services/user.service.ts`:

```ts
import { Injectable, effect, signal } from '@angular/core';
import authgear, { SessionState, type UserInfo } from '@authgear/web';

@Injectable({ providedIn: 'root' })
export class UserService {
  // Signals, so zoneless change detection sees updates made in SDK callbacks.
  readonly isLoggedIn = signal(false);
  // null while logged out, or until fetchUserInfo() resolves.
  readonly userInfo = signal<UserInfo | null>(null);

  constructor() {
    // Must run before authgear.configure(), which reports the stored session
    // through this delegate.
    authgear.delegate = {
      onSessionStateChange: (container) => {
        this.isLoggedIn.set(
          container.sessionState === SessionState.Authenticated
        );
      },
    };

    effect(() => {
      this.userInfo.set(null);
      if (!this.isLoggedIn()) return;
      authgear.fetchUserInfo().then(
        (info) => this.userInfo.set(info),
        // A revoked session makes the SDK switch to NO_SESSION via the delegate.
        (e) => console.error(e)
      );
    });
  }
}
```

- `inject(UserService)` in the initializer creates the service, and so sets the delegate, before `configure()`.
  Without it, a returning user shows as logged out.
- `sessionState` is local: a revoked session reads `AUTHENTICATED` until `fetchUserInfo()` (or any token refresh)
  fails, which then switches it to `NO_SESSION`.
- `UserInfo` fields: `sub`, `email`, `emailVerified`, `phoneNumber`, `preferredUsername`, `name`, `picture`, `roles`,
  `customAttributes`, `isAnonymous`, `raw`, and more.

Route guard, `src/app/auth.guard.ts`:

```ts
import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { UserService } from './services/user.service';

export const authGuard: CanActivateFn = () => {
  if (inject(UserService).isLoggedIn()) return true;
  // "/" shows the Login button. Use any route that exists in your app.
  return inject(Router).parseUrl('/');
};
```

Routes, `src/app/app.routes.ts` (the root component template is `<router-outlet></router-outlet>` with
`imports: [RouterOutlet]`):

```ts
import { Routes } from '@angular/router';
import { HomeComponent } from './home/home.component';
import { AuthRedirectComponent } from './auth-redirect/auth-redirect.component';
import { ProfileComponent } from './profile/profile.component';
import { authGuard } from './auth.guard';

export const routes: Routes = [
  { path: '', component: HomeComponent },
  { path: 'auth-redirect', component: AuthRedirectComponent },
  { path: 'profile', component: ProfileComponent, canActivate: [authGuard] },
];
```

Profile page, `src/app/profile/profile.component.ts`:

```ts
import { Component, inject } from '@angular/core';
import { UserService } from '../services/user.service';

@Component({
  selector: 'app-profile',
  template: `
    @if (user.userInfo(); as info) {
      <dl>
        <dt>User ID</dt>
        <dd>{{ info.sub }}</dd>
        <dt>Email</dt>
        <dd>{{ info.email ?? '-' }}</dd>
      </dl>
    } @else {
      <p>Loading…</p>
    }
  `,
})
export class ProfileComponent {
  readonly user = inject(UserService);
}
```

## Log in

The redirect page, `src/app/auth-redirect/auth-redirect.component.ts`:

```ts
import { Component, OnInit, inject } from '@angular/core';
import { Router } from '@angular/router';
import authgear from '@authgear/web';

@Component({
  selector: 'app-auth-redirect',
  template: '<p>Signing in…</p>',
})
export class AuthRedirectComponent implements OnInit {
  private readonly router = inject(Router);

  ngOnInit(): void {
    authgear
      .finishAuthentication()
      .catch((e) => console.error(e))
      .finally(() => this.router.navigate([''], { replaceUrl: true }));
  }
}
```

Login, logout and settings, `src/app/home/home.component.ts`:

```ts
import { Component, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import authgear, { Page, PromptOption } from '@authgear/web';
import { UserService } from '../services/user.service';
import { environment } from '../../environments/environment';

@Component({
  selector: 'app-home',
  imports: [RouterLink],
  templateUrl: './home.component.html',
  styleUrl: './home.component.css',
})
export class HomeComponent {
  readonly user = inject(UserService);

  login(): void {
    authgear
      .startAuthentication({
        redirectURI: environment.authgearRedirectURI,
        prompt: PromptOption.Login,
      })
      .catch((e) => console.error(e));
  }

  async logout(): Promise<void> {
    try {
      // force: clear the local session even if revoking the token fails.
      await authgear.logout({ force: true, redirectURI: window.location.origin + '/' });
    } catch (e) {
      console.error(e);
    } finally {
      // Logout never navigates. Reload at "/" so every component starts logged out.
      window.location.replace('/');
    }
  }

  openSettings(event: MouseEvent): void {
    event.preventDefault();
    authgear.open(Page.Settings).catch((e) => console.error(e));
  }
}
```

`src/app/home/home.component.html`:

```html
@if (!user.isLoggedIn()) {
  <button type="button" (click)="login()">Log in</button>
} @else {
  <p>Signed in as {{ user.userInfo()?.email ?? user.userInfo()?.sub ?? '…' }}</p>
  <a routerLink="/profile">Profile</a>
  <a href="#" (click)="openSettings($event)">User settings</a>
  <button type="button" (click)="logout()">Log out</button>
}
```

`prompt` takes the `PromptOption` enum, not the string `'login'`.

## Log out

In `HomeComponent` above. With `"refresh_token"`, `logout()` never navigates, and the page can look stuck afterwards:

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
`{ openInSameTab: true }`, `{ uiLocales: ['fr'] }`.

## Call your API

`authgear.fetch()` adds `Authorization: Bearer <token>` and refreshes the token when it has expired:

```ts
import { Injectable } from '@angular/core';
import authgear from '@authgear/web';

@Injectable({ providedIn: 'root' })
export class ApiService {
  async getProfile(apiBase: string): Promise<unknown> {
    const res = await authgear.fetch(`${apiBase}/api/profile`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }
}
```

With `HttpClient`, an interceptor; register it with `provideHttpClient(withInterceptors([authInterceptor]))`:

```ts
import { HttpInterceptorFn } from '@angular/common/http';
import { from, switchMap } from 'rxjs';
import authgear from '@authgear/web';

// Only attach the token to your own API, never to third-party hosts.
export const API_BASE = 'https://api.example.com';

export const authInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.startsWith(API_BASE)) return next(req);
  return from(authgear.refreshAccessTokenIfNeeded()).pipe(
    switchMap(() => {
      const token = authgear.accessToken;
      return next(
        token ? req.clone({ setHeaders: { Authorization: `Bearer ${token}` } }) : req
      );
    })
  );
};
```

The API validates the token as in `backend-jwt.md`; turn on **Issue JWT as access token** for this app first
(`setup-portal.md`).

## Platform setup

- Register each redirect URI exactly: `http://localhost:4000/auth-redirect` for dev, plus the production URL.
- The production host must serve `index.html` for `/auth-redirect` (SPA fallback), or the redirect 404s.
- Unit tests rendering a component with `routerLink` need `providers: [provideRouter([])]` in `TestBed`.

## Common errors

| Symptom | Cause / fix |
|---|---|
| CORS error in the console when Login is clicked | Wrong endpoint, or the redirect URI isn't under **Authorized Redirect URIs** |
| Returning user shows as logged out after a reload | `UserService` was created after `configure()`; `inject(UserService)` first in the initializer |
| UI doesn't update after login/logout | State kept in plain fields; zoneless change detection needs signals |
| `invalid_grant` from `finishAuthentication()` | The code was exchanged twice, e.g. a reload on `/auth-redirect?code=...`. Navigate with `replaceUrl: true` |
| `NG0201: No provider found for ActivatedRoute` in tests | Add `provideRouter([])` to the test providers |
| Page stays on the logged-in view after Log out | `logout()` threw before clearing (revoke failed) or had no token to clear. Use `force: true` and reload at `/` in `finally` |
| `AuthgearError: missing redirect uri` | `logout()` called without `redirectURI` |

## Sources

- https://docs.authgear.com/get-started/single-page-app/angular
- https://github.com/authgear/authgear-example-angular
- SDK reference: https://authgear.github.io/authgear-sdk-js/docs/web/
