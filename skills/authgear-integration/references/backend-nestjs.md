# NestJS API

`@authgear/nestjs` validates Authgear JWT access tokens offline (OIDC discovery + JWKS, via `jose`) and gives you a
module, a guard and decorators. Resource server only: users log in through a frontend SDK, which calls this API with
`Authorization: Bearer <access token>`. Token sessions only; for cookie sessions use
[backend-resolver.md](backend-resolver.md).

## Requirements

- `@authgear/nestjs` 0.1.1 (peer deps: `@nestjs/common` and `@nestjs/core` 10 or 11, `reflect-metadata`, `rxjs` 7).
- NestJS 11. NestJS 12 (what `nest new` creates today) is outside the peer range: `npm install @authgear/nestjs`
  fails with `ERESOLVE`. Use NestJS 11, or install with `--legacy-peer-deps` (the guard works on 12.7 in testing).
- Node.js 22+ (the starter's `.tool-versions` pins 22).
- `@nestjs/config` 4 to read the environment.

## Prerequisites in Authgear

The API uses the frontend application's tokens; it needs no application of its own.

1. Turn on **Issue JWT as access token** for the frontend's application (SPA or mobile app). Opaque tokens are always
   rejected with 401.
   - Recommended: through the MCP server, set `issue_jwt_access_token: true` on that client
     ([setup-mcp.md](setup-mcp.md)).
   - In the Portal: open the application → **Settings** → **Access Token**, turn it on, then **Save**.
2. Note the **Endpoint** (e.g. `https://myapp.authgear.cloud`) and, optionally, the frontend's **Client ID**.

The SDK always expects `aud` = the endpoint. It cannot validate tokens bound to an API resource (frontend `resource`
option) or M2M tokens; use [backend-jwt.md](backend-jwt.md) for those.

## Install

```bash
npm install @authgear/nestjs @nestjs/config
```

## Configure

`.env` (names from the starter's `.env.example`):

```bash
AUTHGEAR_ENDPOINT=https://myapp.authgear.cloud   # required, no trailing slash
# AUTHGEAR_CLIENT_ID=<frontend client ID>        # optional: also require this client_id claim
# PORT=3000
```

The SDK compares `aud` with `endpoint` exactly as given: a trailing slash makes every token fail with 401.

`src/app.module.ts`. `global: true` registers the guard as `APP_GUARD`, so every route needs a token unless marked
`@Public()`:

```ts
import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { AuthgearModule } from '@authgear/nestjs';
import { AppController } from './app.controller';

@Module({
  imports: [
    ConfigModule.forRoot({ isGlobal: true }),
    AuthgearModule.forRootAsync({
      // Register AuthgearAuthGuard globally so every route is protected
      // unless explicitly marked with @Public().
      global: true,
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        endpoint: config.getOrThrow<string>('AUTHGEAR_ENDPOINT'),
        clientID: config.get<string>('AUTHGEAR_CLIENT_ID'),
      }),
    }),
  ],
  controllers: [AppController],
})
export class AppModule {}
```

Options (`forRoot()` or the `forRootAsync()` factory): `endpoint` (required), `clientID`, `global` (default
`false`), `jwksCacheMaxAge` (ms, default 5 min), `clockToleranceSeconds` (default 0). Static config:
`AuthgearModule.forRoot({ endpoint: '...', global: true })`.

The module runs discovery and fetches the JWKS on startup; if Authgear is unreachable the app does not start
(`TypeError: fetch failed`).

## Validate the token

The guard (`AuthgearAuthGuard`) does it per request:

- `Authorization: Bearer <token>`, else 401 `Missing bearer token`.
- Signature against the cached JWKS; an unknown `kid` refetches the JWKS (at most every 30 s).
- `iss` = the discovered issuer, `aud` = `endpoint`, `exp`/`iat` with `clockToleranceSeconds`.
- `client_id` = `clientID` when set.
- Any failure → 401 `Invalid bearer token`.

To verify a token elsewhere (WebSocket, queue), inject `AuthgearTokenService` and call `verifyToken(token)`.

## Protect a route

`src/app.controller.ts`:

```ts
import { Controller, Get, UseGuards } from '@nestjs/common';
import { CurrentUser, Public, type AuthgearClaims } from '@authgear/nestjs';
import { Roles, RolesGuard, rolesOf } from './roles.guard';

@Controller()
export class AppController {
  /** Public route — no token required (whitelisted via @Public()). */
  @Public()
  @Get('health')
  health() {
    return { status: 'ok' };
  }

  /** Protected route — requires a valid Authgear bearer token. */
  @Get('me')
  me(@CurrentUser() user: AuthgearClaims) {
    return {
      sub: user.sub,
      isVerified: user.isVerified,
      isAnonymous: user.isAnonymous,
      canReauthenticate: user.canReauthenticate,
      roles: rolesOf(user),
    };
  }

  /** Requires the "admin" role. */
  @Get('admin')
  @UseGuards(RolesGuard)
  @Roles('admin')
  admin(@CurrentUser('sub') sub: string) {
    return { sub };
  }
}
```

Without `global: true`, protect controllers or handlers with `@UseGuards(AuthgearAuthGuard)`.

## Read claims and roles

`@CurrentUser()` returns `AuthgearClaims`: `sub`, `iss`, `aud`, `clientID`, `isVerified`, `isAnonymous`,
`canReauthenticate`, and `raw` (the full payload). `@CurrentUser('sub')` returns one field.

Roles are not mapped; read `raw['https://authgear.com/claims/user/roles']`. `src/roles.guard.ts` (runs after the
global Authgear guard):

```ts
import {
  CanActivate,
  ExecutionContext,
  Injectable,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  AUTHGEAR_REQUEST_PROPERTY,
  type AuthgearClaims,
} from '@authgear/nestjs';

export const ROLES_CLAIM = 'https://authgear.com/claims/user/roles';

const ROLES_KEY = 'roles';
export const Roles = (...roles: string[]) => SetMetadata(ROLES_KEY, roles);

export function rolesOf(user: AuthgearClaims): string[] {
  const roles = user.raw[ROLES_CLAIM];
  return Array.isArray(roles) ? roles.filter((r) => typeof r === 'string') : [];
}

/** Runs after AuthgearAuthGuard; allows the request if the user has any of the roles. */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<string[] | undefined>(
      ROLES_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!required?.length) return true;
    const request = context
      .switchToHttp()
      .getRequest<{ [AUTHGEAR_REQUEST_PROPERTY]?: AuthgearClaims }>();
    const user = request[AUTHGEAR_REQUEST_PROPERTY];
    return !!user && rolesOf(user).some((role) => required.includes(role));
  }
}
```

A user without the role gets 403. Other claims (`scope`, `auth_time`, `amr`, hook-added claims) are in `raw`.

## Call it from the frontend

Enable CORS if the frontend is on another origin (`app.enableCors()` in `main.ts`, as the starter does), then send
the access token. With `@authgear/web` or `@authgear/react-native`, `authgear.fetch(url)` attaches it and refreshes
it when needed. The starter's `frontend/index.html` does this: register `http://localhost:8080/` as a redirect URI
on a single-page application, set `ENDPOINT` and `CLIENT_ID` in the file, serve it with
`python3 -m http.server 8080`, log in, then **Call /me**.

```bash
curl -i http://localhost:3000/health                                  # 200 {"status":"ok"}
curl -i http://localhost:3000/me                                      # 401 Missing bearer token
```

Test the signed-in case from the frontend: after login, `authgear.fetch("http://localhost:3000/me")` returns 200
`{"sub":"...",...}`. Authgear has no password grant. To inspect a token's claims, see "Test with a real token" in
[backend-jwt.md](backend-jwt.md).

## Common errors

| Symptom | Cause / fix |
|---|---|
| `npm error ERESOLVE ... peer @nestjs/common@"^10.0.0 \|\| ^11.0.0" from @authgear/nestjs@0.1.1` | NestJS 12 project: use NestJS 11 or `npm install --legacy-peer-deps` |
| App exits on start with `TypeError: fetch failed` | `AUTHGEAR_ENDPOINT` unreachable or wrong |
| 401 `Missing bearer token` | The request has no `Authorization: Bearer` header; send the token (e.g. `authgear.fetch`) |
| 401 `Invalid bearer token` for every token | Opaque token (turn on **Issue JWT as access token**), trailing slash in `AUTHGEAR_ENDPOINT`, resource-bound token, or `AUTHGEAR_CLIENT_ID` set to another app's client ID |

## Sources

- https://docs.authgear.com/get-started/backend-api/nestjs
- https://github.com/authgear/authgear-example-nestjs
- https://github.com/authgear/authgear-sdk-nestjs (API reference: https://authgear.github.io/authgear-sdk-nestjs/)
