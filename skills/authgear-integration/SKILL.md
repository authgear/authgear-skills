---
name: authgear-integration
description: Add Authgear sign-in to an app, or protect an API with Authgear tokens. Covers single-page apps (React, Vue, Angular, plain JavaScript), mobile apps (iOS, Android, Flutter, React Native, Ionic/Capacitor), regular web apps (Express, Flask, Laravel, PHP, ASP.NET Core, Spring Boot, Next.js), and backend APIs (JWT validation in Python, Node.js, Go, Java, PHP, ASP.NET; NestJS; nginx resolver for cookie sessions). Use when the user asks to "add login/authentication", "integrate Authgear", "add sign in/sign up/logout", "protect routes", "validate Authgear JWTs/access tokens", "secure my API", or mentions an Authgear SDK (@authgear/web, @authgear/react-native, @authgear/capacitor, @authgear/nextjs, @authgear/nestjs, flutter_authgear, authgear-sdk-ios, com.authgear:android-sdk). Can create the Authgear application itself when the Authgear Portal MCP server is connected.
---

# Authgear integration

Adds Authgear authentication to the user's existing project, following the official guides and starter apps.
Every reference was checked against the current SDKs and starter apps; prefer its code over what you remember of
Authgear, which may be out of date.

## Secrets and tokens

Client secrets, access tokens, refresh tokens and passwords stay with the user and never enter the conversation.

- Write config files with a placeholder for the secret (e.g. `AUTHGEAR_CLIENT_SECRET=<client secret>`). The user
  replaces it in their own editor and tells you when it's done.
- Test signed-in calls through the running app, where the SDK attaches the token. The user runs any command that needs
  a token or secret in their own terminal, and tells you only the status code or error.
- To check that a secret is set, test that the variable is non-empty; don't print it or open the file that holds it.
- If the user pastes a secret anyway, don't repeat or use it. Ask them to replace it
  ([setup-portal.md](references/setup-portal.md#replace-an-exposed-client-secret)) and put the new one in the config
  themselves.

## Workflow

### 1. Detect what you're integrating

Read the project files and pick **one** reference. If the repo has several apps (e.g. a React frontend and an Express
API), handle each and say which reference you use for which.

| Signal | App type | Reference |
|---|---|---|
| `package.json` with `react` + `vite` (no `next`) | SPA | [spa-react.md](references/spa-react.md) |
| `package.json` with `vue` | SPA | [spa-vue.md](references/spa-vue.md) |
| `angular.json` | SPA | [spa-angular.md](references/spa-angular.md) |
| Static HTML/JS, no framework | SPA | [spa-javascript.md](references/spa-javascript.md) |
| `package.json` with `next` | Web app | [web-nextjs.md](references/web-nextjs.md) |
| `package.json` with `express` serving pages, or a new Node.js server that should sign users in | Web app | [web-express.md](references/web-express.md) |
| Python with `flask` serving pages | Web app | [web-flask.md](references/web-flask.md) |
| `composer.json` with `laravel/framework` | Web app | [web-laravel.md](references/web-laravel.md) |
| `composer.json`, plain PHP | Web app | [web-php.md](references/web-php.md) |
| `*.csproj` with ASP.NET Core MVC/Razor | Web app | [web-aspnet-core.md](references/web-aspnet-core.md) |
| `pom.xml`/`build.gradle` with Spring Boot web pages | Web app | [web-spring-boot.md](references/web-spring-boot.md) |
| `*.xcodeproj`, Swift, no React Native/Flutter | Mobile | [mobile-ios.md](references/mobile-ios.md) |
| `build.gradle(.kts)` + `AndroidManifest.xml`, no RN/Flutter | Mobile | [mobile-android.md](references/mobile-android.md) |
| `pubspec.yaml` with `flutter` | Mobile | [mobile-flutter.md](references/mobile-flutter.md) |
| `package.json` with `react-native` | Mobile | [mobile-react-native.md](references/mobile-react-native.md) |
| `package.json` with `@capacitor/core` (Ionic) | Mobile | [mobile-ionic.md](references/mobile-ionic.md) |
| An API that receives `Authorization: Bearer` tokens | Backend | [backend-jwt.md](references/backend-jwt.md) |
| NestJS API | Backend | [backend-nestjs.md](references/backend-nestjs.md) |
| App behind nginx using Authgear cookie sessions | Backend | [backend-resolver.md](references/backend-resolver.md) |

How to tell a **web app** from a **backend API**: a web app renders pages and signs the user in itself (it redirects
to Authgear and handles the callback). A backend API only receives tokens from a frontend or mobile app and validates
them. When unsure, ask.

### 2. Set up the Authgear application

You need the **endpoint** (e.g. `https://myapp.authgear.cloud`) and a **client ID**; regular web apps other than
Next.js also need a **client secret**. Backend APIs need only the endpoint, plus "Issue JWT as access token" on the frontend's application.

- If the Authgear Portal MCP server is connected (tools `list_projects`, `get_project_config`,
  `update_project_config`), follow [setup-mcp.md](references/setup-mcp.md): it creates the application and registers
  the redirect URIs. If the user asks, it can also rename or delete an application, and change login methods,
  public signup or authentication flows. It changes only the Authgear project the user picks, and only after they
  approve the exact YAML change.
- If it isn't connected and something in Authgear must be created or changed, **recommend connecting it** before giving
  any Portal steps ([Connect it](references/setup-mcp.md#connect-it)). Ask once, with two options: "Connect the
  Authgear MCP server (Recommended)", where you make the changes and the user approves each one; or "I'll do it in the
  Portal". If the only thing needed is a step MCP can't do, such as creating a regular web app with a client secret,
  skip this question and give the Portal steps.
- Use the Portal steps in [setup-portal.md](references/setup-portal.md) only when the user picks the Portal,
  connecting fails, or MCP can't do the step (client secrets, machine-to-machine apps). Wait for the client ID and
  endpoint. A client secret goes straight from the Portal into the user's config, not to you.
- If the user already has a client ID and endpoint and nothing needs changing, use those; no connection is needed.

Register the redirect URI the framework reference uses (each lists the local default). Never invent a client ID or
endpoint; use placeholders until the user gives real values.

### 3. Implement, following the reference

Work through the reference's sections in order, from Requirements and Install to Platform setup.

- Check the project meets **Requirements** first (SDK, runtime, OS and toolchain versions). If it doesn't, tell the
  user what to upgrade instead of forcing an older SDK.
- Adapt the snippets to the project's existing structure (router, state management, folder layout) rather than
  pasting a second app beside it. Keep the SDK calls, option names and config keys exactly as written.
- Put the client ID, endpoint and redirect URI in the project's config the way the reference shows (env vars for
  web, constants or build config for mobile). Never commit a client secret.

For features across frameworks (protected routes, profile page, roles, calling your own API, the user settings page)
see [common-patterns.md](references/common-patterns.md).

### 4. Verify

1. Build or typecheck the project with its own commands and fix errors.
2. Tell the user how to test: start the app, log in, confirm the logged-in state and user info, open the settings
   page, call a protected API if there is one. Then click Log out: the logged-out screen must appear without a manual
   refresh, and still be there after one (after an app restart on mobile).
3. For a backend: a request with a valid access token from the frontend succeeds; no token, an expired token, or a
   token for another audience gets 401.

If something fails, check the reference's **Common errors** first.

## Facts that are easy to get wrong

- Access tokens are JWTs only when **Issue JWT as access token** is on for the application that gets them (on by
  default for new applications).
- In an access token, `aud` is the project endpoint, or the API resource URI when the app requested a `resource`. The
  client ID is in `client_id`, not `aud`.
- Roles are in `https://authgear.com/claims/user/roles`.
- There is no password grant. Get test tokens by logging in through the app.
- Machine-to-machine applications are for service-to-service calls (client credentials). A backend that validates the
  tokens of your own frontend doesn't need one.
- **Post Logout Redirect URIs** are only for regular web apps (and SPAs on cookie sessions), whose logout goes
  through Authgear's end-session endpoint. Don't register one for a SPA or mobile app on refresh-token sessions, or
  for Next.js: their logout never redirects through Authgear.
- Cookie sessions can't be validated as JWTs; use the resolver ([backend-resolver.md](references/backend-resolver.md)).

## Sources

- Docs: https://docs.authgear.com/get-started (append `.md` to a page URL for Markdown)
- Starter apps: https://github.com/authgear?q=authgear-example
- Portal: https://portal.authgear.com
