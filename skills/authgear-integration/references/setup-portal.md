# Set up the Authgear application in the Portal

This is the fallback. Recommend [connecting the Portal MCP server](setup-mcp.md#connect-it) first, so that you make the
changes and the user only approves them. Use these steps when the user prefers the Portal, connecting fails, or MCP
can't do the step (client secrets, machine-to-machine apps). The user does them, then gives you the client ID and endpoint only.

## Project

1. Sign in at https://portal.authgear.com (or the user's self-hosted Portal).
2. Create a project, or pick an existing one.

The project's **endpoint** is its public origin, e.g. `https://myapp.authgear.cloud` (no trailing slash). It's shown on
each application's Quick Start and Settings tabs.

## Create the application

1. Go to **Applications** > **Client Applications**, then click **Add Application**.
2. On **New Application**, enter a **Name** and pick the card for the framework:

   | Section | Cards | Type created |
   |---|---|---|
   | Website | React, Vue, Angular, Next.js, Other SPAs (plain JavaScript) | Single-page app |
   | Website | Express.js, Python (Flask), PHP (Laravel), Java (Spring Boot), ASP.NET Core MVC | Regular web app (see step 3) |
   | Mobile · Desktop | React Native, iOS, Android, Flutter, Ionic | Mobile app |
   | Other | Other OIDC/SAML compatible | Confidential client |

   Plain PHP: pick **Other OIDC/SAML compatible** (as the PHP guide does). It creates the same kind of client as
   **PHP (Laravel)** with OIDC tokens. Next.js uses the **Next.js** card: a single-page-app client with no secret.
3. Regular web app only: under **How does your backend authenticate users with Authgear?** keep
   **OIDC tokens (recommended)**. Choose **Cookie session via reverse proxy** only if the app sits behind nginx and
   uses the resolver ([backend-resolver.md](backend-resolver.md)).
4. Click **Create application**. The application opens on its **Quick Start** tab.

**Machine-to-machine** (on the same page; "Server-to-server access (client credentials)") is for service-to-service
calls and needs an API resource first. It is not used for signing users in.

## Redirect URIs, client ID and endpoint

**Single-page app and mobile app:** on the **Quick Start** tab,

1. Under **Set Authorized Redirect URI**, click **Add to Authorized Redirect URIs** if the URI shown is the one the
   app uses (the starter apps' defaults, listed in each framework reference). The badge turns to **Authorized**.
   Otherwise add the app's URI on the **Settings** tab under **Authorized Redirect URIs**, then **Save**.
2. Copy the **Client ID** and **Endpoint** from the Quick Start tab (**Update Environment Variables** or
   **Configure the application**).
3. Leave **Post Logout Redirect URIs** alone. Logout in these apps only revokes the refresh token and never redirects
   through Authgear, so the list isn't used. (Next.js too: its post-logout redirect happens inside the app.)

**Regular web app (OIDC tokens):** on the **Settings** tab,

1. **Basic Info**: copy **Client ID** and **Endpoint**.
2. **Client Secrets**: the user clicks **Reveal**, copies the secret, and pastes it into the app's environment file
   or secret store themselves. It must not go into the chat or source control. Continue once they say it's set.
3. **URIs**: replace `http://localhost/after-authentication` under **Authorized Redirect URIs** with the app's callback
   URL. Click **More options** and add the page users return to after logout under **Post Logout Redirect URIs**.
4. Click **Save**.

### Replace an exposed client secret

If the secret was pasted into a chat, committed or logged, the user replaces it on the application's **Settings** tab:

1. **Client Secrets**: click **Create new secret**, and put the new secret in the app's environment.
2. Restart the app and check that login works.
3. Delete the old secret. This can't be undone, and anything still using it stops working.

## Backend API that validates access tokens

The backend uses the frontend application's tokens; it needs no application of its own.

1. Open the frontend's application (the SPA or mobile app) and its **Settings** tab.
2. Make sure **Issue JWT as access token** is on (new applications have it on), then **Save**.

Cookie-based sessions can't be validated as JWTs; see [backend-resolver.md](backend-resolver.md).

## After a change

Changes apply after **Save**. If login fails with a redirect URI error, compare the URI the app sends with the list
on the Settings tab character by character (scheme, host, port, path, trailing slash).
