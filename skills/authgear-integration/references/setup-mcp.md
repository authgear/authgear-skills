# Set up the Authgear application through the Portal MCP server

The Authgear Portal MCP server lets you read and replace a project's `authgear.yaml`. Use it to create the
application and register redirect URIs, so the user doesn't copy values from the Portal by hand. This is the
recommended way to change Authgear settings. If it isn't connected, recommend [connecting it](#connect-it). Follow
[setup-portal.md](setup-portal.md) only if the user prefers the Portal, connecting fails, or MCP can't do the step.

Spec, for the current tools, inputs and errors:
https://raw.githubusercontent.com/authgear/authgear-server/main/docs/specs/portal-mcp.md

## Scope and limits

This changes one thing: the `authgear.yaml` of the Authgear project the user picks. It doesn't change system settings,
services or anything else on the user's machine.

Through MCP, make only these changes:

- Add a client to `oauth.clients` for each app being integrated.
- On an existing client, edit `name`, `redirect_uris`, `post_logout_redirect_uris` or `issue_jwt_access_token`.
- Delete a client, when the user asks for it by name ([Delete a client](#delete-a-client)).
- Change login methods and 2FA, when the user asks ([Change login methods](#change-login-methods)).
- Turn public signup off or on, when the user asks ([Turn public signup off or on](#turn-public-signup-off-or-on)).
- Add a flow to `authentication_flow`, or edit one, when the user asks to change how people sign up, log in, reset
  their password or confirm their identity ([Change an authentication flow](#change-an-authentication-flow)).

Never delete a whole flow: if it's named `default`, Authgear generates a replacement, so deleting it doesn't turn
anything off. To stop signups, turn public signup off instead. The user makes every other change in the Portal.

## Approve, apply, check

Every `update_project_config` call follows these steps:

1. **Read.** Call `get_project_config` right before editing. Keep the original YAML and its `checksum`.
2. **Ask.** Mention any comment in the YAML about the lines you're changing (e.g. "ask Kim first"). Show the project ID and the exact YAML lines to add or change, and wait for a clear yes. Each update needs
   its own approval.
3. **Apply.** Send the original text with only the approved lines changed, plus the checksum. Keep the order,
   formatting and every other key; don't re-serialize the document.
4. **Check.** Read the config again and compare it with the original. Only the approved lines should differ. If
   anything else does, show the user the difference and offer to restore the original.

On a checksum conflict, someone else changed the config: start again from step 1. On a validation error, the message
names the JSON pointer of the bad value; if it is in your change, fix it and ask again, otherwise stop and tell the
user.

## Detect it

Look for tools named `list_projects`, `get_project_config` and `update_project_config` whose descriptions mention
Authgear projects and `authgear.yaml`. The client may prefix them (e.g. `mcp__authgear-portal__get_project_config`).

- Reading needs the `projects:read` scope; `update_project_config` also needs `projects:write`.
- On an authorization error, ask the user to re-authorize the server in their agent (e.g. `/mcp` in Claude Code), or
  fall back to the Portal for that step.

## Connect it

Recommend this when the tools above are missing and the task needs an Authgear change. Tell the user what they get: you
make the changes and they approve each one, with no copying between the Portal and the project.

If you can't tell how the skill was installed, give both of the first two options.

- **Installed as the Authgear plugin:** the server is already added and only needs sign-in. In Claude Code, `/mcp` →
  the Authgear server → Authenticate. In Codex, `codex mcp login authgear-portal`.
- **Otherwise, add it first.** In Claude Code:
  `claude mcp add --transport http authgear-portal https://portal.authgear.com/api/mcp`, then `/mcp` → Authenticate.
  Other agents: add a remote MCP server with that URL (Streamable HTTP, OAuth sign-in), following the agent's docs.
- **Self-hosted Authgear:** the URL is the Portal origin + `/api/mcp`, if the operator has enabled it.

The user signs in and approves the access in their browser. Then check that the tools are available. Some agents load a
new server only after a restart; if so, tell the user to restart and ask again. If the user declines or connecting
fails, use the Portal steps and don't offer MCP again in this session.

## Pick the project

Call `list_projects`. It returns `project_id` and `public_origin` for each project.

- One project: use it and say which.
- Several: ask the user, one option per project (label = project ID, description = public origin).
- None: ask the user to create a project at https://portal.authgear.com.

The project's **endpoint** is its `public_origin` (no trailing slash).

## What the MCP server can and cannot do

| App type | Through MCP | Needs the Portal |
|---|---|---|
| Single-page app, Next.js (`spa`) | Create the client, set redirect URIs | — |
| Mobile app (`native`) | Create the client, set redirect URIs | — |
| Regular web app with tokens (`confidential`) | Change redirect URIs of an existing client | Creating it: the client secret is generated by the Portal |
| Regular web app with cookies (`traditional_webapp`) | Create the client, set redirect URIs | nginx/resolver setup is on the user's side |
| Backend API validating frontend tokens | Turn on `issue_jwt_access_token` on the frontend's client | — |
| Machine-to-machine (`m2m`) | — | Creating it: needs an API resource and a generated secret |

Secrets (`authgear.secrets.yaml`) cannot be read or set through MCP. A config change that needs a new secret is
rejected. For those steps, send the user to the Portal (see setup-portal.md) and continue once they confirm.

## Create a client

1. Append to `oauth.clients` a client with the same fields the Portal sets for that type. Generate `client_id` as 16
   random lowercase hex characters, and check it isn't already used.

   Single-page app or Next.js:
   ```yaml
   - client_id: 0a1b2c3d4e5f6a7b
     name: My React App
     x_application_type: spa
     x_framework: react        # react | vue | angular | nextjs | other-spa
     redirect_uris:
       - http://localhost:4000/auth-redirect
     grant_types: [authorization_code, refresh_token]
     response_types: [code, none]
     issue_jwt_access_token: true
   ```

   Mobile app:
   ```yaml
   - client_id: 0a1b2c3d4e5f6a7b
     name: My iOS App
     x_application_type: native
     x_framework: ios          # ios | android | flutter | react-native | ionic
     redirect_uris:
       - com.example.myapp://host/path
     grant_types: [authorization_code, refresh_token]
     response_types: [code, none]
     issue_jwt_access_token: true
   ```

   Regular web app with cookie sessions (`traditional_webapp`) uses the single-page-app shape with that type.

   Add `post_logout_redirect_uris` only for regular web apps (OIDC or cookie) and SPAs using cookie sessions: their
   logout redirects through Authgear's end-session endpoint. SPAs and mobile apps with refresh-token sessions (the
   default in every reference here) and Next.js never use it.

2. Follow [Approve, apply, check](#approve-apply-check).
3. Give the user the client ID and endpoint you used, and write them to the app's config (see the framework reference).

Use the redirect URIs the framework reference lists for local development. Add production URIs when the user gives
them.

## Change an existing client

Find the client by `client_id` in `oauth.clients`, then follow [Approve, apply, check](#approve-apply-check).

For a backend API that validates the frontend's access tokens, set `issue_jwt_access_token: true` on the frontend's
client. The backend needs no client of its own.

To rename a client, change only its `name`. The `client_id` stays the same, so apps keep working.

## Delete a client

Delete only the client the user asked about; never suggest it as cleanup. Ask for this on its own, not together with
other changes, and wait for a yes to this deletion. An earlier yes to something else doesn't count.

In the question, name the client (`name`, `client_id`, type and redirect URIs) and explain:

- Every app that uses this client ID stops working: nobody can log in to it, and people already signed in are signed
  out once their access token expires, because it can't be refreshed.
- Access tokens already issued stay valid until they expire. Deleting the client doesn't revoke them.
- User accounts aren't deleted, and other clients aren't affected.
- To undo it, the same entry with the same `client_id` must be added back. A client with a secret may need a new one
  from the Portal.

Also say what you can't see: whether a live app still uses it. Point out any sign that one does, such as a production
redirect URI or a comment in the YAML. Then follow [Approve, apply, check](#approve-apply-check), removing only that
entry, and show the removed YAML so the user can keep it.

If the client is mentioned elsewhere in the config, say so and include those lines in the change.

## Change login methods

These settings apply to every app in the project. Look up each key before changing it
(https://docs.authgear.com, or `pkg/lib/config/authentication.go` and `identity.go` in
https://github.com/authgear/authgear-server):

| To change | Edit |
|---|---|
| Which kinds of login are on (email/phone/username, social login, passkey, …) | `authentication.identities` |
| Email, phone or username | `identity.login_id.keys` |
| Password, one-time code or passkey | `authentication.primary_authenticators` |
| Whether phone codes go by SMS or WhatsApp (default: WhatsApp first, then SMS) | `authenticator.oob_otp.sms.phone_otp_mode` |
| 2FA methods, and whether 2FA is required | `authentication.secondary_authenticators`, `authentication.secondary_authentication_mode`, `authentication.secondary_authentication_grace_period` |

- **A key that isn't in the YAML has a default, and setting it replaces the whole default.** For example, without
  `identity.login_id.keys`, email login is on; setting it to only `phone` turns email off. Look up the default and list
  every method that should stay.
- A new login method doesn't let people sign up with it if the project defines its own signup flow. Say so, and ask
  whether sign-up should change too.
- Adding a social login provider needs its client secret, so the user adds it in the Portal.
- If the project defines its own flows under `authentication_flow`, these settings don't change those flows' steps.
  Check whether the flow needs the same change ([below](#change-an-authentication-flow)), and show both together.
- When you ask for approval, also say who is affected. Removing a method locks out users who have no other way to log
  in.
- **Requiring 2FA locks out every user who hasn't set it up**, unless a grace period is on; with it, they set it up at
  their next login. This applies to `secondary_authentication_mode: required` and to a non-optional 2FA step in a login
  flow. Put the grace period in the same change:
  ```yaml
  authentication:
    secondary_authentication_grace_period:
      enabled: true      # optional end_at: an RFC 3339 time; without it, there is no deadline
  ```
  Leave it out only if the user says so after hearing who is locked out. The flow spec's `enrollment_allowed` isn't in
  the server's schema; don't use it.

## Turn public signup off or on

Set `authentication.public_signup_disabled` (default `false`;
[docs](https://docs.authgear.com/authentication-and-access/authentication/disable-public-signup.md)):

```yaml
authentication:
  public_signup_disabled: true
```

When you ask for approval, say what it does:

- **Off (`true`):** nobody can create their own account in any app in the project, including through social login or a
  signup flow the project defines. Existing users log in as before. New users are added in the Portal or through the
  Admin API.
- **On (`false`):** anyone who can reach the login page can create an account, in every app in the project.

If the app has its own Sign up button, offer to remove it when signup is off.

## Change an authentication flow

Flows define the steps of signup, login, password reset and reauthentication. A mistake can lock users out or weaken
login, and a flow is shared by every app that uses it, not only the one being integrated.

1. Read the sources before drafting; don't write a flow from memory:
   - Concepts and examples:
     https://raw.githubusercontent.com/authgear/authgear-server/main/docs/specs/authentication-flow.md
   - Schema (step types and required keys):
     https://raw.githubusercontent.com/authgear/authgear-server/main/pkg/lib/config/authentication_flow.go
2. Find the flow under `authentication_flow` by type and `name`.
   - **It's there:** edit only the steps the user asked about.
   - **No flow of that type is named `default`:** Authgear generates `default` from the project's other settings (login
     methods, 2FA, verification). If [changing login methods](#change-login-methods) gives the result the user wants,
     do that instead; no flow is needed. Otherwise, draft the full flow from the matching `generate_config_*.go` in
     https://github.com/authgear/authgear-server/tree/main/pkg/lib/authenticationflow/declarative, so that it keeps
     today's behaviour apart from the requested change.
3. Follow [Approve, apply, check](#approve-apply-check). When you ask, also say in plain words:
   - what users will see change;
   - that it affects every app in the project that uses this flow;
   - if you're adding a `default` flow: it replaces the generated one, and later changes to login methods or 2FA
     settings won't update it;
   - if it removes a security step (2FA, verification, an account status check): that it makes login weaker;
   - if it adds a required step: what happens to existing users who haven't set it up. For 2FA, include the grace
     period from [Change login methods](#change-login-methods).
4. Ask the user to test the changed flow in a private window, staying signed in to the Portal so they can undo it.
   Offer to restore the original.

If the project uses a Custom UI (`ui.custom_ui_endpoints`, or `x_custom_ui_uri` on a client), a changed flow can need
screens it doesn't have. Say so before asking for approval, and suggest the `authgear-build-custom-ui` skill to update it.

## Rules

- Never write the MCP server URL, the checksum or any token into the user's project.
- Before explaining any other `authgear.yaml` setting, look it up in the docs
  (https://docs.authgear.com) or the specs; don't guess what a key does from its name.
