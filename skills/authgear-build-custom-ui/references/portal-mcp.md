# Authgear Portal MCP server

The Authgear Portal can run an MCP server that lets an agent read and replace a project's `authgear.yaml` on the user's
behalf. If the user has it connected, use it instead of asking them to paste the config or change settings in the
Portal by hand. If it isn't connected, recommend connecting it once, at the start ([Connecting it](#connecting-it)); if the user declines,
use the [fallback](#fallback-the-portal-in-a-browser).

Spec (read it for the current tools, inputs and errors):
https://raw.githubusercontent.com/authgear/authgear-server/main/docs/specs/portal-mcp.md

## Detecting it

Look for tools named `list_projects`, `get_project_config` and `update_project_config`, whose descriptions mention
Authgear projects and `authgear.yaml`. The MCP client may prefix the names (e.g. `mcp__authgear__get_project_config`);
the server calls itself `authgear-portal`. Never write the server URL into the generated project.

- **Read** (`list_projects`, `get_project_config`) needs the `projects:read` scope. **Write** (`update_project_config`)
  needs `projects:read` and `projects:write`.
- If a call fails with an authorization error, ask the user to reconnect or re-authorize the server in their agent
  (e.g. `/mcp` in Claude Code). If they'd rather not, or the token lacks `projects:write`, fall back to the Portal path
  for that action.

## Connecting it

If the tools aren't there, offer it at step 1a before asking for the config, as the **recommended** option.
AskUserQuestion: "Connect the Authgear Portal MCP server (Recommended)", described as: the agent reads your config and
makes the needed changes itself, asking you before each change, so you don't copy or edit YAML by hand; or "Paste the
config instead", described as: you copy the config from the Portal now, and later apply any YAML changes in the Portal
yourself. If you have browser tools, add a third option, "Use the Portal in my browser": you read the config and make
the changes in the Portal's pages. Ask only this once, at the start: most agents can't add an MCP server in the middle of a session, so if the
user picks another option, use the Portal path for the rest of the run without offering MCP again. On "Connect", tell the user:

- **Server URL:** their Portal's address followed by `/api/mcp`. For Authgear Cloud the Portal is
  `https://portal.authgear.com`, so the URL is `https://portal.authgear.com/api/mcp`. Self-hosted: their own Portal's
  origin, and their operator must have enabled it (`authgear-portal internal mcp setup`, see the spec).
- **Transport:** Streamable HTTP. **Authorization:** OAuth. The agent opens a browser, they sign in with their Portal
  account and approve the scopes. Approve both, so the agent can make changes (`projects:write`) as well as read.
- **How to add it** in the agent they're using, for example:
  - Installed as the Authgear plugin: the server is already added and only needs sign-in (Claude Code: `/mcp` → the
    Authgear server → Authenticate; Codex: `codex mcp login authgear-portal`). If you can't tell, give this and the
    next option.
  - Claude Code: `claude mcp add --transport http authgear-portal https://portal.authgear.com/api/mcp` (they can run it in
    this session as `! claude mcp add …`), then `/mcp` → authgear-portal → Authenticate.
  - Other agents: their agent's docs for adding a remote (HTTP) MCP server; look them up if the user asks.

Then check that the tools are available. Some agents only load a new server after a restart; if so, tell the user to
restart and run the skill again (nothing has been built yet at step 1a). If connecting fails or the user gives up, fall
back to pasting the config.

## Fallback: the Portal in a browser

If MCP isn't connected and the user doesn't want to connect it, or it can't do the step, and you have browser tools,
offer to read the config and make the changes in the Portal for the user, using the Portal screens named in the step you're on.

- The [limits and confirmation rules](#changing-the-config) below apply here too; for a Portal form, show the field values instead of YAML. After saving, reload the page and check
  the result.
- The user signs in themselves. Work in a tab that you opened.
- The user handles every secret. Don't click **Reveal**, and don't read or screenshot a page while a secret is visible.

Without browser tools, or if the user prefers to do it, give them the Portal steps instead.

## Choosing the project

Call `list_projects`. It returns each `project_id` and `public_origin`.
- One project: use it and say which.
- Several: ask with AskUserQuestion, one option per project (label = project ID, description = public origin). With
  more than four, offer the four most likely (e.g. one whose origin the user mentioned) and let them type the ID under
  "Other".
- None: the account collaborates on no project. Ask the user to create one in the Portal or connect with another account. Creating a
  project is always the user's step, never yours, in the browser either.

Record the project ID in the manifest (`authgearProjectId`), so update runs don't ask again.

## Reading the config

`get_project_config` returns the stored `authgear.yaml` (not the effective config with defaults filled in) and a
`checksum`. That is exactly what step 1a asks the user to copy from Advanced → Edit Config, so use it as the config.
Read it again whenever the user says they changed something in the Portal, rather than asking them to paste it.

## Changing the config

This changes only the `authgear.yaml` of the project the user picked, nothing on the user's machine.

`update_project_config` replaces the **whole** file. Every change follows these rules:

1. **Only change what the Custom UI needs**, and only the kinds of change listed below. Never touch `id`, and never
   "tidy up" unrelated parts of the config.
2. **Read first.** Call `get_project_config` right before editing. Edit that text minimally (keep the order, formatting
   and every other key as they are); don't re-serialize the whole document.
3. **Confirm first.** Explain the change in plain words (e.g. "add a test client named *Custom UI (localhost)* that
   redirects to `http://localhost:5173/login`") and show the YAML diff of the changed part. Then ask with AskUserQuestion:
   "Apply it (Recommended)" / "Don't apply; I'll change it in the Portal". On the second answer, give the Portal steps. One confirmation can cover several changes made together. If the user already said yes to the change
   (e.g. "Add the flows" in step 1a, the step 6 test question, the step 8 deploy question), that answer is the confirmation: don't ask again, just show the diff.
4. **Write with the checksum** from the read. Then read the config again and compare it with the version from step
   2: only the confirmed lines should differ. If anything else does, show the user and offer to restore it. Tell the user
   what changed.
5. **On errors**, follow the tool's error text:
   - Checksum mismatch: someone else changed the config. Read it again, reapply the same edit, and ask again only if the
     edit itself had to change.
   - Validation error: fix it only if it's in your change. If it points elsewhere, stop and tell the user.
   - A secret is needed: secrets can't be set through MCP. Send the user to the Portal for that setting.
   - `custom ui is disallowed`: Custom UI isn't on their plan; ask them to contact Authgear support. Switching between
     the project's pages and a client's own URI doesn't get around it.

## What the agent may change through MCP

| Change | When | Notes |
|---|---|---|
| Add a flow definition to `authentication_flow` | Step 1a / update mode, a needed flow isn't defined | The drafted YAML from step 1a. Never edit or remove the user's existing flows. |
| Create a **test client** | Step 6 | Model it on what the Portal's Create Application screen writes for an SPA (`portal/src/graphql/portal/CreateOAuthClientScreen.tsx`): a random hex `client_id`, a `name` saying it's for local Custom UI testing, `x_application_type: spa`, `redirect_uris`, `grant_types`, `response_types`, plus `x_custom_ui_uri` = the local entry URL. |
| Set the project's Custom UI pages (`ui.custom_ui_endpoints`: `authentication`, plus `account_recovery` / `login_link` if built) | Step 8, after deploying | The preferred way to point Authgear at the Custom UI. Project-wide: sign-in and links for every client go there. Never set them to `localhost` unless the user confirms the project has no real users. If a key already has another value, ask before replacing it. |
| Set or clear a client's own Custom UI URI (`x_custom_ui_uri`) | Step 6 (the test client), step 8 (clearing a stale one on a production client) | Never point a production client at `localhost`. |
| Turn OTP test mode on or off (`test_mode`) | Step 6 | Only the rules agreed in step 6, scoped to test targets. Turn it off when testing ends, after asking; restore any earlier value. |
| Delete the **test client** | After testing, when the user no longer needs it | Only the client this skill created, matched by its `client_id`. Never delete another client. |
| Create the app's client | Step 1c, no client exists | Only with the app type and redirect URIs from the user; otherwise send them to Portal → Applications. |
| Add native apps (`x_native_apps`) | Hand-off, passkeys in a native app's WebView | Needs the iOS/Android app details from the user. |

Everything else stays in the Portal or with the user: OAuth providers and anything else that needs a secret,
email/SMS templates, domains, the plan, and settings with no Portal UI (such as the flow allowlist), which SKILL.md says
not to mention. After the user changes something in the Portal, read the config again through MCP.
