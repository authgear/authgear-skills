---
name: authgear-build-custom-ui
description: Build, update, and deploy a Custom UI (custom login/signup/forgot-password pages) for Authgear driven by the Authentication Flow API (authflow), with an interactive picker for its layout and look. Use when the user wants to "build a custom UI for Authgear", "replace the Authgear login page", "create custom login/signup pages from my authentication_flow config", "implement authflow", provides the `authentication_flow` section of an authgear.yaml, asks to update an existing Custom UI after changing that YAML, or wants to deploy a Custom UI (e.g. to Cloudflare). Runs in any directory — it scaffolds a new project or updates one it generated earlier.
---

# Authgear Custom UI

Builds a Custom UI web app that talks to Authgear's **Authentication Flow API**
for exactly the flows described in the user's `authentication_flow` YAML, then
deploys it. When the user later changes the YAML, the same skill diffs it
against what was built and updates only what changed.

How it works end-to-end:

```
User's app → Authgear /oauth2/authorize?client_id=…
  → Authgear redirects the browser to the project's Custom UI sign-in page (ui.custom_ui_endpoints.authentication;
    a client's own x_custom_ui_uri overrides it) with the
    authorization query appended (x_ref, client_id, redirect_uri, state, ui_locales, …)
  → Custom UI creates a flow: POST {endpoint}/api/v1/authentication_flows {type, name, url_query}
  → Custom UI renders whatever action the response asks for, POSTs input to /states/input, repeats
  → action.type == "finished" → window.location.href = action.data.finish_redirect_uri
    (account_recovery is created without x_ref, so it finishes with no finish_redirect_uri and shows a
     success screen; see ui-implementation.md §3)
  → Authgear completes OIDC and redirects back to the user's app

Emailed/SMS links (password reset, login link approval) open the project's Custom UI pages in
ui.custom_ui_endpoints (account_recovery, login_link) if set, otherwise Authgear's own pages.
```

## Principles

- **Build for the YAML you are given.** Implement only the steps, identifications and authentications the user's flows
  can reach. Keep the code simple; don't build a generic engine.
- **The server response decides at runtime.** Dispatch on the response's `action.type`, `action.data.type`,
  `action.identification` / `action.authentication` and `options`. Never assume the next step from the YAML: `optional`
  steps, unenrolled 2FA, `change_password` and `account_linking` can add or skip screens.
- **Ask with AskUserQuestion, never as a numbered list in prose.** Batch up to 4 related questions per call, 2–4 options
  each, the recommended one first. "Other" is added automatically. Put the context in the question, so it stands on its
  own. Read values from the config instead of asking. Only answers that can't have options are asked in plain text, one
  per message.
- **Match the user's language** (their latest message, or the language they ask for) in everything you say, including
  questions and options. Keep code, file paths,
  YAML keys and API names unchanged.
- **Read the live sources; don't work from memory or a copy.** Before scaffolding or deploying, read the current official
  docs (Vite, React, Cloudflare, …). Before implementing, fetch the authgear-server specs and source that the references
  link to. The references add only the workflow, checklists and errata; if an erratum no longer matches upstream, trust
  upstream.
- **Use the project's Custom UI pages (`ui.custom_ui_endpoints`) in production**: one setting that covers every client.
  Use a client's own Custom UI URI (`x_custom_ui_uri`) only for the localhost test client, or when the user wants
  different clients on different UIs.
- **Change the config through the Portal MCP server**, after confirmation, following `references/portal-mcp.md`. If it
  isn't connected, offer it **once**, at step 1a. The fallback is the Portal in a browser with your browser tools, then
  asking the user to do it.
  - Secrets (e.g. OAuth providers), templates and domains always go through the Portal.
  - When the user makes a change, name the Portal screen by its labels (e.g. **Applications → the client → Custom UI →
    Custom UI URI**). Keep raw key names out of what you say. Only flow definitions and the project's Custom UI pages need YAML, because they
    have no screen: give the exact lines for **Advanced → Edit Config**.
  - The flow allowlist and flow groups have no screen either. Work within them without mentioning them.
- **Commit step by step, in the generated project.** Commit each working unit: the scaffold, the API client and flow
  runner, each entry flow or group of screens, fixes from testing, `.authgear/`, the deploy config; in an update run, each
  change in the plan.
  - Run `git init` if there's no repository. If it's inside the user's repository and has uncommitted changes, ask first.
  - Each commit builds and passes the type-check and unit tests. Stage only that step's files (no `git add -A`), and never `.env.local` or
    other secrets.
  - Commit to the current branch. Never push or rewrite history unless the user asks.

## Workflow

### 0. Detect mode: new project or update

Look for a `.authgear/manifest.json` file in the current directory, or one level
down, whose `"skill"` is `"authgear-build-custom-ui"`. (The skill writes this file on its first run; see step 7.)
If several projects match, ask the user which one to update.

- **Found** → **Update mode**. Follow `references/record-and-update.md` → Updating: compare the new config with
  `.authgear/`, agree on a change plan, and change only what's needed.
- **Not found** → **New project mode**. Continue with step 1.

### 1. Collect inputs

**a. The config (required).** Read `references/portal-mcp.md` first. With the Portal MCP server, choose the
project and read its `authgear.yaml`. If it isn't connected, first offer to connect it; if the user picks the browser,
read it there. Otherwise, ask for the **whole `authgear.yaml`**, as a file path or pasted. Don't search the workspace for one.
- **Authgear Portal:** **Advanced → Edit Config** (`/project/<project id>/edit-config`). Copy everything, without editing
  or saving.
- **Self-hosted:** the `authgear.yaml` in their deployment's config source.

It contains no secrets. Never ask for `authgear.secrets.yaml`, which does.

**Only flows defined in the config are supported:** the entry flows, plus every flow they reference (a `signup_login`
branch's `signup_flow` / `login_flow`, an `account_linking` override's `login_flow`). The server generates a missing flow
at runtime, and its steps change whenever other settings do (login methods, 2FA, …), which would silently break the UI.
**Never build against a generated flow.** A defined flow named `default` is fine.

The UI needs a defined flow for login, signup (or `signup_login`), forgot password and reauth. If any of them, or a flow
they reference, is missing, ask **one** question covering all of them. Don't ask about each flow, about reauth, or
whether to show the YAML first, and don't explain generated flows. Ask in these words (translated): "Add custom sign-in
flows to <project ID>? To change sign-in later (for example, to add a login method or 2FA), rerun this skill to rebuild
the Custom UI." Options:
- **"Add the flows (Recommended)"**, described as "Same sign-in as today.": draft them from `generate_config_*.go` and
  the config (`references/flow-config.md` → Procedure, item 1, and Reauthentication), then add them to
  `authentication_flow`. If the user adds them, show the YAML and continue once they share the updated config.
- **"Stop"**, described as "Don't build the Custom UI.": don't build.

**Choosing the flows.** Ask which defined flow each entry point uses (login, signup or signup-login, forgot password,
reauth), with the flow names as options. If a type has exactly one, use it and say so. Offer only flows that every
client with an `x_authentication_flow_allowlist` allows (it can name `ui.authentication_flow.groups`). If none suits all clients, say in
plain words which client can't use which flow, and let the user choose.

Some runtime behaviour is set **outside** `authentication_flow`. Read these from the config:
- `authenticator.oob_otp.email.email_otp_mode`: `login_link` makes email login OTP a magic **link** instead of a code.
- `authentication.secondary_authentication_grace_period`: during a 2FA grace period, a login `authenticate` step can
  turn into 2FA **enrollment** (`create_authenticator` screens).
- Top-level `bot_protection` (`enabled`, `provider.type`, `provider.site_key`): bot protection only applies when this is enabled.
- `identity.oauth.providers` (each `alias`, `type` and `credentials_behavior`): the YAML only says `identification: oauth`.
  This section tells you which providers exist, including whether Apple is used (see the Apple erratum), and which provider
  consoles need the callback URL.
- `ui.custom_ui_endpoints` (`authentication`, `login_link`, `account_recovery`): project-wide Custom UI pages. Note
  any that are already set, and to what (another Custom UI may own them); see `references/authflow-api.md` errata.
- Top-level `account_linking`: whether signup can turn into "sign in to link this account" screens (the default action is `error`).
- `authenticator.password.force_change`: when false, `change_password` appears only for expired passwords, not for
  policy changes (`intent_login_flow_step_change_password.go`).

Every Custom UI also handles **reauthentication**; don't ask whether the app uses it
(`references/flow-config.md` → Reauthentication).

**b. Framework, deployment and UI stack.** Don't ask about the framework: use React SPA (Vite, TypeScript), unless the
user named another.

**Always ask these three in one AskUserQuestion call**, with the flows question from step 1a if it fits
(at most four questions; otherwise ask about the flows first). Don't skip
them because defaults exist, or say that these are the only options:

| Question | Recommended | Other option |
|---|---|---|
| Where should the Custom UI be deployed? | **Cloudflare**: hosted on Cloudflare Workers; you sign in to Cloudflare yourself | **Build only**: build and test it here; you deploy the files yourself |
| Which styling approach? | **Tailwind CSS**: utility classes, added through its Vite plugin | **CSS Modules**: plain CSS files scoped to each component, no extra dependency |
| Which component library? | **Radix UI**: unstyled, accessible building blocks such as dialogs and selects | **None**: hand-written components only, fewest dependencies |

For any other framework, library or deploy target, follow its current official docs. It must work in a client-only app,
with the API calls in the browser, and meet every requirement in `references/frameworks/react-spa.md` and
`references/deploy/cloudflare.md`. Show the user how before scaffolding or deploying.

**c. Project details.** Take these from the config. Don't ask, except where noted:
- **Authgear endpoint:** `http.public_origin`, no trailing slash. If it's missing, ask for the **Endpoint** shown on the
  application's page in the Portal.
- **Client:** list the clients in `oauth.clients`; the project sign-in page applies to all of them. Mention any with its
  own Custom UI URI, because it keeps using that UI. If there are none, create one for the app that will use this Custom
  UI (`references/portal-mcp.md`), or ask the user to. Client IDs aren't built into the app.
- **OAuth providers:** `identity.oauth.providers`, with the Apple and demo-credential notes in
  `references/flow-config.md`. If a chosen flow reaches `oauth` but no provider is listed, leave social login out, and say
  in the screen plan that adding one in the Portal (Authentication → Social / Enterprise Login) and updating the UI brings
  it back.
- **Project name:** `<project ID>-custom-ui` (lowercase, dashes only), unless the user named one. It's also the deploy name.
- **Location:** the current directory if it's empty or a fresh repo (no `package.json` or source); otherwise a new
  subdirectory named after the project.
- **Hosting domain:** chosen in step 8.

### 2. Analyze the YAML and agree on a screen plan

Follow `references/flow-config.md`:

1. Check the YAML against the schema rules. Report anything that Authgear would reject.
2. Walk each entry flow's step tree, following flow references and nested `steps`. List every **screen** the user can see
   and the input it submits. `references/authflow-api.md` says where to find each shape.
3. Run the **review checklist**, and check which cross-site limitations apply to this config.
4. **Check that Custom UI is on the plan.** If it isn't, every Custom UI URI is rejected with "custom ui is disallowed",
   which would only show after the build. If a client has a Custom UI URI or `ui.custom_ui_endpoints` is set, it's on;
   say nothing. The config doesn't show it otherwise, so put this first in the plan's warnings, translated but otherwise as written:

   > Custom UI must be enabled for your Authgear project first. If it isn't, ask Authgear support to turn it on:
   > https://www.authgear.com/help-desk/
5. **Apple**, when a reachable provider has `type: apple`: it returns with a form POST, which needs a small server route
   (the Apple erratum in `references/authflow-api.md`).
   - **The deploy target can run server code** (e.g. Cloudflare): plan the route without asking.
   - **"Build only", or a static-only host:** ask in its own reply, before the screen plan: "Add a route that receives
     Apple's POST" (they host it somewhere that can run server code) or "Leave Apple out of this Custom UI".
6. Present the **screen plan** as a compact table or tree: the routes, the screens in each flow, how Apple is handled, the
   framework, the project name and location, and every warning. Don't silently "fix" their YAML. Get confirmation with
   AskUserQuestion before step 3. If the plan shows the Custom UI warning, the options are **"Custom UI is on,
   continue"** ("It's enabled in my project; the plan looks good.") and **"I'll check first"** ("Stop here. I'll say
   continue once it's on."). On "I'll check first", stop and wait.

### 3. Pick a layout

Follow `references/design-guidance.md`: the user picks a layout in `assets/layouts/layout-picker.html` and
fine-tunes it, and you record the result in `manifest.design`. Get that result before scaffolding.

### 4. Scaffold the project

Follow the framework reference, e.g. `references/frameworks/react-spa.md` (for another framework, the mapping agreed in step 1b). It tells
you which official docs to read first and what the scaffold must include. Use
the package manager the user prefers; default to npm.

### 5. Implement the flows

Read `references/ui-implementation.md` (the rules every Custom UI must follow) and
`references/authflow-api.md`. For each screen in the plan, fetch the upstream spec section
and input schema file that `authflow-api.md` points to, and apply its errata. Then build:

1. **API client.** `create`, `input`, `batch input`, `get state`, and a typed error class.
   Every call uses `credentials: "include"`. Every create sends the authorization query as `url_query` in the request body
   (for `account_recovery`, with `x_ref` removed; see `ui-implementation.md` §3).
2. **Flow runner.** Keeps the current `state_token` and the result in navigation
   state, so the browser Back button works. Submits input. Navigates to
   `finish_redirect_uri`. Account recovery has none (created without `x_ref`), so it shows a success screen (`ui-implementation.md` §3).
3. **One component per screen in the plan.** Each component dispatches on
   `action.type` plus `data.type` / `identification` / `authentication`. Include
   a fallback "unsupported step" screen that logs the full action, so a YAML
   change that you haven't built yet fails visibly instead of hanging.
4. **Entry routes** for each entry flow (e.g. `/login`, `/signup`, `/forgot-password`),
   **plus** `/oauth-callback` if OAuth is reachable, **plus** the pages that links open, whenever the config can send those links:
   `/reset-password?code=…` if account recovery can send a link, and `/login-link?code=…` (the login link approval page) if
   `email_otp_mode` is `login_link` and a login flow offers email OTP. They're set as the project's `account_recovery` / `login_link` pages in step 8; no
   template change is needed (`ui-implementation.md` §6). **Plus** the dev-only `/__preview` screen gallery (see the
   framework reference). Keep the authorization query intact when moving between entry routes.
5. **Error mapping.** Follow `references/error-handling.md`.
6. **Translations.** No hard-coded user-facing text: generate JSON translation files for every language in
   `localization.supported_languages`, and pick the language from `ui_locales` (`ui-implementation.md` §14).
7. **Look and accessibility.** Apply `manifest.design` from step 3 and follow the visual design baseline
   (`ui-implementation.md` §15). Use labelled inputs, the correct `autocomplete` attribute on each field (`username`,
   `current-password`, `new-password`, `one-time-code`, `webauthn`), and visible focus states. Make the layout work on
   mobile.
8. **Unit tests for the integration code** (`ui-implementation.md` §16). Write them alongside each piece and commit them
   with it. They run offline and never call Authgear.

### 6. Verify locally

1. Type-check, run the unit tests, and build. Fix every error and failing test. Check that the production build
   doesn't include the `/__preview` gallery: grep the built JS for a string only the gallery or its fixtures contain
   (e.g. a fixture's state token prefix, or a toolbar label).
2. Start the dev server and share the `/__preview` URL, so the user can check every screen before any Portal setup.
3. **Test against Authgear**, following `references/verify.md`: ask how to test, set up a localhost test client, run every
   flow including a rejected password or code, then clean up. Never point an existing production client at localhost.
   Real passwords, codes and tokens never enter the conversation, files or commits.

### 7. Record what was built (required)

Write a `.authgear/` folder at the project root. A later update run
depends on it. It is a hidden folder, so make sure no ignore rule excludes it
(`.gitignore`, deploy ignore files), and commit it (see "Commit step by step"):

- `authflow.yaml`: the exact YAML that this build implements, verbatim.
- `manifest.json`: the choices made in this run.
- `flow-map.md`: which screen, source file and test implements each step.

Follow the formats in `references/record-and-update.md`.

### 8. Deploy

Follow `references/deploy-and-hand-off.md`. Before publishing, ask one AskUserQuestion call covering whether to publish,
the domain, and whether to point the project's Custom UI pages at the deployed URLs. On **Build only**, don't deploy;
give the host requirements instead.

### 9. Hand-off checklist

Finish with the checklist in `references/deploy-and-hand-off.md`, with only the items that apply.

## Adding a framework or deploy target

Add a file under `references/frameworks/` or `references/deploy/` with the same structure as the existing one, and add
the option to the question in step 1b.
