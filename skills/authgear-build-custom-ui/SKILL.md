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

- **Build for the YAML you are given, not for every possible YAML.** Only implement
  the steps, identifications and authentications that the user's flows can reach.
  Keep the code simple and readable; don't build a generic engine.
- **The server response is authoritative at runtime.** The YAML tells you which
  screens to build; at runtime, always dispatch on the response's `action.type`,
  `action.data.type`, `action.identification` / `action.authentication` and the
  `options` array — never assume the next step from the YAML alone (e.g. `optional`
  authenticate steps, 2FA the user hasn't enrolled, `change_password` when not due,
  and `account_linking` can add or skip screens).
- **Ask questions with AskUserQuestion, never as a numbered list in prose.** Whenever an answer can be offered as choices
  (yes/no, confirming a value read from the config, picking from a list), use AskUserQuestion. Batch up to 4 related
  questions per call, 2–4 options each, the recommended option first. "Other" is added automatically, so the user can
  always type something else. Put the context (what you found in the config, why it matters) in the question text and
  option descriptions, so each question stands on its own. Read values from the config instead of asking whenever you can,
  and offer them as the recommended option to confirm. Only answers that can't have options (e.g. the project name)
  are asked in plain text, one short question per message, after the structured questions.
- **Match the user's language.** Reply in the language of the user's latest message (the dominant one if it's mixed, or
  the one they ask for): questions, options, explanations, warnings and hand-off steps. Keep code, file paths, YAML keys
  and API names unchanged.
- **Don't use a canned template. Look up the current way to scaffold.** Before
  scaffolding or deploying, read the official docs on the web (Vite, React,
  Cloudflare, …) and use their current recommended commands and config.
  The framework and deploy references here list *what must be true*; the
  live docs decide *how* to set it up today.
- **Always read the upstream sources; never work from a copy.** The references in this skill
  *link* to authgear-server's specs and source code (raw GitHub URLs), so you always read the
  latest version. Fetch the linked files before implementing. The references only add what
  upstream doesn't say: the workflow, the review checklist, and errata where the spec and the
  server disagree. If an erratum no longer matches upstream, trust upstream.
- **Prefer the project's Custom UI pages (`ui.custom_ui_endpoints`) over per-client Custom UI URIs.** Production uses
  `authentication` (sign-in), plus `account_recovery` / `login_link` for link pages: one setting that covers every
  client, including ones added later. Use a client's own Custom UI URI (`x_custom_ui_uri`) only for the localhost test
  client (step 6), so real users are never sent to `localhost`, or when the user explicitly wants different clients on
  different UIs. Both are rejected with "custom ui is disallowed" when Custom UI isn't on the plan; switching from one
  to the other doesn't get around that.
- **Change the config through the Portal MCP server** (`list_projects`, `get_project_config`, `update_project_config`),
  after confirmation, following `references/portal-mcp.md`. If it isn't connected, offer it **once**, at step 1a. The
  fallback is the Portal in a browser with your browser tools, then asking the user to do it. Secrets (e.g. OAuth
  providers), templates and domains always go through the Portal.
  When the user does it, name the Portal screen by its labels (e.g. **Applications → the client → Custom UI → Custom UI
  URI**). Flow definitions and the project's Custom UI pages have no screen: give the exact YAML for **Advanced → Edit
  Config** and say where it goes. Work within other settings that have no screen (the flow allowlist, flow groups)
  without mentioning them. Otherwise, keep raw key names out of what you say to the user.
- **Commit step by step, in the generated project.** Don't leave all the work unstaged for one commit at the end. Commit
  each completed, working unit as you go, so the user can review, bisect and revert:
  - New project: if the project isn't inside a git repository, run `git init` when scaffolding (step 4). If it's inside the
    user's existing repository and there are uncommitted changes there, ask before committing anything.
  - Commit points: the scaffold (step 4); the API client and flow runner; each entry flow or group of related screens
    (step 5); fixes from verification (step 6); `.authgear/` (step 7); deploy config (step 8). In an update run, commit
    each change in the agreed change plan, then the updated `.authgear/`.
  - Each commit builds, type-checks and passes the unit tests. Stage only the files of that step (no `git add -A` that sweeps in unrelated files),
    never commit `.env.local` or other secrets, and write a message saying what the step did.
  - Commit to the current branch. Never push, and never rewrite history (amend, rebase, force) unless the user asks.
  Key sources:
  - API reference: https://raw.githubusercontent.com/authgear/authgear-server/main/docs/specs/authentication-flow-api-reference.md
  - Flow concepts: https://raw.githubusercontent.com/authgear/authgear-server/main/docs/specs/authentication-flow.md
  - Config JSON schema: https://raw.githubusercontent.com/authgear/authgear-server/main/pkg/lib/config/authentication_flow.go
  - Input schemas: https://github.com/authgear/authgear-server/tree/main/pkg/lib/authenticationflow/declarative (`input_*.go`)

## Workflow

### 0. Detect mode: new project or update

Look for a `.authgear/manifest.json` file in the current directory, or one level
down, whose `"skill"` is `"authgear-build-custom-ui"`. (The skill writes this file on its first run; see step 7.)
If several projects match, ask the user which one to update.

- **Found** → **Update mode**. Go to [Updating an existing Custom UI](#updating-an-existing-custom-ui).
- **Not found** → **New project mode**. Continue with step 1.

### 1. Collect inputs

**a. The config (required).** **With the Portal MCP server**, choose the project and read its `authgear.yaml` through
it (`references/portal-mcp.md`); don't ask the user for the file. If it isn't connected, first offer to connect it
(`references/portal-mcp.md` → Connecting it). If they pick the browser instead, read it there. Otherwise, ask for their **whole `authgear.yaml`**, as
a file path or pasted, and tell them where to find it. Don't search the workspace for one; use the file the user gives:
- **Authgear Portal:** open the project, then **Advanced → Edit Config** (`/project/<project id>/edit-config`). The editor
  shows the full `authgear.yaml`. Copy it **without editing anything**; the page warns about direct edits, and saving there
  isn't needed.
- **Self-hosted:** the `authgear.yaml` in their deployment's config source.

The skill needs the whole file: it holds `authentication_flow` and every related section below, and it contains **no
secrets** (those live in `authgear.secrets.yaml`, which you must never ask for).

**Only flows defined in the config are supported.** Every flow the UI uses must be written out in `authentication_flow`:
the entry flows, plus every flow they reference (a `signup_login` branch's `signup_flow` / `login_flow`, an
`account_linking` override's `login_flow`). A flow that isn't defined is generated by the server at runtime (a generated
`default`, from `generate_config_*.go`), and its steps change whenever unrelated settings change (login methods, 2FA,
verification, bot protection, …). A static UI built against it would silently break, so **never build against a generated
flow**. A flow that is defined and happens to be named `default` is fine: it's in the config.

The UI needs a defined flow for login, signup (or `signup_login`), forgot password and reauth. If any of them, or a flow
they reference, is missing, ask **one** question with AskUserQuestion, covering every missing flow at once. Don't ask
separately about each flow, about reauth, or whether to show the YAML first, and don't explain generated flows. Ask it
in these words (translated to the user's language): "Add custom sign-in flows to <project ID>? To change sign-in later
(for example, to add a login method or 2FA), rerun this skill to rebuild the Custom UI." Options:
- **"Add the flows (Recommended)"**, described as "Same sign-in as today.": draft them from `generate_config_*.go` and their config, then, with the Portal MCP
  server, add them to `authentication_flow` (keeping every other setting) and continue. Without it, show the YAML; they
  add it (Portal: Advanced → Edit Config, or their config source), and you continue once they've shared the updated config.
- **"Stop"**, described as "Don't build the Custom UI.": don't build.

**Choosing the flows.** Once you have the config, list the flows it defines per type (`login_flows`, `signup_flows`,
`signup_login_flows`, `account_recovery_flows`, `reauth_flows`). Then ask the user which flow each entry point uses (login,
signup or signup-login, forgot password, reauth). Use AskUserQuestion with the flow names as options when they
fit; if a type has exactly one defined flow, use it and say so.
Also read `ui.authentication_flow.groups` and every client's `x_authentication_flow_allowlist` (with the project sign-in
page, every client uses the Custom UI): only offer flows that every client with an allowlist allows, without mentioning
the allowlist (it has no Portal UI). If no flow suits all of them, tell the user which client can't use which flow, in
plain words, and let them choose. The Custom UI picks the flow by name when it creates it, so this choice is
the user's.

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

Every Custom UI also handles **reauthentication** (the SDK's `reauthenticate`); don't ask whether the app uses it. See
`references/flow-config.md` → Reauthentication.

**b. Framework and deployment target.** **Don't ask about the framework:** use React SPA (Vite, TypeScript; static
files calling the Authentication Flow API from the browser), unless the user already named another framework. State it
in the screen plan (step 2), so the user can ask for another one there.

**Always ask the deployment target with AskUserQuestion**, even though it has only one dedicated reference today. Don't
decide for the user or announce "those are the only options": the user must get the chance to pick "Other" and type what
they want ("Other" is added automatically):

```json
{
  "questions": [
    {
      "question": "Where should the Custom UI be deployed?",
      "header": "Deploy",
      "multiSelect": false,
      "options": [
        { "label": "Cloudflare (Recommended)", "description": "Hosted on Cloudflare Workers. You sign in to Cloudflare yourself." },
        { "label": "Build only", "description": "Build and test it here. You deploy the files yourself." }
      ]
    }
  ]
}
```

Handling the answers:
- **Another framework the user named**, or an **"Other" deploy target**: use it, with its current official docs, and meet
  every requirement in `references/frameworks/react-spa.md` / `references/deploy/cloudflare.md`, keeping the API calls in
  the browser. Show the user how each requirement maps before scaffolding or deploying.
- **"Build only"**: skip step 8's commands, and instead list what any host must provide: SPA fallback to `index.html`, the
  security headers (CSP, `Referrer-Policy`, `frame-ancestors`), and Apple's `form_post` callback if Apple is used. Take
  these from `references/deploy/cloudflare.md`; they aren't Cloudflare-specific.
- Record the choices in the manifest (`framework`, e.g. `"react-spa"` or `"vue-spa"`; `deployTarget`, e.g. `"cloudflare"`,
  `"vercel"` or `"none"`).

Ask about the UI stack in the same AskUserQuestion call (with the flows question from step 1a, if any). **Always ask;
never skip it because defaults exist.** The defaults go first; the user can name anything else through "Other":

```json
{
  "questions": [
    {
      "question": "Which styling approach should the Custom UI use?",
      "header": "Styling",
      "multiSelect": false,
      "options": [
        { "label": "Tailwind CSS (Recommended)", "description": "Utility classes, added through its Vite plugin." },
        { "label": "CSS Modules", "description": "Plain CSS files scoped to each component. No extra dependency." }
      ]
    },
    {
      "question": "Which component library should the Custom UI use?",
      "header": "Components",
      "multiSelect": false,
      "options": [
        { "label": "Radix UI (Recommended)", "description": "Unstyled, accessible building blocks such as dialogs, selects and checkboxes." },
        { "label": "None", "description": "Hand-written components only. Fewest dependencies." }
      ]
    }
  ]
}
```

If the user names another library, follow its current official docs the same way, and check that it works in a
client-only Vite SPA (no SSR-only setup). Record both answers in the manifest (step 7). The framework reference says how to
set up the defaults.

**c. Project details.** Take as much as possible from the config; ask only what it can't answer:
- **Authgear endpoint:** use `http.public_origin` from the config, without asking. Only if the user didn't share it, ask
  them for the **Endpoint** shown on their application's page in the Portal. No trailing slash.
- **Client:** find the clients in `oauth.clients` (`name`, `client_id`).
  - None: with the Portal MCP server, create the client for the app that will use this Custom UI
    (`references/portal-mcp.md`). Without it, create one in the Portal (Applications) with your browser tools, or ask the
    user to create it and share its client ID.
  - Exactly one: use it; just mention which.
  - More than one: don't ask which; the project sign-in page applies to all of them. Just list them. If a client already
    has its own Custom UI URI pointing elsewhere, mention that it will keep using that UI.

  Client IDs are not baked into the app. A test client for localhost is set up in step 6.
- **OAuth providers:** read `identity.oauth.providers`; don't ask about them.
  - Providers listed: use them (alias, type, `credentials_behavior`), and apply the Apple and demo-credential notes in
    `references/flow-config.md`.
  - None listed, and no chosen flow reaches `identification: oauth`: there's no social login; say nothing.
  - None listed, but a chosen flow reaches `oauth`: don't ask. Leave social login out of the UI, and say in the screen plan
    that adding a provider in the Portal (Authentication → Social / Enterprise Login) and updating the UI brings it back.
- **Hosting domain:** don't ask now. Nobody knows the deployed host before deploying: test on `localhost` (step 6) and
  choose the domain in step 8. In step 2, just warn about the cross-site limitations (`references/flow-config.md`) that
  apply to *this* config, if the UI ends up on a domain outside Authgear's site.
- **Project name:** don't ask. Use `<project ID>-custom-ui` (the project ID from the config or the Portal MCP server;
  lowercase, dashes only), unless the user already named one. It becomes the `package.json` name, the deploy name (e.g.
  the Cloudflare Worker name) and, if needed, the directory.
- **Project location:** don't ask. Use the current directory if it is empty or looks like a fresh repo (e.g. only `.git`,
  `README`, `LICENSE`, `.gitignore`, no `package.json` or source); otherwise a new subdirectory named after the project.
- State the name and location in the screen plan (step 2), so the user can change them there.

### 2. Analyze the YAML and agree on a screen plan

Read `references/flow-config.md` and do the following:

1. Parse the YAML and check it against the schema rules listed there. Report
   anything that Authgear would reject.
2. Use the **entry flows** the user chose in step 1a (the `type` + `name` the UI creates for login, for signup or a
   combined `signup_login`, for forgot-password, and for reauth). All of them, and every flow
   they reference, must be defined in the YAML (step 1a). If any client has a flow allowlist, check that the chosen flows are in it.
3. Walk each entry flow's step tree, following `signup_login` →
   `signup_flow`/`login_flow` references and nested `steps`. List every
   **screen** the user can see and the input each screen submits. Get each screen's response and input shape
   from the upstream sources listed in `references/authflow-api.md`.
4. Run the **review checklist** in `references/flow-config.md`. It covers missing
   `check_account_status` / `change_password` gates, `select_account`
   requirements, passkey and same-site caveats, OAuth callback needs, and
   `link`-form OTP. Also check the cross-site limitations (`references/flow-config.md`) that apply to this config (the domain is chosen in step 8).
   **Custom UI must be on the plan** (`oauth.client.custom_ui_enabled`, `pkg/lib/config/feature_oauth.go`); otherwise
   every Custom UI URI is rejected with "custom ui is disallowed", which would only show at step 6, after the build. The
   feature config isn't in `authgear.yaml`: if a client already has a Custom UI URI or `ui.custom_ui_endpoints` is set,
   it's on the plan; say nothing. Otherwise put this first in the plan's warnings, translated but otherwise as written:

   > Custom UI must be enabled for your Authgear project first. If it isn't, ask Authgear support to turn it on:
   > https://www.authgear.com/help-desk/

   and use the confirmation options in item 6.
5. **Apple**, when a reachable provider has `type: apple`. Apple returns with a form POST, so it needs a small server
   route that turns the POST into a redirect to `/oauth-callback` (the Apple erratum in `references/authflow-api.md`).
   - **The deploy target can run server code** (Cloudflare, with a Worker): don't ask. The user set up Apple, so plan the
     route and state it in the screen plan.
   - **"Build only", or a host that only serves static files:** ask with AskUserQuestion, in its own reply, before the
     screen plan. Options: "Add a route that receives Apple's POST" (they host it somewhere that can run server code) and
     "Leave Apple out of this Custom UI". They can type another approach. Don't write it as "(a) or (b)" in the
     screen-plan message.
6. Present the screen plan to the user: the routes, the screens in each flow, and the
   warnings. Use a compact table or tree. Write the Apple handling into the rows (for example "Apple: adds a small route on the Worker that receives Apple's POST", or "no Apple"); the user can still object when confirming the plan. Include every security-gate warning; don't silently "fix" their YAML. Get confirmation with AskUserQuestion before the layout step (step 3).
   When the Custom UI warning (item 4) is shown, the confirmation's options are **"Custom UI is on, continue"** ("It's
   enabled in my project; the plan looks good.") and **"I'll check first"** ("Stop here. I'll say continue once it's on.").
   Changes to the plan go through "Other". On "I'll check first", stop and wait; don't build.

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
   `email_otp_mode` is `login_link`. They're set as the project's `account_recovery` / `login_link` pages in step 8; no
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

## Updating an existing Custom UI

When the user provides a new YAML or asks to update the Custom UI, follow `references/record-and-update.md` → Updating.
It compares the new config with `.authgear/`, agrees on a change plan, and changes only what's needed.

## References

| File | Read when |
|------|-----------|
| `references/flow-config.md` | Step 2 and every update. Links to the config schema and specs, the analysis procedure, and the review checklist. |
| `references/design-guidance.md` | Step 3. How to fill in, show and read back the layout picker. |
| `assets/layouts/layout-picker.html`, `picker-server.mjs` | Step 3. The layout picker page, and the small server that shows it and saves the choice. |
| `references/authflow-api.md` | Step 5. Source map (which upstream file answers which question) and verified errata. |
| `references/ui-implementation.md` | Step 5. Rules for browser-side Custom UIs: url_query, CORS, state tokens, OAuth round trip, finish, OTP cooldown, passkeys, bot protection, visual baseline. |
| `references/error-handling.md` | Step 5. Links to the error sources, mapping rules, and gotchas (InvariantViolated causes, lockout vs rate limit). |
| `references/verify.md` | Step 6, and after deploying. Test client, OTP test mode, the browser test, credentials, cleanup. |
| `references/record-and-update.md` | Step 7 and every update. Formats of the `.authgear/` files, and the update procedure. |
| `references/deploy-and-hand-off.md` | Steps 8 and 9. Deploy questions, the project's Custom UI pages, hand-off checklist. |
| `references/portal-mcp.md` | Whenever the Authgear Portal MCP server is connected: reading the config (step 1a, updates) and making config changes. |
| `references/frameworks/react-spa.md` | Step 4 when the framework is React (SPA). Links to the official docs, scaffold requirements, and dev-only `/__preview` gallery. |
| `references/deploy/cloudflare.md` | Step 8 when the target is Cloudflare. Links to the official docs and the deploy requirements. |

To add a framework or deploy target later, add a file under `references/frameworks/`
or `references/deploy/` with the same structure, and add the option to the
AskUserQuestion in step 1.
