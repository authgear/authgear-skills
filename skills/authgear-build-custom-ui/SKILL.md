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
[Reauthentication](#reauthentication).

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
  choose the domain in step 8. In step 2, just warn about the [Cross-site limitations](#cross-site-limitations) that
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
   `link`-form OTP. Also check the [Cross-site limitations](#cross-site-limitations) that apply to this config (the domain is chosen in step 8).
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
8. **Unit tests for the integration code.** Write them alongside each piece (and commit them with it), so a later update
   that breaks the integration fails a test instead of failing for real users. They run offline: mock `fetch` and the
   websocket, never call Authgear. Cover what talks to Authgear, not visual details:
   - **API client:** the exact request bodies. Create sends `type`, `name` and `url_query` in the body; `account_recovery`
     strips `x_ref` from `url_query`; inputs carry `state_token`; the recovery-code input works without one; error
     responses become the typed error with `reason` / `info`.
   - **Each screen's input:** the exact JSON it submits, especially the errata in `references/authflow-api.md` (`index`,
     `channel` only with several channels, `target` only when the option has none, `{ resend: true }`, `{ query }` for
     OAuth, `request_device_token` on the completing input, …).
   - **Flow runner dispatch:** given a response fixture for every screen in the plan, the right screen renders;
     `finished` navigates to `finish_redirect_uri`; recovery's `finished` shows the success screen; an unknown step shows
     the fallback screen.
   - **Rejected input:** feed a wrong password or code reply, with **both** `error` and the current `result`
     (`references/authflow-api.md` errata), through the real client and runner; the same screen stays and shows the message.
   - **OAuth state:** adds a `state` only when absent, keeps Authgear's, changes no other parameter; the callback rejects a
     missing or wrong `state` and sends the query unchanged.
   - **Link pages:** `/reset-password` sends the code without a `state_token`; `/login-link` calls inspect on load and
     approve **only** after the button click (a test that fails if approve runs on load).
   - **Entry and storage rules:** `urlQuery` capture and override (`ui-implementation.md` §2), Back/reload resume, the
     "start from your app" case.
   - **Errors and i18n:** each mapped `reason` (and `info.cause.kind`) gives the right translation key; locale resolution
     from `ui_locales`; every translation file has the same keys.

   Build the fixtures from the upstream spec and the source's `json` tags (and, after the browser test, from real
   responses with tokens and personal data removed). Keep them in one place, e.g. `src/authflow/__fixtures__/`.

### 6. Verify locally

1. Type-check, run the unit tests, and build. Fix every error and failing test. Check that the production build
   doesn't include the `/__preview` gallery: grep the built JS for a string only the gallery or its fixtures contain
   (e.g. a fixture's state token prefix, or a toolbar label).
2. Start the dev server and share the `/__preview` URL, so the user can check every screen before any Portal setup.
3. **Test against Authgear.** This needs a **test client**: a Single Page Application client named for local Custom UI
   testing, with its own Custom UI URI set to the local entry URL (e.g. `http://localhost:5173/login`) and a redirect URI
   registered (any URL, since the code isn't exchanged). Never point an existing production client at localhost, and
   don't use the built-in `tester` client (it has no Custom UI URI of its own).

   Ask **one** question with AskUserQuestion covering both the client and the test: "Test in a browser (Recommended)": you
   create the test client (with the Portal MCP server; the answer is the confirmation) and drive the flows in a browser
   (e.g. Chrome DevTools MCP or the `agent-browser` skill; an isolated profile if the tool supports one); or "I'll test
   manually": you create the client and give them the test URL and a checklist. Say in the question that testing signup
   **creates real users** in their project. Without a browser tool, offer only the manual option's wording. Without the
   Portal MCP server, create the client in the Portal with your browser tools (`references/portal-mcp.md` → Fallback):
   Applications → Add → Single Page Application, then Custom UI → Custom UI URI. Without browser tools, give the user
   those steps and ask for its client ID. If saving the Custom UI URI fails with "custom ui is disallowed", Custom
   UI isn't on their plan (`oauth.client.custom_ui_enabled` in `pkg/lib/config/feature_oauth.go`): they contact
   Authgear support.

   If a reachable flow sends email or SMS codes and `test_mode` isn't already on, add a second question to the same
   call: turn on **OTP test mode** while testing (docs: `faq-for-authentication/otp-test-mode`), or send real codes that
   the user types into the browser themselves. Test mode takes a `fixed_code` for matching targets under `test_mode.oob_otp`, and
   `suppressed` rules under `test_mode.email` / `sms` / `whatsapp`. Recommend rules scoped to test targets (e.g.
   `^[^@]+@example\.com$` and a test number range) and say which targets match: any other address still gets a real
   message, and the fixed code is rejected for it. If the user asks for every target, explain that anyone can then use
   the fixed code on the project until it's turned off. Suppressing email also stops reset-link emails.

   Test authorize URL:
   `{endpoint}/oauth2/authorize?client_id={client_id}&redirect_uri={a registered redirect URI}&response_type=code&scope=openid+offline_access&code_challenge={challenge}&code_challenge_method=S256`.
   Generate the PKCE pair yourself: a random `code_verifier` (43–128 chars), and `code_challenge` =
   base64url(SHA-256(verifier)) without padding. Public clients are rejected without `code_challenge`. Opening `/login`
   directly, without the authorization query, cannot finish a flow.

   On "Test in a browser", drive the real flows from the test authorize URL above:
   - **Each entry flow**, as far as you can go: the first screen renders the options from the config; moving between
     entry routes keeps the authorization query; Back and reload resume the flow instead of restarting it.
   - **Errors (required; mocks can't prove this):** submit a wrong password or an invalid code. The same screen stays
     and shows the mapped message, not raw server text and not nothing.
   - **Finish:** the browser ends at the test client's redirect URI with a `code` (and the `state` you sent).
   - **Link pages**, if built: open `/reset-password?code=invalid` and `/login-link?code=invalid` and check that each
     shows the "invalid or expired link" message (this works from localhost, since the test client's Custom UI URI allows
     its origin). Real links only reach these pages once the project's pages are set (step 8), because the keys are
     project-wide. Don't set them to `localhost` unless the user confirms the project has no real users, and restore them afterwards.
     Until then, a real emailed link opens Authgear's own page (e.g. `{endpoint}/authflow/v2/reset_password?code=…`).
     To test it on the Custom UI without changing the project, keep the code and open
     `http://localhost:5173/reset-password?code=…` instead (codes are single-use).
   - **Reauth:** it needs an ID token. Do the PKCE exchange inside the browser page (verifier in the page's
     `sessionStorage`, never in a file): sign in, exchange the code at `{endpoint}/oauth2/token`, then open the authorize
     URL with `id_token_hint={id_token}&max_age=0`. Do the exchange and the navigation in one in-page script that
     returns nothing, so no token is printed. Check that the reauth screen appears and finishes at the redirect URI.
   - **"Continue as …"** (`select_account`): it appears only when the browser sends Authgear's session cookie with the
     API call. If it never appears after a finished sign-in, list the **names and domains** of the browser's cookies, never
     their values (e.g. Playwright's `context.cookies()`, mapped to `name` and `domain`). No session cookie usually means the host isn't same-site with Authgear, or the cookie was
     rejected (e.g. a self-hosted `http.cookie_domain` that includes a port). Report it rather than changing project
     settings; the UI code isn't the cause.
   - **Every step:** no console errors, no CORS failures, and no unexpected 4xx/5xx in the network log (read the error
     `reason` when there is one).
   - Screenshots of the main screens at mobile and desktop width, in each colour scheme the UI can show, and in a second language if
     there is one. Review them against the design baseline (`ui-implementation.md` §15) and fix what looks off.
   - **Every state of a screen, not only the first:** open each tab (e.g. Email and Phone), option list and dropdown,
     fill each field, and screenshot those states too. A control that only appears after a click can be broken while
     the first state looks fine.
   - **Hover and cursor:** a screenshot doesn't show the cursor. Check in the page (e.g. `getComputedStyle(el).cursor`)
     that every button, tab, option, checkbox and link shows `pointer`, and disabled controls don't.
   - **Focus ring after a click:** click each tab and option with the mouse, then check that the focused element has no
     outline (`getComputedStyle(document.activeElement).outlineStyle`), and that Tab still shows one
     (`ui-implementation.md` §15, Controls).

   Credentials and secrets: real passwords, codes and tokens never enter the conversation, files or commits.
   - **You may type:** a deliberately wrong password or code, a throwaway password you generate for a new test user, and
     the test-mode `fixed_code`.
   - **The user types, in the browser window:** the password of an existing **test** account (never their real account),
     a real OTP, an OAuth provider login, a passkey prompt, a CAPTCHA. Pause, say which field to fill, and continue when
     they say it's done. Don't read the field's value back or screenshot it unmasked.
   - If the browser has no window the user can reach, leave those steps to the manual checklist.

   Fix what the test finds and commit the fixes (see "Commit step by step"). For a manual test, give the user a short
   checklist covering the same points.

   When testing ends, close the tabs or browser that you opened (never the user's own), stop the dev server, and delete the browser tool's output from the project
   (e.g. a `.playwright-mcp/` folder of screenshots and logs; some tools only write inside the project). Then tell the
   user what is still in their project (test mode, the test client, test users) and ask whether to remove it. If they already asked you to clean up, that
   is the answer. Test users can't be removed through MCP: delete them in the Portal (User
   Management) with your browser tools, after the user confirms which ones, or ask the user to. Keep the
   test client if step 8 or a later test still needs it.

### 7. Record what was built (required)

Write a `.authgear/` folder at the project root. A later update run
depends on it. It is a hidden folder, so make sure no ignore rule excludes it
(`.gitignore`, deploy ignore files), and commit it (see "Commit step by step"):

- `.authgear/authflow.yaml`: the exact YAML that this build implements, verbatim.
- `.authgear/manifest.json`:
  ```json
  {
    "skill": "authgear-build-custom-ui",
    "projectName": "<the name from step 1c>",
    "framework": "react-spa",
    "ui": { "styling": "tailwindcss", "components": "radix-ui", "i18n": "i18next", "languages": ["en"] },
    "design": {
      "layout": "left",
      "roundness": "medium",
      "density": "standard",
      "headingFont": "System",
      "bodyFont": "System",
      "colorScheme": "auto"
    },
    "deployTarget": "cloudflare",
    "authgearEndpoint": "https://myproject.authgear.cloud",
    "authgearProjectId": "<project ID, if read through the Portal MCP server>",
    "entryFlows": {
      "login": { "type": "login", "name": "default", "route": "/login" },
      "signup": { "type": "signup_login", "name": "default", "route": "/signup" },
      "reauth": { "type": "reauth", "name": "default", "route": "/login" },
      "forgotPassword": { "type": "account_recovery", "name": "default", "route": "/forgot-password" }
    },
    "linkPages": { "accountRecovery": "/reset-password", "loginLink": "/login-link" },
    "deploy": { "name": "<worker/project name>", "url": "<deployed URL, after step 8>" },
    "builtAt": "<ISO date>"
  }
  ```
- `.authgear/flow-map.md`: for each flow, the step tree from the YAML
  (each step's JSON pointer, e.g. `/login_flows/0/steps/0/one_of/1/steps/0`), the
  screen it produces, the source file(s) that implement it, and the test file(s) that cover it. Also list the
  accepted warnings from step 2 and the reason each was accepted.
  Write it from the code, not from the plan: check that every named file exists, that each screen title matches the
  locale file, and that each row describes a screen that was actually built. A later update run trusts this map.

### 8. Deploy

If the user chose **Build only** (step 1b), don't deploy. Give the host requirements listed there, and tell them to set
the project's Custom UI pages (below) once they've deployed.

Otherwise, follow the deploy reference (`references/deploy/cloudflare.md`, or for another platform the mapping agreed in
step 1b). Before publishing, ask **one** AskUserQuestion call with these questions together, so the user answers once:
- **Deploy:** publish now? It creates public infrastructure on their account. If the Authgear endpoint is local or
  private (e.g. `http://*.localhost`, a LAN address), say in the question that the deployed UI will only work from this
  machine while that server runs (the endpoint is built into the bundle, and browsers may block or prompt for a public
  site calling a local address). Offer to set up the deploy config without publishing.
- **Domain:** the deploy reference's domain choice (e.g. `*.workers.dev` for now, or a custom domain).
- **Custom UI pages:** point the project's sign-in page, and the link pages if built, at the deployed URLs? Say what it
  means: sign-in for **every** client (including the Portal's `tester` and dynamically registered clients), and reset /
  login links for every client (including Admin-API resets), go to the Custom UI. If a key is already set to another URL,
  name it in the question. If a production client still has its own Custom UI URI (e.g. from an earlier setup), add an
  option to clear it.

After deploying:
- Give the deployed URL.
- If the user agreed, set the project's **Custom UI pages**: `authentication` → the entry route (e.g.
  `https://<host>/login`), plus `account_recovery` → `https://<host>/reset-password` and `login_link` →
  `https://<host>/login-link` if those pages were built. With the Portal MCP server, set them yourself (the answer above
  is the confirmation); otherwise give the exact YAML for Advanced → Edit Config, e.g.
  ```yaml
  ui:
    custom_ui_endpoints:
      authentication: https://<host>/login
      account_recovery: https://<host>/reset-password
      login_link: https://<host>/login-link
  ```
  merged into the existing `ui:` section (keep its other keys). Saving fails with "custom ui is disallowed" if Custom UI
  isn't on their plan. The project page doesn't make its origin a valid redirect URI; that's fine, since the Custom UI
  doesn't need one. The test client from step 6 keeps its own localhost Custom UI URI; offer to delete that client when
  the user no longer needs it.
- Repeat the step 6 test against the deployed URL (browser test with the same consent, if the user agreed), with one of
  the user's real clients, including a real reset link and login link if those pages were built.

### 9. Hand-off checklist

Finish with a short checklist of the Portal / provider settings that this build
depends on. Include only the items that apply, and mark the ones already done through the Portal MCP server:
- **Custom UI enabled on the plan** (`custom_ui_enabled`): if saving fails with "custom ui is disallowed", or the Custom
  UI section is missing on the Applications pages, contact Authgear support.
- **The project's Custom UI pages** (step 8): sign-in, and the link pages if built, point at the deployed URLs. Authgear
  sends sign-ins and links there, and allows their origins for CORS.
- **Authorized redirect URIs** for the user's app. The Custom UI doesn't need one for itself.
- **OAuth providers.** Add `{custom-ui-origin}/oauth-callback` to each provider's own
  console as an authorized redirect URI. This is not Authgear's `/sso/oauth2/callback/...` URL.
- **Bot protection site key**, if the YAML enables `bot_protection`. Add the Custom UI's hostnames (and `localhost`) to
  the key's allowed hostnames at Cloudflare Turnstile / Google reCAPTCHA.
- **Hosting domain.** See [Cross-site limitations](#cross-site-limitations).
- **Mobile apps**, if passkeys are used inside a native app's WebView. Portal: Applications → the native app client →
  Passkeys & passwords in mobile apps → Add iOS app / Add Android app (needs a custom domain). With the Portal MCP server,
  add them yourself (`x_native_apps`) once the user gives the app details. This is in addition to the
  domain rule (`authflow-api.md` → passkey erratum).

## Cross-site limitations

If the Custom UI is **cross-site** with Authgear (a different registrable domain, e.g. `*.workers.dev` vs
`*.authgear.cloud`), sign-in still works, but these features don't:

| Feature | Why |
|---------|-----|
| `select_account` ("Continue as …") | The Authgear session cookie isn't sent cross-site, so the option never appears |
| Passkeys (`passkey`, `primary_passkey`, `prompt_create_passkey`) | The browser rejects Authgear's `rpId` from another site (see the passkey erratum; this is even stricter than same-site) |
| SSO across apps (Authgear session) | The session cookie set at the end of the flow may be dropped as a third-party cookie |
| "Remember this device" (`device_token`) | Same reason: the device-token cookie may be dropped |

In step 2, if the YAML uses any of these, warn the user that they only work when the UI is hosted on a domain within
Authgear's site (a custom domain), not on a platform default such as `*.workers.dev`. The domain itself is chosen in step 8:
offer a same-site custom domain there, or ask them to accept the limitation (record it in `flow-map.md`).

## Reauthentication

Every Custom UI supports it. When the user's app asks a signed-in user to confirm their identity again (e.g. the SDK's
`reauthenticate`), Authgear redirects to the same Custom UI sign-in page. It forwards `id_token_hint` (but not `prompt`).

- Detect `id_token_hint` in the authorization query, and create a **`reauth`** flow (one defined in `reauth_flows`; a
  generated one isn't supported, see step 1a) instead of `login`, still sending `url_query` in the body.
- The flow must start with an `identify` step using `identification: id_token`, as the generated one does
  (`generate_config_reauth_flow.go`; use it as the model when drafting a definition). That step completes by itself from the session's `id_token_hint`, so the user
  normally sees only the `authenticate` screens (password, OTP, TOTP, passkey…). Don't show an identifier field.
  A custom reauth flow without that step has no user to authenticate; flag it as an error.
- `reauth_flows` allow only `identify` (`id_token`) and `authenticate` steps (no `recovery_code` / `device_token`).
  Run the review checklist's **Errors** and **Notes** on them, but **not** its Security items:
  `check_account_status`, `change_password` and `terminate_other_sessions` aren't allowed in a reauth flow, so suggesting
  them would produce YAML that Authgear rejects.
- Record it as an entry flow in `manifest.json` (e.g. `"reauth": { "type": "reauth", "name": "default", "route": "/login" }`).
- Sources: `docs/specs/authentication-flow.md` (type: reauth),
  `pkg/lib/authenticationflow/declarative/intent_reauth_flow_step_identify.go`, and `generate_config_reauth_flow.go`.

## Updating an existing Custom UI

When the user provides a new YAML (or asks to "update the custom UI"):

1. Read `.authgear/manifest.json`, `authflow.yaml` and `flow-map.md`. With the Portal MCP server, read the current config
   through it (the project in `authgearProjectId`, or choose one as in `references/portal-mcp.md`) instead of asking for
   the new YAML. If it isn't connected, offer it once, as in step 1a, unless the user already gave the new YAML.
   Then read the project's current source, because the user may have edited it.
   Don't ask the framework or UI-stack questions again, and **don't re-run the visual design picker** unless the user
   explicitly asks to restyle or redesign the UI. Build new screens with the styling, component library, `AuthShell`
   layout, and `src/theme.css` tokens already in `manifest.ui` / `manifest.design` (older manifests without `ui` or
   `design`: infer them from `package.json`, `src/theme.css`, and the existing components). Add new screens to the
   `/__preview` fixtures.
2. Diff the new YAML against `.authgear/authflow.yaml` **semantically**.
   Compare by flow `type`+`name` and step position or `name`, not by text lines. Classify each change:
   - **Added screens**: a new step type, identification, authentication, or nested branch.
   - **Removed screens**: delete the component and its route/dispatch case, unless it is still reachable from another flow.
   - **Changed parameters**: e.g. `target_step`, `optional`, `bot_protection`,
     `allowed_channels`, form fields, or flow renames. Usually these only change config or dispatch.
   - **Link changes**: e.g. `email_otp_mode` switching to `login_link`, or recovery gaining a link channel. Add or remove
     the matching link page, and set or clear the project's page in step 8. Removing a page means clearing
     its key first, or links break.
   - **Entry-flow changes**: a new or renamed flow, or a change of `signup` ↔ `signup_login`. If the new YAML no longer defines a flow the UI uses (removed, or left to be generated), stop and handle it as in step 1a.
3. Re-run the review checklist (step 2) on the new YAML. Show the user the change
   plan: files to add, change, and delete, plus new warnings. Get confirmation with AskUserQuestion.
4. Apply the changes. Keep the user's custom edits (styling, copy) unless they conflict. Add every new string to **all** translation files, using the i18n approach in `manifest.ui`.
   Run the existing unit tests **before** changing anything (a failing baseline means the project was already broken;
   tell the user). Add or update tests for every added or changed screen, and delete tests only for removed screens.
   Never weaken or delete a test just to make it pass: a failure means the change broke the integration, unless the
   behaviour change is intended, in which case say so in the commit message.
5. Verify (step 6). Then overwrite `authflow.yaml`, update `manifest.json`
   (`builtAt`, `entryFlows`) and `flow-map.md`.
6. Ask whether to redeploy. If yes, follow step 8. If production clients still use their own Custom UI URI (an earlier
   build), offer to switch to the project's Custom UI pages as in step 8.

When the framework or deploy target changes, treat it as a new project. Reuse the
screen plan and the copy, not the code.

## References

| File | Read when |
|------|-----------|
| `references/flow-config.md` | Step 2 and every update. Links to the config schema and specs, the analysis procedure, and the review checklist. |
| `references/design-guidance.md` | Step 3. How to fill in, show and read back the layout picker. |
| `assets/layouts/layout-picker.html`, `picker-server.mjs` | Step 3. The layout picker page, and the small server that shows it and saves the choice. |
| `references/authflow-api.md` | Step 5. Source map (which upstream file answers which question) and verified errata. |
| `references/ui-implementation.md` | Step 5. Rules for browser-side Custom UIs: url_query, CORS, state tokens, OAuth round trip, finish, OTP cooldown, passkeys, bot protection, visual baseline. |
| `references/error-handling.md` | Step 5. Links to the error sources, mapping rules, and gotchas (InvariantViolated causes, lockout vs rate limit). |
| `references/portal-mcp.md` | Whenever the Authgear Portal MCP server is connected: reading the config (step 1a, updates) and making config changes. |
| `references/frameworks/react-spa.md` | Step 4 when the framework is React (SPA). Links to the official docs, scaffold requirements, and dev-only `/__preview` gallery. |
| `references/deploy/cloudflare.md` | Step 8 when the target is Cloudflare. Links to the official docs and the deploy requirements. |

To add a framework or deploy target later, add a file under `references/frameworks/`
or `references/deploy/` with the same structure, and add the option to the
AskUserQuestion in step 1.
