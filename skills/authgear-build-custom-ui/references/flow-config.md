# Authentication Flow config (YAML): how to analyze it

## Read the sources first

Base: `https://raw.githubusercontent.com/authgear/authgear-server/main/`

| Need | Read |
|------|------|
| **JSON schema** (allowed step types per flow type, `identification`/`authentication` enums, required keys such as `target_step`, `signup_login` rules). This is the source of truth for validation. | `pkg/lib/config/authentication_flow.go` |
| Concepts, nesting semantics, many example configs | `docs/specs/authentication-flow.md` |
| Valid and invalid config test cases (useful to confirm an edge case) | `pkg/lib/config/testdata/*flow*_tests.yaml` |
| What Authgear generates for undefined flows (the reference layout for security gates, and the model when drafting a definition) | `pkg/lib/authenticationflow/declarative/generate_config_login_flow.go` (and `generate_config_signup_flow.go`, etc.) |
| Flow groups and allowlists | `docs/specs/authentication-flow-selection.md` |
| `fill_form` and profile fields | `docs/specs/user-profile/profile-filling.md` |
| `select_account` config rules | `docs/specs/custom-ui-select-account.md` |
| Bot protection config | `pkg/lib/config/authentication_flow_bot_protection.go`, `pkg/lib/config/bot_protection.go` |

Read nested `steps` like this: a branch's `steps` run immediately after the step that chose that branch,
before the parent's next sibling step. `target_step` refers to another step by its `name`.

## Procedure

1. **Validate.** Check the YAML against the schema file. Report anything Authgear would reject.
   **Generated flows aren't supported** (SKILL.md step 1a): every entry flow, and every flow it references, must be defined
   in the YAML. If one isn't, ask the one question in SKILL.md step 1a. To draft the missing flows, read the matching
   `generate_config_*.go` (e.g. `generate_config_login_flow.go`, `generate_config_account_recovery_flow.go`) against their
   `identity`, `authentication`, `authenticator`, `verification`, `bot_protection` and `ui.forgot_password` config.
2. **Choose the entry flows**: login / signup (or `signup_login`) / forgot-password / reauth, by `type` + `name`. The user chooses these (SKILL.md step 1a) from the flows defined in the YAML.
3. **Walk each entry flow's tree.** Follow nested `steps`, and `signup_login` → `signup_flow`/`login_flow`.
   For each reachable step / identification / authentication, note the screen it needs. Look up the
   response and input shape for each in `authflow-api.md` → source map. Also add the screens that config **outside**
   the YAML can cause (SKILL.md step 1a): a magic-link waiting screen if `email_otp_mode: login_link`, and 2FA
   enrollment screens if a 2FA grace period applies.
4. **Run the review checklist** below.
5. **Ask about Apple first** only when it needs a question (`SKILL.md` step 2: "Build only" or a static-only host), with AskUserQuestion in its own reply. Then **present the screen plan** and get confirmation with AskUserQuestion. Example:

```
/login  → login "default"
  identify: [email → authenticate(primary_password → [change_password]) | oauth | select_account]
  check_account_status (gate, no screen)
/signup → signup_login "default"
  identify: [email → signup "default" | login "default"]
    signup: identify(email) → verify(OTP) → create_authenticator(primary_password)
/forgot-password → account_recovery "default"
  identify(email) → select_destination(UI auto-submits index 0 if only 1 option) → verify_account_recovery_code → reset_password
/oauth-callback
Warnings: …
```

Choosing entry routes: Authgear sends every user to the **one** Custom UI sign-in page (the project's
`ui.custom_ui_endpoints.authentication`, or a client's own Custom UI URI), and passes no "page" hint. Make that URI the login route. Link
to the other entry routes, keeping the query string. The pages that links open (`/reset-password`, `/login-link`) are
separate keys of `ui.custom_ui_endpoints`, not entry routes.
`reauth` ([Reauthentication](#reauthentication)) uses the same sign-in page and is chosen by `id_token_hint`. `promote` is needed only if the user asks for it.

## Review checklist (run on every new or changed YAML)

Classify each finding as **Error**, **Security** or **Note**. Never edit the user's YAML silently.
Show them the fix.

**Errors**
- [ ] A step type, identification or authentication that the schema doesn't allow for that flow type.
- [ ] `verify` without `target_step`, or `change_password` without one. A `target_step` that names a step which doesn't exist, or a step of the wrong kind:
      `change_password` must point at an `authenticate` step and `verify` at an `identify` step.
      A bare `- type: change_password` is a common mistake; the schema rejects it.
- [ ] A `signup_login` branch missing `signup_flow`/`login_flow`, or a `select_account` branch that has `signup_flow`.
      A reference to a flow that isn't defined in the YAML, including an undefined `default`: Authgear would accept it
      (it generates the flow), but this skill doesn't support generated flows.
- [ ] A `signup_login` `select_account` branch whose target `login_flow` has no `select_account` option of its own.
- [ ] An entry flow that isn't in the client's `x_authentication_flow_allowlist`, when the client has one (see `CanCreateFlow`
      in `pkg/lib/authenticationflow/allowlist.go`). The allowlist has no Portal UI, so don't ask the user to change it or
      mention it: use a flow the client is allowed to create instead.
- [ ] A reauth flow that doesn't start with `identify` / `identification: id_token` ([Reauthentication](#reauthentication)).

**Security** (a custom flow runs *only* the steps it declares; login flows only — these steps aren't allowed in reauth flows)
- [ ] A login flow without `check_account_status` after authentication. Without it, a disabled user (or one outside the valid
      period, or scheduled for deletion) **completes the flow**. The token endpoint and session checks still reject them
      afterwards, so they don't get access, but they get a confusing failure after "success", and side effects run first.
      With the gate, they get a clear error in the UI.
- [ ] A `primary_password` branch without `change_password` targeting its authenticate step. Without it, forced change, expiry and policy resets are skipped.
- [ ] No `terminate_other_sessions`, while a client limits concurrent sessions (`x_max_concurrent_session` in
      `oauth.clients`): that limit isn't enforced at login. Don't ask; list it as a warning in the screen plan.

Compare against the built-in layout in `generate_config_login_flow.go`.

**Notes / caveats**
- [ ] Cross-site hosting combined with `select_account`, passkeys, or `device_token` (or reliance on SSO across apps):
      these won't work. Warn the user ([Cross-site limitations](#cross-site-limitations)).
- [ ] `passkey`, `primary_passkey` and `prompt_create_passkey`: in a browser, the UI must be on Authgear's host or a **subdomain of it**,
      which is stricter than same-site. While Authgear is on its default domain (e.g. `*.authgear.cloud`), no user-controlled
      host qualifies, so passkeys need an Authgear custom domain first. Inside a native app's WebView, that rule still applies, and the app registered in the Portal (Applications → the native app client → Passkeys & passwords in mobile apps; `x_native_apps`) and a custom
      domain are needed **in addition** (see `authflow-api.md` errata). Confirm the domain plan.
- [ ] `oauth` needs an `/oauth-callback` route, and the provider consoles must list it. Flag app-based providers (WeChat).
- [ ] Account linking (signup `identify` returning `account_linking_identification_data`) happens when a linking rule's action
      isn't `error` (the default; `pkg/lib/config/account_linking.go`). Check **both** the top-level `account_linking` config
      **and** any `account_linking` block on a signup `identify` branch in the YAML. A branch block overrides `action` and
      `login_flow` of top-level items with the same `name` (`utils_account_linking.go`, `docs/specs/account-linking.md`).
      If an override names a `login_flow`, walk that flow too. If linking can happen, build the "sign in to link" choice screen. Choosing an OAuth option there needs `redirect_uri` and a second OAuth round
      trip, with the same `state` handling (`ui-implementation.md` §5).
- [ ] An OAuth provider with `credentials_behavior: use_demo_credentials` (`provider_status: using_demo_credentials` at runtime)
      runs on Authgear's shared demo OAuth app (`pkg/lib/authn/sso/oauth_provider.go`). The user can't add the Custom UI's
      `/oauth-callback` to that app, so expect the provider to reject it. Tell the user they need their own provider credentials.
- [ ] **Apple** (a provider with `type: apple` in `identity.oauth.providers`, or the user says they use it): Apple returns
      via a form POST, which static files can't receive (see errata). On a deploy target that runs server code (Cloudflare), plan the POST route and state it in the screen plan without asking. For "Build only" or a static-only host, ask with AskUserQuestion in its own reply, before the screen plan (`SKILL.md` step 2).
- [ ] The Custom UI detects `id_token_hint` and runs `reauth` ([Reauthentication](#reauthentication)).
- [ ] Link vs code is mostly **not** in the flow YAML (`getOTPForm` in `pkg/lib/authenticationflow/declarative/utils_common.go`):
      - Verification (`verify`) is always a code.
      - Email OTP is a magic link only when `authenticator.oob_otp.email.email_otp_mode` is `login_link`. That applies to
        every email OOB authenticator: `authenticate` with `primary_`/`secondary_oob_otp_email`, **and** `create_authenticator`
        with `primary_`/`secondary_oob_otp_email`, in signup and in login 2FA enrollment. It needs a waiting screen.
        The link is approved on Authgear's page, unless the project's `ui.custom_ui_endpoints.login_link` points at a
        Custom UI approval page. Build one (`/login-link`).
      - Account recovery uses `select_destination.allowed_channels`. **When that's omitted, all channels are offered, and the
        first is email + link** (`GetAllAccountRecoveryChannel` in `pkg/lib/config/authentication_flow.go`). A recovery link
        opens the Custom UI when the project's `ui.custom_ui_endpoints.account_recovery` points at it; build that page
        (`/reset-password`). Otherwise the reset finishes on Authgear's page. `allowed_channels` with `otp_form: code`
        keeps everything on the Custom UI.
      - Both link pages are **project-wide**: once set, links for every client, including clients on Authgear's own UI,
        open the Custom UI. Setting them is asked at deploy (`deploy-and-hand-off.md`).
      - Always build the screen for whatever `otp_form` comes back at runtime.
- [ ] 2FA grace period (project-wide `authentication.secondary_authentication_grace_period`, or per user): a non-optional login
      `authenticate` step with no enrolled method switches to `create_authenticator` (TOTP setup, OOB target, recovery codes).
      See `canCreateAuthenticator` in `intent_login_flow_step_authenticate.go`. Build those screens if the grace period may apply.
- [ ] `fill_in_user_profile` (older signup step): input `{ "attributes": [{ "pointer", "value" }] }`
      (`input_fill_in_user_profile.go`; the spec doesn't document it). Prefer `fill_form` in new configs.
- [ ] `bot_protection` on a branch only applies when the top-level `bot_protection` config is enabled. It needs the provider
      widget and the site key, read from `bot_protection.provider.site_key` (it isn't secret; don't ask for it).
- [ ] `fill_form` / identify `form`: build renderers only for the field types the YAML's pointers produce.
- [ ] Phone identification needs an E.164 input. Ask for the default country.
- [ ] `optional` authenticate steps, and `change_password` / `terminate_other_sessions`, may not appear at runtime. That is expected.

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
