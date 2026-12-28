# Implementation rules for a browser-side Custom UI

These rules apply whatever the framework. For input/output shapes, fetch the upstream sources
listed in `authflow-api.md`.

## 1. Runtime model: the browser calls Authgear directly

- The Custom UI is static files. The only exception is an Apple POST callback route, when Apple sign-in is in the plan. Every API call is
  `fetch(url, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json" }, body })`.
- **CORS.** Authgear allows a cross-origin call only from known origins. For a Custom UI, that's the origin of the
  client's `x_custom_ui_uri` or of a page in `ui.custom_ui_endpoints` (the full list is in the `authflow-api.md` errata).
  If the origin isn't allowed, *every* call fails with a bare `TypeError: Failed to fetch`. Catch network errors
  and show a developer hint: "Is this origin registered as a Custom UI URI?"
- The Authgear endpoint is a public build-time setting, e.g. `VITE_AUTHGEAR_ENDPOINT`. It isn't
  a secret. Read it through one config module. Strip any trailing `/`.
- **No secrets in the bundle.** Nothing in the browser needs a client secret or an Admin API key.
- `credentials: "include"` is the only correct way to send cookies. Browsers forbid setting a
  `Cookie` header manually.

## 2. Entry: keep the authorization query

Authgear redirects to the Custom UI URI with a query such as
`?x_ref=…&client_id=…&redirect_uri=…&state=…&ui_locales=…&x_settings_action_id=…`. `x_ref` is the OAuth
session reference: the value of `queryNameOAuthSessionID` in `pkg/lib/oauth/oidc/ui.go`. The full list is set in
`addToEndpoint` / `BuildAuthenticationURL` in the same file. Read the string values there, not the Go identifiers.
Treat the query as opaque and forward all of it.

- Capture `urlQuery` **only on the entry routes** (login / signup / forgot-password, i.e. the routes Authgear redirects
  to or that link to each other). Never capture it on `/oauth-callback` (that query is the provider's, and would replace
  `x_ref`), `/reset-password` or `/login-link` (those queries hold a live code).
- On an entry route: if the current query has `x_ref` or `client_id`, it's a fresh authorization request, so save it
  (without `?`) as `urlQuery` and overwrite `sessionStorage`. Otherwise use the stored value. This way it survives the OAuth
  round trip and reloads, and a new sign-in attempt never reuses an old query.
- Send `url_query: urlQuery` in the body of **every create** request. Don't append it to the create URL.
  **Exception:** for `account_recovery`, send `urlQuery` with `x_ref` removed (§3).
- Links between entry pages (`/login` ↔ `/signup` ↔ `/forgot-password`) must keep the query.
- If a sign-in page (login / signup / reauth) loads with **no** `x_ref`/`client_id` and nothing in storage, the flow
  can't finish. Show a "Start sign-in from your app" message instead of a form. In development,
  also show how to build a test authorize URL. **Exceptions:** `/reset-password` and `/login-link` (opened from a
  message; they never have the query), and `/forgot-password` (recovery works without an OAuth session, and always ends on the Custom UI's own success screen).
- `ui_locales`: choose the UI language from it (§14). It's part of the stored `urlQuery`, so callback and resumed pages
  get it too.
- `login_hint`: Authgear accepts only its URL form, `https://authgear.com/login_hint?type=login_id&email=…` (or
  `phone=` / `username=`), and rejects anything else (a bare email included) with `invalid_request` before the Custom UI
  loads (`ParseLoginHint` in `pkg/lib/oauth/login_hint.go`). For `type=login_id`, prefill the identifier field from
  `email`, `phone` or `username`; ignore other types.
- `id_token_hint`: if present, create the `reauth` flow instead of `login`
  (`flow-config.md` → Reauthentication).
- `x_color_scheme`: `light` or `dark` overrides the build's `colorScheme` (§15).

## 3. Flow state and navigation

- Model the UI as **"render the current `result`"**. A single runner holds the latest result and
  exposes `submit(input)`. A screen component is chosen by
  `action.type` → `data.type` → `identification`/`authentication`.
- Push each new result onto the navigation history: put the `state_token` (and the result, or enough
  to re-render it) in the history entry's state, or in a URL search param. Then Back re-renders the
  earlier state, and submitting from it branches correctly. The API is built for this.
- On reload, re-read the current state with `POST /states` using the stored token. Don't recreate the flow.
- **Pre-create flows on page load** (call create with no input) and render the `identify` options
  from the response. Don't hardcode them. This is what makes `select_account` and the OAuth
  buttons (aliases and providers come from the server) appear.
- Disable submit while a request is in flight. Guard against double-submits, and against React StrictMode
  double effects creating two flows.
- When `action.type === "finished"`, set `window.location.href = data.finish_redirect_uri` and
  `return`. Assigning to `href` doesn't stop execution by itself.
- **Account recovery finishes on the Custom UI.** Create `account_recovery` flows with `x_ref` removed from `url_query` (see §2
  and the `authflow-api.md` erratum), so `finished` arrives with no `finish_redirect_uri`. Show a "Password changed" screen
  with a "Back to sign in" link to the login route that keeps the full stored `urlQuery`. If a recovery flow ever does return
  a `finish_redirect_uri` (e.g. `x_ref` slipped through), don't follow it; it would end in `login_required`.
- **No Back once a flow has finished.** A finished result (the "Password changed" screen) must not offer Back: the step
  behind it has already been used, and going back to it only shows an error.
- **Unsupported step fallback.** If a response has an action that isn't in the screen plan, render a
  clear error. In dev builds include `action.type`/`data.type`. Log the whole result to the console.

## 4. The `signup_login` hand-off

A `signup_login` flow starts with an identify step. After the identifier input, the result's `type`
becomes `signup` or `login`, depending on whether the identity exists. The UI doesn't decide this.
Keep dispatching on `action`. You may change the heading ("Create your account" vs "Welcome
back") based on `result.type`.

## 5. OAuth providers

1. Submit `{ identification: "oauth", alias, redirect_uri: origin + "/oauth-callback" }`. (The same round trip applies when an
   account-linking option is OAuth: `{ index, redirect_uri }`.)
2. **Make sure the URL carries a `state` (required, against login CSRF).** Today Authgear builds `oauth_authorization_url`
   *without* a `state` and never checks one on the callback (`getOAuthData` in `utils_common.go`). Authgear's own Auth UI
   adds one (`authflowv2/routes.go`), and the API spec says to do it. A later Authgear version may start setting and
   checking `state` (and `nonce`) itself, so write this to keep working when that happens:
   - **If the URL already has a `state`, it is Authgear's. Leave the URL unchanged** and save that value as the expected
     state. Overwriting it would break the server's own check.
   - **Only if it has none**, generate a random value with `crypto.getRandomValues` and set it as the `state` query
     parameter.
   - **Never add, change or remove any other parameter** (`nonce`, `code_challenge`, `redirect_uri`, …). Use
     `URL`/`URLSearchParams` so the rest of the URL is kept byte for byte.

   Save the expected state in `sessionStorage` together with the returned `state_token`, the `urlQuery` and the entry route.
3. `window.location.href = <that URL>`.
4. On `/oauth-callback`: compare the callback's `state` with the saved one. If they're missing or different, stop and
   show an error (don't submit). Both cases above work here, because the provider echoes whichever `state` the URL had.
   Otherwise submit `{ query: window.location.search.slice(1) }` to the saved token: the **whole** query, unchanged,
   including `state`, so a server-side check has what it needs. Clear the storage. Dispatch the result normally: it can be
   `finished`, or more steps (account linking, `create_authenticator`, 2FA, `fill_form`, …).

Keep steps 2 and 4 in one small module (e.g. `oauthState.ts`: `prepareAuthorizationURL`, `checkCallbackState`), so the
logic lives in one place.
5. The provider's own console must list `https://<ui-origin>/oauth-callback` (and the local dev
   URL) as an authorized redirect URI. This is the Custom UI URL, **not** Authgear's `/sso/oauth2/callback/<alias>`.
6. Guard the callback against running twice (StrictMode, reloads). The authorization code is single-use.
7. Apple: Apple POSTs the callback (`form_post`). Implement the handling agreed in the screen plan (step 2; see the `authflow-api.md` errata).

## 6. OTP code and link screens

- Show `masked_claim_value` / `masked_display_name`. Use one input with
  `inputmode="numeric" autocomplete="one-time-code"`, with `maxlength` set to `code_length`. Auto-submit
  when the code is complete, if you like.
- **The account-recovery code screen is different; don't reuse the OTP component as-is.** `verify_account_recovery_code`
  (`account_recovery_verify_code_data`) takes `{ "account_recovery_code": "…" }` (not `{ code }`) or `{ "resend": true }`. Its
  data has no `delivery_status`, `websocket_url` or `can_check`, so a link-form recovery screen has no `{ check }`. It only
  says "check your inbox" (with resend).
- **Delivery status** (`verify_oob_otp_data` only). Show `data.delivery_status` (`sending` / `sent` / `failed`); on `failed`, show the error and the
  resend button (see `authflow-api.md` errata). The first response usually says `sending`, and nothing pushes the change:
  while it is `sending`, re-read the step with `POST /states` every couple of seconds (capped, e.g. 10 times), or
  "Sending…" stays on screen.
- **Resend cooldown.** Read `data.can_resend_at` and render "Resend in 23s". Enable the button when
  the time is reached. After a resend, take the new `can_resend_at` from the response. One shared
  `useCountdown(targetISO)`-style helper serves resend and lockout alike.
- Link form (`otp_form: "link"`, for any email OOB authenticator, primary or secondary, in `authenticate` or
  `create_authenticator` when `email_otp_mode: login_link`; never for `verify`, which always uses a code): show "Check your inbox". Open `data.websocket_url` and, on any message,
  `POST /states`. If `can_check` is now true, submit `{ check: true }`. Also poll every few seconds as a fallback,
  and show an "I've clicked the link" button. Close the socket when the screen unmounts. (Auth UI's
  `authflow_websocket.ts` / `authflow_polling.ts` show the same pattern.) The link opens the project's `login_link`
  page if one is set (below), otherwise Authgear's page.

**Pages that links open.** Emailed/SMS links go to the project's Custom UI pages in `ui.custom_ui_endpoints`
(`authflow-api.md` errata). Build a page when the config can send that link, and set its key only once the page is
deployed and the user agrees (step 8): the keys are **project-wide**, so links for every client, including clients that use Authgear's own UI, go
there. Neither page can rely on `sessionStorage` or the authorization query: the link may open in another browser or
device.

- **Recovery link** (`account_recovery` page, e.g. `https://<ui>/reset-password`):
  1. `/reset-password` reads `code` and POSTs `{ "input": { "account_recovery_code": code } }` with **no `state_token`**.
  2. Render `reset_password`, then show the success screen on `finished` (there's no OAuth session here, so no
     `finish_redirect_uri`). Admin-API-triggered resets land here too, so don't word it as if the user just tried to sign in.
  3. On the original tab, the `verify_account_recovery_code` link screen just says "check your inbox" (with resend).
- **Login link approval** (`login_link` page, e.g. `https://<ui>/login-link`; `docs/specs/login-link.md`):
  1. On load, read `code` and POST `/api/v1/login_link/inspect` with `{ "code": code }` (same CORS and
     `credentials: "include"` as the flow API). On `InvalidOTPCode`, say the link is invalid, used or expired, with no
     approve button.
  2. Show what's being approved and an **Approve** button. POST `/api/v1/login_link/approve` with `{ "code": code }`
     **only on that click**, never on load: email security scanners open links automatically.
  3. On success, say "You're signed in on your other device or tab; you can close this page." Approving twice succeeds.
     The waiting link screen (above) then continues the flow on its own.

## 7. Passwords

- New password fields: render rules from `password_policy` as a live checklist. Add a confirm field
  that is checked on the client only. Set `autocomplete="new-password"`.
- Login password: `autocomplete="current-password"`. Put the identifier field before it
  with `autocomplete="username"` (or `email`/`tel`), so password managers pair them.
- A single login form may submit identifier + password with `batch_input`, but only when the YAML
  offers exactly one authenticate option after that identification. Even then, dispatch the result.
  It may be 2FA, `change_password`, `terminate_other_sessions`, `fill_form` or `prompt_create_passkey`.

## 8. Passkeys (WebAuthn)

- **Domain constraint.** Authgear sets the WebAuthn `rpId` to **its own hostname**. It accepts
  ceremonies from Custom UI sign-in origins (any client's `x_custom_ui_uri`, and the project's `authentication` page),
  but the **browser** rejects an `rpId` that isn't the page's host or a parent domain of it. The UI therefore
  has to be on Authgear's host or a subdomain of it; a sibling subdomain isn't enough (`docs/specs/webauthn.md`).
  Inside a native app's WebView, the same rule applies, **plus** the app must be listed in `x_native_apps`
  (`docs/specs/passkey-webview.md`; the user adds it in the Portal under Applications → the native app client →
  Passkeys & passwords in mobile apps). Confirm the
  domain plan with the user before building passkey screens (see flow-config.md checklist).
- Reference implementation in TypeScript: Auth UI's `authui/src/passkey.ts` in authgear-server.
- Request (sign-in): use `PublicKeyCredential.parseRequestOptionsFromJSON(option.request_options.publicKey)`
  where supported, then `navigator.credentials.get({ publicKey })`. Otherwise convert the base64url fields
  (`challenge`, `allowCredentials[].id`) to `ArrayBuffer` by hand.
- Response: use `credential.toJSON()` where supported. Otherwise serialize these as base64url (no padding):
  `{ id, rawId, type, response: { clientDataJSON, authenticatorData, signature, userHandle? }, clientExtensionResults }`.
  Send it as `assertion_response`.
- Creation (`prompt_create_passkey`): the same idea with `parseCreationOptionsFromJSON(creation_options.publicKey)`
  / `navigator.credentials.create`. Send
  `creation_response: { id, rawId, type, response: { attestationObject, clientDataJSON, transports }, clientExtensionResults }`.
  Always offer **"Not now"** too: `{ "skip": true }`, and when the server allows it,
  `{ "skip": true, "do_not_ask_again": true }` for "Don't ask again". Both are in `input_prompt_create_passkey.go`;
  `do_not_ask_again` isn't in the spec.
- The spec's reference JS (base64 helpers plus `serializeAssertionResponse` / `serializeAttestationResponse`) is in
  `docs/specs/authentication-flow-api-reference.md` (sections `primary_passkey` and `prompt_create_passkey`).
  Port it to TypeScript when the JSON helpers aren't available. Check current browser support for
  `parse*OptionsFromJSON` / `toJSON` on MDN.
- Treat `NotAllowedError` (the user cancelled) as a quiet "try again" message, not as an error.

## 9. Bot protection

If any reachable option has `bot_protection`:
- Load the provider widget for `bot_protection.provider.type`:
  `cloudflare` → Cloudflare Turnstile; `recaptchav2` → Google reCAPTCHA v2. Read the provider's current
  docs for the script URL and the explicit-render API.
- Make the **site key** a build-time setting (e.g. `VITE_BOT_PROTECTION_SITE_KEY`). Get it from the user's
  `authgear.yaml` (`bot_protection.provider.site_key`).
- Add `bot_protection: { type, response: token }` to that option's input. Reset the widget after
  every submit, because tokens are single-use.
- The site key is bound to allowed hostnames at the provider (Turnstile widget hostnames / reCAPTCHA key domains). Tell the
  user to add the Custom UI's hostnames, including `localhost` for development, or the widget fails and every protected
  input is rejected. Check the provider's current docs for where to set this.

## 10. TOTP enrollment and recovery codes

- TOTP: render a QR code of `otpauth_uri`. Use a small, maintained QR library; look up the current
  choice. Show `secret` with a copy button for manual entry.
- Recovery codes: show them in a monospace grid, with "Copy" and "Download .txt". Enable "Continue" only after
  an "I have saved these codes" checkbox.

## 11. Forms (`fill_form`, identify `form`)

Render `form.fields` in order. The field `type` → value → control table is in the API reference spec,
section "fill_form_data". Render each field
from the response: `label`, `required`, `constraints`, `options`, `value`. Only the field types
the YAML can produce need components. Show server field errors next to their fields.

## 12. Security hygiene

- Never render `error.message` or raw server text as HTML. The only exception is boolean form labels, which
  may contain `<a href>`; sanitize those to allow-list `<a href>` only.
- `finish_redirect_uri` and `oauth_authorization_url` come from Authgear. Navigate to them as given; the only change is
  adding your own `state` to the OAuth URL when it has none (§5). Never take a redirect target from the Custom UI's own query string.
- Set a sensible CSP and `frame-ancestors 'none'` (or `X-Frame-Options: DENY`) at the host, to prevent
  click-jacking. Permit only the Authgear endpoint in `connect-src`, plus `wss://<authgear host>` for link OTP (not a bare
  `wss:`, which allows any host). If bot protection is used, its widget also needs its domains in `script-src` and
  `frame-src`, and possibly `connect-src`; take them from the provider's current CSP docs. Otherwise the widget breaks and
  every protected input fails. The deploy reference covers this.
- `/reset-password?code=…` and `/login-link?code=…` carry a live code in the URL. After reading it, remove it from the
  address bar with `history.replaceState`, and set `Referrer-Policy: no-referrer` (at least for those routes) so the code
  doesn't leak to third-party scripts or links.
- Don't store passwords, OTP codes or recovery codes anywhere. Keep only `state_token`, `urlQuery` and the
  OAuth state, in `sessionStorage`.

## 13. Copy and UX defaults

- One primary action per screen. Show "Back" when there is a previous state.
- Masked destinations: "We sent a 6-digit code to jo\*\*\*@example.com".
- Account-recovery identify: use neutral wording that doesn't confirm the account exists.
- Show a loading state while the flow is created.
- Mobile-first layout, labelled inputs, visible focus, and errors linked to their fields with `aria-describedby`.

## 14. Translations and `ui_locales`

**No hard-coded user-facing text.** Every string the user sees (headings, labels, buttons, hints, error messages,
`aria-label`s, the page `<title>`) comes from a translation file. Components only use keys.

The rest of this section is the **default**. If the user asked for a different way to handle translations (another
library or file format, a translation service, specific languages, …), follow their instruction instead, and record it
in the manifest so update runs keep it.

- **Languages:** read `localization.supported_languages` and `localization.fallback_language` from the config (the
  server's defaults are `en` and `[fallback]`, `pkg/lib/config/localization.go`). Generate one JSON file per supported
  language, e.g. `src/i18n/locales/en.json`, `zh-HK.json`, with the same keys in each. Write the fallback language
  first, then translate it into the others. Tell the user that generated translations need a native speaker's review.
- **Keys:** group them by screen (`login.title`, `password.submit`, `otp.sentTo`, …) plus `common.*` and `errors.*`.
  Error messages from `error-handling.md` are keys too (`errors.InvalidCredentials`, `errors.generic`, …).
  Use interpolation for values (`"sentTo": "We sent a code to {{target}}"`) and the library's plural support for counts
  (attempts, seconds). Never build sentences by concatenating strings.
- **Choosing the language**, in order: each tag in `ui_locales` (space-separated, from the stored `urlQuery`), then
  `navigator.languages`, then the fallback language. Match each preference against the supported languages by BCP 47
  (exact tag first, then the base language, e.g. `zh-Hant-HK` → `zh-HK` or `zh`). This mirrors the server's
  `Resolve` in `pkg/util/intl/resolve.go`, so the UI and Authgear's emails/SMS (which use `ui_locales` from `url_query`)
  agree on the language.
- **Apply it:** set `<html lang>`, and `dir="rtl"` for right-to-left languages (`pkg/util/intl/rtl.go` lists them); use
  logical CSS properties (`margin-inline-start`, …) so RTL layouts work. Format numbers and times with `Intl`. Pass the
  language to the bot protection widget, if any (Turnstile / reCAPTCHA both take a language option).
- `/reset-password` and `/login-link` have no `ui_locales`: fall back to `navigator.languages`.
- A language switcher is optional; if you add one, keep `ui_locales` in the stored `urlQuery` in sync, so the flow's
  messages switch too.

## 15. Visual design baseline

Apply `manifest.design` from the layout picker (SKILL.md step 3). The rest follows this baseline: the default must look
finished, like a modern product's sign-in page, not a bare form.

- **Theme tokens in one place** (`src/theme.css`, or the styling library's theme): colours (background, surface, text,
  muted text, border, primary, primary text, danger, success, focus ring), radius, spacing, shadow, heading and body fonts. Take the
  colours from the brand used in the picker, or one accessible neutral palette with a single primary colour. Restyling
  should mostly mean editing this one file.
  - `roundness` → control radius: `small` 4px, `medium` 8px, `large` 999px.
  - `density` → form padding and gaps: `loose`, `standard` or `compact`.
  - `headingFont` → screen titles; `bodyFont` → everything else. `System` is the system font stack; otherwise load
    that family, with the system stack as fallback. Load each family once, even when both use it. A manifest from an
    earlier build may have a single `font`: use it for both.
- **Light and dark mode:** `colorScheme` `auto` follows the device (`prefers-color-scheme`); `light` or `dark` always
  uses that one. In every case, `x_color_scheme` from §2 overrides it when present. Check text contrast (WCAG AA) in
  each scheme the UI can show.
- **Layout (`AuthShell`):** `center`: a centred card (max width ~400px) over the brand background or picture. `left`:
  picture on the left, form on the right. `right`: form on the left, picture on the right. On mobile, stack the picture
  above a full-width form with comfortable padding. Use a consistent spacing scale, a clear heading and one-line
  subheading per screen, and a full-width primary button.
- **Typography:** a clear size hierarchy and readable line height.
- **Controls:** plain `<form>`, `<input>` and `<button>` elements (no wrappers that break password manager autofill),
  with clear labels, a visible focus ring for keyboard use, and inline error text under the field. Radix moves focus
  from script when a tab or option is clicked, and Chromium then shows the keyboard ring on a mouse click: record the
  last input (`pointerdown` vs `keydown`, e.g. on `<html data-input>`) and hide `:focus-visible` on non-text controls
  after pointer input. Text fields keep their ring. Buttons with primary / secondary /
  link styles, a disabled style, and a spinner while submitting (disable double submit). A password show/hide toggle.
  A segmented or large single input for OTP codes. A resend button with its countdown. The pointer cursor on everything
  clickable (buttons, tabs, options, checkboxes, labels); Tailwind v4's base styles reset buttons to the default cursor.
  Controls placed side by side (e.g. a phone number's country picker and number field) size themselves: don't share
  a full-width class between them.
- **Lists of choices** (identification options, authenticators, recovery channels, OAuth providers) as clear,
  full-width option rows or buttons, with an "or" divider between password and social login. For provider logos, follow
  each provider's brand guidelines, or show text only.
- **Feedback:** an alert component (error / info / success), a loading state while a flow is created, and a success
  screen design for "Password changed" and similar end states.
- **Small touches:** the page `<title>` per screen, a favicon (the user's logo if they gave one, else a placeholder),
  smooth (not flashy) transitions, and no layout jump when errors appear.

Check it in the `/__preview` gallery and the browser test (`verify.md`): screenshots of the main screens at mobile
and desktop width, in each colour scheme the UI can show, and fix what looks off before finishing.

## 16. Unit tests for the integration code

Write them alongside each piece (and commit them with it), so a later update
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
- **Entry and storage rules:** `urlQuery` capture and override (§2), Back/reload resume, the
  "start from your app" case.
- **Errors and i18n:** each mapped `reason` (and `info.cause.kind`) gives the right translation key; locale resolution
  from `ui_locales`; every translation file has the same keys.

Build the fixtures from the upstream spec and the source's `json` tags (and, after the browser test, from real
responses with tokens and personal data removed). Keep them in one place, e.g. `src/authflow/__fixtures__/`.
