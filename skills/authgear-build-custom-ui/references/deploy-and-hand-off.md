# Deploy and hand off

## Deploy (step 8)

If the user chose **Build only** (step 1b), don't deploy. List what any host must provide,
from `references/deploy/cloudflare.md`: SPA fallback to `index.html`, the security headers (CSP, `Referrer-Policy`,
`frame-ancestors`), and Apple's `form_post` callback if Apple is used. Tell them to set the project's Custom UI pages
(below) once they've deployed.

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

## Hand-off checklist (step 9)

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
- **Hosting domain.** See `flow-config.md` → Cross-site limitations.
- **Mobile apps**, if passkeys are used inside a native app's WebView. Portal: Applications → the native app client →
  Passkeys & passwords in mobile apps → Add iOS app / Add Android app (needs a custom domain). With the Portal MCP server,
  add them yourself (`x_native_apps`) once the user gives the app details. This is in addition to the
  domain rule (`authflow-api.md` → passkey erratum).
