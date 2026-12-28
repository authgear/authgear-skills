# Deploy target: Cloudflare

## Read before deploying (always use the current docs)

- Static SPA on Workers (Cloudflare's current recommendation for new static sites):
  https://developers.cloudflare.com/workers/static-assets/ and the SPA routing section
  https://developers.cloudflare.com/workers/static-assets/routing/single-page-application/
- Vite on Workers (Cloudflare's Vite plugin): https://developers.cloudflare.com/workers/vite-plugin/
- React framework guide: https://developers.cloudflare.com/workers/framework-guides/web-apps/react/
- Wrangler CLI and config: https://developers.cloudflare.com/workers/wrangler/
- Custom domains: https://developers.cloudflare.com/workers/configuration/routing/custom-domains/
- Response headers for static assets (`_headers`): https://developers.cloudflare.com/workers/static-assets/headers/
- Pages is still supported: https://developers.cloudflare.com/pages/. Use it only if the user already uses Pages,
  or asks for it.

Follow what those pages say today: config file format, the SPA fallback setting, and the deploy command.

## Requirements

1. **SPA fallback.** Unknown paths (`/login`, `/signup`, `/oauth-callback`, `/reset-password`, `/login-link`, …) must serve `index.html`.
   On Workers static assets, this is the single-page-application `not_found_handling` setting. Verify a direct hit
   on `/login?...` after deploying.
2. **Build-time env.** `VITE_*` values are inlined at build time. Set `VITE_AUTHGEAR_ENDPOINT` (and the others)
   in `.env.production`, or in the CI build environment. Runtime Worker vars/secrets do **not** reach the static bundle.
3. **Auth.** The user runs `npx wrangler login` themselves; suggest `! npx wrangler login`. Never ask for their API token in chat.
   For CI, point them to the docs for `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`.
4. **Name.** Use the project name (`projectName` in the manifest) as the Worker name.
   If Cloudflare rejects it (naming rules or already taken), ask the user for another name.
5. **Confirm before the first deploy**, in the one step 8 question (`references/deploy-and-hand-off.md`). It publishes to the user's account and creates a public URL.
6. **Headers** (via `_headers` or the documented mechanism):
   - `Content-Security-Policy` with `connect-src 'self' <authgear endpoint> wss://<authgear host>` and
     `frame-ancestors 'none'`. If bot protection is used, add the provider's domains to `script-src` and `frame-src` (and
     `connect-src` if its docs say so), per Turnstile's / reCAPTCHA's current CSP guidance. Test the widget after deploying.
   - `Cache-Control: no-cache` for `index.html`. Hashed `/assets/*` can be cached long.
   - `Referrer-Policy: no-referrer` (or at least `strict-origin`), so a code in `/reset-password?code=…` or `/login-link?code=…` can't leak.
7. **Domain choice.** Ask in the same step 8 question:
   - `*.workers.dev` is fine for a first test. It is **cross-site** with Authgear; see `references/flow-config.md` → Cross-site limitations,
     and warn the user if the YAML uses any of those features.
   - For production, recommend a custom domain on the **same registrable domain** as the project's Authgear
     custom domain (e.g. UI `login.example.com`, Authgear `auth.example.com`). If passkeys are used in browsers, it
     must be a subdomain of the Authgear host instead (e.g. `login.auth.example.com`). The zone must be on Cloudflare.
   - If Apple sign-in is in the plan (on Cloudflare it gets a POST callback route by default), the deploy needs a Worker script (not assets only).
     In SPA mode, browser **navigation** requests (Apple's form POST is one) are served `index.html` without running the
     Worker. So configure `assets.run_worker_first` for that route (see the "Navigation requests" section of the SPA routing
     page above), and test that a real POST reaches the Worker.
   - Passkeys in a browser need the UI on Authgear's host or a subdomain of it. If Authgear is still on its default domain
     (e.g. `*.authgear.cloud`), no host the user controls qualifies, so the user first needs an Authgear **custom domain**.
8. **After deploying:** set the project's Custom UI sign-in page (`ui.custom_ui_endpoints.authentication`) to
   `https://<deployed host>/login` (or whichever route is the entry); see `references/deploy-and-hand-off.md`. Add `https://<deployed host>/oauth-callback` to each OAuth provider's console.
   If bot protection is used, add the deployed host to the Turnstile / reCAPTCHA key's allowed hostnames.
   If the build has link pages, set `account_recovery` → `https://<deployed host>/reset-password` and `login_link` →
   `https://<deployed host>/login-link` in the same place.
   Then smoke-test via the authorize URL.
9. Record the deployed URL and the Worker/project name in `.authgear/manifest.json` (`deploy.url`, `deploy.name`),
   so update runs can redeploy without asking again.
