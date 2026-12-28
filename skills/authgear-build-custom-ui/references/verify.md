# Test the Custom UI against Authgear

Read this at step 6, and again after deploying (step 8).

**Test against Authgear.** This needs a **test client**: a Single Page Application client named for local Custom UI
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
