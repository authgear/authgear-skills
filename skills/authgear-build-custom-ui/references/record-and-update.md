# The build record, and updating from it

## The build record (step 7)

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
  Use the real choices: e.g. `framework` `"vue-spa"`; `deployTarget` `"vercel"`, or `"none"` for Build only.
- `.authgear/flow-map.md`: for each flow, the step tree from the YAML
  (each step's JSON pointer, e.g. `/login_flows/0/steps/0/one_of/1/steps/0`), the
  screen it produces, the source file(s) that implement it, and the test file(s) that cover it. Also list the
  accepted warnings from step 2 and the reason each was accepted.
  Write it from the code, not from the plan: check that every named file exists, that each screen title matches the
  locale file, and that each row describes a screen that was actually built. A later update run trusts this map.

## Updating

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
3. Repeat the checks in step 2 on the new YAML: the review checklist, the Custom UI plan warning and Apple. Show the user the change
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
