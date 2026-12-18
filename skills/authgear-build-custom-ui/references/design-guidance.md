# Layout picker

After the screen plan is confirmed (SKILL.md step 2), the user picks a layout and fine-tunes it in
`assets/layouts/layout-picker.html`. The result goes in `manifest.design`.

## 1. Fill in their materials

Copy the picker and replace `BRAND` with the user's logo, colours, photo, and the sign-in copy from the screen plan. Every
preview shows the same content; only the layout differs. They should look like finished sign-in pages: logo, title,
social buttons and fields on the form, and the user's picture behind the centred card or in the side panel. Don't put a
long sentence in that panel.

The form must show the first screen the UI will build, not a generic one:
- `socials`: the OAuth providers in the config, in its order, each drawn as a full-width "Continue with …" button
  (`continueWith`). Leave it empty when there are none; the "or" rule then goes too.
- `loginIds`: the login IDs the identify step offers (email, phone, username), one entry each. Two or more show as tabs
  with one field, as the built UI does; one shows its field alone. Give a phone entry `country` with the calling code of
  the default country (e.g. `"+852"`). Don't add a password field: the identify step doesn't ask for one.

- A logo and no colours: take the colours from the logo.
- No picture: don't draw unrelated circles, blobs or patterns. Extend the logo instead, repeating or enlarging its own
  shapes in its colours (a bus mark can become a simple route), and put that drawing in `BRAND.artSvg`. No logo either:
  leave `artSvg` empty, so the panel is a flat brand colour.
- No logo and no picture in the conversation: ask once for a logo, and for a photo only if they want one on the page.
  Wait for it before showing the picker.
- Translate the visible text into the user's language: the sign-in copy in `BRAND` and the picker's labels in `UI`.
  Keep the JSON keys and `data-value` codes in English.

`BRAND.fonts` always starts with `{ name: "System", family: "system-ui, sans-serif" }`. If the user named a font, add
it next. Then add up to three fonts that suit the logo, the brand name and the language of the sign-in copy. For a
non-Latin script (e.g. Chinese, Japanese, Arabic), a font must be able to draw it, or it falls back to the system font
and looks unchanged. Label the chips with the real font names, not moods like "Modern". The same list is offered twice:
once for the heading font (the page title) and once for the body font (everything else), so the user can pair a display
font with a plain one.

## 2. Show it

Write the filled-in copy as `index.html` in a new temporary folder outside the project, with its images next to it
(`logoSrc`, `logoDarkSrc` and `photoSrc` are paths relative to it). If the brand has a light logo for dark backgrounds,
set `logoDarkSrc`; otherwise the picker turns the logo white in dark mode.

**Serve it with `assets/layouts/picker-server.mjs`** (Node, no dependencies), so the choice comes back to you without
the user copying anything:

```bash
node <skill dir>/assets/layouts/picker-server.mjs <folder> --open
```

It prints `{"url": "http://localhost:PORT/?key=…", "resultFile": "<folder>/result.json"}` (also saved in
`<folder>/server-info.json`), and `--open` opens the browser. Always give the user the **full** URL: without the `?key=`
the server refuses the page. It stops by itself after 2 hours idle (`--idle-minutes`).

The server must keep running after your tool call returns. Start it with your agent's way of running a command in the
background:
- **Claude Code:** the Bash tool with `run_in_background: true`.
- **Gemini CLI:** `is_background: true` on the shell tool call.
- **Copilot CLI:** its non-blocking (background) shell mode.
- **Other agents** (e.g. Codex): their background-process mechanism. If processes don't survive between turns, use the
  fallback below.
- Remote or container setups where the browser can't reach `localhost`: add `--host 0.0.0.0 --url-host <reachable host>`.

**Fallbacks:**
- The client renders HTML in the conversation (e.g. an artifact or canvas): show the page there instead.
- No Node, or no way to keep a process running: open `index.html` directly (e.g. `open` on macOS) and give the user its
  path. Pressing "Use this" then copies the JSON for them to paste back.

The picker is the question: don't also ask the layout or the adjustments with AskUserQuestion. It opens on three
previews (Center, Left, Right) with nothing selected; don't choose for the user. Clicking one shows it large with the
adjustments: roundness, density, heading font, body font, and appearance (auto, light or dark). Tell the user to press **Use this** and then come back and
say they're done.

## 3. Read the result

When the user says they're done, read `result.json` (served) or take the JSON they pasted (file or inline):

```json
{
  "layout": "left",
  "roundness": "medium",
  "density": "standard",
  "headingFont": "Source Serif 4",
  "bodyFont": "Inter",
  "colorScheme": "auto"
}
```

`layout` is `center`, `left` or `right`. `roundness` is `small`, `medium` or `large`. `density` is `loose`, `standard`
or `compact`. `headingFont` and `bodyFont` are the font names they clicked. `colorScheme` is `auto` (follow the device), `light` or `dark`. If `result.json` is missing,
they didn't press the button: ask them to. Record the result in `manifest.design`, then stop the server (kill the
process you started). Apply later visual requests ("make the logo smaller") when they ask.
