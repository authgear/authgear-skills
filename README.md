# Authgear Skills

Installable skills for AI coding agents ([Cursor](https://cursor.com), [Claude Code](https://claude.ai), [Codex](https://codex.dev), [OpenCode](https://opencode.dev), [Gemini CLI](https://ai.google.dev/gemini-api/docs), and similar) to integrate [Authgear](https://www.authgear.com/) into your projects.

## Skills

- **authgear-integration** (`skills/authgear-integration/`) — Add Authgear sign-in to an app, or protect an API with Authgear tokens. When the Authgear MCP server is connected, it also creates the application and registers its redirect URIs:
  - **Single-page apps**: React, Vue, Angular, plain JavaScript
  - **Mobile apps**: iOS, Android, Flutter, React Native, Ionic (Capacitor)
  - **Regular web apps**: Express, Flask, Laravel, PHP, ASP.NET Core, Spring Boot, Next.js
  - **Backend APIs**: JWT validation in Python, Node.js, Go, Java, PHP and ASP.NET Core; NestJS; nginx with the Authgear resolver
- **authgear-build-custom-ui** (`skills/authgear-build-custom-ui/`) — Build a Custom UI (login / signup / forgot-password pages) on the Authentication Flow API from your `authentication_flow` YAML, pick and fine-tune a visual design direction interactively, deploy it, and update it when the YAML changes:
  - **Frameworks**: React (SPA)
  - **Deploy targets**: Cloudflare

## Installation

### Authgear plugin (Claude Code and Codex)

The plugin bundles these skills with the Authgear MCP server, which lets your agent read and change your Authgear projects' settings. The MCP server is for Authgear Cloud.

Claude Code:

```
/plugin marketplace add authgear/authgear-skills
/plugin install authgear@authgear-skills
```

Then run `/mcp`, choose the Authgear server, and sign in to Authgear in your browser.

Codex:

```bash
codex plugin marketplace add authgear/authgear-skills
codex plugin add authgear@authgear-skills
```

Then run `codex mcp login authgear-portal` to sign in to Authgear in your browser.

### Skills only

Install with [`npx skills`](https://github.com/vercel-labs/skills):

```bash
# All skills
npx skills add authgear/authgear-skills

# A single skill
npx skills add authgear/authgear-skills --skill authgear-integration
npx skills add authgear/authgear-skills --skill authgear-build-custom-ui
```

Or point your agent's skills path at this repo (or copy a folder from `skills/`).

## Usage

Once installed, just ask your agent, e.g. "add Authgear login to my React app" (authgear-integration) or "build a custom UI for my Authgear authentication flow" (authgear-build-custom-ui). The agent picks the matching skill.

## Structure

```
.claude-plugin/           # plugin and marketplace manifests (read by Claude Code and Codex)
.mcp.json                 # the Authgear MCP server the plugin adds
skills/
  authgear-integration/   # Authgear integration skill
    SKILL.md              # workflow: detect the app type, set up the application, implement, verify
    references/           # one file per framework, plus setup-portal/setup-mcp and common-patterns
  authgear-build-custom-ui/  # Custom UI (Authentication Flow API) skill
    SKILL.md
    assets/               # layout picker page (layouts/layout-picker.html)
    references/           # links to upstream specs/source + errata, design guidance, frameworks/, deploy/
```
