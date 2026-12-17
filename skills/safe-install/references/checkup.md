# Checking this computer

Read-only: read files, change nothing, and run nothing but version checks. Many of these files hold keys: name the
variable or the file, never the value. On Windows, `~` below is `%USERPROFILE%`; `%APPDATA%` is `~\AppData\Roaming` and
`%LOCALAPPDATA%` is `~\AppData\Local`. In Windows PowerShell, use `curl.exe` or `Invoke-RestMethod`, not `curl`.

Report as `SKILL.md` says under "Checking this computer": the overall picture first, then only what needs the person,
and say that a checkup isn't a malware scan.

## 1. What runs on its own: agents' hooks

- Claude Code: `~/.claude/settings.json` and `settings.local.json`: `hooks`, `statusLine`, `apiKeyHelper` and the
  other helper commands, and `env`. A company's managed settings, if any: `/Library/Application Support/ClaudeCode/`
  (Mac), `/etc/claude-code/` (Linux), `C:\Program Files\ClaudeCode\` (Windows). Plugins, under `~/.claude/plugins/`:
  `hooks/hooks.json`, `monitors/monitors.json`, and the `hooks` in `.claude-plugin/plugin.json`.
- Codex: `notify` and `[hooks]` in `~/.codex/config.toml`, and `~/.codex/hooks.json` (or the same in `$CODEX_HOME`).
- Cursor: `~/.cursor/hooks.json`. Gemini CLI: `hooks` in `~/.gemini/settings.json`. Windsurf:
  `~/.codeium/windsurf/hooks.json`.

For each, what does the command run? Open that file too. A hook that runs a file nobody recognises, fetches from the
internet or decodes text is a sign of an attack (`SKILL.md`, "If you find a sign of an attack"). So is an `env` entry
from the STOP list under "Code from outside" that the person can't explain.

## 2. MCP servers, in every client

| Client | Where its servers are listed |
|---|---|
| Claude Code | `~/.claude.json`: `mcpServers`, and again under each folder in `projects`; each project's `.mcp.json`; plugins' `.mcp.json` and `.claude-plugin/plugin.json` |
| Claude Desktop | `claude_desktop_config.json` in `~/Library/Application Support/Claude/` (Mac), `%APPDATA%\Claude\` (Windows; the Microsoft Store version uses `%LOCALAPPDATA%\Packages\Claude_…\LocalCache\Roaming\Claude\`), `~/.config/Claude/` (Linux). One-click extensions aren't in it: they're under Settings, Extensions, and in a `Claude Extensions` folder beside it, each with a `manifest.json` that names what it runs |
| Cursor | `~/.cursor/mcp.json`, and `.cursor/mcp.json` in projects |
| Codex | `[mcp_servers.<name>]` in `~/.codex/config.toml` |
| Gemini CLI | `mcpServers` in `~/.gemini/settings.json`; extensions in `~/.gemini/extensions/` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| VS Code | `servers` in `mcp.json` in its user folder: `~/Library/Application Support/Code/User/` (Mac), `%APPDATA%\Code\User\` (Windows), `~/.config/Code/User/` (Linux) |

These files hold keys, in settings and sometimes inside a command or web address. Pull out only what each server
runs, its web address's host, and the names of its variables and headers; for example, with jq, on each JSON file:

```
jq '[.. | objects | (.mcpServers? // .servers? // empty) | objects | to_entries[] | .value as $v | ([($v.args // [])[] | tostring]) as $a | ([$a[] | test("^-") | not] | index(true)) as $k | {name: .key, command: $v.command, runs: (if $k == null then $a else $a[0:$k+1] end), more_args: (if $k == null then 0 else ($a|length) - $k - 1 end), url: (($v.url // $v.serverUrl // $v.httpUrl) | if . then capture("^(?<s>[a-z]+://)([^/@]*@)?(?<h>[^/?#]+)") | .s + .h else null end), env: ($v.env // {} | keys), headers: ($v.headers // {} | keys)}]' <file>
```

For each server, note what it runs, whether its package is pinned to an exact version, and who publishes it. Check
all their packages in one OSV request (`SKILL.md`, "Packages"). Point out:
- an unpinned package (`npx -y <name>`, `uvx <name>`): it fetches whatever is newest at each start;
- a package from a git repository or web address, or a local file nobody recognises;
- a remote server that isn't https on its vendor's own domain;
- a command that runs a file from Downloads or a temporary folder.

## 3. Skills, plugins and the agents' own instructions

- Skills and plugins: `~/.claude/skills/` and `~/.claude/plugins/` (`installed_plugins.json` lists the plugins);
  Codex's `~/.agents/skills/` (older versions: `~/.codex/skills/`). Search them all for hidden characters, read the
  parts that run on their own (`SKILL.md`, "Skills, plugins, rules and prompts"), and read any the person doesn't
  recognise against the STOP list.
- Instructions every session loads, where planted orders would stay: `~/.claude/CLAUDE.md`, and `rules/`, `agents/`
  and `commands/` in `~/.claude/`; `~/.codex/AGENTS.md`; `~/.gemini/GEMINI.md`. Read them against the same STOP list.

## 4. Browsers

The installed version:
- Mac: `defaults read "/Applications/Google Chrome.app/Contents/Info" CFBundleShortVersionString`, and the same for
  `Microsoft Edge.app`, `Brave Browser.app` and `Chromium.app`.
- Windows: `(Get-Item "$env:ProgramFiles\Google\Chrome\Application\chrome.exe").VersionInfo.ProductVersion`, or under
  `${env:ProgramFiles(x86)}` or `$env:LOCALAPPDATA`.
- Linux: `google-chrome --version`, `chromium --version`, `microsoft-edge --version`, `brave-browser --version`.

Chrome's latest stable version:
`curl -sS "https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions?pageSize=1"` (`win64`
or `linux` for the others). Chromium has the same numbers, and Edge the same first number. For Brave, and whenever
in doubt, the browser's About page shows its version and updates it.

**Automation browsers.** Playwright keeps its builds in `~/Library/Caches/ms-playwright/` (Mac),
`%LOCALAPPDATA%\ms-playwright\` (Windows) and `~/.cache/ms-playwright/` (Linux); Puppeteer in `~/.cache/puppeteer/`,
in folders named after the version. Each Playwright folder (`chromium-<number>`, `chromium_headless_shell-<number>`)
is one build. Its version:
- in a project that uses it, `browserVersion` in `node_modules/playwright-core/browsers.json`;
- otherwise, on a Mac, `CFBundleShortVersionString` in the `Info.plist` of the `.app` inside the build; on Linux, the
  build's `chrome` or `chrome-headless-shell` program with `--version`; on Windows, the `ProductVersion` of its `.exe`.

A build whose first number is below the current Chrome's is missing security fixes. Offer to upgrade Playwright (or
Puppeteer) in the projects that use it and then run `npx playwright install`. Old builds that no project uses can go;
that's the person's call.

## 5. Extensions

Browser profiles, each with `Default`, `Profile 1` and so on inside:

| Browser | Mac, in `~/Library/Application Support/` | Windows, in `%LOCALAPPDATA%\` | Linux, in `~/.config/` |
|---|---|---|---|
| Chrome | `Google/Chrome/` | `Google\Chrome\User Data\` | `google-chrome/` |
| Edge | `Microsoft Edge/` | `Microsoft\Edge\User Data\` | `microsoft-edge/` |
| Brave | `BraveSoftware/Brave-Browser/` | `BraveSoftware\Brave-Browser\User Data\` | `BraveSoftware/Brave-Browser/` |
| Chromium | `Chromium/` | `Chromium\User Data\` | `chromium/` |
| Arc | `Arc/User Data/` | | |

On Linux, a snap or Flatpak browser keeps them in `~/snap/chromium/common/chromium/` or
`~/.var/app/<app id>/config/…`.

Each extension is `<profile>/Extensions/<id>/<version>_<n>/manifest.json`. From it:
- **Where it came from:** `update_url` is `https://clients2.google.com/service/update2/crx` for the Chrome Web Store
  and `https://edge.microsoft.com/extensionwebstorebase/v1/crx` for Edge's. Anything else, or none, means outside the
  store. Extensions loaded from a folder (developer mode) aren't under `Extensions/`: they're entries in the profile's
  `Secure Preferences` (or `Preferences`) under `extensions.settings`, each with a `path` of its own.
- **What it can reach:** `permissions`, `host_permissions`, and the `matches` of its `content_scripts`. `<all_urls>`,
  `*://*/*` and `https://*/*` mean every site. The sensitive permissions are `cookies`, `webRequest`,
  `webRequestBlocking`, `debugger`, `proxy`, `nativeMessaging`, `management`, `scripting`, `downloads`, `history` and
  `tabs`.
- **Its name:** a name like `__MSG_appName__` is in `_locales/<default_locale>/messages.json`.

**Extensions forced on by a policy** can't be removed by the person, and malware uses that: `chrome://policy` lists
them. They're set in `/Library/Managed Preferences/` and configuration profiles (Mac), under
`HKLM\SOFTWARE\Policies\Google\Chrome` and `HKCU\SOFTWARE\Policies\Google\Chrome` (Windows), and in
`/etc/opt/chrome/policies/managed/` (Linux). On a computer no company manages, a policy nobody recognises is a sign of
an attack.

List for the person those from outside the store first, then those that can read every site with sensitive
permissions. Give no verdicts: no free malware list for extensions exists. Fewer is safer.

## 6. Global tools

List them (`npm ls -g --depth=0`, `pnpm ls -g`, `pipx list --short`, `uv tool list`) and check them all in one OSV
request (`SKILL.md`, "Packages").

## 7. What current advisories name

`active-threats.md` names, under each campaign's "What to do", the files, folders and packages it leaves behind.
Look for each one, read-only. One found is a sign of an attack.
