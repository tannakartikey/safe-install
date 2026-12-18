# Checking this computer

Read-only: read files, change nothing, and run nothing but version checks and the listings named here. Many of
these files hold keys: name the variable or the file, never the value, and never print a key file. On Windows, `~`
below is `%USERPROFILE%`; `%APPDATA%` is `~\AppData\Roaming` and `%LOCALAPPDATA%` is `~\AppData\Local`. In Windows
PowerShell, use `curl.exe` or `Invoke-RestMethod`, not `curl`.

Report as `SKILL.md` says under "Checking this computer": the overall picture first, then only what needs the person,
and say that a checkup isn't a malware scan.

## 1. What runs on its own: agents' hooks and settings

- Claude Code: `~/.claude/settings.json` and `settings.local.json`: `hooks`, `statusLine`, `apiKeyHelper` and the
  other helper commands, and `env`. A company's managed settings, if any: `/Library/Application Support/ClaudeCode/`
  (Mac), `/etc/claude-code/` (Linux), `C:\Program Files\ClaudeCode\` (Windows). Plugins, under `~/.claude/plugins/`:
  `hooks/hooks.json`, `monitors/monitors.json`, and the `hooks` in `.claude-plugin/plugin.json`.
- Codex: `notify` and `[hooks]` in `~/.codex/config.toml`, and `~/.codex/hooks.json` (or the same in `$CODEX_HOME`).
- Cursor and Grok Build: `~/.cursor/hooks.json`. Gemini CLI: `hooks` in `~/.gemini/settings.json`. Windsurf:
  `~/.codeium/windsurf/hooks.json`.

**Permission prompts.** Claude Code's auto mode (its starting mode since version 2.1.283, where a classifier reviews
each action) and Codex's default sandbox are normal: don't report them. `REVIEW` only prompts turned off altogether,
since every command an agent decides on then runs, including one a web page or a repository talked it into:
- `permissions.defaultMode` set to `bypassPermissions`, or `skipDangerousModePermissionPrompt: true` (someone
  accepted bypass mode), in `~/.claude/settings.json`;
- `approval_policy = "never"` with `sandbox_mode = "danger-full-access"` in Codex's `config.toml`;
- `--dangerously-skip-permissions`, `--yolo` or `--approval-mode=yolo` in shell startup files (`~/.zshrc`,
  `~/.bashrc`, `~/.bash_profile`, `~/.profile`, PowerShell's `$PROFILE`), aliases or scripts. Report the file and line
  number only: `command grep -nE -- '--dangerously-skip-permissions|--yolo|approval-mode.yolo' <files> | cut -d: -f1,2`;
- allow rules that run anything: `Bash(*)`, or an interpreter with any arguments (`python`, `node`, `bash`).

That suits a throwaway container or virtual machine without the person's keys, not the computer that holds them.
Where folder trust ships off (Cursor, Grok Build, Gemini CLI), offer once to turn it on (`good-practice.md`).

For each hook, what does the command run? Open that file too. A hook that runs a file nobody recognises, fetches
from the internet or decodes text is a sign of an attack (`SKILL.md`, "If you find a sign of an attack"). So is an
`env` entry from the STOP list under "Code from outside" that the person can't explain.

## 2. MCP servers, in every client

| Client | Where its servers are listed |
|---|---|
| Claude Code | `~/.claude.json`: `mcpServers`, and again under each folder in `projects`; each project's `.mcp.json`; plugins' `.mcp.json` and `.claude-plugin/plugin.json` |
| Claude Desktop | `claude_desktop_config.json` in `~/Library/Application Support/Claude/` (Mac), `%APPDATA%\Claude\` (Windows; the Microsoft Store version uses `%LOCALAPPDATA%\Packages\Claude_…\LocalCache\Roaming\Claude\`), `~/.config/Claude/` (Linux). One-click extensions aren't in it: they're under Settings, Extensions, and in a `Claude Extensions` folder beside it, each with a `manifest.json` that names what it runs |
| Cursor | `~/.cursor/mcp.json`, and `.cursor/mcp.json` in projects |
| Grok Build | `[mcp_servers.<name>]` in `~/.grok/config.toml` and a project's `.grok/config.toml`; it also loads `~/.claude.json`, `.cursor/mcp.json` and `.mcp.json` |
| Codex | `[mcp_servers.<name>]` in `~/.codex/config.toml` |
| Gemini CLI | `mcpServers` in `~/.gemini/settings.json`; extensions in `~/.gemini/extensions/` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Antigravity | its `mcp_config.json` (its MCP manager's "Copy Config File Path" shows where), and repositories' own `mcp_config.json` |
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
- Claude Code's memory, which it writes itself and loads at each session's start: `~/.claude/projects/*/memory/` and
  `~/.claude/agent-memory/`. Read those folders against the STOP list too, but not the transcripts beside them.
- A plugin can update itself from its marketplace, so check what's installed now: `claude plugin details <name>`
  lists its parts. Its mods change Claude Code itself: read them as you would hooks.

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

A build whose first number is below the current Chrome's is missing security fixes. A build no project uses doesn't
run: it's tidying. Chrome a point release behind usually just needs a relaunch. Offer to upgrade Playwright (or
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
  `webRequestBlocking`, `debugger`, `proxy`, `nativeMessaging` and `management`. Most SEO extensions also hold
  `tabs`, `scripting`, `downloads` or `history`, which alone aren't worth naming.
- **Its name:** a name like `__MSG_appName__` is in `_locales/<default_locale>/messages.json`.

**Extensions forced on by a policy** can't be removed by the person, and malware uses that: `chrome://policy` lists
them. They're set in `/Library/Managed Preferences/` and configuration profiles (Mac), under
`HKLM\SOFTWARE\Policies\Google\Chrome` and `HKCU\SOFTWARE\Policies\Google\Chrome` (Windows), and in
`/etc/opt/chrome/policies/managed/` (Linux). On a computer no company manages, a policy nobody recognises is a sign of
an attack.

Name for the person, first, those from outside the store, then those that can read every site with a sensitive
permission: no others. Give the rest as one count, with how many of them can read every site, and suggest
switching those to "On select" under each extension's Details (older Chrome says "On click": give both names).
Give no verdicts: no free malware list for extensions exists. Fewer is safer.

## 6. Global tools

List them (`npm ls -g --depth=0`, `pnpm ls -g`, `pipx list --short`, `uv tool list`) and check them all in one OSV
request (`SKILL.md`, "Packages"). Add the agents themselves, however they were installed: `claude --version`,
`codex --version` and `gemini --version`, looked up as `@anthropic-ai/claude-code`, `@openai/codex` and
`@google/gemini-cli` on npm. A flaw in an agent can be among the worst on the computer.

## 7. What listens on the network

Programs waiting for connections, read-only:
- Mac and Linux: `lsof -nP -iTCP -sTCP:LISTEN` (Linux also `ss -tlnp`). Windows PowerShell:
  `Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess`, and
  `Get-Process -Id <number>` for a program's name. Without admin rights these show the person's own programs, which
  are the ones that matter here.
- `127.0.0.1`, `[::1]` or `localhost`: only this computer can connect. `*`, `0.0.0.0` or `[::]`: anyone on the same
  network can, such as a café's or a client's Wi-Fi. When something does, say whether a Mac's firewall is on
  (`/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`); it's off unless the person turned it on.
- Point out what the person or their tools started that listens on all addresses: dev servers (often `node`,
  `python`, `ruby`, `php` or `java`, on ports such as 3000, 5173 and 8000 to 8080), notebooks (Jupyter, 8888),
  databases (5432, 3306, 6379, 27017), local AI tools (Ollama 11434, LM Studio 1234, n8n 5678, ComfyUI 8188), local
  MCP servers and Docker's published ports. Each should listen on `127.0.0.1` only: suggest restarting it that way
  (for Vite, without `--host`; for Docker, `127.0.0.1:<port>:<port>`).
- A browser with a debugging port (often 9222) can be driven by any program on this computer: `REVIEW`, unless its
  profile is signed in to nothing.
- Tunnels put a local server on the internet: a running `ngrok` or `cloudflared` (`ps -eo comm`, or Task Manager) is
  worth a question.
- The system's own listeners are normal, so leave them out: on a Mac, `ControlCe` (AirPlay, ports 5000 and 7000),
  `rapportd`, and sharing the person turned on in System Settings; on Windows, `System`, `svchost`, `lsass`,
  `wininit`, `services` and `spoolsv`; on Linux, `systemd-resolved` and `cupsd` on 127.0.0.1, and an SSH server they
  run on purpose.

## 8. Keys lying around

Tidying, by file name and count only. Never open these files, not even to list their fields, and never print a line
from them: the name says enough, and whatever an agent reads stays in its saved conversation.

```
find ~/Downloads ~/Desktop ~/Documents -maxdepth 3 -type f \( -name .env -o -name '*service_account*.json' -o -name 'credentials*.json' -o -name '*.pem' \)
command grep -cE 'sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}' ~/.zsh_history ~/.bash_history 2>/dev/null
```

- The first lists key files in Downloads, Desktop and Documents. Suggest moving each where the tool that needs it
  expects it, or deleting it once its key is replaced.
- The second counts keys typed into commands, in shell history (PowerShell keeps its own, at
  `(Get-PSReadLineOption).HistorySavePath`). Suggest replacing those keys.
- Saved logins in plain files: `~/.git-credentials`; FileZilla's saved passwords without a master password; Codex's
  `~/.codex/auth.json` unless `cli_auth_credentials_store = "keyring"` is set.

## 9. The disk and updates

- **Disk encryption:** Mac, `fdesetup status`; Windows, Settings, then Privacy & security, then Device encryption or
  BitLocker; Linux, `lsblk -f` shows `crypto_LUKS`. If it's off: tidying, with the vendor's steps
  (`good-practice.md`).
- **Automatic updates** for the operating system: ask, or look in its settings.

## 10. What current advisories name

`active-threats.md` names, under each campaign's "What to do", the files, folders and packages it leaves behind.
Look for each one, read-only. One found is a sign of an attack.

End by offering, in one line, the habits that catch what checks can't (`good-practice.md`).
