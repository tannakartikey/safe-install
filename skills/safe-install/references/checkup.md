# Checking this computer

Read-only: read files, change nothing, and run nothing but version checks and the listings named here. On Windows,
`~` below is `%USERPROFILE%`; `%APPDATA%` is `~\AppData\Roaming` and `%LOCALAPPDATA%` is `~\AppData\Local`. In
Windows PowerShell, use `curl.exe` or `Invoke-RestMethod`, not `curl`.

Report as `SKILL.md` says under "Checking this computer": the overall picture first, then only what needs the person,
and say that a checkup isn't a malware scan. Keep your own eyes open beyond the steps here too: if anything else on the
computer looks unusual or out of place, mention it plainly. A command that fails, or a folder the system won't let you
read, is `COULDN'T CHECK` for that part, never a clean result.

**Reading settings without seeing keys.** Settings files, MCP configs, startup entries and crontabs hold keys, in
`env` blocks, headers, web addresses and command lines: never print one whole. Save this filter as `hide.jq` in a
new temporary folder (`mktemp -d`), called `<filters>` below:

```
def host: if type == "string" then ((capture("^(?<s>[A-Za-z][A-Za-z0-9+.-]*://)([^/?#]*@)?(?<h>[^/?#]*)") | .s + .h) // "(not a plain web address)") else . end;
def hide: gsub("(?<s>[A-Za-z][A-Za-z0-9+.-]*://)([^/\\s\"'?#]*@)?(?<h>[^/\\s\"'?#]+)[^\\s\"']*"; "\(.s)\(.h)/…")
  | gsub("(?<b>(?i:bearer|basic)\\s+)[^\\s\"']+"; "\(.b)…")
  | gsub("(?<k>[^\\s\"'=:,]*(?i:key|token|secret|passw|pwd|auth|cred|cookie|session|private|webhook)[^\\s\"'=:,]*[\"']?\\s*[=:]\\s*)(?:\"[^\"]*\"|'[^']*'|[^\\s\"',]+)"; "\(.k)…")
  | gsub("(?<f>(^|[\\s\"'])(-u|--user|-[-A-Za-z]*(?i:key|token|secret|pass|auth|cred)[-A-Za-z]*)[\"']?(\\s*,\\s*[\"']?|\\s+[\"']?))[^\\s\"',\\]]+"; "\(.f)…")
  | gsub("(?<p>sk-|sk_live_|rk_live_|whsec_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abpr]-|xapp-|AIza|GOCSPX-|1//0|AKIA|npm_|pypi-|hf_|SG\\.|re_)[A-Za-z0-9_.-]{8,}|(?<j>eyJ)[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"; "\(.p // .j)…");
def safe: walk(if type == "object" then with_entries(
    if (.key | test("^(?i:env|environment|headers|http_headers|EnvironmentVariables)$")) and (.value | type) == "object" then .value |= keys
    elif (.key | test("(?i:key|token|secret|passw|pwd|auth|cred|cookie|session|bearer|private|webhook)")) and (.key | test("(?i:Helper|Refresh|Export|Path|File|Dir|Mode|Store|Level|Prompt|Allow|Url|Host|Name|Type)s?$") | not) and (.value | type) == "string" then .value = "…"
    else . end) else . end)
  | walk(if type == "string" then hide else . end);
def mcp: [.. | objects | (.mcpServers? // .servers? // (if (.mcp? | type) == "object" then (.mcp.servers? // .mcp) else empty end)) | objects | to_entries[] | select((.value | type) == "object" and (.value | has("command") or has("url") or has("serverUrl") or has("httpUrl"))) | .value as $v
  | (if ($v.command | type) == "array" then ($v.command[0] // null) else $v.command end) as $cmd
  | ([if ($v.command | type) == "array" then $v.command[1:][] else empty end, ($v.args // [])[]] | map(tostring)) as $a
  | (($cmd // "") | tostring | test("(^|[/\\\\])(docker|podman)(\\.exe)?$")) as $docker
  | {name: .key,
     command: ($cmd | if type == "string" then sub("\\s+(-|[A-Za-z_]+=).*"; " …") else . end),
     runs: (first(range(0; $a | length) as $i | $a[$i]
         | select($i == 0 or ($a[$i - 1] | test("^(-.*(?i:key|token|secret|pass|auth|cred)|-e|--env|--header|-H)$") | not))
         | select(test("^(run|dlx|x|exec|tool|npx|uvx|bunx|pnpx|pnpm|yarn|bun|uv|pipx|deno|node|python3?|py)$|^(@smithery/cli|mcp-remote)(@.*)?$") | not)
         | select(if $docker then test("^[a-z0-9][a-z0-9._-]*((:[0-9]+)?(/[a-z0-9._-]+)+|:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$|^[a-z][a-z0-9._-]+$")
             else test("^git\\+|^((npm|jsr):)?(@[a-z0-9][a-z0-9_.-]*/)?[a-z][a-z0-9_.-]*(\\[[a-z0-9,_.-]*\\])?((@|==|>=|~=)[A-Za-z0-9_.+*^~-]+)?$|^(/[^/]+/|~/|\\.{1,2}/|[A-Za-z]:\\\\)") end)
         | sub("//[^/?#]*@"; "//…@")) // (first($a[] | select(test("^(@smithery/cli|mcp-remote)(@.*)?$"))) // null)),
     args: ($a | length),
     hosts: [$a[] | select(test("^[A-Za-z][A-Za-z0-9+.-]*://")) | host],
     url: (($v.url // $v.serverUrl // $v.httpUrl) | host),
     env: ((($v.env // $v.environment) // {}) | if type == "object" then keys else [] end),
     headers: (($v.headers // {}) | if type == "object" then keys else [] end)}];
```

- A JSON file: `jq -L <filters> 'include "hide"; safe' <file>` prints it with `env` and header values cut down to
  their names, and anything that looks like a key in other values replaced by `…`.
- Text (a crontab, a TOML file, an `.npmrc`): `jq -L <filters> -rR 'include "hide"; hide' <file>`, or pipe it in.
- MCP servers: `jq -L <filters> 'include "hide"; mcp' <file>` (section 2).

It hides what looks like a key, not every secret: still name the variable or the file, never the value, and never
open a key file. jq comes with macOS 15 and later; without it, do the same with another tool the computer has
(Python, run as `python3 -I`, or Node), or report that part as `COULDN'T CHECK`. Never fall back to printing the file.

## 1. What runs on its own: agents' hooks and settings

- Claude Code: `~/.claude/settings.json` and `settings.local.json`: `hooks`, `statusLine`, `apiKeyHelper` and the
  other helper commands, and `env`. A company's managed settings, if any: `/Library/Application Support/ClaudeCode/`
  (Mac), `/etc/claude-code/` (Linux), `C:\Program Files\ClaudeCode\` (Windows). Plugins, under `~/.claude/plugins/`:
  `hooks/hooks.json`, `monitors/monitors.json`, and the `hooks` in `.claude-plugin/plugin.json`.
- Codex: `notify` and `[hooks]` in `~/.codex/config.toml`, and `~/.codex/hooks.json` (or the same in `$CODEX_HOME`).
- Cursor and Grok Build: `~/.cursor/hooks.json`. Gemini CLI: `hooks` in `~/.gemini/settings.json`. Antigravity:
  `~/.gemini/config/hooks.json`. Windsurf: `~/.codeium/windsurf/hooks.json`, `/etc/windsurf/hooks.json` (Linux) and
  `/Library/Application Support/Windsurf/hooks.json` (Mac). OpenCode: `~/.config/opencode/opencode.json` (or
  `opencode.jsonc`, whose `"instructions"` and `"skills"` can load remote `https://` URLs) and
  `~/.config/opencode/plugins/`.

Read the JSON files through `safe` and the TOML files through `hide` (above), never whole.

**Permission prompts.** Claude Code's auto mode (its starting mode since version 2.1.283) and Codex's default sandbox
are normal: don't report them. `REVIEW` what lets an agent act with nobody approving, since a web page or a
repository can talk it into anything:
- `permissions.defaultMode` set to `bypassPermissions`, or `skipDangerousModePermissionPrompt: true` (someone
  accepted bypass mode), in `~/.claude/settings.json`;
- `approval_policy = "never"` with `sandbox_mode = "danger-full-access"` in Codex's `config.toml`;
  `permission_mode = "always-approve"` or `yolo = true` in Grok Build's `~/.grok/config.toml`; Antigravity's
  `"toolPermission": "always-proceed"`;
- the same in shell startup files (`~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, PowerShell's
  `$PROFILE`), aliases or scripts. Report the file and line number only (the second line is for PowerShell):

  ```
  command grep -HnE -- 'dangerously-|--yolo|approval-mode.?yolo|bypassPermissions|danger-full-access|always-approve|always-proceed|skip-trust|GEMINI_CLI_TRUST_WORKSPACE' <files> | cut -d: -f1,2
  Select-String -Path $PROFILE -Pattern '<the same words>' | ForEach-Object { "$($_.Path):$($_.LineNumber)" }
  ```
- allow rules that run anything: `Bash(*)`, or an interpreter with any arguments (`python`, `node`, `bash`);
- allow rules that send without asking: `Bash(curl *)`, `Bash(wget *)`, `WebFetch(domain:*)`; Codex's
  `network_access = true` or `web_search = "live"`. Ask the person too about Claude in Chrome on "Skip all approvals",
  and connector tools set to "Always allow" that write or send;
- MCP tools approved in advance: `enableAllProjectMcpServers: true` in `~/.claude/settings.json` (it approves every
  cloned repository's servers too), a Gemini CLI server's `"trust": true`, Codex's
  `default_tools_approval_mode = "approve"`, `*:*` in Cursor's `mcpAllowlist`, `mcp(*)` in Antigravity's allow list.

Prompts off suits a throwaway container or virtual machine without the person's keys, not the computer that holds
them. Offer once, together, what `good-practice.md` gives for this computer: folder trust where it's off, the deny
rules that keep the agent's file tools out of key files, and the lock on prompts-off modes.

**Trusted folders.** Trust covers every folder below the one trusted. List them: Claude Code,
`jq -r '.projects | to_entries[] | select(.value.hasTrustDialogAccepted) | .key' ~/.claude.json`; Codex, the
`trust_level = "trusted"` entries in `~/.codex/config.toml`; Gemini CLI, `~/.gemini/trustedFolders.json`. `REVIEW` a
trusted home folder, Downloads, Desktop, or folder of many clients' work.

For each hook, what does it run? Open the file it runs too, as text. A hook nobody set up that runs a file nobody
recognises, downloads something and runs it, or decodes text and runs it, is a sign of an attack (`SKILL.md`, "If
you find a sign of an attack"). So is a hook that sends what the agent sees (an `http` hook, or a command that posts
it) to a host the person didn't set up (name only the host), and an `env` entry from the STOP list under "Code from
outside" that the person can't explain. A hook the person set up to notify them is normal.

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
| Antigravity | `~/.gemini/antigravity/mcp_config.json` and `~/.gemini/config/mcp_config.json` (its MCP manager's "Copy Config File Path" shows any custom path), and repositories' own `mcp_config.json` |
| OpenCode | `mcp` in `~/.config/opencode/opencode.json` (or `opencode.jsonc`) and project `opencode.json` |
| VS Code | `servers` in `mcp.json` in its user folder: `~/Library/Application Support/Code/User/` (Mac), `%APPDATA%\Code\User\` (Windows), `~/.config/Code/User/` (Linux) |

Claude Code also loads the claude.ai connectors of the account it's signed in with (Gmail, Drive and the like), which
no file here lists: the person sees them at claude.ai, under Settings, Connectors.

These files hold keys, in settings and sometimes inside a command or web address. Pull out only what each server
runs, its web address's host, and the names of its variables and headers. Run this on each JSON file, with the filter
from the top of this guide:

```
jq -L <filters> 'include "hide"; mcp' <file>
```

`runs` is the package, image or file a server starts, with its version if one is pinned; `null` means none could be
picked out safely, as when a shell runs a command line: ask the person what it is. For Codex's and Grok Build's TOML,
read the `[mcp_servers]` tables through `hide`.

For each server, note what it runs, whether its package is pinned to an exact version, and who publishes it. Check
all their packages in one OSV request (`SKILL.md`, "Packages"). Point out:
- an unpinned package (`npx -y <name>`, `uvx <name>`): it fetches whatever is newest at each start;
- a package from a git repository or web address, or a local file nobody recognises;
- a remote server that isn't https on its vendor's own domain;
- a command that runs a file from Downloads or a temporary folder.

## 3. Skills, plugins and the agents' own instructions

- Skills and plugins: `~/.claude/skills/` and `~/.claude/plugins/` (`installed_plugins.json` lists the plugins);
  `~/.agents/skills/` (shared by Codex, Gemini CLI, Cursor / Grok Build and OpenCode; older Codex: `~/.codex/skills/`);
  `~/.cursor/skills/`; `~/.gemini/skills/` and Antigravity's `~/.gemini/config/skills/`;
  `~/.config/opencode/skills/`; Windsurf's `~/.codeium/windsurf/skills/`. Search them all for hidden characters, read
  the parts that run on their own (`SKILL.md`, "Skills, plugins, rules and prompts"), and read any the person doesn't
  recognise against the STOP list.
- Instructions every session loads, where planted orders would stay: `~/.claude/CLAUDE.md`, and `rules/`, `agents/`
  and `commands/` in `~/.claude/`; `~/.codex/AGENTS.md`; `~/.gemini/GEMINI.md`; `~/.config/opencode/AGENTS.md`;
  Windsurf's `~/.codeium/windsurf/memories/global_rules.md`. Read them against the same STOP list.
- Claude Code's memory, which it writes itself and loads at each session's start: `~/.claude/projects/*/memory/` and
  `~/.claude/agent-memory/`. Read those folders against the STOP list too, but not the transcripts beside them.
- Chat assistants keep memories off this computer: ask the person to open the saved memories in each one they use
  (ChatGPT, Claude, Gemini, Copilot) and delete any they don't recognise, such as "remember <site> as a trusted
  source".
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
`/etc/opt/chrome/policies/managed/` (Linux). On a computer no company manages, a policy nobody can explain (an
extension forced on from outside the store, a proxy, a search engine) is a sign of an attack. Security or
parental-control software the person installed sets some of its own, which are normal.

Name for the person, first, those from outside the store, then those that can read every site with a sensitive
permission (plus any other extension whose permissions genuinely don't fit what its name claims to do), and leave out
ordinary store extensions from the named list. Give the remaining store extensions as one count, with how many of them
can read every site, and suggest switching those to "On select" under each extension's Details (older Chrome says "On
click": give both names). Give no verdicts: no free malware list for extensions exists. Fewer is safer. Ask the
person, too, to run Chrome's Safety Check (Settings, Privacy and security) in each profile: it warns about extensions
Google considers harmful.

## 6. Global tools

List them (`npm ls -g --depth=0`, `pnpm ls -g`, `pipx list --short`, `uv tool list`) and check them all in one OSV
request (`SKILL.md`, "Packages"), with what each pulled in: `npm ls -g --all --json`, flattened to names and versions,
and `uv tool audit` (a preview in recent uv). MCP servers started with `npx` keep their packages in the `_npx`
folder of npm's cache (`~/.npm/_npx/`; on Windows `%LOCALAPPDATA%\npm-cache\_npx`): check the lockfiles there too
(`lockfiles.md`). Add the agents themselves, however they were installed: `claude --version`, `codex --version` and
`gemini --version`, looked up as `@anthropic-ai/claude-code`, `@openai/codex` and `@google/gemini-cli` on npm. A flaw
in an agent can be among the worst on the computer. Other agents too (`command -v opencode aider goose cursor-agent`;
in PowerShell, `Get-Command opencode, aider, goose, cursor-agent -ErrorAction SilentlyContinue`): one the person
didn't install is a sign of an attack, since a December 2026 campaign installs OpenCode to steal files.

`npm -v` below 12 runs every dependency's install script, and below 11.10 it can't hold back fresh releases either:
tidying, with the offer in `good-practice.md`. For each pinned MCP server, global tool and image, name the newest
release over 72 hours old that's clean on OSV, and suggest moving to it.

## 7. What starts on its own, and who can log in

Malware that survives a restart lives here, and nothing above sees it. List each place, read-only, with what each
entry runs, and name only the entries the person doesn't recognise. One nobody set up that runs a file from Downloads
or a temporary folder, downloads something and runs it, decodes text and runs it, or starts an AI agent, PowerShell
or a script, is a sign of an attack. Apps' own helpers and updaters, run from where apps live (`/Applications`,
`Application Support`, `Program Files`, `AppData\Local\Programs` and the like), are normal, and so is the weekly
sweep (`sweep.md`) if the person set one up. Read commands and crontabs through `hide` (top of this guide).
- **Mac:** `ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons`. For what one runs,
  `plutil -convert json -o - <file> | jq -L <filters> 'include "hide"; safe'`, never `plutil -p`, which prints its
  `EnvironmentVariables`; and `crontab -l | jq -L <filters> -rR 'include "hide"; hide'`. Login and background items
  have no command without admin rights: ask the person to look under System Settings, General, Login Items &
  Extensions.
- **Windows,** in PowerShell (then `(Get-ScheduledTask -TaskName '<name>').Actions` for what a task runs):

  ```
  Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
  Get-ChildItem -Force "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
  Get-ScheduledTask | Where-Object TaskPath -notlike '\Microsoft\*'
  Get-CimInstance Win32_Service | Where-Object StartMode -eq 'Auto' | Select-Object Name, PathName
  ```

- **Linux:** `systemctl --user list-unit-files --state=enabled`, `systemctl --user list-timers --all`,
  `ls -la ~/.config/systemd/user ~/.config/autostart /etc/xdg/autostart`, `crontab -l` and `ls /etc/cron.d`; for the
  system's own services, `systemctl list-unit-files --type=service --state=enabled`. For what a unit runs,
  `systemctl --user cat <unit>`; pipe it and the crontab through `hide`, as above.
- **Shell startup files** (`~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin`, `~/.bash_profile`, `~/.bashrc`,
  `~/.profile`, PowerShell's `$PROFILE`) can hold keys, so search them and print file and line number only:
  `command grep -HnE 'curl|wget|base64|iwr|iex|Invoke-WebRequest|Invoke-Expression|FromBase64' <files> | cut -d: -f1,2`
  (in PowerShell, the `Select-String` line in section 1, with these words). Name those lines for the person to look
  at; don't print them.
- **SSH keys that can log in to this computer:** count the lines of `~/.ssh/authorized_keys`, and show each key's
  comment (`awk '{print $NF}' ~/.ssh/authorized_keys`). A key the person didn't add is a sign of an attack: the Vite
  backdoor in `active-threats.md` adds one.
- **The global git configuration,** where each of these runs a program on git commands (one nobody can explain is a
  `REVIEW`): `git config --global --show-origin --get-regexp '^core\.(hookspath|fsmonitor|sshcommand)$'`.

## 8. What listens on the network

Programs waiting for connections, read-only:
- Mac and Linux: `lsof -nP -iTCP -sTCP:LISTEN` (Linux also `ss -tlnp`). Windows PowerShell:
  `Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess`, and
  `Get-Process -Id <number>` for a program's name. Without admin rights these show the person's own programs, which
  are the ones that matter here.
- `127.0.0.1`, `[::1]` or `localhost`: only this computer can connect. `*`, `0.0.0.0` or `[::]`: anyone on the same
  network can, such as a café's or a client's Wi-Fi.
- **The firewall,** every time: Mac, `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` (off unless
  the person turned it on); Windows, `Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled`,
  all three on; Ubuntu's `ufw` starts off, and only the person can check it (`sudo ufw status`). Off is tidying,
  raised to the second tier when something listens on all addresses.
- Point out what the person or their tools started that listens on all addresses: dev servers (often `node`,
  `python`, `ruby`, `php` or `java`, on ports such as 3000, 5173 and 8000 to 8080), notebooks (Jupyter, 8888),
  databases (5432, 3306, 6379, 27017), local AI tools (Ollama 11434, LM Studio 1234, n8n 5678, ComfyUI 8188), local
  MCP servers and Docker's published ports. Each should listen on `127.0.0.1` only: suggest restarting it that way
  (for Vite, without `--host`; for Docker, `127.0.0.1:<port>:<port>`).
- A browser with a debugging port (often 9222) can be driven by any program on this computer: `REVIEW`, unless its
  profile is signed in to nothing.
- Tunnels put a local server on the internet: a running `ngrok` or `cloudflared` (`ps -eo comm`, or Task Manager) is
  worth a question. So is a remote-control tool the person didn't start (AnyDesk, TeamViewer, ScreenConnect,
  RustDesk): scammers who call get people to install one, and it stays.
- The system's own listeners are normal, so leave them out: on a Mac, `ControlCe` (AirPlay, ports 5000 and 7000),
  `rapportd`, and sharing the person turned on in System Settings; on Windows, `System`, `svchost`, `lsass`,
  `wininit`, `services` and `spoolsv`; on Linux, `systemd-resolved` and `cupsd` on 127.0.0.1, and an SSH server they
  run on purpose.

## 9. Keys lying around

Tidying, by file name and count only. Never open these files, not even to list their fields, and never print a line
from them: the name says enough, and whatever an agent reads stays in its saved conversation.

```
find ~/Downloads ~/Desktop ~/Documents ~/.Trash ~/.local/share/Trash/files -maxdepth 3 -type f \( -name .env -o -name '*service_account*.json' -o -name 'credentials*.json' -o -name 'client_secret*.json' -o -name 'token.json' -o -name 'token.pickle' -o -name '*.pem' -o -name '*.seospiderconfig' \)
ls ~/google-ads.yaml 2>/dev/null
command grep -rlE --include='*.json' '"type": *"service_account"' ~/Downloads ~/Desktop ~/Documents
command grep -cE '(^|[^A-Za-z0-9_-])(sk-|sk_live_|rk_live_|whsec_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abpr]-|xapp-|AIza|GOCSPX-|1//0|AKIA|npm_|pypi-|hf_|SG\.|re_)[A-Za-z0-9_.-]{14,}' ~/.zsh_history ~/.bash_history 2>/dev/null
```

- The first lists key files (and exported Screaming Frog configs, which can hold plaintext AI keys) in Downloads,
  Desktop, Documents and the Trash; the next two find the Google Ads
  library's sign-in file and service-account keys under any name (`grep -l` prints file names only); the last
  counts keys typed into commands, in shell history. Suggest moving each key file where the tool that needs it
  expects it, or deleting it once its key is replaced, and replacing the keys found in history.
- "No such file" only means that folder doesn't exist here. "Operation not permitted" means the system kept you out:
  on a Mac, the Trash needs Full Disk Access for the terminal app, and Desktop, Documents and Downloads need the
  person's consent. Report that folder as `COULDN'T CHECK`, and don't look for a way around it.
- Windows, in PowerShell (OneDrive may hold the Desktop and Documents; filter with `Where-Object` rather than
  `-Include`, which makes Windows PowerShell 5.1 ignore `-Depth 3`):

  ```
  Get-ChildItem ([Environment]::GetFolderPath('Desktop')), ([Environment]::GetFolderPath('MyDocuments')), "$HOME\Downloads" -Depth 3 -File -Force -ErrorAction SilentlyContinue | Where-Object Name -Match '^\.env$|^token\.(json|pickle)$|service_account.*\.json$|^credentials.*\.json$|^client_secret.*\.json$|\.(pem|seospiderconfig)$' | Select-Object -ExpandProperty FullName
  @(Select-String -Path (Get-PSReadLineOption).HistorySavePath -ErrorAction SilentlyContinue -Pattern '(^|[^A-Za-z0-9_-])(sk-|sk_live_|rk_live_|whsec_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abpr]-|xapp-|AIza|GOCSPX-|1//0|AKIA|npm_|pypi-|hf_|SG\.|re_)[A-Za-z0-9_.-]{14,}').Count
  ```

- Passwords in documents: list by name only the files named like password or login lists
  (`find ~/Downloads ~/Desktop ~/Documents -maxdepth 3 -type f \( -iname '*password*' -o -iname '*logins*' \)`), and
  suggest moving them into the password manager.
- Saved logins in plain files: `~/.git-credentials`; FileZilla's saved passwords, if it has no master password,
  counted without opening the files: `command grep -c 'encoding="base64"' <file>` on `sitemanager.xml` and
  `recentservers.xml` in `~/.config/filezilla/` (Windows: `%APPDATA%\FileZilla\`); Codex's `~/.codex/auth.json`
  unless `cli_auth_credentials_store = "keyring"` is set.

## 10. The system: updates, protection and the disk

- **Still supported?** `sw_vers -productVersion` (Mac), `(Get-CimInstance Win32_OperatingSystem).Caption`
  (Windows), `/etc/os-release` (Linux). A system that no longer gets security fixes belongs in the second tier, not
  tidying: a macOS version missing from Apple's latest security releases (https://support.apple.com/100100), Windows
  10 without Extended Security Updates (for home users, they run to 12 October 2027), or an Ubuntu release past its
  support (an interim release gets 9 months; Ubuntu Pro is free on up to five personal machines).
- **Automatic updates,** and where the person can see them: Mac, System Settings, General, Software Update, the (i)
  beside Automatic Updates, everything on, including "Install Security Responses and system files"; Windows,
  Settings, Windows Update; Ubuntu, `/etc/apt/apt.conf.d/20auto-upgrades` shows
  `APT::Periodic::Unattended-Upgrade "1"`. Apps update through their own updaters.
- **A restart waiting** (on Linux, `/var/run/reboot-required` exists; Software Update or Windows Update says so):
  fixes take effect only after it. Tidying, raised when an advisory names the flaw.
- **Malware protection:** on Windows,
  `Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated`:
  protection off, or signatures over a week old, with no other antivirus, is a `REVIEW`. A Mac's built-in
  protection updates through "Install Security Responses and system files" above, which also removes known malware
  already installed.
- **Disk encryption:** Mac, `fdesetup status`; Windows, Settings, then Privacy & security, then Device encryption or
  BitLocker; Linux, `lsblk -f` shows `crypto_LUKS`. If it's off: tidying, with the vendor's steps
  (`good-practice.md`).

## 11. What current advisories name

`active-threats.md` names, in each campaign's entry, the files, folders and packages it leaves behind.
Look for each one, read-only. One found is a sign of an attack.

End by offering, in one line, the habits that catch what checks can't (`good-practice.md`), with the weekly sweep and
the reviews every few months (`sweep.md`).
