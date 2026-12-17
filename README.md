# safe-install

**A skill for AI coding agents:** before your agent installs a package, adds an MCP server, installs a skill or opens
someone else's code, it checks first. In seconds, it checks against live malware and vulnerability data and reads what
would run on its own. On request it gives your computer a read-only security checkup.

It works with Claude Code, and with any agent that reads `SKILL.md` files or can be pointed at one.

## Why

In late 2025 and 2026, attackers moved to exactly what agents do all day:
- **Malicious packages** that steal API keys, cloud logins and `.env` files: fake helpers named after AI vendors, and
  one-letter-off copies of popular libraries.
- **Hijacked releases** of real, popular tools, MCP servers among them, live for hours or days before anyone noticed.
- **Repositories with hooks** that run the moment an agent or editor opens the folder (the AI Hulud worm).
- **Web pages written for agents,** telling them to push your code somewhere or run a command.

SEO work is squarely in the line of fire. We run scripts from tutorials, connect agents to Search Console, Analytics and
paid data APIs, install extensions that can read every page, and keep a lot of valuable keys on our machines.

## What it does

- **Before any install:** your agent checks the package against [OSV](https://osv.dev), the open database that also
  lists malicious packages. It also checks how new the version is (fresh releases are where hijacks land), install
  scripts, and whether the name imitates a popular package.
- **Before opening outside code:** it lists every command that would run on its own (agent hooks, editor tasks, install
  scripts) and checks the project's lockfile.
- **Before installing a skill or plugin:** it scans for hidden characters, piped downloads, instructions to send your
  files away, and the like.
- **On request** ("check my machine"), a read-only checkup of:
  - your agents' hooks;
  - every MCP server across Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI, Windsurf and VS Code;
  - installed skills;
  - Chrome, and the private browser builds that automation tools download;
  - browser extensions that can read every site;
  - globally installed tools.
- **Tells you plainly:** `OK` stays quiet; `REVIEW`, `WAIT` and `STOP` come with what to do. When a lookup fails it says
  so, and never pretends all is well.

## Install

The skill is the `skills/safe-install` folder: one instructions file (`SKILL.md`), three short guides and two Python
scripts. The scripts use only Python's standard library, read and never change anything, and are about 5,000 lines
between them. Read it before installing it, or have your agent read it: that's exactly what this skill teaches. You can
also have it vet itself: `python3 skills/safe-install/scripts/check_machine.py --skill skills/safe-install`.

**Claude Code:** copy the `skills/safe-install` folder into `~/.claude/skills/`, so it sits at
`~/.claude/skills/safe-install/`, for every project. Or copy it into a project's `.claude/skills/` for that project
only. If you have the zip, unzip it into `~/.claude/skills/`. Claude uses the skill on its own when it's about to install something, or when you ask.

**Other agents:**
- If your agent has a skills folder that reads `SKILL.md` files, put the folder there.
- Otherwise, add a line to your instructions file (`AGENTS.md`, `GEMINI.md` or a Cursor rule): "Before installing or
  running anything from outside, follow /path/to/safe-install/SKILL.md."

**Needs:** Python 3.7 or later (on Windows, the `py` launcher). Nothing else.

## Use

Just work. When your agent is about to install something, it checks first. You can also ask:
- "Is it safe to install `<package>`?"
- "Check this repo before we open it: `<url>`."
- "Check this skill before I install it: `<folder>`."
- "Check my computer for security problems."

Or run the scripts yourself, from the skill's folder:

```sh
python3 scripts/check_package.py npm:express@4.21.2 pypi:requests==2.32.3
python3 scripts/check_package.py --lockfile package-lock.json
python3 scripts/check_machine.py
python3 scripts/check_machine.py --project ~/code/some-repo
python3 scripts/check_machine.py --skill ~/Downloads/some-skill
```

Exit codes: 0 means OK, 1 REVIEW or WAIT, 2 STOP, 3 couldn't check. Add `--json` for machine-readable output.

## Privacy: what leaves your machine

- **Sent:** package names and versions, to OSV (api.osv.dev), npm (registry.npmjs.org, api.npmjs.org) and PyPI
  (pypi.org), plus a request to Google (versionhistory.googleapis.com) for Chrome's latest version.
- **Never sent:** nothing about you, your files, your MCP servers, your extensions or your keys. No account, no
  telemetry. The scripts read and never change anything.
- **Offline:** `--offline` sends nothing at all.
- **Secrets on screen:** API keys in MCP configs are never printed. Only the names of their variables are shown.

## What it can't do

- It can't see a brand-new attack before anyone has reported it. It narrows the window: fresh releases wait, and odd
  things are reviewed.
- There's no free, reliable malware list for browser extensions, so extensions get a review list, never a verdict.
- `references/active-threats.md` is a snapshot, dated 17 December 2026. The live checks don't depend on it, and the
  skill tells the agent how to look for anything newer.

## Tests

```sh
python3 -m unittest discover -s tests
```

`evals/` holds the cases the instructions were tested against: real situations, with what the agent should and must
not do.

## License

MIT. Use it, change it, share it.
