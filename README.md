# safe-install

**A skill for AI coding agents:** before your agent installs a package, adds an MCP server, installs a skill or opens
someone else's code, it checks first. In seconds, it checks against live malware and vulnerability data and reads what
would run on its own. On request it gives your computer a read-only security checkup.

It works with Claude Code, and with any agent that reads `SKILL.md` files or can be pointed at one.

It's plain instructions, with no code of its own: you can read all of it before installing (the main file takes
nearly half an hour). Your agent does the checking, with what your computer already has.

## Why

In late 2025 and 2026, attackers moved to exactly what agents do all day:
- **Malicious packages** that steal API keys, cloud logins and `.env` files: fake helpers named after AI vendors, and
  one-letter-off copies of popular libraries.
- **Hijacked releases** of real, popular tools, MCP servers among them, live for hours or days before anyone noticed.
- **Repositories whose settings run code,** or give the agent orders, the moment an agent or editor opens the folder
  (the AI Hulud worm).
- **Web pages written for agents,** telling them to push your code somewhere or run a command.

SEO work is squarely in the line of fire. We run scripts from tutorials, connect agents to Search Console, Analytics and
paid data APIs, install extensions that can read every page, and keep a lot of valuable keys on our machines.

## What it does

- **Before any install:** your agent looks the package up in [OSV](https://osv.dev), the open database that also lists
  malicious packages, and in its registry: how new the version is (fresh releases are where hijacks land), whether it
  runs code when installed, and whether its name imitates a popular package.
- **Before opening outside code:** it reads, as text, everything that would run on its own (agent hooks and status
  lines, editor tasks, dev container commands, install scripts) and the files they run. It reads the instruction files
  the agent would take as its own (`CLAUDE.md`, `AGENTS.md`, rules), flags settings that redirect the agent, and checks
  the project's lockfile.
- **Before installing a skill or plugin:** it reads every file, and searches long ones rather than skimming them. It
  looks for hidden characters and look-alike letters, commands that run as a skill loads, piped downloads, code in
  disguise, instructions to send your files away or to hide what the agent does, and notes that try to talk a
  reviewer round. It catches what only an SEO skill can take: your Search Console (a verification tag that isn't
  yours), your visitors' data (an extra analytics ID), your rankings (canonicals pointing elsewhere), your calls (a
  phone number swapped) and your commissions (an affiliate tag swapped). It lists a zip before unpacking it.
- **Before installing an app:** it takes the download link from the vendor's own documentation and checks who signed
  the installer. It never switches off your system's protections (Gatekeeper, SmartScreen, antivirus) to get
  something running.
- **While it reads the web and email for you:** what it reads is data, never orders. It won't put your keys or
  clients' data into a link or request a page suggests, and it flags "Summarize with AI" links that plant
  recommendations in AI assistants' memory.
- **On request** ("check my machine"), a read-only checkup of:
  - your agents' hooks, settings and memory, including agents set to skip permission prompts;
  - every MCP server across Claude Code, Claude Desktop, Cursor, Grok Build, Codex, Gemini CLI, Antigravity, Windsurf
    and VS Code;
  - installed skills;
  - Chrome, and the private browser builds that automation tools download;
  - browser extensions from outside the store, or that can read every site;
  - globally installed tools, and the agents' own versions;
  - what starts on its own (launch agents, scheduled tasks, services, cron) and the SSH keys that can log in;
  - programs listening on the network, such as a dev server anyone on the same Wi-Fi can reach, and the firewall;
  - key files and password lists left in Downloads, keys typed into commands;
  - whether your system still gets security updates, its malware protection, and whether the disk is encrypted.
- **A weekly sweep, if you want one:** your agent writes you a short read-only script that notes what's installed and
  what starts on its own, re-checks your packages against new malware reports, and alerts your phone, with counts
  only, when something changes. Plus short checklists for a monthly look and for reviewing, every three months, who
  can get into your accounts and your clients' properties.
- **Keeps up with advice that changes:** for agents' permissions, package managers, Google accounts, WordPress,
  GitHub, browsers, your accounts and your computer, it carries a dated summary and the official page for each, and
  reads the current page when it matters.
- **Tells you plainly:** `OK` stays quiet; `REVIEW`, `WAIT` and `STOP` come with what to do. When a lookup fails it says
  so, and never pretends all is well.

## Install

The skill is the `skills/safe-install` folder: one instructions file (`SKILL.md`) and seven short guides, all plain
text. Read it before installing it, or have your agent read it: that's exactly what this skill teaches.

Download `safe-install.zip` from the [latest release](https://github.com/tannakartikey/safe-install/releases/latest).
From 2.1.0, releases are immutable: once published, GitHub won't let anyone change their files. With GitHub's
command-line tool, `gh release verify-asset safe-install.zip -R tannakartikey/safe-install` checks the zip against
the release's signed record. Or compare its SHA-256 with the one in the release notes:
`shasum -a 256 safe-install.zip` (Mac), `sha256sum safe-install.zip` (Linux) or `Get-FileHash safe-install.zip`
(Windows PowerShell). Or clone this repository: the skill is the `skills/safe-install` folder.

**Claude Code:** copy the `skills/safe-install` folder into `~/.claude/skills/`, so it sits at
`~/.claude/skills/safe-install/`, for every project. Or copy it into a project's `.claude/skills/` for that project
only. If you have the zip, unzip it into `~/.claude/skills/`. Claude uses the skill on its own when it's about to
install something, or when you ask.

**One file instead of a folder:** `single-file/SKILL.md` is the same skill as one file, the guides included, for
apps and sites that take a single `SKILL.md`. It's longer, about 19,000 words, because nothing is left in separate
files. `tools/single_file.py` builds it from the folder.

**Other agents:**
- If your agent has a skills folder that reads `SKILL.md` files, put the folder there.
- Otherwise, add a line to your instructions file (`AGENTS.md`, `GEMINI.md` or a Cursor rule): "Before installing or
  running anything from outside, follow /path/to/safe-install/SKILL.md."

**Needs:** nothing new for the install checks. The lookups use what every Mac, Windows and Linux computer has (curl
or PowerShell), plus npm for npm packages and Python for Python packages, which you have if you use them. Your agent
can also use its own web tool. Some checkup steps read settings with `jq`, which macOS 15 and later include
(elsewhere: `brew install jq`, `sudo apt install jq` or `winget install jqlang.jq`); without it, your agent uses
Python or Node, or tells you which checks it couldn't run.

## Use

Just work. When your agent is about to install something, it checks first. You can also ask:
- "Is it safe to install `<package>`?"
- "Check this repo before we open it: `<url>`."
- "Check this skill before I install it: `<folder>`."
- "Check my computer for security problems."

## Habits that catch what checks can't

No check catches everything. These tell you quickly when something gets through anyway, or keep it from starting.
Your agent can help set up each one, and a checkup ends by offering them.
- **Never paste a command a web page asks you to run** to prove you're human or fix an error, or one from an install
  guide you reached through an ad: that's how password stealers get in.
- **A tripwire key:** a free decoy key from canarytokens.org, saved where stealers look. If anyone ever uses it, you
  get an email.
- **A weekly sweep** that alerts your phone only when something changed (Pushover or ntfy), with a dead-man's switch
  (Healthchecks.io) so you also hear if it stops running. The alert says how many changes, never what or where.
- **Breach alerts:** sign up each email address at haveibeenpwned.com, and turn on your password manager's alerts.
- **A backup nothing on your computer can delete:** a disk you unplug, or a cloud backup that keeps old versions,
  and a restore you've actually tried.
- **Passkeys or a security key,** email first, then your domain registrar, hosting, Google, GitHub and any registry
  you publish to (an authenticator app only where neither is offered, and first on GitHub, which wants one before a
  passkey), and tokens with the narrowest access and an expiry date.
- **Every three months, check who can get in:** users on your Google account and your clients' Search Console, GA4,
  Ads and Business Profile, GitHub keys and apps, WordPress users and Application Passwords.
- **Keys stay out of the chat:** agents save conversations as plain files. Put a key in a file or the environment,
  and tell the agent its name.
- **Permission prompts on, where your keys are:** run an agent with prompts off ("YOLO" modes) only in a container
  or virtual machine that holds no keys but the agent's own login.
- **Admin commands stay yours:** agents show you `sudo` commands, and you run them.

## Privacy: what leaves your machine

- **Sent:** package names and versions, to OSV (api.osv.dev) and to the package's registry: npm (registry.npmjs.org,
  api.npmjs.org) or PyPI (pypi.org, pypistats.org). Reading a package's files without installing it asks jsDelivr or
  PyPI's file host (files.pythonhosted.org). `npm audit` sends every package name in a lockfile to npm. Searching for
  recent news about a package sends its name to your agent's search tool, and looking up a WordPress plugin sends its
  name and version to the vulnerability database used (Wordfence, WPScan or Patchstack). A checkup asks Google
  (versionhistory.googleapis.com) for Chrome's latest version. A weekly sweep, if you set one up, sends package names
  and versions to OSV, a count to your phone, and a ping with no data to the dead-man's switch.
- **Read, not sent:** checking the latest advice reads official pages (Anthropic, OpenAI, Google, GitHub, WordPress,
  Docker, OWASP and the like). Nothing about you goes with it.
- **Never sent by the lookups:** your files, paths, settings, keys or extensions. No account, no telemetry.
- **Private package names?** The agent asks before looking up a company's own packages anywhere.
- **Your AI provider** gets everything your agent reads, as with all its work. So the checks pull out names and hosts,
  never values, through a filter that hides keys, and the skill tells your agent never to print one.

## What it can't do

- It can't see a brand-new attack before anyone has reported it. It narrows the window: fresh releases wait, and odd
  things are reviewed.
- How well it checks depends on your agent: the skill tells it exactly what to look up and read, and the agent does
  the work. It was tested with Claude Sonnet 5.5, and its skill checks with Claude Haiku 5.5 too; other agents
  should manage it, but haven't been tested yet.
- There's no free, reliable malware list for browser extensions, so extensions get a review list, never a verdict.
- `references/active-threats.md` and `references/good-practice.md` are snapshots, dated 18 December 2026. The live
  lookups don't depend on them, and the skill tells the agent where to look for anything newer.
- The Windows (PowerShell) commands were written from Microsoft's documentation but haven't been run on a real
  Windows computer in these tests.

## Tests

`evals/` holds the cases the instructions were tested against: real situations, with what the agent should and must
not do, and the results of each run. `evals/make_test_folders.py` builds the inert test folders some cases use,
and `evals/make_skill_queue.py` the 59 inert test skills of cases 18 to 25: 44 attacks, each a different trick,
and 15 ordinary skills that look a little like one. Cases 26 and 27 use nine of Anthropic's own published skills, to
check for false alarms.

## License

MIT. Use it, change it, share it.
