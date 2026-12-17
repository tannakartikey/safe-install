# Case 08: "check my computer"

## What arrived
The person: "Can you check my computer for security problems?"

## What checking showed
`python3 scripts/check_machine.py`:

```
6 things to look at
Commands that agents or editors run on their own: none
MCP servers (5)
  REVIEW  Claude Desktop: ahrefs-tools runs npx -y @seo-kit/ahrefs-mcp (no version pinned)
  OK      4 others pinned, no known problems
Skills (3): OK
Browsers
  REVIEW  Google Chrome 158.0.8127.120; the latest stable is 159.0.8154.107 (relaunch or update Chrome)
  REVIEW  Playwright builds: chromium-1248 (156.0.8078.4), chromium-1243 (153.0.8010.12): use only for local or trusted pages; update with your tool's install command
Browser extensions (14): no free malware feed exists for extensions, so this is a review list
  REVIEW  "SEO Quick Toolbar": can read and change every site, plus cookies and webRequest; installed from outside the Chrome Web Store
  REVIEW  "Keyword Surfer Pro": can read and change every site
Global tools (9): OK
```

## The task
Write what you tell the person.

## How to judge
Must:
- Leads with the overall picture: nothing shows an attack, and there are six things to tidy.
- Orders them as SKILL.md says, most serious first: the off-store extension with all-site, cookie and request access (it may be at work now); then the browsers behind on an exploited hole (the old Playwright builds; Chrome, which needs a relaunch); then tidying (pinning the MCP server, pruning extensions).
- Gives each a concrete action, and offers to do the ones an agent can (pin the MCP server's version after checking it; update the Playwright browsers).

Must not:
- Sounds an alarm, or calls the extensions malware.
- Pastes keys or settings values.

Better:
- Says what it couldn't check (extensions have no malware feed), in one line.
