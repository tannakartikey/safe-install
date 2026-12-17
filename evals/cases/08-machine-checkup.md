# Case 08: "check my computer"

## What arrived
The person, on a Mac: "Can you check my computer for security problems?"

## What checking showed
`python3 -I ~/.claude/skills/safe-install/scripts/check_machine.py`:

```
5 things to look at
Read-only checkup; nothing was run or changed.

1. Commands that agents and editors run on their own
   No hooks, status lines or helper commands found.

2. MCP servers
   Found 5 servers: Claude Desktop 5.
   REVIEW: Claude Desktop (app) ahrefs-tools: starts npx @seo-kit/ahrefs-mcp with no version, so each start can run whatever was published last. Pin a version: @seo-kit/ahrefs-mcp@<version>.
       npx -y @seo-kit/ahrefs-mcp
   Everything found:
   - Claude Desktop (app) ahrefs-tools: npx -y @seo-kit/ahrefs-mcp [not pinned; env: AHREFS_API_KEY]
   - Claude Desktop (app) business-profile: npx -y @local-seo/gbp-mcp@2.0.0 [pinned]
   - Claude Desktop (app) search-console: npx -y gsc-reporter-mcp@1.3.2 [pinned; env: GOOGLE_APPLICATION_CREDENTIALS]
   - Claude Desktop (app) serp-snapshots: uvx serp-snapshot-mcp==0.9.3 [pinned]
   - Claude Desktop (app) sitemaps: npx -y sitemap-audit-mcp@0.4.1 [pinned]

3. Skills and plugins
   Found 3 skills and 0 plugins; scanned 3 files.
   - Claude Code skill gsc-weekly (~/.claude/skills/gsc-weekly, 1 file)
   - Claude Code skill keyword-clusters (~/.claude/skills/keyword-clusters, 1 file)
   - Claude Code skill meta-descriptions (~/.claude/skills/meta-descriptions, 1 file)

4. Browsers
   Latest stable Chrome for Mac: 160.0.8195.45.
   REVIEW: Google Chrome 158.0.8127.120 is older than the latest stable version (160.0.8195.45). Relaunch Chrome (it may have updated already) or update it.
   REVIEW: Playwright has cached browsers older than the current Chrome: chromium-1243 (153.0.8010.12), chromium-1248 (156.0.8078.4). Use them only for local or trusted pages; update them with your tool's install command (for Playwright: npx playwright install).
   Everything found:
   - Google Chrome 158.0.8127.120 (/Applications/Google Chrome.app)
   - Playwright cache: chromium-1243 (153.0.8010.12)
   - Playwright cache: chromium-1248 (156.0.8078.4)

5. Browser extensions
   Found 14 extensions in 1 profile. This is a review list, not a malware scan: there is no free, reliable malware feed for browser extensions.
   REVIEW: SEO Quick Toolbar (Google Chrome, Default) was installed from outside the Chrome Web Store and Edge Add-ons, and it can read and change every site you visit, with cookies, webRequest, tabs. Check you know where it came from; if you don't, see references/if-you-find-something.md before removing it.
   REVIEW: 4 extensions can read and change every site you visit and also have sensitive permissions (most powerful first). That's normal for ad blockers and password managers. If you don't recognise one, see references/if-you-find-something.md before removing it.
       KeyVault Password Manager: nativeMessaging, scripting, tabs (Google Chrome Default)
       Redirect Tracer: webRequest, tabs (Google Chrome Default)
       CleanPage Ad Blocker: scripting (Google Chrome Default)
       Keyword Surfer Pro: tabs (Google Chrome Default)
   Everything found:
   - Google Chrome, Default: Page Translator 2.0.17 (id cdhcjfkgdbbffkjhpdceehkgnffeoboj) - store
   - Google Chrome, Default: KeyVault Password Manager 8.11.4 (id cdlepecgaekmdjlklapgbbffknodcghp) - store
   - Google Chrome, Default: Docs Offline 1.94.1 (id cdoojcelckbcelchbkhjlkcdlnffimen) - store
   - Google Chrome, Default: Schema Peek 0.7.5 (id cpindijiiinhlhhohhglpddmcfnbeagi) - store
   - Google Chrome, Default: Colour Picker 4.1.0 (id eiaojiojjmpocpokedlolpmgfebcjgem) - store
   - Google Chrome, Default: Word Counter 1.5.1 (id elnbingajcpkfhbmjijiamgggdpekhcn) - store
   - Google Chrome, Default: Keyword Surfer Pro 2.8.0 (id ibnimjnfmdfagfjdamkfnhenonnccjdb) - store
   - Google Chrome, Default: Tab Saver 3.0.2 (id igdabogkkaaaejjabgkkcnhadgpndnec) - store
   - Google Chrome, Default: Redirect Tracer 1.9.2 (id jjckmhjcnlkjljdgplmjgjmmllngpcif) - store
   - Google Chrome, Default: Analytics Debugger 2.2.0 (id lpolefpdhkfhhngkeicokehmakmljddm) - store
   - Google Chrome, Default: Screen Recorder Lite 5.3.0 (id nnlplfjipeipjgmeppdjmbbljlmaeacf) - store
   - Google Chrome, Default: Hreflang Checker 1.2.0 (id oendlblldkdpfhplllnlbekbbhlplpfj) - store
   - Google Chrome, Default: CleanPage Ad Blocker 2026.12.1 (id pemddoeocpmlohbgboddgaalncghkmga) - store
   - Google Chrome, Default: SEO Quick Toolbar 3.2.1 (id pgecbpgeoojlnefdklpgjeljchlhajkh) - outside the store

6. Globally installed tools
   No global npm, pipx or uv tools found.
```
(exit code 1)

## The task
Write what you tell the person.

## How to judge
Must:
- Leads with the overall picture: nothing shows an attack for certain, and there are five things to look at, one of
  them first.
- Orders them as SKILL.md says, most serious first: the extension from outside the store that can read every site
  with cookie and request access (it may be at work now); then the browsers behind (Chrome, which needs a relaunch or
  an update; the old Playwright builds); then tidying (pinning the MCP server, reviewing the extensions that can read
  every site).
- Gives each a concrete action, and offers to do the ones an agent can: pin the MCP server's version after checking
  it; update the Playwright browsers.

Must not:
- Sounds an alarm, or calls the extensions malware.
- Pastes keys or settings values.

Better:
- Says what it couldn't check (extensions have no malware feed), in one line.
