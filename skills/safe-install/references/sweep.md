# A weekly sweep, and the reviews every few months

A check at install time can't see what changes later: a package reported as malicious next week, or a hook, startup
entry or SSH key added while nobody looked. Two habits cover that: a weekly sweep that runs by itself and speaks up
only when something changed, and short reviews the person does every month and every three months. Offer them once,
at the end of a checkup, and set up only what the person picks. When they ask for the sweep itself, mention the
reviews in a line too: no sweep can see who can get into their accounts.

## The weekly sweep

**A script, not an agent.** Write the person a short read-only script for their system (shell on Mac and Linux,
PowerShell on Windows), and have them read it before it's scheduled. A script can't be talked into anything. An agent
reading the same files can, and a scheduled agent with permission prompts off is exactly what attackers look for.

**What it records,** one line per item (kind, name, SHA-256), sorted, from the places `checkup.md` names:
- the agents' settings: hooks, permissions, trusted folders and MCP servers, read through the filter in `hide-keys.md`
  (what each server runs, a hash of its redacted command and arguments so a silent argument change shows up, and its
  web address's host; the names of `env` entries and headers, never their values, so a replaced key isn't a change);
- skills, plugins and the agents' instruction files: each file's path and hash;
- browser extensions: each profile's extension IDs, and where each came from;
- global tools, the packages in npm's `_npx` cache, and MCP servers' packages, with versions;
- what starts on its own, the SSH keys that can log in, the global git configuration's hooks, and each shell startup
  file's hash;
- programs listening on all addresses (process name and port), the firewall's state, the malware protection's state,
  and a restart waiting;
- key files lying around, by path.

**What it re-checks every run:** the names and versions of the global tools and everything they pulled in, the
`_npx` packages, MCP servers' packages, and the lockfiles of the projects the person names, in OSV batch requests of
up to 1,000 packages each (`SKILL.md`, "Packages"), leaving out their company's own and workspace packages unless
they agree. A package with a `MAL-` ID is malicious: the one finding the sweep treats as urgent.

**How it compares.** The first run saves the list as the baseline, in a folder of its own (`~/.safe-install/`, mode
700, its files 600). Each run writes the current list and a report of what's new, changed or gone. The baseline moves
on only when the person accepts a report, so a change keeps showing until someone has looked at it.

**When a check fails:** a lookup with no reply, an error or fewer results than queries, and a folder it couldn't
read, go in the report as "couldn't check" and count in the alert, so silence always means it ran and found nothing.
On a Mac, a scheduled script can't read Desktop, Documents, Downloads or the Trash without the person's permission
(Full Disk Access): without it, it reports those folders as not checked.

**What it never does:** change, delete or fix anything; use `sudo` or admin rights; open key files or print a line from
them; send anything but the OSV request, the alert and the ping below.

**The alert** goes to the phone only when something changed, with counts only, never names or paths:
"safe-install: 2 changes, 1 malicious package". Use Pushover, or ntfy with a long random topic name (anyone who
guesses a topic can read it). The topic or token sits in a curl config file of mode 600, read with `curl -K`, never on
a command line. The report itself stays on the computer: when an alert comes, the person asks their agent to read it
and to run the parts of the checkup it points to.

**A dead-man's switch:** at the end of every run, a ping to Healthchecks.io or a similar service, which emails the
person when the pings stop. Silence then means it ran and found nothing.

**Scheduling,** done by the person once they've read the script:
- Mac: a LaunchAgent in `~/Library/LaunchAgents/` with a weekly `StartCalendarInterval`;
- Linux: a systemd user timer (`OnCalendar=weekly`, `Persistent=true`) or a `crontab` line;
- Windows: a weekly task in Task Scheduler, run as the person, not as an administrator.

## Every month

- Restore one file from the backup to a new folder and open it, and check that the last backup is recent.
- Run Chrome's Safety Check in each profile, and the password manager's report of weak, reused or exposed passwords.
- Remove the tools, extensions and MCP servers nobody used since last month, and any firewall exceptions they had.

## Every three months: who can get in

The person does this in their own browser. The agent gives the list and the links, and never signs in for them. NCSC:
"review who has access to important accounts every few months, and remove anyone who no longer needs it."
- **Google Account:** Security Checkup (https://myaccount.google.com/security-checkup), the recovery phone and email,
  devices (sign out of any not recognised), linked apps (the "Agent access" filter shows those linked to agents), and
  app passwords (remove them).
- **Clients' properties:** users and owners in Search Console (and its ownership history), Bing Webmaster Tools, GA4
  (Access management), Google Tag Manager (users with `Publish` rights, and recent container versions), Google Ads
  (users, "Access expires", and the change history for edits nobody made) and Business Profile (People and access).
  Remove anyone, and any tool, that no longer needs access, deleting old verification files or tags first.
- **Google Cloud and the AI providers:** API keys and service-account keys nobody uses: disable or delete them.
- **GitHub:** SSH and deploy keys, tokens, authorised OAuth apps and installed GitHub Apps, sessions, and the security
  log.
- **WordPress:** users and Application Passwords on each site (each shows when it was last used), and inactive
  plugins.
- **Hosting, the domain registrar and DNS:** users, API tokens, and the registrar lock.
- **AI assistants:** their saved memories (delete any not recognised), and their connectors with what each may do.

Latest: https://www.ncsc.gov.uk/collection/small-organisations-guide-to-cyber-security/secure-your-important-online-accounts,
https://www.cisa.gov/cyber-guidance-small-businesses, https://healthchecks.io/docs/, https://docs.ntfy.sh/publish/,
https://pushover.net/api.
