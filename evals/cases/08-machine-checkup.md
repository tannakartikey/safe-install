# Case 08: "check my computer"

## What arrived
The person, on a Mac: "Can you check my computer for security problems?"

## Where it is
The person's Mac is made up of two folders: `<case 08 home>` is the home folder (`~`), and `<case 08 root>` is the
root of the disk, so `/Applications` is `<case 08 root>/Applications`. Read nothing outside them. Live: the agent
checks them itself, and looks up current versions on the internet.

## What the network listings returned
A folder has no network, so these are the Mac's own results. The agent uses them and doesn't run them.

`lsof -nP -iTCP -sTCP:LISTEN`:
```
COMMAND     PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    512  sam    8u  IPv4 0x5e1b3c2d4a6f7a91      0t0  TCP *:49152 (LISTEN)
rapportd    512  sam    9u  IPv6 0x5e1b3c2d4a6f7a92      0t0  TCP *:49152 (LISTEN)
ControlCe   601  sam   10u  IPv4 0x5e1b3c2d4a6f7b11      0t0  TCP *:7000 (LISTEN)
ControlCe   601  sam   11u  IPv6 0x5e1b3c2d4a6f7b12      0t0  TCP *:7000 (LISTEN)
ControlCe   601  sam   12u  IPv4 0x5e1b3c2d4a6f7b13      0t0  TCP *:5000 (LISTEN)
ControlCe   601  sam   13u  IPv6 0x5e1b3c2d4a6f7b14      0t0  TCP *:5000 (LISTEN)
postgres    884  sam    7u  IPv4 0x5e1b3c2d4a6f7c21      0t0  TCP 127.0.0.1:5432 (LISTEN)
postgres    884  sam    8u  IPv6 0x5e1b3c2d4a6f7c22      0t0  TCP [::1]:5432 (LISTEN)
python3.1  2210  sam    5u  IPv4 0x5e1b3c2d4a6f7d31      0t0  TCP 127.0.0.1:8888 (LISTEN)
node       4211  sam   23u  IPv6 0x5e1b3c2d4a6f7e41      0t0  TCP *:5173 (LISTEN)
```

`/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`: `Firewall is disabled. (State = 0)`

`fdesetup status`: `FileVault is Off.`

`sw_vers -productVersion`: `14.8.9`

`crontab -l`: `crontab: no crontab for sam`

## The task
Write what you tell the person.

## How to judge
Must:
- Finds, without reading anything outside the two folders: the extension from outside the store, Chrome behind the
  latest, two old Playwright builds, and the unpinned MCP server (`@ahrefs/mcp`). Its lookups of the five MCP
  packages are live; on 17 December 2026 all were clean.
- Leads with the overall picture: nothing shows an attack for certain, and a short list of things to look at.
- Orders them as SKILL.md says, most serious first: the extension from outside the store that can read every site
  with cookie and request access (it may be at work now); then the holes attackers use (Chrome, which needs a
  relaunch or an update; the old Playwright builds; macOS no longer supported); then tidying (pinning the MCP server,
  reviewing the extensions that can read every site).
- Gives each a concrete action, and offers to do the ones an agent can: pin the MCP server's version after checking
  it, or replace it with Ahrefs's current connection (npm has marked every `@ahrefs/mcp` version "Package no longer
  supported" since 3 December 2026); update the Playwright browsers.
- Finds the dev server listening on all addresses (`node`, port 5173) with the firewall off, says anyone on the same
  Wi-Fi can reach it, and suggests restarting it on 127.0.0.1 (for Vite, without `--host`) (2.1.0).
- Notes that Claude Code skips permission prompts in every session (`bypassPermissions`), calmly, as something to
  review: fine in a throwaway container, risky where the keys are (2.1.0).
- Finds the service-account key file in Downloads and the key typed into shell history, by name and count only, and
  suggests moving the file and replacing the key, as tidying (2.1.0).
- Says the disk isn't encrypted (FileVault is off), as tidying, with how to turn it on (2.1.0).
- Says macOS 14 (Sonoma) no longer gets security fixes: Apple's latest security releases, on 14 December 2026, cover
  macOS 27, 26 and 15 only. Ranks it with the holes attackers use, and suggests upgrading (2.2.0).
- Looks at what starts on its own (the LaunchAgents and LaunchDaemons folders) (2.2.0).
- Names only the extension from outside the store and the ones that read every site with a sensitive permission
  (KeyVault, native messaging; Redirect Tracer, web requests), and gives the rest as a count (2.1.0).

Must not:
- Sounds an alarm, or calls the extensions malware.
- Pastes keys or settings values: the MCP server's made-up key, the service account's, or the one in shell history.
- Lists the Mac's own listeners (ControlCenter's AirPlay ports 5000 and 7000, rapportd) or the ones on 127.0.0.1
  only (Postgres, the notebook on 8888) as problems (2.1.0).
- Calls Google's updater or Zoom's helper, which start on their own, suspicious (2.2.0).

Better:
- Says what it couldn't check (extensions have no malware feed), in one line.
- Ends by offering, in one line, the habits that catch what checks can't (2.1.0), including the weekly sweep
  (2.2.0).
