# If you find a sign of an attack

A sign is something that may already have run here:
- a `STOP` about something installed or running;
- a malicious package that is installed (in `node_modules`, a virtual environment, or globally), not just named in a
  lockfile;
- a hook, task or extension running a file nobody recognises;
- a file or folder a current advisory names;
- an SSH key, admin user, branch, workflow or repository the person says nobody added.

An installed malicious package, or a file an advisory names, is a sign whoever installed it: people install these
themselves, believing them genuine. For anything else, first ask whether the person, or a tool they use (Dependabot,
say), added it. If so, it's a habit to fix, not an incident: a `REVIEW`. Hidden characters in the person's own file:
show them the line, and that's all.

## For the agent: what you do

1. **Stop the task.** Don't run, install, delete, move, edit or "clean" anything, including the suspect files. They
   are evidence, and some malware reacts to being touched. Reading files as text is fine.
2. **Don't revoke, rotate or change any key, token or password, and don't cut the network yourself.** Some 2025–2026
   worms wipe the home folder when they notice their stolen token was revoked. The person disconnects the machine
   first, then rotates from a clean device.
3. **Tell the person, in plain words:** what you found, where (full paths), why it matters (the advisory, with its
   link), and that nothing has been changed. Then paste the steps below into your reply: a path to this file is no use
   to them.

## For the person: what to do, in order

1. **Disconnect the machine from the network:** Wi-Fi off, cable out. Don't shut it down yet; a person who handles
   incidents may want what is in memory.
   - A cloud server or VPS: take a snapshot from the provider's console, then block its outgoing traffic there, or
     power it off.
2. **From a different, clean device** (your phone or another computer), on each account: first sign out of all its
   sessions, because stolen browser cookies keep working after a password change. Then change the password and revoke
   the keys that machine held, most powerful first:
   1. email, and anything that resets other passwords; your password manager, if it was unlocked on that machine; and
      every password saved in that machine's browsers;
   2. GitHub (tokens, SSH keys, OAuth apps), and npm or PyPI if you publish packages;
   3. cloud accounts (Google Cloud, AWS, Azure, Cloudflare), service-account keys too, and your domain registrar and
      DNS (turn on registrar lock);
   4. AI keys (Anthropic, OpenAI, Google AI);
   5. the API keys in `.env` files: SEO and data tools (Search Console and Analytics service accounts, DataForSEO,
      Ahrefs, Semrush, scraping services), payment and email-sending services;
   6. WordPress and hosting admin logins, FTP and SFTP passwords (FileZilla keeps saved ones readable unless you set
      a master password), and SSH keys to your servers;
   7. crypto wallets: move the funds to a new wallet made on a clean device.
3. **Look for what the attacker may have done with them:**
   - new GitHub repositories, branches, workflows, deploy keys or Actions;
   - new admin users on WordPress or hosting;
   - new owners or users in Search Console, GA4, Google Ads and Business Profile, and removal requests in Search
     Console;
   - apps you don't recognise under your Google account's "Third-party apps with account access";
   - new SSH keys in `authorized_keys` on your servers;
   - new API keys or service accounts in cloud consoles;
   - unexpected charges.
4. **Clean the machine:**
   - the safe way is to reinstall the system and restore your files from before the infection. Never restore
     scripts, programs, shell startup files, or agent and editor settings from that time;
   - if a professional is helping, follow them.
5. **Tell whoever shares the risk:** your team, your clients whose keys were on that machine, and the package's
   registry (npm and PyPI each have a "report malware" link), so the next person is protected.

## Not sure it's real?

Treat it as real until a person who knows has looked. Disconnecting costs an hour, and a stolen key costs far more.
Still, a `REVIEW` isn't a sign of an attack, and neither is an old browser build or a package with a known hole and a
fix. Those are things to update, not reasons to panic.
