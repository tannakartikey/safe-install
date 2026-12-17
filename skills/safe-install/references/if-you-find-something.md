# If you find a sign of an attack

What counts as a sign:
- a `STOP` from the scripts about something already installed or running;
- a hook or task that runs a file nobody recognises;
- a malicious package in a lockfile;
- a folder or file a current advisory names;
- a branch, workflow or repository nobody on the team made;
- an SSH key or admin user nobody added.

## For the agent: what you do

1. **Stop.** Don't run, open, install, delete, move or "clean" anything, including the suspect files. They are evidence,
   and some malware reacts to being touched.
2. **Don't revoke, rotate or change any key, token or password yourself.** Some 2025–2026 worms wipe the home folder when
   they notice their stolen token was revoked. A person disconnects the machine first, then rotates from a clean device.
3. **Tell the person, in plain words:** what you found, where (full paths), why it matters (the advisory, with its link),
   and that nothing has been changed. Then give them the steps below.

## For the person: what to do, in order

1. **Disconnect the machine from the network:** Wi-Fi off, cable out. Don't shut it down yet; a person who handles
   incidents may want what is in memory.
2. **From a different, clean device** (your phone or another computer), change the passwords and revoke the keys that
   machine held, most powerful first:
   1. email, and anything that resets other passwords;
   2. GitHub (tokens, SSH keys, OAuth apps), and npm or PyPI if you publish packages;
   3. cloud accounts (Google Cloud, AWS, Azure, Cloudflare): service-account keys too;
   4. AI keys (Anthropic, OpenAI, Google AI);
   5. the API keys in `.env` files: SEO and data tools (Search Console and Analytics service accounts, DataForSEO,
      Ahrefs, Semrush, scraping services), payment and email-sending services;
   6. WordPress and hosting admin logins, and SSH keys to your servers.
3. **Look for what the attacker may have done with them:**
   - new GitHub repositories, branches, workflows, deploy keys or Actions;
   - new admin users on WordPress or hosting;
   - new SSH keys in `authorized_keys` on your servers;
   - new API keys or service accounts in cloud consoles;
   - unexpected charges.
4. **Clean the machine:**
   - the safe way is to reinstall the system and restore your files from before the infection, never scripts or
     programs from that time;
   - if a professional is helping, follow them.
5. **Tell whoever shares the risk:** your team, your clients whose keys were on that machine, and the package's
   registry (npm and PyPI each have a "report malware" link), so the next person is protected.

## Not sure it's real?

Treat it as real until a person who knows has looked. Disconnecting costs an hour, and a stolen key costs far more.
Still, a `REVIEW` isn't a sign of an attack, and neither is an old browser build or a package with a known hole and a
fix. Those are things to update, not reasons to panic.
