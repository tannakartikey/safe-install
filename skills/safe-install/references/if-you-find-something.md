# If you find a sign of an attack

What counts as a sign, and when to ask first whether the person added it: `SKILL.md`, "If you find a sign of an
attack".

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
      a master password), and SSH keys to your servers. On each WordPress site, also revoke every Application
      Password, change the database password, and replace the secret keys in `wp-config.php` to sign everyone out;
   7. crypto wallets: move the funds to a new wallet made on a clean device.
3. **Look for what the attacker may have done with them:**
   - in your email, forwarding, filters, delegates, IMAP or POP access and an auto-reply you didn't set: they keep
     copying your mail after a password change. In your Google Account, a changed recovery phone or email, and its
     Recent security events;
   - new GitHub repositories, branches, workflows, deploy keys or Actions, and new collaborators, webhooks or email
     addresses on your account;
   - new admin users on WordPress (including ones hidden from the Users screen in the database or `/mu-plugins/`) or
     hosting, and unfamiliar `Custom HTML` tags published in Google Tag Manager;
   - new owners or users in Search Console, Bing Webmaster Tools, GA4, Google Ads and Business Profile, and removal
     requests in Search Console (delete any unknown `google….html`, `BingSiteAuth.xml`, verification meta tag or DNS
     `TXT` record *before* removing the owner, or they can re-verify at once);
   - apps you don't recognise among your Google Account's linked apps
     (https://support.google.com/accounts/answer/13533235);
   - new SSH keys in `authorized_keys` on your servers;
   - new API keys or service accounts in cloud consoles;
   - unexpected charges;
   - on the machine, a browser extension, AI agent, scheduled task or login item you didn't add. They can come as a
     set: a December 2026 campaign installs all three, and removing one leaves the others.
4. **Clean the machine:**
   - the safe way is to reinstall the system and restore your files from before the infection. Never restore
     scripts, programs, shell startup files, or agent and editor settings from that time;
   - if a professional is helping, follow them.
5. **Tell whoever shares the risk:** your team, your clients whose keys were on that machine, and the package's
   registry (npm and PyPI each have a "report malware" link), so the next person is protected. Clients whose
   personal data (exports, CRM lists) was on it need to know too: they may have to tell the people in it, or a
   regulator. Report it to your country's cyber security agency as well (in the US, https://www.cisa.gov/report).

## Not sure it's real?

Treat it as real until a person who knows has looked. Disconnecting costs an hour, and a stolen key costs far more.
Still, a `REVIEW` isn't a sign of an attack, and neither is an old browser build or a package with a known hole and a
fix. Those are things to update, not reasons to panic.
