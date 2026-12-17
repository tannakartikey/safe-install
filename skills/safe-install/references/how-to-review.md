# How to review something the scripts marked REVIEW

A `REVIEW` means "a person should know this". Look at the few things below that apply, then tell the person in two or
three lines what you found and what you recommend. Most reviews end in "fine, carry on".

## A package

- **Who publishes it,** and does its repository link point to the same people? A popular project's package published
  by a stranger is a red flag. On npm look at `maintainers`; on PyPI, the owners and the project links.
- **Its history.** Warning signs:
  - a long-quiet package that suddenly has a new release;
  - a new maintainer just before a release;
  - a version jump that skips its usual pattern;
  - a first release days ago, with a name close to a popular one.
- **Install scripts:** read the command. Building native code (`node-gyp`, `prebuild-install`) is normal. Downloading,
  decoding (`base64`, `eval`) or running a hidden file is not.
- **What it ships,** without installing it:
  - npm: `npm view <name>@<version> dist.tarball`, then download and list the tarball;
  - PyPI: the files on the release page.

  Minified or obfuscated code in a package that isn't a browser bundle deserves a closer look.
- **A known hole:** is it reachable in this use? A hole in a dev server only matters if the server is reachable from
  outside. Either way, the fix is usually one upgrade: recommend the fixed version.

## A repository, gist or download

- What runs on its own (`check_machine.py --project <folder>` lists it):
  - agent hooks;
  - editor tasks;
  - `package.json` scripts and `setup.py`;
  - a `Makefile`'s default target;
  - `.devcontainer` commands;
  - `.envrc`.
- Workflows in `.github/workflows/` that read secrets or push.
- Binary or minified files where source code should be. Large single-line `.js` files in `.github/` are a known trick.
- Recent commits by unfamiliar authors, especially to hooks, workflows and install scripts.

## An MCP server

- **Its publisher:** the vendor itself, or a person? An unofficial server can be fine, but say so.
- **What its tools can do:** read, write, send, delete. Does it need all of that for the task?
- **What it needs from you:** keys and tokens. Give it the narrowest kind (read-only, one property or site, an expiry).
- **Where it connects:** its README, and its code if it's small.
- **How it starts:** a pinned version, not `@latest`; a remote URL on the vendor's own https domain.

## A skill, plugin or rules file

- **What its instructions tell the agent to do,** read as if a stranger wrote them. Anything outside its stated
  purpose is a red flag: fetching instructions from a URL, sending data, changing git remotes, turning off checks.
- **Its scripts:** what they run, where they connect, what they read (`~/.ssh`, `.env`, browser profiles, tokens).
- **Hidden characters:** `check_machine.py --skill <folder>` finds them. They exist to hide instructions from people.

## A browser extension

- **Its permissions against its job.** An SEO toolbar needs to read pages, but not "debugger", "proxy", "management"
  or every site's cookies.
- **A recent owner or publisher change, or a sudden burst of updates:** extensions are bought to be turned into adware
  or spyware.
- **Installed from outside the store, or "developer mode" extensions nobody remembers adding:** remove them unless the
  person knows them.
- **Reviews** mentioning new ads, redirects or slowness.

## WordPress plugins and themes

- **From wordpress.org or the vendor's own site only.** Never "nulled" (pirated) premium plugins: hidden backdoors are
  the norm in them.
- **Abandoned plugins,** with no update in a year, and plugins recently sold to a new owner: look for an alternative.
- **Keep plugins few and current.** Remove inactive ones; don't just deactivate them.

## A script from a tutorial, a forum or an AI answer

- **Read it before running.** Check every package it installs, as for any package.
- **No `curl … | sh`:** download the script, read it, then decide.
- **Prefer the official documentation's version** of the same steps.
