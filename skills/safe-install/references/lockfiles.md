# Checking a project's lockfile

Check every package in the lockfile, not only the direct ones, and find those that don't come from the public
registry. Work from your own folder, never inside the project, and pass the lockfile by absolute path. A company's own
and workspace packages stay off OSV unless the person agrees. A command that prints an error is `COULDN'T CHECK` for
that step, never a clean result.

## npm (`package-lock.json`, `npm-shrinkwrap.json`)

1. Build the queries from what came from the registry (including shrinkwrapped or bundled sub-packages, and version 1
   lockfiles that list `dependencies` instead of `packages`), and send them. Keep both files in a new temporary folder
   of your own (`mktemp -d`, called `<tmp>` here), never in the project:

   ```
   jq -c '[if .packages then (.packages | to_entries[] | select(.key != "" and .value.link != true and ((.key | contains("node_modules/")) or ((.value.resolved // "") | startswith("https://registry.npmjs.org/")))) | select((.value.resolved == null) or (.value.resolved | startswith("https://registry.npmjs.org/"))) | {package: {ecosystem: "npm", name: (.value.name // (.key | sub(".*node_modules/"; "")))}, version: .value.version}) else (.. | objects | .dependencies? // empty | to_entries[] | select((.value | type) == "object" and .value.version != null and ((.value.resolved == null) or (.value.resolved | tostring | startswith("https://registry.npmjs.org/")))) | {package: {ecosystem: "npm", name: .key}, version: .value.version}) end | select(.version != null)] | unique | {queries: .}' <folder>/package-lock.json > <tmp>/queries.json
   curl -sS https://api.osv.dev/v1/querybatch -d @<tmp>/queries.json > <tmp>/results.json
   ```

   In Windows PowerShell 5.1, `>` writes UTF-16, which OSV rejects: send UTF-8 directly instead (`$q = jq -c '<the jq expression>' <folder>\package-lock.json; [IO.File]::WriteAllText("<tmp>\queries.json", $q); curl.exe -sS https://api.osv.dev/v1/querybatch -H "Content-Type: application/json" -d '@<tmp>\queries.json' -o <tmp>\results.json`).

2. **Check the counts.** `jq '.queries | length' <tmp>/queries.json` must be above 0 (when the lockfile lists any
   registry dependencies), and `jq '.results | length' <tmp>/results.json` must match it. Otherwise the lookup failed:
   `COULDN'T CHECK`. Over 1,000 queries, send them in batches; this prints one request per line:
   `jq -c '.queries as $q | range(0; $q | length; 1000) | {queries: $q[.:(. + 1000)]}' <tmp>/queries.json`.
3. **List the packages with findings,** and look up only their IDs:

   ```
   jq -n -c --slurpfile q <tmp>/queries.json --slurpfile r <tmp>/results.json '[range(0; $q[0].queries | length) as $i | select($r[0].results[$i].vulns) | {package: $q[0].queries[$i].package.name, version: $q[0].queries[$i].version, ids: [$r[0].results[$i].vulns[].id]}]'
   ```

4. **List what came from anywhere else:**

   ```
   jq -r 'if .packages then (.packages | to_entries[] | select(.key != "" and ((.value.link == true) or (.value.resolved != null and (.value.resolved | startswith("https://registry.npmjs.org/") | not)))) | "\(.key)  \(.value.resolved // "local")") else (.. | objects | .dependencies? // empty | to_entries[] | select((.value | type) == "object" and .value.resolved != null and (.value.resolved | tostring | startswith("https://registry.npmjs.org/") | not)) | "\(.key)  \(.value.resolved)") end' <folder>/package-lock.json
   ```

   Each line is code from outside the registry: a git repository, a web address, a private registry or a linked local
   folder. Read it before installing; a host nobody can name is a `STOP`. Also read the project's `.npmrc` through
   `hide` (`checkup.md`, top), since it can hold tokens: its `registry=` and `@scope:registry=` can send every install
   somewhere else.
5. **Check that each registry address is its entry's own file.** A lockfile can name a clean package while pointing
   at another package's file. Any line this prints is a `STOP`:

   ```
   jq -r '(.packages // {}) | to_entries[] | select(.key != "" and (.value.resolved // "" | startswith("https://registry.npmjs.org/"))) | (.value.name // (.key | sub(".*node_modules/"; ""))) as $n | ($n | sub("^@[^/]+/"; "")) as $u | select(.value.resolved != "https://registry.npmjs.org/\($n)/-/\($u)-\(.value.version).tgz") | "\(.key)  \(.value.resolved)"' <folder>/package-lock.json
   ```

## pnpm, Yarn and Bun

`pnpm-lock.yaml`, `yarn.lock` and `bun.lock` hold the same facts (name, version, where it came from) in their own
formats. Build the same queries with whatever is at hand, and list what doesn't come from the registry.
`pnpm-lock.yaml` can hold two YAML documents, each starting at a `---` line: read them all, since a reader that stops
at the first finds no packages and reports nothing. For every format, 0 queries, or fewer than the packages the
lockfile lists, means the check failed: `COULDN'T CHECK`.

## Python

`requirements*.txt`, `poetry.lock`, `uv.lock` and `Pipfile.lock`: build `PyPI` queries the same way. Python reads these
easily; run it as `python3 -I` (`py -I` on Windows), from your own folder. Code from elsewhere: lines in requirements
files with `--index-url`, `--extra-index-url`, `--find-links`, `git+` or a web address, and `uv.lock` entries whose
`source` isn't `registry = "https://pypi.org/simple"`.

## PHP

`composer.lock`: `Packagist` queries from `packages` and `packages-dev`. Repositories other than Packagist in
`composer.json` send installs elsewhere: read them.

## A second opinion

The package manager's own audit, run in the project only after you've read its `.npmrc` and pnpmfile:
`npm audit --registry=https://registry.npmjs.org/`, `pnpm audit --ignore-pnpmfile` or `composer audit --no-plugins`.
It runs no package code, but it obeys the folder's settings, and it sends every package name in the lockfile to the
registry: with a company's own or workspace packages, ask the person first. Never `npm audit fix` before the checks
are done.
After an install, `npm audit signatures` or `pnpm audit signatures` checks the registry's signatures on what landed:
an invalid one is a `STOP`.
