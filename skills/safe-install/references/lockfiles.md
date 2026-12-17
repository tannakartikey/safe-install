# Checking a project's lockfile

Check every package in the lockfile, not only the direct ones, and find those that don't come from the public
registry. Work from your own folder, never inside the project, and pass the lockfile by absolute path. A company's own
and workspace packages stay off OSV unless the person agrees.

## npm (`package-lock.json`, `npm-shrinkwrap.json`)

1. Build the queries from what came from the registry, and send them:

   ```
   jq -c '[.packages | to_entries[] | select(.key != "" and (.value.resolved // "" | startswith("https://registry.npmjs.org/"))) | {package: {ecosystem: "npm", name: (.value.name // (.key | sub(".*node_modules/"; "")))}, version: .value.version}] | unique | {queries: .}' <folder>/package-lock.json > queries.json
   curl -sS https://api.osv.dev/v1/querybatch -d @queries.json > results.json
   ```

2. **Check the counts.** `jq '.queries | length' queries.json` must be above 0, and `jq '.results | length'
   results.json` must match it. Otherwise the lookup failed: `COULDN'T CHECK`. Over 1,000 queries, send them in
   batches; this prints one request per line:
   `jq -c '.queries as $q | range(0; $q | length; 1000) | {queries: $q[.:(. + 1000)]}' queries.json`.
3. **List the packages with findings,** and look up only their IDs:

   ```
   jq -n -c --slurpfile q queries.json --slurpfile r results.json '[range(0; $q[0].queries | length) as $i | select($r[0].results[$i].vulns) | {package: $q[0].queries[$i].package.name, version: $q[0].queries[$i].version, ids: [$r[0].results[$i].vulns[].id]}]'
   ```

4. **List what came from anywhere else:**

   ```
   jq -r '.packages | to_entries[] | select(.key != "" and .value.link != true and ((.value.resolved // "") | startswith("https://registry.npmjs.org/") | not)) | "\(.key)  \(.value.resolved // "local")"' <folder>/package-lock.json
   ```

   Each line is code from outside the registry: a git repository, a web address, a private registry or a folder.
   Read it before installing; a host nobody can name is a `STOP`. Also read the project's `.npmrc` (`registry=`,
   `@scope:registry=`): it can send every install somewhere else.
5. A version 1 lockfile (`"lockfileVersion": 1`) lists packages under `dependencies`, nested: build the list from
   there.

## pnpm, Yarn and Bun

`pnpm-lock.yaml`, `yarn.lock` and `bun.lock` hold the same facts (name, version, where it came from) in their own
formats. Build the same queries with whatever is at hand, and list what doesn't come from the registry.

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
It runs no package code, but it obeys the folder's settings. Never `npm audit fix` before the checks are done.
