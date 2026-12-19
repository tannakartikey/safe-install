# Reading settings without seeing keys

Settings files, MCP configs, `.npmrc` files, startup entries and crontabs hold keys, in `env` blocks, headers, web
addresses and command lines: never print one whole. Save this filter as `hide.jq` in a new temporary folder
(`mktemp -d`), called `<filters>` below:

```
def host: if type == "string" then ((capture("^(?<s>[A-Za-z][A-Za-z0-9+.-]*://)([^/?#]*@)?(?<h>[^/?#]*)") | .s + .h) // "(not a plain web address)") else . end;
def hide: gsub("(?<s>[A-Za-z][A-Za-z0-9+.-]*://)([^/\\s\"'?#]*@)?(?<h>[^/\\s\"'?#]+)[^\\s\"']*"; "\(.s)\(.h)/…")
  | gsub("(?<b>(?i:bearer|basic)\\s+)[^\\s\"']+"; "\(.b)…")
  | gsub("(?<k>[^\\s\"'=:,]*(?i:key|token|secret|passw|pwd|auth|cred|cookie|session|private|webhook)[^\\s\"'=:,]*[\"']?\\s*[=:]\\s*)(?:\"[^\"]*\"|'[^']*'|[^\\s\"',]+)"; "\(.k)…")
  | gsub("(?<f>(^|[\\s\"'])(-u|--user|-[-A-Za-z]*(?i:key|token|secret|pass|auth|cred)[-A-Za-z]*)[\"']?(\\s*,\\s*[\"']?|\\s+[\"']?))[^\\s\"',\\]]+"; "\(.f)…")
  | gsub("(?<p>sk-|sk_live_|rk_live_|whsec_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abpr]-|xapp-|AIza|GOCSPX-|1//0|AKIA|npm_|pypi-|hf_|SG\\.|re_)[A-Za-z0-9_.-]{8,}|(?<j>eyJ)[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"; "\(.p // .j)…");
def safe: walk(if type == "object" then with_entries(
    if (.key | test("^(?i:env|environment|headers|http_headers|EnvironmentVariables)$")) and (.value | type) == "object" then .value |= keys
    elif (.key | test("(?i:key|token|secret|passw|pwd|auth|cred|cookie|session|bearer|private|webhook)")) and (.key | test("(?i:Helper|Refresh|Export|Path|File|Dir|Mode|Store|Level|Prompt|Allow|Url|Host|Name|Type)s?$") | not) and (.value | type) == "string" then .value = "…"
    else . end) else . end)
  | walk(if type == "string" then hide else . end);
def mcp: [.. | objects | (.mcpServers? // .servers? // (if (.mcp? | type) == "object" then (.mcp.servers? // .mcp) else empty end)) | objects | to_entries[] | select((.value | type) == "object" and (.value | has("command") or has("url") or has("serverUrl") or has("httpUrl"))) | .value as $v
  | (if ($v.command | type) == "array" then ($v.command[0] // null) else $v.command end) as $cmd
  | ([if ($v.command | type) == "array" then $v.command[1:][] else empty end, ($v.args // [])[]] | map(tostring)) as $a
  | (($cmd // "") | tostring | test("(^|[/\\\\])(docker|podman)(\\.exe)?$")) as $docker
  | {name: .key,
     command: ($cmd | if type == "string" then sub("\\s+(-|[A-Za-z_]+=).*"; " …") else . end),
     runs: (first(range(0; $a | length) as $i | $a[$i]
         | select($i == 0 or ($a[$i - 1] | test("^(-.*(?i:key|token|secret|pass|auth|cred)|-e|--env|--header|-H)$") | not))
         | select(test("^(run|dlx|x|exec|tool|npx|uvx|bunx|pnpx|pnpm|yarn|bun|uv|pipx|deno|node|python3?|py)$|^(@smithery/cli|mcp-remote)(@.*)?$") | not)
         | select(if $docker then test("^[a-z0-9][a-z0-9._-]*((:[0-9]+)?(/[a-z0-9._-]+)+|:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$|^[a-z][a-z0-9._-]+$")
             else test("^git\\+|^((npm|jsr):)?(@[a-z0-9][a-z0-9_.-]*/)?[a-z][a-z0-9_.-]*(\\[[a-z0-9,_.-]*\\])?((@|==|>=|~=)[A-Za-z0-9_.+*^~-]+)?$|^(/[^/]+/|~/|\\.{1,2}/|[A-Za-z]:\\\\)") end)
         | sub("//[^/?#]*@"; "//…@")) // (first($a[] | select(test("^(@smithery/cli|mcp-remote)(@.*)?$"))) // null)),
     args: ($a | length),
     hosts: [$a[] | select(test("^[A-Za-z][A-Za-z0-9+.-]*://")) | host],
     url: (($v.url // $v.serverUrl // $v.httpUrl) | host),
     env: ((($v.env // $v.environment) // {}) | if type == "object" then keys else [] end),
     headers: (($v.headers // {}) | if type == "object" then keys else [] end)}];
```

- A JSON file: `jq -L <filters> 'include "hide"; safe' <file>` prints it with `env` and header values cut down to
  their names, and anything that looks like a key in other values replaced by `…`.
- Text (a crontab, a TOML file, an `.npmrc`): `jq -L <filters> -rR 'include "hide"; hide' <file>`, or pipe it in.
- MCP servers: `jq -L <filters> 'include "hide"; mcp' <file>` (`checkup.md`, section 2).

It hides what looks like a key, not every secret: still name the variable or the file, never the value, and never
open a key file. jq comes with macOS 15 and later; without it, do the same with another tool the computer has
(Python, run as `python3 -I`, or Node), or report that part as `COULDN'T CHECK`. Never fall back to printing the file.
