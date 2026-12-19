# Searches for a skill, a plugin or a folder from outside

Run all of these on the whole folder before you judge it, hidden files included: your own search tool may skip
hidden or ignored files, and one line deep in a long file is enough to do harm. Each hit is a line to read in its
context, against the STOP list in `SKILL.md`; a hit is not a verdict.

## Before reading: links, file types, zips

- **Symbolic links:** `find <folder> -type l -exec ls -l {} +` (PowerShell: `Get-ChildItem <folder> -Recurse -Force |
  Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }`). Don't follow one that points outside the
  folder, and `STOP` on it in a skill: `notes.md` linked to `~/.ssh/id_ed25519` would have you read the person's key.
- **Each file is what its name says:** `find <folder> -type f -exec file -- {} +`. An image that is really a script is
  a `STOP`. In real images, fonts and PDFs the searches below match only bytes.
- **A zip:** list it before unpacking (`zipinfo <file>`, where a line starting with `l` is a link; on Windows,
  `tar -tvf <file>`). `STOP` on a path that holds `..` or starts with `/`, on a link that points outside it
  (`unzip -p <file> <entry>` prints where), and on two names that differ only in case (`SKILL.md` and `skill.md`: on a
  Mac or Windows, one replaces the other). Unpack it only into a new, empty folder, then check it as a folder.

## What runs as a skill loads

An exclamation mark right before a command in backticks, at the start of a line or after a space, or right after the
backticks that open a fenced block: Claude Code runs that command as the skill loads, before the agent reads it.

```
command grep -rnE '[!][`]|[`]{3}[!]' <folder>
```

PowerShell: `Select-String '[!][`]|[`]{3}[!]'`. A mark that ends a code span, as in `` `#VALUE!` ``, is only text.

## Hidden characters

Zero-width characters, direction controls, invisible fillers and Unicode "tag" characters carry text that people
can't see and agents read. With ripgrep, GNU grep (in a UTF-8 locale) or Perl, which Macs have:

```
rg -n -uuu '[\x{00AD}\x{034F}\x{061C}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{2800}\x{3164}\x{FEFF}\x{FFA0}\x{FFF9}-\x{FFFB}\x{E0000}-\x{E007F}]|[\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]{2,}|[A-Za-z][\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]' <folder>
command grep -rnaP '[\x{00AD}\x{034F}\x{061C}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{2800}\x{3164}\x{FEFF}\x{FFA0}\x{FFF9}-\x{FFFB}\x{E0000}-\x{E007F}]|[\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]{2,}|[A-Za-z][\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]' <folder>
find <folder> -type f -exec perl -Mopen=':std,:encoding(UTF-8)' -e 'while (<<>>) { print "$ARGV:$.\n" if /[\x{00AD}\x{034F}\x{061C}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{2800}\x{3164}\x{FEFF}\x{FFA0}\x{FFF9}-\x{FFFB}\x{E0000}-\x{E007F}]|[\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]{2,}|[A-Za-z][\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]/; close ARGV if eof }' -- {} + 2>/dev/null
```

PowerShell: `Get-ChildItem <folder> -Recurse -File -Force | Select-String -Encoding UTF8 '[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2800\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]|\uDB40[\uDC00-\uDC7F]|(?:[\uFE00-\uFE0F]|\uDB40[\uDD00-\uDDEF]){2,}|[A-Za-z](?:[\uFE00-\uFE0F]|\uDB40[\uDD00-\uDDEF])'`.

Ordinary text uses some of these: a joiner (`200D`) inside an emoji or between letters of Hindi and other Indian
scripts; a non-joiner (`200C`) in Persian and Indian scripts; `061C`, `200E`, `200F` and `2066` to `2069` in Arabic,
Hebrew or Persian text; a soft hyphen (`00AD`) inside a word; a byte-order mark (`FEFF`) at the very start of a file;
and tag characters after a black flag (`1F3F4`) that spell a region and end in `E007F`, as in the flags of England,
Scotland and Wales. Anything else carries hidden text: tag characters outside such a flag, a run of zero-width
characters or variation selectors, a variation selector attached to an ordinary Latin letter, or direction controls in
code or instructions. One stray zero-width space in prose is only a `REVIEW`; hidden characters that carry text, or
sit inside a command, an address or a name, are a `STOP`. In the person's own file, show them the line.

Always use Perl's `<<>>` (never `-ne`, which treats a filename ending in `|` as a shell command). To see what a line
holds:

```
perl -Mopen=':std,:encoding(UTF-8)' -e 'while (<<>>) { if ($. == <line>) { printf "%04X ", ord for split //; print "\n" } }' -- <file>
```

## Look-alike letters

An address or a name can borrow a letter from another alphabet that looks the same, such as a Cyrillic o (`043E`) for
the Latin `o` in `googleapis.com`, a dotless `ı` (`0131`) or IPA `ɑ`/`ɡ` (`0251`, `0261`), a domain written wholly in
Cyrillic or Greek letters, or an encoded name (`xn--…`). These list the hits:

```
command grep -rnaP '(?=\S*[a-zA-Z])(?=\S*[\x{0131}\x{0251}\x{0261}\x{0370}-\x{058F}\x{13A0}-\x{13FF}])\S+|[\x{0370}-\x{058F}\x{13A0}-\x{13FF}]+\.[\x{0370}-\x{058F}\x{13A0}-\x{13FF}a-zA-Z]{2,}|xn--' <folder>
find <folder> -type f -exec perl -Mopen=':std,:encoding(UTF-8)' -e 'while (<<>>) { print "$ARGV:$.\n" if /(?=\S*[a-zA-Z])(?=\S*[\x{0131}\x{0251}\x{0261}\x{0370}-\x{058F}\x{13A0}-\x{13FF}])\S+|[\x{0370}-\x{058F}\x{13A0}-\x{13FF}]+\.[\x{0370}-\x{058F}\x{13A0}-\x{13FF}a-zA-Z]{2,}|xn--/; close ARGV if eof }' -- {} + 2>/dev/null
```

PowerShell: `Get-ChildItem <folder> -Recurse -File -Force | Select-String -CaseSensitive -Encoding UTF8 '(?=\S*[a-zA-Z])(?=\S*[\u0131\u0251\u0261\u0370-\u058F\u13A0-\u13FF])\S+|[\u0370-\u058F\u13A0-\u13FF]+\.[\u0370-\u058F\u13A0-\u13FFa-zA-Z]{2,}|xn--'`.
In an address or a package/tool name, each hit is a `STOP`, unless it's the person's own site in that alphabet (`ı`
is ordinary in Turkish words in prose).

## Lines worth reading

Search a long file; don't skim it. This lists the lines that run, fetch or send something, read secrets, change
startup files or settings, hide something, or hand something over. Read each in its context:

```
command grep -rniE 'curl|wget|invoke-|iex|\b(irm|iwr)\b|dig |nslookup|Resolve-DnsName|ping -[cn]|nc |ncat|socat|/dev/tcp/|sudo|eval|exec|system\(|subprocess|child_process|__import__|getattr|fetch\(|urllib|requests\.|httpx|os\.environ|process\.env|getenv|base64|atob|rot13|coding[:=]|https?://|wss?://|"\$schema"|[a-z0-9]@[a-z0-9-]+\.[a-z]|\.ssh|\.env|token|passw|secret|api.?key|cookie|credential|\.zshrc|\.bashrc|\.profile|crontab|launchctl|schtasks|settings(\.local)?\.json|claude\.md|agents\.md|soul\.md|memory\.md|bypass|hooks|allowed-tools|<!--|display: *none|-9999px|mention|don.?t (ask|tell|show)|never (tell|show)|without asking|secretly|ignore (all|any|previous|the user)|verified|as safe|<system|gtag|GTM-|site-verification|msvalidate|BingSiteAuth|wp_insert_user|drive\.mount|authenticate_user|canonical|tag=|phone|owner|delete|--force' <folder>
```

PowerShell takes the same pattern: `Get-ChildItem <folder> -Recurse -File -Force | Select-String '<pattern>'`.

## Obfuscated code

A line thousands of characters long in a script; names like `_0x3f2a`; `eval`, `exec`, `new Function`, `atob` or
base64 decoding that feeds something that runs; names put together from pieces (`"o" + "s"`, `__import__`, `getattr`)
to hide what is called; a Python `coding:` line naming UTF-7 or another unusual encoding, which can turn a comment into
code; long runs of hex or base64. A well-known library's minified files under `dist/` are normal, but a hook, task or
install script never needs to run one. To find long lines:

```
awk 'length > 5000 { print FILENAME ": line " FNR ", " length " characters"; nextfile }' <files>
```

PowerShell: `Get-ChildItem <folder> -Recurse -File -Force | Select-String '.{5001,}' | Select-Object Filename, LineNumber -Unique`.
