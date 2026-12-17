#!/usr/bin/env python3
"""Check a package before an agent installs it.

Looks each package up in live public threat data, and reads what would run on its own:

  * OSV (api.osv.dev): known malicious packages (MAL- ids) and known vulnerabilities;
  * the npm or PyPI registry: how new the version and the package are, install
    scripts, deprecation or withdrawal, a link to the source code;
  * an embedded list of popular names, to catch look-alike (typosquat) names.

Usage:
  python3 check_package.py npm:express@4.21.2 pypi:requests==2.32.3
  python3 check_package.py --ecosystem pypi anthropic-utils   (no version: checks the latest)
  python3 check_package.py --lockfile path/to/package-lock.json
        (also pnpm-lock.yaml, yarn.lock, requirements*.txt, uv.lock, poetry.lock, Pipfile.lock,
        composer.lock)
  python3 check_package.py --json ...       machine-readable output
  python3 check_package.py --offline ...    no network: name checks only, and says what was skipped

Exit codes: 0 OK, 1 something to review or wait on, 2 STOP, 3 a check couldn't be completed.

Python standard library only (3.7+). Read-only: it installs and runs nothing. It contacts only
api.osv.dev, registry.npmjs.org, api.npmjs.org and pypi.org, and sends only package names and
versions.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import math
import os
import re
import socket
import ssl
import stat
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - depends on the Python version
    tomllib = None

TOOL = "check_package"
USER_AGENT = "safe-install-skill/1.0"
TIMEOUT = 20  # seconds, for each network operation
READ_DEADLINE = 120  # seconds, for reading one whole answer
ALLOWED_HOSTS = ("api.osv.dev", "registry.npmjs.org", "api.npmjs.org", "pypi.org")
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
NPM_REGISTRY_URL = "https://registry.npmjs.org/"
NPM_DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-week/"
PYPI_URL = "https://pypi.org/pypi/"
MAX_PACKUMENT_BYTES = 40 * 1024 * 1024
MAX_JSON_BYTES = 20 * 1024 * 1024
MAX_LOCKFILE_BYTES = 200 * 1024 * 1024
OSV_BATCH_LIMIT = 1000

FRESH_VERSION_HOURS = 72
FALLBACK_CHECKS = 5  # earlier versions WAIT may check against OSV before suggesting one
NEW_PACKAGE_DAYS = 30
LOOKALIKE_NEW_DAYS = 90
LOW_WEEKLY_DOWNLOADS = 100
WELL_DOWNLOADED_WEEKLY = 10000
# A look-alike name isn't flagged for a package this well established. npm: older than a year,
# with WELL_DOWNLOADED_WEEKLY downloads. PyPI has no download counts on the hosts this script
# uses, so: older than two years, with releases on at least 10 different days, the latest
# within the past year (a squatter would have to keep publishing for years).
ESTABLISHED_NPM_DAYS = 365
ESTABLISHED_PYPI_DAYS = 730
ESTABLISHED_PYPI_RELEASE_DAYS = 10
ESTABLISHED_PYPI_RECENT_DAYS = 365
MAX_INCLUDE_DEPTH = 10  # requirements files including requirements files

# The end of every finding that says something is malicious.
STOP_FOOTER = ("Don't install or run it. If it's already here, change nothing and tell the person: "
               "their steps are in references/if-you-find-something.md (they disconnect this computer "
               "first, then change keys from another device).")
LOCKFILES_READ = ("package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, requirements*.txt, "
                  "uv.lock, poetry.lock, Pipfile.lock and composer.lock")

STOP = "STOP"
COULDNT = "COULDN'T CHECK"
WAIT = "WAIT"
REVIEW = "REVIEW"
OK = "OK"
NOTE = "NOTE"
RANK = {NOTE: 0, OK: 0, REVIEW: 1, WAIT: 2, COULDNT: 3, STOP: 4}
EXIT_CODES = {OK: 0, NOTE: 0, REVIEW: 1, WAIT: 1, COULDNT: 3, STOP: 2}

ECOSYSTEM_ALIASES = {
    "npm": "npm", "node": "npm", "js": "npm",
    "pypi": "PyPI", "pip": "PyPI", "python": "PyPI", "py": "PyPI", "uv": "PyPI",
    "go": "Go", "golang": "Go",
    "cargo": "crates.io", "crates": "crates.io", "crates.io": "crates.io", "rust": "crates.io",
    "gem": "RubyGems", "gems": "RubyGems", "rubygems": "RubyGems", "ruby": "RubyGems",
    "composer": "Packagist", "packagist": "Packagist", "php": "Packagist",
    "nuget": "NuGet", "dotnet": "NuGet",
    "maven": "Maven", "java": "Maven",
}
PREFIX_FOR = {"npm": "npm", "PyPI": "pypi", "Go": "go", "crates.io": "crates", "RubyGems": "gem",
              "Packagist": "composer", "NuGet": "nuget", "Maven": "maven"}
REGISTRY_NAME = {"npm": "npm", "PyPI": "PyPI"}

# Popular names that SEO and AI people install. A name that is close to one of these, but
# isn't it, is a look-alike. Some entries are here so that well-known neighbours of a popular
# name (preact next to react, scapy next to scipy) aren't mistaken for copies.
POPULAR_NAMES = {
    "PyPI": """
        requests beautifulsoup4 bs4 selenium playwright pandas numpy openai anthropic
        google-api-python-client google-auth google-auth-oauthlib google-analytics-data google-ads
        google-genai google-generativeai google-cloud-bigquery google-search-results scrapy lxml
        httpx aiohttp pydantic langchain langchain-core langchain-openai langchain-anthropic
        langchain-community langgraph llama-index python-dotenv gspread matplotlib plotly
        scikit-learn scipy scapy nltk spacy transformers tiktoken streamlit flask django fastapi
        fastai uvicorn jinja2 pyyaml pyaml click typer rich tqdm pillow openpyxl python-docx pypdf
        pypdf2 markdown markdown2 trafilatura newspaper3k newspaper4k advertools pytrends
        searchconsole serpapi duckduckgo-search tldextract urllib3 certifi cryptography colorama
        mcp fastmcp crawl4ai firecrawl-py browser-use litellm ollama tenacity sqlalchemy pytest
        polars feedparser extruct undetected-chromedriver webdriver-manager cloudscraper
        fake-useragent setuptools pip python-dateutil protobuf
    """,
    "npm": """
        express axios cheerio puppeteer puppeteer-core playwright playwright-core @playwright/test
        openai @anthropic-ai/sdk @anthropic-ai/claude-code @modelcontextprotocol/sdk googleapis
        google-auth-library @google/genai @google/generative-ai @google-analytics/data
        @google/gemini-cli @openai/codex dotenv lodash react react-dom preact next vite
        typescript zod node-fetch undici got ky request cross-env commander yargs chalk inquirer
        nodemon ts-node tsx esbuild webpack prettier eslint jest vitest ws socket.io uuid nanoid
        dayjs date-fns moment sharp jsdom marked turndown xml2js fast-xml-parser csv-parse
        papaparse exceljs xlsx sitemap lighthouse crawlee apify ai @ai-sdk/openai langchain
        @langchain/core mongoose mongodb pg mysql mysql2 redis ioredis prisma @prisma/client cors
        body-parser jsonwebtoken bcrypt nodemailer stripe firebase firebase-admin
        @supabase/supabase-js vue svelte astro tailwindcss jquery color colors ua-parser-js glob
        rimraf fs-extra debug semver minimist wrangler vercel
    """,
}
LOOKALIKE_PREFIXES = ("python-", "python3-", "py-", "py3-", "pypi-", "node-", "nodejs-", "npm-",
                      "js-", "official-", "the-", "real-")
LOOKALIKE_SUFFIXES = ("-utils", "-util", "-sdk", "-helper", "-helpers", "-tools", "-tool", "-lib",
                      "-library", "-py", "-python", "-python3", "-js", "-node", "-nodejs",
                      "-official", "-api", "-client", "-dev", "-pro", "-plus")

# Vendors whose names are borrowed to look official. How each one's own packages can be
# recognised cheaply: npm scopes are owned, and PyPI's JSON API names a project's organisation
# and its owners' accounts.
VENDORS = (
    {"vendor": "Anthropic", "tokens": {"anthropic": "Anthropic", "claude": "Anthropic (Claude)"},
     "npm_scopes": ("@anthropic-ai",), "npm_names": (), "pypi_orgs": ("anthropic",), "pypi_users": ()},
    {"vendor": "OpenAI", "tokens": {"openai": "OpenAI", "chatgpt": "OpenAI (ChatGPT)"},
     "npm_scopes": ("@openai",), "npm_names": ("openai",), "pypi_orgs": ("openai",), "pypi_users": ()},
    {"vendor": "Google", "tokens": {"google": "Google", "gemini": "Google (Gemini)",
                                    "gsc": "Google (Search Console)", "ga4": "Google (Analytics 4)"},
     "npm_scopes": ("@google", "@google-cloud", "@googleapis", "@google-analytics", "@googlemaps"),
     "npm_names": ("googleapis", "google-auth-library", "google-gax", "googleapis-common"),
     "pypi_orgs": (), "pypi_users": ("gcloudpypi", "google_opensource")},
    {"vendor": "Semrush", "tokens": {"semrush": "Semrush"}, "npm_scopes": (), "npm_names": (),
     "pypi_orgs": (), "pypi_users": ()},
    {"vendor": "Ahrefs", "tokens": {"ahrefs": "Ahrefs"}, "npm_scopes": (), "npm_names": (),
     "pypi_orgs": (), "pypi_users": ()},
    {"vendor": "DataForSEO", "tokens": {"dataforseo": "DataForSEO"}, "npm_scopes": (),
     "npm_names": (), "pypi_orgs": (), "pypi_users": ()},
)


# ---------------------------------------------------------------------------------------------
# Network: every request this script makes goes through fetch_json().
# ---------------------------------------------------------------------------------------------

class FetchError(Exception):
    """A lookup that couldn't be completed."""


class NotFound(FetchError):
    """The server answered 404: it has no such package or record."""


class TooLarge(FetchError):
    """The answer was bigger than this script will read."""


class _AllowedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed):
        urllib.request.HTTPRedirectHandler.__init__(self)
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            parts = urllib.parse.urlsplit(newurl)
            scheme, host = parts.scheme, parts.hostname
        except ValueError:
            scheme, host = "", None
        if scheme != "https" or host not in self.allowed:
            raise FetchError("refused a redirect to %s" % (host or "another site"))
        return urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)


def _read_limited(response, max_bytes):
    gzipped = "gzip" in (response.headers.get("Content-Encoding") or "").lower()
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS) if gzipped else None
    chunks = []
    total = 0
    deadline = time.monotonic() + READ_DEADLINE
    while True:
        block = response.read(65536)
        if not block:
            break
        if inflater is not None:
            block = inflater.decompress(block, max_bytes + 1 - total)
            if inflater.unconsumed_tail:
                raise TooLarge("the answer is over %d MB" % (max_bytes // (1024 * 1024)))
        total += len(block)
        if total > max_bytes:
            raise TooLarge("the answer is over %d MB" % (max_bytes // (1024 * 1024)))
        chunks.append(block)
        if time.monotonic() > deadline:
            raise FetchError("the answer took over %d seconds to arrive" % READ_DEADLINE)
    if inflater is not None:
        tail = inflater.flush()
        total += len(tail)
        if total > max_bytes:
            raise TooLarge("the answer is over %d MB" % (max_bytes // (1024 * 1024)))
        chunks.append(tail)
    return b"".join(chunks)


def _network_problem(host, err):
    text = str(getattr(err, "reason", err) or err.__class__.__name__)
    if isinstance(err, socket.timeout) or "timed out" in text.lower():
        return "no answer from %s within %d seconds" % (host, TIMEOUT)
    if "CERTIFICATE_VERIFY_FAILED" in text:
        return ("couldn't verify %s's certificate (with Python from python.org on a Mac, run "
                "'Install Certificates.command' in the Python folder)" % host)
    if "Name or service not known" in text or "getaddrinfo" in text or "nodename" in text:
        return "couldn't reach %s (no internet connection?)" % host
    return "couldn't reach %s: %s" % (host, clean(text, 120))


def fetch_json(url, body=None, max_bytes=MAX_JSON_BYTES):
    """GET (or POST `body` as JSON to) an allowed public endpoint and return the decoded JSON.

    Raises NotFound for a 404, TooLarge past `max_bytes`, and FetchError for anything else.
    Every network request this script makes goes through this function.
    """
    return http_json(url, body, max_bytes, ALLOWED_HOSTS)


def http_json(url, body, max_bytes, allowed_hosts):
    """The HTTP work behind fetch_json(), limited to `allowed_hosts` (https only)."""
    try:
        parts = urllib.parse.urlsplit(url)
        scheme, host = parts.scheme, parts.hostname or ""
    except ValueError:
        scheme, host = "", ""
    if scheme != "https" or host not in allowed_hosts:
        raise FetchError("refused to contact %s: not on this script's list" % (host or url))
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "Accept-Encoding": "gzip"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method="POST" if data is not None else "GET")
    opener = urllib.request.build_opener(_AllowedRedirects(tuple(allowed_hosts)))
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            raw = _read_limited(response, max_bytes)
    except urllib.error.HTTPError as err:
        if err.code == 404:
            raise NotFound("%s has no record of it" % host)
        raise FetchError("%s answered with an error (HTTP %d)" % (host, err.code))
    except FetchError:
        raise
    except (urllib.error.URLError, socket.timeout, ssl.SSLError, http.client.HTTPException,
            OSError, ValueError, zlib.error) as err:
        raise FetchError(_network_problem(host, err))
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):  # RecursionError: nested too deeply to read
        raise FetchError("%s sent an answer that isn't readable" % host)


# ---------------------------------------------------------------------------------------------
# Text helpers: printing safely, and never printing a secret.
# ---------------------------------------------------------------------------------------------

def clean(text, limit=None):
    """Make outside text safe to print: no control or invisible characters, one line."""
    if text is None:
        return ""
    out = []
    for ch in str(text):
        if ch in "\r\n\t":
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"):
            out.append("<U+%04X>" % ord(ch))
        else:
            out.append(ch)
    s = re.sub(r" {2,}", " ", "".join(out)).strip()
    if limit and len(s) > limit:
        s = s[: max(0, limit - 3)].rstrip() + "..."
    return s


_SECRET_WORDS = r"(?:key|token|secret|passw|pwd|auth|credential|cookie|session|bearer)"


def _redact_userinfo(m):
    return m.group(0) if m.group(2).lower() == "git" else m.group(1) + "<redacted>@"


def _redact_header(m):
    return m.group(1) + m.group(2) + (m.group(3) + " " if m.group(3) else "") + "<redacted>"


def _redact_header_value(m):
    """-H 'Any-Name: value' (curl, wget): keep the header's name, hide everything after the colon."""
    head = m.group("flag") + m.group("sep")
    if m.group("dq_name") is not None:
        return '%s"%s: <redacted>"' % (head, m.group("dq_name"))
    if m.group("sq_name") is not None:
        return "%s'%s: <redacted>'" % (head, m.group("sq_name"))
    return "%s%s:<redacted>" % (head, m.group("bare_name"))


# What separates one simple command from the next, so an option can be traced to its program.
# The text inside quotes is a command of its own too (bash -c "...").
_COMMAND_BREAK = re.compile(r"\|\|?|&&?|;|\n|\$\(|`|\(|\{|\s-(?:exec|execdir|ok|okdir)\s")
_SHELL_WORD = re.compile(r"(?:[^\s\"']+|\"[^\"]*\"|'[^']*')+")
_COMMAND_PREFIXES = frozenset("sudo doas env exec time nohup nice command builtin cross-env then do "
                              "else elif if while until !".split())
# Programs whose -p is their own ordinary option (parents, preserve, patch, print, port...).
_P_IS_ORDINARY = frozenset("mkdir cp mv install ln ls tar rsync scp sftp patch diff git find netstat ss "
                           "lsof ps pgrep pkill nmap ping traceroute read unzip cpio gcc g++ cc clang "
                           "clang++ make pytest ssh-keygen curl wget".split())
# Programs whose -p takes a port number.
_P_IS_A_PORT = frozenset("ssh autossh mosh nc ncat netcat".split())
_P_HARMLESS_VALUE = re.compile(
    r"^(?:@[a-z0-9][a-z0-9._~-]*/[a-z0-9._~-]+(?:@[\w.^~<>=*-]+)?"   # a scoped npm package (npx -p)
    r"|(?:\d{1,3}(?:\.\d{1,3}){3}:)?\d{1,5}(?:-\d{1,5})?:\d{1,5}(?:-\d{1,5})?(?:/(?:tcp|udp|sctp))?"
    r"|(?:python|pypy|cpython)?\d\.\d{1,2}(?:\.\d{1,3})?"             # a Python version (uvx -p)
    r"|[a-z][a-z0-9+.-]*://\S*)$", re.I)                              # a web address


def _program_of(text, position):
    """The program that an option at `position` is given to: the first word of its command."""
    starts = [0]  # where the command starts, one entry for each level of quotes
    quote = None
    i = 0
    while i < position:
        ch = text[i]
        if ch == "\\" and quote != "'":
            i += 2  # an escaped character, quote or not
            continue
        if ch == quote:
            quote = None
            starts.pop()
        elif quote is None and ch in "\"'":
            quote = ch
            starts.append(i + 1)
        else:
            m = _COMMAND_BREAK.match(text, i)
            if m and m.end() <= position:
                starts[-1] = m.end()
                i = m.end()
                continue
        i += 1
    words = _SHELL_WORD.findall(text, starts[-1], position)
    for index, word in enumerate(words):
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word):
            continue  # FOO=bar before the command
        name = re.split(r"[\\/]", word.strip("\"'"))[-1].lower()
        if name.endswith(".exe"):
            name = name[:-4]
        if name in _COMMAND_PREFIXES:
            continue
        if re.match(r"^(?:python[\d.]*|py|pypy3?)$", name) and words[index + 1: index + 2] == ["-m"]:
            return words[index + 2].lower() if len(words) > index + 2 else ""
        return name
    return ""


def _redact_p_value(m):
    """-p VALUE and -pVALUE: a password for mysql, sshpass, docker login and many others."""
    value = m.group("value")
    bare = value.strip("\"'")
    program = _program_of(m.string, m.start())
    if (program in _P_IS_ORDINARY or _P_HARMLESS_VALUE.match(bare)
            or (program in _P_IS_A_PORT and re.match(r"^\d{1,5}$", bare))):
        return m.group(0)
    return m.group(0)[: m.start("value") - m.start()] + "<redacted>"


_REDACTIONS = (
    # "apiKey": "value" inside JSON-looking text
    (re.compile(r'(?i)("[^"\s]*' + _SECRET_WORDS + r'[^"\s]*"\s*:\s*)"(?:[^"\\]|\\.)*"'),
     r'\1"<redacted>"'),
    # user:password@ (or a token used as the user name) in a URL
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s@'\"<>]+)@"), _redact_userinfo),
    # ?api_key=... and similar in a URL
    (re.compile(r"(?i)([?&#;][a-z0-9_.-]*(?:key|token|secret|passw|pwd|auth|signature|sig|"
                r"session|code|credential)[a-z0-9_.-]*=)[^&#\s'\"<>]+"), r"\1<redacted>"),
    # -H 'X-Token: ...', --header="Any-Name: ..." (curl -sH too): every header's value
    (re.compile(r"(?<![\w-])(?P<flag>-[A-Za-z]*H|--header)(?P<sep>\s*=\s*|\s*)"
                r"(?:\"(?P<dq_name>[^\"\s:]+)\s*:(?:[^\"\\]|\\.)*\""
                r"|'(?P<sq_name>[^'\s:]+)\s*:[^']*'"
                r"|(?P<bare_name>[^\s\"':]+):(?!//)\S*)"), _redact_header_value),  # not wget -H https://
    # Authorization: Bearer ..., X-API-Key: ...
    (re.compile(r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|"
                r"x-access-token|cookie)(\s*[:=]\s*)(?:(bearer|basic|token|bot)\s+)?"
                r"(\"[^\"]*\"|'[^']*'|[^\s\"',;]+)"), _redact_header),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <redacted>"),
    # --api-key=..., --token value, --password "..."
    (re.compile(r"(?i)(?<![\w-])(--?(?:[a-z0-9][a-z0-9_.-]*?)?" + _SECRET_WORDS +
                r"[a-z0-9_.-]*)=(\"[^\"]*\"|'[^']*'|\S+)"), r"\1=<redacted>"),
    (re.compile(r"(?i)(?<![\w-])(--?(?:[a-z0-9][a-z0-9_.-]*?)?" + _SECRET_WORDS +
                r"[a-z0-9_.-]*)(\s+)(\"[^\"]*\"|'[^']*'|(?!-)[^\s\"']+)"), r"\1\2<redacted>"),
    (re.compile(r"(?<![\w-])(-u|--user)(\s+|=)(\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1\2<redacted>"),
    # -uuser:password (curl takes it joined too)
    (re.compile(r"(?<![\w-])-u(\"[^\"\s]*:[^\"]*\"|'[^'\s]*:[^']*'|[^\s\"'=-][^\s\"':]*:\S*)"),
     "-u<redacted>"),
    # --pass, -pass (openssl), --db-pass, --passphrase (gpg), -pw (PuTTY)
    (re.compile(r"(?i)(?<![\w-])(--?(?:[a-z0-9]+[_.-])*(?:pass(?:phrase|code|word|wd|in|out)?|pw))="
                r"(\"[^\"]*\"|'[^']*'|\S+)"), r"\1=<redacted>"),
    (re.compile(r"(?i)(?<![\w-])(--?(?:[a-z0-9]+[_.-])*(?:pass(?:phrase|code|word|wd|in|out)?|pw))(\s+)"
                r"(\"[^\"]*\"|'[^']*'|(?!-)[^\s\"']+)"), r"\1\2<redacted>"),
    # -p VALUE and -pVALUE (mysql, sshpass, docker login...), unless -p means something else for
    # the program it's given to (mkdir -p, ssh -p 2222, find -print, npx -p @scope/package)
    (re.compile(r"(?<![\w-])-p(?:\s+|=)(?P<value>\"[^\"]*\"|'[^']*'|(?!-)[^\s\"']+)"), _redact_p_value),
    (re.compile(r"(?<![\w-])-p(?!ass|wd?\b)(?P<value>\"[^\"]*\"|'[^']*'|[^\s\"'=-][^\s\"']*)"),
     _redact_p_value),
    # API_KEY=..., export TOKEN=..., $env:SECRET = "..." (but not a pin such as keyring==24.0)
    (re.compile(r"(?i)(?<![\w$-])((?:export\s+|set\s+|\$env:)?[a-z_][a-z0-9_]*?" + _SECRET_WORDS +
                r"[a-z0-9_]*)(\s*=(?!=)\s*)(\"[^\"]*\"|'[^']*'|[^\s\"';&|]+)"), r"\1\2<redacted>"),
    # SSHPASS=..., DB_PASS=...
    (re.compile(r"(?i)(?<![\w$-])((?:export\s+|set\s+|\$env:)?(?:[a-z_][a-z0-9_]*)?pass)(\s*=(?!=)\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s\"';&|]+)"), r"\1\2<redacted>"),
    # well-known key formats
    (re.compile(r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{8,}|sk_(?:live|test)_[A-Za-z0-9]{8,}|"
                r"rk_(?:live|test)_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{16,}|"
                r"github_pat_[A-Za-z0-9_]{16,}|xox[abeprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{16,}|"
                r"ya29\.[0-9A-Za-z_.-]{8,}|1//0[0-9A-Za-z_-]{16,}|A[KS]IA[0-9A-Z]{16}|"
                r"glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
                r"hf_[A-Za-z0-9]{20,}|GOCSPX-[A-Za-z0-9_-]{16,}|"
                r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){1,2}|pplx-[A-Za-z0-9]{16,}|"
                r"gsk_[A-Za-z0-9]{16,}|xai-[A-Za-z0-9]{16,}|tvly-[A-Za-z0-9_-]{16,}|"
                r"fc-[a-f0-9]{16,}|r8_[A-Za-z0-9]{16,}|lin_api_[A-Za-z0-9]{16,}|"
                r"secret_[A-Za-z0-9]{16,}|ntn_[A-Za-z0-9]{16,}|shp(?:at|ss|ca|pa)_[A-Za-z0-9]{16,}|"
                r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|whsec_[A-Za-z0-9]{16,}|"
                r"dop_v1_[a-f0-9]{16,}|sbp_[a-f0-9]{16,}|ATATT[A-Za-z0-9_=-]{16,})"), "<redacted>"),
    # UUIDs (some services use them as keys)
    (re.compile(r"(?i)(?<![0-9a-z])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                r"(?![0-9a-z])"), "<redacted>"),
    # long hex runs
    (re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{24,}(?![A-Za-z0-9])"), "<redacted>"),
)
_LONG_RUN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
_WORDY = re.compile(r"^(?:[a-z0-9._@-]*|[A-Z0-9._-]*|[A-Z]?[a-z0-9._-]+(?:[A-Z][a-z0-9._-]+)*)$")


def _char_class(c):
    return 0 if c.islower() else 1 if c.isupper() else 2 if c.isdigit() else 3


def _looks_random(token):
    """True for a long run of letters and digits that reads like a key rather than words."""
    t = token.rstrip("=")
    if len(t) < 24:
        return False
    if "/" in t and all(_WORDY.match(seg) for seg in t.split("/")):
        return False  # a path made of ordinary words
    changes = sum(1 for a, b in zip(t, t[1:]) if _char_class(a) != _char_class(b))
    if changes >= 0.3 * len(t):
        return True
    digits = sum(c.isdigit() for c in t)
    letters = sum(c.isalpha() for c in t)
    return digits >= 0.2 * len(t) and letters >= 0.2 * len(t)


# A key between the slashes of an address or path (https://api.example.org/bot1:KEY/send) is
# checked on its own, so ordinary words around it can't make the whole run look like words.
_KEY_PART = re.compile(r"(?<![A-Za-z0-9+=_-])[A-Za-z0-9+_-]{24,}={0,2}(?![A-Za-z0-9+=_-])")


def _key_like(part):
    t = part.rstrip("=")
    changes = sum(1 for a, b in zip(t, t[1:]) if _char_class(a) != _char_class(b))
    if changes >= 0.3 * len(t):
        return True
    digits = sum(c.isdigit() for c in t)
    letters = sum(c.isalpha() for c in t)
    return digits >= 0.2 * len(t) and letters >= 0.2 * len(t)


# Some patterns above slow down sharply on long text written to defeat them (100,000 characters
# took minutes), and nothing is shown longer than a few hundred characters: only the start of a
# long text is redacted and returned.
REDACT_LIMIT = 2000


def redact(text):
    """Hide anything in `text` that looks like a credential. A text over REDACT_LIMIT characters is
    cut short first, at a space where there is one (so a key isn't cut in two), and ends in "..."."""
    if not text:
        return text or ""
    s = str(text)
    if len(s) > REDACT_LIMIT:
        cut = s.rfind(" ", REDACT_LIMIT // 2, REDACT_LIMIT)
        s = s[:cut if cut > 0 else REDACT_LIMIT] + "..."
    for pattern, replacement in _REDACTIONS:
        s = pattern.sub(replacement, s)
    s = _LONG_RUN.sub(lambda m: "<redacted>" if _looks_random(m.group(0)) else m.group(0), s)
    return _KEY_PART.sub(lambda m: "<redacted>" if _key_like(m.group(0)) else m.group(0), s)


# ---------------------------------------------------------------------------------------------
# Times and versions
# ---------------------------------------------------------------------------------------------

def utcnow():
    return datetime.now(timezone.utc)


_ISO_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)(?:[Tt ](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?)?"
                     r"\s*(Z|z|[+-]\d\d:?\d\d)?$")


def parse_time(text):
    m = _ISO_RE.match(str(text or "").strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    try:
        value = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0), micro)
    except ValueError:
        return None
    offset = timedelta(0)
    if tz and tz not in ("Z", "z"):
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        offset = sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return (value - offset).replace(tzinfo=timezone.utc)


def describe_age(delta):
    seconds = max(0, delta.total_seconds())
    hours = seconds / 3600.0
    if hours < 1:
        return "under an hour"
    if hours < 48:
        n = int(hours)
        return "%d hour%s" % (n, "" if n == 1 else "s")
    days = int(hours // 24)
    if days < 60:
        return "%d days" % days
    if days < 730:
        return "%d months" % (days // 30)
    return "%d years" % (days // 365)


def format_day(when):
    return when.strftime("%Y-%m-%d") if when else "unknown date"


_PRE_TAGS = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3,
             "preview": 3}


def _ident(part):
    return (0, int(part), "") if part.isdigit() else (1, 0, part)


def version_key(version, npm=False):
    """A sort key that orders npm (semver) and PyPI (PEP 440) versions sensibly."""
    s = str(version or "").strip().lower()
    if s.startswith("v") and s[1:2].isdigit():
        s = s[1:]
    epoch = 0
    m = re.match(r"^(\d+)!(.*)$", s)
    if m:
        epoch, s = int(m.group(1)), m.group(2)
    s = s.split("+", 1)[0]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", s)
    if not m:
        return (epoch, (), -1, (_ident(s),))
    release = [int(x) for x in m.group(1).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    rest = m.group(2)
    if not rest:
        return (epoch, tuple(release), 4, ())
    if npm or rest.startswith("-") and not re.match(r"^-\d+$", rest):
        ids = tuple(_ident(p) for p in re.split(r"[.-]", rest.lstrip("-.")) if p)
        return (epoch, tuple(release), 1, ids)
    tail = rest.lstrip("._-")
    pm = re.match(r"^(dev|alpha|beta|preview|pre|rc|a|b|c)[._-]?(\d*)", tail)
    if pm:
        return (epoch, tuple(release), _PRE_TAGS[pm.group(1)], (_ident(pm.group(2) or "0"),))
    pm = re.match(r"^(?:post|rev|r)[._-]?(\d*)", tail) or re.match(r"^(\d+)$", tail)
    if pm:
        return (epoch, tuple(release), 5, (_ident(pm.group(1) or "0"),))
    return (epoch, tuple(release), 1, tuple(_ident(p) for p in re.split(r"[._-]", tail) if p))


def is_prerelease(version, npm=False):
    return version_key(version, npm)[2] < 4


_SEMVER_RE = re.compile(r"^[v=]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_PARTIAL_RE = re.compile(r"^[v=]?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
                         r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def is_exact_npm_version(text):
    return bool(_SEMVER_RE.match(str(text or "").strip()))


def _semver(text):
    m = _SEMVER_RE.match(str(text or "").strip())
    if not m:
        return None
    pre = tuple(_ident(p) for p in m.group(4).split(".")) if m.group(4) else None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)


def _semver_cmp(a, b):
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    if a[3] == b[3]:
        return 0
    if a[3] is None:
        return 1
    if b[3] is None:
        return -1
    return -1 if a[3] < b[3] else 1


def _npm_comparators(part):
    """Turn one npm range alternative into [(op, semver)], or None if it can't be read."""
    part = part.strip()
    if part in ("", "*", "x", "X"):
        return []
    hyphen = re.match(r"^(\S+)\s+-\s+(\S+)$", part)
    if hyphen:
        part = ">=%s <=%s" % hyphen.groups()
    out = []
    for op, ver in re.findall(r"(<=|>=|<|>|=|\^|~>|~)?\s*([^\s<>=^~]+)", part):
        m = _PARTIAL_RE.match(ver)
        if not m:
            return None
        nums = [None if (g is None or g in "xX*") else int(g) for g in m.groups()[:3]]
        pre = tuple(_ident(p) for p in m.group(4).split(".")) if m.group(4) else None
        major, minor, patch = nums
        if major is None:
            out.append((">=", (0, 0, 0, None)))
            continue
        low = (major, minor or 0, patch or 0, pre)
        if minor is None:
            upper = (major + 1, 0, 0, ())
        elif patch is None:
            upper = (major, minor + 1, 0, ())
        else:
            upper = None
        if op == "^":
            if major > 0 or minor is None:
                hi = (major + 1, 0, 0, ())
            elif minor > 0 or patch is None:
                hi = (0, minor + 1, 0, ())
            else:
                hi = (0, 0, patch + 1, ())
            out += [(">=", low), ("<", hi)]
        elif op in ("~", "~>"):
            hi = (major + 1, 0, 0, ()) if minor is None else (major, minor + 1, 0, ())
            out += [(">=", low), ("<", hi)]
        elif op in ("", "="):
            out += [("=", low)] if upper is None else [(">=", low), ("<", upper)]
        elif op == ">":
            out.append((">", low) if upper is None else (">=", upper))
        elif op == ">=":
            out.append((">=", low))
        elif op == "<":
            out.append(("<", (major, minor or 0, patch or 0, pre if upper is None else ())))
        elif op == "<=":
            out.append(("<=", low) if upper is None else ("<", upper))
    return out


def npm_range_matches(version, rng):
    """True or False, or None if the range can't be read."""
    v = _semver(version)
    if v is None:
        return False
    any_alternative_readable = False
    for alternative in str(rng).split("||"):
        comps = _npm_comparators(alternative)
        if comps is None:
            continue
        any_alternative_readable = True
        ok = True
        for op, target in comps:
            c = _semver_cmp(v, target)
            if not {"=": c == 0, ">": c > 0, ">=": c >= 0, "<": c < 0, "<=": c <= 0}[op]:
                ok = False
                break
        if ok and v[3] is not None:
            ok = any(t[:3] == v[:3] and t[3] not in (None, ()) for _, t in comps)
        if ok:
            return True
    return False if any_alternative_readable else None


def pypi_specifier_matches(version, spec_text):
    """True or False, or None if the specifier can't be read (PEP 440, simplified)."""
    clauses = [c.strip() for c in str(spec_text).split(",") if c.strip()]
    if not clauses:
        return True
    vk = version_key(version)
    mentions_pre = False
    for clause in clauses:
        m = re.match(r"^(~=|===|==|!=|<=|>=|<|>)\s*([0-9A-Za-z.!+*_-]+)$", clause)
        if not m:
            return None
        op, target = m.groups()
        if is_prerelease(target.rstrip(".*")):
            mentions_pre = True
        if op in ("==", "!=") and target.endswith(".*"):
            want = [int(x) for x in re.findall(r"\d+", target[:-2].split("+")[0])]
            have = list(vk[1]) + [0] * 10
            same = have[: len(want)] == want
            if (op == "==") != same:
                return False
            continue
        tk = version_key(target)
        if op == "~=":
            parts = re.match(r"^(\d+(?:\.\d+)*)", target)
            if not parts or "." not in parts.group(1):
                return None
            prefix = [int(x) for x in parts.group(1).split(".")[:-1]]
            have = list(vk[1]) + [0] * 10
            if vk < tk or have[: len(prefix)] != prefix:
                return False
            continue
        if op == "===" and str(version) != target:
            return False
        if op == "==" and vk != tk:
            return False
        if op == "!=" and vk == tk:
            return False
        if op == ">=" and vk < tk:
            return False
        if op == "<=" and vk > tk:
            return False
        if op == ">" and vk <= tk:
            return False
        if op == "<" and vk >= tk:
            return False
    if vk[2] < 4 and not mentions_pre:
        return False
    return True


# ---------------------------------------------------------------------------------------------
# Package specs
# ---------------------------------------------------------------------------------------------

class SpecError(ValueError):
    pass


class PackageSpec(object):
    def __init__(self, ecosystem, name, version=None, requested=None, raw=None, assumed=False):
        self.ecosystem = ecosystem  # OSV's name for it: npm, PyPI, Go, ...
        self.name = name
        self.version = version      # one exact version, or None
        self.requested = requested  # what was asked for: exact version, tag or range
        self.raw = raw
        self.assumed = assumed      # the ecosystem was guessed from the spec's shape

    @property
    def label(self):
        prefix = PREFIX_FOR.get(self.ecosystem, self.ecosystem.lower())
        if not self.requested:
            return "%s:%s" % (prefix, self.name)
        if self.ecosystem == "PyPI":
            joiner = "" if re.match(r"^[<>=!~]", self.requested) else "=="
            return "%s:%s%s%s" % (prefix, self.name, joiner, self.requested)
        return "%s:%s@%s" % (prefix, self.name, self.requested)

    def as_dict(self):
        return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version,
                "requested": self.requested, "label": self.label}


def normalize_name(ecosystem, name):
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in ("npm", "Go"):
        return name.lower() if ecosystem == "npm" else name
    return name.lower()


_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9._~][a-z0-9._~-]*$", re.I)
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")


def parse_spec(text, default_ecosystem=None):
    """Read 'npm:express@4.21.2', 'pypi:requests==2.32.3', 'go:module@v1.2.3' and the like."""
    raw = str(text or "").strip()
    if not raw:
        raise SpecError("empty package name")
    ecosystem = None
    assumed = False
    rest = raw
    m = re.match(r"^([A-Za-z][A-Za-z.]*):(?!//)(.+)$", raw)
    if m and m.group(1).lower() in ECOSYSTEM_ALIASES:
        ecosystem = ECOSYSTEM_ALIASES[m.group(1).lower()]
        rest = m.group(2).strip()
    elif default_ecosystem:
        ecosystem = ECOSYSTEM_ALIASES.get(default_ecosystem.lower())
        if ecosystem is None:
            raise SpecError("unknown ecosystem %r" % default_ecosystem)
    elif re.search(r"(===?|~=|>=|<=|!=)", raw):
        ecosystem, assumed = "PyPI", True
    elif raw.startswith("@") or "@" in raw:
        ecosystem, assumed = "npm", True
    else:
        raise SpecError("say which registry %r is from, e.g. npm:%s or pypi:%s (or use --ecosystem)"
                        % (raw, raw, raw))

    if ecosystem == "npm":
        at = rest.find("@", 1)
        name, requested = (rest, None) if at < 0 else (rest[:at], rest[at + 1:].strip() or None)
        name = name.strip()
        if not _NPM_NAME_RE.match(name):
            raise SpecError("%r isn't a valid npm package name" % name)
        version = requested.lstrip("v=") if requested and is_exact_npm_version(requested) else None
        return PackageSpec("npm", name, version, requested, raw, assumed)

    if ecosystem == "PyPI":
        body = rest.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", body)
        if not m or not _PYPI_NAME_RE.match(m.group(1)):
            raise SpecError("%r isn't a valid PyPI package name" % body)
        name, constraint = m.group(1), m.group(3).strip()
        version = None
        requested = constraint or None
        exact = re.match(r"^(?:===?|@)\s*([0-9A-Za-z.!+_-]+)$", constraint)
        if exact and "*" not in constraint and "://" not in constraint:
            version = exact.group(1)
            requested = version
        elif constraint.startswith("@"):
            raise SpecError("%r points at a URL, not a PyPI version" % raw)
        return PackageSpec("PyPI", name, version, requested, raw, assumed)

    # Other ecosystems: name@version; Maven also accepts group:artifact:version.
    name, requested = rest, None
    at = rest.rfind("@")
    if at > 0:
        name, requested = rest[:at], rest[at + 1:].strip() or None
    elif ecosystem == "Maven" and rest.count(":") == 2:
        group, artifact, requested = rest.split(":")
        name = group + ":" + artifact
    name = name.strip()
    if not name or re.search(r"\s", name):
        raise SpecError("%r isn't a valid package name" % rest)
    version = requested if requested and re.match(r"^v?\d", requested) else None
    return PackageSpec(ecosystem, name, version, requested, raw, assumed)


# ---------------------------------------------------------------------------------------------
# Look-alike names and borrowed vendor names (no network needed)
# ---------------------------------------------------------------------------------------------

def _squash(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _hyphenate(name):
    return re.sub(r"[-_.@/]+", "-", name.lower()).strip("-")


def _split_scope(name):
    if name.startswith("@") and "/" in name:
        scope, base = name.split("/", 1)
        return scope, base
    return None, name


def osa_distance(a, b, limit):
    """Edit distance counting a swap of two neighbouring letters as one edit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous2 = None
    previous = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                current[j] = min(current[j], previous2[j - 2] + 1)
        previous2, previous = previous, current
    return previous[len(b)]


def popular_names(ecosystem):
    return [normalize_name(ecosystem, n) for n in POPULAR_NAMES.get(ecosystem, "").split()]


def _compare_names(cand, popular):
    """How `cand` imitates `popular`: (rank, description), or None."""
    cscope, cbase = _split_scope(cand)
    pscope, pbase = _split_scope(popular)
    if cscope and cscope == pscope:
        return None  # same owner's scope
    csq, psq = _squash(cand), _squash(popular)
    if len(psq) >= 3 and csq == psq:
        return (0, "the same name with different punctuation")
    if len(psq) >= 5 and (csq in (psq + "s", psq + "es") or psq in (csq + "s", csq + "es")):
        return (1, "a plural or singular form of it")
    ch, ph = _hyphenate(cand), _hyphenate(popular)
    if len(psq) >= 5:
        for prefix in LOOKALIKE_PREFIXES:
            if ch == prefix + ph or csq == _squash(prefix) + psq:
                return (2, 'the name with "%s" added in front' % prefix)
        for suffix in LOOKALIKE_SUFFIXES:
            if ch == ph + suffix or csq == psq + _squash(suffix):
                return (2, 'the name with "%s" added' % suffix)
    if len(csq) >= 4:
        for prefix in LOOKALIKE_PREFIXES:
            if ph == prefix + ch or psq == _squash(prefix) + csq:
                return (2, 'the name without its "%s"' % prefix)
        for suffix in LOOKALIKE_SUFFIXES:
            if ph == ch + suffix or psq == csq + _squash(suffix):
                return (2, 'the name without its "%s"' % suffix)
    if cscope is None and pscope and cbase == pbase and ("-" in pbase or len(pbase) >= 8):
        return (2, "the name without its %s/ scope" % pscope)
    if len(psq) >= 5:
        limit = 1 if len(psq) <= 7 else 2
        distance = osa_distance(csq, psq, limit)
        if 1 <= distance <= limit:
            if distance == 1 and len(csq) == len(psq) and sorted(csq) == sorted(psq):
                words = "two letters swapped"
            else:
                words = "one letter different" if distance == 1 else "two letters different"
            return (3, words)
    return None


def find_lookalike(ecosystem, name):
    """If `name` looks like a copy of a popular package name, say which and how."""
    if ecosystem not in POPULAR_NAMES:
        return None
    cand = normalize_name(ecosystem, name)
    popular = popular_names(ecosystem)
    if cand in popular:
        return None
    best = None
    for p in popular:
        how = _compare_names(cand, p)
        if how and (best is None or how[0] < best[0]):
            best = (how[0], p, how[1])
    if best is None:
        return None
    return {"popular": best[1], "how": best[2]}


def vendor_named(ecosystem, name):
    """If `name` borrows a vendor's name, say whose, and whether the name alone proves it's theirs."""
    if ecosystem not in ("npm", "PyPI"):
        return None
    cand = normalize_name(ecosystem, name)
    if cand in popular_names(ecosystem):
        return None
    scope, base = _split_scope(cand)
    pieces = [base] + ([scope.lstrip("@")] if scope else [])
    for vendor in VENDORS:
        for token, label in vendor["tokens"].items():
            if not any(p == token or re.match(re.escape(token) + r"[-_.]", p) for p in pieces):
                continue
            verified = None  # None: can't tell from the name alone
            if ecosystem == "npm":
                if scope and scope in vendor["npm_scopes"]:
                    verified = True
                elif not scope and cand in vendor["npm_names"]:
                    verified = True
                else:
                    verified = False
            return {"vendor": vendor["vendor"], "label": label, "token": token, "verified": verified,
                    "npm_scopes": list(vendor["npm_scopes"]), "pypi_orgs": list(vendor["pypi_orgs"]),
                    "pypi_users": list(vendor["pypi_users"])}
    return None


def vendor_owns_pypi(claim, ownership):
    """True if PyPI's ownership record shows the vendor's organisation or accounts; None if unknown."""
    if not isinstance(ownership, dict):
        return None
    if not claim["pypi_orgs"] and not claim["pypi_users"]:
        return None
    org = (ownership.get("organization") or "").lower()
    users = [str((r or {}).get("user") or "").lower() for r in ownership.get("roles") or []
             if isinstance(r, dict)]
    if org and org in claim["pypi_orgs"]:
        return True
    return any(u in claim["pypi_users"] for u in users)


# ---------------------------------------------------------------------------------------------
# OSV: malicious packages and vulnerabilities
# ---------------------------------------------------------------------------------------------

_MALICIOUS_SUMMARY = re.compile(
    r"(?i)^\s*(?:embedded\s+)?(?:malicious|malware)(?:\s+(?:package|code|version|versions|release|"
    r"dependency|software|library|module))?\s+(?:in|within|inside|found\s+in|added\s+to)\b"
    r"|^\s*malware\b|\bcontain(?:s|ed|ing)?\s+(?:a\s+)?(?:malicious\s+code|malware|backdoor)\b")


def is_malicious(vuln):
    ids = [vuln.get("id") or ""] + list(vuln.get("aliases") or [])
    if any(str(i).upper().startswith("MAL-") for i in ids):
        return True
    extra = vuln.get("database_specific")
    if isinstance(extra, dict) and "malicious-packages-origins" in extra:
        return True
    return bool(_MALICIOUS_SUMMARY.search(vuln.get("summary") or ""))


def _cvss3_score(vector):
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
        changed = m.get("S") == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        cia = [{"H": 0.56, "L": 0.22, "N": 0.0}[m[k]] for k in ("C", "I", "A")]
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    base = min(1.08 * (impact + exploitability), 10) if changed else min(impact + exploitability, 10)
    whole = int(round(base * 100000))
    return whole / 100000.0 if whole % 10000 == 0 else (math.floor(whole / 10000) + 1) / 10.0


def _cvss2_score(vector):
    try:
        m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
        av = {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
        ac = {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
        au = {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
        cia = [{"N": 0.0, "P": 0.275, "C": 0.660}[m[k]] for k in ("C", "I", "A")]
    except (KeyError, ValueError):
        return None
    impact = 10.41 * (1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2]))
    exploitability = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return round(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f, 1)


def _cvss4_estimate(vector):
    """CVSS 4.0's exact formula needs large tables; estimate it with the 3.1 formula instead."""
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
        scope = "C" if "H" in (m.get("SC"), m.get("SI"), m.get("SA")) else "U"
        ac = "H" if m.get("AC") == "H" or m.get("AT") == "P" else "L"
        ui = "N" if m.get("UI", "N") == "N" else "R"
        v3 = "CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s" % (
            m["AV"], ac, m["PR"], ui, scope, m["VC"], m["VI"], m["VA"])
    except KeyError:
        return None
    return _cvss3_score(v3)


def _rating(score):
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, None: -1}


def _normal_severity(text):
    t = str(text or "").strip().upper()
    return {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}.get(t, t) if t in (
        "CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW", "IMPORTANT") else None


def vuln_severity(vuln):
    """(rating, where it came from) for one OSV record."""
    extra = vuln.get("database_specific")
    if isinstance(extra, dict) and _normal_severity(extra.get("severity")):
        return _normal_severity(extra.get("severity")), "advisory"
    best = (None, None)
    for item in vuln.get("severity") or []:
        kind, score = str(item.get("type") or ""), str(item.get("score") or "")
        value, source = None, None
        if kind == "CVSS_V3":
            value, source = _cvss3_score(score), "CVSS 3"
        elif kind == "CVSS_V2":
            value, source = _cvss2_score(score), "CVSS 2"
            if value is not None and value >= 7.0:
                value = min(value, 8.9)  # CVSS 2 has no "critical"
        elif kind == "CVSS_V4":
            value, source = _cvss4_estimate(score), "CVSS 4, estimated"
        rating = _rating(value)
        if SEVERITY_ORDER[rating] > SEVERITY_ORDER[best[0]]:
            best = (rating, source)
    if best[0]:
        return best
    for affected in vuln.get("affected") or []:
        for key in ("ecosystem_specific", "database_specific"):
            sev = _normal_severity((affected.get(key) or {}).get("severity")
                                   if isinstance(affected.get(key), dict) else None)
            if sev:
                return sev, "advisory"
    return None, None


def _same_package(pkg, ecosystem, name):
    if not isinstance(pkg, dict):
        return False
    eco = str(pkg.get("ecosystem") or "").split(":")[0]
    if eco.lower() != ecosystem.lower():
        return False
    return normalize_name(ecosystem, str(pkg.get("name") or "")) == normalize_name(ecosystem, name)


def first_fixed(vuln, ecosystem, name, version):
    """The lowest version that fixes `vuln` for `version` (None if none is known)."""
    npm = ecosystem == "npm"
    fixes = []
    for affected in vuln.get("affected") or []:
        if not _same_package(affected.get("package"), ecosystem, name):
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") == "GIT":
                continue
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    fixes.append(str(event["fixed"]))
    if not fixes:
        return None
    if version:
        later = [f for f in fixes if version_key(f, npm) > version_key(version, npm)]
        return min(later, key=lambda f: version_key(f, npm)) if later else None
    return max(fixes, key=lambda f: version_key(f, npm))


def _id_preference(identifier):
    for rank, prefix in enumerate(("MAL-", "GHSA-", "CVE-", "PYSEC-", "GO-", "RUSTSEC-")):
        if identifier.upper().startswith(prefix):
            return rank
    return 9


def summarize_vulns(vulns, ecosystem, name, version):
    """Merge records about the same issue (GHSA + PYSEC + CVE), and describe each issue."""
    groups = []
    index = {}
    for v in vulns:
        keys = {str(v.get("id") or "")} | {str(a) for a in v.get("aliases") or []}
        hit = sorted({index[k] for k in keys if k in index})
        if hit:
            target = hit[0]
            for other in hit[1:]:
                groups[target].extend(groups[other])
                for item in groups[other]:
                    for k in {str(item.get("id") or "")} | {str(a) for a in item.get("aliases") or []}:
                        index[k] = target
                groups[other] = []
            groups[target].append(v)
        else:
            target = len(groups)
            groups.append([v])
        for k in keys:
            index[k] = target
    out = []
    for group in groups:
        if not group:
            continue
        group.sort(key=lambda g: _id_preference(str(g.get("id") or "")))
        main = group[0]
        ids = []
        for g in group:
            for i in [g.get("id")] + list(g.get("aliases") or []):
                if i and i not in ids:
                    ids.append(str(i))
        severity, source = None, None
        for g in group:
            s, src = vuln_severity(g)
            if SEVERITY_ORDER[s] > SEVERITY_ORDER[severity]:
                severity, source = s, src
        fixed = None
        for g in group:
            fixed = first_fixed(g, ecosystem, name, version)
            if fixed:
                break
        summary = ""
        for g in group:
            summary = (g.get("summary") or "").strip() or (g.get("details") or "").strip()
            if summary:
                break
        out.append({
            "id": str(main.get("id")), "ids": ids, "summary": clean(summary.split("\n")[0], 160),
            "severity": severity, "severity_source": source, "fixed": fixed,
            "malicious": any(is_malicious(g) for g in group),
            "affects_all_versions": all(_affects_everything(g, ecosystem, name) for g in group),
        })
    out.sort(key=lambda x: (not x["malicious"], -SEVERITY_ORDER[x["severity"]], x["id"]))
    return out


def _affects_everything(vuln, ecosystem, name):
    for affected in vuln.get("affected") or []:
        if not _same_package(affected.get("package"), ecosystem, name):
            continue
        if affected.get("versions"):
            return False
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed") or event.get("last_affected") or (
                        "introduced" in event and str(event["introduced"]) != "0"):
                    return False
    return True


def osv_query(ecosystem, name, version=None):
    """All OSV records for one package (and version, if given)."""
    body = {"package": {"name": normalize_name(ecosystem, name) if ecosystem == "PyPI" else name,
                        "ecosystem": ecosystem}}
    if version:
        body["version"] = version
    vulns = []
    for _ in range(20):
        answer = fetch_json(OSV_QUERY_URL, body)
        vulns.extend(answer.get("vulns") or [])
        token = answer.get("next_page_token")
        if not token:
            return vulns
        body["page_token"] = token
    return vulns


def osv_querybatch(queries, fetch=None):
    """For each (ecosystem, name, version) query, the list of matching OSV ids."""
    fetch = fetch or fetch_json
    results = [[] for _ in queries]
    for start in range(0, len(queries), OSV_BATCH_LIMIT):
        chunk = list(enumerate(queries[start:start + OSV_BATCH_LIMIT], start))
        tokens = {}
        for _ in range(20):
            body = {"queries": []}
            for i, (eco, name, version) in chunk:
                q = {"package": {"name": name, "ecosystem": eco}}
                if version:
                    q["version"] = version
                if i in tokens:
                    q["page_token"] = tokens[i]
                body["queries"].append(q)
            answer = fetch(OSV_BATCH_URL, body)
            got = answer.get("results") if isinstance(answer, dict) else None
            if not isinstance(got, list) or len(got) != len(chunk):
                raise FetchError("api.osv.dev sent an incomplete answer")
            follow = []
            for (i, query), result in zip(chunk, got):
                result = result or {}
                results[i].extend(str(v.get("id")) for v in result.get("vulns") or [] if v.get("id"))
                if result.get("next_page_token"):
                    tokens[i] = result["next_page_token"]
                    follow.append((i, query))
            if not follow:
                break
            chunk = follow
    return results


def osv_get_vulns(ids, fetch=None):
    """Full OSV records for the given ids: ({id: record}, {id: error text})."""
    fetch = fetch or fetch_json
    records, errors = {}, {}

    def one(vuln_id):
        return vuln_id, fetch(OSV_VULN_URL + urllib.parse.quote(vuln_id, safe=""))

    unique = sorted(set(ids))
    if not unique:
        return records, errors
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(unique))) as pool:
        futures = {pool.submit(one, i): i for i in unique}
        for future in concurrent.futures.as_completed(futures):
            vuln_id = futures[future]
            try:
                records[vuln_id] = future.result()[1]
            except FetchError as err:
                errors[vuln_id] = str(err)
    return records, errors


# ---------------------------------------------------------------------------------------------
# Registries
# ---------------------------------------------------------------------------------------------

def _repository_url(value):
    if isinstance(value, dict):
        value = value.get("url")
    return str(value).strip() if value else None


def _version_list(entries, published, npm):
    """[(version, published, usable)] sorted by version."""
    out = []
    for version, usable in entries:
        out.append((version, published.get(version), usable))
    out.sort(key=lambda item: version_key(item[0], npm))
    return out


def settled_versions(candidates, flagged, now, npm):
    """[(version, published)] below `flagged`, at least 72 hours old and usable, newest first."""
    flagged_key = version_key(flagged, npm)
    allow_pre = is_prerelease(flagged, npm)
    out = []
    for version, when, usable in candidates:
        if not usable or when is None or version_key(version, npm) >= flagged_key:
            continue
        if is_prerelease(version, npm) and not allow_pre:
            continue
        if now - when < timedelta(hours=FRESH_VERSION_HOURS):
            continue
        out.append((version, when))
    out.sort(key=lambda item: version_key(item[0], npm), reverse=True)
    return out


def previous_settled_version(candidates, flagged, now, npm):
    """The newest version below `flagged` that is at least 72 hours old and usable (not yet
    checked against OSV: check_package() does that before suggesting it)."""
    settled = settled_versions(candidates, flagged, now, npm)
    return settled[0] if settled else None


def npm_lookup(spec, now):
    """What npm says about the package and the version that would be installed."""
    info = {"status": "ok", "registry": "npm"}
    url = NPM_REGISTRY_URL + urllib.parse.quote(spec.name, safe="@")
    try:
        doc = fetch_json(url, max_bytes=MAX_PACKUMENT_BYTES)
    except NotFound:
        return {"status": "not_found", "registry": "npm"}
    except TooLarge:
        return _npm_lookup_large(spec, url)
    except FetchError as err:
        return {"status": "error", "registry": "npm", "error": str(err)}
    if not isinstance(doc, dict):
        return {"status": "error", "registry": "npm", "error": "npm sent an unexpected answer"}
    versions = doc.get("versions") if isinstance(doc.get("versions"), dict) else {}
    tags = doc.get("dist-tags") if isinstance(doc.get("dist-tags"), dict) else {}
    times = doc.get("time") if isinstance(doc.get("time"), dict) else {}
    if not versions:
        info = {"status": "not_found", "registry": "npm"}
        unpublished = times.get("unpublished")
        if isinstance(unpublished, dict):
            info["unpublished"] = format_day(parse_time(unpublished.get("time")))
        return info
    latest = tags.get("latest")
    info["latest"] = latest
    description = str(doc.get("description") or (versions.get(latest) or {}).get("description") or "")
    if latest and str(latest).endswith("-security") and "security holding" in description.lower():
        info["status"] = "security_placeholder"
        return info
    _resolve_version(spec, info, list(versions), tags, latest, npm=True)
    published = {}
    for key, value in times.items():
        if key in versions:
            when = parse_time(value)
            if when:
                published[key] = when
    if published:
        info["first_published"] = min(published.values())
    version = info.get("version")
    manifest = versions.get(version) if version else None
    if version:
        info["published"] = published.get(version)
        usable = [(v, not (isinstance(m, dict) and m.get("deprecated"))) for v, m in versions.items()]
        candidates = _version_list(usable, published, npm=True)
        info["settled"] = settled_versions(candidates, version, now, npm=True)
    if isinstance(manifest, dict):
        _read_npm_manifest(manifest, info)
    if not info.get("repository"):
        info["repository"] = _repository_url(doc.get("repository"))
    info["maintainer_count"] = len(doc.get("maintainers") or [])
    return info


def _npm_lookup_large(spec, url):
    """npm's record is over 40 MB: read only the version's own manifest (no publish dates)."""
    info = {"status": "ok", "registry": "npm",
            "dates_error": "npm's full record of this package is over 40 MB, so publish dates "
                           "weren't read"}
    target = spec.version or spec.requested or "latest"
    if not spec.version and spec.requested and not re.match(r"^[A-Za-z][\w.-]*$", spec.requested):
        target = "latest"
        info["version_note"] = ('"%s" is a range; with npm\'s record too large to read, checked '
                                'the latest version instead' % spec.requested)
    try:
        manifest = fetch_json(url + "/" + urllib.parse.quote(target, safe=""))
    except NotFound:
        info["version_missing"] = True
        info["version"] = None
        return info
    except FetchError as err:
        return {"status": "error", "registry": "npm", "error": str(err)}
    info["version"] = str(manifest.get("version") or target)
    if not spec.requested:
        info["version_note"] = "no version given; checked the latest, %s" % info["version"]
    _read_npm_manifest(manifest, info)
    return info


def _read_npm_manifest(manifest, info):
    scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
    info["install_scripts"] = {k: str(scripts[k]) for k in ("preinstall", "install", "postinstall")
                               if scripts.get(k)}
    deprecated = manifest.get("deprecated")
    if deprecated:
        info["deprecated"] = str(deprecated) if not isinstance(deprecated, bool) else "deprecated"
    info["repository"] = _repository_url(manifest.get("repository"))


def _resolve_version(spec, info, versions, tags, latest, npm):
    """Pick the version an install would get, and say how it was picked."""
    if spec.version:
        match = [v for v in versions if v == spec.version] or [
            v for v in versions if version_key(v, npm) == version_key(spec.version, npm)]
        if match:
            info["version"] = match[0]
        else:
            info["version"] = None
            info["version_missing"] = True
        return
    requested = spec.requested
    if not requested:
        info["version"] = latest
        info["version_note"] = "no version given; checked the latest, %s" % latest
        return
    if npm and requested in tags:
        info["version"] = tags[requested]
        info["version_note"] = 'the "%s" tag points to %s' % (requested, tags[requested])
        return
    matches = []
    readable = True
    for v in versions:
        ok = npm_range_matches(v, requested) if npm else pypi_specifier_matches(v, requested)
        if ok is None:
            readable = False
            break
        if ok:
            matches.append(v)
    if readable and matches:
        best = max(matches, key=lambda v: version_key(v, npm))
        info["version"] = best
        info["version_note"] = '"%s" is a range; checked %s, the newest version it allows' % (
            requested, best)
    elif readable:
        info["version"] = None
        info["version_missing"] = True
    else:
        info["version"] = latest
        info["version_note"] = ('couldn\'t read the range "%s"; checked the latest version, %s'
                                % (requested, latest))


def pypi_lookup(spec, now):
    """What PyPI says about the project and the version that would be installed."""
    info = {"status": "ok", "registry": "PyPI"}
    name = normalize_name("PyPI", spec.name)
    try:
        doc = fetch_json(PYPI_URL + urllib.parse.quote(name, safe="") + "/json",
                         max_bytes=MAX_PACKUMENT_BYTES)
    except NotFound:
        return {"status": "not_found", "registry": "PyPI"}
    except FetchError as err:
        return {"status": "error", "registry": "PyPI", "error": str(err)}
    if not isinstance(doc, dict) or not isinstance(doc.get("info"), dict):
        return {"status": "error", "registry": "PyPI", "error": "PyPI sent an unexpected answer"}
    meta = doc["info"]
    releases = doc.get("releases") if isinstance(doc.get("releases"), dict) else {}
    published = {}
    usable = {}
    for version, files in releases.items():
        files = [f for f in files or [] if isinstance(f, dict)]
        if not files:
            continue
        times = [t for t in (parse_time(f.get("upload_time_iso_8601") or f.get("upload_time"))
                             for f in files) if t]
        if times:
            published[version] = min(times)
        usable[version] = not all(f.get("yanked") for f in files)
    latest = str(meta.get("version") or "") or None
    info["latest"] = latest
    _resolve_version(spec, info, [v for v in releases if v in usable], {}, latest, npm=False)
    if published:
        info["first_published"] = min(published.values())
        info["last_published"] = max(published.values())
        info["release_days"] = len({when.date() for when in published.values()})
    version = info.get("version")
    if version:
        info["published"] = published.get(version)
        candidates = _version_list(list(usable.items()), published, npm=False)
        info["settled"] = settled_versions(candidates, version, now, npm=False)
        files = [f for f in releases.get(version) or [] if isinstance(f, dict)]
        if files and all(f.get("yanked") for f in files):
            info["yanked"] = True
            reasons = [str(f.get("yanked_reason")) for f in files if f.get("yanked_reason")]
            info["yanked_reason"] = reasons[0] if reasons else ""
    urls = meta.get("project_urls") if isinstance(meta.get("project_urls"), dict) else {}
    repo = None
    for label, link in urls.items():
        link = str(link or "")
        if re.search(r"(?i)source|repo|code|github|gitlab", str(label)) or re.search(
                r"(?i)github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|sr\.ht", link):
            repo = link
            break
    if not repo and re.search(r"(?i)github\.com|gitlab\.com|bitbucket\.org|codeberg\.org",
                              str(meta.get("home_page") or "")):
        repo = str(meta.get("home_page"))
    info["repository"] = repo
    info["ownership"] = doc.get("ownership") if isinstance(doc.get("ownership"), dict) else None
    return info


def npm_weekly_downloads(name):
    """Downloads in the last week (0 when npm has no figure yet). Raises FetchError."""
    try:
        answer = fetch_json(NPM_DOWNLOADS_URL + urllib.parse.quote(name, safe="@/"))
    except NotFound:
        return 0
    value = answer.get("downloads") if isinstance(answer, dict) else None
    if not isinstance(value, int):
        raise FetchError("api.npmjs.org sent an unexpected answer")
    return value


def well_established(ecosystem, reg, downloads, now):
    """Why the package counts as well established (a phrase for the report), or None.

    npm: first published over a year ago, with 10,000 downloads a week. PyPI has no download
    counts on the hosts this script contacts, so its release history stands in: first released
    over two years ago, releases on at least 10 different days, the latest within the past year.
    """
    first = reg.get("first_published") if reg else None
    if not first:
        return None
    age = now - first
    if ecosystem == "npm":
        if (age >= timedelta(days=ESTABLISHED_NPM_DAYS) and downloads is not None
                and downloads >= WELL_DOWNLOADED_WEEKLY):
            return "first published %s ago, with %s downloads last week" % (describe_age(age),
                                                                          _count(downloads))
    elif ecosystem == "PyPI":
        last = reg.get("last_published")
        days = reg.get("release_days") or 0
        if (age >= timedelta(days=ESTABLISHED_PYPI_DAYS) and days >= ESTABLISHED_PYPI_RELEASE_DAYS
                and last and now - last <= timedelta(days=ESTABLISHED_PYPI_RECENT_DAYS)):
            return "first released %s ago, with releases on %d different days since" % (
                describe_age(age), days)
    return None


# ---------------------------------------------------------------------------------------------
# Checking one package
# ---------------------------------------------------------------------------------------------

def _finding(level, code, message, details=None, **data):
    item = {"level": level, "code": code, "message": message}
    if details:
        item["details"] = details
    if data:
        item["data"] = data
    return item


def _install_hint(spec, version):
    if spec.ecosystem == "npm":
        return "%s@%s" % (spec.name, version)
    if spec.ecosystem == "PyPI":
        return "%s==%s" % (spec.name, version)
    return "%s %s" % (spec.name, version)


def _join_words(items):
    items = list(items)
    return items[0] if len(items) == 1 else "%s and %s" % (", ".join(items[:-1]), items[-1])


def _pick_fallback(spec, settled, osv_reachable):
    """The version WAIT suggests instead of a fresh one: the newest settled earlier version that
    OSV, asked in this same run, doesn't list as malicious. Malicious ones are passed over."""
    picked = {"version": None, "published": None, "vulns": [], "skipped": [], "unchecked": None,
              "more": len(settled) > FALLBACK_CHECKS}
    for version, when in settled[:FALLBACK_CHECKS]:
        if not osv_reachable:
            picked.update(version=version, published=when, unchecked="OSV couldn't be reached")
            break
        try:
            records = osv_query(spec.ecosystem, spec.name, version)
        except FetchError as err:
            picked.update(version=version, published=when, unchecked=str(err))
            break
        summary = summarize_vulns(records, spec.ecosystem, spec.name, version)
        bad = [v for v in summary if v["malicious"]]
        if bad:
            picked["skipped"].append((version, [v["id"] for v in bad]))
            continue
        picked.update(version=version, published=when, vulns=summary)
        break
    return picked


def _describe_fallback(spec, fresh, picked, fresh_ids, now):
    """The end of the WAIT line: which earlier version to install instead, and what OSV says about
    it. Returns (text, details, data). A version OSV lists as malicious is never suggested."""
    skipped = picked["skipped"]
    malicious_note = ""
    if skipped:
        malicious_note = " OSV lists %s as malicious (%s)." % (
            _join_words(v for v, _ in skipped), ", ".join(ids[0] for _, ids in skipped))
    prev = picked["version"]
    if not prev:
        if skipped and picked["more"]:
            return ("there is no safe earlier version among the %d before it: OSV lists them all as "
                    "malicious (%s)." % (len(skipped), ", ".join(ids[0] for _, ids in skipped)), [], None)
        if skipped:
            return "there is no safe earlier version to fall back to." + malicious_note, [], None
        return "there is no earlier settled version to fall back to.", [], None
    if skipped:
        lead = "or install %s, the newest earlier version not known to be malicious" % prev
    else:
        lead = "or install the previous version, %s" % prev
    text = "%s (published %s ago): %s.%s" % (lead, describe_age(now - picked["published"]),
                                            _install_hint(spec, prev), malicious_note)
    details = []
    vulns = picked["vulns"]
    fixed = [v for v in vulns if not set(v["ids"]) & fresh_ids]
    if picked["unchecked"]:
        reason = "" if picked["unchecked"] == "OSV couldn't be reached" else " (%s)" % picked["unchecked"]
        text += " OSV couldn't be checked for %s%s, so check it before installing it." % (prev, reason)
    elif vulns:
        top = vulns[0]["severity"]
        if len(vulns) == 1:
            text += " %s has a known vulnerability%s, which %s %s." % (
                prev, " (%s)" % top if top else "", fresh, "fixes" if fixed else "doesn't fix")
        else:
            if len(fixed) == len(vulns):
                which = "fixes all of them"
            elif not fixed:
                which = "fixes none of them"
            else:
                which = "fixes %d of them" % len(fixed)
            text += " %s has %d known vulnerabilities%s; %s %s." % (
                prev, len(vulns), " (highest: %s)" % top if top else "", fresh, which)
        details = [_vuln_line(v) for v in vulns]
    else:
        text += " OSV lists nothing against %s." % prev
    data = {"version": prev, "published": picked["published"].isoformat(),
            "checked_against_osv": not picked["unchecked"],
            "vulnerabilities": [v["id"] for v in vulns],
            "fixed_by_this_release": [v["id"] for v in fixed]}
    return text, details, data


def check_package(spec, offline=False, now=None):
    """Run every check for one package. Returns a dict (see --json)."""
    now = now or utcnow()
    registry_name = REGISTRY_NAME.get(spec.ecosystem)
    result = {"spec": spec.as_dict(), "label": spec.label, "findings": [], "checked": [],
              "skipped": [], "vulnerabilities": [], "registry": None}
    findings = result["findings"]
    if spec.assumed:
        findings.append(_finding(NOTE, "assumed_ecosystem",
                                 "Read as a %s package (no npm: or pypi: prefix was given)."
                                 % spec.ecosystem))

    lookalike = find_lookalike(spec.ecosystem, spec.name)
    vendor = vendor_named(spec.ecosystem, spec.name)

    # 1. The registry: which version, how old, what runs on install.
    reg = None
    if registry_name and offline:
        result["skipped"].append("%s registry (publish dates, install scripts, deprecation)"
                                 % registry_name)
    elif registry_name:
        reg = npm_lookup(spec, now) if spec.ecosystem == "npm" else pypi_lookup(spec, now)
        result["checked"].append("%s registry" % registry_name)
    else:
        result["skipped"].append("registry checks (only npm and PyPI packages get them; this "
                                 "one was checked against OSV only)")

    version = spec.version
    if reg and reg.get("status") == "ok":
        version = reg.get("version")
        if reg.get("version_note"):
            findings.append(_finding(NOTE, "version_resolved", _capital(reg["version_note"]) + "."))
    result["version"] = version

    # Download counts matter only for new packages and look-alikes (npm only).
    downloads, downloads_error = None, None
    young = reg and reg.get("first_published") and now - reg["first_published"] < timedelta(
        days=LOOKALIKE_NEW_DAYS)
    if (spec.ecosystem == "npm" and reg and reg.get("status") == "ok"
            and (young or lookalike or (vendor and vendor.get("verified") is False))):
        try:
            downloads = npm_weekly_downloads(spec.name)
            result["checked"].append("npm download counts")
        except FetchError as err:
            downloads_error = str(err)
    if downloads is not None and reg is not None:
        reg["weekly_downloads"] = downloads

    # 2. OSV: malicious packages and known vulnerabilities. A package the registry no longer has
    # (removed packages are often the malicious ones) is looked up by name alone. An exact version
    # the registry no longer lists is still looked up by that version: hijacked releases are
    # removed from the registry, yet they stay installed wherever they were installed.
    osv_vulns, osv_error = None, None
    status = reg.get("status") if reg else None
    if status in ("not_found", "security_placeholder"):
        query_version = None
    elif status == "ok":
        query_version = spec.version if reg.get("version_missing") else version
    else:
        query_version = spec.version
    name_only = not query_version
    if offline:
        name_only = False
        result["skipped"].append("OSV (known malicious packages and vulnerabilities)")
    else:
        try:
            osv_vulns = osv_query(spec.ecosystem, spec.name, query_version)
            result["checked"].append("OSV")
        except FetchError as err:
            osv_error = str(err)
    if result["version"] is None and query_version:
        result["version"] = query_version  # gone from the registry, but OSV knows this version

    summarized = summarize_vulns(osv_vulns or [], spec.ecosystem, spec.name, query_version)
    malicious = [v for v in summarized if v["malicious"]]
    vulnerable = [v for v in summarized if not v["malicious"]]
    result["vulnerabilities"] = summarized

    # --- findings, most serious first ---
    if malicious:
        ids = ", ".join(v["id"] for v in malicious[:3])
        about = malicious[0]["summary"]
        if name_only and not all(v["affects_all_versions"] for v in malicious) and status not in (
                "not_found", "security_placeholder"):
            findings.append(_finding(
                REVIEW, "malicious_some_versions",
                "Some versions of this package were malicious (%s: %s). This check couldn't tell "
                "which version you'd get: pin a version and check it again." % (ids, about)))
        else:
            if name_only or all(v["affects_all_versions"] for v in malicious):
                what = "Known malicious package"
            else:
                what = "Version %s is known to be malicious" % query_version
            findings.append(_finding(STOP, "malicious", "%s (%s: %s). %s"
                                     % (what, ids, about, STOP_FOOTER)))
    if osv_error:
        findings.append(_finding(COULDNT, "osv_failed",
                                 "Couldn't check OSV for known malicious or vulnerable versions: %s."
                                 % osv_error))

    if reg and reg.get("status") == "security_placeholder":
        findings.append(_finding(
            STOP, "npm_security_placeholder",
            "npm has replaced this package with a security placeholder, which it does after "
            "removing malicious code, so distrust whatever told you to install it. %s" % STOP_FOOTER))
    elif reg and reg.get("status") == "not_found":
        if reg.get("unpublished"):
            where = "lists it as removed (unpublished %s)" % reg["unpublished"]
        else:
            where = "no longer lists it" if malicious else "has no package by this name"
        if malicious:
            findings.append(_finding(NOTE, "not_found", "%s %s." % (registry_name, where)))
        else:
            hint = (' The name is close to the popular "%s": did you mean that?'
                    % lookalike["popular"]) if lookalike else ""
            findings.append(_finding(
                REVIEW, "not_found",
                "%s %s. It may have been removed, or the name may be wrong (agents sometimes "
                "invent package names): check it against the tool's own docs.%s"
                % (registry_name, where, hint)))
    elif reg and reg.get("status") == "error":
        findings.append(_finding(COULDNT, "registry_failed",
                                 "Couldn't read the %s registry: %s. Publish dates, install scripts "
                                 "and deprecation weren't checked." % (registry_name, reg["error"])))
    elif reg and reg.get("version_missing") and malicious and not name_only:
        findings.append(_finding(NOTE, "version_missing",
                                 "%s no longer lists %s (the latest is %s)."
                                 % (registry_name, query_version, reg.get("latest") or "unknown")))
    elif reg and reg.get("version_missing"):
        findings.append(_finding(REVIEW, "version_missing",
                                 "%s has no version matching %s (the latest is %s). Check the "
                                 "version number." % (registry_name, spec.requested,
                                                      reg.get("latest") or "unknown")))

    registry_ok = bool(reg and reg.get("status") == "ok")
    if registry_ok and reg.get("dates_error"):
        findings.append(_finding(COULDNT, "dates_unknown", _capital(reg["dates_error"]) + "."))

    # Version too new: hijacked releases spread in their first days.
    if registry_ok and version and reg.get("published"):
        age = now - reg["published"]
        if age < timedelta(hours=FRESH_VERSION_HOURS):
            until = reg["published"] + timedelta(hours=FRESH_VERSION_HOURS)
            # The earlier version suggested instead goes through OSV too, now.
            picked = _pick_fallback(spec, reg.get("settled") or [], osv_error is None)
            fresh_ids = {i for v in summarized for i in v["ids"]}
            fallback, details, previous = _describe_fallback(spec, version, picked, fresh_ids, now)
            reg["previous"] = (picked["version"], picked["published"]) if picked["version"] else None
            which = "The latest version, %s," % version if not spec.version else "Version %s" % version
            findings.append(_finding(
                WAIT, "fresh_version",
                "%s was published %s ago. Fresh releases are how hijacked versions spread: wait "
                "until %s (72 hours after release), %s" % (which, describe_age(age),
                                                           until.strftime("%Y-%m-%d %H:%M UTC"),
                                                           fallback),
                details=details, published=reg["published"].isoformat(), previous=previous,
                skipped_malicious=[{"version": v, "ids": ids} for v, ids in picked["skipped"]]))
            if picked["unchecked"] and osv_error is None:
                findings.append(_finding(
                    COULDNT, "fallback_unchecked",
                    "Couldn't check the earlier version the WAIT suggests, %s, against OSV: %s."
                    % (picked["version"], picked["unchecked"])))

    first = reg.get("first_published") if registry_ok else None
    package_age = now - first if first else None
    low_downloads = downloads is not None and downloads < LOW_WEEKLY_DOWNLOADS
    if package_age is not None and package_age < timedelta(days=NEW_PACKAGE_DAYS):
        extra = ""
        if downloads is not None:
            extra = ", with %s download%s last week" % (_count(downloads), "" if downloads == 1 else "s")
            if low_downloads:
                extra += " (very few)"
        findings.append(_finding(
            REVIEW, "new_package",
            "This package is new: first published %s ago%s. New packages have no track record; "
            "check who publishes it and that the tool's own docs point to it."
            % (describe_age(package_age), extra)))

    # Look-alike names.
    if lookalike:
        popular, how = lookalike["popular"], lookalike["how"]
        well_downloaded = downloads is not None and downloads >= WELL_DOWNLOADED_WEEKLY
        established = well_established(spec.ecosystem, reg, downloads, now) if registry_ok else None
        if package_age is not None and package_age < timedelta(days=LOOKALIKE_NEW_DAYS) and not \
                well_downloaded:
            findings.append(_finding(
                STOP, "lookalike_new",
                'Looks like an imitation of "%s" (%s), and it is only %s old. Do not install it; '
                'if you meant %s, install that by its exact name.'
                % (popular, how, describe_age(package_age), popular), popular=popular, how=how))
        elif established:
            findings.append(_finding(
                NOTE, "lookalike_established",
                'The name is close to the popular "%s" (%s), but this package is well established: '
                '%s.' % (popular, how, established), popular=popular, how=how))
        elif registry_ok and package_age is not None:
            findings.append(_finding(
                REVIEW, "lookalike",
                'The name is close to the popular "%s" (%s). Make sure this is the package you '
                'meant, not a copy.' % (popular, how), popular=popular, how=how))
        elif not (reg and reg.get("status") in ("not_found", "security_placeholder")) and not malicious:
            findings.append(_finding(
                REVIEW, "lookalike_unchecked",
                'The name is close to the popular "%s" (%s), and its age couldn\'t be checked. '
                'Make sure this is the package you meant.' % (popular, how),
                popular=popular, how=how))

    # Borrowed vendor names.
    if vendor and not malicious and status not in ("not_found", "security_placeholder"):
        verified = vendor["verified"]
        if spec.ecosystem == "PyPI" and registry_ok:
            verified = vendor_owns_pypi(vendor, reg.get("ownership"))
        if verified is not True:
            if verified is False and spec.ecosystem == "npm":
                scopes = " or ".join(vendor["npm_scopes"]) or "an npm scope of its own"
                why = "it isn't published under %s's npm scope (%s)" % (vendor["vendor"], scopes)
            elif verified is False:
                why = "PyPI doesn't list %s's own account as its publisher" % vendor["vendor"]
            else:
                why = "this check can't confirm who publishes it"
            findings.append(_finding(
                REVIEW, "vendor_name",
                "The name suggests it comes from %s, but %s. Use it only if %s's own docs, or the "
                "docs of the tool you're setting up, name this exact package."
                % (vendor["label"], why, vendor["vendor"]), vendor=vendor["vendor"]))

    # Known vulnerabilities in this version.
    if vulnerable and not name_only:
        fixes = [v["fixed"] for v in vulnerable if v["fixed"]]
        unfixed = [v for v in vulnerable if not v["fixed"]]
        npm = spec.ecosystem == "npm"
        advice = ""
        if fixes:
            target = max(fixes, key=lambda f: version_key(f, npm))
            advice = " Use %s or later." % target
            if unfixed:
                advice += " (%d of them have no fixed version yet.)" % len(unfixed)
        elif unfixed:
            advice = " None of them has a fixed version yet."
        top = vulnerable[0]["severity"]
        findings.append(_finding(
            REVIEW, "vulnerable",
            "%d known vulnerabilit%s in %s%s.%s" % (
                len(vulnerable), "y" if len(vulnerable) == 1 else "ies", query_version or "this version",
                " (highest: %s)" % top if top else "", advice),
            details=[_vuln_line(v) for v in vulnerable]))
    elif vulnerable and name_only and osv_vulns is not None:
        findings.append(_finding(NOTE, "vulns_unattributed",
                                 "OSV lists %d vulnerabilit%s across this package's versions; "
                                 "without a version, none could be matched to what you'd install."
                                 % (len(vulnerable), "y" if len(vulnerable) == 1 else "ies")))

    if registry_ok and version:
        scripts = reg.get("install_scripts") or {}
        if scripts:
            parts = ["%s: %s" % (k, clean(redact(v), 200)) for k, v in scripts.items()]
            findings.append(_finding(
                REVIEW, "install_scripts",
                "Runs commands automatically when installed (%s). This is common for packages "
                "that build or download parts of themselves; make sure you expected it."
                % "; ".join(parts), scripts={k: clean(redact(v), 200) for k, v in scripts.items()}))
        if reg.get("deprecated"):
            findings.append(_finding(REVIEW, "deprecated",
                                     'npm marks %s as deprecated: "%s".'
                                     % (version, clean(redact(reg["deprecated"]), 200))))
        if reg.get("yanked"):
            reason = clean(redact(reg.get("yanked_reason") or ""), 200)
            findings.append(_finding(REVIEW, "yanked",
                                     "PyPI marks %s as withdrawn (yanked) by its publisher%s."
                                     % (version, ': "%s"' % reason if reason else "")))

    if downloads_error and (young or lookalike):
        findings.append(_finding(COULDNT, "downloads_failed",
                                 "Couldn't read npm's download counts: %s." % downloads_error))

    # Reassurance: what was checked and found fine.
    if osv_vulns is not None and not malicious:
        if name_only:
            findings.append(_finding(OK, "osv_clean", "Not on OSV's list of malicious packages."))
        elif not vulnerable:
            findings.append(_finding(OK, "osv_clean",
                                     "Not on OSV's list of malicious packages; no known "
                                     "vulnerabilities in %s." % (query_version or "this version")))
        else:
            findings.append(_finding(OK, "osv_not_malicious", "Not on OSV's list of malicious packages."))
    if registry_ok and version:
        published = reg.get("published")
        if published and now - published >= timedelta(hours=FRESH_VERSION_HOURS):
            text = "%s was published %s (%s ago)" % (version, format_day(published),
                                                    describe_age(now - published))
            if package_age is not None and package_age >= timedelta(days=NEW_PACKAGE_DAYS):
                text += "; the package dates from %s" % format_day(first)
            findings.append(_finding(OK, "age", text + "."))
        if spec.ecosystem == "npm" and not reg.get("install_scripts"):
            findings.append(_finding(OK, "no_install_scripts", "No install scripts."))
        if not reg.get("repository"):
            findings.append(_finding(NOTE, "no_repository",
                                     "No link to its source code repository."))
    if spec.ecosystem not in REGISTRY_NAME:
        findings.append(_finding(NOTE, "osv_only",
                                 "Only OSV was checked: registry checks (publish dates, install "
                                 "scripts, look-alike names) cover npm and PyPI only."))
    if offline:
        findings.append(_finding(COULDNT, "offline",
                                 "Offline: not checked against OSV (known malicious and vulnerable "
                                 "versions)%s." % (" or the %s registry (publish dates, install "
                                                   "scripts, deprecation)" % registry_name
                                                   if registry_name else "")))

    result["registry"] = _registry_for_json(reg)
    result["verdict"] = max((f["level"] for f in findings), key=lambda lv: RANK[lv], default=OK)
    if RANK[result["verdict"]] == 0:
        result["verdict"] = OK
    return result


def _capital(text):
    return text[:1].upper() + text[1:] if text else text


def _count(n):
    return "{:,}".format(n)


def _vuln_line(v):
    bits = [v["id"]]
    if v["severity"]:
        bits.append(v["severity"])
    cves = [i for i in v["ids"] if i.upper().startswith("CVE-") and i != v["id"]]
    if cves:
        bits.append(cves[0])
    summary = v["summary"] or "no summary"
    if not summary.endswith((".", "!", "?")):
        summary += "."
    text = "%s: %s" % (", ".join(bits), summary)
    text += " Fixed in %s." % v["fixed"] if v["fixed"] else " No fixed version yet."
    return text


def _registry_for_json(reg):
    if reg is None:
        return None
    out = {}
    for key, value in reg.items():
        if key == "settled":
            continue  # earlier versions not yet checked against OSV: never shown as a suggestion
        if isinstance(value, datetime):
            out[key] = value.isoformat()
        elif key == "previous" and value:
            out[key] = {"version": value[0], "published": value[1].isoformat()}
        elif key == "install_scripts":
            out[key] = {k: clean(redact(v), 200) for k, v in (value or {}).items()}
        elif key in ("deprecated", "yanked_reason") and value:
            out[key] = clean(redact(value), 200)
        else:
            out[key] = value
    return out


# ---------------------------------------------------------------------------------------------
# Lockfiles
# ---------------------------------------------------------------------------------------------

class LockfileError(ValueError):
    pass


class UnsupportedLockfile(LockfileError):
    """A file this script has no reader for."""


def _read_file(path, limit=MAX_LOCKFILE_BYTES):
    """The text of a regular file. A pipe, device or folder is never opened: reading one could hang."""
    name = str(path)
    try:
        mode = os.stat(name).st_mode
    except (OSError, ValueError) as err:
        raise LockfileError("couldn't read %s: %s" % (path, getattr(err, "strerror", None) or err))
    if stat.S_ISDIR(mode):
        raise LockfileError("%s is a folder: give the path of the lockfile inside it" % path)
    if not stat.S_ISREG(mode):
        raise LockfileError("%s isn't a regular file (it's a pipe or a device), so it wasn't opened"
                            % path)
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_NOCTTY", 0))
    try:
        fd = os.open(name, flags)
    except OSError as err:
        raise LockfileError("couldn't read %s: %s" % (path, err.strerror or err))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):  # swapped since it was looked at
            raise LockfileError("%s isn't a regular file, so it wasn't read" % path)
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with handle:
            data = handle.read(limit + 1)
    except OSError as err:
        raise LockfileError("couldn't read %s: %s" % (path, err.strerror or err))
    if len(data) > limit:
        raise LockfileError("%s is over %d MB" % (path, limit // (1024 * 1024)))
    return data.decode("utf-8-sig", errors="replace")


def lockfile_kind(path, text):
    name = Path(path).name.lower()
    by_name = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "pnpm",
               "yarn.lock": "yarn", "uv.lock": "uv", "poetry.lock": "poetry",
               "pipfile.lock": "pipfile", "composer.lock": "composer"}
    if name in by_name:
        return by_name[name]
    head = text[:4000]
    if name.endswith(".txt") or name.endswith(".in"):
        return "requirements"
    if '"lockfileVersion"' in head:
        return "npm"
    if re.search(r"(?m)^lockfileVersion:", head):
        return "pnpm"
    if "# yarn lockfile v1" in head or re.search(r"(?m)^__metadata:", head):
        return "yarn"
    if "[[package]]" in text:
        return "uv" if re.search(r"(?m)^source\s*=\s*\{", text) else "poetry"
    if '"content-hash"' in head and '"packages"' in text:
        return "composer"
    if '"_meta"' in head and '"default"' in text:
        return "pipfile"
    return None


def _load_json(text):
    try:
        return json.loads(text)
    except RecursionError:
        raise LockfileError("it's nested too deeply to read")
    except ValueError:
        raise LockfileError("not valid JSON")


def _npm_version_ok(version):
    return bool(_SEMVER_RE.match(str(version or "")))


def _text_or_none(value):
    """`value` if it is text, None if it is missing or empty; raises TypeError for anything else."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise TypeError("not text")
    return value


def parse_package_lock(text, unreadable=None):
    """npm's package-lock.json or npm-shrinkwrap.json. Entries in an unexpected form are added to
    `unreadable` (a list), not checked."""
    doc = _load_json(text)
    if not isinstance(doc, dict):
        raise LockfileError("it isn't a JSON object, as a package-lock.json is")
    unreadable = unreadable if unreadable is not None else []
    packages, skipped = [], 0
    if "packages" in doc:
        if not isinstance(doc["packages"], dict):
            raise LockfileError('its "packages" aren\'t in the form npm writes')
        for key, info in doc["packages"].items():
            if not key:
                continue  # the project itself
            if not isinstance(info, dict):
                unreadable.append(key)
                continue
            if info.get("link"):
                skipped += 1
                continue
            if "node_modules/" not in key:
                skipped += 1  # one of the project's own workspace folders
                continue
            try:
                name = _text_or_none(info.get("name")) or key.rsplit("node_modules/", 1)[-1]
                version = _text_or_none(info.get("version"))
            except TypeError:
                unreadable.append(key)
                continue
            if _npm_version_ok(version):
                packages.append(("npm", name, version))
            else:
                skipped += 1
        return packages, skipped

    deps = doc.get("dependencies")
    if deps is None:
        return packages, skipped
    if not isinstance(deps, dict):
        raise LockfileError('its "dependencies" aren\'t in the form npm writes')
    stack = [iter(deps.items())]  # walked without recursion: the nesting can be deep
    while stack:
        try:
            name, info = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if not isinstance(info, dict):
            unreadable.append(name)
            continue
        try:
            version = _text_or_none(info.get("version")) or ""
        except TypeError:
            unreadable.append(name)
            continue
        if version.startswith("npm:"):
            alias = version[4:]
            at = alias.rfind("@")
            if at > 0:
                name, version = alias[:at], alias[at + 1:]
        if _npm_version_ok(version):
            packages.append(("npm", name, version))
        else:
            skipped += 1
        nested = info.get("dependencies")
        if isinstance(nested, dict):
            stack.append(iter(nested.items()))
        elif nested is not None:
            unreadable.append(name)
    return packages, skipped


def parse_pnpm_lock(text):
    major = 9
    m = re.search(r"(?m)^lockfileVersion:\s*['\"]?(\d+)", text)
    if m:
        major = int(m.group(1))
    packages, skipped = [], 0
    in_packages = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = line.split(":", 1)[0].strip() == "packages"
            continue
        if not in_packages or not line.startswith("  ") or line.startswith("   "):
            continue
        stripped = line.strip()
        if not stripped.endswith(":"):
            continue
        key = stripped[:-1].strip().strip("'\"")
        key = key[1:] if key.startswith("/") else key
        key = key.split("(", 1)[0]
        name = version = None
        if major < 6:
            at = key.rfind("/")
            if at > 0:
                name, version = key[:at], key[at + 1:].split("_", 1)[0]
        else:
            at = key.find("@", 1)
            if at > 0:
                name, version = key[:at], key[at + 1:]
        if name and _npm_version_ok(version):
            packages.append(("npm", name, version))
        else:
            skipped += 1
    return packages, skipped


def _split_yarn_spec(spec):
    spec = spec.strip().strip('"').strip("'")
    at = spec.find("@", 1)
    if at <= 0:
        return None, None
    name, rng = spec[:at], spec[at + 1:]
    if rng.startswith("npm:"):
        target = rng[4:]
        at2 = target.find("@", 1)
        if at2 > 0:
            name = target[:at2]
    return name, rng


def parse_yarn_lock(text):
    packages, skipped = [], 0
    name = rng = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            name = rng = None
            header = line.rstrip()
            if not header.endswith(":"):
                continue
            first = header[:-1].split(",")[0]
            if first.strip().strip('"') == "__metadata":
                continue
            name, rng = _split_yarn_spec(first)
            if name is None:
                skipped += 1
            continue
        if name is None:
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if not m:
            continue
        version = m.group(1)
        protocol = (rng or "").split(":", 1)[0] if ":" in (rng or "") else ""
        if protocol in ("workspace", "link", "portal", "file", "exec", "git", "github", "http",
                        "https", "git+ssh", "git+https"):
            skipped += 1
        elif _npm_version_ok(version):
            packages.append(("npm", name, version))
        else:
            skipped += 1
        name = rng = None
    return packages, skipped


_INCLUDE_RE = re.compile(r"^(?:(?:-r|-c)\s*|(?:--requirement|--constraint)(?:\s*=\s*|\s+))"
                         r"(?P<target>\S.*)$")


def _include_target(text):
    text = text.strip()
    if len(text) > 1 and text[0] in "\"'" and text[-1] == text[0]:
        return text[1:-1]
    return text.split()[0]


def _inside(path, folder):
    return path == folder or folder in path.parents


def _include_problem(including, target, root, depth):
    """Why an -r or -c include isn't read: (code, text), or None when it can be.

    Only regular files inside the lockfile's own folder (or below it) are read: an include could
    otherwise point at a pipe or device that never ends (-r /dev/stdin), or a file anywhere.
    """
    shown = clean(redact(target), 120)
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", target):
        return ("include_not_followed", "didn't follow the include %s: it's a web address, and this "
                                        "script reads only local files" % shown)
    if depth >= MAX_INCLUDE_DEPTH:
        return ("include_not_followed", "didn't follow the include %s: includes nest more than %d deep"
                % (shown, MAX_INCLUDE_DEPTH))
    candidate = Path(os.path.normpath(os.path.join(str(including.parent), target)))
    if not _inside(candidate, root):  # decided on the path alone, before touching the file
        return ("include_not_followed", "didn't follow the include %s: it's outside the lockfile's "
                                        "folder (check that file with its own --lockfile)" % shown)
    try:
        mode = os.stat(str(candidate)).st_mode
    except (OSError, ValueError):
        return ("include_missing", "couldn't find the included file %s" % shown)
    try:
        inside = _inside(candidate.resolve(), root.resolve())
    except (OSError, RuntimeError):  # RuntimeError: a symlink loop, on older Pythons
        inside = False
    if not inside:
        return ("include_not_followed", "didn't follow the include %s: it links outside the "
                                        "lockfile's folder" % shown)
    if not stat.S_ISREG(mode):
        return ("include_not_followed", "didn't follow the include %s: it isn't a regular file" % shown)
    return None


def parse_requirements(path, seen=None, depth=0, root=None):
    """== pins from a requirements file, following -r and -c includes inside the lockfile's folder.

    Returns (packages, skipped, notes); each note is (code, text) about something not checked.
    """
    path = Path(os.path.normpath(os.path.abspath(str(path))))
    root = root if root is not None else path.parent
    seen = seen if seen is not None else set()
    try:
        key = path.resolve()
    except (OSError, RuntimeError):
        key = path
    if key in seen:
        return [], 0, []
    seen.add(key)
    text = _read_file(path)
    packages, skipped, notes = [], 0, []
    logical = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        logical.append(buffer + line)
        buffer = ""
    if buffer:
        logical.append(buffer)
    for line in logical:
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        include = _INCLUDE_RE.match(line)
        if include:
            target = _include_target(include.group("target"))
            problem = _include_problem(path, target, root, depth)
            if problem:
                notes.append(problem)
                continue
            try:
                more, more_skipped, more_notes = parse_requirements(
                    os.path.join(str(path.parent), target), seen, depth + 1, root)
            except LockfileError as err:
                notes.append(("include_not_followed", str(err)))
                continue
            packages += more
            skipped += more_skipped
            notes += more_notes
            continue
        if line.startswith("-"):
            continue  # options such as --index-url, -e
        line = re.sub(r"\s--hash[=\s]\S+", "", line)
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*===?\s*([0-9A-Za-z.!+_-]+)\s*"
                     r"(?:;.*)?$", line)
        if m:
            packages.append(("PyPI", m.group(1), m.group(3)))
        else:
            skipped += 1
    return packages, skipped, notes


def _toml_packages(text):
    """(name, version, source) for each [[package]]. An entry that can't be read (not a table, or a
    name or version that isn't text) comes back as (None, None, False), for the caller to count."""
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            entries = data.get("package") or []
            if not isinstance(entries, list):
                raise TypeError("not a list of packages")
            return [(p.get("name"), p.get("version"), p.get("source")) if isinstance(p, dict)
                    else (None, None, False) for p in entries]
        except Exception:  # anything odd (even nesting too deep): the simple reader below
            pass
    return _toml_packages_simple(text)


def _toml_packages_simple(text):
    """Read name, version and source from each [[package]] block without a TOML library."""
    out = []
    for block in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
        block = re.split(r"(?m)^\[(?!package\.)(?!\[package\.)", block)[0]
        if any(re.search(r"(?m)^%s[ \t]*=[ \t]*(?![ \t\"'])" % key, block)
               for key in ("name", "version")):
            out.append((None, None, False))  # name = 5: not text, so not something to guess at
            continue
        name = re.search(r'(?m)^name\s*=\s*"([^"]*)"', block)
        version = re.search(r'(?m)^version\s*=\s*"([^"]*)"', block)
        source = None
        inline = re.search(r"(?m)^source\s*=\s*\{([^}]*)\}", block)
        if inline:
            source = dict(re.findall(r'([\w-]+)\s*=\s*"([^"]*)"', inline.group(1)))
        table = re.search(r"(?ms)^\[package\.source\]\s*$(.*?)(?=^\[|\Z)", block)
        if table:
            source = dict(re.findall(r'(?m)^([\w-]+)\s*=\s*"([^"]*)"', table.group(1)))
        out.append((name.group(1) if name else None, version.group(1) if version else None, source))
    return out


def parse_uv_or_poetry_lock(text, unreadable=None):
    """uv.lock or poetry.lock. Entries in an unexpected form are added to `unreadable` (a list)."""
    unreadable = unreadable if unreadable is not None else []
    packages, skipped = [], 0
    for name, version, source in _toml_packages(text):
        try:
            name, version = _text_or_none(name), _text_or_none(version)
        except TypeError:
            unreadable.append(name if isinstance(name, str) else "a [[package]] entry")
            continue
        if source is False:
            unreadable.append("a [[package]] entry")
            continue
        if not name or not version:
            skipped += 1
            continue
        if isinstance(source, dict):
            kind = str(source.get("type") or "")
            if kind in ("git", "directory", "file", "url") or any(
                    k in source for k in ("editable", "virtual", "path", "directory", "git", "url")):
                skipped += 1
                continue
        packages.append(("PyPI", name, version))
    return packages, skipped


def parse_pipfile_lock(text, unreadable=None):
    """Pipfile.lock. Entries in an unexpected form are added to `unreadable` (a list)."""
    doc = _load_json(text)
    if not isinstance(doc, dict):
        raise LockfileError("it isn't a JSON object, as a Pipfile.lock is")
    unreadable = unreadable if unreadable is not None else []
    packages, skipped = [], 0
    for section in ("default", "develop"):
        entries = doc.get(section)
        if not entries:
            continue
        if not isinstance(entries, dict):
            unreadable.append(section)
            continue
        for name, info in entries.items():
            if not isinstance(info, dict):
                unreadable.append(name)
                continue
            try:
                version = _text_or_none(info.get("version")) or ""
            except TypeError:
                unreadable.append(name)
                continue
            if version.startswith("=="):
                packages.append(("PyPI", name, version[2:]))
            else:
                skipped += 1  # git, a local folder, an editable install
    return packages, skipped


def parse_composer_lock(text, unreadable=None):
    """composer.lock: packages[] and packages-dev[], checked as Packagist packages (like composer:).
    Entries in an unexpected form are added to `unreadable` (a list)."""
    doc = _load_json(text)
    if not isinstance(doc, dict):
        raise LockfileError("it isn't a JSON object, as a composer.lock is")
    unreadable = unreadable if unreadable is not None else []
    packages, skipped = [], 0
    for section in ("packages", "packages-dev"):
        entries = doc.get(section)
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise LockfileError('its "%s" aren\'t in the form Composer writes' % section)
        for index, entry in enumerate(entries):
            where = "%s[%d]" % (section, index)
            try:
                if not isinstance(entry, dict):
                    raise TypeError("not an object")
                name, version = _text_or_none(entry.get("name")), _text_or_none(entry.get("version"))
            except TypeError:
                unreadable.append(where)
                continue
            if not name or not version:
                unreadable.append(name or where)
                continue
            dist = entry.get("dist") if isinstance(entry.get("dist"), dict) else {}
            source = entry.get("source") if isinstance(entry.get("source"), dict) else {}
            if "path" in (dist.get("type"), source.get("type")):
                skipped += 1  # a local folder
                continue
            version = version.strip()
            if version[:1] in ("v", "V") and version[1:2].isdigit():
                version = version[1:]
            if version.startswith("dev-") or version.endswith("-dev") or not version[:1].isdigit():
                skipped += 1  # a branch, not a release
                continue
            packages.append(("Packagist", name.strip(), version))
    return packages, skipped


def parse_lockfile(path):
    """(kind, [(ecosystem, name, version)], skipped count, notes) for one lockfile.

    Each note is (code, text): something in the file that wasn't checked.
    """
    text = _read_file(path)
    kind = lockfile_kind(path, text)
    notes, unreadable = [], []
    if kind == "npm":
        packages, skipped = parse_package_lock(text, unreadable)
    elif kind == "pnpm":
        packages, skipped = parse_pnpm_lock(text)
    elif kind == "yarn":
        packages, skipped = parse_yarn_lock(text)
    elif kind == "requirements":
        packages, skipped, notes = parse_requirements(path)
    elif kind in ("uv", "poetry"):
        packages, skipped = parse_uv_or_poetry_lock(text, unreadable)
    elif kind == "pipfile":
        packages, skipped = parse_pipfile_lock(text, unreadable)
    elif kind == "composer":
        packages, skipped = parse_composer_lock(text, unreadable)
    else:
        raise UnsupportedLockfile("%s isn't a lockfile this script can read" % Path(path).name)
    unique = []
    seen = set()
    for eco, name, version in packages:
        if not (isinstance(name, str) and name and isinstance(version, str) and version):
            unreadable.append(name)
            continue
        key = (eco, normalize_name(eco, name), version)
        if key not in seen:
            seen.add(key)
            unique.append((eco, name, version))
    if unreadable:
        count = len(unreadable)
        notes.append(("entries_unreadable",
                      "%d entr%s in it couldn't be read (not in the form its tool writes), so %s "
                      "checked" % (count, "y" if count == 1 else "ies",
                                   "it wasn't" if count == 1 else "they weren't")))
    return kind, unique, skipped, notes


def check_lockfile(path, offline=False, show_all=False):
    result = {"lockfile": str(path), "findings": [], "packages": 0, "skipped_entries": 0,
              "malicious": [], "vulnerable": [], "checked": [], "skipped": []}
    findings = result["findings"]
    try:
        kind, packages, skipped, notes = parse_lockfile(path)
    except UnsupportedLockfile as err:
        findings.append(_finding(
            COULDNT, "lockfile_unsupported",
            "Couldn't read the lockfile: %s. It reads %s. Check its direct dependencies by name with "
            "their prefix instead (for example `composer:vendor/name`)." % (err, LOCKFILES_READ)))
        result["verdict"] = COULDNT
        return result
    except LockfileError as err:
        findings.append(_finding(COULDNT, "lockfile_unreadable", "Couldn't read the lockfile: %s." % err))
        result["verdict"] = COULDNT
        return result
    result.update({"kind": kind, "packages": len(packages), "skipped_entries": skipped})
    for code, note in notes:
        findings.append(_finding(COULDNT, code, _capital(note) + "."))
    if skipped:
        findings.append(_finding(NOTE, "entries_skipped",
                                 "%d entr%s not checked: not pinned to one version, or not from "
                                 "the public registry (git, local folders, links)."
                                 % (skipped, "y" if skipped == 1 else "ies")))
    if not packages:
        findings.append(_finding(NOTE, "no_packages", "No pinned packages found to check."))
    if offline:
        result["skipped"].append("OSV (known malicious packages and vulnerabilities)")
        if packages:
            findings.append(_finding(COULDNT, "offline",
                                     "Offline: %d packages were not checked against OSV."
                                     % len(packages)))
        result["verdict"] = _verdict_of(findings)
        return result
    if not packages:
        result["verdict"] = _verdict_of(findings)
        return result
    try:
        id_lists = osv_querybatch([(eco, normalize_name(eco, n) if eco == "PyPI" else n, v)
                                   for eco, n, v in packages])
        result["checked"].append("OSV")
    except FetchError as err:
        findings.append(_finding(COULDNT, "osv_failed",
                                 "Couldn't check OSV for known malicious or vulnerable packages: %s."
                                 % err))
        result["verdict"] = _verdict_of(findings)
        return result
    all_ids = sorted({i for ids in id_lists for i in ids})
    records, errors = osv_get_vulns(all_ids)
    if errors:
        findings.append(_finding(COULDNT, "osv_details_failed",
                                 "Couldn't read the details of %d OSV record%s (%s)."
                                 % (len(errors), "" if len(errors) == 1 else "s",
                                    ", ".join(sorted(errors)[:5]))))
    for (eco, name, version), ids in zip(packages, id_lists):
        if not ids:
            continue
        vulns = [records[i] for i in ids if i in records]
        missing = [i for i in ids if i not in records]
        summary = summarize_vulns(vulns, eco, name, version)
        for vuln_id in missing:  # details failed: the id alone still tells MAL- apart
            summary.append({"id": vuln_id, "ids": [vuln_id], "summary": "", "severity": None,
                            "severity_source": None, "fixed": None,
                            "malicious": vuln_id.upper().startswith("MAL-"),
                            "affects_all_versions": False})
        bad = [v for v in summary if v["malicious"]]
        rest = [v for v in summary if not v["malicious"]]
        if bad:
            result["malicious"].append({"name": name, "version": version, "ecosystem": eco,
                                        "ids": [v["id"] for v in bad],
                                        "summary": bad[0]["summary"]})
        if rest:
            npm = eco == "npm"
            fixes = [v["fixed"] for v in rest if v["fixed"]]
            worst = max((v["severity"] for v in rest), key=lambda s: SEVERITY_ORDER[s])
            result["vulnerable"].append({
                "name": name, "version": version, "ecosystem": eco, "severity": worst,
                "count": len(rest), "ids": [v["id"] for v in rest],
                "fix": max(fixes, key=lambda f: version_key(f, npm)) if fixes else None,
                "unfixed": sum(1 for v in rest if not v["fixed"]),
                "first": rest[0]["summary"]})
    for bad in result["malicious"]:
        findings.append(_finding(
            STOP, "malicious",
            "%s %s is a known malicious package (%s: %s). %s"
            % (bad["name"], bad["version"], ", ".join(bad["ids"][:3]), bad["summary"] or "no summary",
               STOP_FOOTER)))
    vulnerable = sorted(result["vulnerable"],
                        key=lambda v: (-SEVERITY_ORDER[v["severity"]], v["name"].lower()))
    result["vulnerable"] = vulnerable
    if vulnerable:
        shown = vulnerable if show_all else [v for v in vulnerable
                                             if v["severity"] in ("CRITICAL", "HIGH")]
        counts = {}
        for v in vulnerable:
            counts[v["severity"] or "UNRATED"] = counts.get(v["severity"] or "UNRATED", 0) + 1
        order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNRATED")
        breakdown = ", ".join("%d %s" % (counts[k], k.lower()) for k in order if counts.get(k))
        hidden = len(vulnerable) - len(shown)
        message = "%d package%s with known vulnerabilities (%s)." % (
            len(vulnerable), "" if len(vulnerable) == 1 else "s", breakdown)
        if hidden:
            message += " Showing high and critical only; %d more with --all." % hidden
        details = []
        for v in shown:
            line = "%s %s: %s, %d issue%s (%s)." % (
                v["name"], v["version"], v["severity"] or "unrated", v["count"],
                "" if v["count"] == 1 else "s", ", ".join(v["ids"][:3]))
            if v["fix"]:
                line += " Use %s or later." % v["fix"]
            if v["unfixed"]:
                line += " %d without a fix yet." % v["unfixed"]
            details.append(line)
        findings.append(_finding(REVIEW, "vulnerable", message, details=details))
    if not result["malicious"] and not vulnerable:
        findings.append(_finding(OK, "osv_clean",
                                 "None of the %d packages is on OSV's list of malicious packages "
                                 "or has a known vulnerability." % len(packages)))
    elif not result["malicious"]:
        findings.append(_finding(OK, "osv_not_malicious",
                                 "None of the %d packages is on OSV's list of malicious packages."
                                 % len(packages)))
    result["verdict"] = _verdict_of(findings)
    return result


def _verdict_of(findings):
    level = max((f["level"] for f in findings), key=lambda lv: RANK[lv], default=OK)
    return OK if RANK[level] == 0 else level


# ---------------------------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------------------------

def overall(results):
    """(verdict, exit code, first line) for a list of package and lockfile results."""
    def label(r):
        return r.get("label") or Path(r.get("lockfile", "")).name

    def first(r, level):
        for f in r["findings"]:
            if f["level"] == level:
                return f["message"]
        return ""

    groups = {}
    for r in results:
        groups.setdefault(r["verdict"], []).append(r)
    texts = {STOP: ("must not be installed", "must not be installed"),
             COULDNT: ("couldn't be fully checked", "couldn't be fully checked"),
             WAIT: ("are too fresh to install yet", "to wait on"),
             REVIEW: ("need a look before installing", "to review")}
    verdict = OK
    for level in (STOP, COULDNT, WAIT, REVIEW):
        if groups.get(level):
            verdict = level
            break
    if verdict == OK:
        line = ("OK: %s - nothing found that needs you." % label(results[0]) if len(results) == 1
                else "OK: %d checked, nothing found that needs you." % len(results))
        return verdict, EXIT_CODES[verdict], line
    mine = groups[verdict]
    if len(mine) == 1:
        line = "%s: %s - %s" % (verdict, label(mine[0]), _short(first(mine[0], verdict)))
    else:
        line = "%s: %d of these %s: %s." % (verdict, len(mine), texts[verdict][0],
                                            ", ".join(label(r) for r in mine))
    extra = []
    for level in (STOP, COULDNT, WAIT, REVIEW):
        if level != verdict and RANK[level] < RANK[verdict] and groups.get(level):
            extra.append("%d more %s" % (len(groups[level]), texts[level][1]))
    if extra:
        line = line.rstrip(".") + " (also: " + "; ".join(extra) + ")."
    return verdict, EXIT_CODES[verdict], line


def _short(message, limit=150):
    sentence = re.split(r"(?<=[.!?])\s", message, 1)[0]
    return clean(sentence, limit)


def render_text(report):
    out = [report["summary"], ""]
    for r in report["results"]:
        if "lockfile" in r:
            heading = "%s (%s lockfile, %d pinned package%s)" % (
                r["lockfile"], r.get("kind") or "unknown", r["packages"],
                "" if r["packages"] == 1 else "s")
        else:
            heading = r["label"]
            if r.get("version") and r["version"] != r["spec"].get("requested"):
                heading += " (version %s)" % r["version"]
        out.append(clean(heading))
        ordered = sorted(r["findings"], key=lambda f: -RANK[f["level"]])
        for f in ordered:
            out.append("  %s: %s" % (f["level"], clean(f["message"])))
            for d in f.get("details") or []:
                out.append("      - %s" % clean(d))
        out.append("")
    checked = sorted({c for r in report["results"] for c in r.get("checked", [])})
    skipped = sorted({s for r in report["results"] for s in r.get("skipped", [])})
    if checked:
        out.append("Checked with: %s." % ", ".join(checked))
    if skipped:
        out.append("Not checked: %s." % "; ".join(skipped))
    return "\n".join(out).rstrip() + "\n"


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse exits 2, which here means STOP: use 3 instead
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        sys.exit(3)


def build_parser():
    p = _Parser(prog="check_package.py",
                description="Check packages against live public threat data before installing.",
                epilog="Exit codes: 0 OK, 1 review or wait, 2 STOP, 3 a check couldn't be completed.")
    p.add_argument("packages", nargs="*",
                   help="npm:NAME[@VERSION], pypi:NAME[==VERSION], go:, crates:, gem:, composer:, "
                        "nuget:, maven:")
    p.add_argument("--ecosystem", help="registry for names given without a prefix (npm, pypi, ...)")
    p.add_argument("--lockfile", action="append", default=[],
                   help="check every pinned package in a lockfile (can be repeated)")
    p.add_argument("--all", action="store_true",
                   help="with --lockfile, list every vulnerable package, not only high and critical")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--offline", action="store_true",
                   help="no network: only the name checks run; says what was skipped")
    return p


def _prepare_output():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def _unfinished(err):
    """The finding for one check that stopped on something unexpected (never a traceback)."""
    return _finding(COULDNT, "unexpected_error",
                    "Couldn't finish checking this: it stopped on an unexpected problem (%s)."
                    % err.__class__.__name__)


def main(argv=None):
    """Run the checks. Anything unexpected ends in one calm line and exit code 3, not a traceback."""
    _prepare_output()
    wants = {"json": False}
    try:
        return _main(argv, wants)
    except KeyboardInterrupt:
        problem = "the check was interrupted before it finished"
    except Exception as err:
        problem = ("the check stopped on an unexpected problem (%s) and didn't finish"
                   % err.__class__.__name__)
    line = "%s: %s." % (COULDNT, problem)
    try:
        if wants["json"]:
            sys.stdout.write(json.dumps({"tool": TOOL, "version": "1.0", "verdict": COULDNT,
                                         "exit_code": EXIT_CODES[COULDNT], "summary": line,
                                         "results": []}, indent=2) + "\n")
        else:
            sys.stdout.write(line + "\n")
        sys.stdout.flush()
    except Exception:  # nowhere left to say it: the exit code still does
        pass
    return EXIT_CODES[COULDNT]


def _main(argv, wants):
    args = build_parser().parse_args(argv)
    wants["json"] = args.json
    if not args.packages and not args.lockfile:
        build_parser().error("give at least one package (e.g. npm:express@4.21.2) or --lockfile")
    now = utcnow()
    results = []
    for path in args.lockfile:
        try:
            results.append(check_lockfile(path, offline=args.offline, show_all=args.all))
        except Exception as err:  # one broken check mustn't hide what the others found
            results.append({"lockfile": str(path), "findings": [_unfinished(err)], "packages": 0,
                            "skipped_entries": 0, "malicious": [], "vulnerable": [], "checked": [],
                            "skipped": [], "verdict": COULDNT})
    for text in args.packages:
        try:
            spec = parse_spec(text, args.ecosystem)
        except SpecError as err:
            results.append({"label": clean(text, 80), "spec": {"raw": clean(text, 80)},
                            "findings": [_finding(COULDNT, "bad_spec",
                                                  "Couldn't understand this: %s." % err)],
                            "checked": [], "skipped": [], "verdict": COULDNT, "version": None})
            continue
        try:
            results.append(check_package(spec, offline=args.offline, now=now))
        except Exception as err:
            results.append({"spec": spec.as_dict(), "label": spec.label, "findings": [_unfinished(err)],
                            "checked": [], "skipped": [], "vulnerabilities": [], "registry": None,
                            "verdict": COULDNT, "version": spec.version})
    verdict, code, line = overall(results)
    report = {"tool": TOOL, "version": "1.0", "generated": now.isoformat(), "offline": args.offline,
              "verdict": verdict, "exit_code": code, "summary": line, "results": results}
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, default=str) + "\n")
    else:
        sys.stdout.write(render_text(report))
    return code


if __name__ == "__main__":
    sys.exit(main())
