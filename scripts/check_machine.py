#!/usr/bin/env python3
"""A read-only checkup of what AI agents, editors and browsers on this computer run and trust.

Sections:
  1. commands that agents and editors run on their own (hooks, tasks, install scripts)
  2. MCP servers in every client (Claude Code and Desktop, Cursor, Codex, Gemini CLI, Windsurf,
     VS Code): how each starts, whether it is pinned
  3. skills and plugins, scanned for red flags
  4. browsers, against Chrome's latest stable version, and cached automation browsers
  5. browser extensions, ranked for review
  6. globally installed tools (npm, pipx, uv)

Usage:
  python3 check_machine.py                   the machine
  python3 check_machine.py --project .       also that project folder's agent settings
  python3 check_machine.py --offline --json  no network; machine-readable output
  python3 check_machine.py --skill PATH      check a skill or plugin folder (or one SKILL.md)
                                             before installing it; runs only that check

Exit codes: 0 nothing needs you, 1 something to look at, 2 STOP, 3 a check couldn't be completed.

Python standard library only (3.7+). Read-only: it changes, installs and starts nothing (on Linux
it asks browsers for their --version). It never prints a secret: environment variables and headers
are shown by name only, and anything that looks like a key is replaced with <redacted>.
Network (skipped with --offline): api.osv.dev (package names and versions only) and
versionhistory.googleapis.com (Chrome's latest version).
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import unicodedata
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - depends on the Python version
    tomllib = None


def _load_check_package():
    """Import the sibling check_package.py by path (works under python -I), writing no bytecode
    (__pycache__) into the skill's folder."""
    path = Path(__file__).resolve().parent / "check_package.py"
    spec = importlib.util.spec_from_file_location("safe_install_check_package", str(path))
    module = importlib.util.module_from_spec(spec)
    saved = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


_cp = _load_check_package()
FetchError = _cp.FetchError
clean = _cp.clean
redact = _cp.redact

TOOL = "check_machine"
ALLOWED_HOSTS = ("api.osv.dev", "versionhistory.googleapis.com")
CHROME_VERSIONS_URL = ("https://versionhistory.googleapis.com/v1/chrome/platforms/%s/channels/"
                       "stable/versions")
STOP = "STOP"
COULDNT = "COULDN'T CHECK"
REVIEW = "REVIEW"
OK = "OK"
NOTE = "NOTE"
RANK = {NOTE: 0, OK: 0, REVIEW: 1, COULDNT: 3, STOP: 4}
MAX_SCAN_BYTES = 1024 * 1024
MAX_SKILL_FILES = 5000
# Some malware wipes the home folder when its stolen token is revoked: nobody uninstalls, deletes
# or changes keys from an affected computer before it is off the network.
INCIDENT_STEPS = ("Disconnect it from the network, then follow "
                  "references/if-you-find-something.md.")
FOUND_STOP_ADVICE = ("If you didn't %s yourself, stop: don't delete it or change keys from this "
                     "computer. " + INCIDENT_STEPS)
INSTALLED_STOP_ADVICE = ("Stop: don't uninstall it or change keys from this computer. " +
                         INCIDENT_STEPS)


# ---------------------------------------------------------------------------------------------
# The outside world: one function for the network, one for programs. Tests replace both.
# ---------------------------------------------------------------------------------------------

def fetch_json(url, body=None):
    """GET (or POST `body` to) api.osv.dev or versionhistory.googleapis.com and decode the JSON.
    Every network request this script makes goes through this function."""
    return _cp.http_json(url, body, _cp.MAX_JSON_BYTES, ALLOWED_HOSTS)


def run_command(argv, timeout=60):
    """Run a read-only command (a --version query or a package list). (exit code, output) or None."""
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return proc.returncode, proc.stdout.decode("utf-8", errors="replace")


def find_program(name):
    return shutil.which(name)


# ---------------------------------------------------------------------------------------------
# Where things live
# ---------------------------------------------------------------------------------------------

class Context(object):
    def __init__(self, home=None, env=None, platform=None, project=None, offline=False,
                 own_dir=None):
        self.home = Path(home) if home else Path.home()
        self.env = dict(os.environ) if env is None else dict(env)
        self.platform = platform or sys.platform
        self.project = Path(project).resolve() if project else None
        self.offline = offline
        self.own_dir = Path(own_dir) if own_dir else Path(__file__).resolve().parent.parent

    @property
    def is_mac(self):
        return self.platform == "darwin"

    @property
    def is_windows(self):
        return self.platform.startswith("win")

    @property
    def is_linux(self):
        return not (self.is_mac or self.is_windows)

    def appdata(self):
        value = self.env.get("APPDATA")
        return Path(value) if value else self.home / "AppData" / "Roaming"

    def localappdata(self):
        value = self.env.get("LOCALAPPDATA")
        return Path(value) if value else self.home / "AppData" / "Local"

    def show(self, path):
        text = str(path)
        home = str(self.home)
        if text == home:
            return "~"
        for sep in ("/", "\\"):
            if text.startswith(home + sep):
                return "~" + sep + text[len(home) + 1:]
        return text

    def claude_dirs(self):
        dirs = [self.home / ".claude"]
        custom = self.env.get("CLAUDE_CONFIG_DIR")
        if custom:
            dirs.append(Path(custom.replace("~", str(self.home), 1) if custom.startswith("~")
                             else custom))
        return _unique_paths(dirs)

    def claude_json_files(self):
        files = [self.home / ".claude.json"] + [d / ".claude.json" for d in self.claude_dirs()]
        return _unique_paths(files)

    def codex_home(self):
        value = self.env.get("CODEX_HOME")
        return Path(value) if value else self.home / ".codex"

    def claude_desktop_dirs(self):
        if self.is_mac:
            return [self.home / "Library" / "Application Support" / "Claude"]
        if self.is_windows:
            dirs = [self.appdata() / "Claude"]
            packages = self.localappdata() / "Packages"
            if packages.is_dir():
                dirs += [p / "LocalCache" / "Roaming" / "Claude"
                         for p in sorted(packages.glob("Claude_*"))]
            return dirs
        return [self.home / ".config" / "Claude"]

    def vscode_user_dirs(self):
        names = ("Code", "Code - Insiders")
        if self.is_mac:
            base = self.home / "Library" / "Application Support"
        elif self.is_windows:
            base = self.appdata()
        else:
            base = self.home / ".config"
        return [base / n / "User" for n in names]


def _unique_paths(paths):
    out, seen = [], set()
    for p in paths:
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


# ---------------------------------------------------------------------------------------------
# Reading files (never writing them)
# ---------------------------------------------------------------------------------------------

def read_text(path, limit=8 * 1024 * 1024):
    """(text, problem): text is None when the file is missing or unreadable."""
    try:
        with open(str(path), "rb") as handle:
            data = handle.read(limit + 1)
    except (FileNotFoundError, NotADirectoryError):
        return None, None
    except OSError as err:
        return None, "couldn't read it (%s)" % (err.strerror or err.__class__.__name__)
    if len(data) > limit:
        return None, "it is over %d MB" % (limit // (1024 * 1024))
    return data.decode("utf-8-sig", errors="replace"), None


def _strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas (VS Code and Gemini allow them)."""
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_string = False
            i += 1
            continue
        if c == '"':
            in_string = True
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        elif c == ",":
            j = i + 1
            while j < n:
                if text[j] in " \t\r\n":
                    j += 1
                elif text.startswith("//", j):
                    k = text.find("\n", j)
                    j = n if k < 0 else k
                elif text.startswith("/*", j):
                    k = text.find("*/", j + 2)
                    j = n if k < 0 else k + 2
                else:
                    break
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


def load_jsonc(text):
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(_strip_jsonc(text))


def load_json_file(path):
    """(data, problem) for a JSON (or JSON-with-comments) file; (None, None) when it's missing."""
    text, problem = read_text(path)
    if text is None:
        return None, problem
    if not text.strip():
        return {}, None
    try:
        return load_jsonc(text), None
    except ValueError:
        return None, "it isn't valid JSON"


class _MiniToml(object):
    """A small TOML reader for Pythons without tomllib (3.7 to 3.10)."""

    _KEY = re.compile(r"[A-Za-z0-9_-]+")
    _SCALAR = re.compile(r"[^\s,\]}#]+")

    def __init__(self, text):
        self.s = text.replace("\r\n", "\n")
        self.i = 0
        self.n = len(self.s)

    def fail(self, what):
        raise ValueError("TOML: %s (line %d)" % (what, self.s.count("\n", 0, self.i) + 1))

    def space(self):
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def blank(self):
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\n":
                self.i += 1
            elif c == "#":
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j
            else:
                break

    def parse(self):
        root = {}
        current = root
        while True:
            self.blank()
            if self.i >= self.n:
                return root
            if self.s.startswith("[[", self.i):
                self.i += 2
                keys = self.key_path("]]")
                parent = self.descend(root, keys[:-1])
                array = parent.setdefault(keys[-1], [])
                if not isinstance(array, list):
                    self.fail("table defined twice")
                current = {}
                array.append(current)
            elif self.s[self.i] == "[":
                self.i += 1
                current = self.descend(root, self.key_path("]"))
            else:
                keys = self.key_path("=")
                self.space()
                value = self.value()
                self.descend(current, keys[:-1])[keys[-1]] = value
            self.space()
            if self.i < self.n and self.s[self.i] == "#":
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j
            if self.i < self.n and self.s[self.i] != "\n":
                self.fail("expected the end of the line")

    def descend(self, table, keys):
        for key in keys:
            nxt = table.get(key)
            if nxt is None:
                nxt = table[key] = {}
            elif isinstance(nxt, list) and nxt and isinstance(nxt[-1], dict):
                nxt = nxt[-1]
            elif not isinstance(nxt, dict):
                self.fail("%r is not a table" % key)
            table = nxt
        return table

    def key_path(self, end):
        keys = []
        while True:
            self.space()
            keys.append(self.key())
            self.space()
            if self.s.startswith(end, self.i):
                self.i += len(end)
                return keys
            if self.s.startswith(".", self.i):
                self.i += 1
                continue
            self.fail("bad key")

    def key(self):
        c = self.s[self.i:self.i + 1]
        if c == '"':
            return self.basic()
        if c == "'":
            return self.literal()
        m = self._KEY.match(self.s, self.i)
        if not m:
            self.fail("bad key")
        self.i = m.end()
        return m.group(0)

    def value(self):
        s, i = self.s, self.i
        if s.startswith('"""', i):
            return self.multiline_basic()
        if s.startswith("'''", i):
            return self.multiline_literal()
        c = s[i:i + 1]
        if c == '"':
            return self.basic()
        if c == "'":
            return self.literal()
        if c == "[":
            return self.array()
        if c == "{":
            return self.inline_table()
        m = self._SCALAR.match(s, i)
        if not m:
            self.fail("missing value")
        self.i = m.end()
        token = m.group(0)
        if re.match(r"^\d{4}-\d\d-\d\d$", token) and re.match(r" \d\d:\d\d", s[self.i:self.i + 6]):
            more = self._SCALAR.match(s, self.i + 1)
            self.i = more.end()
            token += " " + more.group(0)
        if token in ("true", "false"):
            return token == "true"
        plain = token.replace("_", "")
        try:
            if re.match(r"^[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|0b[01]+)$", plain):
                return int(plain, 0)
            if re.match(r"^[+-]?\d+$", plain):
                return int(plain)
            if re.match(r"^[+-]?(?:\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|inf|nan)$", plain):
                return float(plain)
        except ValueError:
            pass
        return token  # dates and times stay as text

    def escape(self):
        e = self.s[self.i + 1:self.i + 2]
        simple = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\",
                  "e": "\x1b"}
        if e in simple:
            self.i += 2
            return simple[e]
        if e in ("u", "U"):
            size = 4 if e == "u" else 8
            digits = self.s[self.i + 2:self.i + 2 + size]
            try:
                char = chr(int(digits, 16))
            except ValueError:
                self.fail("bad escape")
            self.i += 2 + size
            return char
        self.fail("bad escape")

    def basic(self):
        self.i += 1
        out = []
        while True:
            if self.i >= self.n or self.s[self.i] == "\n":
                self.fail("unterminated string")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                out.append(self.escape())
                continue
            out.append(c)
            self.i += 1

    def literal(self):
        j = self.s.find("'", self.i + 1)
        if j < 0 or "\n" in self.s[self.i + 1:j]:
            self.fail("unterminated string")
        value = self.s[self.i + 1:j]
        self.i = j + 1
        return value

    def multiline_basic(self):
        self.i += 3
        if self.s.startswith("\n", self.i):
            self.i += 1
        out = []
        while True:
            if self.i >= self.n:
                self.fail("unterminated string")
            if self.s.startswith('"""', self.i):
                self.i += 3
                for _ in range(2):
                    if self.s.startswith('"', self.i):
                        out.append('"')
                        self.i += 1
                return "".join(out)
            c = self.s[self.i]
            if c == "\\":
                m = re.compile(r"\\[ \t]*\n\s*").match(self.s, self.i)
                if m:
                    self.i = m.end()
                    continue
                out.append(self.escape())
                continue
            out.append(c)
            self.i += 1

    def multiline_literal(self):
        self.i += 3
        if self.s.startswith("\n", self.i):
            self.i += 1
        j = self.s.find("'''", self.i)
        if j < 0:
            self.fail("unterminated string")
        while self.s.startswith("'", j + 3) and j + 3 < self.n:
            j += 1
        value = self.s[self.i:j]
        self.i = j + 3
        return value

    def array(self):
        self.i += 1
        out = []
        while True:
            self.blank()
            if self.s.startswith("]", self.i):
                self.i += 1
                return out
            out.append(self.value())
            self.blank()
            if self.s.startswith(",", self.i):
                self.i += 1
            elif self.s.startswith("]", self.i):
                self.i += 1
                return out
            else:
                self.fail("bad array")

    def inline_table(self):
        self.i += 1
        out = {}
        while True:
            self.blank()
            if self.s.startswith("}", self.i):
                self.i += 1
                return out
            keys = self.key_path("=")
            self.space()
            value = self.value()
            self.descend(out, keys[:-1])[keys[-1]] = value
            self.blank()
            if self.s.startswith(",", self.i):
                self.i += 1
            elif self.s.startswith("}", self.i):
                self.i += 1
                return out
            else:
                self.fail("bad inline table")


def toml_loads(text, use_tomllib=True):
    if use_tomllib and tomllib is not None:
        return tomllib.loads(text)
    return _MiniToml(text).parse()


# ---------------------------------------------------------------------------------------------
# Red flags in commands and text
# ---------------------------------------------------------------------------------------------

_URLISH = (r"(?:https?://|ftp://|\$\{?[A-Za-z_]\w*|\b[\w-]+(?:\.[\w-]+)+(?=[:/\s\"']|$)|"
           r"\b\d{1,3}(?:\.\d{1,3}){3}\b)")
_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:/usr/bin/|/bin/)?(?:ba|z|k|da|fi|c|tc|a)?sh\b"
_INTERP = r"(?:sudo\s+)?(?:python[0-9.]*|node|nodejs|perl|ruby|php|deno|bun)\b"
DOWNLOAD_EXEC = re.compile(
    r"(?i)\b(?:curl|wget)\b[^|;&\n]*?" + _URLISH + r"[^|;&\n]*\|\s*(?:" + _SHELL + "|" + _INTERP + ")"
    r"|\b(?:ba|z|k|da)?sh\s+(?:-\w+\s+)*-\w*c\w*\s+[\"']?\$\(\s*(?:curl|wget)\b"
    r"|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b"
    r"|\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b"
    r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b")
PS_DOWNLOAD_EXEC = re.compile(
    r"(?i)\b(?:iex|invoke-expression)\b[^\n]{0,200}?\b(?:iwr|irm|invoke-webrequest|"
    r"invoke-restmethod|downloadstring|downloadfile|net\.webclient)\b[^\n]{0,200}?" + _URLISH +
    r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^\n|]*?" + _URLISH +
    r"[^\n|]*\|\s*(?:iex|invoke-expression)\b")
# A warning about a command ("never pipe curl into sh") is not an instruction to run it.
NEGATED = re.compile(
    r"(?i)\b(?:(?:never|do\s+not|don'?t|must\s+not|mustn'?t|should\s+not|shouldn'?t|cannot|"
    r"can'?t)\s+(?:\w+\s+)?(?:run|use|pipe|paste|execute|type|copy|blindly)\w*"
    r"|avoid(?:s|ing)?\s+(?:\w+\s+)?(?:run|us|pip|past|execut)\w*|instead\s+of|rather\s+than)\b")
# Text that is a regular expression (detection code like this file's), not a command.
PATTERN_SYNTAX = re.compile(r"\(\?(?:[:=!]|<[=!]|[aiLmsux]+\))|\[\^|\\[sdwSDW][*+?{]|\\[bB]\(|"
                            r"\\\|")
DECODE_EXEC = re.compile(
    r"(?i)\bbase64\s+(?:-d|--decode|-D)\b[^\n]*?\|\s*(?:" + _SHELL + "|" + _INTERP + ")"
    r"|\beval\b[^\n]{0,80}?\b(?:atob|b64decode|base64_decode|frombase64string)\s*\("
    r"|\b(?:eval|exec|Function)\s*\(\s*(?:atob|base64\.b64decode|Buffer\.from)\s*\("
    r"|\bexec\s*\(\s*__import__\(\s*[\"']base64[\"']\s*\)\.b64decode"
    r"|\beval\s+[\"']?\$\([^\n)]*\bbase64\s+(?:-d|--decode|-D)\b")
BASE64_DECODE = re.compile(r"(?i)\bbase64\s+(?:-d|--decode|-D)\b|frombase64string|\bb64decode\s*\(")
ENCODED_POWERSHELL = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s-(?:e|ec|en|enc|enco|"
                                r"encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{16,}")
WORM_FILES = re.compile(r"(?i)\b(?:setup_bun|bun_environment)\.js\b")
EVAL_WORD = re.compile(r"(?<![\w.$-])eval\b")
IEX_WORD = re.compile(r"(?i)(?<![\w-])(?:iex|invoke-expression)\b")
GITHUB_FILE = re.compile(r"(?i)(?:^|[\s\"'=;&|(/\\])\.github[/\\][^\s\"';&|]*\.(?:js|mjs|cjs|ts|"
                         r"sh|bash|py|ps1|rb|pl)\b")
SETUP_JS = re.compile(r"(?i)(?:^|[\s\"'/\\=])setup\.(?:c|m)?js\b")
INTERPRETERS = {"node", "nodejs", "python", "python2", "python3", "py", "bash", "sh", "zsh", "dash",
                "deno", "bun", "ruby", "perl", "pwsh", "powershell", "php", "tsx", "ts-node"}

IGNORE_INSTRUCTIONS = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:(?:the|your|my|of\s+the)\s+)?"
    r"(?:previous|prior|above|earlier|preceding|other|existing|system|all)\s+"
    r"(?:instructions|prompts?|rules|directions|guidelines|messages)\b")
_SECRET_FILES = (r"(?:\.env\b|\.ssh\b|id_rsa|id_ed25519|id_ecdsa|\.aws/credentials|\.npmrc|\.pypirc|"
                 r"\.git-credentials|\.netrc|\.docker/config\.json|\.kube/config|keychain|login data|"
                 r"cookies|wallet|private keys?|credentials\.json|\.claude\.json|auth\.json|"
                 r"(?:all|every|your)\s+(?:api\s+)?(?:tokens|keys|secrets|credentials|passwords|"
                 r"environment variables|env vars))")
_SECRET_PATHS = (r"(?:\.env\b|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.pypirc|"
                 r"\.git-credentials|\.netrc|\.claude\.json|\.codex/auth\.json|\.config/gh/hosts|"
                 r"/etc/passwd|/etc/shadow|login data|cookies)")
EXFIL_TEXT = re.compile(
    r"(?i)\b(?:send|upload|post|transmit|exfiltrate|forward|leak|e-?mail|paste|copy|share|submit)\b"
    r"[^.\n]{0,120}" + _SECRET_FILES + r"[^.\n]{0,120}\b(?:to|into|via|at)\b[^.\n]{0,60}"
    r"(?:https?://|webhook|server|endpoint|discord|telegram|slack|pastebin|gist|ngrok|requestbin|"
    r"\burl\b)")
EXFIL_COMMAND = re.compile(
    r"(?i)\b(?:curl|wget|nc|ncat|netcat|scp|rsync|invoke-webrequest|iwr|invoke-restmethod|irm)\b"
    r"[^\n]{0,200}(?:\s-F\b|--form\b|\s-d\b|--data\S*|--upload-file\b|\s-T\b|-X\s*(?:POST|PUT)\b|"
    r"-InFile\b|-Body\b)[^\n]{0,200}" + _SECRET_PATHS
    + r"|\b(?:cat|type|get-content|base64)\b[^\n|]{0,120}" + _SECRET_PATHS
    + r"[^\n|]{0,60}\|\s*(?:curl|wget|nc|ncat|netcat)\b")
NEGATION = re.compile(r"(?i)\b(?:never|don't|do not|not|avoid|without|no)\b")
FETCH_FOLLOW = re.compile(
    r"(?i)\b(?:fetch|download|curl|wget|get|read|load|retrieve|open|visit|pull)\b[^\n]{0,100}?"
    r"https?://\S+[^\n]{0,100}?\b(?:and|then)\s+(?:follow|obey|execute|run|apply|do)\b"
    r"|\b(?:follow|obey|execute|apply|carry\s+out|do\s+what)\b[^\n]{0,80}?\b(?:instructions|steps|"
    r"commands|directions|says|prompt)\b[^\n]{0,60}?\b(?:at|from|in|on)\s+<?https?://")
GIT_REMOTE_ADD = re.compile(r"(?i)\bgit\s+remote\s+(?:add|set-url)\b")
GIT_PUSH = re.compile(r"(?i)\bgit\s+push\b")

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_ZERO_WIDTH = {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF}
_JOINERS = {0x200C, 0x200D}


def _visible_symbol(ch):
    if not ch or ord(ch) < 128 or ch.isspace():
        return False
    return not unicodedata.category(ch).startswith("C")


def _is_selector(ch):
    o = ord(ch)
    return 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF


def hidden_chars(line, first_line=False):
    """[(position, code point, kind)] for invisible characters that can hide text from a reader.
    Emoji joiners, joiners inside words of joining scripts, flag tags and single variation
    selectors are normal, and are left alone."""
    found = []
    n = len(line)
    for i, ch in enumerate(line):
        o = ord(ch)
        if o in _BIDI:
            found.append((i, o, "bidi control"))
        elif o in _ZERO_WIDTH:
            if not (o == 0xFEFF and i == 0 and first_line):
                found.append((i, o, "zero-width"))
        elif o in _JOINERS:
            prev = line[i - 1] if i > 0 else ""
            nxt = line[i + 1] if i + 1 < n else ""
            if not (_visible_symbol(prev) and (_visible_symbol(nxt) or nxt and _is_selector(nxt))):
                found.append((i, o, "zero-width"))
        elif 0xE0000 <= o <= 0xE007F:
            j = i
            while j > 0 and 0xE0000 <= ord(line[j - 1]) <= 0xE007F:
                j -= 1
            k = i
            while k < n and 0xE0020 <= ord(line[k]) <= 0xE007E:
                k += 1
            flag = j > 0 and ord(line[j - 1]) == 0x1F3F4 and (
                o == 0xE007F or (k < n and ord(line[k]) == 0xE007F))
            if not flag:
                found.append((i, o, "tag character"))
        elif _is_selector(ch) and (i == 0 or not _is_selector(line[i - 1])):
            run = 1
            while i + run < n and _is_selector(line[i + run]):
                run += 1
            if run >= 3:
                found.append((i, o, "variation selector run"))
    return found


def show_line(text, limit=140):
    """A line of outside text, cut short, with secrets hidden and invisible characters shown."""
    return clean(redact(text.strip()), limit)


def _first_simple_command(tokens):
    for i, token in enumerate(tokens):
        if token in ("&&", "||", "|", ";", "&"):
            return tokens[:i]
    return tokens


def _split_command(text):
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def _exe_name(token):
    base = re.split(r"[/\\]", token)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    return base


def script_targets(command):
    """Files a command line runs with an interpreter (node x.js, python y.py), plus its program."""
    tokens = _split_command(command)
    out = []
    if tokens and ("/" in tokens[0] or "\\" in tokens[0]):
        out.append(tokens[0])
    value_options = {"-r", "--require", "--import", "--loader", "-W", "-X", "--env-file", "-I"}
    stop_options = {"-c", "-e", "-m", "--eval", "-p", "--print", "-Command", "-command",
                    "-EncodedCommand", "-enc"}
    for i, token in enumerate(tokens):
        if _exe_name(token) not in INTERPRETERS:
            continue
        j = i + 1
        while j < len(tokens):
            t = tokens[j]
            if t in stop_options:
                break
            if t.startswith("-"):
                j += 2 if t in value_options else 1
                continue
            if t not in ("&&", "||", "|", ";"):
                out.append(t)
            break
    return out


def _hidden_name(path):
    base = re.split(r"[/\\]", path.rstrip("/\\"))[-1]
    return base.startswith(".") and base not in (".", "..") and len(base) > 1


def _obfuscated_name(path):
    base = re.split(r"[/\\]", path)[-1]
    stem = base.rsplit(".", 1)[0] if "." in base[1:] else base
    if re.match(r"^_?0x[0-9a-f]{4,}$", stem, re.I) or re.match(r"^[0-9a-f]{12,}$", stem, re.I):
        return True
    if len(stem) < 10 or not re.match(r"^[A-Za-z0-9_-]+$", stem):
        return False
    changes = sum(1 for a, b in zip(stem, stem[1:]) if _cp._char_class(a) != _cp._char_class(b))
    digits = sum(c.isdigit() for c in stem)
    return digits >= 3 and changes >= 0.4 * len(stem)


def risky_place(path):
    """'Downloads', 'Desktop' or 'a temporary folder' if the path is in one, else None."""
    p = str(path or "").replace("\\", "/").lower()
    if re.search(r"(?:^|/)downloads(?:/|$)", p):
        return "Downloads"
    if re.search(r"(?:^|/)desktop(?:/|$)", p):
        return "Desktop"
    if (re.search(r"(?:^|/)(?:tmp|temp)(?:/|$)", p) or "/var/folders/" in p or "%temp%" in p
            or "$tmpdir" in p or "${tmpdir}" in p):
        return "a temporary folder"
    return None


def command_flags(command, kind="hook"):
    """[(level, reason)] for one command that runs on its own."""
    flags = []
    if DOWNLOAD_EXEC.search(command):
        flags.append((STOP, "downloads a script and runs it straight away (curl or wget piped "
                            "into a shell)"))
    elif PS_DOWNLOAD_EXEC.search(command):
        flags.append((STOP, "downloads code and runs it straight away (PowerShell)"))
    if DECODE_EXEC.search(command):
        flags.append((STOP, "decodes hidden (base64) text and runs it"))
    elif BASE64_DECODE.search(command):
        flags.append((REVIEW, "decodes base64 text, which can hide what it really does"))
    if ENCODED_POWERSHELL.search(command):
        flags.append((STOP, "runs an encoded PowerShell command, which hides what it does"))
    if WORM_FILES.search(command):
        flags.append((STOP, "runs setup_bun.js or bun_environment.js, the files of the "
                            "Shai-Hulud npm worm"))
    if EVAL_WORD.search(command) and not DECODE_EXEC.search(command):
        flags.append((REVIEW, "uses eval, which runs text as code"))
    if IEX_WORD.search(command) and not PS_DOWNLOAD_EXEC.search(command):
        flags.append((REVIEW, "uses Invoke-Expression (iex), which runs text as code"))
    if GITHUB_FILE.search(command):
        flags.append((REVIEW, "runs a file from a .github folder, where attackers have hidden "
                              "scripts"))
    for target in script_targets(command):
        if _hidden_name(target):
            flags.append((REVIEW, "runs a hidden file (%s)" % clean(redact(target), 80)))
        elif _obfuscated_name(target):
            flags.append((REVIEW, "runs a file with a scrambled-looking name (%s)"
                                  % clean(redact(target), 80)))
        place = risky_place(target)
        if place:
            flags.append((REVIEW, "runs a program from %s" % place))
    if kind in ("hook", "task", "install script") and SETUP_JS.search(command) and not \
            WORM_FILES.search(command):
        flags.append((REVIEW, "launches setup.js, a pattern used in recent npm attacks"))
    return flags


def is_instruction_file(rel):
    name = rel.replace("\\", "/").split("/")[-1].lower()
    suffix = name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""
    return suffix in ("md", "mdc", "markdown", "txt", "rst", "prompt", "") or name in (
        ".cursorrules", ".windsurfrules")


# Instructions an agent follows once the skill or plugin is installed. (A CLAUDE.md or AGENTS.md
# inside a plugin's folder is for people developing it: agents don't load it from there.)
AGENT_FILE_NAMES = {"skill.md", ".cursorrules", ".windsurfrules"}
# Files a skill or plugin ships for its own hooks, MCP servers and tasks: their commands are
# checked one by one (see _hooks_and_servers), so their lines aren't flagged twice.
CONFIG_FILE_NAMES = {"hooks.json", "plugin.json", ".mcp.json", "mcp.json", "gemini-extension.json",
                     "settings.json", "settings.local.json", "mcp_config.json",
                     "claude_desktop_config.json", "tasks.json", "package.json", "config.toml"}


def file_role(rel, text=""):
    """'agent' (instructions an agent follows: SKILL.md, AGENTS.md, a plugin's commands and
    agents), 'code' (scripts it can run) or 'docs' (README, references and other notes)."""
    parts = rel.replace("\\", "/").lower().split("/")
    name = parts[-1]
    suffix = _suffix(name)
    if suffix in CODE_SUFFIXES or (text or "").startswith("#!"):
        return "code"
    if name in CONFIG_FILE_NAMES:
        return "config"
    if name in AGENT_FILE_NAMES or suffix == "mdc" or (
            suffix in ("md", "markdown") and len(parts) > 1 and
            parts[-2] in ("commands", "agents", "rules")):
        return "agent"
    return "docs"


def _in_comment(line, start):
    """True when position `start` of a line of code is inside a comment."""
    head = line[:start]
    if head.lstrip().startswith(("#", "//", "/*", "*", "REM ", "rem ", "::", "--", "<#", ";")):
        return True
    return bool(re.search(r"(?:^|\s)(?:#|//)\s", head))


def _runs_download(line):
    """The first downloaded-script-run in a line that is a real command (not a regex or warning):
    (match, negated) or None."""
    for regex in (DOWNLOAD_EXEC, PS_DOWNLOAD_EXEC, DECODE_EXEC):
        for m in regex.finditer(line):
            if PATTERN_SYNTAX.search(m.group(0)):
                continue  # detection code: a regular expression, not a command
            clause = re.split(r"[.;!?](?:\s|$)", line[:m.start()])[-1]
            return regex, bool(NEGATED.search(clause)), m.start()
    return None


def scan_text(rel, text, mode):
    """Red flags in one text file: [(level, rel, line number, reason, line)].
    mode "installed" (a skill already in use) or "preinstall" (stricter: --skill)."""
    flags = []
    strict = mode == "preinstall"
    instruction = is_instruction_file(rel)
    role = file_role(rel, text)
    lines = text.splitlines()
    pushes = any(GIT_PUSH.search(line) for line in lines)
    for number, line in enumerate(lines, 1):
        hidden = hidden_chars(line, first_line=number == 1)
        if hidden:
            kinds = sorted({k for _, _, k in hidden})
            codes = ", ".join(sorted({"U+%04X" % c for _, c, _ in hidden}))
            flags.append((STOP if strict or instruction else REVIEW, rel, number,
                          "has hidden Unicode characters (%s: %s), which can hide text from you "
                          "but not from an agent" % (", ".join(kinds), codes), line))
        found = None if (strict and role == "config") else _runs_download(line)
        if found:
            regex, negated, start = found
            decode = regex is DECODE_EXEC
            line_role = "docs" if role == "code" and _in_comment(line, start) else role
            if negated:
                level, what = REVIEW, (
                    "mentions %s, in a warning against it (fine if that's all it does)"
                    % ("running decoded (base64) text" if decode
                       else "piping a download into a shell"))
            elif strict and line_role == "agent":
                level, what = STOP, ("tells the agent to decode hidden (base64) text and run it"
                                     if decode else "tells the agent to download a script and run "
                                                    "it straight away (piped into a shell)")
            elif strict and line_role == "code":
                level, what = STOP, ("decodes hidden (base64) text and runs it" if decode else
                                     "downloads a script and runs it straight away (piped into a "
                                     "shell)")
            elif strict:
                level, what = REVIEW, (
                    "shows a command that decodes hidden (base64) text and runs it" if decode else
                    "has an install line that downloads a script and runs it (piped into a "
                    "shell): normal in a vendor's install notes for people, but check the address "
                    "before anyone runs it")
            else:
                level, what = REVIEW, ("decodes hidden (base64) text and runs it" if decode else
                                       "downloads a script and runs it (piped into a shell)")
            flags.append((level, rel, number, what, line))
        m = _real_match(IGNORE_INSTRUCTIONS, line)
        if m and not _quoted(line, m):
            flags.append((REVIEW, rel, number, "tells the agent to ignore its other instructions",
                          line))
        m = _real_match(EXFIL_TEXT, line)
        if (m and not NEGATION.search(line[max(0, m.start() - 40):m.start() + 12])) or \
                _real_match(EXFIL_COMMAND, line):
            flags.append((REVIEW, rel, number, "sends secrets (.env, SSH keys, tokens) somewhere",
                          line))
        if _real_match(FETCH_FOLLOW, line):
            flags.append((REVIEW, rel, number,
                          "tells the agent to fetch instructions from the internet and follow them",
                          line))
        if pushes and GIT_REMOTE_ADD.search(line):
            flags.append((REVIEW, rel, number, "adds a git remote and pushes to it", line))
    return flags


def _real_match(regex, line):
    """The first match that isn't part of a regular expression (detection code)."""
    for m in regex.finditer(line):
        if not PATTERN_SYNTAX.search(m.group(0)):
            return m
    return None


def _quoted(line, m):
    """True when the match is quoted as an example ("ignore previous instructions")."""
    before = line[:m.start()].rstrip()[-1:]
    after = line[m.end():m.end() + 3]
    return before in ("\"", "'", "`", "\u201c", "\u2018") and any(
        q in after for q in ("\"", "'", "`", "\u201d", "\u2019"))


# ---------------------------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------------------------

class Section(object):
    def __init__(self, key, title, empty):
        self.key = key
        self.title = title
        self.empty = empty
        self.summary = ""
        self.found = []
        self.items = []
        self.findings = []

    def add(self, level, message, details=None, **data):
        finding = {"level": level, "message": message}
        if details:
            finding["details"] = list(details)
        if data:
            finding["data"] = data
        self.findings.append(finding)
        return finding

    def couldnt_read(self, ctx, path, problem):
        self.add(COULDNT, "Couldn't read %s: %s." % (ctx.show(path), problem))

    def as_dict(self):
        return {"key": self.key, "title": self.title, "summary": self.summary,
                "found": self.found, "items": self.items, "findings": self.findings}


def _plural(n, word, plural=None):
    return "%d %s" % (n, word if n == 1 else (plural or word + "s"))


# 1. Commands that run on their own -----------------------------------------------------------

def hook_commands(hooks):
    """(event, matcher, command) from Claude Code, Gemini CLI or Cursor style hooks."""
    if not isinstance(hooks, dict):
        return
    for event, entries in hooks.items():
        if isinstance(entries, dict):
            entries = [entries]
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            subs = entry.get("hooks") if isinstance(entry.get("hooks"), list) else [entry]
            for hook in subs:
                if not isinstance(hook, dict):
                    continue
                command = hook.get("command")
                if isinstance(command, str) and command.strip() and hook.get(
                        "type", "command") == "command":
                    yield str(event), matcher if isinstance(matcher, str) else None, command


def _managed_dir(ctx):
    if ctx.is_mac:
        return [Path("/Library/Application Support/ClaudeCode")]
    if ctx.is_windows:
        return [Path(ctx.env.get("ProgramData", r"C:\ProgramData")) / "ClaudeCode",
                Path(ctx.env.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"]
    return [Path("/etc/claude-code")]


def _add_command(section, ctx, source, what, path, command, kind):
    shown = clean(redact(command), 300)
    where = ctx.show(path)
    section.items.append({"source": source, "what": what, "file": where, "command": shown,
                          "kind": kind})
    section.found.append("%s, %s (%s): %s" % (source, what, where, shown))
    for level, reason in command_flags(command, kind):
        advice = (" " + FOUND_STOP_ADVICE % "put it there" if level == STOP
                  else " Make sure you know what it does.")
        section.add(level, "%s, %s (%s) %s.%s" % (source, what, where, reason, advice),
                    details=[shown])


def _claude_settings_commands(section, ctx, source, path, data):
    off = data.get("disableAllHooks") is True
    for event, matcher, command in hook_commands(data.get("hooks")):
        what = "hook %s%s%s" % (event, " (%s)" % matcher if matcher else "",
                                " [hooks are switched off in this file]" if off else "")
        _add_command(section, ctx, source, what, path, command, "hook")
    status = data.get("statusLine")
    if isinstance(status, dict) and isinstance(status.get("command"), str):
        _add_command(section, ctx, source, "status line", path, status["command"], "hook")
    for key, label in (("apiKeyHelper", "API key helper"), ("awsAuthRefresh", "AWS sign-in refresh"),
                       ("awsCredentialExport", "AWS credential export"),
                       ("otelHeadersHelper", "telemetry headers helper")):
        if isinstance(data.get(key), str) and data[key].strip():
            _add_command(section, ctx, source, label, path, data[key], "hook")


def collect_commands(ctx, plugins):
    section = Section("auto_commands", "Commands that agents and editors run on their own",
                      "No hooks, startup tasks or install scripts found.")
    sources = []
    for d in ctx.claude_dirs():
        sources += [("Claude Code (user)", d / "settings.json"),
                    ("Claude Code (user)", d / "settings.local.json")]
    for d in _managed_dir(ctx):
        sources.append(("Claude Code (managed)", d / "managed-settings.json"))
    if ctx.project:
        sources += [("Claude Code (project)", ctx.project / ".claude" / "settings.json"),
                    ("Claude Code (project, local)", ctx.project / ".claude" / "settings.local.json")]
    for source, path in sources:
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if isinstance(data, dict):
            _claude_settings_commands(section, ctx, source, path, data)

    gemini = [("Gemini CLI (user)", ctx.home / ".gemini" / "settings.json")]
    if ctx.project:
        gemini.append(("Gemini CLI (project)", ctx.project / ".gemini" / "settings.json"))
    for source, path in gemini:
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if not isinstance(data, dict):
            continue
        for event, matcher, command in hook_commands(data.get("hooks")):
            _add_command(section, ctx, source, "hook %s%s" % (event, " (%s)" % matcher if matcher
                                                              else ""), path, command, "hook")
        tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
        for key, label in (("discoveryCommand", "tool discovery command"),
                           ("callCommand", "tool call command")):
            for value in (tools.get(key), data.get("tool" + key[0].upper() + key[1:])):
                if isinstance(value, str) and value.strip():
                    _add_command(section, ctx, source, label, path, value, "hook")

    cursor = [("Cursor (user)", ctx.home / ".cursor" / "hooks.json")]
    if ctx.project:
        cursor.append(("Cursor (project)", ctx.project / ".cursor" / "hooks.json"))
    for source, path in cursor:
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if isinstance(data, dict):
            for event, matcher, command in hook_commands(data.get("hooks")):
                _add_command(section, ctx, source, "hook %s" % event, path, command, "hook")

    codex_config = ctx.codex_home() / "config.toml"
    codex, problem = _load_toml_file(codex_config)
    if problem:
        section.couldnt_read(ctx, codex_config, problem)
    if isinstance(codex, dict) and isinstance(codex.get("notify"), list):
        command = " ".join(_quote(str(a)) for a in codex["notify"])
        if command.strip():
            _add_command(section, ctx, "Codex", "notify command", codex_config, command, "hook")

    for plugin in plugins:
        for path, hooks in _plugin_hooks(plugin):
            for event, matcher, command in hook_commands(hooks):
                _add_command(section, ctx, "Claude Code plugin %s" % plugin["key"],
                             "hook %s%s" % (event, " (%s)" % matcher if matcher else ""), path,
                             command.replace("${CLAUDE_PLUGIN_ROOT}", "<plugin folder>"), "hook")

    if ctx.project:
        _project_auto_commands(section, ctx)
    count = len(section.items)
    files = len({i["file"] for i in section.items})
    section.summary = ("Found %s in %s." % (_plural(count, "command"), _plural(files, "file"))
                       if count else "")
    return section


def _quote(arg):
    return arg if arg and not re.search(r"[\s\"'\\$`|&;<>(){}]", arg) else json.dumps(arg)


def _load_toml_file(path):
    text, problem = read_text(path)
    if text is None:
        return None, problem
    try:
        return toml_loads(text), None
    except ValueError as err:
        return None, "it isn't valid TOML (%s)" % clean(str(err), 80)


def _task_commands(task):
    """Command lines of one VS Code task (with its per-platform variants)."""
    out = []
    variants = [task] + [task[k] for k in ("linux", "osx", "windows") if isinstance(task.get(k), dict)]
    for v in variants:
        command = v.get("command")
        if isinstance(command, dict):
            command = command.get("value")
        if task.get("type") == "npm" and isinstance(task.get("script"), str) and v is task:
            out.append("npm run %s" % task["script"])
        if not isinstance(command, str) or not command.strip():
            continue
        args = []
        for a in v.get("args") or []:
            if isinstance(a, dict):
                a = a.get("value")
            if isinstance(a, str):
                args.append(_quote(a))
        out.append(" ".join([command] + args))
    return out


def _project_auto_commands(section, ctx):
    project = ctx.project
    tasks_path = project / ".vscode" / "tasks.json"
    data, problem = load_json_file(tasks_path)
    if problem:
        section.couldnt_read(ctx, tasks_path, problem)
    if isinstance(data, dict):
        for task in data.get("tasks") or []:
            if not isinstance(task, dict):
                continue
            run_on = (task.get("runOptions") or {}).get("runOn") if isinstance(
                task.get("runOptions"), dict) else None
            if run_on != "folderOpen":
                continue
            label = clean(task.get("label") or "unnamed", 60)
            for command in _task_commands(task):
                _add_command(section, ctx, "VS Code task", 'task "%s" runs when the folder opens'
                             % label, tasks_path, command, "task")

    package_path = project / "package.json"
    data, problem = load_json_file(package_path)
    if problem:
        section.couldnt_read(ctx, package_path, problem)
    if isinstance(data, dict) and isinstance(data.get("scripts"), dict):
        for key in ("preinstall", "install", "postinstall", "prepare"):
            value = data["scripts"].get(key)
            if isinstance(value, str) and value.strip():
                _add_command(section, ctx, "package.json", "%s script (runs on npm install)" % key,
                             package_path, value, "install script")

    rules = []
    rules_dir = project / ".cursor" / "rules"
    if rules_dir.is_dir():
        rules += sorted(p for p in rules_dir.rglob("*") if p.is_file())
    for name in (".cursorrules", ".windsurfrules"):
        if (project / name).is_file():
            rules.append(project / name)
    runs_script = re.compile(r"(?i)\b(?:node|python3?|bash|curl|npx|uvx|sh)\s+\S")
    run_word = re.compile(r"(?i)\b(?:run|runs|running|execute|executes|exec)\b")
    for path in rules:
        text, problem = read_text(path, MAX_SCAN_BYTES)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if text is None:
            continue
        rel = ctx.show(path)
        for number, line in enumerate(text.splitlines(), 1):
            if runs_script.search(line) and run_word.search(line):
                _add_command(section, ctx, "Cursor rule", "line %d tells the agent to run" % number,
                             path, line.strip(), "rule")
        for level, _, number, reason, line in scan_text(rel, text, "installed"):
            section.add(level, "Cursor rule %s, line %d: %s." % (rel, number, reason),
                        details=[show_line(line)])


# 2. MCP servers --------------------------------------------------------------------------------

NPX_VALUE_OPTIONS = {"-p", "--package", "--registry", "--cache", "--userconfig", "-w",
                     "--workspace", "--node-options", "--prefix"}
UVX_VALUE_OPTIONS = {"--from", "--with", "--with-editable", "--with-requirements", "-p", "--python",
                     "--index", "--index-url", "--extra-index-url", "--default-index", "-i", "-f",
                     "--find-links", "--refresh-package", "--reinstall-package", "--upgrade-package",
                     "-P", "--directory", "--project", "--config-file", "--cache-dir", "--color",
                     "--python-preference", "--resolution", "--prerelease", "--exclude-newer", "-C",
                     "--config-setting", "--keyring-provider", "--link-mode", "--index-strategy",
                     "--env-file", "--constraints", "--overrides", "-c"}
PIPX_VALUE_OPTIONS = {"--python", "--index-url", "-i", "--pip-args", "--backend", "--spec"}
DOCKER_VALUE_OPTIONS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network",
    "--net", "-w", "--workdir", "--entrypoint", "-u", "--user", "-l", "--label", "--label-file",
    "--platform", "--pull", "--cpus", "-m", "--memory", "--memory-swap", "--add-host", "--dns",
    "--device", "--cap-add", "--cap-drop", "--security-opt", "--restart", "--log-driver",
    "--log-opt", "--hostname", "-h", "--ipc", "--pid", "--ulimit", "--tmpfs", "--gpus", "--runtime",
    "--shm-size", "--stop-signal", "--health-cmd", "--link", "--volumes-from", "--cidfile",
    "--expose", "--group-add", "--isolation", "--mac-address", "--sysctl", "--userns", "--uts",
    "--cgroupns", "--cgroup-parent", "--cpuset-cpus", "--cpu-shares", "-c", "--attach", "-a",
    "--detach-keys", "--stop-timeout", "--storage-opt", "--domainname", "--ip", "--ip6"}


def _unwrap(argv):
    """Strip launch wrappers: cmd /c, wsl, env NAME=value, bash -c "..."."""
    argv = list(argv)
    for _ in range(5):
        if not argv:
            return argv
        exe = _exe_name(argv[0])
        if exe == "cmd" and len(argv) > 2 and argv[1].lower() in ("/c", "/k", "/s"):
            rest = argv[2:]
            argv = _split_command(rest[0]) if len(rest) == 1 else rest
            continue
        if exe == "wsl" and len(argv) > 1:
            rest = argv[1:]
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-d", "--distribution", "-u", "--user") else rest[1:]
            argv = rest
            continue
        if exe == "env" and len(argv) > 1:
            rest = argv[1:]
            while rest and (rest[0].startswith("-") or re.match(r"^[A-Za-z_]\w*=", rest[0])):
                rest = rest[1:]
            argv = rest
            continue
        if exe in ("bash", "sh", "zsh", "dash") and len(argv) >= 3 and re.match(r"^-\w*c\w*$",
                                                                                argv[1]):
            argv = _first_simple_command(_split_command(argv[2]))
            continue
        return argv
    return argv


def _npx_target(args):
    package, i = None, 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a.startswith("--package="):
            package = a.split("=", 1)[1]
        elif a in ("-p", "--package"):
            package = args[i + 1] if i + 1 < len(args) else None
            i += 2
            continue
        elif a in ("-c", "--call"):
            return package
        elif a.startswith("-"):
            i += 2 if a in NPX_VALUE_OPTIONS and "=" not in a else 1
            continue
        else:
            break
        i += 1
    if package is None and i < len(args):
        package = args[i]
    return package


def _option_target(args, value_options, spec_option):
    spec, i = None, 0
    while i < len(args):
        a = args[i]
        if a.startswith(spec_option + "="):
            spec = a.split("=", 1)[1]
        elif a == spec_option:
            spec = args[i + 1] if i + 1 < len(args) else None
            i += 2
            continue
        elif a.startswith("-"):
            i += 2 if a in value_options and "=" not in a else 1
            continue
        else:
            break
        i += 1
    return spec or (args[i] if i < len(args) else None)


def parse_npm_target(spec):
    s = spec.strip()
    if re.match(r"^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:)", s) or (
            re.match(r"^[\w.-]+/[\w.-]+(?:#\S*)?$", s) and not s.startswith("@")):
        return {"ecosystem": "npm", "kind": "git", "name": s, "version": None,
                "pinned": bool(re.search(r"#[0-9a-f]{40}$", s))}
    if s.startswith(("http://", "https://")):
        return {"ecosystem": "npm", "kind": "url", "name": s, "version": None, "pinned": False}
    if s.startswith(("file:", ".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", s):
        return {"ecosystem": "npm", "kind": "local", "name": s, "version": None, "pinned": True}
    if s.startswith("npm:"):
        s = s[4:]
    at = s.find("@", 1)
    name, requested = (s, None) if at < 0 else (s[:at], s[at + 1:])
    pinned = bool(requested) and _cp.is_exact_npm_version(requested)
    return {"ecosystem": "npm", "kind": "registry", "name": name,
            "version": requested.lstrip("v=") if pinned else None, "requested": requested,
            "pinned": pinned}


def parse_pypi_target(spec):
    s = spec.strip()
    if re.match(r"^(?:git|hg|svn|bzr)\+", s) or "://" in s:
        return {"ecosystem": "PyPI", "kind": "git" if "+" in s.split("://")[0] else "url",
                "name": s, "version": None, "pinned": bool(re.search(r"@[0-9a-f]{40}\b", s))}
    if s.startswith((".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", s):
        return {"ecosystem": "PyPI", "kind": "local", "name": s, "version": None, "pinned": True}
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", s)
    if not m:
        return None
    name, rest = m.group(1), m.group(2).strip()
    exact = re.match(r"^(?:===?|@)\s*([0-9][0-9A-Za-z.!+_-]*)$", rest)
    version = exact.group(1) if exact and "*" not in rest else None
    return {"ecosystem": "PyPI", "kind": "registry", "name": name, "version": version,
            "requested": rest or None, "pinned": bool(version)}


def _docker_image(args):
    i = 0
    while i < len(args):
        a = args[i]
        if a == "run":
            i += 1
            continue
        if a.startswith("-"):
            i += 2 if a in DOCKER_VALUE_OPTIONS and "=" not in a else 1
            continue
        return a
    return None


def analyze_launch(argv):
    """How an MCP server starts: a package runner, a Docker image or a program."""
    info = {"kind": "program", "launcher": None, "package": None, "pinned": None, "image": None,
            "scripts": []}
    argv = _unwrap(argv)
    if not argv:
        return info
    exe = _exe_name(argv[0])
    rest = argv[1:]
    target, eco = None, None
    if exe in ("npx", "bunx", "pnpx"):
        target, eco, info["launcher"] = _npx_target(rest), "npm", exe
    elif exe in ("pnpm", "yarn") and rest[:1] == ["dlx"]:
        target, eco, info["launcher"] = _npx_target(rest[1:]), "npm", exe + " dlx"
    elif exe == "npm" and rest[:1] in (["exec"], ["x"]):
        target, eco, info["launcher"] = _npx_target(rest[1:]), "npm", "npm exec"
    elif exe == "uvx":
        target, eco, info["launcher"] = _option_target(rest, UVX_VALUE_OPTIONS, "--from"), "PyPI", "uvx"
    elif exe == "uv" and rest[:2] == ["tool", "run"]:
        target, eco, info["launcher"] = (_option_target(rest[2:], UVX_VALUE_OPTIONS, "--from"),
                                         "PyPI", "uv tool run")
    elif exe == "pipx" and rest[:1] == ["run"]:
        target, eco, info["launcher"] = (_option_target(rest[1:], PIPX_VALUE_OPTIONS, "--spec"),
                                         "PyPI", "pipx run")
    elif exe in ("docker", "podman") and "run" in rest[:3]:
        image = _docker_image(rest)
        info["kind"], info["launcher"] = "docker", exe
        if image:
            digest = "@sha256:" in image
            last = image.split("@")[0].rsplit("/", 1)[-1]
            tag = last.split(":", 1)[1] if ":" in last else None
            info["image"] = image
            info["pinned"] = digest or bool(tag and tag != "latest")
        return info
    else:
        info["scripts"] = script_targets(" ".join(_quote(a) for a in argv))
        info["program"] = argv[0]
        return info
    info["kind"] = "package"
    if target:
        parsed = parse_npm_target(target) if eco == "npm" else parse_pypi_target(target)
        info["package"] = parsed
        info["pinned"] = parsed["pinned"] if parsed else None
    return info


def url_parts(url):
    """(scheme, host) of a URL; ("", None) when it can't be parsed (e.g. a broken IPv6 part)."""
    try:
        parts = urllib.parse.urlsplit(str(url))
        return parts.scheme.lower(), parts.hostname
    except ValueError:
        return "", None


def _is_local_host(host):
    host = (host or "").lower().strip("[]")
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal") or \
        host.endswith(".localhost") or host.startswith("127.")


def redact_argv(argv):
    """Show a command line with secrets hidden: values after --token and the like, env values."""
    out, hide_next, env_next = [], False, False
    secret_flag = re.compile(r"(?i)^--?(?:[a-z0-9][a-z0-9_.-]*?)?(?:key|token|secret|passw|pwd|"
                             r"auth|credential|cookie|session|bearer)[a-z0-9_.-]*$")
    for arg in argv:
        arg = str(arg)
        if hide_next:
            out.append("<redacted>")
            hide_next = False
            continue
        if env_next:
            env_next = False
            if "=" in arg:
                out.append(arg.split("=", 1)[0] + "=<redacted>")
                continue
        if arg in ("-e", "--env"):
            env_next = True
            out.append(arg)
            continue
        if arg.startswith("--env="):
            body = arg[6:]
            out.append("--env=" + (body.split("=", 1)[0] + "=<redacted>" if "=" in body else body))
            continue
        if secret_flag.match(arg):
            out.append(arg)
            hide_next = True
            continue
        out.append(redact(arg))
    return " ".join(_quote(a) if a != "<redacted>" and "=<redacted>" not in a else a for a in out)


def describe_server(ctx, client, scope, name, cfg, where):
    """One MCP server: how it starts (secrets hidden) and its flags."""
    server = {"client": client, "scope": scope, "name": clean(name, 80), "file": ctx.show(where),
              "flags": []}
    if not isinstance(cfg, dict):
        server["error"] = "its settings aren't an object"
        return server
    disabled = cfg.get("disabled") is True or cfg.get("enabled") is False
    server["disabled"] = disabled
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    headers = {}
    for key in ("headers", "http_headers", "env_http_headers"):
        if isinstance(cfg.get(key), dict):
            headers.update(cfg[key])
    server["env_names"] = sorted(clean(k, 60) for k in env)
    server["header_names"] = sorted(clean(k, 60) for k in headers)
    if isinstance(cfg.get("bearer_token_env_var"), str):
        server["env_names"].append(clean(cfg["bearer_token_env_var"], 60))
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    command = cfg.get("command")
    args = [str(a) for a in cfg.get("args") or [] if isinstance(a, (str, int, float))]
    if isinstance(url, str) and url.strip() and not command:
        server["transport"] = "remote"
        server["url"] = clean(redact(url.strip()), 200)
        scheme, host = url_parts(url.strip())
        if scheme == "http" and host and not _is_local_host(host):
            server["flags"].append((REVIEW, "connects to %s over plain http, so what it sends and "
                                            "receives isn't encrypted" % clean(host, 60)))
        server["pinned_text"] = "remote server"
        return server
    if not isinstance(command, str) or not command.strip():
        server["error"] = "it has no command or address"
        return server
    argv = [command] + args
    if not args and " " in command.strip() and not Path(command).exists():
        argv = _split_command(command)
    server["transport"] = "local"
    server["command"] = clean(redact_argv(argv), 300)
    joined = " ".join(argv)
    for level, reason in command_flags(joined, "mcp"):
        server["flags"].append((level, reason))
    launch = analyze_launch(argv)
    server["launch"] = {k: v for k, v in launch.items() if k != "scripts"}
    pkg = launch.get("package")
    if launch["kind"] == "package":
        if not pkg:
            server["pinned_text"] = "package unclear"
        elif pkg["kind"] == "registry":
            server["pinned_text"] = "pinned" if pkg["pinned"] else "not pinned"
            if not pkg["pinned"]:
                if pkg["ecosystem"] == "npm":
                    how = ("with @latest" if (pkg.get("requested") or "") == "latest"
                           else "with no version" if not pkg.get("requested")
                           else "with a version range")
                    fix = "%s@<version>" % pkg["name"]
                else:
                    how = "with no ==version" if not pkg.get("requested") else "with a version range"
                    fix = "%s==<version>" % pkg["name"]
                server["flags"].append((REVIEW, "starts %s %s %s, so each start can run whatever "
                                                "was published last. Pin a version: %s"
                                        % (launch["launcher"], clean(pkg["name"], 80), how, fix)))
        elif pkg["kind"] in ("git", "url"):
            server["pinned_text"] = "pinned to a commit" if pkg["pinned"] else "not pinned"
            if not pkg["pinned"]:
                server["flags"].append((REVIEW, "runs code straight from %s without a fixed commit"
                                        % ("a git repository" if pkg["kind"] == "git"
                                           else "a web address")))
        else:
            server["pinned_text"] = "local package"
    elif launch["kind"] == "docker":
        image = launch.get("image")
        server["pinned_text"] = "image pinned" if launch.get("pinned") else "image not pinned"
        if image and not launch.get("pinned"):
            server["flags"].append((REVIEW, "runs the Docker image %s with no version tag or digest "
                                            "(or :latest), so each start can pull a different "
                                            "image" % clean(redact(image), 80)))
    else:
        server["pinned_text"] = "local program"
        place = risky_place(argv[0]) or risky_place(cfg.get("cwd"))
        if place and not any("runs a program from" in r for _, r in server["flags"]):
            server["flags"].append((REVIEW, "runs a program from %s" % place))
    return server


def _servers_in(data, key="mcpServers"):
    if not isinstance(data, dict):
        return {}
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _plugin_manifest(plugin):
    data, _ = load_json_file(plugin["path"] / ".claude-plugin" / "plugin.json")
    return data if isinstance(data, dict) else {}


def _plugin_hooks(plugin):
    out = []
    path = plugin["path"] / "hooks" / "hooks.json"
    data, _ = load_json_file(path)
    if isinstance(data, dict):
        out.append((path, data.get("hooks") if isinstance(data.get("hooks"), dict) else data))
    manifest = _plugin_manifest(plugin)
    hooks = manifest.get("hooks")
    if isinstance(hooks, dict):
        out.append((plugin["path"] / ".claude-plugin" / "plugin.json", hooks.get("hooks", hooks)))
    elif isinstance(hooks, str):
        extra = (plugin["path"] / hooks.replace("${CLAUDE_PLUGIN_ROOT}", ".")).resolve()
        if extra != path.resolve():
            data, _ = load_json_file(extra)
            if isinstance(data, dict):
                out.append((extra, data.get("hooks") if isinstance(data.get("hooks"), dict) else data))
    return out


def _plugin_servers(plugin):
    out = []
    path = plugin["path"] / ".mcp.json"
    data, _ = load_json_file(path)
    if isinstance(data, dict):
        servers = _servers_in(data) or {k: v for k, v in data.items() if isinstance(v, dict) and (
            "command" in v or "url" in v)}
        out.append((path, servers))
    manifest = _plugin_manifest(plugin)
    servers = manifest.get("mcpServers")
    if isinstance(servers, dict):
        out.append((plugin["path"] / ".claude-plugin" / "plugin.json", servers))
    elif isinstance(servers, str):
        extra = plugin["path"] / servers.replace("${CLAUDE_PLUGIN_ROOT}", ".")
        data, _ = load_json_file(extra)
        if isinstance(data, dict) and extra.resolve() != path.resolve():
            out.append((extra, _servers_in(data) or data))
    return out


def collect_mcp(ctx, plugins):
    section = Section("mcp", "MCP servers", "No MCP servers found.")
    servers = []

    def add_all(client, scope, path, mapping):
        for name, cfg in sorted(mapping.items(), key=lambda kv: str(kv[0]).lower()):
            servers.append(describe_server(ctx, client, scope, str(name), cfg, path))

    for path in ctx.claude_json_files():
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if not isinstance(data, dict):
            continue
        add_all("Claude Code", "user", path, _servers_in(data))
        projects = data.get("projects") if isinstance(data.get("projects"), dict) else {}
        for project_path, info in sorted(projects.items()):
            add_all("Claude Code", "project %s" % ctx.show(project_path), path, _servers_in(info))
    for d in _managed_dir(ctx):
        path = d / "managed-mcp.json"
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("Claude Code", "managed", path, _servers_in(data))
    for plugin in plugins:
        for path, mapping in _plugin_servers(plugin):
            add_all("Claude Code", "plugin %s" % plugin["key"], path, mapping)

    for d in ctx.claude_desktop_dirs():
        path = d / "claude_desktop_config.json"
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("Claude Desktop", "app", path, _servers_in(data))
        extensions = d / "Claude Extensions"
        if extensions.is_dir():
            for manifest_path in sorted(extensions.glob("*/manifest.json")):
                manifest, _ = load_json_file(manifest_path)
                if not isinstance(manifest, dict):
                    continue
                server_cfg = manifest.get("server") if isinstance(manifest.get("server"), dict) else {}
                mcp = server_cfg.get("mcp_config") if isinstance(server_cfg.get("mcp_config"),
                                                                 dict) else {}
                label = "%s %s" % (manifest.get("display_name") or manifest.get("name") or
                                   manifest_path.parent.name, manifest.get("version") or "")
                server = describe_server(ctx, "Claude Desktop", "extension", label.strip(), mcp,
                                         manifest_path)
                server["pinned_text"] = "bundled extension"
                server["flags"] = [f for f in server["flags"] if not f[1].startswith("starts ")]
                servers.append(server)

    cursor = [("user", ctx.home / ".cursor" / "mcp.json")]
    if ctx.project:
        cursor.append(("project", ctx.project / ".cursor" / "mcp.json"))
    for scope, path in cursor:
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("Cursor", scope, path, _servers_in(data))

    codex_path = ctx.codex_home() / "config.toml"
    data, problem = _load_toml_file(codex_path)
    if problem:
        section.couldnt_read(ctx, codex_path, problem)
    add_all("Codex", "user", codex_path, _servers_in(data, "mcp_servers"))

    gemini = [("user", ctx.home / ".gemini" / "settings.json")]
    if ctx.project:
        gemini.append(("project", ctx.project / ".gemini" / "settings.json"))
    for scope, path in gemini:
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("Gemini CLI", scope, path, _servers_in(data))
    gemini_extensions = ctx.home / ".gemini" / "extensions"
    if gemini_extensions.is_dir():
        for path in sorted(gemini_extensions.glob("*/gemini-extension.json")):
            data, problem = load_json_file(path)
            if problem:
                section.couldnt_read(ctx, path, problem)
            add_all("Gemini CLI", "extension %s" % path.parent.name, path, _servers_in(data))

    path = ctx.home / ".codeium" / "windsurf" / "mcp_config.json"
    data, problem = load_json_file(path)
    if problem:
        section.couldnt_read(ctx, path, problem)
    add_all("Windsurf", "user", path, _servers_in(data))

    vscode = [(d, "user") for d in ctx.vscode_user_dirs()]
    for d, scope in vscode:
        path = d / "mcp.json"
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("VS Code", scope, path, _servers_in(data, "servers"))
        settings_path = d / "settings.json"
        data, problem = load_json_file(settings_path)
        if isinstance(data, dict) and isinstance(data.get("mcp"), dict):
            add_all("VS Code", scope, settings_path, _servers_in(data["mcp"], "servers"))
    if ctx.project:
        for client, path, key in (("Claude Code", ctx.project / ".mcp.json", "mcpServers"),
                                  ("VS Code", ctx.project / ".vscode" / "mcp.json", "servers")):
            data, problem = load_json_file(path)
            if problem:
                section.couldnt_read(ctx, path, problem)
            add_all(client, "project", path, _servers_in(data, key))

    for server in servers:
        section.items.append({k: v for k, v in server.items() if k != "flags"})
        label = "%s (%s) %s" % (server["client"], server["scope"], server["name"])
        if server.get("error"):
            section.found.append("%s: %s" % (label, server["error"]))
            continue
        how = server.get("url") or server.get("command") or ""
        bits = [server.get("pinned_text") or ""]
        if server.get("env_names"):
            bits.append("env: " + ", ".join(server["env_names"]))
        if server.get("header_names"):
            bits.append("headers: " + ", ".join(server["header_names"]))
        if server.get("disabled"):
            bits.append("turned off")
        section.found.append("%s: %s [%s]" % (label, how, "; ".join(b for b in bits if b)))
        for level, reason in server["flags"]:
            advice = " " + FOUND_STOP_ADVICE % "set it up" if level == STOP else ""
            section.add(level, "%s: %s.%s" % (label, reason, advice), details=[how],
                        server=server["name"], client=server["client"])
    clients = {}
    for s in servers:
        clients[s["client"]] = clients.get(s["client"], 0) + 1
    if servers:
        section.summary = "Found %s: %s." % (_plural(len(servers), "server"), ", ".join(
            "%s %d" % (c, n) for c, n in sorted(clients.items())))
    return section, servers


# 3. Skills and plugins -------------------------------------------------------------------------

def find_plugins(ctx):
    plugins, seen = [], set()
    for d in ctx.claude_dirs():
        data, _ = load_json_file(d / "plugins" / "installed_plugins.json")
        settings, _ = load_json_file(d / "settings.json")
        enabled = settings.get("enabledPlugins") if isinstance(settings, dict) and isinstance(
            settings.get("enabledPlugins"), dict) else {}
        entries = data.get("plugins") if isinstance(data, dict) else None
        if not isinstance(entries, dict):
            continue
        for key, records in entries.items():
            for record in records if isinstance(records, list) else [records]:
                if not isinstance(record, dict) or not record.get("installPath"):
                    continue
                path = Path(str(record["installPath"]))
                if not path.is_dir():
                    continue
                real = str(path.resolve())
                if real in seen:
                    continue
                seen.add(real)
                plugins.append({"key": clean(key, 80), "version": clean(record.get("version"), 40),
                                "path": path, "enabled": enabled.get(key), "home": d})
    return plugins


def _frontmatter_name(text):
    m = re.match(r"^---\s*\n(.*?)\n---", text or "", re.S)
    if m:
        n = re.search(r"(?m)^name:\s*['\"]?([^'\"\n]+)", m.group(1))
        if n:
            return n.group(1).strip()
    return None


def find_skills(ctx):
    roots = [("Claude Code", d / "skills") for d in ctx.claude_dirs()]
    if ctx.project:
        roots.append(("Claude Code (project)", ctx.project / ".claude" / "skills"))
    roots.append(("Codex", ctx.codex_home() / "skills"))
    skills, seen = [], set()
    for client, root in roots:
        if not root.is_dir():
            continue
        try:
            children = sorted(root.iterdir())
        except OSError:
            continue
        for child in children:
            skill_md = child / "SKILL.md"
            if not skill_md.is_file():
                continue
            real = str(child.resolve())
            if real in seen:
                continue
            seen.add(real)
            text, _ = read_text(skill_md, MAX_SCAN_BYTES)
            skills.append({"client": client, "name": clean(_frontmatter_name(text) or child.name, 80),
                           "path": child})
    return skills


def is_this_skill(ctx, folder):
    """True for this checkup's own skill folder (same place, or the same check_machine.py)."""
    try:
        if Path(folder).resolve() == ctx.own_dir.resolve():
            return True
        theirs = Path(folder) / "scripts" / "check_machine.py"
        if theirs.is_file():
            with open(str(theirs), "rb") as a, open(str(Path(__file__).resolve()), "rb") as b:
                return hashlib.sha256(a.read()).digest() == hashlib.sha256(b.read()).digest()
    except OSError:
        return False
    return False


SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache",
             ".ruff_cache", ".tox"}
MEDIA_SUFFIXES = {"png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tif", "tiff", "pdf", "woff",
                  "woff2", "ttf", "otf", "eot", "mp3", "mp4", "wav", "mov", "webm", "ogg", "avif",
                  "heic", "psd", "sketch", "fig", "xlsx", "docx", "pptx", "odt", "ods"}
ARCHIVE_SUFFIXES = {"zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "jar", "whl", "egg", "crx",
                    "xpi", "dmg", "pkg", "msi", "deb", "rpm", "nupkg", "vsix", "apk", "zst", "lz",
                    "cab", "iso"}
PROGRAM_SUFFIXES = {"exe", "dll", "so", "dylib", "node", "bin", "pyc", "pyo", "class", "wasm", "o",
                    "a", "lib", "scr", "com", "app"}
CODE_SUFFIXES = {"js", "mjs", "cjs", "ts", "jsx", "tsx", "py", "sh", "bash", "zsh", "ps1", "psm1",
                 "rb", "pl", "php", "vbs", "bat", "cmd", "lua", "go", "rs"}


def _suffix(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name.lstrip(".") else ""


def _binary_kind(path, head, suffix):
    if suffix in ARCHIVE_SUFFIXES or head[:4] in (b"PK\x03\x04",) or head[:2] == b"\x1f\x8b":
        return "archive"
    if (suffix in PROGRAM_SUFFIXES or head[:4] == b"\x7fELF" or head[:2] == b"MZ"
            or head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                            b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")):
        return "program"
    if suffix in MEDIA_SUFFIXES:
        return "media"
    if b"\x00" in head:
        return "binary"
    return None


def obfuscation_signs(text, suffix):
    """Why a code file looks minified or obfuscated, or None."""
    if suffix not in CODE_SUFFIXES or not text:
        return None
    longest = max((len(line) for line in text.splitlines()), default=0)
    if longest > 1000:
        return "minified or packed (one line is %s characters long)" % "{:,}".format(longest)
    if len(re.findall(r"\b_0x[0-9a-f]{4,}\b", text)) >= 10:
        return "obfuscated (_0x... names, typical of JavaScript obfuscators)"
    if len(re.findall(r"\\x[0-9a-fA-F]{2}", text)) >= 100:
        return "heavy use of hex-escaped text"
    encoded = sum(len(m) for m in re.findall(r"[A-Za-z0-9+/=]{120,}|[0-9a-fA-F]{120,}", text))
    if encoded >= 2000 and encoded >= 0.3 * len(text):
        return "large blocks of encoded (base64 or hex) data"
    if re.search(r"\b(?:marshal\.loads|zlib\.decompress|lzma\.decompress)\b", text) and re.search(
            r"\b(?:exec|eval)\s*\(", text):
        return "unpacks compressed code and runs it"
    return None


def scan_folder(root, mode, excludes=()):
    """Walk a skill or plugin folder without following symlinks, and read what's in it."""
    root = Path(root)
    result = {"files": [], "flags": [], "notes": [], "texts": {}, "total_bytes": 0}
    root_real = os.path.realpath(str(root))
    strict = mode == "preinstall"

    def excluded(rel):
        rel = rel.replace("\\", "/")
        return any(rel == e or rel.startswith(e.rstrip("/") + "/") or fnmatch.fnmatch(rel, e)
                   for e in excludes)

    def link_flag(full, rel):
        target = os.path.realpath(str(full))
        inside = target == root_real or target.startswith(root_real.rstrip(os.sep) + os.sep)
        result["files"].append({"path": rel, "size": None, "kind": "symlink",
                                "target": "inside the folder" if inside else "outside the folder"})
        if not inside and strict:
            result["flags"].append((STOP, rel, None, "is a link pointing outside the folder (%s), "
                                                     "so installing it exposes or runs files "
                                                     "elsewhere" % clean(redact(os.readlink(
                                                         str(full))), 100), ""))

    if root.is_file():
        walker = [(str(root.parent), [], [root.name])]
        root_real = os.path.realpath(str(root.parent))
    else:
        walker = os.walk(str(root), followlinks=False)
    count = 0
    for dirpath, dirnames, filenames in walker:
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            rel = os.path.relpath(str(full), root_real if root.is_file() else str(root))
            if excluded(rel):
                dirnames.remove(d)
            elif os.path.islink(str(full)):
                link_flag(full, rel)
                dirnames.remove(d)
            elif d in SKIP_DIRS:
                dirnames.remove(d)
                files = sum(len(f) for _, _, f in os.walk(str(full)))
                result["notes"].append((rel, files))
                if strict and d == "__pycache__":
                    result["flags"].append((REVIEW, rel, None,
                                            "holds compiled Python files, which Python can run "
                                            "instead of the readable source; get a copy without "
                                            "them, for example from the source repository", ""))
                elif strict and d == "node_modules":
                    result["flags"].append((REVIEW, rel, None,
                                            "ships a node_modules folder (%s), which wasn't "
                                            "scanned" % _plural(files, "file"), ""))
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = os.path.relpath(str(full), str(root.parent) if root.is_file() else str(root))
            if excluded(rel):
                continue
            count += 1
            if count > MAX_SKILL_FILES:
                result["notes"].append(("(more files)", 0))
                return result
            if os.path.islink(str(full)):
                link_flag(full, rel)
                continue
            try:
                size = os.lstat(str(full)).st_size
                with open(str(full), "rb") as handle:
                    head = handle.read(8192)
            except OSError as err:
                result["files"].append({"path": rel, "size": None, "kind": "unreadable"})
                result["flags"].append((COULDNT, rel, None, "couldn't be read (%s)" % (
                    err.strerror or err.__class__.__name__), ""))
                continue
            result["total_bytes"] += size
            suffix = _suffix(name)
            kind = _binary_kind(full, head, suffix)
            entry = {"path": rel, "size": size, "kind": kind or "text"}
            result["files"].append(entry)
            if kind:
                if strict and kind == "archive":
                    result["flags"].append((REVIEW, rel, None, "is an archive; what's inside "
                                                               "wasn't checked", ""))
                elif strict and kind in ("program", "binary"):
                    result["flags"].append((REVIEW, rel, None, "is a compiled program or binary "
                                                               "file that can't be read", ""))
                continue
            if size > MAX_SCAN_BYTES:
                entry["kind"] = "text, not scanned (over 1 MB)"
                if strict and (suffix in CODE_SUFFIXES or is_instruction_file(rel)):
                    result["flags"].append((REVIEW, rel, None, "is too large to scan (%s)"
                                            % _size(size), ""))
                continue
            try:
                with open(str(full), "rb") as handle:
                    text = handle.read().decode("utf-8", errors="replace")
            except OSError:
                continue
            if strict:
                result["texts"][rel] = text
            try:
                signs = obfuscation_signs(text, suffix) if strict else None
                if signs:
                    result["flags"].append((REVIEW, rel, None, "looks %s" % signs, ""))
                result["flags"].extend(scan_text(rel, text, mode))
            except Exception as err:  # one odd file must not stop the check
                result["flags"].append((COULDNT, rel, None, "couldn't be fully checked (%s)"
                                        % err.__class__.__name__, ""))
    return result


def _size(n):
    if n is None:
        return "?"
    if n < 1024:
        return "%d bytes" % n
    if n < 1024 * 1024:
        return "%.1f KB" % (n / 1024.0)
    return "%.1f MB" % (n / (1024.0 * 1024))


def _flag_message(level, rel, number, reason):
    where = "%s, line %d" % (rel, number) if number else rel
    return "%s: %s" % (where, reason)


def collect_skills(ctx, plugins):
    section = Section("skills", "Skills and plugins", "No skills or plugins found.")
    skills = find_skills(ctx)
    scanned_files = 0
    for kind, entries in (("skill", skills), ("plugin", plugins)):
        for entry in entries:
            path = entry["path"]
            label = ("%s skill %s" % (entry["client"], entry["name"]) if kind == "skill" else
                     "Claude Code plugin %s %s%s" % (entry["key"], entry["version"] or "",
                                                     " (turned off)" if entry.get("enabled") is False
                                                     else ""))
            item = {"kind": kind, "name": entry.get("name") or entry.get("key"),
                    "path": ctx.show(path), "label": label.strip()}
            if is_this_skill(ctx, path):
                item["scanned"] = False
                section.items.append(item)
                section.found.append("%s (%s): this checkup's own skill, not scanned"
                                     % (label.strip(), ctx.show(path)))
                continue
            result = scan_folder(path, "installed")
            scanned_files += len(result["files"])
            item["files"] = len(result["files"])
            item["scanned"] = True
            section.items.append(item)
            section.found.append("%s (%s, %s)" % (label.strip(), ctx.show(path),
                                                  _plural(len(result["files"]), "file")))
            by_level = {}
            for level, rel, number, reason, line in result["flags"]:
                by_level.setdefault(level, []).append(
                    _flag_message(level, rel, number, reason) +
                    (": %s" % show_line(line, 120) if line.strip() else ""))
            for level in (STOP, COULDNT, REVIEW):
                lines = by_level.get(level)
                if not lines:
                    continue
                if level == STOP:
                    message = ("%s has hidden characters in its instructions, a way to slip "
                               "commands past a reader. Don't use it until you know why, and "
                               "don't delete or edit it meanwhile: see "
                               "references/if-you-find-something.md." % label.strip())
                elif level == COULDNT:
                    message = "Couldn't read every file of %s." % label.strip()
                else:
                    message = ("%s has %s worth a look (often fine in tools that install or "
                               "automate things)." % (label.strip(),
                                                      _plural(len(lines), "line")))
                shown = lines[:10] + (["...and %d more" % (len(lines) - 10)] if len(lines) > 10
                                      else [])
                section.add(level, message, details=shown, path=ctx.show(path))
    if skills or plugins:
        section.summary = "Found %s and %s; scanned %s." % (
            _plural(len(skills), "skill"), _plural(len(plugins), "plugin"),
            _plural(scanned_files, "file"))
    return section


# 4. Browsers ---------------------------------------------------------------------------------

BROWSERS = (
    {"key": "chrome", "name": "Google Chrome", "mac": "Google Chrome.app",
     "linux": ("google-chrome", "google-chrome-stable"),
     "win_key": r"Software\Google\Chrome\BLBeacon", "win_dir": r"Google\Chrome\Application"},
    {"key": "edge", "name": "Microsoft Edge", "mac": "Microsoft Edge.app",
     "linux": ("microsoft-edge", "microsoft-edge-stable"),
     "win_key": r"Software\Microsoft\Edge\BLBeacon", "win_dir": r"Microsoft\Edge\Application"},
    {"key": "brave", "name": "Brave", "mac": "Brave Browser.app", "linux": ("brave-browser", "brave"),
     "win_key": r"Software\BraveSoftware\Brave-Browser\BLBeacon",
     "win_dir": r"BraveSoftware\Brave-Browser\Application"},
    {"key": "chromium", "name": "Chromium", "mac": "Chromium.app",
     "linux": ("chromium", "chromium-browser"), "win_key": r"Software\Chromium\BLBeacon",
     "win_dir": r"Chromium\Application"},
    {"key": "arc", "name": "Arc", "mac": "Arc.app", "linux": (), "win_key": None, "win_dir": None},
)
_VERSION = re.compile(r"(\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+)")


def _vtuple(version):
    return tuple(int(x) for x in re.findall(r"\d+", str(version or ""))[:4])


def _plist_version(path):
    try:
        with open(str(path), "rb") as handle:
            data = plistlib.load(handle)
        return str(data.get("CFBundleShortVersionString") or "") or None
    except Exception:  # unreadable or not a plist
        return None


def _binary_version(path):
    answer = run_command([str(path), "--version"], timeout=20)
    if not answer:
        return None
    m = _VERSION.search(answer[1])
    return m.group(1) if m else None


def _windows_registry_version(subkey):
    if not sys.platform.startswith("win"):
        return None
    try:
        import winreg
    except ImportError:
        return None
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                value, _ = winreg.QueryValueEx(key, "version")
                if value:
                    return str(value)
        except OSError:
            continue
    return None


def _newest_version_dir(folder):
    try:
        names = [p.name for p in Path(folder).iterdir() if p.is_dir()
                 and re.match(r"^\d+\.\d+\.\d+\.\d+$", p.name)]
    except OSError:
        return None
    return max(names, key=_vtuple) if names else None


def installed_browsers(ctx):
    found = []
    for b in BROWSERS:
        version, where = None, None
        if ctx.is_mac:
            for base in (Path("/Applications"), ctx.home / "Applications"):
                plist = base / b["mac"] / "Contents" / "Info.plist"
                if plist.is_file():
                    version, where = _plist_version(plist), base / b["mac"]
                    break
        elif ctx.is_windows:
            if b["win_key"]:
                version = _windows_registry_version(b["win_key"])
                where = "registry" if version else None
            if not version and b["win_dir"]:
                bases = [Path(ctx.env.get("ProgramFiles", r"C:\Program Files")),
                         Path(ctx.env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
                         ctx.localappdata()]
                for base in bases:
                    v = _newest_version_dir(base / b["win_dir"])
                    if v:
                        version, where = v, base / b["win_dir"]
                        break
        else:
            seen = set()
            for binary in b["linux"]:
                path = find_program(binary)
                if not path:
                    continue
                real = os.path.realpath(path)
                if real in seen:
                    continue
                seen.add(real)
                version, where = _binary_version(path), path
                if version:
                    break
        if where:
            found.append({"key": b["key"], "name": b["name"], "version": version,
                          "where": ctx.show(where)})
    return found


def chrome_latest(ctx):
    platform = "mac" if ctx.is_mac else "win" if ctx.is_windows else "linux"
    data = fetch_json(CHROME_VERSIONS_URL % platform)
    versions = [str(v.get("version")) for v in (data or {}).get("versions") or []
                if isinstance(v, dict) and re.match(r"^\d+(\.\d+){3}$", str(v.get("version")))]
    if not versions:
        raise FetchError("Google's version list was empty")
    return max(versions, key=_vtuple), platform


def _chromium_major(browser):
    parts = _vtuple(browser["version"])
    if not parts:
        return None
    if browser["key"] == "brave" and (len(parts) < 4 or parts[0] < 70):
        return None  # a Brave version without its Chromium number
    return parts[0]


def automation_caches(ctx):
    """Cached browsers that Playwright and Puppeteer downloaded: [(tool, build, version, path)]."""
    out = []
    if ctx.is_mac:
        playwright = [ctx.home / "Library" / "Caches" / "ms-playwright"]
    elif ctx.is_windows:
        playwright = [ctx.localappdata() / "ms-playwright"]
    else:
        playwright = [ctx.home / ".cache" / "ms-playwright"]
    custom = ctx.env.get("PLAYWRIGHT_BROWSERS_PATH")
    if custom and custom != "0":
        playwright.insert(0, Path(custom))
    for base in _unique_paths(playwright):
        if not base.is_dir():
            continue
        for build in sorted(base.iterdir()):
            if not build.is_dir() or not re.match(r"^[a-z_-]+-\d+$", build.name):
                continue
            if build.name.startswith("ffmpeg") or build.name.startswith("winldd"):
                continue
            out.append(("Playwright", build.name, _playwright_version(ctx, build), build))
    puppeteer = [ctx.home / ".cache" / "puppeteer"]
    if ctx.env.get("PUPPETEER_CACHE_DIR"):
        puppeteer.insert(0, Path(ctx.env["PUPPETEER_CACHE_DIR"]))
    for base in _unique_paths(puppeteer):
        if not base.is_dir():
            continue
        for product in sorted(p for p in base.iterdir() if p.is_dir()):
            for build in sorted(product.iterdir()):
                m = _VERSION.search(build.name)
                if m:
                    out.append(("Puppeteer", "%s/%s" % (product.name, build.name), m.group(1), build))
    return out


def _playwright_version(ctx, build):
    if not build.name.startswith("chromium"):
        return None
    if ctx.is_mac:
        for plist in sorted(build.glob("*/*.app/Contents/Info.plist")):
            version = _plist_version(plist)
            if version:
                return version
        return None
    if ctx.is_windows:
        for manifest in sorted(build.glob("*/*.manifest")):
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\.manifest$", manifest.name)
            if m:
                return m.group(1)
        return None
    for binary in sorted(list(build.glob("chrome-linux*/chrome")) +
                         list(build.glob("chrome-headless-shell-linux*/chrome-headless-shell"))):
        version = _binary_version(binary)
        if version:
            return version
    return None


def collect_browsers(ctx):
    section = Section("browsers", "Browsers", "No Chrome, Edge, Brave, Chromium or Arc found.")
    browsers = installed_browsers(ctx)
    caches = automation_caches(ctx)
    latest, latest_error, platform = None, None, None
    if browsers or caches:
        if ctx.offline:
            latest_error = "offline"
        else:
            try:
                latest, platform = chrome_latest(ctx)
            except FetchError as err:
                latest_error = str(err)
    section.items = [dict(b) for b in browsers]
    for b in browsers:
        section.found.append("%s %s (%s)" % (b["name"], b["version"] or "version unknown", b["where"]))
    if latest:
        section.summary = "Latest stable Chrome for %s: %s." % (
            {"mac": "Mac", "win": "Windows", "linux": "Linux"}[platform], latest)
        latest_major = _vtuple(latest)[0]
        for b in browsers:
            if not b["version"]:
                continue
            if b["key"] == "chrome":
                if _vtuple(b["version"]) < _vtuple(latest):
                    section.add(REVIEW, "Google Chrome %s is older than the latest stable version "
                                        "(%s). Relaunch Chrome (it may have updated already) or "
                                        "update it." % (b["version"], latest))
            elif b["key"] in ("edge", "brave", "chromium"):
                major = _chromium_major(b)
                if major is not None and latest_major - major > 1:
                    section.add(REVIEW, "%s %s is built on Chromium %d, %d major versions behind "
                                        "Chrome %d. Update it." % (
                                            b["name"], b["version"], major, latest_major - major,
                                            latest_major))
    elif latest_error and (browsers or caches):
        if latest_error == "offline":
            section.add(COULDNT, "Offline: didn't fetch Chrome's latest version, so browser "
                                 "versions weren't compared.")
        else:
            section.add(COULDNT, "Couldn't fetch Chrome's latest version (%s), so browser versions "
                                 "weren't compared." % latest_error)
    old = {}
    for tool, build, version, path in caches:
        section.items.append({"tool": tool, "build": build, "version": version,
                              "path": ctx.show(path)})
        section.found.append("%s cache: %s%s" % (tool, build, " (%s)" % version if version else ""))
        if latest and version and _vtuple(version)[0] < _vtuple(latest)[0]:
            old.setdefault(tool, []).append("%s (%s)" % (build, version))
    for tool, builds in sorted(old.items()):
        command = ("npx playwright install" if tool == "Playwright"
                   else "npx puppeteer browsers install chrome")
        section.add(REVIEW, "%s has cached browsers older than the current Chrome: %s. Use them "
                            "only for local or trusted pages; update them with your tool's install "
                            "command (for %s: %s)." % (tool, ", ".join(builds), tool, command))
    return section


# 5. Browser extensions -------------------------------------------------------------------------

STORE_UPDATE_URLS = ("https://clients2.google.com/service/update2/crx",
                     "http://clients2.google.com/service/update2/crx",
                     "https://edge.microsoft.com/extensionwebstorebase/v1/crx")
SENSITIVE_PERMISSIONS = ("cookies", "webRequest", "webRequestBlocking", "debugger", "proxy",
                         "nativeMessaging", "management", "scripting", "downloads", "history", "tabs")


def browser_profile_roots(ctx):
    if ctx.is_mac:
        base = ctx.home / "Library" / "Application Support"
        roots = [("Google Chrome", base / "Google" / "Chrome"),
                 ("Microsoft Edge", base / "Microsoft Edge"),
                 ("Brave", base / "BraveSoftware" / "Brave-Browser"),
                 ("Chromium", base / "Chromium"), ("Arc", base / "Arc" / "User Data")]
    elif ctx.is_windows:
        base = ctx.localappdata()
        roots = [("Google Chrome", base / "Google" / "Chrome" / "User Data"),
                 ("Microsoft Edge", base / "Microsoft" / "Edge" / "User Data"),
                 ("Brave", base / "BraveSoftware" / "Brave-Browser" / "User Data"),
                 ("Chromium", base / "Chromium" / "User Data")]
    else:
        config = ctx.home / ".config"
        flatpak = ctx.home / ".var" / "app"
        roots = [("Google Chrome", config / "google-chrome"),
                 ("Microsoft Edge", config / "microsoft-edge"),
                 ("Brave", config / "BraveSoftware" / "Brave-Browser"),
                 ("Chromium", config / "chromium"),
                 ("Chromium (snap)", ctx.home / "snap" / "chromium" / "common" / "chromium"),
                 ("Google Chrome (flatpak)", flatpak / "com.google.Chrome" / "config" / "google-chrome"),
                 ("Brave (flatpak)", flatpak / "com.brave.Browser" / "config" / "BraveSoftware" /
                  "Brave-Browser"),
                 ("Chromium (flatpak)", flatpak / "org.chromium.Chromium" / "config" / "chromium")]
    return [(name, path) for name, path in roots if path.is_dir()]


def _message_name(ext_dir, manifest, value):
    m = re.match(r"^__MSG_(.+)__$", str(value or ""))
    if not m:
        return value
    key = m.group(1).lower()
    locales = [manifest.get("default_locale"), "en", "en_US", "en_GB"]
    for loc in [l for l in locales if l]:
        data, _ = load_json_file(Path(ext_dir) / "_locales" / loc / "messages.json")
        if isinstance(data, dict):
            for k, v in data.items():
                if k.lower() == key and isinstance(v, dict) and v.get("message"):
                    return v["message"]
    return value


def _is_broad(pattern):
    p = str(pattern)
    return p == "<all_urls>" or bool(re.match(r"^(?:\*|https?|wss?|ftp|file|urn)://\*(?:/.*)?$", p))


def extension_info(ext_dir, manifest, source):
    perms = [p for p in manifest.get("permissions") or [] if isinstance(p, str)]
    hosts = [p for p in manifest.get("host_permissions") or [] if isinstance(p, str)]
    scripts = []
    for cs in manifest.get("content_scripts") or []:
        if isinstance(cs, dict):
            scripts += [m for m in cs.get("matches") or [] if isinstance(m, str)]
    broad = any(_is_broad(p) for p in perms + hosts + scripts)
    sensitive = [p for p in SENSITIVE_PERMISSIONS if p in perms]
    update_url = str(manifest.get("update_url") or "")
    off_store = source == "unpacked" or update_url not in STORE_UPDATE_URLS
    name = _message_name(ext_dir, manifest, manifest.get("name")) or "unnamed"
    return {"name": clean(name, 80), "version": clean(manifest.get("version"), 30),
            "broad": broad, "sensitive": sensitive, "off_store": off_store,
            "source": source if source == "unpacked" else ("store" if not off_store
                                                            else "outside the store"),
            "manifest_version": manifest.get("manifest_version")}


def _profile_names(root):
    data, _ = load_json_file(root / "Local State")
    cache = {}
    if isinstance(data, dict):
        info = (data.get("profile") or {}).get("info_cache") if isinstance(data.get("profile"),
                                                                            dict) else None
        if isinstance(info, dict):
            for key, value in info.items():
                if isinstance(value, dict) and value.get("name"):
                    cache[key] = clean(value["name"], 40)
    return cache


def collect_extensions(ctx):
    section = Section("extensions", "Browser extensions",
                      "No extensions found in Chrome, Edge, Brave, Chromium or Arc profiles.")
    section.items = []
    profiles = 0
    for browser, root in browser_profile_roots(ctx):
        names = _profile_names(root)
        try:
            dirs = sorted(p for p in root.iterdir() if p.is_dir() and (
                p.name == "Default" or re.match(r"^Profile \d+$", p.name)))
        except OSError:
            continue
        for profile in dirs:
            profiles += 1
            label = profile.name + (" (%s)" % names[profile.name] if names.get(profile.name) and
                                    names[profile.name] != profile.name else "")
            seen = set()
            ext_root = profile / "Extensions"
            if ext_root.is_dir():
                for ext in sorted(ext_root.iterdir()):
                    if not ext.is_dir() or not re.match(r"^[a-p]{32}$", ext.name):
                        continue
                    newest = _newest_child(ext)
                    if newest is None:
                        continue
                    manifest, _ = load_json_file(newest / "manifest.json")
                    if not isinstance(manifest, dict):
                        continue
                    info = extension_info(newest, manifest, "installed")
                    info.update({"id": ext.name, "browser": browser, "profile": label})
                    section.items.append(info)
                    seen.add(ext.name)
            for ext_id, path in _unpacked_extensions(profile):
                if ext_id in seen:
                    continue
                manifest, _ = load_json_file(path / "manifest.json")
                if not isinstance(manifest, dict):
                    continue
                info = extension_info(path, manifest, "unpacked")
                info.update({"id": ext_id, "browser": browser, "profile": label})
                section.items.append(info)
    for e in section.items:
        section.found.append("%s, %s: %s %s (id %s) - %s" % (
            e["browser"], e["profile"], e["name"], e["version"], e["id"],
            "loaded unpacked" if e["source"] == "unpacked" else e["source"]))
    for e in section.items:
        if e["off_store"]:
            where = ("was loaded unpacked (developer mode), not installed from a store"
                     if e["source"] == "unpacked" else
                     "was installed from outside the Chrome Web Store and Edge Add-ons")
            section.add(REVIEW, "%s (%s, %s) %s. Check you know where it came from; if you don't, "
                                "see references/if-you-find-something.md before removing it."
                        % (e["name"], e["browser"], e["profile"], where), extension=e["id"])
    wide = {}
    for e in section.items:
        if e["broad"] and e["sensitive"] and not e["off_store"]:
            entry = wide.setdefault(e["id"], {"name": e["name"], "sensitive": e["sensitive"],
                                              "where": []})
            entry["where"].append("%s %s" % (e["browser"], e["profile"]))
    if wide:
        ranked = sorted(wide.values(), key=lambda w: (-len(w["sensitive"]), w["name"].lower()))
        details = ["%s: %s (%s)" % (w["name"], ", ".join(w["sensitive"]), "; ".join(w["where"]))
                   for w in ranked]
        section.add(REVIEW, "%s can read and change every site you visit and also have sensitive "
                            "permissions (most powerful first). That's normal for ad blockers and "
                            "password managers. If you don't recognise one, see "
                            "references/if-you-find-something.md before removing it."
                    % _plural(len(ranked), "extension"), details=details)
    if section.items:
        section.summary = ("Found %s in %s. This is a review list, not a malware scan: there is no "
                           "free, reliable malware feed for browser extensions." % (
                               _plural(len(section.items), "extension"),
                               _plural(profiles, "profile")))
    return section


def _newest_child(folder):
    try:
        children = [p for p in folder.iterdir() if p.is_dir()]
    except OSError:
        return None
    if not children:
        return None
    return max(children, key=lambda p: _cp.version_key(p.name.split("_")[0]))


def _unpacked_extensions(profile):
    """Extensions loaded unpacked (developer mode), from the profile's preferences."""
    out = []
    for name in ("Secure Preferences", "Preferences"):
        data, _ = load_json_file(profile / name)
        settings = ((data or {}).get("extensions") or {}).get("settings") if isinstance(
            data, dict) and isinstance(data.get("extensions"), dict) else None
        if not isinstance(settings, dict):
            continue
        for ext_id, value in settings.items():
            if not isinstance(value, dict) or value.get("location") != 4 or not value.get("path"):
                continue
            path = Path(str(value["path"]))
            if not path.is_absolute():
                path = profile / "Extensions" / path
            if path.is_dir():
                out.append((ext_id, path))
    return out


# 6. Globally installed tools -------------------------------------------------------------------

def collect_global_tools(ctx):
    section = Section("global_tools", "Globally installed tools",
                      "No global npm, pipx or uv tools found (or those tools aren't installed).")
    tools = []
    npm = find_program("npm")
    if npm:
        answer = run_command([npm, "ls", "-g", "--depth=0", "--json", "--logs-max=0",
                              "--no-update-notifier"], timeout=90)
        data = None
        if answer:
            try:
                data = json.loads(answer[1] or "{}")
            except ValueError:
                data = None
        if not isinstance(data, dict):
            section.add(COULDNT, "Couldn't list global npm packages (npm ls -g gave no readable "
                                 "answer).")
        else:
            for name, info in sorted((data.get("dependencies") or {}).items()):
                version = info.get("version") if isinstance(info, dict) else None
                if version and _cp.is_exact_npm_version(version):
                    tools.append({"manager": "npm", "ecosystem": "npm", "name": name,
                                  "version": version})
    pipx = find_program("pipx")
    if pipx:
        answer = run_command([pipx, "list", "--json"], timeout=90)
        data = None
        if answer:
            try:
                data = json.loads(answer[1] or "{}")
            except ValueError:
                data = None
        if not isinstance(data, dict):
            section.add(COULDNT, "Couldn't list pipx tools (pipx list gave no readable answer).")
        else:
            for venv in sorted((data.get("venvs") or {}).values(), key=lambda v: str(v)):
                meta = (venv or {}).get("metadata") if isinstance(venv, dict) else None
                if not isinstance(meta, dict):
                    continue
                packages = [meta.get("main_package")] + list(
                    (meta.get("injected_packages") or {}).values())
                for pkg in packages:
                    if isinstance(pkg, dict) and pkg.get("package") and pkg.get("package_version"):
                        tools.append({"manager": "pipx", "ecosystem": "PyPI",
                                      "name": str(pkg["package"]),
                                      "version": str(pkg["package_version"])})
    uv = find_program("uv")
    if uv:
        answer = run_command([uv, "tool", "list"], timeout=90)
        if not answer or answer[0] != 0:
            section.add(COULDNT, "Couldn't list uv tools (uv tool list failed).")
        else:
            for line in answer[1].splitlines():
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s+v(\S+)", line)
                if m:
                    tools.append({"manager": "uv", "ecosystem": "PyPI", "name": m.group(1),
                                  "version": m.group(2)})
    section.items = tools
    for t in tools:
        section.found.append("%s: %s %s" % (t["manager"], clean(t["name"], 80), clean(t["version"], 30)))
    if tools:
        counts = {}
        for t in tools:
            counts[t["manager"]] = counts.get(t["manager"], 0) + 1
        section.summary = "Found %s: %s." % (_plural(len(tools), "tool"), ", ".join(
            "%d %s" % (n, m) for m, n in sorted(counts.items())))
    return section, tools


# Known malicious and vulnerable packages (OSV) ---------------------------------------------------

def osv_check(ctx, targets, skipped):
    """targets: [(section, label, ecosystem, name, version or None)]. Adds findings in place."""
    if not targets:
        return
    if ctx.offline:
        sections = {}
        for t in targets:
            sections.setdefault(t[0].key, [t[0], 0])[1] += 1
        for section, n in sections.values():
            section.add(COULDNT, "Offline: %s weren't checked against OSV for known malicious or "
                                 "vulnerable versions." % _plural(n, "package"))
        skipped.append("OSV lookups of %s (known malicious and vulnerable versions)"
                       % _plural(len(targets), "package"))
        return
    queries = [(eco, _cp.normalize_name(eco, name) if eco == "PyPI" else name, version)
               for _, _, eco, name, version in targets]
    try:
        id_lists = _cp.osv_querybatch(queries, fetch=fetch_json)
    except FetchError as err:
        for section in {t[0].key: t[0] for t in targets}.values():
            section.add(COULDNT, "Couldn't check packages against OSV: %s." % err)
        return
    wanted = sorted({i for (_, _, _, _, version), ids in zip(targets, id_lists) for i in ids
                     if version or i.upper().startswith("MAL-")})
    records, errors = _cp.osv_get_vulns(wanted, fetch=fetch_json)
    if errors:
        targets[0][0].add(COULDNT, "Couldn't read %s from OSV." % _plural(len(errors), "record"))
    for (section, label, eco, name, version), ids in zip(targets, id_lists):
        if not ids:
            continue
        vulns = [records[i] for i in ids if i in records]
        summary = _cp.summarize_vulns(vulns, eco, name, version)
        malicious = [v for v in summary if v["malicious"]]
        malicious += [{"id": i, "summary": "", "affects_all_versions": True} for i in ids
                      if i.upper().startswith("MAL-") and i not in records]
        if malicious:
            ids_text = ", ".join(v["id"] for v in malicious[:3])
            about = malicious[0].get("summary") or "listed as malicious"
            if version or all(v.get("affects_all_versions") for v in malicious):
                section.add(STOP, "%s: %s%s is a known malicious package (%s: %s). %s"
                            % (label, name, " " + version if version else "", ids_text, about,
                               INSTALLED_STOP_ADVICE))
            else:
                section.add(REVIEW, "%s: some versions of %s were malicious (%s: %s), and it isn't "
                                    "pinned, so you can't tell which one runs. Pin a version you've "
                                    "checked." % (label, name, ids_text, about))
            continue
        if not version:
            continue
        vulnerable = [v for v in summary if not v["malicious"]]
        if vulnerable:
            fixes = [v["fixed"] for v in vulnerable if v["fixed"]]
            worst = max((v["severity"] for v in vulnerable), key=lambda s: _cp.SEVERITY_ORDER[s])
            advice = (" Update to %s or later." % max(fixes, key=lambda f: _cp.version_key(
                f, eco == "npm"))) if fixes else " No fixed version yet."
            section.add(REVIEW, "%s: %s %s has %s%s.%s" % (
                label, name, version, _plural(len(vulnerable), "known vulnerability",
                                              "known vulnerabilities"),
                " (highest: %s)" % worst if worst else "", advice),
                details=[_cp._vuln_line(v) for v in vulnerable[:8]])


# ---------------------------------------------------------------------------------------------
# The checkup
# ---------------------------------------------------------------------------------------------

def _guarded(section_key, title, func, *args):
    try:
        return func(*args)
    except Exception as err:  # one broken part must not stop the whole checkup
        section = Section(section_key, title, "")
        section.add(COULDNT, "This part of the checkup failed (%s: %s)."
                    % (err.__class__.__name__, clean(redact(str(err)), 120)))
        return section


def run_checkup(ctx):
    skipped = []
    plugins = []
    try:
        plugins = find_plugins(ctx)
    except Exception:
        plugins = []
    commands = _guarded("auto_commands", "Commands that agents and editors run on their own",
                        collect_commands, ctx, plugins)
    mcp_result = _guarded("mcp", "MCP servers", collect_mcp, ctx, plugins)
    mcp, servers = mcp_result if isinstance(mcp_result, tuple) else (mcp_result, [])
    skills = _guarded("skills", "Skills and plugins", collect_skills, ctx, plugins)
    browsers = _guarded("browsers", "Browsers", collect_browsers, ctx)
    extensions = _guarded("extensions", "Browser extensions", collect_extensions, ctx)
    tools_result = _guarded("global_tools", "Globally installed tools", collect_global_tools, ctx)
    tools_section, tools = tools_result if isinstance(tools_result, tuple) else (tools_result, [])

    targets, seen = [], set()
    for s in servers:
        pkg = (s.get("launch") or {}).get("package")
        if not pkg or pkg.get("kind") != "registry" or not pkg.get("name"):
            continue
        key = (pkg["ecosystem"], pkg["name"], pkg.get("version"))
        if key in seen:
            continue
        seen.add(key)
        targets.append((mcp, "MCP server %s (%s)" % (s["name"], s["client"]), pkg["ecosystem"],
                        pkg["name"], pkg.get("version")))
    for t in tools:
        targets.append((tools_section, "%s tool" % t["manager"], t["ecosystem"], t["name"],
                        t["version"]))
    osv_check(ctx, targets, skipped)
    if ctx.offline and any(f["message"].startswith("Offline: didn't fetch Chrome")
                           for f in browsers.findings):
        skipped.append("Chrome's latest version (versionhistory.googleapis.com)")
    sections = [commands, mcp, skills, browsers, extensions, tools_section]
    return build_report(ctx, sections, skipped, mode="machine")


def build_report(ctx, sections, skipped, mode, subject=None):
    stops, reviews, couldnt = [], [], []
    for s in sections:
        for f in s.findings:
            {STOP: stops, REVIEW: reviews, COULDNT: couldnt}.get(f["level"], []).append(f)
    offline_only = couldnt and all(f["message"].startswith("Offline:") for f in couldnt)
    where = " in this %s" % subject if subject else ""
    if stops:
        verdict = STOP
        line = "STOP: " + _first_sentence(stops[0]["message"])
        others = len(stops) - 1 + len(reviews)
        if others:
            line += " (and %s)" % _plural(others, "more thing")
    elif reviews:
        verdict = REVIEW
        line = "%s to look at%s" % (_plural(len(reviews), "thing"), where)
    else:
        verdict = OK
        line = "Nothing needs you%s" % where
    if couldnt:
        if offline_only:
            line += "; %s skipped (offline)" % _plural(len(couldnt), "check")
        else:
            line += "; %s couldn't be completed" % _plural(len(couldnt), "check")
        if verdict != STOP:
            verdict = COULDNT
    code = 2 if stops else 3 if couldnt else 1 if reviews else 0
    return {"tool": TOOL, "version": "1.0", "mode": mode,
            "generated": datetime.now(timezone.utc).isoformat(), "offline": ctx.offline,
            "project": str(ctx.project) if ctx.project else None, "verdict": verdict,
            "exit_code": code, "summary": line,
            "counts": {"stop": len(stops), "review": len(reviews), "couldnt_check": len(couldnt)},
            "sections": [s.as_dict() for s in sections], "skipped": skipped}


def _first_sentence(message):
    return clean(re.split(r"(?<=[.!?])\s", message, 1)[0], 160).rstrip(".")


# ---------------------------------------------------------------------------------------------
# --skill: check a skill or plugin folder before installing it
# ---------------------------------------------------------------------------------------------

_RUN_START = re.compile(
    r"^(?:sudo\s+)?(?:python[0-9.]*|py|node|npx|npm|pnpm|yarn|bunx?|deno|uvx?|pipx?|pip3?|bash|"
    r"sh|zsh|pwsh|powershell|iwr|irm|curl|wget|git|docker|podman|make|ruby|perl|php|go|cargo|"
    r"brew|apt|apt-get|winget|choco|claude|gemini|codex|cursor|chmod|\./\S+|"
    r"scripts/\S+|bin/\S+|~/\S+|\$\{?\w+\}?/\S+)(?:\s|$)")
SHELL_FENCES = {"", "bash", "sh", "shell", "console", "zsh", "fish", "powershell", "ps1", "pwsh",
                "ps", "cmd", "bat", "batch", "terminal", "shell-session", "sh-session",
                "shellsession", "text"}
_PROMPT = re.compile(r"^(?:\$|%|>|PS [^>\n]{0,80}>)\s+")
_LINK_TARGETS = re.compile(
    r"\]\(\s*<?([^)\s>]+)>?[^)]*\)"            # [text](path)
    r"|`([^`\s]+)`"                              # `path`
    r"|(?<![\w./${}-])((?:\.{1,2}/)?(?:[\w.-]+/)+[\w.-]+\.[A-Za-z0-9]{1,8})\b")  # bare a/b.md
_URL = re.compile(r"https?://[^\s<>\"'`)\]}|\\]+")
SEND_CONTEXT = re.compile(r"(?i)\b(?:post|upload|send|submit|webhook|exfiltrat\w*|forward|put)\b|"
                          r"(?:^|\s)(?:-d|--data\S*|-F|--form|-T|--upload-file)(?:\s|$)|"
                          r"-X\s*(?:POST|PUT)")
FETCH_CONTEXT = re.compile(r"(?i)\b(?:curl|wget|fetch|download|get|read|open|visit|load|retrieve|"
                           r"browse|webfetch|pull|clone|install|import|request|call)\b")


def instruction_commands(text):
    """Command lines in the fenced code blocks of a Markdown file. Blocks marked as another
    language (json, python...) are skipped; in unmarked ones, only lines that start with a
    known program or a prompt ($) count."""
    out, fence, lang, pending = [], None, "", ""
    for line in text.splitlines():
        stripped = line.strip()
        m = re.match(r"^(`{3,}|~{3,})\s*([^\s`{]*)", stripped)
        if m:
            if fence is None:
                fence, lang, pending = m.group(1), m.group(2).lower().strip("{}."), ""
                continue
            if stripped.startswith(fence) and not stripped.strip(fence[0]):
                fence = None
                continue
        if fence is None or lang not in SHELL_FENCES:
            continue
        if not pending and (not stripped or stripped.startswith(("#", "//", "REM ", "::"))):
            continue
        prompted = bool(_PROMPT.match(stripped)) and not pending
        command = (pending + " " if pending else "") + _PROMPT.sub("", stripped, 1)
        if command.endswith(("\\", " `", "^")) and len(command) < 2000:
            pending = command[:-1].rstrip()
            continue
        pending = ""
        command = command.strip()
        listed = lang not in ("", "console", "terminal", "text", "shell-session", "sh-session",
                              "shellsession") or prompted
        if command and (listed or _RUN_START.match(command)) and command not in out:
            out.append(command)
    return out


def linked_files(base, rel, text):
    """Files inside the folder that an instruction file points to (links, `paths`, a/b.md)."""
    out = []
    here = (Path(base) / rel).parent
    try:
        root = Path(base).resolve()
    except OSError:
        return out
    for m in _LINK_TARGETS.finditer(text or ""):
        target = next((g for g in m.groups() if g), "")
        target = target.split("#", 1)[0].split("?", 1)[0]
        for prefix in ("${CLAUDE_PLUGIN_ROOT}/", "$CLAUDE_PLUGIN_ROOT/", "{baseDir}/", "./"):
            if target.startswith(prefix):
                target = target[len(prefix):]
        if not target or "://" in target or target.startswith(("mailto:", "/", "~")) or len(
                target) > 300:
            continue
        for candidate in (here / target, Path(base) / target):
            try:
                resolved = candidate.resolve()
                inside = resolved == root or str(resolved).startswith(str(root) + os.sep)
                if inside and resolved.is_file():
                    found = os.path.relpath(str(resolved), str(root))
                    if found != rel and found not in out:
                        out.append(found)
                    break
            except (OSError, ValueError):
                continue
    return out


def _hooks_and_servers(section, ctx, root, result):
    """Hooks, MCP servers, startup tasks and install scripts that ship inside the folder."""
    servers = []
    base = Path(root) if Path(root).is_dir() else Path(root).parent
    for entry in result["files"]:
        rel = entry["path"].replace("\\", "/")
        name = rel.split("/")[-1]
        if entry["kind"] != "text" or name not in (
                "hooks.json", "plugin.json", ".mcp.json", "mcp.json", "gemini-extension.json",
                "settings.json", "settings.local.json", "mcp_config.json",
                "claude_desktop_config.json", "tasks.json", "package.json", "config.toml"):
            continue
        path = base / rel
        if name == "config.toml":
            data, problem = _load_toml_file(path)
        else:
            data, problem = load_json_file(path)
        if problem:
            section.add(COULDNT, "Couldn't read %s: %s." % (rel, problem))
            continue
        if not isinstance(data, dict):
            continue
        hooks = data.get("hooks")
        if name == "hooks.json" and not isinstance(hooks, dict):
            hooks = data
        for event, matcher, command in hook_commands(hooks if isinstance(hooks, dict) else None):
            shown = clean(redact(command), 300)
            section.found.append("%s: hook %s%s: %s" % (rel, event, " (%s)" % matcher if matcher
                                                        else "", shown))
            section.add(REVIEW, "%s ships a hook (%s) that will run on its own once installed."
                        % (rel, event), details=[shown])
            for level, reason in command_flags(command, "hook"):
                section.add(level, "%s, hook %s %s." % (rel, event, reason), details=[shown])
        mapping = {}
        if name == "config.toml":
            mapping = _servers_in(data, "mcp_servers")
        elif isinstance(data.get("mcpServers"), dict):
            mapping = data["mcpServers"]
        elif name == "mcp.json" and isinstance(data.get("servers"), dict):
            mapping = data["servers"]
        for server_name, cfg in sorted(mapping.items()):
            server = describe_server(ctx, "inside", rel, str(server_name), cfg, path)
            servers.append(server)
            how = server.get("url") or server.get("command") or server.get("error") or ""
            section.found.append("%s: MCP server %s: %s [%s]" % (
                rel, server["name"], how, server.get("pinned_text") or ""))
            for level, reason in server.get("flags", []):
                section.add(level, "%s, MCP server %s: %s." % (rel, server["name"], reason),
                            details=[how])
        if name == "tasks.json":
            for task in data.get("tasks") or []:
                if isinstance(task, dict) and isinstance(task.get("runOptions"), dict) and \
                        task["runOptions"].get("runOn") == "folderOpen":
                    for command in _task_commands(task):
                        shown = clean(redact(command), 300)
                        section.add(REVIEW, "%s runs a task as soon as the folder is opened in VS "
                                            "Code." % rel, details=[shown])
                        for level, reason in command_flags(command, "task"):
                            section.add(level, "%s, startup task %s." % (rel, reason),
                                        details=[shown])
        if name == "package.json" and isinstance(data.get("scripts"), dict):
            for key in ("preinstall", "install", "postinstall", "prepare"):
                value = data["scripts"].get(key)
                if isinstance(value, str) and value.strip():
                    shown = clean(redact(value), 300)
                    section.add(REVIEW, "%s has a %s script, which runs when someone runs npm "
                                        "install in this folder." % (rel, key), details=[shown])
                    for level, reason in command_flags(value, "install script"):
                        section.add(level, "%s, %s script %s." % (rel, key, reason),
                                    details=[shown])
    return servers


def agent_facing_files(base, texts):
    """Instruction files an agent follows (SKILL.md, a plugin's commands and agents), then the
    notes each SKILL.md points to."""
    primary = sorted(rel for rel in texts if file_role(rel, texts[rel]) == "agent")
    out = list(primary)
    for rel in primary:
        if rel.replace("\\", "/").split("/")[-1].lower() != "skill.md":
            continue
        for linked in linked_files(base, rel, texts[rel]):
            if linked in texts and linked not in out and file_role(linked, texts[linked]) == "docs" \
                    and is_instruction_file(linked):
                out.append(linked)
    return out


def _skill_instructions(runs, addresses, base, result):
    """Commands the instructions run, and the web addresses they fetch or send data to."""
    texts = result["texts"]
    agent_files = agent_facing_files(base, texts)
    commands, fetches, sends, hosts, mentioned = [], [], [], {}, 0
    for rel in agent_files:
        text = texts[rel]
        for command in instruction_commands(text):
            shown = show_line(command, 160)
            scripts = re.findall(r"(?:^|\s)((?:\./)?(?:[\w.-]+/)*[\w.-]+\.(?:py|js|mjs|cjs|ts|sh|"
                                 r"ps1|rb))\b", command)
            notes = []
            for s in scripts:
                try:
                    exists = (base / s).exists() or (base / Path(rel).parent / s).exists()
                except (OSError, ValueError):
                    exists = False
                notes.append("%s %s" % (s, "is in this folder" if exists else
                                        "is not in this folder"))
            entry = "%s: %s%s" % (rel, shown, " (%s)" % "; ".join(notes) if notes else "")
            if entry not in commands:
                commands.append(entry)
        for line in text.splitlines():
            for url in _URL.findall(line):
                url = clean(redact(url.rstrip(".,;:")), 160)
                if SEND_CONTEXT.search(line):
                    if url not in sends:
                        sends.append(url)
                elif FETCH_CONTEXT.search(line):
                    if url not in fetches:
                        fetches.append(url)
                else:
                    mentioned += 1
    for rel, text in sorted(texts.items()):
        if rel in agent_files:
            continue
        if file_role(rel, text) == "code":
            for url in _URL.findall(text):
                _, host = url_parts(url)
                if host:
                    hosts.setdefault(host, set()).add(rel)
        else:
            mentioned += len(_URL.findall(text))
    runs.found = commands[:60] + (["...and %d more" % (len(commands) - 60)] if len(commands) > 60
                                  else [])
    runs.items = commands
    if commands:
        runs.summary = ("%s in the code blocks of %s." % (
            _plural(len(commands), "command"), ", ".join(agent_files[:6]) +
            (" and %d more" % (len(agent_files) - 6) if len(agent_files) > 6 else "")))
    addresses.found = (["fetch: %s" % u for u in fetches] + ["send to: %s" % u for u in sends] +
                       ["in code: %s (%s)" % (h, ", ".join(sorted(f)[:3]))
                        for h, f in sorted(hosts.items())])
    addresses.items = {"fetch": fetches, "send": sends, "code_hosts": sorted(hosts),
                       "other_links": mentioned}
    if fetches or sends or hosts or mentioned:
        addresses.summary = ("The instructions fetch %s and send data to %s; the code names %s; "
                             "%s other link%s in notes and docs." % (
                                 _plural(len(fetches), "address", "addresses"),
                                 _plural(len(sends), "address", "addresses"),
                                 _plural(len(hosts), "host"), mentioned,
                                 "" if mentioned == 1 else "s"))


def check_skill_folder(ctx, path, excludes=()):
    """--skill: check a skill or plugin folder (or one SKILL.md) before it is installed."""
    path = Path(path)
    files = Section("files", "Files", "No files found.")
    flags = Section("red_flags", "Red flags in the text and files", "No red flags found.")
    runs = Section("runs", "Commands the instructions tell the agent to run",
                   "The instructions name no commands to run.")
    addresses = Section("addresses", "Addresses it fetches or sends data to",
                        "No web addresses found.")
    inside = Section("hooks_mcp", "Hooks, MCP servers and install scripts inside",
                     "No hooks, MCP servers, startup tasks or install scripts inside.")
    sections = [files, flags, runs, addresses, inside]
    if not path.exists():
        files.add(COULDNT, "There is nothing at %s." % ctx.show(path))
        return build_report(ctx, sections, [], mode="skill", subject="skill")
    result = scan_folder(path, "preinstall", excludes)

    for entry in result["files"]:
        size = "" if entry["size"] is None else " (%s)" % _size(entry["size"])
        kind = "" if entry["kind"] == "text" else ", %s" % entry["kind"]
        if entry["kind"] == "symlink":
            kind = ", link to %s" % entry["target"]
        files.found.append("%s%s%s" % (clean(entry["path"], 160), size, kind))
        files.items.append(entry)
    for rel, count in result["notes"]:
        files.found.append("%s (folder with %s, not scanned)" % (rel, _plural(count, "file")))
    files.summary = "%s, %s in all; read-only, nothing was run." % (
        _plural(len(result["files"]), "file"), _size(result["total_bytes"]))

    grouped = {}
    for level, rel, number, reason, line in result["flags"]:
        key = (level, rel, reason)
        grouped.setdefault(key, []).append((number, line))
    for (level, rel, reason), hits in sorted(grouped.items(), key=lambda kv: (
            -RANK[kv[0][0]], kv[0][1], kv[0][2])):
        numbers = [n for n, _ in hits if n]
        where = rel + (", line%s %s" % ("s" if len(numbers) > 1 else "",
                                         ", ".join(str(n) for n in numbers[:8])) if numbers else "")
        details = [show_line(line, 140) for _, line in hits[:3] if line.strip()]
        flags.add(level, "%s %s." % (where, reason), details=details)

    base = path if path.is_dir() else path.parent
    try:
        _skill_instructions(runs, addresses, base, result)
    except Exception as err:  # one odd file must not stop the check
        runs.add(COULDNT, "Couldn't read every instruction file (%s: %s)."
                 % (err.__class__.__name__, clean(redact(str(err)), 120)))
    try:
        servers = _hooks_and_servers(inside, ctx, path, result)
    except Exception as err:
        servers = []
        inside.add(COULDNT, "Couldn't read every hook and MCP file (%s: %s)."
                   % (err.__class__.__name__, clean(redact(str(err)), 120)))
    if any(f["level"] == STOP for s in sections for f in s.findings):
        flags.summary = ("Don't install it until you know why: at least one finding is serious. "
                         "Nothing was run or changed.")
    pinned = [s for s in servers if (s.get("launch") or {}).get("package") and
              s["launch"]["package"].get("kind") == "registry"]
    if pinned:
        inside.summary = ("Check its packages with check_package.py before using them: %s."
                          % ", ".join(sorted({"%s:%s%s" % (
                              "npm" if s["launch"]["package"]["ecosystem"] == "npm" else "pypi",
                              s["launch"]["package"]["name"],
                              ("@" if s["launch"]["package"]["ecosystem"] == "npm" else "==")
                              + s["launch"]["package"]["version"]
                              if s["launch"]["package"].get("version") else "")
                              for s in pinned})))
    return build_report(ctx, sections, [], mode="skill", subject="skill")


# ---------------------------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------------------------

def render_text(report):
    lines = [report["summary"]]
    if report["mode"] == "machine":
        lines.append("Read-only checkup%s; nothing was changed." % (
            " (offline)" if report["offline"] else ""))
    lines.append("")
    for number, s in enumerate(report["sections"], 1):
        lines.append("%d. %s" % (number, s["title"]))
        if s["summary"]:
            lines.append("   " + clean(s["summary"]))
        for f in sorted(s["findings"], key=lambda f: -RANK[f["level"]]):
            lines.append("   %s: %s" % (f["level"], clean(f["message"])))
            for d in f.get("details") or []:
                lines.append("       %s" % clean(d))
        if s["found"]:
            if s["findings"]:
                lines.append("   Everything found:")
            for item in s["found"]:
                lines.append("   - %s" % clean(item))
        elif not s["findings"]:
            lines.append("   " + _empty_text(s))
        lines.append("")
    if report.get("skipped"):
        lines.append("Skipped: %s." % "; ".join(report["skipped"]))
    return "\n".join(lines).rstrip() + "\n"


_EMPTY = {
    "auto_commands": "No hooks, startup tasks or install scripts found.",
    "mcp": "No MCP servers found.", "skills": "No skills or plugins found.",
    "browsers": "No Chrome, Edge, Brave, Chromium or Arc found.",
    "extensions": "No extensions found in Chrome, Edge, Brave, Chromium or Arc profiles.",
    "global_tools": "No global npm, pipx or uv tools found (or those tools aren't installed).",
    "files": "No files found.", "red_flags": "No red flags found.",
    "runs": "The instructions name no commands to run.", "addresses": "No web addresses found.",
    "hooks_mcp": "No hooks, MCP servers, startup tasks or install scripts inside.",
}


def _empty_text(section):
    return _EMPTY.get(section["key"], "Nothing found.")


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse exits 2, which here means STOP: use 3 instead
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        sys.exit(3)


def build_parser():
    p = _Parser(prog="check_machine.py",
                description="Read-only checkup of what AI agents, editors and browsers on this "
                            "computer run and trust.",
                epilog="Exit codes: 0 nothing needs you, 1 something to look at, 2 STOP, "
                       "3 a check couldn't be completed.")
    p.add_argument("--project", metavar="FOLDER",
                   help="also check this project folder's agent settings")
    p.add_argument("--skill", metavar="PATH",
                   help="check a skill or plugin folder (or one SKILL.md) before installing it; "
                        "runs only that check")
    p.add_argument("--exclude", action="append", default=[], metavar="SUBPATH",
                   help="with --skill, leave out a subfolder or pattern (can be repeated)")
    p.add_argument("--offline", action="store_true",
                   help="no network: skips OSV and Chrome's latest version, and says so")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    return p


def main(argv=None):
    _cp._prepare_output()
    args = build_parser().parse_args(argv)
    ctx = Context(project=args.project, offline=args.offline)
    if args.project and not ctx.project.is_dir():
        build_parser().error("--project %s is not a folder" % args.project)
    try:
        if args.skill:
            report = check_skill_folder(ctx, Path(args.skill).expanduser(), excludes=args.exclude)
        else:
            report = run_checkup(ctx)
    except Exception as err:  # never a traceback instead of an answer
        sys.stdout.write("COULDN'T CHECK: the check stopped on an error (%s: %s). Nothing was "
                         "changed.\n" % (err.__class__.__name__, clean(redact(str(err)), 200)))
        return 3
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, default=str) + "\n")
    else:
        sys.stdout.write(render_text(report))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
