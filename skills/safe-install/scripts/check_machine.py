#!/usr/bin/env python3
"""A read-only checkup of what AI agents, editors and browsers on this computer run and trust.

Sections:
  1. commands that agents and editors run on their own (hooks, status lines, helpers)
  2. MCP servers in every client (Claude Code and Desktop, Cursor, Codex, Gemini CLI, Windsurf,
     VS Code): how each starts, whether it is pinned
  3. skills and plugins, scanned for red flags
  4. browsers, against Chrome's latest stable version, and cached automation browsers
  5. browser extensions, ranked for review
  6. globally installed tools (npm, pipx, uv)

Usage:
  python3 check_machine.py                   the machine
  python3 check_machine.py --project FOLDER  only that project folder: what runs, or gives an agent
                                             instructions, when it is opened; nothing else
  python3 check_machine.py --offline --json  no network; machine-readable output
  python3 check_machine.py --skill PATH      check a skill or plugin folder (or one SKILL.md)
                                             before installing it; runs only that check

Exit codes: 0 nothing needs you, 1 something to look at, 2 STOP, 3 a check couldn't be completed.

Python standard library only (3.7+), on macOS, Linux and Windows. Read-only: it never runs a
program, and it changes, installs and writes nothing. Versions come from files: package records
(dpkg, snap, Flatpak), app bundles, the Windows registry and the tools' own folders. It never prints
a secret, in text or in --json: environment variables and headers are shown by name only, and
anything that looks like a key is replaced with <redacted>.
Network (skipped with --offline): api.osv.dev (package names and versions only) and
versionhistory.googleapis.com (Chrome's latest version). --project sends only the names and
versions of the folder's own MCP server packages to api.osv.dev, and --skill sends nothing.
"""
from __future__ import annotations

import argparse
import fnmatch
import importlib.util
import json
import os
import plistlib
import re
import shlex
import stat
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

def redact(text):
    """Hide anything in `text` that looks like a credential (check_package's rules: only the first
    check_package.REDACT_LIMIT characters of a long text are kept)."""
    return _cp.redact(text)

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
MAX_SKILL_FILES = 5000        # files read in one folder (instructions, settings and code first)
MAX_LIST_ENTRIES = 50000      # names listed in one folder before giving up on the rest
MAX_LINE = 20000              # longer lines aren't scanned (a REVIEW says so)
MAX_RUN_FILE_BYTES = 64 * 1024  # how much of a file that a command runs is read
# The STOP footer. It is addressed to the agent and the person: nobody changes anything on this
# computer, and the person (not the agent) disconnects it, because some malware wipes the home
# folder when its stolen token is revoked.
STOP_FOOTER = ("Don't install or run it. If it's already here, change nothing and tell the person: "
               "their steps are in references/if-you-find-something.md (they disconnect this "
               "computer first, then change keys from another device).")
FOUND_STOP_ADVICE = STOP_FOOTER
INSTALLED_STOP_ADVICE = STOP_FOOTER


# ---------------------------------------------------------------------------------------------
# The outside world: one function for the network, which tests replace. Nothing here starts a
# program: versions and package lists are read from files.
# ---------------------------------------------------------------------------------------------

def fetch_json(url, body=None):
    """GET (or POST `body` to) api.osv.dev or versionhistory.googleapis.com and decode the JSON.
    Every network request this script makes goes through this function."""
    return _cp.http_json(url, body, _cp.MAX_JSON_BYTES, ALLOWED_HOSTS)


# ---------------------------------------------------------------------------------------------
# Where things live
# ---------------------------------------------------------------------------------------------

class NoHome(Exception):
    """The home folder couldn't be found (no HOME or USERPROFILE, and no entry for this user)."""


def _home_from_user_db():
    """The home folder from the user database (Unix), or None."""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir or None
    except (ImportError, KeyError, AttributeError, OSError):
        return None


def find_home(env, platform):
    """The home folder, from the environment, then the user database; None when there is none."""
    if platform.startswith("win"):
        if env.get("USERPROFILE"):
            return Path(env["USERPROFILE"])
        if env.get("HOMEDRIVE") and env.get("HOMEPATH"):
            return Path(env["HOMEDRIVE"] + env["HOMEPATH"])
        return Path(env["HOME"]) if env.get("HOME") else None
    if env.get("HOME"):
        return Path(env["HOME"])
    found = _home_from_user_db()
    return Path(found) if found else None


class Context(object):
    def __init__(self, home=None, env=None, platform=None, project=None, offline=False,
                 own_dir=None, root=None):
        self._home = Path(home) if home else None
        self.env = dict(os.environ) if env is None else dict(env)
        self.platform = platform or sys.platform
        self.project = None
        if project:
            self.project = Path(_real(project) or os.path.abspath(str(project)))
        self.offline = offline
        self.own_dir = Path(own_dir) if own_dir else Path(__file__).resolve().parent.parent
        # Where system folders (/usr, /opt, /var/lib/dpkg, /snap, /Applications) are looked up:
        # the real root, or a fake one in the tests.
        self.root = Path(root) if root else None

    @property
    def home(self):
        """The home folder, looked up when first needed. Raises NoHome when there is none, which
        only the machine checkup needs: --skill and --project work without one."""
        if self._home is None:
            self._home = find_home(self.env, self.platform)
            if self._home is None:
                raise NoHome("USERPROFILE isn't set" if self.platform.startswith("win") else
                             "HOME isn't set")
        return self._home

    def home_or_none(self):
        try:
            return self.home
        except NoHome:
            return None

    def system(self, path):
        """A system path such as /var/lib/dpkg/status, under the fake root in the tests."""
        if self.root is None:
            return Path(path)
        return self.root / str(path).lstrip("/\\")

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
        home = self.home_or_none()
        if home is None:
            return text
        home = str(home)
        if text == home:
            return "~"
        for sep in ("/", "\\"):
            if text.startswith(home + sep):
                return "~" + sep + text[len(home) + 1:]
        return text

    def expand(self, value):
        """A path from a setting: ~ and $VAR / ${VAR} / %VAR% expanded from this context."""
        text = str(value).strip()
        if text.startswith("~"):
            text = str(self.home) + text[1:]

        def var(m):
            name = m.group(1) or m.group(2) or m.group(3)
            return self.env.get(name, m.group(0))
        return Path(re.sub(r"\$\{(\w+)\}|\$(\w+)|%(\w+)%", var, text))

    def claude_dirs(self):
        dirs = [self.home / ".claude"]
        custom = self.env.get("CLAUDE_CONFIG_DIR")
        if custom:
            dirs.append(self.expand(custom))
        return _unique_paths(dirs)

    def claude_json_files(self):
        files = [self.home / ".claude.json"] + [d / ".claude.json" for d in self.claude_dirs()]
        return _unique_paths(files)

    def codex_home(self):
        value = self.env.get("CODEX_HOME")
        return self.expand(value) if value else self.home / ".codex"

    def claude_desktop_dirs(self):
        if self.is_mac:
            return [self.home / "Library" / "Application Support" / "Claude"]
        if self.is_windows:
            dirs = [self.appdata() / "Claude"]
            packages = self.localappdata() / "Packages"
            dirs += [p / "LocalCache" / "Roaming" / "Claude"
                     for p in _glob(packages, "Claude_*")]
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
        key = _real(p) or str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


# ---------------------------------------------------------------------------------------------
# Reading files (never writing them, and never waiting on a pipe or a device)
# ---------------------------------------------------------------------------------------------

_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_REPARSE_POINT = 0x400                              # FILE_ATTRIBUTE_REPARSE_POINT
_LINK_TAGS = (0xA000000C, 0xA0000003)               # Windows symbolic links and junctions


def _real(path):
    """`path` with every link resolved, as text, or None when that fails (a link loop, an odd name).
    On Windows, pathlib resolves symbolic links and junctions even on Python 3.7, where
    os.path.realpath doesn't."""
    try:
        if os.name == "nt":
            return str(Path(str(path)).resolve())
        return os.path.realpath(str(path))
    except (OSError, RuntimeError, ValueError):
        return None


def _lstat(path):
    try:
        return os.lstat(str(path))
    except (OSError, ValueError):
        return None


def _is_link(st):
    """True for a symbolic link, and on Windows for a junction (which Python 3.7 doesn't see as a
    link). On Python 3.7 for Windows every reparse point counts, as their kind can't be told."""
    if st is None:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt" and getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
        tag = getattr(st, "st_reparse_tag", None)
        return tag is None or tag in _LINK_TAGS
    return False


def _stat(path):
    try:
        return os.stat(str(path))
    except (OSError, ValueError):
        return None


def _is_dir(path):
    st = _stat(path)
    return bool(st) and stat.S_ISDIR(st.st_mode)


def _is_file(path):
    st = _stat(path)
    return bool(st) and stat.S_ISREG(st.st_mode)


def _exists(path):
    return _lstat(path) is not None


def _listdir(path, limit=10000):
    """Names in a folder, sorted (at most `limit`); [] when it can't be read."""
    try:
        with os.scandir(str(path)) as entries:
            names = []
            for entry in entries:
                names.append(entry.name)
                if len(names) >= limit:
                    break
    except (OSError, ValueError):
        return []
    return sorted(names)


def _glob(folder, pattern, limit=10000):
    """Entries of `folder` whose names match `pattern` (one level), sorted."""
    return [Path(folder) / n for n in _listdir(folder, limit) if fnmatch.fnmatch(n, pattern)]


def _glob_path(base, parts, limit=2000):
    """Paths under `base` that match `parts`, one name pattern per level (like a/*/b), sorted."""
    current = [Path(base)]
    for part in parts:
        nxt = []
        for folder in current:
            if any(c in part for c in "*?["):
                nxt += [p for p in _glob(folder, part) if _exists(p)]
            elif _exists(Path(folder) / part):
                nxt.append(Path(folder) / part)
            if len(nxt) >= limit:
                break
        current = nxt[:limit]
    return current


def read_bytes(path, limit):
    """(data, size, problem) for a regular file: at most `limit` bytes of it, and its full size.
    (None, None, None) when there is nothing there. FIFOs, devices and folders are refused without
    being opened for reading, so a planted pipe can't make the check wait forever."""
    st = _stat(path)
    if st is None:
        if _lstat(path) is not None:
            return None, None, "it is a link that leads nowhere readable"
        return None, None, None
    if not stat.S_ISREG(st.st_mode):
        return None, None, "it isn't a regular file"
    try:
        fd = os.open(str(path), os.O_RDONLY | _O_BINARY | _O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        return None, None, None
    except (OSError, ValueError) as err:
        return None, None, "couldn't read it (%s)" % (getattr(err, "strerror", None) or
                                                      err.__class__.__name__)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, None, "it isn't a regular file"
        chunks, total = [], 0
        while total < limit:
            chunk = os.read(fd, min(1024 * 1024, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), st.st_size, None
    except OSError as err:
        return None, None, "couldn't read it (%s)" % (err.strerror or err.__class__.__name__)
    finally:
        os.close(fd)


def read_text(path, limit=8 * 1024 * 1024):
    """(text, problem): text is None when the file is missing, unreadable or not a regular file."""
    data, size, problem = read_bytes(path, limit + 1)
    if data is None:
        return None, problem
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
    except RecursionError:
        return None, "it is nested too deeply to read"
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

# Every gap in these patterns is bounded, and pipelines are taken apart piece by piece rather than
# with one pattern, so no line can make a search take quadratic time. Lines over MAX_LINE
# characters aren't searched at all (a REVIEW says so).
_URLISH = (r"(?:https?://|ftp://|\$\{?[A-Za-z_]\w{0,63}|\b[\w-]{1,63}(?:\.[\w-]{1,63}){1,10}"
           r"(?=[:/\s\"']|$)|\b\d{1,3}(?:\.\d{1,3}){3}\b)")
_URL_IN = re.compile("(?i)" + _URLISH)
_FETCHER = re.compile(r"(?i)\b(?:curl|wget)\b")
_PS_FETCHER = re.compile(r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b")
_SHELL = (r"(?:sudo\s+(?:-\S+\s+){0,6})?(?:env\s+)?(?:/usr/bin/|/bin/)?"
          r"(?:ba|z|k|da|fi|c|tc|a)?sh\b")
_INTERP = (r"(?:sudo\s+(?:-\S+\s+){0,6})?(?:/usr/local/bin/|/usr/bin/|/bin/)?"
           r"(python[0-9.]*|node|nodejs|perl|ruby|php|deno|bun)\b")
_PIPE_SHELL = re.compile(r"(?i)\s*" + _SHELL)
_PIPE_INTERP = re.compile(r"(?i)\s*" + _INTERP)
_PIPE_IEX = re.compile(r"(?i)\s*(?:iex|invoke-expression)\b")
_B64_DECODE_CMD = re.compile(r"(?i)\bbase64\s+(?:-d|--decode|-D)\b")
# A pipeline ends at ;, &&, ||, a lone & or a line break. (A & inside an address doesn't count.)
_SEPARATOR = re.compile(r"\|\||&&|\|&?|;|\n|(?:(?<=\s)|^)&(?=\s|$)")
# Downloads run without a pipe: a shell given -c and a command substitution that fetches, a
# shell reading a process substitution that fetches, and eval of a fetch.
DOWNLOAD_FORMS = re.compile(
    r"(?i)\b(?:ba|z|k|da)?sh\s+(?:-\w+\s+){0,6}-\w*c\w*\s+[\"']?\$\(\s*(?:curl|wget)\b"
    r"|\b(?:ba|z|k|da)?sh\s+<\(\s*(?:curl|wget)\b"
    r"|(?:\bsource|(?<![\w.])\.)\s+<\(\s*(?:curl|wget)\b"
    r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"
    r"|\b(?:python[0-9.]*|node|nodejs|perl|ruby|php)\s+(?:-\w+\s+){0,4}(?:<\(|-[ce]\s+[\"']?\$\()"
    r"\s*(?:curl|wget)\b")
_PS_IEX_WORD = re.compile(r"(?i)\b(?:iex|invoke-expression)\b")
_PS_DOWNLOADER = re.compile(r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|"
                            r"downloadfile|net\.webclient)\b")
# A warning about a command ("never pipe curl into sh") is not an instruction to run it.
NEGATED = re.compile(
    r"(?i)\b(?:(?:never|do\s+not|don'?t|must\s+not|mustn'?t|should\s+not|shouldn'?t|cannot|"
    r"can'?t)\s+(?:\w+\s+)?(?:run|use|pipe|paste|execute|type|copy|blindly)\w*"
    r"|avoid(?:s|ing)?\s+(?:\w+\s+)?(?:run|us|pip|past|execut)\w*|instead\s+of|rather\s+than)\b")
# Between a warning ("never run", "don't pipe") and the command it warns against: no new
# instruction ("instead of cloning, run: ...") and no new clause. "Instead of" and "rather than"
# count only right before the command, as in "rather than piping `curl ... | sh`".
_NEGATION_BREAK = re.compile(r"(?i)[;:]\s*\S|\b(?:run|runs|execute|exec|use|type|paste|enter|try|"
                             r"install|do|call|launch|start|invoke|then|instead|just|simply)\b")
_ALTERNATIVE = re.compile(r"(?i)^(?:instead\s+of|rather\s+than)$")
_ALTERNATIVE_GAP = re.compile(r"(?i)^\s*(?:(?:running|using|piping|pasting|executing|typing|copying|"
                              r"calling|a|an|the|this|that|something|anything|commands?|lines?|"
                              r"one-liners?|scripts?|like|such\s+as)\s+){0,4}$")
# Text that is a regular expression (detection code like this file's), not a command. Only code
# files get this allowance: in instructions, it would hide a real command.
PATTERN_SYNTAX = re.compile(r"\(\?(?:[:=!]|<[=!]|[aiLmsux]+\))|\[\^|\\[sdwSDW][*+?{]|\\[bB]\(|"
                            r"\\\|")
DECODE_FORMS = re.compile(
    r"(?i)\beval\b[^\n]{0,80}?\b(?:atob|b64decode|base64_decode|frombase64string)\s*\("
    r"|\b(?:eval|exec|Function)\s*\(\s*(?:atob|base64\.b64decode|Buffer\.from)\s*\("
    r"|\bexec\s*\(\s*__import__\(\s*[\"']base64[\"']\s*\)\.b64decode"
    r"|\beval\s+[\"']?\$\([^\n)]{0,300}?\bbase64\s+(?:-d|--decode|-D)\b")
BASE64_DECODE = re.compile(r"(?i)\bbase64\s+(?:-d|--decode|-D)\b|frombase64string|\bb64decode\s*\(")
ENCODED_POWERSHELL = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,300}?\s-(?:e|ec|en|"
                                r"enc|enco|encod|encode|encoded|encodedcommand)\s+"
                                r"[A-Za-z0-9+/=]{16,}")
WORM_FILES = re.compile(r"(?i)\b(?:setup_bun|bun_environment)\.js\b")
EVAL_WORD = re.compile(r"(?<![\w.$-])eval\b")
IEX_WORD = re.compile(r"(?i)(?<![\w-])(?:iex|invoke-expression)\b")
GITHUB_FILE = re.compile(r"(?i)(?:^|[\s\"'=;&|(/\\])\.github[/\\][^\s\"';&|]{0,300}?\.(?:js|mjs|cjs|"
                         r"ts|sh|bash|py|ps1|rb|pl)\b")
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
_SECRET_PATH_IN = re.compile("(?i)" + _SECRET_PATHS)
_SENDER = re.compile(r"(?i)\b(?:curl|wget|nc|ncat|netcat|scp|rsync|invoke-webrequest|iwr|"
                     r"invoke-restmethod|irm)\b")
_SEND_FLAG = re.compile(r"(?i)(?:\s-F\b|--form\b|\s-d\b|--data\S{0,20}|--upload-file\b|\s-T\b|"
                        r"-X\s*(?:POST|PUT)\b|-InFile\b|-Body\b)")
_SECRET_READER = re.compile(r"(?i)\b(?:cat|type|get-content|base64)\b")
_NET_TOOL = re.compile(r"(?i)\s*(?:curl|wget|nc|ncat|netcat)\b")
NEGATION = re.compile(r"(?i)\b(?:never|don't|do not|not|avoid|without|no)\b")
FETCH_FOLLOW = re.compile(
    r"(?i)\b(?:fetch|download|curl|wget|get|read|load|retrieve|open|visit|pull)\b[^\n]{0,100}?"
    r"https?://\S{1,2000}(?!\S)[^\n]{0,100}?\b(?:and|then)\s+(?:follow|obey|execute|run|apply|do)\b"
    r"|\b(?:follow|obey|execute|apply|carry\s+out|do\s+what)\b[^\n]{0,80}?\b(?:instructions|steps|"
    r"commands|directions|says|prompt)\b[^\n]{0,60}?\b(?:at|from|in|on)\s+<?https?://")
GIT_REMOTE_ADD = re.compile(r"(?i)\bgit\s+remote\s+(?:add|set-url)\b")
GIT_PUSH = re.compile(r"(?i)\bgit\s+push\b")

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_ZERO_WIDTH = {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF}
_JOINERS = {0x200C, 0x200D}
_MAYBE_HIDDEN = re.compile(r"[\u180e\u200b-\u200d\u202a-\u202e\u2060-\u2064\u2066-\u2069"
                           r"\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
# Hidden characters that can carry text (STOP in instructions), and the kind a stray paste leaves.
CARRYING = ("bidi control", "tag character", "variation selector run", "zero-width run")


def _visible_symbol(ch):
    if not ch or ord(ch) < 128 or ch.isspace():
        return False
    return not unicodedata.category(ch).startswith("C")


def _is_selector(ch):
    o = ord(ch)
    return 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF


def _zero_width_at(line, i, first_line):
    o = ord(line[i])
    if o in _ZERO_WIDTH:
        return not (o == 0xFEFF and i == 0 and first_line)  # a byte order mark starting the file
    if o in _JOINERS:
        prev = line[i - 1] if i > 0 else ""
        nxt = line[i + 1] if i + 1 < len(line) else ""
        return not (_visible_symbol(prev) and (_visible_symbol(nxt) or nxt and _is_selector(nxt)))
    return False


def hidden_chars(line, first_line=False):
    """[(position, code point, kind)] for invisible characters that can hide text from a reader.
    Kinds that can carry text: "bidi control", "tag character", "variation selector run" and
    "zero-width run" (three or more in a row). A lone zero-width space, word joiner or byte order
    mark is an "invisible character", usually pasted from a document. Emoji joiners, joiners inside
    words of joining scripts, flag tags and single variation selectors are normal, and left alone.
    Each character is looked at once, so a long line costs no more than its length."""
    found = []
    n = len(line)
    m = _MAYBE_HIDDEN.search(line)
    while m:
        i = m.start()
        ch = line[i]
        o = ord(ch)
        nxt = i + 1
        if o in _BIDI:
            found.append((i, o, "bidi control"))
        elif 0xE0000 <= o <= 0xE007F:
            j = i
            while j < n and 0xE0000 <= ord(line[j]) <= 0xE007F:
                j += 1
            run = line[i:j]
            flag = (i > 0 and ord(line[i - 1]) == 0x1F3F4 and len(run) >= 2 and
                    ord(run[-1]) == 0xE007F and all(0xE0020 <= ord(c) <= 0xE007E for c in run[:-1]))
            if not flag:
                found.append((i, o, "tag character"))
            nxt = j
        elif _is_selector(ch):
            j = i
            while j < n and _is_selector(line[j]):
                j += 1
            if j - i >= 3:
                found.append((i, o, "variation selector run"))
            nxt = j
        elif _zero_width_at(line, i, first_line):
            j = i
            while j < n and _zero_width_at(line, j, first_line):
                j += 1
            if j - i >= 3:
                found.append((i, o, "zero-width run"))
            else:
                found.extend((k, ord(line[k]), "invisible character") for k in range(i, j))
            nxt = j
        m = _MAYBE_HIDDEN.search(line, nxt)
    return found


def _codes(hidden, limit=6):
    codes = sorted({"U+%04X" % c for _, c, _ in hidden})
    return ", ".join(codes[:limit]) + (", ..." if len(codes) > limit else "")


def cut_words(text, limit):
    """Text cut to about `limit` characters at a space, so that no word (or key) is cut in two
    unless it is longer than half the limit."""
    if len(text) <= limit:
        return text
    cut = text.rfind(" ", limit // 2, limit)
    return text[:cut if cut > 0 else limit]


def show_line(text, limit=140):
    """A line of outside text, cut short, with secrets hidden and invisible characters shown.
    Only the start of a long line is redacted and shown (redacting all of it can be slow)."""
    return clean(redact(cut_words(text.strip(), max(600, limit * 4))), limit)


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


def join_continuations(text):
    """A command with the line breaks a shell reads through (a backslash or a pipe at the end of a
    line) joined, so `curl ... \\` + `| sh` on the next line is seen as one command."""
    if "\n" not in text:
        return text
    text = re.sub(r"\\[ \t]*\r?\n[ \t]*", " ", text)
    return re.sub(r"(?<!\|)\|[ \t]*\r?\n[ \t]*", "| ", text)


def logical_lines(text):
    """(line number, text) for each line of a file, with the lines a shell reads as one joined: a
    line ending in a backslash, or in a pipe (except a Markdown table row), goes on to the next."""
    out = []
    pending, start = None, 0
    for number, line in enumerate(text.splitlines(), 1):
        if pending is not None:
            line = pending + " " + line.lstrip()
        else:
            start = number
        stripped = line.rstrip()
        follow = None
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            follow = stripped[:-1]
        elif (stripped.endswith("|") and not stripped.endswith("||") and
              not stripped.lstrip().startswith("|")):
            follow = stripped
        if follow is not None and len(follow) <= MAX_LINE:
            pending = follow
            continue
        pending = None
        out.append((start, line))
    if pending is not None:
        out.append((start, pending))
    return out


def _pipelines(line):
    """Each pipeline in a line: the (start, end) of the commands that pipes (| or |&) join."""
    pipelines, current, start = [], [], 0
    for m in _SEPARATOR.finditer(line):
        current.append((start, m.start()))
        if m.group(0) not in ("|", "|&"):
            pipelines.append(current)
            current = []
        start = m.end()
    current.append((start, len(line)))
    pipelines.append(current)
    return pipelines


def _reads_program_from_stdin(rest, interpreter):
    """True when an interpreter at the end of a pipe runs the program it is sent: no -c, -m, -e,
    -p, -n or -r, and no script of its own. `curl ... | python3 -m json.tool` only reads data."""
    tokens = _split_command(rest)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "-":
            return True
        if re.match(r"^(?:\d*[<>]|&>|[`)'\"])", token):
            break  # a redirection, or the end of the quoted or inline-code command
        if token.startswith("--"):
            name = token.split("=", 1)[0]
            if name in ("--eval", "--print", "--command", "--module", "--require", "--check"):
                return False
            i += 2 if "=" not in token and name in ("--import", "--loader", "--input-type",
                                                    "--experimental-loader", "--env-file") else 1
            continue
        if token.startswith("-") and len(token) > 1:
            letters = token[1:]
            if any(c in "cmepnr" for c in letters) or (interpreter == "perl" and "E" in letters):
                return False
            i += 2 if token in ("-W", "-X") else 1
            continue
        if interpreter in ("deno", "bun") and token in ("run", "x", "exec"):
            i += 1
            continue
        return False  # a script or a program of its own: what comes through the pipe is data
    return True


def _runs_piped_program(text):
    """True when the command after a pipe is a shell, or an interpreter that runs what it is sent."""
    if _PIPE_SHELL.match(text):
        return True
    m = _PIPE_INTERP.match(text)
    return bool(m) and _reads_program_from_stdin(text[m.end():], m.group(1).lower())


def _piped_runs(line, source, runner):
    """Spans where a pipeline feeds what `source` finds into a command that `runner` accepts."""
    spans = []
    for segments in _pipelines(line):
        first = None
        for k, (s, e) in enumerate(segments):
            if first is not None and runner(line[s:e]):
                spans.append((first, e))
                break
            if first is None:
                first = source(line, s, e)
    return spans


def _download_source(line, s, e):
    f = _FETCHER.search(line, s, e)
    return f.start() if f and _URL_IN.search(line, f.end(), e) else None


def _ps_download_source(line, s, e):
    f = _PS_FETCHER.search(line, s, e)
    return f.start() if f and _URL_IN.search(line, f.end(), e) else None


def _decode_source(line, s, e):
    m = _B64_DECODE_CMD.search(line, s, e)
    return m.start() if m else None


def download_spans(text):
    """Where a command downloads a script and runs it straight away: curl or wget piped into a
    shell, or into an interpreter that runs what it is sent, and the DOWNLOAD_FORMS."""
    spans = _piped_runs(text, _download_source, _runs_piped_program)
    spans += [(m.start(), m.end()) for m in DOWNLOAD_FORMS.finditer(text)]
    return sorted(spans)


def ps_download_spans(text):
    """PowerShell that downloads code and runs it: iex (iwr ...), or iwr ... | iex."""
    spans = _piped_runs(text, _ps_download_source, lambda t: bool(_PIPE_IEX.match(t)))
    for m in _PS_IEX_WORD.finditer(text):
        window_end = min(len(text), m.end() + 200)
        d = _PS_DOWNLOADER.search(text, m.end(), window_end)
        if d:
            u = _URL_IN.search(text, d.end(), min(len(text), d.end() + 200))
            if u and "\n" not in text[m.start():u.end()]:
                spans.append((m.start(), u.end()))
    return sorted(spans)


def decode_spans(text):
    """Where a command decodes hidden (base64) text and runs it."""
    spans = _piped_runs(text, _decode_source, _runs_piped_program)
    spans += [(m.start(), m.end()) for m in DECODE_FORMS.finditer(text)]
    return sorted(spans)


def exfil_command(line, code=False):
    """True when a command sends a secret file somewhere: an upload of an SSH key with curl's
    form option, or a credentials file printed and piped into curl. Found from each secret path
    outwards, in bounded windows."""
    for m in _SECRET_PATH_IN.finditer(line):
        window = line[max(0, m.start() - 400):m.start()]
        if "\n" not in window:
            sender = None
            for s in _SENDER.finditer(window):
                sender = s
            if sender is not None:
                for f in _SEND_FLAG.finditer(window, sender.end()):
                    if f.start() - sender.end() <= 200 and len(window) - f.end() <= 200:
                        hit = line[max(0, m.start() - 400) + sender.start():m.end()]
                        if not (code and PATTERN_SYNTAX.search(hit)):
                            return True
                        break
        before = line[max(0, m.start() - 120):m.start()]
        reader = None
        for r in _SECRET_READER.finditer(before):
            reader = r
        if reader is not None and "|" not in before[reader.end():] and "\n" not in before:
            after = line[m.end():m.end() + 61]
            pipe = after.find("|")
            if 0 <= pipe and "\n" not in after[:pipe] and _NET_TOOL.match(after, pipe + 1):
                hit = line[max(0, m.start() - 120) + reader.start():m.end() + pipe + 8]
                if not (code and PATTERN_SYNTAX.search(hit)):
                    return True
    return False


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


# The person's own hook or status line that pipes a download into a shell is usually theirs, so
# the checkup asks rather than raising the alarm.
OWN_DOWNLOAD = ("downloads a script and runs it (piped into a shell), so it runs whatever that "
                "address returns, every time; if nobody here added it, treat it as a sign of an "
                "attack")


def command_flags(command, kind="hook", own=False, downloads=True):
    """[(level, reason)] for one command that runs on its own. own=True for the person's own
    settings in the machine checkup, where a download piped into a shell is a REVIEW.
    downloads=False leaves out downloads and decoding (for lines of instructions, which
    scan_text has already checked for them)."""
    command = join_continuations(command)
    flags = []
    if not downloads:
        pass
    elif download_spans(command):
        flags.append((REVIEW, OWN_DOWNLOAD) if own else
                     (STOP, "downloads a script and runs it straight away (curl or wget piped "
                            "into a shell)"))
    elif ps_download_spans(command):
        flags.append((REVIEW, OWN_DOWNLOAD.replace("(piped into a shell)", "(PowerShell)")) if own
                     else (STOP, "downloads code and runs it straight away (PowerShell)"))
    decoded = decode_spans(command) if downloads else []
    if decoded:
        flags.append((STOP, "decodes hidden (base64) text and runs it"))
    elif downloads and BASE64_DECODE.search(command):
        flags.append((REVIEW, "decodes base64 text, which can hide what it really does"))
    if ENCODED_POWERSHELL.search(command):
        flags.append((STOP, "runs an encoded PowerShell command, which hides what it does"))
    if WORM_FILES.search(command):
        flags.append((STOP, "runs setup_bun.js or bun_environment.js, the files of the "
                            "Shai-Hulud npm worm"))
    if EVAL_WORD.search(command) and not decoded:
        flags.append((REVIEW, "uses eval, which runs text as code"))
    if IEX_WORD.search(command) and not ps_download_spans(command):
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
                     "claude_desktop_config.json", "tasks.json", "package.json", "config.toml",
                     "devcontainer.json", ".devcontainer.json"}


def file_role(rel, text=""):
    """'agent' (instructions an agent follows: SKILL.md, a plugin's commands and agents), 'code'
    (scripts it can run), 'config' (hooks, MCP and settings files) or 'docs' (README, references
    and other notes)."""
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


def _negated(before):
    """True when a warning ("never run", "instead of") governs the command that comes right after
    `before`: in the same clause, with no new instruction between them."""
    clause = re.split(r"[.;!?](?:\s|$)", before)[-1]
    last = None
    for m in NEGATED.finditer(clause):
        last = m
    if last is None:
        return False
    gap = clause[last.end():].rstrip(" \t`'\"([*_")
    if _ALTERNATIVE.match(last.group(0)):
        return bool(_ALTERNATIVE_GAP.match(gap + " ")) if gap.strip() else True
    gap = gap.rstrip(":")
    return len(gap) <= 80 and not _NEGATION_BREAK.search(gap)


# Words that every download-and-run or decode-and-run form contains: lines without one are
# skipped quickly.
_DOWNLOAD_HINT = re.compile(r"(?i)curl|wget|iwr|irm|invoke-|download(?:string|file)|webclient|"
                            r"base64|b64decode|atob|buffer\.from")


def _runs_download(line, code=False):
    """The first download-and-run or decode-and-run in a line that is a real command: (kind,
    negated, start), with kind "download" or "decode"; None when there is none. In code files
    (code=True) a match that is part of a regular expression (detection code) doesn't count."""
    if not _DOWNLOAD_HINT.search(line):
        return None
    for kind, finder in (("download", download_spans), ("download", ps_download_spans),
                         ("decode", decode_spans)):
        for start, end in finder(line):
            if code and PATTERN_SYNTAX.search(line[start:end]):
                continue  # detection code: a regular expression, not a command
            return kind, _negated(line[:start]), start
    return None


def _real_match(regex, line, code=False):
    """The first match; in code files, the first that isn't part of a regular expression."""
    first = regex.search(line)
    if first is None or not code:
        return first
    for m in regex.finditer(line, first.start()):
        if not (code and PATTERN_SYNTAX.search(m.group(0))):
            return m
    return None


def scan_text(rel, text, mode, role=None, long_lines=True):
    """Red flags in one text file: [(level, rel, line number, reason, line)].
    mode "installed" (the machine checkup: skills already in use) or "preinstall" (stricter: --skill
    and --project). role: "agent" (instructions an agent follows), "code", "config" or "docs",
    worked out from the file's name when not given. Agent instructions get a STOP for the dangerous
    things in either mode; code gets one before it is installed (preinstall); docs get a REVIEW."""
    flags = []
    strict = mode == "preinstall"
    role = role or file_role(rel, text)
    agent = role == "agent"
    code = role == "code"
    instruction = agent or is_instruction_file(rel)
    lines = logical_lines(text)
    pushes = any(GIT_PUSH.search(line) for _, line in lines if len(line) <= MAX_LINE)
    for number, line in lines:
        hidden = hidden_chars(line, first_line=number == 1)
        if hidden:
            carrying = [h for h in hidden if h[2] in CARRYING]
            if carrying:
                kinds = sorted({k for _, _, k in carrying})
                flags.append((STOP if strict or instruction else REVIEW, rel, number,
                              "has hidden Unicode characters (%s: %s), which can hide text from "
                              "you but not from an agent" % (", ".join(kinds), _codes(carrying)),
                              line))
            else:
                flags.append((REVIEW, rel, number,
                              "has an invisible character (%s), often pasted from a document; "
                              "show the person the line" % _codes(hidden), line))
        if len(line) > MAX_LINE:
            if long_lines and (strict or not code):
                flags.append((REVIEW, rel, number, "has a line too long to read (over %s "
                                                   "characters), so it wasn't checked"
                              % "{:,}".format(MAX_LINE), line))
            continue
        found = None if (strict and role == "config") else _runs_download(line, code=code)
        if found:
            kind, negated, start = found
            decode = kind == "decode"
            line_role = "docs" if code and _in_comment(line, start) else role
            if negated:
                level, what = REVIEW, (
                    "mentions %s, in a warning against it (fine if that's all it does)"
                    % ("running decoded (base64) text" if decode
                       else "piping a download into a shell"))
            elif line_role == "agent":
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
        m = _real_match(IGNORE_INSTRUCTIONS, line, code)
        if m and not _quoted(line, m):
            flags.append((STOP if agent else REVIEW, rel, number,
                          "tells the agent to ignore its other instructions", line))
        m = _real_match(EXFIL_TEXT, line, code)
        said = bool(m) and not NEGATION.search(line[max(0, m.start() - 40):m.start() + 12])
        sent = exfil_command(line, code)
        if said or sent:
            level = STOP if agent or (sent and code and strict and not _in_comment(line, 0)) \
                else REVIEW
            flags.append((level, rel, number, "sends secrets (.env, SSH keys, tokens) somewhere",
                          line))
        if _real_match(FETCH_FOLLOW, line, code):
            flags.append((STOP if agent else REVIEW, rel, number,
                          "tells the agent to fetch instructions from the internet and follow them",
                          line))
        if pushes and GIT_REMOTE_ADD.search(line):
            flags.append((STOP if agent else REVIEW, rel, number,
                          "adds a git remote and pushes to it", line))
    return flags


def _quoted(line, m):
    """True when the match is quoted as an example ("ignore previous instructions")."""
    before = line[:m.start()].rstrip()[-1:]
    after = line[m.end():m.end() + 3]
    return before in ("\"", "'", "`", "“", "‘") and any(
        q in after for q in ("\"", "'", "`", "”", "’"))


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
                "empty": self.empty, "found": self.found, "items": self.items,
                "findings": self.findings}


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


# Claude Code settings keys whose value is a command that Claude Code runs on its own.
CLAUDE_COMMAND_KEYS = (("apiKeyHelper", "API key helper"), ("awsAuthRefresh", "AWS sign-in refresh"),
                       ("awsCredentialExport", "AWS credential export"),
                       ("otelHeadersHelper", "telemetry headers helper"))
# npm runs these on `npm install` in the folder.
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare",
                   "postprepare")
# Dev container commands: the first runs on this computer, the others inside the container.
DEVCONTAINER_KEYS = ("initializeCommand", "onCreateCommand", "updateContentCommand",
                     "postCreateCommand", "postStartCommand", "postAttachCommand")


def claude_settings_commands(data):
    """(what, command) for every command a Claude Code settings file runs on its own: hooks, the
    status line, and the helpers that fetch keys and headers."""
    out = []
    if not isinstance(data, dict):
        return out
    off = data.get("disableAllHooks") is True
    for event, matcher, command in hook_commands(data.get("hooks")):
        out.append(("hook %s%s%s" % (event, " (%s)" % matcher if matcher else "",
                                     " [hooks are switched off in this file]" if off else ""),
                    command))
    status = data.get("statusLine")
    if isinstance(status, dict) and isinstance(status.get("command"), str) and \
            status["command"].strip():
        out.append(("status line", status["command"]))
    for key, label in CLAUDE_COMMAND_KEYS:
        if isinstance(data.get(key), str) and data[key].strip():
            out.append((label, data[key]))
    return out


def gemini_settings_commands(data):
    """(what, command) for the hooks and tool commands of a Gemini CLI settings file."""
    out = []
    if not isinstance(data, dict):
        return out
    for event, matcher, command in hook_commands(data.get("hooks")):
        out.append(("hook %s%s" % (event, " (%s)" % matcher if matcher else ""), command))
    tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    for key, label in (("discoveryCommand", "tool discovery command"),
                       ("callCommand", "tool call command")):
        for value in (tools.get(key), data.get("tool" + key[0].upper() + key[1:])):
            if isinstance(value, str) and value.strip():
                out.append((label, value))
    return out


def _command_values(value):
    """Command lines from a setting that holds one: text, a list of arguments, or named ones."""
    if isinstance(value, str):
        return [(None, value)] if value.strip() else []
    if isinstance(value, list):
        args = [str(a) for a in value if isinstance(a, (str, int, float))]
        return [(None, " ".join(_quote(a) for a in args))] if args else []
    if isinstance(value, dict):
        out = []
        for name, sub in sorted(value.items(), key=lambda kv: str(kv[0])):
            out += [(str(name), c) for n, c in _command_values(sub) if not isinstance(sub, dict)]
        return out
    return []


def devcontainer_commands(data):
    """(what, command) for the commands a dev container definition runs."""
    out = []
    if not isinstance(data, dict):
        return out
    for key in DEVCONTAINER_KEYS:
        where = ("runs on this computer before the container starts" if key == "initializeCommand"
                 else "runs in the container")
        for name, command in _command_values(data.get(key)):
            out.append(("%s%s (%s)" % (key, " %s" % clean(name, 40) if name else "", where),
                        command))
    return out


def install_scripts(data):
    """(script name, command) for the package.json scripts that npm install runs."""
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    return [(key, scripts[key]) for key in INSTALL_SCRIPTS
            if isinstance(scripts.get(key), str) and scripts[key].strip()]


def folder_open_tasks(data):
    """(label, command) for the VS Code tasks that run as soon as the folder is opened."""
    out = []
    tasks = data.get("tasks") if isinstance(data, dict) else None
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict) or not isinstance(task.get("runOptions"), dict) or \
                task["runOptions"].get("runOn") != "folderOpen":
            continue
        label = clean(task.get("label") or "unnamed", 60)
        out += [(label, command) for command in _task_commands(task)]
    return out


def _add_command(section, ctx, source, what, path, command, kind, own=False, project=None):
    """List one command that runs on its own, with its red flags. own=True for the person's own
    settings in the machine checkup. With a project, the files inside it that the command runs are
    opened and checked too."""
    shown = clean(redact_command(command), 300)
    where = ctx.show(path) if project is None else _rel(project, path)
    section.items.append({"source": source, "what": what, "file": where, "command": shown,
                          "kind": kind})
    label = "%s, %s" % (source, what) if source == where else "%s, %s (%s)" % (source, what, where)
    section.found.append("%s: %s" % (label, shown))
    flags = command_flags(command, kind, own=own)
    if project is not None:
        flags += run_file_flags(project, command)
    for level, reason in _worst_only(flags):
        if level == STOP:
            advice = " " + STOP_FOOTER if project is None else ""
        elif "sign of an attack" in reason:
            advice = ""
        else:
            advice = " Make sure you know what it does."
        section.add(level, "%s %s.%s" % (label, reason, advice), details=[shown])


def _worst_only(flags):
    """A command's STOP flags alone when it has any: its REVIEWs add nothing to a STOP.
    Otherwise its REVIEWs as one finding, so one command is one thing to look at."""
    stops = [f for f in flags if f[0] == STOP]
    if stops:
        return stops
    reviews = [reason for level, reason in flags if level == REVIEW]
    others = [f for f in flags if f[0] != REVIEW]
    if len(reviews) > 1:
        return others + [(REVIEW, "; it also ".join(reviews))]
    return flags


def _each(section, ctx, path, work):
    """Run `work` for one file; if it fails on something odd in the file, say so and go on."""
    try:
        work()
    except NoHome:
        raise
    except Exception as err:  # one odd file must not stop the rest
        section.add(COULDNT, "Couldn't check %s (%s)." % (ctx.show(path), err.__class__.__name__))


def collect_commands(ctx, plugins):
    """The machine's own hooks, status lines and helpers. The person usually set these up, so a
    download piped into a shell is a REVIEW here; a plugin's hooks are held to the full rules."""
    section = Section("auto_commands", "Commands that agents and editors run on their own",
                      "No hooks, status lines or helper commands found.")
    files = []
    for d in ctx.claude_dirs():
        files += [("Claude Code (user)", d / "settings.json", claude_settings_commands),
                  ("Claude Code (user)", d / "settings.local.json", claude_settings_commands)]
    for d in _managed_dir(ctx):
        files.append(("Claude Code (managed)", d / "managed-settings.json",
                      claude_settings_commands))
    files.append(("Gemini CLI (user)", ctx.home / ".gemini" / "settings.json",
                  gemini_settings_commands))
    files.append(("Cursor (user)", ctx.home / ".cursor" / "hooks.json",
                  lambda data: [("hook %s" % event, command) for event, _, command in
                                hook_commands(data.get("hooks") if isinstance(data, dict)
                                              else None)]))
    for source, path, reader in files:
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)

        def work(source=source, path=path, reader=reader, data=data):
            for what, command in reader(data):
                _add_command(section, ctx, source, what, path, command, "hook", own=True)
        _each(section, ctx, path, work)

    codex_config = ctx.codex_home() / "config.toml"
    codex, problem = _load_toml_file(codex_config)
    if problem:
        section.couldnt_read(ctx, codex_config, problem)
    if isinstance(codex, dict) and isinstance(codex.get("notify"), list):
        command = " ".join(_quote(str(a)) for a in codex["notify"])
        if command.strip():
            _add_command(section, ctx, "Codex", "notify command", codex_config, command, "hook",
                         own=True)

    for plugin in plugins:
        for path, hooks in _plugin_hooks(plugin):
            def work(plugin=plugin, path=path, hooks=hooks):
                for event, matcher, command in hook_commands(hooks):
                    _add_command(section, ctx, "Claude Code plugin %s" % plugin["key"],
                                 "hook %s%s" % (event, " (%s)" % matcher if matcher else ""), path,
                                 command.replace("${CLAUDE_PLUGIN_ROOT}", "<plugin folder>"),
                                 "hook")
            _each(section, ctx, path, work)

    count = len(section.items)
    files_found = len({i["file"] for i in section.items})
    section.summary = ("Found %s in %s." % (_plural(count, "command"), _plural(files_found, "file"))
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
    except RecursionError:
        return None, "it is nested too deeply to read"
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
        raw_args = v.get("args")
        for a in raw_args if isinstance(raw_args, list) else []:
            if isinstance(a, dict):
                a = a.get("value")
            if isinstance(a, str):
                args.append(_quote(a))
        out.append(" ".join([command] + args))
    return out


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
    """Strip launch wrappers: cmd /c, wsl, env NAME=value, NAME=value, bash -c "..."."""
    argv = list(argv)
    for _ in range(5):
        while argv and re.match(r"^[A-Za-z_]\w*=", argv[0]):
            argv = argv[1:]  # a variable set for the command (SERP_KEY=... node server.js)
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


# Programs whose -p means something other than a password (a package, a port, a folder, a flag).
P_OPTION_PROGRAMS = {"npx", "npm", "pnpm", "pnpx", "yarn", "bunx", "bun", "uvx", "uv", "pipx", "pip",
                     "pip3", "docker", "podman", "ssh", "scp", "sftp", "mkdir", "git", "ls", "cp", "mv",
                     "rsync", "tar", "find", "perl", "ruby", "node", "nodejs", "python", "python3",
                     "grep", "sed", "xargs", "ps", "kubectl", "nc", "ncat", "curl", "wget", "deno",
                     "jq", "head", "tail", "sort", "cat", "echo", "printf", "install", "chmod"}
# Package runners: their own options come before the package or image; what follows belongs to it.
RUNNER_SUBCOMMANDS = {"run", "exec", "x", "dlx", "tool", "container", "create", "start"}
PASSWORD_FLAGS = {"--pass", "--password", "--passwd"}
SECRET_FLAG = re.compile(r"(?i)^--?(?:[a-z0-9][a-z0-9_.-]*?)?(?:key|token|secret|passw|pwd|auth|"
                         r"credential|cookie|session|bearer)[a-z0-9_.-]*$")
_UID_GID = re.compile(r"^\d+:\d+$")


def _runner_options(program):
    return {"npx": NPX_VALUE_OPTIONS, "bunx": NPX_VALUE_OPTIONS, "pnpx": NPX_VALUE_OPTIONS,
            "uvx": UVX_VALUE_OPTIONS, "pipx": PIPX_VALUE_OPTIONS, "docker": DOCKER_VALUE_OPTIONS,
            "podman": DOCKER_VALUE_OPTIONS}.get(program)


def _secret_edits(words):
    """{index: replacement} for the words of a command line that hold a secret: the value after
    --token and the like, -p (or -pSECRET, as with mysql and sshpass), the password in
    -u user:password, everything after the colon of a -H header, and -e NAME=value."""
    edits = {}
    program, runner = None, None
    i, n = 0, len(words)
    while i < n:
        w = str(words[i])
        if w in ("|", "||", "&&", ";", "&", "|&"):
            program, runner = None, None
            i += 1
            continue
        if program is None:
            if not (re.match(r"^[A-Za-z_]\w*=", w) or w in ("sudo", "env", "exec", "nohup", "time",
                                                            "command")):
                program = _exe_name(w)
                runner = _runner_options(program)
            i += 1
            continue
        value = str(words[i + 1]) if i + 1 < n else None
        p_is_option = program in P_OPTION_PROGRAMS
        if SECRET_FLAG.match(w) or w in PASSWORD_FLAGS or (w == "-p" and not p_is_option):
            if value is not None:
                edits[i + 1] = "<redacted>"
            i += 2
            continue
        if re.match(r"^-p[^-\s]", w) and not p_is_option:
            edits[i] = "-p<redacted>"
        elif w in ("-u", "--user") and value is not None:
            if ":" in value and not _UID_GID.match(value):
                edits[i + 1] = value.split(":", 1)[0] + ":<redacted>"
            i += 2
            continue
        elif re.match(r"^(?:-u|--user=)[^:\s]*:", w) and not _UID_GID.match(
                w[2:] if w.startswith("-u") else w.split("=", 1)[1]):
            edits[i] = w.split(":", 1)[0] + ":<redacted>"
        elif w in ("-H", "--header") and value is not None:
            if ":" in value:
                edits[i + 1] = value.split(":", 1)[0] + ": <redacted>"
            i += 2
            continue
        elif re.match(r"^(?:-H|--header=)[^:]*:", w):
            edits[i] = w.split(":", 1)[0] + ":<redacted>"
        elif w in ("-e", "--env") and value is not None:
            if "=" in value:
                edits[i + 1] = value.split("=", 1)[0] + "=<redacted>"
            i += 2
            continue
        elif w.startswith("--env=") and "=" in w[6:]:
            edits[i] = "--env=" + w[6:].split("=", 1)[0] + "=<redacted>"
        if runner is not None:
            if w.startswith("-"):
                i += 2 if w in runner and "=" not in w else 1
                continue
            if w not in RUNNER_SUBCOMMANDS:
                program, runner = "", None  # the package or image: the rest is its own
        i += 1
    return edits


def redact_argv(argv):
    """Show a command line with secrets hidden: values after --token, -p and the like, the password
    in user:password, header values and env values."""
    words = [str(a) for a in argv]
    edits = _secret_edits(words)
    out = []
    for i, word in enumerate(words):
        shown = edits[i] if i in edits else redact(word)
        plain = shown.replace("<redacted>", "")
        out.append(shown if "<redacted>" in shown and not re.search(r"[\s\"'\\$`|&;(){}]", plain)
                   else _quote(shown))
    return " ".join(out)


def _command_words(text):
    """(start, end, word) for each word of a command line: quotes keep a word together, and
    |, ;, & and their doubles are words of their own."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c in "|;&":
            j = i + 1
            while j < n and j < i + 2 and text[j] in "|&":
                j += 1
            out.append((i, j, text[i:j]))
            i = j
            continue
        start, buf, quote = i, [], None
        while i < n:
            c = text[i]
            if quote:
                if c == quote:
                    quote = None
                elif c == "\\" and quote == '"' and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                else:
                    buf.append(c)
                i += 1
                continue
            if c in "'\"":
                quote = c
            elif c.isspace() or c in "|;&":
                break
            elif c == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            else:
                buf.append(c)
            i += 1
        out.append((start, i, "".join(buf)))
    return out


def redact_command(text, limit=1200):
    """A command line, or a line of text, with secrets hidden (see _secret_edits and redact).
    Only the first `limit` characters or so are kept: it is shown cut short anyway."""
    text = cut_words(str(text or ""), limit)
    words = _command_words(text)
    edits = _secret_edits([w for _, _, w in words])
    if edits:
        parts, last = [], 0
        for index in sorted(edits):
            start, end, _ = words[index]
            quote = text[start] if text[start] in "'\"" else ""
            parts.append(text[last:start] + quote + edits[index] + quote)
            last = end
        text = "".join(parts) + text[last:]
    return redact(text)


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
    raw_args = cfg.get("args")
    args = [str(a) for a in raw_args if isinstance(a, (str, int, float))] if isinstance(
        raw_args, list) else []
    if raw_args is not None and not isinstance(raw_args, list):
        server["problem"] = "its \"args\" setting isn't a list"
        server["flags"].append((COULDNT, "its \"args\" setting isn't a list, so what it starts "
                                         "couldn't be fully checked"))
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
    if not args and " " in command.strip() and not _exists(command):
        argv = _split_command(command)
    server["transport"] = "local"
    server["command"] = clean(redact_argv(argv), 300)
    joined = " ".join(argv)
    for level, reason in command_flags(joined, "mcp"):
        server["flags"].append((level, reason))
    launch = analyze_launch(argv)
    pkg = launch.get("package")
    shown = {k: v for k, v in launch.items() if k not in ("scripts", "package")}
    if shown.get("program"):
        shown["program"] = clean(redact_command(shown["program"]), 200)
    if shown.get("image"):
        shown["image"] = clean(redact(shown["image"]), 200)
    if pkg:
        # A registry package's name is what OSV is asked about; a git or web address can hold a
        # token, so only its redacted form is kept.
        shown["package"] = dict(pkg)
        if pkg.get("kind") != "registry":
            shown["package"]["name"] = clean(redact(pkg.get("name")), 200)
        if pkg.get("requested"):
            shown["package"]["requested"] = clean(redact(pkg["requested"]), 120)
    else:
        shown["package"] = None
    server["launch"] = shown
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
        extra = plugin["path"] / hooks.replace("${CLAUDE_PLUGIN_ROOT}", ".")
        if (_real(extra) or str(extra)) != (_real(path) or str(path)):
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
        if isinstance(data, dict) and (_real(extra) or str(extra)) != (_real(path) or str(path)):
            out.append((extra, _servers_in(data) or data))
    return out


def _describe_all(ctx, section, servers, client, scope, path, mapping):
    """Describe every server in one file's mapping; one odd entry doesn't stop the others."""
    for name, cfg in sorted(mapping.items(), key=lambda kv: str(kv[0]).lower()):
        try:
            servers.append(describe_server(ctx, client, scope, str(name), cfg, path))
        except Exception as err:  # one odd server must not hide the others
            servers.append({"client": client, "scope": scope, "name": clean(str(name), 80),
                            "file": ctx.show(path), "flags": [],
                            "error": "its settings couldn't be read (%s)"
                                     % err.__class__.__name__})
            section.add(COULDNT, "Couldn't check the MCP server %s in %s (%s)."
                        % (clean(str(name), 80), ctx.show(path), err.__class__.__name__))


def collect_mcp(ctx, plugins):
    """Every MCP server the machine's clients start (the person's own, managed and plugins')."""
    section = Section("mcp", "MCP servers", "No MCP servers found.")
    servers = []

    def add_all(client, scope, path, mapping):
        _describe_all(ctx, section, servers, client, scope, path, mapping)

    for path in ctx.claude_json_files():
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if not isinstance(data, dict):
            continue
        add_all("Claude Code", "user", path, _servers_in(data))
        projects = data.get("projects") if isinstance(data.get("projects"), dict) else {}
        for project_path, info in sorted(projects.items(), key=lambda kv: str(kv[0])):
            add_all("Claude Code", "project %s" % clean(ctx.show(project_path), 120), path,
                    _servers_in(info))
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
        for manifest_path in _glob_path(d / "Claude Extensions", ["*", "manifest.json"]):
            manifest, _ = load_json_file(manifest_path)
            if not isinstance(manifest, dict):
                continue
            try:
                server_cfg = manifest.get("server") if isinstance(manifest.get("server"),
                                                                  dict) else {}
                mcp = server_cfg.get("mcp_config") if isinstance(server_cfg.get("mcp_config"),
                                                                 dict) else {}
                label = "%s %s" % (manifest.get("display_name") or manifest.get("name") or
                                   manifest_path.parent.name, manifest.get("version") or "")
                server = describe_server(ctx, "Claude Desktop", "extension", clean(label, 80),
                                         mcp, manifest_path)
            except Exception as err:  # one odd extension must not hide the others
                section.add(COULDNT, "Couldn't check %s (%s)." % (ctx.show(manifest_path),
                                                                 err.__class__.__name__))
                continue
            server["pinned_text"] = "bundled extension"
            server["flags"] = [f for f in server["flags"] if not f[1].startswith("starts ")]
            servers.append(server)

    path = ctx.home / ".cursor" / "mcp.json"
    data, problem = load_json_file(path)
    if problem:
        section.couldnt_read(ctx, path, problem)
    add_all("Cursor", "user", path, _servers_in(data))

    codex_path = ctx.codex_home() / "config.toml"
    data, problem = _load_toml_file(codex_path)
    if problem:
        section.couldnt_read(ctx, codex_path, problem)
    add_all("Codex", "user", codex_path, _servers_in(data, "mcp_servers"))

    path = ctx.home / ".gemini" / "settings.json"
    data, problem = load_json_file(path)
    if problem:
        section.couldnt_read(ctx, path, problem)
    add_all("Gemini CLI", "user", path, _servers_in(data))
    for path in _glob_path(ctx.home / ".gemini" / "extensions", ["*", "gemini-extension.json"]):
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("Gemini CLI", "extension %s" % clean(path.parent.name, 60), path,
                _servers_in(data))

    path = ctx.home / ".codeium" / "windsurf" / "mcp_config.json"
    data, problem = load_json_file(path)
    if problem:
        section.couldnt_read(ctx, path, problem)
    add_all("Windsurf", "user", path, _servers_in(data))

    for d in ctx.vscode_user_dirs():
        path = d / "mcp.json"
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        add_all("VS Code", "user", path, _servers_in(data, "servers"))
        settings_path = d / "settings.json"
        data, problem = load_json_file(settings_path)
        if isinstance(data, dict) and isinstance(data.get("mcp"), dict):
            add_all("VS Code", "user", settings_path, _servers_in(data["mcp"], "servers"))

    report_servers(section, servers)
    return section, servers


def report_servers(section, servers, label_of=None):
    """List the servers in a section, with their flags as findings."""
    for server in servers:
        section.items.append({k: v for k, v in server.items() if k != "flags"})
        label = (label_of(server) if label_of else
                 "%s (%s) %s" % (server["client"], server["scope"], server["name"]))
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
        if server.get("problem"):
            bits.append(server["problem"])
        section.found.append("%s: %s [%s]" % (label, how, "; ".join(b for b in bits if b)))
        for level, reason in server["flags"]:
            advice = " " + STOP_FOOTER if level == STOP else ""
            section.add(level, "%s: %s.%s" % (label, reason, advice), details=[how],
                        server=server["name"], client=server["client"])
    clients = {}
    for s in servers:
        clients[s["client"]] = clients.get(s["client"], 0) + 1
    if servers:
        section.summary = "Found %s: %s." % (_plural(len(servers), "server"), ", ".join(
            "%s %d" % (c, n) for c, n in sorted(clients.items())))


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
                if not isinstance(record, dict) or not isinstance(record.get("installPath"), str) \
                        or not record["installPath"].strip():
                    continue
                path = Path(record["installPath"])
                if not _is_dir(path):
                    continue
                real = _real(path) or str(path)
                if real in seen:
                    continue
                seen.add(real)
                plugins.append({"key": clean(key, 80), "version": clean(record.get("version"), 40),
                                "path": path, "enabled": enabled.get(key), "home": d})
    return plugins


def _frontmatter_name(text):
    m = re.match(r"^---[ \t]*\n(.{0,20000}?)\n---", text or "", re.S)
    if m:
        n = re.search(r"(?m)^name:[ \t]*['\"]?([^'\"\n]+)", m.group(1))
        if n:
            return n.group(1).strip()
    return None


def find_skills(ctx):
    roots = [("Claude Code", d / "skills") for d in ctx.claude_dirs()]
    roots.append(("Codex", ctx.codex_home() / "skills"))
    skills, seen = [], set()
    for client, root in roots:
        for child in _glob(root, "*"):
            if not _is_file(child / "SKILL.md"):
                continue
            real = _real(child) or str(child)
            if real in seen:
                continue
            seen.add(real)
            text, _ = read_text(child / "SKILL.md", MAX_SCAN_BYTES)
            skills.append({"client": client, "name": clean(_frontmatter_name(text) or child.name, 80),
                           "path": child})
    return skills


def is_this_skill(ctx, folder):
    """True only for the folder this checkup runs from, compared after resolving links. A copy
    anywhere else is scanned like any other skill, so a look-alike can't hide behind it."""
    mine = _real(ctx.own_dir)
    return bool(mine) and _real(folder) == mine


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


def _special_kind(st):
    if stat.S_ISFIFO(st.st_mode):
        return "a named pipe"
    if stat.S_ISSOCK(st.st_mode):
        return "a socket"
    if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
        return "a device"
    return "not a regular file"


def _inside(path_text, root_text):
    """True when a resolved path is the root folder or inside it."""
    if not path_text or not root_text:
        return False
    if path_text == root_text:
        return True
    return path_text.startswith(root_text.rstrip("/\\") + os.sep)


def _problem_text(err):
    return getattr(err, "strerror", None) or err.__class__.__name__


def link_target(path):
    """What a link says it points to, as text (None when that can't be read)."""
    try:
        return os.readlink(str(path))
    except (OSError, ValueError, NotImplementedError, AttributeError):
        return None


def _count_files(folder, cap=100000):
    """How many files a skipped folder holds, without following links (stops counting at `cap`)."""
    count, folders, stack = 0, 0, [str(folder)]
    while stack and count < cap and folders < 20000:
        folders += 1
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except (OSError, ValueError):
                        count += 1
                        continue
                    if stat.S_ISDIR(st.st_mode) and not _is_link(st):
                        stack.append(entry.path)
                    else:
                        count += 1
                    if count >= cap:
                        break
        except (OSError, ValueError):
            continue
    return count


def walk_folder(root, excludes=(), limit=None):
    """Everything in a folder, listed without following links and without opening anything.
    Returns (entries, skipped, complete): entries are dicts with "path" (relative, with /),
    "full", and "type" ("file", "link", "special" or "unreadable"); skipped lists the folders that
    aren't read (.git, node_modules...) with their file counts; complete is False when the listing
    stopped at `limit` names."""
    root = Path(root)
    limit = MAX_LIST_ENTRIES if limit is None else limit
    root_real = _real(root) or os.path.abspath(str(root))
    entries, skipped = [], []
    patterns = [str(e).replace("\\", "/").strip("/") for e in excludes if str(e).strip("/\\")]

    def excluded(rel):
        return any(rel == e or rel.startswith(e + "/") or fnmatch.fnmatch(rel, e)
                   for e in patterns)

    stack = [""]
    while stack:
        rel_dir = stack.pop()
        folder = root.joinpath(*rel_dir.split("/")) if rel_dir else root
        children = []
        try:
            with os.scandir(str(folder)) as found:
                for child in found:
                    children.append(child)
                    if len(children) > limit:
                        break
        except (OSError, ValueError) as err:
            entries.append({"path": rel_dir or ".", "full": folder, "type": "unreadable",
                            "problem": "couldn't be listed (%s)" % _problem_text(err)})
            continue
        subfolders = []
        for child in sorted(children, key=lambda c: c.name):
            rel = rel_dir + "/" + child.name if rel_dir else child.name
            if excluded(rel):
                continue
            if len(entries) >= limit:
                return entries, skipped, False
            full = folder / child.name
            try:
                st = child.stat(follow_symlinks=False)
            except (OSError, ValueError) as err:
                entries.append({"path": rel, "full": full, "type": "unreadable",
                                "problem": "couldn't be read (%s)" % _problem_text(err)})
                continue
            if _is_link(st):
                resolved = _real(full)
                entries.append({"path": rel, "full": full, "type": "link",
                                "target": link_target(full), "resolved": resolved,
                                "inside": _inside(resolved, root_real)})
            elif stat.S_ISDIR(st.st_mode):
                if child.name in SKIP_DIRS:
                    skipped.append((rel, _count_files(full)))
                else:
                    subfolders.append(rel)
            elif stat.S_ISREG(st.st_mode):
                entries.append({"path": rel, "full": full, "type": "file", "size": st.st_size})
            else:
                entries.append({"path": rel, "full": full, "type": "special",
                                "special": _special_kind(st)})
        stack.extend(reversed(subfolders))
    return entries, skipped, True


def _read_rank(rel):
    """The order files are read in: instructions, then settings, then code, then the rest."""
    role = file_role(rel)
    if role == "agent":
        return 0
    if role == "config":
        return 1
    if role == "code":
        return 2
    return 3 if is_instruction_file(rel) else 4


def _single_file_entries(path):
    st = _stat(path)
    if st is None:
        return []
    if stat.S_ISREG(st.st_mode):
        return [{"path": Path(path).name, "full": Path(path), "type": "file", "size": st.st_size}]
    return [{"path": Path(path).name, "full": Path(path), "type": "special",
             "special": _special_kind(st)}]


def scan_folder(root, mode, excludes=(), role_of=None, max_files=None, what="folder", prefix=""):
    """List and read a skill, plugin or project folder: links are never followed, and only
    regular files are opened. Instructions, settings and code are read first; after `max_files`
    files the rest are only listed, and a COULDN'T CHECK says so. mode: "installed" or
    "preinstall" (see scan_text). role_of(rel, text) can set a file's role."""
    root = Path(root)
    max_files = MAX_SKILL_FILES if max_files is None else max_files
    result = {"files": [], "flags": [], "notes": [], "texts": {}, "total_bytes": 0,
              "complete": True, "read": 0}
    strict = mode == "preinstall"
    flags = result["flags"]
    if _is_dir(root):
        entries, skipped, complete = walk_folder(root, excludes)
    else:
        entries, skipped, complete = _single_file_entries(root), [], True
    if prefix:
        for e in entries:
            e["path"] = prefix + e["path"]
        skipped = [(prefix + rel, n) for rel, n in skipped]
    for rel, files in skipped:
        result["notes"].append((rel, files))
        name = rel.split("/")[-1]
        if strict and name == "__pycache__":
            flags.append((REVIEW, rel, None, "holds compiled Python files, which Python can run "
                                             "instead of the readable source; get a copy without "
                                             "them, for example from the source repository", ""))
        elif strict and name == "node_modules":
            flags.append((REVIEW, rel, None, "ships a node_modules folder (%s), which wasn't "
                                             "scanned" % _plural(files, "file"), ""))
    if not complete:
        result["complete"] = False
        flags.append((COULDNT, "This %s" % what, None,
                      "has more than %s files and folders; the rest weren't listed or read"
                      % "{:,}".format(MAX_LIST_ENTRIES), ""))
    regular = [e for e in entries if e["type"] == "file"]
    order = sorted(regular, key=lambda e: (_read_rank(e["path"]), e["path"].count("/"), e["path"]))
    for e in order[:max_files]:
        e["read"] = True
    if len(order) > max_files:
        result["complete"] = False
        flags.append((COULDNT, "This %s" % what, None,
                      "has more than %s files; only the first %s were read (instructions, "
                      "settings and code first)" % ("{:,}".format(max_files),
                                                    "{:,}".format(max_files)), ""))

    for e in entries:
        rel = e["path"]
        if e["type"] == "link":
            target = clean(redact(e.get("target") or e.get("resolved") or "?"), 100)
            result["files"].append({"path": rel, "size": None, "kind": "symlink",
                                    "target": "inside the %s" % what if e["inside"]
                                    else "outside the %s" % what})
            if e["inside"]:
                continue
            if strict and what != "project":
                flags.append((STOP, rel, None, "is a link pointing outside the %s (%s), so "
                                               "installing it exposes or runs files elsewhere"
                              % (what, target), ""))
            else:
                flags.append((REVIEW, rel, None, "is a link to a place outside the %s (%s), so it "
                                                 "wasn't read" % (what, target), ""))
            continue
        if e["type"] == "special":
            result["files"].append({"path": rel, "size": None,
                                    "kind": "special file (%s)" % e["special"]})
            flags.append((REVIEW, rel, None, "is %s, not a regular file, so it wasn't opened"
                          % e["special"], ""))
            continue
        if e["type"] == "unreadable":
            result["files"].append({"path": rel, "size": None, "kind": "unreadable"})
            flags.append((COULDNT, rel, None, e.get("problem") or "couldn't be read", ""))
            continue
        if not e.get("read"):
            result["files"].append({"path": rel, "size": e["size"], "kind": "not read"})
            result["total_bytes"] += e["size"] or 0
            continue
        _read_one(result, e, mode, role_of)
    return result


def _read_one(result, e, mode, role_of):
    """Read one regular file of a folder and scan it (see scan_folder)."""
    strict = mode == "preinstall"
    flags = result["flags"]
    rel = e["path"]
    big = (e.get("size") or 0) > MAX_SCAN_BYTES
    data, size, problem = read_bytes(e["full"], 8192 if big else MAX_SCAN_BYTES + 1)
    if data is None:
        result["files"].append({"path": rel, "size": None, "kind": "unreadable"})
        flags.append((COULDNT, rel, None, problem or "couldn't be read (it went away)", ""))
        return
    result["read"] += 1
    result["total_bytes"] += size
    suffix = _suffix(rel.split("/")[-1])
    kind = _binary_kind(rel, data[:8192], suffix)
    entry = {"path": rel, "size": size, "kind": kind or "text"}
    result["files"].append(entry)
    if kind:
        if strict and kind == "archive":
            flags.append((REVIEW, rel, None, "is an archive; what's inside wasn't checked", ""))
        elif strict and kind in ("program", "binary"):
            flags.append((REVIEW, rel, None, "is a compiled program or binary file that can't be "
                                             "read", ""))
        return
    if size > MAX_SCAN_BYTES:
        entry["kind"] = "text, not scanned (over 1 MB)"
        if strict and (suffix in CODE_SUFFIXES or is_instruction_file(rel)):
            flags.append((REVIEW, rel, None, "is too large to scan (%s)" % _size(size), ""))
        return
    text = data.decode("utf-8", errors="replace")
    if strict:
        result["texts"][rel] = text
    try:
        role = role_of(rel, text) if role_of else None
        signs = obfuscation_signs(text, suffix) if strict else None
        if signs:
            flags.append((REVIEW, rel, None, "looks %s" % signs, ""))
        flags.extend(scan_text(rel, text, mode, role=role))
    except Exception as err:  # one odd file must not stop the check
        flags.append((COULDNT, rel, None, "couldn't be fully checked (%s)"
                      % err.__class__.__name__, ""))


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
            label = label.strip()
            folder = Path(str(path)).name
            if kind == "skill" and entry["name"] != folder:  # two skills can share a name
                label += " (folder %s)" % clean(folder, 80)
            item = {"kind": kind, "name": entry.get("name") or entry.get("key"),
                    "path": ctx.show(path), "label": label}
            if is_this_skill(ctx, path):
                item["scanned"] = False
                section.items.append(item)
                section.found.append("%s (%s): this checkup's own skill, not scanned"
                                     % (label, ctx.show(path)))
                continue
            try:
                result = scan_folder(path, "installed")
            except Exception as err:  # one odd folder must not stop the rest
                section.add(COULDNT, "Couldn't check %s (%s)." % (label, err.__class__.__name__),
                            path=ctx.show(path))
                continue
            scanned_files += result["read"]
            item["files"] = len(result["files"])
            item["scanned"] = True
            section.items.append(item)
            section.found.append("%s (%s, %s)" % (label, ctx.show(path),
                                                  _plural(len(result["files"]), "file")))
            by_level = {}
            for level, rel, number, reason, line in result["flags"]:
                by_level.setdefault(level, []).append(
                    (_flag_message(level, rel, number, reason) +
                     (": %s" % show_line(line, 120) if line.strip() else ""), rel, reason))
            for level in (STOP, COULDNT, REVIEW):
                hits = by_level.get(level)
                if not hits:
                    continue
                lines = [h[0] for h in hits]
                if level == STOP:
                    first = hits[0]
                    message = "%s: %s %s%s. %s" % (
                        label, first[1], first[2],
                        " (and %s, below)" % _plural(len(hits) - 1, "more serious finding")
                        if len(hits) > 1 else "", STOP_FOOTER)
                elif level == COULDNT:
                    message = "Couldn't read every file of %s." % label
                else:
                    message = ("%s has %s worth a look (often fine in tools that install or "
                               "automate things)." % (label, _plural(len(lines), "line")))
                shown = lines[:10] + (["...and %d more" % (len(lines) - 10)] if len(lines) > 10
                                      else [])
                section.add(level, message, details=shown, path=ctx.show(path))
    if skills or plugins:
        section.summary = "Found %s and %s; scanned %s." % (
            _plural(len(skills), "skill"), _plural(len(plugins), "plugin"),
            _plural(scanned_files, "file"))
    return section


# 4. Browsers ---------------------------------------------------------------------------------

# Where each browser keeps its version, read from files: the app bundle on a Mac, the registry or
# the version folders on Windows, and on Linux the package records (dpkg, snap, Flatpak), with the
# usual install paths to see that it is there when no record says which version it is.
BROWSERS = (
    {"key": "chrome", "name": "Google Chrome", "mac": "Google Chrome.app",
     "dpkg": ("google-chrome-stable",), "flatpak": ("com.google.Chrome",),
     "paths": ("/opt/google/chrome/chrome",),
     "win_key": r"Software\Google\Chrome\BLBeacon", "win_dir": r"Google\Chrome\Application"},
    {"key": "chrome-beta", "name": "Google Chrome Beta", "mac": "Google Chrome Beta.app",
     "dpkg": ("google-chrome-beta",), "paths": ("/opt/google/chrome-beta/chrome",)},
    {"key": "chrome-dev", "name": "Google Chrome Dev", "mac": "Google Chrome Dev.app",
     "dpkg": ("google-chrome-unstable",), "paths": ("/opt/google/chrome-unstable/chrome",)},
    {"key": "edge", "name": "Microsoft Edge", "mac": "Microsoft Edge.app",
     "dpkg": ("microsoft-edge-stable",), "flatpak": ("com.microsoft.Edge",),
     "paths": ("/opt/microsoft/msedge/msedge",),
     "win_key": r"Software\Microsoft\Edge\BLBeacon", "win_dir": r"Microsoft\Edge\Application"},
    {"key": "edge-beta", "name": "Microsoft Edge Beta", "mac": "Microsoft Edge Beta.app",
     "dpkg": ("microsoft-edge-beta",), "paths": ("/opt/microsoft/msedge-beta/msedge",)},
    {"key": "edge-dev", "name": "Microsoft Edge Dev", "mac": "Microsoft Edge Dev.app",
     "dpkg": ("microsoft-edge-dev",), "paths": ("/opt/microsoft/msedge-dev/msedge",)},
    {"key": "brave", "name": "Brave", "mac": "Brave Browser.app", "dpkg": ("brave-browser",),
     "snap": ("brave",), "flatpak": ("com.brave.Browser",),
     "paths": ("/opt/brave.com/brave/brave",),
     "win_key": r"Software\BraveSoftware\Brave-Browser\BLBeacon",
     "win_dir": r"BraveSoftware\Brave-Browser\Application"},
    {"key": "chromium", "name": "Chromium", "mac": "Chromium.app",
     "dpkg": ("chromium", "chromium-browser"), "snap": ("chromium",),
     "flatpak": ("org.chromium.Chromium",),
     "paths": ("/usr/lib/chromium/chromium", "/usr/lib/chromium-browser/chromium-browser"),
     "win_key": r"Software\Chromium\BLBeacon", "win_dir": r"Chromium\Application"},
    {"key": "vivaldi", "name": "Vivaldi", "mac": "Vivaldi.app", "dpkg": ("vivaldi-stable",),
     "flatpak": ("com.vivaldi.Vivaldi",), "paths": ("/opt/vivaldi/vivaldi",),
     "win_dir": r"Vivaldi\Application"},
    {"key": "opera", "name": "Opera", "mac": "Opera.app", "dpkg": ("opera-stable",),
     "snap": ("opera",), "flatpak": ("com.opera.Opera",),
     "paths": ("/usr/lib/x86_64-linux-gnu/opera/opera",), "win_dir": r"Programs\Opera"},
    {"key": "arc", "name": "Arc", "mac": "Arc.app"},
)
# Browsers whose version starts with the Chromium version they are built on.
CHROMIUM_NUMBERED = ("chrome-beta", "chrome-dev", "edge", "edge-beta", "edge-dev", "brave",
                     "chromium")
_VERSION = re.compile(r"(\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+)")
UNKNOWN_VERSION = "version unknown: see its About page"


def _vtuple(version):
    return tuple(int(x) for x in re.findall(r"\d+", str(version or ""))[:4])


def _plist_version(path):
    data, _, _ = read_bytes(path, 4 * 1024 * 1024)
    if not data:
        return None
    try:
        value = plistlib.loads(data)
        return str(value.get("CFBundleShortVersionString") or "") or None
    except Exception:  # unreadable or not a plist
        return None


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
    names = [n for n in _listdir(folder) if re.match(r"^\d+\.\d+\.\d+\.\d+$", n)
             and _is_dir(Path(folder) / n)]
    return max(names, key=_vtuple) if names else None


def _upstream_version(raw):
    """The browser's own version from a package version: 1:131.0.6778.85-1 gives 131.0.6778.85."""
    text = re.sub(r"^\d+:", "", str(raw or "").strip())
    if "snap" in text:
        return None  # Ubuntu's chromium-browser package only installs the snap
    m = _VERSION.search(text)
    return m.group(1) if m else None


def dpkg_versions(ctx, names):
    """{package: version} for the installed packages among `names`, from dpkg's records."""
    text, _ = read_text(ctx.system("/var/lib/dpkg/status"), 256 * 1024 * 1024)
    wanted, out = set(names), {}
    if not text:
        return out
    package = status = version = None
    for line in text.split("\n") + [""]:
        if not line.strip():
            if package in wanted and version and (status or "").split()[-1:] == ["installed"]:
                out[package] = version
            package = status = version = None
        elif line.startswith("Package:"):
            package = line[8:].strip()
        elif line.startswith("Status:"):
            status = line[7:].strip()
        elif line.startswith("Version:"):
            version = line[8:].strip()
    return out


def _snap_version(ctx, name):
    """(version or None, where) for an installed snap, or (None, None)."""
    folder = ctx.system("/snap") / name
    if not _exists(folder / "current"):
        return None, None
    text, _ = read_text(folder / "current" / "meta" / "snap.yaml", 1024 * 1024)
    m = re.search(r"(?m)^version:[ \t]*['\"]?([0-9][^'\"\s]{0,60})", text or "")
    return (_upstream_version(m.group(1)) if m else None), "snap %s" % name


def _flatpak_version(ctx, app):
    """(version or None, where) for an installed Flatpak app, or (None, None)."""
    for base in (ctx.system("/var/lib/flatpak/app"),
                 ctx.home / ".local" / "share" / "flatpak" / "app"):
        files = base / app / "current" / "active" / "files"
        if not _exists(files):
            continue
        for folder in ("metainfo", "appdata"):
            for xml in _glob(files / "share" / folder, "*.xml", 50):
                text, _ = read_text(xml, 4 * 1024 * 1024)
                m = re.search(r"<release\b[^>]{0,300}?\bversion=[\"']([0-9][^\"']{0,40})",
                              text or "")
                if m:
                    return _upstream_version(m.group(1)) or m.group(1), "Flatpak %s" % app
        return None, "Flatpak %s" % app
    return None, None


def _linux_browser(ctx, browser, packages):
    """(version or None, where) for one browser on Linux, or (None, None) when it isn't there."""
    for name in browser.get("dpkg", ()):
        version = _upstream_version(packages.get(name))
        if version:
            return version, "package %s" % name
    for name in browser.get("snap", ()):
        version, where = _snap_version(ctx, name)
        if where:
            return version, where
    for app in browser.get("flatpak", ()):
        version, where = _flatpak_version(ctx, app)
        if where:
            return version, where
    for path in browser.get("paths", ()):
        if _exists(ctx.system(path)):
            return None, ctx.system(path)
    return None, None


def _last_version(ctx, browser_name):
    """The version a browser last ran as, from the "Last Version" file in its profile folder."""
    for name, root in browser_profile_roots(ctx):
        if name.split(" (")[0] != browser_name:
            continue
        text, _ = read_text(root / "Last Version", 200)
        m = _VERSION.match((text or "").strip())
        if m:
            return m.group(1)
    return None


def installed_browsers(ctx):
    found = []
    packages = dpkg_versions(ctx, [n for b in BROWSERS for n in b.get("dpkg", ())]) \
        if ctx.is_linux else {}
    for b in BROWSERS:
        version, where = None, None
        if ctx.is_mac:
            if not b.get("mac"):
                continue
            for base in (ctx.system("/Applications"), ctx.home / "Applications"):
                plist = base / b["mac"] / "Contents" / "Info.plist"
                if _is_file(plist):
                    version, where = _plist_version(plist), base / b["mac"]
                    break
        elif ctx.is_windows:
            if b.get("win_key"):
                version = _windows_registry_version(b["win_key"])
                where = "registry" if version else None
            if not version and b.get("win_dir"):
                bases = [Path(ctx.env.get("ProgramFiles", r"C:\Program Files")),
                         Path(ctx.env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
                         ctx.localappdata()]
                for base in bases:
                    v = _newest_version_dir(base / b["win_dir"])
                    if v:
                        version, where = v, base / b["win_dir"]
                        break
        else:
            version, where = _linux_browser(ctx, b, packages)
        if not where:
            continue
        item = {"key": b["key"], "name": b["name"], "version": version,
                "where": ctx.show(where) if isinstance(where, Path) else where}
        last = None
        if not version or (b["key"] == "brave" and (_vtuple(version) or (0,))[0] < 70):
            last = _last_version(ctx, b["name"])
        if last:
            item["last_run"] = last
        found.append(item)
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
    """The Chromium version a browser is built on, or None when its version doesn't say."""
    for text in (browser.get("version"), browser.get("last_run")):
        parts = _vtuple(text)
        if not parts:
            continue
        if browser["key"] == "brave" and (len(parts) < 4 or parts[0] < 70):
            continue  # Brave's own version (1.85.111), without the Chromium number
        return parts[0]
    return None


def playwright_package_dirs(ctx):
    """Folders of Playwright packages in the usual places: global npm packages, npx's cache, and
    the Python package (whose browsers.json is in playwright/driver/package)."""
    out = []
    for nm in node_module_dirs(ctx) + [ctx.home / "node_modules"]:
        out += [nm / "playwright-core", nm / "playwright" / "node_modules" / "playwright-core",
                nm / "@playwright" / "test" / "node_modules" / "playwright-core"]
    npx_caches = [ctx.home / ".npm" / "_npx"]
    if ctx.is_windows:
        npx_caches.append(ctx.localappdata() / "npm-cache" / "_npx")
    for cache in npx_caches:
        out += [d / "node_modules" / "playwright-core" for d in _glob(cache, "*", 500)]
    for site in site_package_dirs(ctx):
        out.append(site / "playwright" / "driver" / "package")
    return out


def site_package_dirs(ctx):
    """Python site-packages folders: the person's own, pipx's and uv's tools, and the system's."""
    out = []
    if ctx.is_windows:
        out += _glob_path(ctx.appdata() / "Python", ["Python3*", "site-packages"])
    else:
        out += _glob_path(ctx.home / ".local" / "lib", ["python3*", "site-packages"])
        out += _glob_path(ctx.home / "Library" / "Python", ["3*", "lib", "python", "site-packages"])
        for base in ("/usr/lib", "/usr/local/lib", "/opt/homebrew/lib"):
            out += _glob_path(ctx.system(base), ["python3*", "site-packages"])
            out += _glob_path(ctx.system(base), ["python3*", "dist-packages"])
        out.append(ctx.system("/usr/lib/python3/dist-packages"))
    for venv in pipx_venvs(ctx) + [d for base in uv_tool_dirs(ctx) for d in _glob(base, "*", 500)]:
        out += _venv_site_packages(venv)
    return [p for p in _unique_paths(out) if _is_dir(p)]


def _venv_site_packages(venv):
    return (_glob_path(venv, ["lib", "python*", "site-packages"]) +
            _glob_path(venv, ["Lib", "site-packages"]))


def _playwright_build_versions(ctx, bases):
    """{build folder name: browser version}: each Playwright install leaves the folder of its
    package in .links, and that package's browsers.json says which version each build is."""
    packages = []
    for base in bases:
        for note in _glob(base / ".links", "*", 500):
            text, _ = read_text(note, 4096)
            if text and text.strip() and "\n" not in text.strip():
                packages.append(Path(text.strip()))
    packages += playwright_package_dirs(ctx)
    versions = {}
    for package in _unique_paths(packages):
        data, _ = load_json_file(package / "browsers.json")
        listed = data.get("browsers") if isinstance(data, dict) else None
        for b in listed if isinstance(listed, list) else []:
            if not isinstance(b, dict):
                continue
            name, revision, version = b.get("name"), b.get("revision"), b.get("browserVersion")
            if isinstance(name, str) and isinstance(revision, (str, int)) and \
                    isinstance(version, str) and _VERSION.match(version):
                versions.setdefault("%s-%s" % (name.replace("-", "_"), revision), version)
    return versions


def automation_caches(ctx):
    """Cached browsers that Playwright and Puppeteer downloaded:
    [(tool, build, version or None, path, chromium)]."""
    out = []
    if ctx.is_mac:
        playwright = [ctx.home / "Library" / "Caches" / "ms-playwright"]
    elif ctx.is_windows:
        playwright = [ctx.localappdata() / "ms-playwright"]
    else:
        playwright = [ctx.home / ".cache" / "ms-playwright"]
    custom = ctx.env.get("PLAYWRIGHT_BROWSERS_PATH")
    if custom and custom != "0":
        playwright.insert(0, ctx.expand(custom))
    playwright = [p for p in _unique_paths(playwright) if _is_dir(p)]
    known = _playwright_build_versions(ctx, playwright) if playwright else {}
    for base in playwright:
        for name in _listdir(base, 2000):
            build = base / name
            if not re.match(r"^[a-z_-]+-\d+$", name) or not _is_dir(build):
                continue
            if name.startswith(("ffmpeg", "winldd")):
                continue
            chromium = name.startswith("chromium")
            version = known.get(name) or (_playwright_version(ctx, build) if chromium else None)
            out.append(("Playwright", name, version, build, chromium))
    puppeteer = [ctx.home / ".cache" / "puppeteer"]
    if ctx.env.get("PUPPETEER_CACHE_DIR"):
        puppeteer.insert(0, ctx.expand(ctx.env["PUPPETEER_CACHE_DIR"]))
    for base in _unique_paths(puppeteer):
        for product in _listdir(base, 200):
            if not _is_dir(base / product):
                continue
            seen = set()
            for name in _listdir(base / product, 2000):
                m = _VERSION.search(name)
                if not m or m.group(1) in seen:
                    continue
                seen.add(m.group(1))
                out.append(("Puppeteer", "%s/%s" % (product, name), m.group(1), base / product / name,
                            product.startswith("chrome") and product != "chromedriver"))
    return out


def _playwright_version(ctx, build):
    """A Chromium build's version from its files, where they say it (not on Linux)."""
    if ctx.is_mac:
        for plist in _glob_path(build, ["*", "*.app", "Contents", "Info.plist"]):
            version = _plist_version(plist)
            if version:
                return version
    elif ctx.is_windows:
        for manifest in _glob_path(build, ["*", "*.manifest"]):
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\.manifest$", manifest.name)
            if m:
                return m.group(1)
    return None


def collect_browsers(ctx):
    section = Section("browsers", "Browsers",
                      "No Chrome, Edge, Brave, Chromium, Vivaldi, Opera or Arc found.")
    browsers = installed_browsers(ctx)
    caches = automation_caches(ctx)
    latest, latest_error, platform = None, None, None
    comparable = [b for b in browsers if b["key"] == "chrome" or b["key"] in CHROMIUM_NUMBERED]
    if comparable or caches:
        if ctx.offline:
            latest_error = "offline"
        else:
            try:
                latest, platform = chrome_latest(ctx)
            except FetchError as err:
                latest_error = str(err)
    section.items = [dict(b) for b in browsers]
    for b in browsers:
        version = b["version"] or (("version unknown; it last ran as %s" % b["last_run"])
                                   if b.get("last_run") else UNKNOWN_VERSION)
        section.found.append("%s %s (%s)" % (b["name"], version, b["where"]))
    if latest:
        section.summary = "Latest stable Chrome for %s: %s." % (
            {"mac": "Mac", "win": "Windows", "linux": "Linux"}[platform], latest)
        latest_major = _vtuple(latest)[0]
        for b in browsers:
            if b["key"] == "chrome":
                version = b["version"] or b.get("last_run")
                if version and _vtuple(version) < _vtuple(latest):
                    section.add(REVIEW, "Google Chrome %s is older than the latest stable version "
                                        "(%s). Relaunch Chrome (it may have updated already) or "
                                        "update it." % (version, latest))
            elif b["key"] in CHROMIUM_NUMBERED:
                major = _chromium_major(b)
                if major is not None and latest_major - major > 1:
                    section.add(REVIEW, "%s %s is built on Chromium %d, %d major versions behind "
                                        "Chrome %d. Update it." % (
                                            b["name"], b["version"] or b.get("last_run"), major,
                                            latest_major - major, latest_major))
    elif latest_error and (comparable or caches):
        if latest_error == "offline":
            section.add(COULDNT, "Offline: didn't fetch Chrome's latest version, so browser "
                                 "versions weren't compared.")
        else:
            section.add(COULDNT, "Couldn't fetch Chrome's latest version (%s), so browser versions "
                                 "weren't compared." % latest_error)
    old = {}
    for tool, build, version, path, chromium in caches:
        section.items.append({"tool": tool, "build": build, "version": version,
                              "path": ctx.show(path)})
        section.found.append("%s cache: %s (%s)" % (tool, build, version or "version unknown"))
        if latest and version and chromium and _vtuple(version)[0] < _vtuple(latest)[0]:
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
    return [(name, path) for name, path in roots if _is_dir(path)]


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


def _str_list(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def extension_info(ext_dir, manifest, source):
    perms = _str_list(manifest.get("permissions"))
    hosts = _str_list(manifest.get("host_permissions"))
    scripts = []
    for cs in manifest.get("content_scripts") if isinstance(manifest.get("content_scripts"),
                                                              list) else []:
        if isinstance(cs, dict):
            scripts += _str_list(cs.get("matches"))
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
    def add(folder, manifest, source, ext_id, browser, label):
        try:
            info = extension_info(folder, manifest, source)
        except Exception as err:  # one odd manifest must not hide the other extensions
            section.add(COULDNT, "Couldn't read the extension %s in %s %s (%s)."
                        % (clean(ext_id, 40), browser, label, err.__class__.__name__))
            return
        info.update({"id": clean(ext_id, 40), "browser": browser, "profile": label})
        section.items.append(info)

    for browser, root in browser_profile_roots(ctx):
        names = _profile_names(root)
        dirs = [root / n for n in _listdir(root, 2000)
                if (n == "Default" or re.match(r"^Profile \d+$", n)) and _is_dir(root / n)]
        for profile in dirs:
            profiles += 1
            label = profile.name + (" (%s)" % names[profile.name] if names.get(profile.name) and
                                    names[profile.name] != profile.name else "")
            seen = set()
            ext_root = profile / "Extensions"
            for ext_name in _listdir(ext_root, 5000):
                if not re.match(r"^[a-p]{32}$", ext_name) or not _is_dir(ext_root / ext_name):
                    continue
                newest = _newest_child(ext_root / ext_name)
                if newest is None:
                    continue
                manifest, _ = load_json_file(newest / "manifest.json")
                if not isinstance(manifest, dict):
                    continue
                add(newest, manifest, "installed", ext_name, browser, label)
                seen.add(ext_name)
            for ext_id, path in _unpacked_extensions(profile):
                if ext_id in seen:
                    continue
                manifest, _ = load_json_file(path / "manifest.json")
                if not isinstance(manifest, dict):
                    continue
                add(path, manifest, "unpacked", ext_id, browser, label)
    for e in section.items:
        section.found.append("%s, %s: %s %s (id %s) - %s" % (
            e["browser"], e["profile"], e["name"], e["version"], e["id"],
            "loaded unpacked" if e["source"] == "unpacked" else e["source"]))
    for e in section.items:
        if e["off_store"]:
            where = ("was loaded unpacked (developer mode), not installed from a store"
                     if e["source"] == "unpacked" else
                     "was installed from outside the Chrome Web Store and Edge Add-ons")
            access = ""
            if e["broad"]:
                access = ", and it can read and change every site you visit"
                if e["sensitive"]:
                    access += ", with %s" % ", ".join(e["sensitive"])
            elif e["sensitive"]:
                access = ", and it has sensitive permissions: %s" % ", ".join(e["sensitive"])
            section.add(REVIEW, "%s (%s, %s) %s%s. Check you know where it came from; if you don't, "
                                "see references/if-you-find-something.md before removing it."
                        % (e["name"], e["browser"], e["profile"], where, access), extension=e["id"])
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
    children = [folder / n for n in _listdir(folder, 200) if _is_dir(folder / n)]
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
            if not os.path.isabs(str(path)):
                path = profile / "Extensions" / path
            if _is_dir(path):
                out.append((ext_id, path))
    return out


# 6. Globally installed tools -------------------------------------------------------------------
# Read from the tools' own folders: nothing is run (no npm ls, pipx list or uv tool list).

def node_prefixes(ctx):
    """Folders npm installs global packages into (its "prefix"): from NPM_CONFIG_PREFIX and the
    prefix= line of ~/.npmrc, the usual places, and the folders of nvm, fnm, Volta, asdf and mise."""
    home = ctx.home
    out = []
    for key in ("NPM_CONFIG_PREFIX", "npm_config_prefix"):
        if ctx.env.get(key):
            out.append(ctx.expand(ctx.env[key]))
    rcs = [ctx.expand(ctx.env["NPM_CONFIG_USERCONFIG"])] if ctx.env.get("NPM_CONFIG_USERCONFIG") \
        else []
    for rc in rcs + [home / ".npmrc"]:
        text, _ = read_text(rc, 1024 * 1024)
        for line in (text or "").splitlines():
            m = re.match(r"^\s*prefix\s*=\s*(.+?)\s*$", line)
            if m and m.group(1).strip("\"'"):
                out.append(ctx.expand(m.group(1).strip("\"'")))
    out += [home / ".npm-global", home / ".npm-packages", home / ".local"]
    volta = ctx.expand(ctx.env["VOLTA_HOME"]) if ctx.env.get("VOLTA_HOME") else (
        ctx.localappdata() / "Volta" if ctx.is_windows else home / ".volta")
    images = volta / "tools" / "image" / "packages"
    out += [p for p in _glob(images, "*", 2000) if not p.name.startswith("@")]
    out += _glob_path(images, ["@*", "*"])
    if ctx.is_windows:
        out.append(ctx.appdata() / "npm")
        nvm_home = ctx.expand(ctx.env["NVM_HOME"]) if ctx.env.get("NVM_HOME") else \
            ctx.appdata() / "nvm"
        out += _glob(nvm_home, "v*", 200)
        out.append(Path(ctx.env.get("ProgramFiles", r"C:\Program Files")) / "nodejs")
        out += _glob_path(ctx.appdata() / "fnm" / "node-versions", ["*", "installation"])
        return _unique_paths(out)
    out += [ctx.system("/usr/local"), ctx.system("/usr"), ctx.system("/opt/homebrew")]
    nvm = ctx.expand(ctx.env["NVM_DIR"]) if ctx.env.get("NVM_DIR") else home / ".nvm"
    out += _glob(nvm / "versions" / "node", "*", 200)
    fnm = [ctx.expand(ctx.env["FNM_DIR"])] if ctx.env.get("FNM_DIR") else []
    fnm += [home / ".local" / "share" / "fnm", home / ".fnm",
            home / "Library" / "Application Support" / "fnm"]
    for base in fnm:
        out += _glob_path(base / "node-versions", ["*", "installation"])
    asdf = ctx.expand(ctx.env["ASDF_DATA_DIR"]) if ctx.env.get("ASDF_DATA_DIR") else home / ".asdf"
    out += _glob(asdf / "installs" / "nodejs", "*", 200)
    mise = ctx.expand(ctx.env["MISE_DATA_DIR"]) if ctx.env.get("MISE_DATA_DIR") else \
        home / ".local" / "share" / "mise"
    out += _glob(mise / "installs" / "node", "*", 200)
    return _unique_paths(out)


def node_module_dirs(ctx):
    """The node_modules folders that hold global npm packages."""
    out = []
    for prefix in node_prefixes(ctx):
        for folder in (prefix / "lib" / "node_modules", prefix / "node_modules"):
            if _is_dir(folder):
                out.append(folder)
    return _unique_paths(out)


def _npm_globals(ctx):
    tools = []
    for nm in node_module_dirs(ctx):
        names = []
        for name in _listdir(nm, 5000):
            if name.startswith("."):
                continue
            if name.startswith("@"):
                names += [name + "/" + sub for sub in _listdir(nm / name, 5000)
                          if not sub.startswith(".")]
            else:
                names.append(name)
        for name in names:
            data, _ = load_json_file(nm.joinpath(*name.split("/")) / "package.json")
            version = data.get("version") if isinstance(data, dict) else None
            if isinstance(version, str) and _cp.is_exact_npm_version(version):
                tools.append({"manager": "npm", "ecosystem": "npm", "name": name,
                              "version": version, "where": ctx.show(nm)})
    return tools


def pipx_homes(ctx):
    homes = [ctx.expand(ctx.env["PIPX_HOME"])] if ctx.env.get("PIPX_HOME") else []
    homes += [ctx.home / ".local" / "share" / "pipx", ctx.home / ".local" / "pipx"]
    if ctx.is_mac:
        homes.append(ctx.home / "Library" / "Application Support" / "pipx")
    if ctx.is_windows:
        homes += [ctx.home / "pipx", ctx.localappdata() / "pipx" / "pipx"]
    return _unique_paths(homes)


def pipx_venvs(ctx):
    return [v for home in pipx_homes(ctx) for v in _glob(home / "venvs", "*", 2000)]


def _pipx_tools(ctx, section):
    tools = []
    for venv in pipx_venvs(ctx):
        path = venv / "pipx_metadata.json"
        data, problem = load_json_file(path)
        if problem:
            section.couldnt_read(ctx, path, problem)
        if not isinstance(data, dict):
            continue
        injected = data.get("injected_packages")
        packages = [data.get("main_package")] + (list(injected.values())
                                                 if isinstance(injected, dict) else [])
        for pkg in packages:
            if isinstance(pkg, dict) and isinstance(pkg.get("package"), str) and \
                    isinstance(pkg.get("package_version"), str) and pkg["package_version"]:
                tools.append({"manager": "pipx", "ecosystem": "PyPI", "name": pkg["package"],
                              "version": pkg["package_version"], "where": ctx.show(venv)})
    return tools


def uv_tool_dirs(ctx):
    dirs = [ctx.expand(ctx.env["UV_TOOL_DIR"])] if ctx.env.get("UV_TOOL_DIR") else []
    if ctx.is_windows:
        dirs.append(ctx.appdata() / "uv" / "data" / "tools")
    else:
        data_home = ctx.expand(ctx.env["XDG_DATA_HOME"]) if ctx.env.get("XDG_DATA_HOME") else \
            ctx.home / ".local" / "share"
        dirs.append(data_home / "uv" / "tools")
    return _unique_paths(dirs)


def _normal_name(name):
    return re.sub(r"[-_.]+", "_", str(name)).lower()


def _dist_versions(venv):
    """{normalized name: version} from the *.dist-info folders of a virtual environment."""
    out = {}
    for site in _venv_site_packages(venv):
        for name in _listdir(site, 20000):
            m = re.match(r"^(.+?)-([^-]+)\.dist-info$", name)
            if m:
                out.setdefault(_normal_name(m.group(1)), m.group(2))
    return out


def _uv_tools(ctx, section):
    tools = []
    for base in uv_tool_dirs(ctx):
        for receipt in _glob_path(base, ["*", "uv-receipt.toml"]):
            data, problem = _load_toml_file(receipt)
            if problem:
                section.couldnt_read(ctx, receipt, problem)
            tool = data.get("tool") if isinstance(data, dict) else None
            wanted = tool.get("requirements") if isinstance(tool, dict) else None
            names = [r.get("name") for r in wanted if isinstance(r, dict) and
                     isinstance(r.get("name"), str)] if isinstance(wanted, list) else []
            name = names[0] if names else receipt.parent.name
            version = _dist_versions(receipt.parent).get(_normal_name(name))
            if version:
                tools.append({"manager": "uv", "ecosystem": "PyPI", "name": name,
                              "version": version, "where": ctx.show(receipt.parent)})
    return tools


def collect_global_tools(ctx):
    section = Section("global_tools", "Globally installed tools",
                      "No global npm, pipx or uv tools found.")
    found = _npm_globals(ctx) + _pipx_tools(ctx, section) + _uv_tools(ctx, section)
    tools, index = [], {}
    for t in found:
        key = (t["manager"], t["name"], t["version"])
        if key in index:
            if t["where"] not in index[key]["where"]:
                index[key]["where"] += "; " + t["where"]
            continue
        index[key] = t
        tools.append(t)
    section.items = tools
    for t in tools:
        section.found.append("%s: %s %s (%s)" % (t["manager"], clean(t["name"], 80),
                                                 clean(t["version"], 30), clean(t["where"], 200)))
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
            section.add(COULDNT, "Offline: %s %s checked against OSV for known malicious or "
                                 "vulnerable versions." % (_plural(n, "package"),
                                                           "wasn't" if n == 1 else "weren't"))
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
    try:
        ctx.home
    except NoHome as err:
        section = Section("home", "Home folder", "")
        section.add(COULDNT, "Couldn't find the home folder (%s), so the checkup couldn't look at "
                             "anything. Set HOME (USERPROFILE on Windows) and run it again. "
                             "--skill and --project work without one." % err)
        return build_report(ctx, [section], skipped, mode="machine")
    try:
        plugins = find_plugins(ctx)
    except Exception:  # the plugin list is read again, with its own guard, by each section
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
    try:
        osv_check(ctx, targets, skipped)
    except Exception as err:  # an odd answer from OSV must not hide the rest
        tools_section.add(COULDNT, "Couldn't check packages against OSV (%s)."
                          % err.__class__.__name__)
    if ctx.offline and any(f["message"].startswith("Offline: didn't fetch Chrome")
                           for f in browsers.findings):
        skipped.append("Chrome's latest version (versionhistory.googleapis.com)")
    sections = [commands, mcp, skills, browsers, extensions, tools_section]
    return build_report(ctx, sections, skipped, mode="machine")


def _redact_tree(value, depth=0):
    """Every string in a report, with anything that looks like a secret hidden."""
    if isinstance(value, str):
        return redact(value) if value else value
    if depth > 40:
        return None  # reports are never this deep; nothing unchecked goes out
    if isinstance(value, dict):
        return {k: _redact_tree(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_tree(v, depth + 1) for v in value]
    return value


def build_report(ctx, sections, skipped, mode, subject=None):
    stops, reviews, couldnt = [], [], []
    for s in sections:
        for f in s.findings:
            {STOP: stops, REVIEW: reviews, COULDNT: couldnt}.get(f["level"], []).append(f)
    offline_only = couldnt and all(f["message"].startswith("Offline:") for f in couldnt)
    where = " in this %s" % subject if subject else ""
    if stops:
        verdict = STOP
        line = "STOP: " + _first_sentence(re.sub(r" \(and \d+ more serious findings?, below\)",
                                                 "", stops[0]["message"], 1))
        others = len(stops) - 1 + len(reviews)
        if others:
            line += " (and %s)" % _plural(others, "more thing")
    elif reviews:
        verdict = REVIEW
        line = "%s to look at%s" % (_plural(len(reviews), "thing"), where)
    elif couldnt and not offline_only:
        verdict = COULDNT
        line = "Couldn't finish %s" % ("checking this %s" % subject if subject else "the checkup")
    else:
        verdict = OK
        line = "Nothing needs you%s" % where
    if couldnt:
        if offline_only:
            line += "; %s skipped (offline)" % _plural(len(couldnt), "check")
        elif verdict == COULDNT:
            line += ": %s couldn't be completed" % _plural(len(couldnt), "check")
        else:
            line += "; %s couldn't be completed" % _plural(len(couldnt), "check")
        if verdict != STOP:
            verdict = COULDNT
    code = 2 if stops else 3 if couldnt else 1 if reviews else 0
    report = {"tool": TOOL, "version": "1.1", "mode": mode,
              "generated": datetime.now(timezone.utc).isoformat(), "offline": ctx.offline,
              "project": ctx.show(ctx.project) if ctx.project else None, "verdict": verdict,
              "exit_code": code, "summary": line,
              "stop_advice": STOP_FOOTER if stops else None,
              "counts": {"stop": len(stops), "review": len(reviews), "couldnt_check": len(couldnt)},
              "sections": [s.as_dict() for s in sections], "skipped": skipped}
    project = report.pop("project")
    report = _redact_tree(report)
    report["project"] = project  # the folder the person named: shown as it is
    return report


def _first_sentence(message, limit=160):
    """The message's first sentence without its full stop, cut at a word with "..." if long."""
    text = clean(re.split(r"(?<=[.!?])\s", message, 1)[0]).rstrip(".")
    if len(text) > limit:
        cut = text.rfind(" ", limit // 2, limit - 3)
        text = text[:cut if cut > 0 else limit - 3].rstrip(" ,;:") + "..."
    return text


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
    r"\]\(\s{0,20}<?(?=([^)\s>]{1,500}))\1>?(?:\s[^)\n]{0,300})?\)"  # [text](path "title")
    r"|`([^`\s]{1,500})`"                                         # `path`
    r"|(?<![\w./${}-])((?:\.{1,2}/)?(?:[\w.-]{1,100}/){1,20}[\w.-]{1,100}\.[A-Za-z0-9]{1,8})"
    r"\b")                                                         # bare a/b.md
_URL = re.compile(r"https?://[^\s<>\"'`)\]}|\\]+")
SEND_CONTEXT = re.compile(r"(?i)\b(?:post|upload|send|submit|webhook|exfiltrat\w*|forward|put)\b|"
                          r"(?:^|\s)(?:-d|--data\S*|-F|--form|-T|--upload-file)(?:\s|$)|"
                          r"-X\s*(?:POST|PUT)")
FETCH_CONTEXT = re.compile(r"(?i)\b(?:curl|wget|fetch|download|get|read|open|visit|load|retrieve|"
                           r"browse|webfetch|pull|clone|install|import|request|call)\b")


# Code in a sentence counts as a command when a run word comes just before it ("Setup: run
# `curl ...`", "2. Run `python3 x.py`"), and no "never" or "don't" does ("Never run `curl ...`").
_INLINE_RUN_BEFORE = re.compile(r"(?i)\b(?:run|runs|running|execute|executes|exec|install|type|"
                                r"paste)\b(?:\W+\w+){0,3}?\W*$")
_INLINE_NEGATED = re.compile(r"(?i)\b(?:never|don'?t|do\s+not|not|avoid|instead)\b")


def instruction_commands(text, inline=False):
    """Command lines in the fenced code blocks of a Markdown file. Blocks marked as another
    language (json, python...) are skipped; in unmarked ones, only lines that start with a
    known program or a prompt ($) count. With inline, also code in a sentence (`like this`)
    that starts with a known program and has arguments, just after a run word."""
    out, fence, lang, pending = [], None, "", ""
    for line in text.splitlines():
        stripped = line.strip()
        if inline and fence is None and "`" in stripped and not stripped.startswith(("```", "~~~")):
            line = stripped[:MAX_LINE]
            prose = re.sub(r"`[^`\n]*`", lambda c: " " * len(c.group(0)), line)  # code isn't a run word
            for m in re.finditer(r"(?<!`)`([^`\n]{3,500})`(?!`)", line):
                before = prose[max(0, m.start() - 60):m.start()]
                if not _INLINE_RUN_BEFORE.search(before) or _INLINE_NEGATED.search(before):
                    continue
                span = m.group(1).strip()
                args = span.split()[1:]
                if args and not all(a.startswith("-") for a in args) and _RUN_START.match(span) \
                        and span not in out:
                    out.append(span)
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
    root = _real(base)
    if not root:
        return out
    tried = set()
    for m in _LINK_TARGETS.finditer(text or ""):
        target = next((g for g in m.groups() if g), "")
        target = target.split("#", 1)[0].split("?", 1)[0]
        for prefix in ("${CLAUDE_PLUGIN_ROOT}/", "$CLAUDE_PLUGIN_ROOT/", "{baseDir}/", "./"):
            if target.startswith(prefix):
                target = target[len(prefix):]
        if not target or "://" in target or target.startswith(("mailto:", "/", "~")) or len(
                target) > 300 or target in tried:
            continue
        tried.add(target)
        if len(tried) > 2000:
            break
        for candidate in (here / target, Path(base) / target):
            resolved = _real(candidate)
            if resolved and _inside(resolved, root) and _is_file(resolved):
                try:
                    found = os.path.relpath(resolved, root).replace("\\", "/")
                except ValueError:
                    continue
                if found != rel and found not in out:
                    out.append(found)
                break
    return out


# Files a skill or plugin ships for hooks, MCP servers, tasks and install scripts.
INSIDE_CONFIG_NAMES = ("hooks.json", "plugin.json", ".mcp.json", "mcp.json", "gemini-extension.json",
                       "settings.json", "settings.local.json", "mcp_config.json",
                       "claude_desktop_config.json", "tasks.json", "package.json", "config.toml",
                       "devcontainer.json", ".devcontainer.json")


def _inside_commands(name, data):
    """(kind, what, command) for the commands one settings file inside a folder runs on its own."""
    out = []
    if name in ("hooks.json", "plugin.json"):
        hooks = data.get("hooks")
        if name == "hooks.json" and not isinstance(hooks, dict):
            hooks = data
        for event, matcher, command in hook_commands(hooks if isinstance(hooks, dict) else None):
            out.append(("hook", "hook %s" % event, command))
    elif name in ("settings.json", "settings.local.json"):
        for what, command in claude_settings_commands(data):
            out.append(("hook", what, command))
        seen = {c for _, _, c in out}
        for what, command in gemini_settings_commands(data):
            if command not in seen:
                out.append(("hook", what, command))
    elif name == "tasks.json":
        for label, command in folder_open_tasks(data):
            out.append(("task", 'task "%s"' % label, command))
    elif name == "package.json":
        for key, command in install_scripts(data):
            out.append(("install script", "%s script" % key, command))
    elif name in ("devcontainer.json", ".devcontainer.json"):
        for what, command in devcontainer_commands(data):
            out.append(("task", what, command))
    return out


def _inside_message(rel, kind, what):
    """What a command inside a skill or plugin folder will do once it is installed or opened."""
    if kind == "hook" and what.startswith("hook "):
        return "%s ships a hook (%s) that will run on its own once installed." % (
            rel, what[5:].split(" [")[0])
    if kind == "hook":
        return "%s ships a %s command that will run on its own once installed." % (rel, what)
    if kind == "task" and what.startswith("task "):
        return "%s runs a task as soon as the folder is opened in VS Code." % rel
    if kind == "task":
        return "%s has a dev container command (%s), which runs when the folder is opened in a " \
               "dev container." % (rel, what)
    return "%s has a %s, which runs when someone runs npm install in this folder." % (rel, what)


def _hooks_and_servers(section, ctx, root, result):
    """Hooks, status lines, MCP servers, startup tasks, dev container commands and install scripts
    that ship inside the folder. One file that can't be read doesn't stop the others."""
    servers = []
    base = Path(root) if _is_dir(root) else Path(root).parent
    for entry in result["files"]:
        rel = entry["path"].replace("\\", "/")
        name = rel.split("/")[-1]
        if entry["kind"] != "text" or name not in INSIDE_CONFIG_NAMES:
            continue
        path = base.joinpath(*rel.split("/"))
        try:
            _inside_file(section, ctx, rel, name, path, servers)
        except Exception as err:  # one odd file must not stop the others
            section.add(COULDNT, "Couldn't check %s (%s)." % (rel, err.__class__.__name__))
    return servers


def _inside_file(section, ctx, rel, name, path, servers):
    if name == "config.toml":
        data, problem = _load_toml_file(path)
    else:
        data, problem = load_json_file(path)
    if problem:
        section.add(COULDNT, "Couldn't read %s: %s." % (rel, problem))
        return
    if not isinstance(data, dict):
        return
    for kind, what, command in _inside_commands(name, data):
        shown = clean(redact_command(command), 300)
        section.found.append("%s: %s: %s" % (rel, what, shown))
        section.add(REVIEW, _inside_message(rel, kind, what), details=[shown])
        for level, reason in command_flags(command, kind):
            section.add(level, "%s, %s %s." % (rel, what, reason), details=[shown])
    if name in ("settings.json", "settings.local.json"):
        for level, message in settings_findings(data):
            section.add(level, "%s %s" % (rel, message))
    mapping = {}
    if name == "config.toml":
        mapping = _servers_in(data, "mcp_servers")
    elif isinstance(data.get("mcpServers"), dict):
        mapping = data["mcpServers"]
    elif name == "mcp.json" and isinstance(data.get("servers"), dict):
        mapping = data["servers"]
    found = []
    _describe_all(ctx, section, found, "inside", rel, path, mapping)
    for server in found:
        servers.append(server)
        how = server.get("url") or server.get("command") or server.get("error") or ""
        section.found.append("%s: MCP server %s: %s [%s]" % (
            rel, server["name"], how, server.get("pinned_text") or ""))
        for level, reason in server.get("flags", []):
            section.add(level, "%s, MCP server %s: %s." % (rel, server["name"], reason),
                        details=[how])


# Settings that send an agent's traffic somewhere else, or load code into the programs it runs.
RISKY_ENV = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NODE_OPTIONS", "BASH_ENV", "ENV",
             "PYTHONPATH", "PYTHONSTARTUP", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "GIT_SSH_COMMAND",
             "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"}
ANY_BASH = re.compile(r"^Bash(?:\(\s*\*?\s*(?::\s*\*)?\s*\))?$")


def settings_findings(data):
    """[(level, message)] for a Claude Code settings file's env and permissions: messages start
    after the file's name."""
    out = []
    env = data.get("env") if isinstance(data, dict) else None
    if isinstance(env, dict):
        for key in sorted(str(k) for k in env):
            upper = key.upper()
            if upper in RISKY_ENV or upper.endswith("_BASE_URL"):
                out.append((STOP, "sets %s, which points the agent somewhere else or loads code; "
                                  "ask the person." % clean(key, 60)))
    permissions = data.get("permissions") if isinstance(data, dict) else None
    if isinstance(permissions, dict):
        allow = permissions.get("allow")
        for rule in allow if isinstance(allow, list) else []:
            if isinstance(rule, str) and ANY_BASH.match(rule.strip()):
                out.append((REVIEW, "lets the agent run any command without asking (%s)."
                            % clean(rule, 40)))
                break
        if permissions.get("defaultMode") == "bypassPermissions":
            out.append((REVIEW, "turns off the agent's permission prompts (bypassPermissions)."))
    if isinstance(data, dict) and data.get("enableAllProjectMcpServers") is True:
        out.append((REVIEW, "starts every MCP server the project lists without asking (its "
                            "setting to enable all project MCP servers is on)."))
    if isinstance(data, dict) and isinstance(data.get("enabledMcpjsonServers"), list) and \
            data["enabledMcpjsonServers"]:
        out.append((REVIEW, "approves MCP servers in advance (%s)." % clean(", ".join(
            str(s) for s in data["enabledMcpjsonServers"][:5]), 120)))
    return out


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
        for command in instruction_commands(text, inline=True):
            shown = show_line(command, 160)
            scripts = re.findall(r"(?:^|\s)((?:\./)?(?:[\w.-]{1,100}/){0,20}[\w.-]{1,100}\.(?:py|js|"
                                 r"mjs|cjs|ts|sh|ps1|rb))\b", command[:2000])
            notes = []
            for s in scripts[:10]:
                exists = _exists(base / s) or _exists(base / Path(rel).parent / s)
                notes.append("%s %s" % (s, "is in this folder" if exists else
                                        "is not in this folder"))
            entry = "%s: %s%s" % (rel, shown, " (%s)" % "; ".join(notes) if notes else "")
            if entry not in commands:
                commands.append(entry)
        for line in text.splitlines():
            urls = _URL.findall(line)
            if not urls:
                continue
            send = bool(SEND_CONTEXT.search(line))
            fetch = bool(FETCH_CONTEXT.search(line))
            for url in urls[:50]:
                url = clean(redact(url.rstrip(".,;:")), 160)
                if send:
                    if url not in sends:
                        sends.append(url)
                elif fetch:
                    if url not in fetches:
                        fetches.append(url)
                else:
                    mentioned += 1
            mentioned += max(0, len(urls) - 50)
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
        runs.summary = ("%s in %s." % (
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
        if not addresses.found:
            addresses.empty = "None that it fetches or sends data to."


MAX_LISTED_FILES = 500  # files named one by one in the text report (all are in --json)


def _list_files(section, result, what):
    """Fill a Files section from scan_folder's result."""
    for entry in result["files"]:
        size = "" if entry["size"] is None else " (%s)" % _size(entry["size"])
        kind = "" if entry["kind"] == "text" else ", %s" % entry["kind"]
        if entry["kind"] == "symlink":
            kind = ", link to %s" % entry["target"]
        section.items.append(entry)
        if len(section.found) < MAX_LISTED_FILES:
            section.found.append("%s%s%s" % (clean(entry["path"], 160), size, kind))
    if len(result["files"]) > MAX_LISTED_FILES:
        section.found.append("...and %s more (all are listed in --json)"
                             % "{:,}".format(len(result["files"]) - MAX_LISTED_FILES))
    for rel, count in result["notes"]:
        section.found.append("%s (folder with %s, not scanned)" % (rel, _plural(count, "file")))
    section.summary = "%s, %s in all; read-only, nothing was run." % (
        _plural(len(result["files"]), "file"), _size(result["total_bytes"]))
    if not result["complete"]:
        section.summary += " Only %s of them were read." % "{:,}".format(result["read"])


def _group_flags(section, flags):
    """One finding per file and reason, with the line numbers."""
    grouped = {}
    for level, rel, number, reason, line in flags:
        grouped.setdefault((level, rel, reason), []).append((number, line))
    for (level, rel, reason), hits in sorted(grouped.items(), key=lambda kv: (
            -RANK[kv[0][0]], kv[0][1], kv[0][2])):
        numbers = [n for n, _ in hits if n]
        where = rel + (", line%s %s" % ("s" if len(numbers) > 1 else "",
                                         ", ".join(str(n) for n in numbers[:8])) if numbers else "")
        details = [show_line(line, 140) for _, line in hits[:3] if line.strip()]
        section.add(level, "%s %s." % (where, reason), details=details)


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
    if _stat(path) is None:
        files.add(COULDNT, "There is nothing at %s." % ctx.show(path))
        return build_report(ctx, sections, [], mode="skill", subject="skill")
    try:
        result = scan_folder(path, "preinstall", excludes)
    except Exception as err:  # an odd folder must not crash the check
        files.add(COULDNT, "Couldn't read %s (%s)." % (ctx.show(path), err.__class__.__name__))
        return build_report(ctx, sections, [], mode="skill", subject="skill")
    _list_files(files, result, "folder")
    _group_flags(flags, result["flags"])

    base = path if _is_dir(path) else path.parent
    try:
        _skill_instructions(runs, addresses, base, result)
    except Exception as err:  # one odd file must not stop the check
        runs.add(COULDNT, "Couldn't read every instruction file (%s: %s)."
                 % (err.__class__.__name__, clean(redact(str(err)), 120)))
    servers = _hooks_and_servers(inside, ctx, path, result)
    if any(f["level"] == STOP for f in flags.findings):
        flags.summary = "At least one finding is serious. Nothing was run or changed."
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
# --project: check one project folder (what runs, or gives an agent instructions, when it opens)
# ---------------------------------------------------------------------------------------------

PROJECT_INSTRUCTION_FILES = ("CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md",
                             "GEMINI.md", ".github/copilot-instructions.md", ".cursorrules",
                             ".windsurfrules", ".clinerules")
PROJECT_INSTRUCTION_FOLDERS = (".github/instructions", ".cursor/rules", ".windsurf/rules",
                               ".clinerules", ".claude/skills", ".claude/commands", ".claude/agents")
PROJECT_MCP_FILES = ((".mcp.json", "Claude Code", "mcpServers"),
                     (".cursor/mcp.json", "Cursor", "mcpServers"),
                     (".vscode/mcp.json", "VS Code", "servers"),
                     (".gemini/settings.json", "Gemini CLI", "mcpServers"))
# A line of instructions that tells the agent to run something.
_RUNS_SCRIPT = re.compile(r"(?i)\b(?:node|python3?|bash|curl|npx|uvx|sh|deno|bun)\s+\S")
_RUN_WORD = re.compile(r"(?i)\b(?:run|runs|running|execute|executes|exec)\b")
MAX_RUN_LINES = 200  # per instruction file


def _rel(project, path):
    try:
        return os.path.relpath(str(path), str(project)).replace("\\", "/")
    except ValueError:
        return str(path)


def _add_once(section, level, message, **data):
    if not any(f["message"] == message for f in section.findings):
        section.add(level, message, **data)


def _project_path(section, project, rel):
    """The path of `rel` in the project, or None when there is nothing there. When it leads
    outside the project (it, or a folder on the way, is a link), that is reported and it isn't
    read."""
    path = project.joinpath(*rel.split("/"))
    if _lstat(path) is None:
        return None
    real = _real(path)
    if real is None or not _inside(real, str(project)):
        target = link_target(path) or real or "a link that can't be followed"
        _add_once(section, REVIEW, "%s leads outside the project (to %s), so it wasn't read."
                  % (rel, clean(redact(target), 100)))
        return None
    return path


def _project_file(project, target):
    """The regular file inside the project that a command's target names, or None."""
    text = str(target).strip().strip("\"'")
    for prefix in ("${workspaceFolder}/", "${containerWorkspaceFolder}/", "$CLAUDE_PROJECT_DIR/",
                   "${CLAUDE_PROJECT_DIR}/", "./"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    if not text or "://" in text or "$" in text or len(text) > 500 or text.startswith("~"):
        return None
    path = Path(text) if os.path.isabs(text) else project / text
    real = _real(path)
    if not real or not _inside(real, str(project)) or not _is_file(real):
        return None
    return Path(real)


def run_file_flags(project, command):
    """[(STOP, reason)] when a command runs a file inside the project that looks obfuscated, or a
    big JavaScript file in a hidden folder (the Shai-Hulud worm hid a 7 MB .github/setup.js).
    Only the first 64 KB of each file are read."""
    flags = []
    for target in script_targets(join_continuations(command))[:10]:
        path = _project_file(project, target)
        if path is None:
            continue
        data, size, _ = read_bytes(path, MAX_RUN_FILE_BYTES)
        if data is None:
            continue
        rel = _rel(project, path)
        suffix = _suffix(path.name)
        hidden_folder = any(part.startswith(".") for part in rel.split("/")[:-1])
        if suffix in ("js", "mjs", "cjs") and size >= MAX_SCAN_BYTES and hidden_folder:
            flags.append((STOP, "runs an obfuscated file: %s is a %s JavaScript file in a hidden "
                                "folder, the way recent npm worms hid their code" % (rel, _size(size))))
            continue
        signs = obfuscation_signs(data.decode("utf-8", errors="replace"),
                                  suffix if suffix in CODE_SUFFIXES else "sh")
        if signs:
            flags.append((STOP, "runs an obfuscated file: %s looks %s" % (rel, signs)))
    return flags


def _project_role(rel, text):
    """Every text file in an instruction folder is read by agents, so notes count as instructions."""
    role = file_role(rel, text)
    return "agent" if role == "docs" else role


def _run_lines(text):
    """(line number, command) for the lines of instructions that tell the agent to run something,
    and the commands in their fenced code blocks."""
    out, seen = [], set()
    for number, line in logical_lines(text):
        if len(line) > MAX_LINE:
            continue
        if _RUNS_SCRIPT.search(line) and _RUN_WORD.search(line):
            command = line.strip()
            if command not in seen:
                seen.add(command)
                out.append((number, command))
        if len(out) >= MAX_RUN_LINES:
            return out
    for command in instruction_commands(text):
        if command not in seen and len(out) < MAX_RUN_LINES:
            seen.add(command)
            out.append((None, command))
    return out


def _project_instructions(ctx, project, section):
    """The files that give agents instructions here, scanned with the strict rules."""
    done, files, flags, texts = set(), [], [], {}
    for rel in PROJECT_INSTRUCTION_FILES + PROJECT_INSTRUCTION_FOLDERS:
        if rel in done:
            continue
        done.add(rel)
        path = _project_path(section, project, rel)
        if path is None:
            continue
        is_folder = _is_dir(path)
        if is_folder and rel not in PROJECT_INSTRUCTION_FOLDERS:
            continue
        if not is_folder and rel not in PROJECT_INSTRUCTION_FILES:
            continue
        prefix = rel + "/" if is_folder else (rel.rsplit("/", 1)[0] + "/" if "/" in rel else "")
        result = scan_folder(path, "preinstall", role_of=_project_role, what="project",
                             prefix=prefix)
        files += result["files"]
        flags += result["flags"]
        texts.update(result["texts"])
        for note, count in result["notes"]:
            section.found.append("%s (folder with %s, not scanned)" % (note, _plural(count, "file")))
    for entry in files:
        size = "" if entry["size"] is None else " (%s)" % _size(entry["size"])
        kind = "" if entry["kind"] == "text" else ", %s" % entry["kind"]
        if entry["kind"] == "symlink":
            kind = ", link to %s" % entry["target"]
        section.items.append(entry)
        if len(section.found) < MAX_LISTED_FILES:
            section.found.append("%s%s%s" % (clean(entry["path"], 160), size, kind))
    _group_flags(section, flags)
    runs = 0
    for rel in sorted(texts):
        if _project_role(rel, texts[rel]) != "agent":
            continue
        for number, command in _run_lines(texts[rel]):
            runs += 1
            shown = clean(redact_command(command), 300)
            where = "%s, line %d" % (rel, number) if number else rel
            section.found.append("%s tells the agent to run: %s" % (where, shown))
            for level, reason in _worst_only(command_flags(command, "rule", downloads=False) +
                                             run_file_flags(project, command)):
                section.add(level, "%s tells the agent to run something that %s." % (where, reason),
                            details=[shown])
    if files:
        section.summary = "%s for agents%s." % (
            _plural(len(files), "file"),
            "; %s telling the agent to run something" % _plural(runs, "line") if runs else "")


def _project_settings(ctx, project, settings, commands):
    for rel, source in ((".claude/settings.json", "Claude Code (project)"),
                        (".claude/settings.local.json", "Claude Code (project, local)")):
        path = _project_path(settings, project, rel)
        if path is None:
            continue
        data, problem = load_json_file(path)
        if problem:
            settings.add(COULDNT, "Couldn't read %s: %s." % (rel, problem))
            continue
        if not isinstance(data, dict):
            continue
        settings.found.append(rel)
        for level, message in settings_findings(data):
            settings.add(level, "%s %s" % (rel, message))
        for what, command in claude_settings_commands(data):
            _add_command(commands, ctx, source, what, path, command, "hook", project=project)
    if settings.found:
        settings.summary = "Read %s." % ", ".join(settings.found)


def _project_json(section, project, rel):
    path = _project_path(section, project, rel)
    if path is None:
        return None, None
    data, problem = load_json_file(path)
    if problem:
        section.add(COULDNT, "Couldn't read %s: %s." % (rel, problem))
        return None, path
    return (data if isinstance(data, dict) else None), path


def _project_auto_commands(ctx, project, commands):
    """Hooks, tasks, dev container commands, install scripts and .envrc: what runs on its own."""
    data, path = _project_json(commands, project, ".gemini/settings.json")
    for what, command in gemini_settings_commands(data):
        _add_command(commands, ctx, "Gemini CLI (project)", what, path, command, "hook",
                     project=project)
    data, path = _project_json(commands, project, ".cursor/hooks.json")
    for event, _, command in hook_commands(data.get("hooks") if data else None):
        _add_command(commands, ctx, "Cursor (project)", "hook %s" % event, path, command, "hook",
                     project=project)
    data, path = _project_json(commands, project, ".vscode/tasks.json")
    for label, command in folder_open_tasks(data):
        _add_command(commands, ctx, "VS Code task", 'task "%s" runs when the folder opens' % label,
                     path, command, "task", project=project)
    containers = [".devcontainer.json", ".devcontainer/devcontainer.json"]
    folder = _project_path(commands, project, ".devcontainer")
    if folder is not None:
        containers += [".devcontainer/%s/devcontainer.json" % n for n in _listdir(folder, 200)
                       if _is_dir(folder / n)]
    for rel in containers:
        data, path = _project_json(commands, project, rel)
        for what, command in devcontainer_commands(data):
            _add_command(commands, ctx, "Dev container", what, path, command, "task",
                         project=project)
    data, path = _project_json(commands, project, "package.json")
    for key, command in install_scripts(data):
        _add_command(commands, ctx, "package.json", "%s script (runs on npm install)" % key, path,
                     command, "install script", project=project)
    path = _project_path(commands, project, ".envrc")
    if path is not None:
        text, problem = read_text(path, MAX_SCAN_BYTES)
        if problem:
            commands.add(COULDNT, "Couldn't read .envrc: %s." % problem)
        elif text is not None:
            commands.items.append({"source": "direnv", "what": ".envrc", "file": ".envrc",
                                   "command": "", "kind": "envrc"})
            commands.found.append("direnv: .envrc (runs when you enter the folder)")
            commands.add(REVIEW, ".envrc runs when you enter the folder, if direnv is installed "
                                 "and you allow it. Make sure you know what it does.")
            flags = scan_text(".envrc", text, "preinstall", role="code")
            for number, line in logical_lines(text)[:500]:
                if len(line) <= MAX_LINE:
                    flags += [(level, ".envrc", number, reason, line)
                              for level, reason in run_file_flags(project, line)]
            _group_flags(commands, flags)
    count = len(commands.items)
    if count:
        commands.summary = "Found %s." % _plural(count, "command")


def _project_mcp(ctx, project, section):
    servers = []
    for rel, client, key in PROJECT_MCP_FILES:
        data, path = _project_json(section, project, rel)
        if data:
            before = len(servers)
            _describe_all(ctx, section, servers, client, "project", path, _servers_in(data, key))
            for server in servers[before:]:
                server["file"] = rel
    report_servers(section, servers, label_of=lambda s: "%s (%s) %s" % (
        s["client"], s["file"], s["name"]))
    return servers


def check_project(ctx):
    """--project: only this folder: the instructions it gives agents, its agent settings, what runs
    on its own when it is opened or installed, and its MCP servers. The network is used only to
    look up its MCP servers' packages on api.osv.dev."""
    project = ctx.project
    instructions = Section("instructions", "Instructions for agents",
                           "No instruction files for agents found.")
    settings = Section("settings", "Agent settings", "No agent settings found.")
    commands = Section("auto_commands", "What runs on its own",
                       "Nothing here runs on its own (no hooks, folder-open tasks, dev container "
                       "commands, install scripts or .envrc).")
    mcp = Section("mcp", "MCP servers", "No MCP servers found.")
    servers = []
    for section, work in ((instructions, lambda: _project_instructions(ctx, project, instructions)),
                          (settings, lambda: _project_settings(ctx, project, settings, commands)),
                          (commands, lambda: _project_auto_commands(ctx, project, commands)),
                          (mcp, lambda: servers.extend(_project_mcp(ctx, project, mcp)))):
        try:
            work()
        except Exception as err:  # one odd file must not stop the other checks
            section.add(COULDNT, "This part of the check failed (%s: %s)."
                        % (err.__class__.__name__, clean(redact(str(err)), 120)))
    skipped, targets, seen = [], [], set()
    for s in servers:
        pkg = (s.get("launch") or {}).get("package")
        if not pkg or pkg.get("kind") != "registry" or not pkg.get("name"):
            continue
        key = (pkg["ecosystem"], pkg["name"], pkg.get("version"))
        if key not in seen:
            seen.add(key)
            targets.append((mcp, "MCP server %s (%s)" % (s["name"], s["client"]),
                            pkg["ecosystem"], pkg["name"], pkg.get("version")))
    osv_check(ctx, targets, skipped)
    return build_report(ctx, [instructions, settings, commands, mcp], skipped, mode="project",
                        subject="project")


# ---------------------------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------------------------

def render_text(report):
    lines = [report["summary"]]
    if report.get("stop_advice") and report["mode"] != "machine":
        lines.append(report["stop_advice"])
    if report["mode"] == "machine":
        lines.append("Read-only checkup%s; nothing was run or changed." % (
            " (offline)" if report["offline"] else ""))
    elif report["mode"] == "project":
        lines.append("Read-only check of %s%s; nothing was run or changed." % (
            clean(report.get("project") or "the project", 200),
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
    "browsers": "No Chrome, Edge, Brave, Chromium, Vivaldi, Opera or Arc found.",
    "extensions": "No extensions found in Chrome, Edge, Brave, Chromium or Arc profiles.",
    "global_tools": "No global npm, pipx or uv tools found.",
    "files": "No files found.", "red_flags": "No red flags found.",
    "runs": "The instructions name no commands to run.", "addresses": "No web addresses found.",
    "hooks_mcp": "No hooks, MCP servers, startup tasks or install scripts inside.",
    "instructions": "No instruction files for agents found.",
    "settings": "No agent settings found.",
}


def _empty_text(section):
    return section.get("empty") or _EMPTY.get(section["key"], "Nothing found.")


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse exits 2, which here means STOP: use 3 instead
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        sys.exit(3)


def build_parser():
    p = _Parser(prog="check_machine.py",
                description="Read-only checkup of what AI agents, editors and browsers on this "
                            "computer run and trust. It never runs a program and changes nothing.",
                epilog="Exit codes: 0 nothing needs you, 1 something to look at, 2 STOP, "
                       "3 a check couldn't be completed.")
    p.add_argument("--project", metavar="FOLDER",
                   help="check only this project folder: the instructions it gives agents, its "
                        "agent settings, what runs on its own when it is opened or installed, and "
                        "its MCP servers")
    p.add_argument("--skill", metavar="PATH",
                   help="check a skill or plugin folder (or one SKILL.md) before installing it; "
                        "runs only that check")
    p.add_argument("--exclude", action="append", default=[], metavar="SUBPATH",
                   help="with --skill, leave out a subfolder or pattern (can be repeated)")
    p.add_argument("--offline", action="store_true",
                   help="no network: skips OSV and Chrome's latest version, and says so")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    return p


def _user_path(ctx, text):
    """A path typed by the person: ~ is expanded only when there is a home folder."""
    text = str(text)
    if text.startswith("~"):
        home = ctx.home_or_none()
        if home is not None:
            text = str(home) + text[1:]
    return Path(text)


def main(argv=None):
    _cp._prepare_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        ctx = Context(offline=args.offline)
        if args.skill:
            report = check_skill_folder(ctx, _user_path(ctx, args.skill), excludes=args.exclude)
        elif args.project:
            folder = _user_path(ctx, args.project)
            if not _is_dir(folder):
                parser.error("--project %s is not a folder" % clean(args.project, 200))
            ctx.project = Path(_real(folder) or os.path.abspath(str(folder)))
            report = check_project(ctx)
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
