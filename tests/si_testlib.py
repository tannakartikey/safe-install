"""Shared helpers for the safe-install tests: load the scripts, fake the network, build a fake home.

The tests never touch the network or the real home folder. Secret-looking values are generated
here at run time (never stored in the fixtures), and red-flag text is assembled from pieces, so
the test files themselves stay clean for the skill's own scanner.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
SCRIPTS = TESTS.parent / "skills" / "safe-install" / "scripts"

PIPE = chr(124)  # "|", kept out of the source so these files don't look like shell pipelines
SH = "s" + "h"


def load_script(name):
    path = SCRIPTS / (name + ".py")
    spec = importlib.util.spec_from_file_location("si_test_" + name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_text(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def fixture_json(name):
    return json.loads(fixture_text(name))


def fake_secrets():
    """Secret-shaped values, made up and built at run time."""
    return {
        "TOKEN_A": "sk-" + "proj-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7" + "x0",
        "TOKEN_B": "AIza" + "Sy" + "D3fG5hJ7kL9zX1cV3bN5mQ7wE9rT1yU3iO",
        "TOKEN_C": "ghp_" + "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R",
        "TOKEN_D": "xox" + "b-1234567890-0987654321-AbCdEfGhIjKlMnOpQrStUvWx",
        "TOKEN_E": "9f8e7d6c5b4a" + "39281706f5e4d3c2b1a09f8e7d6c5b4a",
        "TOKEN_F": "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN",
        "TOKEN_G": "Zx8Qw2Lm" + "9Pk4Rt7Yv3Nb6Hc1Js5Dg0Fa",
        "TOKEN_H": "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    }


def fill(text, secrets):
    for key, value in secrets.items():
        text = text.replace("{{%s}}" % key, value)
    return text


class FakeNet(object):
    """Stands in for fetch_json: answers from a table and records every call.

    routes: {url or "prefix*": answer}, where an answer is a value (returned as a copy), an
    exception (raised) or a function(url, body) -> value.
    """

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls = []

    def __call__(self, url, body=None, max_bytes=None):
        self.calls.append((url, copy.deepcopy(body)))
        for key in sorted(self.routes, key=len, reverse=True):
            if url == key or (key.endswith("*") and url.startswith(key[:-1])):
                answer = self.routes[key]
                if isinstance(answer, BaseException):
                    raise answer
                if callable(answer):
                    return answer(url, body)
                return copy.deepcopy(answer)
        raise AssertionError("unexpected network request in a test: %s" % url)

    def urls(self):
        return [u for u, _ in self.calls]


def no_network(*args, **kwargs):
    raise AssertionError("a test tried to use the network")


class TempDir(object):
    """A temporary folder, removed when the test ends."""

    def __init__(self):
        self.path = Path(tempfile.mkdtemp(prefix="safe-install-test-"))

    def write(self, rel, content, mode="w"):
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            with open(str(target), "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
        return target

    def cleanup(self):
        shutil.rmtree(str(self.path), ignore_errors=True)
