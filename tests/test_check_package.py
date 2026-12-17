"""Tests for scripts/check_package.py. Offline: every network answer comes from tests/fixtures."""
from __future__ import annotations

import contextlib
import io
import json
import os
import random
import string
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from si_testlib import FIXTURES, FakeNet, TempDir, fake_secrets, fixture_json, load_script

cp = load_script("check_package")

OSV_QUERY = cp.OSV_QUERY_URL
OSV_BATCH = cp.OSV_BATCH_URL
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
PACKAGE_FIXTURES = FIXTURES / "package"
FOOTER = ("Don't install or run it. If it's already here, change nothing and tell the person: "
          "their steps are in references/if-you-find-something.md (they disconnect this computer "
          "first, then change keys from another device).")


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def osv_by_name(table):
    """An OSV /v1/query fake: {package name: answer}; unknown names have no records."""
    def answer(url, body):
        return table.get(body["package"]["name"], {})
    return answer


def packument(name, versions, scripts=None, deprecated=None, repository=True, latest=None):
    """A small npm packument: versions is {version: publish datetime}."""
    doc = {"name": name, "description": "test package", "dist-tags": {},
           "versions": {}, "time": {"created": iso(min(versions.values()))},
           "maintainers": [{"name": "someone"}]}
    for version, when in versions.items():
        manifest = {"name": name, "version": version}
        if scripts:
            manifest["scripts"] = scripts
        if deprecated:
            manifest["deprecated"] = deprecated
        if repository:
            manifest["repository"] = {"type": "git", "url": "git+https://github.com/x/%s.git" % name}
        doc["versions"][version] = manifest
        doc["time"][version] = iso(when)
    doc["dist-tags"]["latest"] = latest or max(versions, key=lambda v: cp.version_key(v, True))
    return doc


def pypi_doc(name, versions, ownership=None, yanked=()):
    releases = {}
    for version, when in versions.items():
        releases[version] = [{"filename": "%s-%s.tar.gz" % (name, version),
                              "upload_time_iso_8601": iso(when), "yanked": version in yanked,
                              "yanked_reason": "broken" if version in yanked else None}]
    latest = max((v for v in versions if v not in yanked), key=lambda v: cp.version_key(v))
    return {"info": {"name": name, "version": latest,
                     "project_urls": {"Source": "https://github.com/x/%s" % name}},
            "releases": releases, "ownership": ownership or {"organization": None, "roles": []}}


def codes(result, level=None):
    return [f["code"] for f in result["findings"] if level is None or f["level"] == level]


def finding(result, code):
    for f in result["findings"]:
        if f["code"] == code:
            return f
    raise AssertionError("no %s finding in %s" % (code, codes(result)))


def run_main(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cp.main(argv)
    return code, out.getvalue()


def osv_by_version(table):
    """An OSV /v1/query fake: {(name, version or None): answer or exception}. Others have none."""
    def answer(url, body):
        value = table.get((body["package"]["name"], body.get("version")), {})
        if isinstance(value, BaseException):
            raise value
        return value
    return answer


def mal_record(name, vuln_id, ecosystem="npm"):
    return {"id": vuln_id, "summary": "Malicious code in %s (%s)" % (name, ecosystem),
            "affected": [{"package": {"ecosystem": ecosystem, "name": name}, "versions": ["1.1.0"]}]}


def hole_record(name, vuln_id, severity, fixed=None):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": vuln_id, "summary": "Prototype pollution",
            "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": "npm", "name": name},
                          "ranges": [{"type": "SEMVER", "events": events}]}]}


def made_up(seed, length=16):
    """A secret-shaped value, made up at run time so that none is stored in this file."""
    rnd = random.Random(seed)
    return "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(length))


def finishes(test, target, seconds=10):
    """Run target() in a thread and fail the test, rather than hang, if it doesn't return."""
    box = {}

    def run():
        try:
            box["value"] = target()
        except BaseException as err:  # handed back to the test below
            box["error"] = err

    thread = threading.Thread(target=run)
    thread.daemon = True
    thread.start()
    thread.join(seconds)
    test.assertFalse(thread.is_alive(), "still waiting after %d seconds" % seconds)
    if "error" in box:
        raise box["error"]
    return box.get("value")


class SpecParsing(unittest.TestCase):
    def test_prefixed_specs(self):
        s = cp.parse_spec("npm:express@4.21.2")
        self.assertEqual((s.ecosystem, s.name, s.version), ("npm", "express", "4.21.2"))
        s = cp.parse_spec("pypi:requests==2.32.3")
        self.assertEqual((s.ecosystem, s.name, s.version), ("PyPI", "requests", "2.32.3"))
        s = cp.parse_spec("npm:@anthropic-ai/sdk@0.30.1")
        self.assertEqual((s.name, s.version), ("@anthropic-ai/sdk", "0.30.1"))
        s = cp.parse_spec("pypi:requests[socks]==2.32.3")
        self.assertEqual((s.name, s.version), ("requests", "2.32.3"))

    def test_no_version_means_latest(self):
        s = cp.parse_spec("anthropic-utils", default_ecosystem="pypi")
        self.assertEqual((s.ecosystem, s.name, s.version), ("PyPI", "anthropic-utils", None))
        s = cp.parse_spec("npm:express")
        self.assertIsNone(s.version)

    def test_guessing_the_registry(self):
        s = cp.parse_spec("requests==2.32.3")
        self.assertEqual(s.ecosystem, "PyPI")
        self.assertTrue(s.assumed)
        s = cp.parse_spec("express@4.21.2")
        self.assertEqual(s.ecosystem, "npm")
        self.assertTrue(s.assumed)
        with self.assertRaises(cp.SpecError):
            cp.parse_spec("express")

    def test_other_ecosystems(self):
        s = cp.parse_spec("go:golang.org/x/net@v0.33.0")
        self.assertEqual((s.ecosystem, s.name, s.version), ("Go", "golang.org/x/net", "v0.33.0"))
        s = cp.parse_spec("crates:serde@1.0.215")
        self.assertEqual((s.ecosystem, s.name, s.version), ("crates.io", "serde", "1.0.215"))
        s = cp.parse_spec("maven:org.apache.commons:commons-text:1.10.0")
        self.assertEqual((s.ecosystem, s.name, s.version),
                         ("Maven", "org.apache.commons:commons-text", "1.10.0"))
        s = cp.parse_spec("gem:rails@latest")
        self.assertIsNone(s.version)

    def test_bad_registry_prefix(self):
        with self.assertRaises(cp.SpecError):
            cp.parse_spec("cpan:Moose@2.0")


class Versions(unittest.TestCase):
    def test_ordering(self):
        self.assertLess(cp.version_key("1.0.0rc1"), cp.version_key("1.0.0"))
        self.assertLess(cp.version_key("1.0"), cp.version_key("1.0.post1"))
        self.assertEqual(cp.version_key("1.0"), cp.version_key("1.0.0"))
        self.assertLess(cp.version_key("1.0.0-beta.2", npm=True), cp.version_key("1.0.0", npm=True))

    def test_ranges(self):
        self.assertTrue(cp.npm_range_matches("4.21.2", "^4.17.0"))
        self.assertFalse(cp.npm_range_matches("5.0.0", "^4.17.0"))
        self.assertTrue(cp.npm_range_matches("1.2.9", "~1.2.3"))
        self.assertTrue(cp.pypi_specifier_matches("2.32.3", ">=2.31,<3"))
        self.assertFalse(cp.pypi_specifier_matches("2.30.0", ">=2.31"))
        self.assertTrue(cp.pypi_specifier_matches("1.4.5", "~=1.4.2"))


class Redaction(unittest.TestCase):
    def setUp(self):
        self.s = fake_secrets()

    def test_secret_flags_and_forms(self):
        a = self.s["TOKEN_A"]
        for text in ("--api-key " + a, "--api-key=" + a, "--token abc123def", "--token=abc123def",
                     "--key=v4lue", "--secret s3cr3t", "--password 'two words'"):
            out = cp.redact("server " + text)
            self.assertIn("<redacted>", out, text)
            for value in (a, "abc123def", "v4lue", "s3cr3t", "two words"):
                self.assertNotIn(value, out)

    def test_known_prefixes_and_long_runs(self):
        for key in ("TOKEN_A", "TOKEN_B", "TOKEN_C", "TOKEN_D", "TOKEN_E", "TOKEN_F", "TOKEN_G",
                    "TOKEN_H"):
            self.assertNotIn(self.s[key], cp.redact("value: " + self.s[key]), key)
        self.assertEqual(cp.redact("ya29." + "a0AfB_byC1" * 3), "<redacted>")

    def test_urls_headers_and_env(self):
        out = cp.redact("https://api.example.com/v1?key=XYZ123456abc&q=1")
        self.assertEqual(out, "https://api.example.com/v1?key=<redacted>&q=1")
        self.assertEqual(cp.redact("https://user:hunter2pass@host.example/p"),
                         "https://<redacted>@host.example/p")
        self.assertEqual(cp.redact("Authorization: Bearer " + self.s["TOKEN_G"]),
                         "Authorization: Bearer <redacted>")
        self.assertEqual(cp.redact("OPENAI_API_KEY=" + self.s["TOKEN_A"] + " node x.js"),
                         "OPENAI_API_KEY=<redacted> node x.js")
        self.assertNotIn("abc123xyz789", cp.redact("$env:API_TOKEN = 'abc123xyz789'"))

    def test_ordinary_text_is_kept(self):
        for text in ("npx -y @modelcontextprotocol/server-filesystem@2025.1.14 /Users/me/Documents",
                     "keyring==24.0", "git@github.com:org/repo.git", "uvx mcp-server-fetch",
                     "node_modules/some-package-name/dist/index.js", "pip install requests==2.32.3"):
            self.assertEqual(cp.redact(text), text)

    def test_clean_shows_invisible_characters(self):
        self.assertEqual(cp.clean("a\u202eb\nc"), "a<U+202E>b c")


class Lockfiles(unittest.TestCase):
    def parse(self, rel):
        kind, packages, skipped, notes = cp.parse_lockfile(FIXTURES / "lockfiles" / rel)
        return kind, sorted(packages), skipped, notes

    def test_package_lock_v3(self):
        kind, packages, skipped, _ = self.parse("package-lock.json")
        self.assertEqual(kind, "npm")
        self.assertEqual(packages, sorted([
            ("npm", "express", "4.21.2"), ("npm", "body-parser", "1.20.3"),
            ("npm", "@babel/core", "7.26.0"), ("npm", "debug", "2.6.9"),
            ("npm", "string-width", "4.2.3")]))
        self.assertEqual(skipped, 3)  # the workspace folder, its link, a file: dependency

    def test_package_lock_v1(self):
        _, packages, skipped, _ = self.parse("v1/package-lock.json")
        self.assertEqual(packages, sorted([
            ("npm", "lodash", "4.17.21"), ("npm", "chalk", "2.4.2"),
            ("npm", "ansi-styles", "3.2.1"), ("npm", "strip-ansi", "6.0.1")]))
        self.assertEqual(skipped, 1)

    def test_pnpm(self):
        kind, packages, _, _ = self.parse("pnpm-lock.yaml")
        self.assertEqual(kind, "pnpm")
        self.assertEqual(packages, sorted([("npm", "@babel/runtime", "7.26.0"),
                                           ("npm", "react-dom", "18.3.1"),
                                           ("npm", "react", "18.3.1")]))
        _, packages, _, _ = self.parse("v5/pnpm-lock.yaml")
        self.assertEqual(packages, sorted([("npm", "left-pad", "1.3.0"),
                                           ("npm", "@types/node", "20.11.5"),
                                           ("npm", "react-dom", "18.2.0")]))

    def test_yarn(self):
        kind, packages, skipped, _ = self.parse("yarn.lock")
        self.assertEqual(kind, "yarn")
        self.assertEqual(packages, sorted([("npm", "@babel/code-frame", "7.26.2"),
                                           ("npm", "axios", "1.7.9"),
                                           ("npm", "strip-ansi", "6.0.1")]))
        self.assertEqual(skipped, 1)  # the git dependency
        _, packages, skipped, _ = self.parse("berry/yarn.lock")
        self.assertEqual(packages, sorted([("npm", "lodash", "4.17.21"), ("npm", "zod", "3.24.1")]))
        self.assertEqual(skipped, 1)  # the workspace itself

    def test_requirements_with_include(self):
        kind, packages, skipped, notes = self.parse("requirements.txt")
        self.assertEqual(kind, "requirements")
        self.assertEqual(packages, sorted([
            ("PyPI", "pytest", "8.3.4"), ("PyPI", "black", "24.10.0"),
            ("PyPI", "requests", "2.32.3"), ("PyPI", "Django", "4.2.16"),
            ("PyPI", "keyring", "24.0")]))
        self.assertEqual(skipped, 2)  # flask>=3.0 and the git URL
        self.assertEqual(notes, [])

    def test_uv_and_poetry(self):
        kind, packages, skipped, _ = self.parse("uv.lock")
        self.assertEqual(kind, "uv")
        self.assertEqual(packages, sorted([("PyPI", "httpx", "0.28.1"), ("PyPI", "anyio", "4.7.0")]))
        self.assertEqual(skipped, 2)  # the project itself and a git source
        kind, packages, skipped, _ = self.parse("poetry.lock")
        self.assertEqual(kind, "poetry")
        self.assertEqual(packages, sorted([("PyPI", "certifi", "2024.8.30"),
                                           ("PyPI", "pydantic", "2.10.3")]))
        self.assertEqual(skipped, 1)

    def test_uv_without_tomllib(self):
        text = (FIXTURES / "lockfiles" / "uv.lock").read_text(encoding="utf-8")
        with mock.patch.object(cp, "tomllib", None):
            packages, skipped = cp.parse_uv_or_poetry_lock(text)
        self.assertEqual(sorted(packages), sorted([("PyPI", "httpx", "0.28.1"),
                                                   ("PyPI", "anyio", "4.7.0")]))
        self.assertEqual(skipped, 2)

    def test_pipfile_lock(self):
        kind, packages, skipped, _ = self.parse("Pipfile.lock")
        self.assertEqual(kind, "pipfile")
        self.assertEqual(packages, sorted([("PyPI", "urllib3", "2.2.3"), ("PyPI", "idna", "3.10"),
                                           ("PyPI", "mypy", "1.13.0")]))
        self.assertEqual(skipped, 1)


class LookAlikes(unittest.TestCase):
    def test_popular_names_are_not_flagged(self):
        for eco, name in (("PyPI", "requests"), ("npm", "react-dom"), ("PyPI", "pandas"),
                          ("npm", "react"), ("PyPI", "beautifulsoup4"), ("npm", "express"),
                          ("npm", "@anthropic-ai/sdk"), ("PyPI", "Django"), ("PyPI", "scapy"),
                          ("npm", "preact"), ("PyPI", "numpy")):
            self.assertIsNone(cp.find_lookalike(eco, name), name)

    def test_imitations(self):
        cases = {("PyPI", "reqeusts"): "requests", ("npm", "axois"): "axios",
                 ("PyPI", "python-requests"): "requests", ("PyPI", "beautifulsoup"): "beautifulsoup4",
                 ("PyPI", "requests-utils"): "requests", ("npm", "expresss"): "express",
                 ("PyPI", "numpys"): "numpy", ("npm", "lodash_"): "lodash"}
        for (eco, name), popular in cases.items():
            hit = cp.find_lookalike(eco, name)
            self.assertIsNotNone(hit, name)
            self.assertEqual(hit["popular"], popular, name)
        self.assertEqual(cp.find_lookalike("npm", "axois")["how"], "two letters swapped")

    def test_unrelated_names(self):
        for eco, name in (("PyPI", "mcp-server-fetch"), ("npm", "left-pad"), ("PyPI", "httpx"),
                          ("npm", "zod")):
            self.assertIsNone(cp.find_lookalike(eco, name), name)


class SinglePackage(unittest.TestCase):
    def check(self, spec_text, routes, now=NOW, offline=False):
        net = FakeNet(routes)
        with mock.patch.object(cp, "fetch_json", net):
            result = cp.check_package(cp.parse_spec(spec_text), offline=offline, now=now)
        return result, net

    def test_known_malicious_is_stop(self):
        result, net = self.check("pypi:anthropic-utils", {
            cp.PYPI_URL + "anthropic-utils/json": cp.NotFound("pypi.org has no record of it"),
            OSV_QUERY: osv_by_name({"anthropic-utils": fixture_json("osv_mal_anthropic_utils.json")}),
        })
        self.assertEqual(result["verdict"], cp.STOP)
        stop = finding(result, "malicious")
        self.assertIn("MAL-2026-21797", stop["message"])
        self.assertIn("Don't install or run it", stop["message"])
        self.assertIn("change nothing and tell the person", stop["message"])
        self.assertIn("references/if-you-find-something.md", stop["message"])
        self.assertNotIn("remove it", stop["message"].lower())
        # removed from PyPI, so OSV was asked about the name, not a version
        query = [b for u, b in net.calls if u == OSV_QUERY][0]
        self.assertNotIn("version", query)
        self.assertEqual(cp.overall([result])[1], 2)

    def test_known_vulnerabilities_are_review(self):
        result, _ = self.check("pypi:requests==2.32.3", {
            cp.PYPI_URL + "requests/json": fixture_json("pypi_requests.json"),
            OSV_QUERY: osv_by_name({"requests": fixture_json("osv_requests.json")}),
        })
        self.assertEqual(result["verdict"], cp.REVIEW)
        vuln = finding(result, "vulnerable")
        text = vuln["message"] + " " + " ".join(vuln.get("details") or [])
        self.assertIn("GHSA-9hjg-9r4m-mvj7", text)
        self.assertIn("GHSA-gc5v-m9x4-r6x2", text)
        self.assertIn("MEDIUM", text)
        self.assertIn("2.33.0 or later", text)
        self.assertEqual(len(result["vulnerabilities"]), 2)  # GHSA and PYSEC merged
        self.assertEqual(cp.overall([result])[1], 1)

    def test_two_hour_old_version_is_wait_with_previous_version(self):
        published = datetime(2024, 12, 5, 17, 0, tzinfo=timezone.utc)
        result, _ = self.check("npm:express", {
            cp.NPM_REGISTRY_URL + "express": fixture_json("npm_express.json"),
            OSV_QUERY: osv_by_name({}),
        }, now=published + timedelta(hours=2))
        self.assertEqual(result["verdict"], cp.WAIT)
        wait = finding(result, "fresh_version")
        self.assertIn("4.21.2", wait["message"])
        self.assertIn("express@4.21.1", wait["message"])
        self.assertIn("2 hours", wait["message"])
        self.assertIn("version_resolved", codes(result))
        verdict, code, line = cp.overall([result])
        self.assertEqual((verdict, code), (cp.WAIT, 1))
        self.assertTrue(line.startswith("WAIT:"))

    def test_settled_version_is_ok(self):
        result, _ = self.check("npm:express@4.21.2", {
            cp.NPM_REGISTRY_URL + "express": fixture_json("npm_express.json"),
            OSV_QUERY: osv_by_name({}),
        })
        self.assertEqual(result["verdict"], cp.OK)
        self.assertIn("osv_clean", codes(result))
        self.assertIn("no_install_scripts", codes(result))
        verdict, code, line = cp.overall([result])
        self.assertEqual(code, 0)
        self.assertTrue(line.startswith("OK:"))

    def test_new_package_with_few_downloads(self):
        doc = packument("seo-rank-helper", {"1.0.0": NOW - timedelta(days=10)})
        result, net = self.check("npm:seo-rank-helper@1.0.0", {
            cp.NPM_REGISTRY_URL + "seo-rank-helper": doc,
            cp.NPM_DOWNLOADS_URL + "seo-rank-helper": {"downloads": 12},
            OSV_QUERY: osv_by_name({}),
        })
        self.assertEqual(result["verdict"], cp.REVIEW)
        self.assertIn("new_package", codes(result, cp.REVIEW))
        self.assertIn(cp.NPM_DOWNLOADS_URL + "seo-rank-helper", net.urls())

    def test_old_packages_skip_download_counts(self):
        _, net = self.check("npm:express@4.21.2", {
            cp.NPM_REGISTRY_URL + "express": fixture_json("npm_express.json"),
            OSV_QUERY: osv_by_name({}),
        })
        self.assertFalse(any("downloads" in u for u in net.urls()))

    def test_install_scripts_are_review_and_cut_short(self):
        long_command = "node scripts/setup.js " + "--flag " * 60
        doc = packument("some-tool", {"2.0.0": NOW - timedelta(days=400)},
                        scripts={"postinstall": long_command, "test": "jest"})
        result, _ = self.check("npm:some-tool@2.0.0", {
            cp.NPM_REGISTRY_URL + "some-tool": doc, OSV_QUERY: osv_by_name({})})
        scripts = finding(result, "install_scripts")
        self.assertEqual(scripts["level"], cp.REVIEW)
        self.assertIn("postinstall: node scripts/setup.js", scripts["message"])
        self.assertNotIn("jest", scripts["message"])
        shown = scripts["data"]["scripts"]["postinstall"]
        self.assertLessEqual(len(shown), 200)
        self.assertTrue(shown.endswith("..."))

    def test_young_lookalike_is_stop_and_old_one_review(self):
        young = packument("axois", {"1.0.0": NOW - timedelta(days=20)})
        result, _ = self.check("npm:axois@1.0.0", {
            cp.NPM_REGISTRY_URL + "axois": young,
            cp.NPM_DOWNLOADS_URL + "axois": {"downloads": 40},
            OSV_QUERY: osv_by_name({})})
        self.assertEqual(result["verdict"], cp.STOP)
        self.assertIn('imitation of "axios"', finding(result, "lookalike_new")["message"])
        old = packument("axois", {"1.0.0": NOW - timedelta(days=900)})
        result, _ = self.check("npm:axois@1.0.0", {
            cp.NPM_REGISTRY_URL + "axois": old,
            cp.NPM_DOWNLOADS_URL + "axois": {"downloads": 40},
            OSV_QUERY: osv_by_name({})})
        self.assertEqual(finding(result, "lookalike")["level"], cp.REVIEW)
        self.assertNotIn(cp.STOP, [f["level"] for f in result["findings"]])

    def test_vendor_name_not_from_the_vendor(self):
        doc = pypi_doc("claude-seo-tools", {"0.3.0": NOW - timedelta(days=200)},
                       ownership={"organization": None, "roles": [{"role": "Owner",
                                                                   "user": "someone-else"}]})
        result, _ = self.check("pypi:claude-seo-tools==0.3.0", {
            cp.PYPI_URL + "claude-seo-tools/json": doc, OSV_QUERY: osv_by_name({})})
        vendor = finding(result, "vendor_name")
        self.assertEqual(vendor["level"], cp.REVIEW)
        self.assertIn("Anthropic", vendor["message"])

    def test_vendor_name_from_the_vendor(self):
        doc = pypi_doc("claude-agent-sdk", {"0.1.0": NOW - timedelta(days=200)},
                       ownership={"organization": "anthropic", "roles": []})
        result, _ = self.check("pypi:claude-agent-sdk==0.1.0", {
            cp.PYPI_URL + "claude-agent-sdk/json": doc, OSV_QUERY: osv_by_name({})})
        self.assertNotIn("vendor_name", codes(result))
        self.assertEqual(result["verdict"], cp.OK)

    def test_deprecated_and_yanked(self):
        doc = packument("old-lib", {"1.0.0": NOW - timedelta(days=900)},
                        deprecated="No longer maintained; use new-lib")
        result, _ = self.check("npm:old-lib@1.0.0", {
            cp.NPM_REGISTRY_URL + "old-lib": doc, OSV_QUERY: osv_by_name({})})
        self.assertIn("deprecated", codes(result, cp.REVIEW))
        result, _ = self.check("pypi:requests==2.32.0", {
            cp.PYPI_URL + "requests/json": fixture_json("pypi_requests.json"),
            OSV_QUERY: osv_by_name({})})
        self.assertIn("yanked", codes(result, cp.REVIEW))

    def test_missing_repository_is_only_a_note(self):
        doc = packument("quiet-lib", {"1.0.0": NOW - timedelta(days=900)}, repository=False)
        result, _ = self.check("npm:quiet-lib@1.0.0", {
            cp.NPM_REGISTRY_URL + "quiet-lib": doc, OSV_QUERY: osv_by_name({})})
        self.assertEqual(finding(result, "no_repository")["level"], cp.NOTE)
        self.assertEqual(result["verdict"], cp.OK)

    def test_unknown_package_is_review(self):
        result, _ = self.check("pypi:reqeusts==1.0", {
            cp.PYPI_URL + "reqeusts/json": cp.NotFound("pypi.org has no record of it"),
            OSV_QUERY: osv_by_name({})})
        missing = finding(result, "not_found")
        self.assertEqual(missing["level"], cp.REVIEW)
        self.assertIn('"requests"', missing["message"])

    def test_other_ecosystems_use_osv_only(self):
        result, net = self.check("go:golang.org/x/net@v0.33.0", {OSV_QUERY: osv_by_name({})})
        self.assertEqual(net.urls(), [OSV_QUERY])
        self.assertIn("osv_only", codes(result))
        self.assertEqual(result["verdict"], cp.OK)

    def test_osv_failure_is_couldnt_check(self):
        result, _ = self.check("npm:express@4.21.2", {
            cp.NPM_REGISTRY_URL + "express": fixture_json("npm_express.json"),
            OSV_QUERY: cp.FetchError("api.osv.dev took too long to answer")})
        self.assertEqual(result["verdict"], cp.COULDNT)
        self.assertIn("osv_failed", codes(result))
        self.assertEqual(cp.overall([result])[1], 3)

    def test_registry_failure_is_couldnt_check(self):
        result, _ = self.check("npm:express@4.21.2", {
            cp.NPM_REGISTRY_URL + "express": cp.FetchError("no connection"),
            OSV_QUERY: osv_by_name({})})
        self.assertIn("registry_failed", codes(result, cp.COULDNT))

    def test_stop_wins_over_couldnt_check(self):
        bad, _ = self.check("pypi:anthropic-utils", {
            cp.PYPI_URL + "anthropic-utils/json": cp.NotFound("gone"),
            OSV_QUERY: osv_by_name({"anthropic-utils": fixture_json("osv_mal_anthropic_utils.json")})})
        failed, _ = self.check("npm:express@4.21.2", {
            cp.NPM_REGISTRY_URL + "express": fixture_json("npm_express.json"),
            OSV_QUERY: cp.FetchError("down")})
        verdict, code, line = cp.overall([failed, bad])
        self.assertEqual((verdict, code), (cp.STOP, 2))
        self.assertTrue(line.startswith("STOP:"))

    def test_offline_says_what_was_skipped(self):
        result, net = self.check("npm:express@4.21.2", {}, offline=True)
        self.assertEqual(net.calls, [])
        offline = finding(result, "offline")
        self.assertEqual(offline["level"], cp.COULDNT)
        self.assertIn("Offline: not checked against OSV", offline["message"])
        self.assertIn("npm registry", offline["message"])
        self.assertEqual(cp.overall([result])[1], 3)


class LockfileCheck(unittest.TestCase):
    def osv(self):
        ids = {"express": ["GHSA-high-0001"], "body-parser": ["MAL-2099-0001"],
               "debug": ["GHSA-low-0001"]}

        def batch(url, body):
            return {"results": [{"vulns": [{"id": i} for i in ids.get(q["package"]["name"], [])]}
                                for q in body["queries"]]}

        def record(pkg, vid, severity=None, fixed=None, summary="issue"):
            rec = {"id": vid, "summary": summary,
                   "affected": [{"package": {"ecosystem": "npm", "name": pkg},
                                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}] +
                                             ([{"fixed": fixed}] if fixed else [])}]}]}
            if severity:
                rec["database_specific"] = {"severity": severity}
            return rec

        return {
            OSV_BATCH: batch,
            cp.OSV_VULN_URL + "GHSA-high-0001": record("express", "GHSA-high-0001", "HIGH", "4.22.0",
                                                         "Open redirect"),
            cp.OSV_VULN_URL + "MAL-2099-0001": record("body-parser", "MAL-2099-0001",
                                                        summary="Malicious code in body-parser (npm)"),
            cp.OSV_VULN_URL + "GHSA-low-0001": record("debug", "GHSA-low-0001", "LOW", "2.6.10"),
        }

    def run_check(self, show_all=False):
        net = FakeNet(self.osv())
        with mock.patch.object(cp, "fetch_json", net):
            return cp.check_lockfile(FIXTURES / "lockfiles" / "package-lock.json",
                                     show_all=show_all), net

    def test_malicious_and_vulnerable(self):
        result, net = self.run_check()
        self.assertEqual(result["verdict"], cp.STOP)
        stop = finding(result, "malicious")
        self.assertIn("body-parser 1.20.3", stop["message"])
        self.assertIn("Don't install or run it", stop["message"])
        self.assertIn("references/if-you-find-something.md", stop["message"])
        vuln = finding(result, "vulnerable")
        self.assertIn("1 high", vuln["message"])
        self.assertIn("1 low", vuln["message"])
        self.assertIn("1 more with --all", vuln["message"])
        self.assertEqual(len(vuln["details"]), 1)
        self.assertIn("Use 4.22.0 or later", vuln["details"][0])
        self.assertEqual(len([u for u in net.urls() if u == OSV_BATCH]), 1)

    def test_all_shows_everything(self):
        result, _ = self.run_check(show_all=True)
        vuln = finding(result, "vulnerable")
        self.assertEqual(len(vuln["details"]), 2)
        self.assertNotIn("--all", vuln["message"])

    def test_offline_lockfile(self):
        net = FakeNet({})
        with mock.patch.object(cp, "fetch_json", net):
            result = cp.check_lockfile(FIXTURES / "lockfiles" / "yarn.lock", offline=True)
        self.assertEqual(net.calls, [])
        self.assertEqual(result["verdict"], cp.COULDNT)

    def test_unreadable_lockfile(self):
        tmp = TempDir()
        try:
            path = tmp.write("notes.md", "not a lockfile")
            result = cp.check_lockfile(path)
        finally:
            tmp.cleanup()
        self.assertEqual(result["verdict"], cp.COULDNT)


class CommandLine(unittest.TestCase):
    def test_offline_json(self):
        with mock.patch.object(cp, "fetch_json", FakeNet({})):
            code, out = run_main(["--offline", "--json", "npm:express@4.21.2"])
        report = json.loads(out)
        self.assertEqual(code, 3)
        self.assertEqual(report["exit_code"], 3)
        self.assertTrue(report["offline"])
        self.assertTrue(report["summary"].startswith("COULDN'T CHECK"))

    def test_text_output(self):
        routes = {cp.NPM_REGISTRY_URL + "express": fixture_json("npm_express.json"),
                  OSV_QUERY: osv_by_name({})}
        with mock.patch.object(cp, "fetch_json", FakeNet(routes)):
            code, out = run_main(["npm:express@4.21.2"])
        self.assertEqual(code, 0)
        self.assertTrue(out.splitlines()[0].startswith("OK:"))
        self.assertNotIn("\u2705", out)

    def test_usage_errors_exit_3_not_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                cp.main([])
        self.assertEqual(caught.exception.code, 3)
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                cp.main(["--no-such-option"])
        self.assertEqual(caught.exception.code, 3)

    def test_unreadable_spec_is_couldnt_check(self):
        with mock.patch.object(cp, "fetch_json", FakeNet({})):
            code, out = run_main(["--offline", "express"])
        self.assertEqual(code, 3)
        self.assertIn("say which registry", out)


class Network(unittest.TestCase):
    def test_only_listed_hosts(self):
        with self.assertRaises(cp.FetchError):
            cp.fetch_json("https://example.com/x.json")
        with self.assertRaises(cp.FetchError):
            cp.fetch_json("http://api.osv.dev/v1/query", {})
        with self.assertRaises(cp.FetchError):
            cp.fetch_json("https://[broken/x")


def check_one(spec_text, routes, now=NOW):
    net = FakeNet(routes)
    with mock.patch.object(cp, "fetch_json", net):
        result = cp.check_package(cp.parse_spec(spec_text), now=now)
    return result, net


class RemovedMaliciousVersion(unittest.TestCase):
    """A pinned version the registry has removed is still looked up by that version."""

    def test_hijacked_version_the_registry_removed_is_stop(self):
        doc = packument("debug", {"4.4.1": NOW - timedelta(days=500),
                                  "4.4.3": NOW - timedelta(days=90)})  # 4.4.2 was taken down
        records = fixture_json("package/osv_debug_4.4.2.json")
        result, net = check_one("npm:debug@4.4.2", {
            cp.NPM_REGISTRY_URL + "debug": doc,
            OSV_QUERY: osv_by_version({("debug", "4.4.2"): records, ("debug", None): records})})
        self.assertEqual(result["verdict"], cp.STOP)
        stop = finding(result, "malicious")
        self.assertTrue(stop["message"].startswith("Version 4.4.2 is known to be malicious "
                                                   "(MAL-2025-46974"), stop["message"])
        self.assertTrue(stop["message"].endswith(FOOTER))
        self.assertEqual([b.get("version") for u, b in net.calls if u == OSV_QUERY], ["4.4.2"])
        self.assertEqual(finding(result, "version_missing")["level"], cp.NOTE)
        self.assertNotIn("malicious_some_versions", codes(result))
        self.assertFalse(any("pin a version" in f["message"] for f in result["findings"]))
        self.assertEqual(cp.overall([result])[1], 2)

    def test_a_version_that_never_existed_is_still_review(self):
        doc = packument("debug", {"4.4.1": NOW - timedelta(days=500)})
        result, _ = check_one("npm:debug@4.4.9", {cp.NPM_REGISTRY_URL + "debug": doc,
                                                  OSV_QUERY: osv_by_version({})})
        self.assertEqual(finding(result, "version_missing")["level"], cp.REVIEW)
        self.assertEqual(result["verdict"], cp.REVIEW)


class MalformedLockfiles(unittest.TestCase):
    """A malformed lockfile is COULDN'T CHECK (exit 3), never a traceback (exit 1)."""

    def setUp(self):
        self.tmp = TempDir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_malformed_lockfiles_are_couldnt_check(self):
        deep = "[" * 100000 + "]" * 100000
        cases = [
            ("a/package-lock.json", "[]"),
            ("b/package-lock.json", '{"lockfileVersion": 1, "dependencies": %s}' % deep),
            ("c/package-lock.json", '{"lockfileVersion": 3, "packages": {"": {}, '
                                    '"node_modules/x": {"name": 7, "version": "1.0.0"}}}'),
            ("d/uv.lock", 'version = 1\n\n[[package]]\nname = 5\nversion = "1.0.0"\n'
                          'source = { registry = "https://pypi.org/simple" }\n'),
            ("e/Pipfile.lock", '{"_meta": {}, "default": [1]}'),
            ("f/package-lock.json", '{"lockfileVersion": 1, "dependencies": {"x": 7, '
                                    '"y": {"version": ["1.0.0"]}}}'),
            ("g/composer.lock", '{"content-hash": "0", "packages": {"a": 1}}'),
            ("h/composer.lock", '{"content-hash": "0", '
                                '"packages": [{"name": 5, "version": "1.0.0"}]}'),
            ("i/Pipfile.lock", '{"_meta": {}, "default": {"x": {"version": 3}}}'),
        ]
        for rel, content in cases:
            path = self.tmp.write(rel, content)
            self.assertEqual(cp.check_lockfile(path, offline=True)["verdict"], cp.COULDNT, rel)
            code, out = run_main(["--offline", "--lockfile", str(path)])
            self.assertEqual(code, 3, rel)
            self.assertTrue(out.startswith("COULDN'T CHECK:"), out)
            self.assertNotIn("Traceback", out)

    def test_an_unexpected_error_is_one_calm_line_and_exit_3(self):
        with mock.patch.object(cp, "render_text", side_effect=RuntimeError("boom")):
            code, out = run_main(["--offline", "npm:express@4.21.2"])
        self.assertEqual(code, 3)
        self.assertEqual(out, "COULDN'T CHECK: the check stopped on an unexpected problem "
                              "(RuntimeError) and didn't finish.\n")
        with mock.patch.object(cp, "overall", side_effect=RuntimeError("boom")):
            code, out = run_main(["--offline", "--json", "npm:express@4.21.2"])
        self.assertEqual((code, json.loads(out)["exit_code"]), (3, 3))

    def test_one_broken_check_does_not_hide_a_stop(self):
        real = cp.check_package

        def flaky(spec, **kwargs):
            if spec.name == "express":
                raise TypeError("registry sent something odd")
            return real(spec, **kwargs)

        bad = fixture_json("osv_mal_anthropic_utils.json")
        routes = {cp.PYPI_URL + "anthropic-utils/json": cp.NotFound("gone"),
                  OSV_QUERY: osv_by_name({"anthropic-utils": bad})}
        with mock.patch.object(cp, "fetch_json", FakeNet(routes)), \
                mock.patch.object(cp, "check_package", flaky):
            code, out = run_main(["npm:express@4.21.2", "pypi:anthropic-utils"])
        self.assertEqual(code, 2)
        self.assertIn("Couldn't finish checking this: it stopped on an unexpected problem "
                      "(TypeError).", out)

    def test_includes_stay_inside_the_lockfile_folder(self):
        self.tmp.write("outside.txt", "evil-package==1.0\n")
        root = self.tmp.write("proj/requirements.txt", "\n".join([
            "requests==2.32.3", "-r /dev/stdin", "-r ../outside.txt",
            "-r https://example.com/more-requirements.txt", "-c constraints.txt",
            "--requirement=sub/more.txt", "-r missing.txt", ""]))
        self.tmp.write("proj/constraints.txt", "urllib3==2.2.3\n")
        self.tmp.write("proj/sub/more.txt", "idna==3.10\n-r ../deeper.txt\n")
        self.tmp.write("proj/deeper.txt", "certifi==2024.8.30\n")
        _, packages, _, notes = finishes(self, lambda: cp.parse_lockfile(root))
        self.assertEqual(sorted(n for _, n, _ in packages),
                         ["certifi", "idna", "requests", "urllib3"])
        self.assertEqual(sorted(code for code, _ in notes),
                         ["include_missing"] + ["include_not_followed"] * 3)
        text = " ".join(t for _, t in notes)
        self.assertIn("/dev/stdin: it's outside the lockfile's folder", text)
        self.assertIn("../outside.txt: it's outside the lockfile's folder", text)
        self.assertIn("it's a web address", text)
        result = cp.check_lockfile(root, offline=True)
        self.assertIn("include_not_followed", codes(result, cp.COULDNT))

    def test_includes_nest_only_so_deep(self):
        for n in range(cp.MAX_INCLUDE_DEPTH + 3):
            self.tmp.write("proj/r%d.txt" % n, "pkg%d==1.0\n-r r%d.txt\n" % (n, n + 1))
        _, packages, _, notes = cp.parse_lockfile(self.tmp.path / "proj" / "r0.txt")
        self.assertEqual(len(packages), cp.MAX_INCLUDE_DEPTH + 1)
        self.assertIn("nest more than %d deep" % cp.MAX_INCLUDE_DEPTH, notes[0][1])

    def test_a_link_out_of_the_folder_is_not_followed(self):
        self.tmp.write("outside.txt", "evil-package==1.0\n")
        root = self.tmp.write("proj/requirements.txt", "requests==2.32.3\n-r link.txt\n")
        try:
            os.symlink(str(self.tmp.path / "outside.txt"), str(self.tmp.path / "proj" / "link.txt"))
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("can't make a symbolic link here")
        _, packages, _, notes = cp.parse_lockfile(root)
        self.assertEqual([n for _, n, _ in packages], ["requests"])
        self.assertIn("it links outside the lockfile's folder", notes[0][1])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are a POSIX thing")
    def test_a_pipe_is_never_opened(self):
        root = self.tmp.write("proj/requirements.txt", "requests==2.32.3\n-r pipe.txt\n")
        pipe = self.tmp.path / "proj" / "pipe.txt"
        os.mkfifo(str(pipe))
        _, packages, _, notes = finishes(self, lambda: cp.parse_lockfile(root))
        self.assertEqual([n for _, n, _ in packages], ["requests"])
        self.assertIn("it isn't a regular file", notes[0][1])
        result = finishes(self, lambda: cp.check_lockfile(pipe, offline=True))
        self.assertEqual(result["verdict"], cp.COULDNT)
        self.assertIn("isn't a regular file", result["findings"][0]["message"])


class WaitFallback(unittest.TestCase):
    """The earlier version WAIT names goes through OSV too, in the same run."""

    def doc(self, versions):
        return packument("fresh-lib", versions)

    def three_versions(self):
        return self.doc({"1.0.0": NOW - timedelta(days=300), "1.1.0": NOW - timedelta(days=200),
                         "1.2.0": NOW - timedelta(hours=2)})

    def two_versions(self):
        return self.doc({"1.9.0": NOW - timedelta(days=120), "2.0.0": NOW - timedelta(hours=5)})

    def check(self, doc, osv):
        return check_one("npm:fresh-lib", {cp.NPM_REGISTRY_URL + "fresh-lib": doc,
                                           OSV_QUERY: osv_by_version(osv)})

    def test_a_clean_earlier_version_says_so(self):
        result, _ = self.check(self.two_versions(), {})
        wait = finding(result, "fresh_version")
        self.assertTrue(wait["message"].endswith(
            "or install the previous version, 1.9.0 (published 4 months ago): fresh-lib@1.9.0. "
            "OSV lists nothing against 1.9.0."), wait["message"])

    def test_a_malicious_earlier_version_is_never_suggested(self):
        result, net = self.check(self.three_versions(), {
            ("fresh-lib", "1.1.0"): {"vulns": [mal_record("fresh-lib", "MAL-2099-0002")]}})
        self.assertEqual(result["verdict"], cp.WAIT)
        wait = finding(result, "fresh_version")
        self.assertIn("or install 1.0.0, the newest earlier version not known to be malicious",
                      wait["message"])
        self.assertIn("fresh-lib@1.0.0", wait["message"])
        self.assertNotIn("fresh-lib@1.1.0", wait["message"])
        self.assertIn("OSV lists 1.1.0 as malicious (MAL-2099-0002).", wait["message"])
        self.assertEqual([b.get("version") for u, b in net.calls if u == OSV_QUERY],
                         ["1.2.0", "1.1.0", "1.0.0"])
        self.assertEqual(wait["data"]["previous"]["version"], "1.0.0")
        self.assertEqual(result["registry"]["previous"]["version"], "1.0.0")

    def test_no_safe_earlier_version(self):
        result, _ = self.check(self.three_versions(), {
            ("fresh-lib", "1.1.0"): {"vulns": [mal_record("fresh-lib", "MAL-2099-0002")]},
            ("fresh-lib", "1.0.0"): {"vulns": [mal_record("fresh-lib", "MAL-2099-0003")]}})
        wait = finding(result, "fresh_version")
        self.assertIn("there is no safe earlier version to fall back to.", wait["message"])
        self.assertNotIn("fresh-lib@", wait["message"])
        self.assertIsNone(wait["data"]["previous"])
        self.assertIsNone(result["registry"]["previous"])

    def test_known_holes_in_the_earlier_version_are_named(self):
        fixed_later = hole_record("fresh-lib", "GHSA-test-0001", "HIGH", fixed="2.0.0")
        result, _ = self.check(self.two_versions(), {("fresh-lib", "1.9.0"): {"vulns": [fixed_later]}})
        wait = finding(result, "fresh_version")
        self.assertIn("fresh-lib@1.9.0", wait["message"])
        self.assertIn("1.9.0 has a known vulnerability (HIGH), which 2.0.0 fixes.", wait["message"])
        self.assertIn("GHSA-test-0001", " ".join(wait["details"]))
        self.assertEqual(wait["data"]["previous"]["fixed_by_this_release"], ["GHSA-test-0001"])
        unfixed = hole_record("fresh-lib", "GHSA-test-0002", "MEDIUM")
        result, _ = self.check(self.two_versions(), {("fresh-lib", "1.9.0"): {"vulns": [unfixed]},
                                                     ("fresh-lib", "2.0.0"): {"vulns": [unfixed]}})
        self.assertIn("1.9.0 has a known vulnerability (MEDIUM), which 2.0.0 doesn't fix.",
                      finding(result, "fresh_version")["message"])

    def test_an_earlier_version_osv_could_not_check(self):
        result, _ = self.check(self.two_versions(), {
            ("fresh-lib", "1.9.0"): cp.FetchError("no answer from api.osv.dev within 20 seconds")})
        self.assertEqual(result["verdict"], cp.COULDNT)
        self.assertIn("fallback_unchecked", codes(result, cp.COULDNT))
        self.assertIn("OSV couldn't be checked for 1.9.0", finding(result, "fresh_version")["message"])


class PasswordRedaction(unittest.TestCase):
    """-p, --pass, sshpass -p, -u user:password and every -H header value are hidden."""

    def test_password_flags_and_header_values_are_hidden(self):
        templates = (
            "mysql -uroot -p{} -e 'select 1'", "mysql -u root -p {} shop",
            "sshpass -p '{}' ssh deploy@10.0.0.5", "sshpass -p{} ssh deploy@10.0.0.5",
            "node notify.js --pass {}", "tool --password={}", "tool --passwd {}",
            "curl -u admin:{} https://example.com", "curl -uadmin:{} https://example.com",
            "curl -H 'X-Token: {}' https://ntfy.example.com/alerts",
            "curl -sH \"X-Custom: {}\" https://x.example",
            "curl --header='X-Thing: {}' https://x.example",
            "curl -H X-Token:{} https://x.example", "wget --header=\"X-Key: {}\" https://x.example",
            "docker login -u me -p {} registry.example.com", "bash -c \"mysql -uroot -p{}\"",
            "sudo mysql -p{}")
        for n, template in enumerate(templates):
            value = made_up(n)
            out = cp.redact(template.format(value))
            self.assertNotIn(value, out, template)
            self.assertIn("<redacted>", out, template)
        token = made_up("x-token", 20)  # a 20-character X-Token header got through before
        self.assertEqual(cp.redact("curl -H 'X-Token: %s' https://ntfy.example.com/alerts" % token),
                         "curl -H 'X-Token: <redacted>' https://ntfy.example.com/alerts")

    def test_other_meanings_of_those_flags_are_kept(self):
        for text in ("mkdir -p dist && node build.js", "ssh -p 2222 deploy@example.com",
                     "find . -name '*.log' -print", "docker run -p 8080:80 nginx", "netstat -plnt",
                     "npx -y -p @modelcontextprotocol/sdk mcp-tool", "uvx -p 3.12 mcp-server-fetch",
                     "git add -p", "rsync -e 'ssh -p 2222' site/ host:/srv", "read -p 'Name: ' name"):
            self.assertEqual(cp.redact(text), text)


class EstablishedLookAlikes(unittest.TestCase):
    """A well-established package with a name near a popular one isn't a REVIEW."""

    def npm(self, first_days, downloads):
        doc = packument("react-dnd", {"1.0.0": NOW - timedelta(days=first_days),
                                      "16.0.1": NOW - timedelta(days=100)})
        result, _ = check_one("npm:react-dnd@16.0.1", {
            cp.NPM_REGISTRY_URL + "react-dnd": doc, OSV_QUERY: osv_by_name({}),
            cp.NPM_DOWNLOADS_URL + "react-dnd": {"downloads": downloads}})
        return result

    def test_npm_package_over_a_year_old_with_many_downloads(self):
        result = self.npm(3000, 2000000)
        self.assertNotIn("lookalike", codes(result))
        note = finding(result, "lookalike_established")
        self.assertEqual(note["level"], cp.NOTE)
        self.assertIn('close to the popular "react-dom"', note["message"])
        self.assertEqual(result["verdict"], cp.OK)
        self.assertEqual(finding(self.npm(3000, 500), "lookalike")["level"], cp.REVIEW)
        self.assertEqual(finding(self.npm(200, 2000000), "lookalike")["level"], cp.REVIEW)

    def pypi(self, release_days, latest_days_ago):
        versions = {"0.%d.0" % n: NOW - timedelta(days=latest_days_ago + 60 * n)
                    for n in range(release_days)}
        versions["0.0.1"] = NOW - timedelta(days=1000)
        latest = min(versions, key=lambda v: NOW - versions[v])
        result, _ = check_one("pypi:langchain-cohere==%s" % latest, {
            cp.PYPI_URL + "langchain-cohere/json": pypi_doc("langchain-cohere", versions),
            OSV_QUERY: osv_by_name({})})
        return result

    def test_pypi_package_with_a_long_release_history(self):
        result = self.pypi(12, 60)
        self.assertEqual(finding(result, "lookalike_established")["level"], cp.NOTE)
        self.assertIn("first released 2 years ago, with releases on 13 different days",
                      finding(result, "lookalike_established")["message"])
        self.assertEqual(finding(self.pypi(3, 60), "lookalike")["level"], cp.REVIEW)  # few releases
        self.assertEqual(finding(self.pypi(12, 400), "lookalike")["level"], cp.REVIEW)  # gone quiet


class ComposerLock(unittest.TestCase):
    """A composer.lock is read, and checked against OSV's Packagist ecosystem."""

    def test_packages_and_dev_packages(self):
        kind, packages, skipped, notes = cp.parse_lockfile(PACKAGE_FIXTURES / "composer.lock")
        self.assertEqual(kind, "composer")
        self.assertEqual(sorted(packages), [("Packagist", "monolog/monolog", "2.9.1"),
                                            ("Packagist", "phpunit/phpunit", "9.6.13"),
                                            ("Packagist", "symfony/http-kernel", "5.4.20")])
        self.assertEqual(skipped, 2)  # a dev-main branch and a local path package
        self.assertEqual(notes, [])

    def test_checked_as_packagist(self):
        net = FakeNet({OSV_BATCH: lambda url, body: {"results": [{} for _ in body["queries"]]}})
        with mock.patch.object(cp, "fetch_json", net):
            result = cp.check_lockfile(PACKAGE_FIXTURES / "composer.lock")
        queries = [q["package"]["ecosystem"] + ":" + q["package"]["name"] + "@" + q["version"]
                   for q in net.calls[0][1]["queries"]]
        self.assertIn("Packagist:symfony/http-kernel@5.4.20", queries)
        self.assertEqual(len(queries), 3)
        self.assertEqual(result["verdict"], cp.OK)


class UnsupportedFile(unittest.TestCase):
    """An unsupported file says what the script reads, what to do instead, and exits 3."""

    def test_unsupported_file_says_what_it_reads(self):
        tmp = TempDir()
        try:
            path = tmp.write("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n")
            code, out = run_main(["--lockfile", str(path)])
        finally:
            tmp.cleanup()
        self.assertEqual(code, 3)
        self.assertIn("Gemfile.lock isn't a lockfile this script can read. It reads "
                      "package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, "
                      "requirements*.txt, uv.lock, poetry.lock, Pipfile.lock and composer.lock.", out)
        self.assertIn("Check its direct dependencies by name with their prefix instead (for example "
                      "`composer:vendor/name`).", out)


class StopFooter(unittest.TestCase):
    """Every STOP for malicious code ends with the same footer, addressed to the agent."""

    def test_every_malicious_stop_ends_with_the_footer(self):
        single, _ = check_one("pypi:anthropic-utils", {
            cp.PYPI_URL + "anthropic-utils/json": cp.NotFound("gone"),
            OSV_QUERY: osv_by_name({"anthropic-utils": fixture_json("osv_mal_anthropic_utils.json")})})
        placeholder_doc = {"name": "seo-booster-x", "description": "security holding package",
                           "dist-tags": {"latest": "0.0.1-security"},
                           "versions": {"0.0.1-security": {"name": "seo-booster-x"}},
                           "time": {"0.0.1-security": iso(NOW - timedelta(days=5))}}
        placeholder, _ = check_one("npm:seo-booster-x", {
            cp.NPM_REGISTRY_URL + "seo-booster-x": placeholder_doc, OSV_QUERY: osv_by_name({})})
        lockfile, _ = LockfileCheck().run_check()
        messages = [finding(single, "malicious")["message"],
                    finding(placeholder, "npm_security_placeholder")["message"],
                    finding(lockfile, "malicious")["message"]]
        for message in messages:
            self.assertTrue(message.endswith(" " + FOOTER), message)
            self.assertNotIn("Disconnect it from the network", message)



class LongText(unittest.TestCase):
    """Only the start of a long text is redacted, so text written to slow the patterns can't stall a
    check, and a key between the slashes of an address is hidden."""

    def test_hostile_long_text_is_quick(self):
        # Each took from 12 seconds to minutes at 100,000 characters before the cut.
        for unit in ('"token', "?key", "--token", "export token", "mysql -pa ", "--db-pass-"):
            text = unit * (100000 // len(unit)) + " the-end"
            out = finishes(self, lambda: cp.redact(text), seconds=10)
            self.assertNotIn("the-end", out, unit)  # nothing past the cut is read or shown

    def test_the_cut_falls_at_a_space(self):
        key = made_up("near-the-cut", 40)
        text = "word " * 397 + key + " tail" * 20  # the key straddles the limit
        out = cp.redact(text)
        self.assertTrue(out.endswith("word..."), out[-20:])
        self.assertNotIn(key[:8], out)

    def test_a_key_between_slashes_is_hidden(self):
        key = made_up("bot-token", 35)
        out = cp.redact("curl -s https://api.telegram.org/bot123456:%s/sendMessage -d text=hi" % key)
        self.assertNotIn(key, out)
        self.assertTrue(out.startswith("curl -s https://api.telegram.org/bot123456:<redacted>"), out)
        for text in ("node_modules/@typescript-eslint/eslint-plugin/dist/index.js",
                     "https://registry.npmjs.org/eslint-plugin-react-hooks-extra/-/x.tgz"):
            self.assertEqual(cp.redact(text), text)


if __name__ == "__main__":
    unittest.main()
