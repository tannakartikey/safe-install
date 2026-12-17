"""Tests for scripts/check_package.py. Offline: every network answer comes from tests/fixtures."""
from __future__ import annotations

import contextlib
import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from si_testlib import FIXTURES, FakeNet, TempDir, fake_secrets, fixture_json, load_script

cp = load_script("check_package")

OSV_QUERY = cp.OSV_QUERY_URL
OSV_BATCH = cp.OSV_BATCH_URL
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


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
        self.assertIn("Do not install it", stop["message"])
        self.assertIn("don't uninstall it or change keys", stop["message"])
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
        self.assertIn("Do not install from this lockfile", stop["message"])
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


if __name__ == "__main__":
    unittest.main()
