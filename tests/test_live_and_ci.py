"""check-url against a stand-in site (no network) and the pull-request outputs (--markdown, --fail-on)."""

import base64
import contextlib
import io
import json
import pathlib
import socket
import tempfile
import unittest
from unittest import mock

from vibe_lube.__main__ import main
from vibe_lube.urlcheck import CheckError, check, public_base


def jwt(role: str) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"role": role, "iss": "supabase"}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{body}.c2lnbmF0dXJlc2lnbmF0dXJl"


REF = "abcdefghijklmnopqrst"
ANON = jwt("anon")


def public_dns(host, port, proto=0):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port))]


class Site:
    """A stand-in for a deployed app and its Supabase project."""

    def __init__(self, env=False, git=False, open_tables=("profiles",), service_role=False):
        self.env, self.git, self.open, self.service_role = env, git, set(open_tables), service_role
        self.calls = []

    def __call__(self, url, method="GET", headers=None, limit=0):
        self.calls.append((method, url, dict(headers or {})))
        path = url.split("://", 1)[1].partition("/")[2]
        if url.startswith("https://app.example.com"):
            if path == ".env" and self.env:
                return 200, {}, "STRIPE_SECRET_KEY=sk_live_abc\nDATABASE_URL=postgres://x\n"
            if path.startswith(".env"):
                return 200, {}, "<html><body>Not found</body></html>"  # SPA fallback: must not count
            if path == ".git/HEAD" and self.git:
                return 200, {}, "ref: refs/heads/main\n"
            if path == "":
                return 200, {}, '<html><script src="/assets/app.js"></script></html>'
            if path == "assets/app.js":
                keys = [ANON] + ([jwt("service_role")] if self.service_role else [])
                return 200, {}, f'createClient("https://{REF}.supabase.co", "{keys[0]}");' + " ".join(keys[1:])
            return 404, {}, ""
        if url == f"https://{REF}.supabase.co/rest/v1/":
            return 200, {}, json.dumps({"paths": {"/": {}, "/profiles": {}, "/orders": {}, "/rpc/do_thing": {}}})
        table = path.split("rest/v1/")[1].split("?")[0]
        assert method == "HEAD", "tables are only ever counted, never read"
        if table in self.open:
            return 206, {"Content-Range": "0-0/1532"}, ""
        return 200, {"Content-Range": "*/0"}, ""


class CheckTests(unittest.TestCase):
    def setUp(self):
        # nothing in these tests may reach a real network: not a DNS lookup, not a request
        self.net = [
            mock.patch("urllib.request.urlopen", side_effect=AssertionError("no network")),
            mock.patch("vibe_lube.urlcheck._OPENER.open", side_effect=AssertionError("no network")),
        ]
        for p in self.net:
            p.start()

    def tearDown(self):
        for p in self.net:
            p.stop()

    def test_finds_exposed_files_and_open_tables_without_reading_rows(self):
        site = Site(env=True, git=True, service_role=True)
        found = check("https://app.example.com/some/page", fetch=site, resolve=public_dns)
        rules = sorted(f["rule"] for f in found)
        self.assertEqual(rules, ["env_file", "git_exposed", "open_table", "service_role_client"])
        table = next(f for f in found if f["rule"] == "open_table")
        self.assertEqual(table["file"], "table profiles")
        self.assertIn("1532 row(s)", table["detail"])
        env = next(f for f in found if f["rule"] == "env_file")
        self.assertNotIn("sk_live", json.dumps(found))  # contents are never repeated
        self.assertEqual(env["file"], "/.env")
        heads = [c for c in site.calls if "/rest/v1/" in c[1] and not c[1].endswith("/rest/v1/")]
        self.assertTrue(all(m == "HEAD" and h.get("Prefer") == "count=exact" for m, _, h in heads))

    def test_a_clean_site_and_spa_fallbacks_find_nothing(self):
        self.assertEqual(check("https://app.example.com", fetch=Site(open_tables=()), resolve=public_dns), [])

    def test_private_targets_and_redirects_are_refused(self):
        for host_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):

            def dns(host, port, proto=0, ip=host_ip):
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]

            with self.assertRaises(CheckError):
                public_base("https://internal.example.com", resolve=dns)
        with self.assertRaises(CheckError):
            public_base("ftp://example.com")

    def test_cli_needs_ownership_confirmed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["check-url", "https://app.example.com"]), 2)
        self.assertIn("--i-own-this", out.getvalue())
        site = Site(env=True)
        with mock.patch("vibe_lube.urlcheck._fetch", site), mock.patch("socket.getaddrinfo", public_dns):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["check-url", "https://app.example.com", "--i-own-this"])
        self.assertEqual(code, 1)
        self.assertIn("/.env is publicly downloadable", out.getvalue())


class PullRequestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "README.md").write_text("# app\n", encoding="utf-8")
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_a.py").write_text("def test_a():\n    pass\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["inspect", str(self.root), *argv])
        return code, out.getvalue()

    def test_markdown_and_fail_on(self):
        (self.root / "app.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
        code, md = self.run_cli("--markdown", "--fail-on", "critical")
        self.assertEqual(code, 0)  # a high finding does not fail a critical-only gate
        self.assertIn("### vibe-lube: grade", md)
        self.assertIn("| high | shell_injection | `app.py:2` |", md)
        self.assertEqual(self.run_cli("--markdown", "--fail-on", "high")[0], 1)
        self.assertEqual(self.run_cli("--fail-on", "never")[0], 0)
        (self.root / "app.py").write_text('KEY = "sk_live_' + "a" * 24 + '"\n', encoding="utf-8")
        self.assertEqual(self.run_cli("--markdown", "--fail-on", "critical")[0], 1)

    def test_action_file_is_wired_to_the_cli(self):
        action = (pathlib.Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
        for needed in ("--markdown", "--fail-on", "gh pr comment", "GITHUB_STEP_SUMMARY", "github.action_path"):
            self.assertIn(needed, action)
        self.assertNotIn('${{ inputs.path }}"', action.split("run:", 1)[1])  # inputs reach scripts only via env


if __name__ == "__main__":
    unittest.main()
