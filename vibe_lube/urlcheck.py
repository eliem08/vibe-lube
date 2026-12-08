"""Check a deployed app from the outside: files that should never be public, and Supabase tables anyone can read.

Only for a site you own or are allowed to test: the command refuses to run without --i-own-this.
It is careful by construction:
- GET and HEAD only; at most ~20 requests; private, loopback and internal addresses are refused, so the
  hosted API cannot be aimed at a server's own network.
- Exposed files are recognised by their shape (KEY=value lines, "ref: refs/", "[core]") and never printed.
- Supabase tables are tested with the anon key the site itself ships to every browser, using a HEAD request
  with `Prefer: count=exact`: Supabase answers with a row count in Content-Range, so a readable table is found
  without downloading a single row.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

PROBES = [
    (
        "/.env",
        "env_file",
        lambda t: bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*\S", t)) and "<html" not in t.lower(),
    ),
    (
        "/.env.local",
        "env_file",
        lambda t: bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*\S", t)) and "<html" not in t.lower(),
    ),
    (
        "/.env.production",
        "env_file",
        lambda t: bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*\S", t)) and "<html" not in t.lower(),
    ),
    ("/.git/HEAD", "git_exposed", lambda t: t.startswith("ref: refs/")),
    ("/.git/config", "git_exposed", lambda t: "[core]" in t),
]
SUPABASE_URL = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+\.js)[\"']", re.I)
MAX_BYTES = 2_000_000


class CheckError(ValueError):
    pass


def public_base(url: str, resolve=None) -> str:
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CheckError("give the site's address, like https://myapp.example.com")
    try:
        infos = (resolve or socket.getaddrinfo)(
            parts.hostname, parts.port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP
        )
    except OSError:
        raise CheckError(f"{parts.hostname} does not resolve") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or ip.is_multicast:
            raise CheckError(f"{parts.hostname} points at a non-public address; only public sites are checked")
    return f"{parts.scheme}://{parts.netloc}"


class _PublicRedirects(urllib.request.HTTPRedirectHandler):
    """A public site must not be able to bounce the checker into a private network."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        public_base(newurl)  # raises CheckError for a private, loopback or internal target
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_PublicRedirects)


def _fetch(url: str, method: str = "GET", headers: dict | None = None, limit: int = MAX_BYTES):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "vibe-lube-check", **(headers or {})})
    try:
        with _OPENER.open(req, timeout=15) as r:
            return r.status, dict(r.headers), r.read(limit).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        with e:
            return e.code, dict(e.headers), ""
    except (urllib.error.URLError, OSError, ValueError):  # CheckError from a redirect is a ValueError too
        return 0, {}, ""


def check(url: str, fetch=None, resolve=None) -> list[dict]:
    """Findings for a live site, in the same shape as code findings (rule, severity, file, line, detail, fix)."""
    base = public_base(url, resolve)
    fetch = fetch or _fetch
    findings = []

    def add(rule, sev, where, detail, fix):
        findings.append(
            {
                "rule": rule,
                "severity": sev,
                "file": where,
                "line": 0,
                "detail": detail,
                "fix": fix,
                "confidence": "high",
            }
        )

    for path, rule, looks_right in PROBES:
        status, _, text = fetch(base + path, limit=4096)
        if status == 200 and looks_right(text):
            fix = (
                "Block the path on the server and rotate every key the file held."
                if rule == "env_file"
                else "Block /.git on the server; the whole source history can be downloaded."
            )
            add(rule, "critical", path, f"{path} is publicly downloadable (contents not shown)", fix)
    status, _, page = fetch(base + "/")
    sources = [page]
    for src in SCRIPT_SRC.findall(page)[:8]:
        full = urllib.parse.urljoin(base + "/", src)
        if urllib.parse.urlsplit(full).netloc == urllib.parse.urlsplit(base).netloc:
            sources.append(fetch(full)[2])
    blob = "\n".join(sources)
    ref = SUPABASE_URL.search(blob)
    if ref:
        anon = next((t for t in JWT.findall(blob) if _role(t) == "anon"), None)
        if any(_role(t) == "service_role" for t in JWT.findall(blob)):
            add(
                "service_role_client",
                "critical",
                "/",
                "the Supabase service_role key is shipped to browsers",
                "Rotate it now; only the anon key belongs in the browser.",
            )
        if anon:
            for table, rows in _open_tables(f"https://{ref.group(1)}.supabase.co", anon, fetch):
                add(
                    "open_table",
                    "critical",
                    f"table {table}",
                    f"anyone can read {rows} row(s) of {table} with the public anon key (no rows were downloaded)",
                    "Turn on Row Level Security for this table and add policies.",
                )
    return findings


def _role(token: str) -> str:
    import base64

    try:
        body = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("role", "")
    except (ValueError, IndexError, AttributeError):
        return ""


def _open_tables(api: str, anon: str, fetch) -> list[tuple[str, str]]:
    auth = {"apikey": anon, "Authorization": f"Bearer {anon}"}
    status, _, spec = fetch(f"{api}/rest/v1/", headers=auth)
    if status != 200:
        return []
    try:
        tables = sorted(p.strip("/") for p in json.loads(spec).get("paths", {}) if p.count("/") == 1 and p != "/")
    except ValueError:
        return []
    found = []
    for t in tables[:12]:
        status, headers, _ = fetch(
            f"{api}/rest/v1/{urllib.parse.quote(t)}?select=*",
            method="HEAD",
            headers={**auth, "Prefer": "count=exact", "Range": "0-0"},
            limit=0,
        )
        total = (headers.get("Content-Range") or headers.get("content-range") or "*/0").split("/")[-1]
        if status in (200, 206) and total not in ("0", "*"):
            found.append((t, total))
    return found
