<!-- sell-kit:start -->
# Vibe Lube

[![CI](https://github.com/eliem08/vibe-lube/actions/workflows/ci.yml/badge.svg)](https://github.com/eliem08/vibe-lube/actions/workflows/ci.yml)

> **Quick fixes for apps built with AI, before they leak your keys.**

**Who it's for:** Non-technical founders who built an app with AI coding tools.

**The problem:** AI-built apps ship with exposed secrets, unignored .env files, risky code and no tests, and the founder can't see it.

**What you get:** Inspect a repo for leaked secrets, env exposure and risky code, get a graded report with a fixed-price quote, and apply the safe fixes automatically.

## Quickstart

Customers receive a release archive with the wheel and the examples. Python 3.10+ and no other dependencies.

```bash
pip install vibe_lube-0.1.0-py3-none-any.whl
vibe-lube inspect .
vibe-lube inspect . --json
```

## Web app and API

Every command is also a JSON API endpoint and a browser form, served by the built-in web app.

```bash
vibe-lube-web --port 8000          # then open http://127.0.0.1:8000
vibe-lube-web keys create --label "first customer"   # prints an API key (stored hashed)
docker build -t vibe-lube . && docker run -p 8000:8000 -e API_KEYS=sk_... -v vibe-lube-data:/data vibe-lube
```

Every API call needs `Authorization: Bearer <key>` once any key exists; a server on a public address refuses to start without one. Calls are rate-limited per key (60/min, `--rate`) and metered: `vibe-lube-web usage` prints calls per key for billing.

Endpoints: `POST /api/inspect`, plus `GET /healthz` and `GET /api/spec` (machine-readable field list).
Files are sent as `{"name": ..., "content": ...}`, folders as `{"files": [...]}` or a base64 zip.

## Deploy and sell

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/eliem08/vibe-lube)

`render.yaml` (one click, above) and `fly.toml` (`fly launch --copy-config`) both run the Dockerfile with a persistent `/data` volume and a `/healthz` check.
To sell self-serve, set four variables and point a Stripe webhook at `https://<your-host>/billing/webhook` (events `checkout.session.completed` and `customer.subscription.deleted`):

| Variable | Example |
|---|---|
| `STRIPE_SECRET_KEY` | `sk_live_...` |
| `STRIPE_WEBHOOK_SECRET` | `whsec_...` |
| `STRIPE_PRICES` | `team=price_123,business=price_456` |
| `PUBLIC_URL` | `https://vibe-lube.example.com` |

Buyers pick a plan on `/pricing`, pay on Stripe Checkout and see their API key once on the success page. Cancelling the subscription revokes the key. A selling server always requires a key.

## Pricing

Every plan starts with a 14-day free trial. Prices in USD, billed monthly unless noted.

| Plan | Price | Includes |
|---|---|---|
| **Check-up** | Free scan | Graded report; Fixed-price quote; Safe auto-fixes |
| **Tune-up** | $149 per app | We fix every critical and high finding; Key rotation help; Re-scan |
| **Pit crew** | $99 per month | Monthly scans; Fixes included up to 2 hours; Priority support |

To start a trial or buy a plan, [request access](https://github.com/eliem08/vibe-lube/issues/new?title=Vibe%20Lube%20trial&labels=sales).

## Licence

Proprietary. Copyright (c) 2026 eliem08. All rights reserved. Use requires a paid plan or an active trial; see [LICENSE](LICENSE).
<!-- sell-kit:end -->

## What it does

- **Inspection** of a project directory (skips `node_modules`, `.git`, build output):
  - **secrets**: OpenAI / Anthropic / AWS / GitHub / Slack / Stripe keys,
    private key blocks, generic `api_key = "..."` assignments
  - **env hygiene**: `.env` present but not git-ignored; env vars referenced in code
    but no `.env.example`
  - **client-side exposure**: `NEXT_PUBLIC_` / `VITE_` vars named like secrets,
    Supabase `service_role` in client code
  - **supply chain**: `package.json` without a lockfile, `"*"` / `"latest"` versions
  - **risky code**: `eval(`, SQL built with string concatenation / f-strings,
    `CORS(*)` / `Access-Control-Allow-Origin: *`, `debug=True`
  - **maintainability**: no tests, no README, 1,000+ line files, stray `console.log`, TODOs
- **Health score** (0–100) and grade, findings grouped by severity
- **Confidence on every finding** (high, medium, low): a provider-format key is high, a random-looking generic
  token is medium, a placeholder like `your-password-here`, a low-randomness string or commented-out code is low.
  Low findings are listed under "worth a look" and never cost points or appear in the quote. Filter with
  `--min-confidence medium`.
- **Silencing false positives**, three ways:
  - inline: `# vibe-lube: ignore` on the line or the line above, or `ignore[eval]` for one rule only
  - a `.vibe-lube-ignore` file: a rule (`console_logs`), a path (`vendor/`), both (`secret_in_code:tests/fixtures/*`)
    or a finding's fingerprint from `--json`
  - a baseline: `--write-baseline .vibe-lube-baseline.json` accepts today's findings, then `--baseline` reports only
    new ones. Fingerprints use the line's text, not its number, so edits elsewhere in the file don't resurface them.
- **Service menu**: each finding maps to a fix with an estimated time/price
- **`--fix`**: safe auto-fixes only — add `.env` to `.gitignore`, generate `.env.example`
  from referenced variable names (never values)

## Quickstart

```bash
pip install -e .
vibe-lube inspect ./my-lovable-app
vibe-lube inspect ./my-lovable-app --fix
vibe-lube inspect . --json
vibe-lube inspect . --write-baseline .vibe-lube-baseline.json   # accept what is there today
vibe-lube inspect . --baseline .vibe-lube-baseline.json          # then fail CI only on new problems
```

## Check the live app

Some holes only show on the deployed site. `check-url` looks for them from the outside:

```bash
vibe-lube check-url https://myapp.example.com --i-own-this
```

- It finds `.env` files and a `.git` folder that anyone can download, recognised by their content (an app that
  answers every path with its home page is not flagged). Their contents are never printed.
- It finds the Supabase `service_role` key shipped to browsers.
- It finds Supabase tables anyone can read with the public anon key. Each table is asked only for its row
  count (`Prefer: count=exact` on a HEAD request), so no row is ever downloaded.

It runs only on sites you own or may test (`--i-own-this`). It sends GET and HEAD requests only, about 20 in
all, and refuses private, loopback and internal addresses, including on redirects, so the hosted API cannot be
aimed at a server's own network.

## On every pull request (GitHub Action)

```yaml
# .github/workflows/vibe-lube.yml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  inspect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eliem08/vibe-lube@main
        with:
          fail-on: critical          # or high, medium, low, never
          baseline: .vibe-lube-baseline.json   # optional: only new problems
```

- The action comments the grade and a table of findings on the pull request, updating its own comment on
  each push, and writes the same summary to the run's page.
- It fails the check at the chosen severity. Low-confidence findings never fail it.
- Locally, `vibe-lube inspect . --markdown --fail-on high` gives the same output.
- The action runs on GitHub on every push to this repo (`action-self-test` workflow: install, inspect,
  summary). The pull-request comment step runs only on pull requests and has not had one yet.

## Roadmap

- GitHub App: inspection on every PR + one-click "book a mechanic" (human expert)
- Runtime checks: hit the deployed URL for exposed `/.env`, open Supabase tables, missing RLS
- Fix PRs generated by an agent, reviewed by a human mechanic

## Development

Zero runtime dependencies; Python 3.10+.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m unittest discover -s tests -t .           # unit + CLI smoke tests
ruff check . && ruff format --check .               # lint + format
```

```
vibe_lube/core.py       domain logic (pure, importable, fully tested)
vibe_lube/__main__.py   CLI (`vibe-lube ...` / `python -m vibe_lube ...`)
tests/                unit tests + generated CLI smoke tests
```

CI runs lint and tests on Ubuntu and Windows across Python 3.10, 3.12 and 3.13.
Design, data model, trade-offs and production path: **[ARCHITECTURE.md](ARCHITECTURE.md)**.

Part of the [agent-economy](https://github.com/eliem08/agent-economy) portfolio (idea #33).
