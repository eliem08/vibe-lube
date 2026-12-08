import argparse
import csv
import json
import os
import sys

from .core import SERVICE_MENU, apply_safe_fixes, inspect, load_baseline, write_baseline
from .urlcheck import CheckError, check

LABEL = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW "}


def build_parser():
    ap = argparse.ArgumentParser(prog="vibe-lube", description="Inspect and tune up AI-built apps.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("inspect")
    i.add_argument("path")
    i.add_argument("--fix", action="store_true", help="apply safe, non-destructive fixes")
    i.add_argument("--json", action="store_true")
    i.add_argument("--markdown", action="store_true", help="a summary for a pull-request comment")
    i.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "never"),
        help="exit 1 if any scored finding is this severe or worse (default: fail below grade C)",
    )
    i.add_argument("--baseline", help="report only findings not in this baseline file")
    i.add_argument("--write-baseline", metavar="FILE", help="record today's findings as accepted")
    i.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high"),
        default="low",
        help="hide findings below this confidence (low ones never cost points)",
    )
    u = sub.add_parser("check-url", help="check a deployed app for exposed files and open Supabase tables")
    u.add_argument("url")
    u.add_argument("--i-own-this", action="store_true", help="confirm you own the site or may test it")
    u.add_argument("--json", action="store_true")
    return ap


def _run(argv=None):
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.cmd == "check-url":
        return _check_url(a)
    rep = inspect(a.path, load_baseline(a.baseline) if a.baseline else None)
    floor = {"low": 0, "medium": 1, "high": 2}
    rep.findings = [f for f in rep.findings if floor[f.confidence] >= floor[a.min_confidence]]
    if a.write_baseline:
        n = write_baseline(a.write_baseline, rep)
        print(
            f"baseline: {n} finding(s) recorded in {a.write_baseline}; later scans with --baseline show only new ones"
        )
        return 0
    if a.markdown:
        print(_markdown(rep, a.path))
    elif a.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(f"vibe-lube inspection: {a.path}  ({rep.files_scanned} files)")
        print(f"Health {rep.score}/100 - grade {rep.grade}\n")
        low_header = False
        for f in rep.findings:
            if f.confidence == "low" and not low_header:
                print("\n  Worth a look (low confidence, not scored or quoted):")
                low_header = True
            loc = f"{f.file}:{f.line}" if f.line else f.file
            conf = "" if f.confidence == "high" else f"  ({f.confidence} confidence)"
            print(f"  [{LABEL[f.severity]}] {f.rule:<20} {loc}{conf}")
            print(f"         {f.detail}")
            print(f"         fix: {f.fix}")
        if rep.suppressed:
            print(f"\n  {rep.suppressed} finding(s) hidden by ignore comments, .vibe-lube-ignore or the baseline")
        if any(f.confidence != "low" for f in rep.findings):
            print("\nService menu:")
            for rule in sorted({f.rule for f in rep.findings if f.confidence != "low"}):
                name, mins, usd = SERVICE_MENU[rule]
                print(f"  {name:<44} {mins:>4} min  {'free' if not usd else f'${usd}'}")
            print(f"  {'Total':<44} {rep.quote_minutes:>4} min  ${rep.quote_usd}")
    if a.fix:
        for line in apply_safe_fixes(a.path, rep):
            print(f"fixed: {line}")
    if a.fail_on:
        if a.fail_on == "never":
            return 0
        floor = RANK[a.fail_on]
        return 1 if any(RANK[f.severity] >= floor for f in rep.findings if f.confidence != "low") else 0
    return 0 if rep.grade in "ABC" else 1


RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _markdown(rep, path: str) -> str:
    scored = [f for f in rep.findings if f.confidence != "low"]
    counts = {s: sum(f.severity == s for f in scored) for s in ("critical", "high", "medium", "low")}
    lines = [
        f"### vibe-lube: grade {rep.grade} ({rep.score}/100)",
        "",
        " · ".join(f"{n} {s}" for s, n in counts.items() if n) or "No findings.",
    ]
    if scored:
        lines += ["", "| Severity | Rule | Where | Detail |", "|---|---|---|---|"]
        for f in scored[:30]:
            where = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
            detail = f.detail.replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(f"| {f.severity} | {f.rule} | {where} | {detail} |")
        if len(scored) > 30:
            lines.append(f"\n…and {len(scored) - 30} more; run `vibe-lube inspect {path}` for all of them.")
    if rep.suppressed:
        lines.append(f"\n{rep.suppressed} finding(s) hidden by ignore comments, `.vibe-lube-ignore` or the baseline.")
    return "\n".join(lines)


def _check_url(a) -> int:
    if not a.i_own_this:
        print("refused: only check sites you own or are allowed to test; add --i-own-this to confirm")
        return 2
    try:
        found = check(a.url)
    except CheckError as e:
        print(f"refused: {e}")
        return 2
    if a.json:
        print(json.dumps(found, indent=2))
    else:
        print(f"live check of {a.url}: {len(found)} problem(s)")
        for f in found:
            print(f"  [{LABEL[f['severity']]}] {f['rule']:<20} {f['file']}")
            print(f"         {f['detail']}")
            print(f"         fix: {f['fix']}")
        if not found:
            print("  no exposed files or open Supabase tables found")
    return 1 if found else 0


def main(argv=None):
    """Run the CLI; a bad input file or argument exits 2 with a one-line error instead of a traceback.

    Set AGENT_ECONOMY_DEBUG=1 to see the full traceback.
    """
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        return _run(argv)
    except (OSError, ValueError, KeyError, csv.Error) as e:
        if os.environ.get("AGENT_ECONOMY_DEBUG"):
            raise
        msg = e.args[0] if isinstance(e, KeyError) and e.args else e
        print(f"error: {msg}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
