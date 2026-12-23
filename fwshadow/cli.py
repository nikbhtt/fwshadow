"""fwshadow: find shadowed, redundant and over-open firewall rules (iptables-save, AWS security groups)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import awssg, iptables
from .checks import SEV, check_groups, check_iptables


def run(path: str, fmt: str):
    if fmt == "auto":
        fmt = "aws" if path.endswith(".json") else "iptables"
    if fmt == "aws":
        groups = awssg.load(path)
        return f"{len(groups)} security groups, {sum(len(g.rules) for g in groups)} inbound CIDR rules", \
            check_groups(groups)
    rs = iptables.parse(Path(path).read_text(encoding="utf-8"), Path(path).name)
    pol = ", ".join(f"{c} {p}" for c, p in rs.policies.items())
    return f"{len(rs.rules)} filter rules; policies: {pol or 'none'}", check_iptables(rs)


def to_markdown(results) -> str:
    lines = ["# Firewall rule review", ""]
    for path, summary, findings in results:
        lines += [f"## {path}", "", summary, ""]
        if not findings:
            lines += ["No findings.", ""]
            continue
        lines += ["| ID | Severity | Where | Finding | Rule |", "|---|---|---|---|---|"]
        for f in findings:
            lines.append(f"| {f.id} | {f.severity} | {f.where} | {f.title} | `{f.detail.replace('|', '/')}` |")
        lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fwshadow", description=__doc__)
    ap.add_argument("files", nargs="+", help="iptables-save output, or describe-security-groups JSON")
    ap.add_argument("--format", choices=["auto", "iptables", "aws"], default="auto")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--fail-on", choices=SEV + ["none"], default="high")
    a = ap.parse_args(argv)
    results = []
    try:
        for p in a.files:
            summary, findings = run(p, a.format)
            results.append((p, summary, findings))
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {p}: {e}", file=sys.stderr)
        return 2
    md = to_markdown(results)
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    if a.json:
        Path(a.json).write_text(json.dumps([dict(file=p, **f.to_dict()) for p, _, fs in results for f in fs],
                                           indent=2) + "\n", encoding="utf-8")
    if not a.md and not a.json:
        print(md)
    if a.fail_on == "none":
        return 0
    return 1 if any(SEV.index(f.severity) >= SEV.index(a.fail_on) for _, _, fs in results for f in fs) else 0


if __name__ == "__main__":
    raise SystemExit(main())
