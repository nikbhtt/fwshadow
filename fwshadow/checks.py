"""Findings for iptables rulesets and security groups."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .model import ADMIN_PORTS, NO_AUTH_BY_DEFAULT, Rule, admin_ports, covers

SEV = ["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    id: str
    severity: str
    where: str
    title: str
    detail: str

    def to_dict(self):
        return asdict(self)


def _exposure(r: Rule, out: list, add_id="FW02"):
    if r.action != "ACCEPT" or not r.from_anywhere:
        return
    ports = admin_ports(r)
    if r.proto == "all" or (r.ports == [(0, 65535)] and r.proto in ("tcp", "udp")):
        return  # reported as accept-all instead
    if r.proto not in ("tcp", "udp") or (not ports and r.port_set_size() <= 1000):
        return
    crit = any(p in NO_AUTH_BY_DEFAULT for p in ports)
    names = ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
    if len(r.ports) == 1 and r.ports[0][0] == r.ports[0][1] and ports:
        title = f"{names} open to the internet"
    else:
        title = f"{r.port_set_size()} {r.proto.upper()} ports open to the internet" + (
            f", including {names}" if names else "")
    sev = "critical" if crit else "high"
    out.append(Finding(add_id, sev, r.where, title,
                       r.text + ("; some of these services often run without authentication" if crit else "")))


def _accept_all(r: Rule) -> bool:
    return (r.action == "ACCEPT" and r.from_anywhere
            and (r.proto == "all" or (r.proto in ("tcp", "udp") and r.ports == [(0, 65535)]))
            and r.states is None and r.iface != "lo" and not r.unknown)


def shadowing(rules: list[Rule], ids=("FW04", "FW05")) -> list[Finding]:
    out = []
    for i, r in enumerate(rules):
        for e in rules[:i]:
            if not e.terminal or not covers(e, r):
                continue
            if r.terminal and r.action != e.action:
                sev = "high" if r.action in ("DROP", "REJECT") else "medium"
                out.append(Finding(ids[0], sev, r.where, f"{r.action} rule never applies: {e.where} {e.action}s first",
                                   f"{r.text}  <-  {e.text}"))
            else:
                out.append(Finding(ids[1], "low", r.where, f"Redundant: already covered by {e.where}",
                                   f"{r.text}  <-  {e.text}"))
            break
    return out


def check_iptables(rs) -> list[Finding]:
    out: list[Finding] = [Finding("FW00", "medium", e.split(": ")[0], "Rule not understood", e) for e in rs.errors]
    by_chain: dict[str, list[Rule]] = {}
    for r in rs.rules:
        by_chain.setdefault(r.chain, []).append(r)
    inp = by_chain.get("INPUT", [])
    catch_all = any(r.action in ("DROP", "REJECT") and r.from_anywhere and r.proto == "all" and r.iface is None
                    and r.states is None and not r.unknown for r in inp)
    if rs.policies.get("INPUT") == "ACCEPT" and not catch_all:
        out.append(Finding("FW01", "high", "INPUT", "Default allow: INPUT policy is ACCEPT with no final DROP",
                           "anything not explicitly blocked is allowed in; set the policy to DROP"))
    if rs.policies.get("FORWARD") == "ACCEPT":
        out.append(Finding("FW06", "medium", "FORWARD", "FORWARD policy is ACCEPT",
                           "if IP forwarding is on, this host routes traffic for anyone; set the policy to DROP"))
    for chain, rules in by_chain.items():
        for i, r in enumerate(rules):
            if any(e.terminal and covers(e, r) for e in rules[:i]):
                continue  # unreachable; reported by shadowing() below
            if chain in ("INPUT", "FORWARD") and _accept_all(r):
                out.append(Finding("FW03", "critical", r.where, f"Accept-all rule in {chain}", r.text))
            elif chain == "INPUT":
                _exposure(r, out)
        out += shadowing(rules)
    return sorted(out, key=_order)


def check_groups(groups) -> list[Finding]:
    out: list[Finding] = []
    for g in groups:
        if g.name == "default" and (g.rules or g.sg_refs):
            out.append(Finding("SG05", "medium", g.id, "Default security group allows traffic",
                               "keep the default group empty and use named groups (CIS AWS 5.4)"))
        for r in g.rules:
            if _accept_all(r):
                out.append(Finding("SG02", "critical", r.where, f"All traffic open to the internet in {g.name or g.id}",
                                   r.text))
            else:
                _exposure(r, out, "SG01")
        # Security group rules are a union, so order doesn't matter: compare each rule with all the others.
        for i, r in enumerate(g.rules):
            for j, e in enumerate(g.rules):
                if i != j and covers(e, r) and not (covers(r, e) and j > i):
                    out.append(Finding("SG04", "low", r.where, f"Redundant: already allowed by {e.where}",
                                       f"{r.text}  <-  {e.text}"))
                    break
    return sorted(out, key=_order)


def _order(f: Finding):
    head, _, tail = f.where.rpartition(":") if ":" in f.where else (f.where, "", "")
    return (-SEV.index(f.severity), head, int(tail) if tail.isdigit() else 0, f.id)
