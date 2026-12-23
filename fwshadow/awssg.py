"""Load `aws ec2 describe-security-groups` output into inbound rules, one per CIDR."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from .model import ALL_PORTS, Rule


@dataclass
class Group:
    id: str
    name: str
    vpc: str | None
    rules: list[Rule] = field(default_factory=list)
    sg_refs: list[str] = field(default_factory=list)


def _proto(p: str) -> str:
    return {"-1": "all", "6": "tcp", "17": "udp", "1": "icmp"}.get(str(p), str(p).lower())


def load(path: str | Path) -> list[Group]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    groups = data.get("SecurityGroups", data if isinstance(data, list) else [])
    out = []
    for g in groups:
        grp = Group(g.get("GroupId", "?"), g.get("GroupName", ""), g.get("VpcId"))
        for i, perm in enumerate(g.get("IpPermissions", [])):
            proto = _proto(perm.get("IpProtocol", "-1"))
            if proto in ("tcp", "udp") and "FromPort" in perm:
                ports = [(int(perm["FromPort"]), int(perm["ToPort"]))]
            else:
                ports = [ALL_PORTS]
            cidrs = [(r["CidrIp"], r.get("Description", "")) for r in perm.get("IpRanges", [])]
            cidrs += [(r["CidrIpv6"], r.get("Description", "")) for r in perm.get("Ipv6Ranges", [])]
            for cidr, desc in cidrs:
                port_txt = "all" if ports == [ALL_PORTS] else (
                    str(ports[0][0]) if ports[0][0] == ports[0][1] else f"{ports[0][0]}-{ports[0][1]}")
                grp.rules.append(Rule(f"{grp.id}#{i}", grp.id, "ACCEPT", [ipaddress.ip_network(cidr, strict=False)],
                                      proto=proto, ports=ports, text=f"{proto} {port_txt} from {cidr}"
                                      + (f" ({desc})" if desc else "")))
            grp.sg_refs += [p.get("GroupId", "?") for p in perm.get("UserIdGroupPairs", [])]
        out.append(grp)
    return out
