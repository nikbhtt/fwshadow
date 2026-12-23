"""A small common rule model: match fields plus an action, evaluated top to bottom."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

ANY4 = ipaddress.ip_network("0.0.0.0/0")
ALL_PORTS = (0, 65535)

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL",
               1433: "SQL Server", 1521: "Oracle", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
               11211: "Memcached", 2375: "Docker API (no TLS)", 2379: "etcd", 5601: "Kibana", 8080: "HTTP admin/alt",
               445: "SMB", 135: "MS RPC", 161: "SNMP"}
NO_AUTH_BY_DEFAULT = {23, 2375, 6379, 9200, 11211, 27017, 2379, 445}


@dataclass
class Rule:
    where: str
    chain: str
    action: str                     # ACCEPT / DROP / REJECT / RETURN / other chain
    src: list = field(default_factory=lambda: [ANY4])
    dst: list = field(default_factory=lambda: [ANY4])
    proto: str = "all"              # all / tcp / udp / icmp / ...
    ports: list = field(default_factory=lambda: [ALL_PORTS])   # destination port ranges
    iface: str | None = None
    states: frozenset | None = None
    unknown: bool = False           # has options we don't model: never used to claim coverage
    text: str = ""

    @property
    def terminal(self) -> bool:
        return self.action in ("ACCEPT", "DROP", "REJECT")

    @property
    def from_anywhere(self) -> bool:
        return any(n.prefixlen == 0 for n in self.src)

    def port_set_size(self) -> int:
        return sum(b - a + 1 for a, b in self.ports)


def _nets_cover(a: list, b: list) -> bool:
    return all(any(nb.version == na.version and nb.subnet_of(na) for na in a) for nb in b)


def _ports_cover(a: list, b: list) -> bool:
    return all(any(x <= lo and hi <= y for x, y in a) for lo, hi in b)


def covers(a: Rule, b: Rule) -> bool:
    """Every packet rule b could match is already matched by the earlier rule a."""
    if a.unknown or a.chain != b.chain:
        return False
    if a.proto != "all" and a.proto != b.proto:
        return False
    if a.proto != "all" and not _ports_cover(a.ports, b.ports):
        return False
    if a.proto == "all" and a.ports != [ALL_PORTS]:
        return False
    if a.iface is not None and a.iface != b.iface:
        return False
    if a.states is not None and (b.states is None or not b.states <= a.states):
        return False
    return _nets_cover(a.src, b.src) and _nets_cover(a.dst, b.dst)


def admin_ports(r: Rule) -> list[int]:
    if r.proto not in ("tcp", "all", "udp"):
        return []
    return sorted(p for p in ADMIN_PORTS if any(lo <= p <= hi for lo, hi in r.ports)
                  and (r.proto != "udp" or p == 161))
