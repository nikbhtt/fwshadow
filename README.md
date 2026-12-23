# fwshadow

[![CI](https://github.com/nikbhtt/fwshadow/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/fwshadow/actions/workflows/ci.yml)

**Find the firewall rules that don't do what their author thought.** Rulesets grow by hotfix. Someone adds a `DROP` for a bad subnet *below* the broad `ACCEPT` that already lets it in. Someone opens SSH to the world "temporarily". A port range quietly covers Redis and Elasticsearch.

fwshadow reads `iptables-save` / `ip6tables-save` output and `aws ec2 describe-security-groups` JSON offline, and reports these problems.

## Checks

**iptables** (first match wins, per chain):

| ID | Severity | Finding |
|---|---|---|
| FW04 | high / medium | **A rule that never applies.** An earlier rule with a different action matches all of its packets first. The usual case is a `DROP` or `REJECT` below a broader `ACCEPT`. |
| FW05 | low | A redundant rule: an earlier rule with the same action already covers it. |
| FW03 | critical | Accept-all in INPUT or FORWARD from anywhere. Rules for `lo` and conntrack states are fine. |
| FW02 | critical / high | An admin or data port open to the internet (SSH, RDP, VNC, databases, Redis, Elasticsearch, MongoDB, Docker API, etcd, SMB...), or more than 1,000 ports open at once. It's critical when the range includes a service that often runs with no authentication. |
| FW01 | high | INPUT policy is `ACCEPT` with no final catch-all `DROP`. |
| FW06 | medium | FORWARD policy is `ACCEPT`. |

**AWS security groups** (rules are a union, so order doesn't matter):

| ID | Severity | Finding |
|---|---|---|
| SG02 | critical | All traffic open to `0.0.0.0/0` or `::/0`. |
| SG01 | critical / high | Admin or data ports, or very wide ranges, open to the internet. |
| SG05 | medium | The `default` group allows traffic (CIS AWS 5.4). |
| SG04 | low | A rule already allowed by a wider rule in the same group. |

Coverage is checked exactly over these fields:
- source and destination networks, including comma lists, IPv4 and IPv6;
- protocol (`all` covers `tcp`, `udp`...);
- destination ports, including `multiport` lists and ranges;
- input interface;
- conntrack state.

A rule with a match fwshadow doesn't model (`-m recent`, `-m limit`, `--sport`, negations `!`) is never used to claim that it covers a later rule. That keeps false "dead rule" alarms out. Such a rule can still *be* covered: see line 21 of the example.

## Use

```bash
pip install -e .
sudo iptables-save > host.rules && fwshadow host.rules
aws ec2 describe-security-groups --output json > sgs.json && fwshadow sgs.json
fwshadow fleet/*.rules sgs.json --md report.md --json findings.json --fail-on critical
```

Exit codes:
- `1`: a finding at or above `--fail-on` (default `high`);
- `0`: nothing at that level;
- `2`: unreadable input.

## Example

All examples are **synthetic**, using documentation IP ranges.

[examples/web01.rules](examples/web01.rules) is a web host after a few years of hotfixes. It has:
- an ACCEPT policy;
- SSH open to all, then a now-redundant office-only SSH rule;
- Redis open to the internet;
- a `DROP` for a quarantined subnet that sits under the `ACCEPT` for all of `10/8`;
- a `3000:9999` range that exposes MySQL, RDP, PostgreSQL, VNC, Redis and Elasticsearch;
- an SSH brute-force rate limit placed after the SSH `ACCEPT`, so it never runs.

[examples/security_groups.json](examples/security_groups.json) has:
- a non-empty default group;
- SSH open "temp debug";
- MongoDB open to the world;
- an all-traffic vendor group;
- two redundant rules.

[examples/report.md](examples/report.md) shows the result.

[examples/web01.good.rules](examples/web01.good.rules) is the fixed ruleset: a DROP policy and only the needed ports. It produces no findings.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The tests cover:
- parsing: source lists, multiport, conntrack, target options, unmodelled matches, negation;
- the coverage logic;
- dead DROP rules and how to fix them;
- exposure findings, and the cases that stay quiet;
- policies;
- not reporting exposure on unreachable rules;
- IPv6;
- security groups;
- the CLI.

MIT licensed. Pure standard library.
