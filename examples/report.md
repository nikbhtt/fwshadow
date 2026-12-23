# Firewall rule review

## web01.rules

13 filter rules; policies: INPUT ACCEPT, FORWARD ACCEPT, OUTPUT ACCEPT

| ID | Severity | Where | Finding | Rule |
|---|---|---|---|---|
| FW02 | critical | web01.rules:14 | Redis (6379) open to the internet | `-A INPUT -p tcp --dport 6379 -j ACCEPT; some of these services often run without authentication` |
| FW02 | critical | web01.rules:20 | 7000 TCP ports open to the internet, including MySQL (3306), RDP (3389), PostgreSQL (5432), Kibana (5601), VNC (5900), Redis (6379), HTTP admin/alt (8080), Elasticsearch (9200) | `-A INPUT -p tcp --dport 3000:9999 -j ACCEPT; some of these services often run without authentication` |
| FW01 | high | INPUT | Default allow: INPUT policy is ACCEPT with no final DROP | `anything not explicitly blocked is allowed in; set the policy to DROP` |
| FW02 | high | web01.rules:12 | SSH (22) open to the internet | `-A INPUT -p tcp --dport 22 -j ACCEPT` |
| FW04 | high | web01.rules:18 | DROP rule never applies: web01.rules:15 ACCEPTs first | `-A INPUT -s 10.66.6.0/24 -p tcp --dport 5432 -j DROP  <-  -A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j ACCEPT` |
| FW02 | high | web01.rules:19 | 1001 TCP ports open to the internet, including HTTP admin/alt (8080) | `-A INPUT -p tcp --dport 8000:9000 -j ACCEPT` |
| FW04 | high | web01.rules:21 | DROP rule never applies: web01.rules:12 ACCEPTs first | `-A INPUT -p tcp --dport 22 -m recent --name ssh --update --seconds 60 --hitcount 5 -j DROP  <-  -A INPUT -p tcp --dport 22 -j ACCEPT` |
| FW06 | medium | FORWARD | FORWARD policy is ACCEPT | `if IP forwarding is on, this host routes traffic for anyone; set the policy to DROP` |
| FW05 | low | web01.rules:13 | Redundant: already covered by web01.rules:12 | `-A INPUT -s 203.0.113.0/24 -p tcp --dport 22 -j ACCEPT  <-  -A INPUT -p tcp --dport 22 -j ACCEPT` |
| FW05 | low | web01.rules:16 | Redundant: already covered by web01.rules:15 | `-A INPUT -s 10.20.0.0/16 -p tcp --dport 5432 -j ACCEPT  <-  -A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j ACCEPT` |

## security_groups.json

5 security groups, 8 inbound CIDR rules

| ID | Severity | Where | Finding | Rule |
|---|---|---|---|---|
| SG01 | critical | sg-0c3data#0 | MongoDB (27017) open to the internet | `tcp 27017 from 0.0.0.0/0; some of these services often run without authentication` |
| SG02 | critical | sg-0d4legacy#0 | All traffic open to the internet in legacy-vendor | `all all from 0.0.0.0/0 (vendor onboarding)` |
| SG01 | high | sg-0b2web#1 | SSH (22) open to the internet | `tcp 22 from 0.0.0.0/0 (temp debug)` |
| SG05 | medium | sg-0a1default | Default security group allows traffic | `keep the default group empty and use named groups (CIS AWS 5.4)` |
| SG04 | low | sg-0b2web#2 | Redundant: already allowed by sg-0b2web#1 | `tcp 22 from 198.51.100.10/32 (office)  <-  tcp 22 from 0.0.0.0/0 (temp debug)` |
| SG04 | low | sg-0c3data#2 | Redundant: already allowed by sg-0c3data#1 | `tcp 5432 from 10.0.1.0/24  <-  tcp all from 10.0.0.0/16` |
