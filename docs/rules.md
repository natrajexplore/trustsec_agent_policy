# Findings reference

| ID | Severity | What it detects | Why it matters | Fix |
|---|---|---|---|---|
| **TS001** | critical | ANY→ANY default permits everything | Blacklist model: every new or forgotten group pair is open | Explicit cells for required flows (stage in MONITOR), then default catch-all `DENY_IP` |
| **TS002** | high | A configured cell permits all traffic (e.g. `Permit_IP`) | The cell exists but segments nothing | Allow-list SGACL ending in `deny ip log` |
| **TS003** | medium | Cell catch-all `PERMIT_IP` | Deny-list: anything not listed is allowed | Allow-list + `DENY_IP` catch-all |
| **TS004** | medium / low | Shadowed ACE: covered by earlier ACEs (contradictory = medium, redundant = low) | The author's intent is not what is enforced | Put specific ACEs first, delete dead ones |
| **TS005** | high | `permit ip` before other ACEs | Everything after it is dead, usually including the intended denies | Remove it or move it last |
| **TS006** | medium | MONITOR cell | Logged, not enforced: the real exposure is all traffic | Review RBACL monitor counters, move to ENABLED |
| **TS007** | low | DISABLED cell still carrying SGACLs/catch-all | Stale intent, default applies silently | Delete or re-enable |
| **TS008** | low | SGACL not used by any cell | Review burden, accidental attachment | Delete or document |
| **TS009** | info | Group with no explicit cell (or no default cell found) | Entirely governed by the default policy | Define cells for the group's flows |
| **TS010** | high | ACE that cannot be parsed | Devices can reject the whole SGACL download | Fix syntax (`tsagent lint`) |
| **TS011** | info | Qualifier approximated by the engine | Transparency about modelling assumptions | Review manually |
| **TS012** | medium | Telnet, FTP, TFTP, rexec/rlogin/rsh or SNMP permitted | Cleartext credentials and legacy admin paths. Often opened by broad port ranges | SSH/SFTP/SNMPv3, narrow the ranges |
| **TS013** | high | Cell references an SGACL id that doesn't exist | Policy download failures on enforcement devices | Remove the reference or recreate the SGACL |
| **TS014** | high / medium / low | Cell has an allow-list, catch-all `NONE`, and its unmatched traffic is permitted by the default policy (high when the default permits everything or the pair ends up permitting all traffic, low when only ICMP leaks, medium otherwise; with a MONITOR default everything the cell leaves unmatched leaks, rated high) | The allow-list looks safe but everything else leaks through the default | `deny ip log` at the end, or catch-all `DENY_IP` |
| **TS015** | high | Quarantine group can reach other groups | Non-compliant or compromised endpoints aren't contained | Deny all except remediation (DNS/DHCP/posture) |
| **TS016** | low | Groups with unrestricted intra-group traffic | Lateral movement between peers (IoT, PCI, guests) | Self-cells for groups whose members shouldn't talk |
| **TS017** | high | Default policy in MONITOR mode | Nothing reaching the default is dropped | Move the default cell to ENABLED |

Intent violations appear in SARIF under rule **TSI**.
