# Evaluation semantics

This page states exactly how the engine decides, so its answers can be audited.

## Traffic spaces
Each ACE is converted into a set of traffic:

| ACE | Space |
|---|---|
| `permit ip` | everything (TCP 0-65535, UDP 0-65535, ICMP, other IP protocols) |
| `permit tcp dst eq 80 443` | TCP {80, 443} |
| `deny udp dst range 1000 2000` | UDP 1000-2000 |
| `permit tcp dst gt 1023` / `lt 1024` / `neq 23` | TCP 1024-65535 / 0-1023 / all but 23 |
| `permit icmp` | ICMP |
| `permit gre`, `permit 47` | other IP |
| `permit 6`, `permit 17 dst eq 53`, `permit 1` | TCP (all), UDP {53}, ICMP: protocol numbers 6/17/1 *are* TCP/UDP/ICMP on the wire |

Named ports (`ssh`, `https`, `domain`, `ldap`, ...) are accepted. `log` is recorded and does not affect matching.
`remark`, `!` and `#` lines are ignored.

These are parse errors (TS010) and never match: protocol numbers above 255, inverted ranges (`range 10 5`) and port
specs that match no port at all (`lt 0`, `gt 65535`).

## First match
ACEs across a cell's SGACLs (in configured order) are walked top-down against the *remaining* traffic. A permit
moves its intersection into *permitted*. A deny moves it into *denied*. Whatever is left is *unmatched*. This gives
the exact permitted set over every port, not a sample.

An ACE is **shadowed** when the union of earlier ACEs already covers its whole space. It is reported as
*contradictory* when a single earlier ACE with the opposite action covers it, and as *redundant* otherwise.

## ISE egress policy order
For a source group S and destination group D:

1. If a cell S→D exists and is ENABLED or MONITOR: apply its SGACLs.
2. Unmatched traffic hits the cell's final catch-all: `PERMIT_IP` permits it, `DENY_IP` denies it, and `NONE` falls
   through to the default policy.
3. If there is no cell, or the cell is DISABLED, the default policy applies.
4. The default policy is the ANY→ANY cell, evaluated the same way. Its catch-all decides the rest. If it is `NONE`,
   or there is no default cell, the remainder is treated as denied (the implicit deny at the end of an RBACL).

## Monitor mode
A MONITOR cell (or a MONITOR default policy that decides some traffic) is evaluated for what it would enforce
(`permitted`). It is also reported as `effective_on_wire = all traffic`, because monitor mode logs instead of
dropping. Intents, blast radius and who-can-reach use the on-the-wire view.

## Conservative approximations
These choices never under-report exposure:

| Construct | Treatment |
|---|---|
| `src` port qualifier on a **permit** | Treated as permitting its whole destination space (may over-report) |
| `src` port qualifier on a **deny** | Not counted as denying anything (never hides exposure) |
| ICMP type (`echo`, `echo-reply`, ...) on a **permit** | All ICMP (may over-report) |
| ICMP type on a **deny** | Not counted as denying anything: `deny icmp echo` does not stop echo-reply |
| `match-all`, `established` | Matching all flows. On a deny, not counted as denying |
| Deny of one other-IP protocol (`deny gre`, `deny 50`) | Not counted as denying: the model keeps one bucket for all non-TCP/UDP/ICMP protocols, so `deny gre; permit ip` still permits ESP/OSPF/PIM |
| Protocol `0` | Platform-dependent: a permit is treated as `ip` (everything), a deny as narrowed |
| SGACL `ipVersion` IPV4 or IPV6 | Permits are treated as IP-agnostic; denies are not counted as denying (they miss the other address family) |

Every approximation is surfaced as a TS011 finding, so nothing is silently assumed.

## Caveats
Unparseable ACEs are excluded from evaluation (they never silently match). An excluded *permit* that a device does
accept would make the engine under-report, so every answer that depends on such a cell says so. `effective_access`,
`what_if_flow` and each intent result carry a `caveats` list naming any SGACL line on the evaluated path (the cell, plus
the default policy when traffic reaches it) that is unparseable (TS010) or approximated (TS011), and any missing SGACL
(TS013). Reports show such intents as **pass (with caveats)**: verify those on the device before relying on them.

## Intent services
Intents accept a service string or a list: `tcp/443`, `udp/53`, port ranges (`tcp/8000-8080`), whole protocols
(`tcp`, `udp`, `icmp`, `gre`), well-known names (`ssh`) and `any`/`ip` (everything). `must_allow` is exact: every port of
every listed service must be permitted on the wire. `from`/`to` accept `*`, `any` or `ANY` as "every group".

## Effective-access diff
The diff covers every group pair that exists in either snapshot. A group that exists on only one side reaches nothing
on the other, so a newly added group's access is reported as *newly permitted* and trips `--fail-on-exposure`.

## Posture score
`score = 100 × 100 / (100 + penalty) × (0.5 + 0.5 × segmented_pairs / total_pairs)`

The penalty is critical 25, high 8, medium 3, low 1, info 0. A pair is *segmented* when its on-the-wire access is
narrower than "all traffic". The score falls with findings and rises only as real segmentation increases, so it
can't be gamed by deleting unused SGACLs alone.
