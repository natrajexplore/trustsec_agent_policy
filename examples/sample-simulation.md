# Simulated change

**Posture score:** 27 → 31 (+4)

## Effective access changes

| Source → Destination | Newly permitted | Newly denied |
|---|---|---|
| Guests → PCI_Servers | nothing | all traffic |
| IoT_Devices → Production_Servers | nothing | tcp/0-442,444-65535 udp/0-122,124-65535 icmp other-ip |
| Point_of_Sale_Systems → PCI_Servers | nothing | tcp/0-442,444-65535 udp/any icmp other-ip |

## Matrix cells

- ➕ `Guests -> PCI_Servers`
- ✏️ `IoT_Devices -> Production_Servers`: default_rule: NONE → DENY_IP

## SGACLs

- ✏️ `POS_Payments`
```diff
@@ -2,2 +2 @@
-permit ip
-deny tcp dst eq 22
+deny ip log
```

## Resolved findings

- ✅ TS002 `cell:Point_of_Sale_Systems -> PCI_Servers`
- ✅ TS005 `sgacl:POS_Payments#L2`
- ✅ TS014 `cell:IoT_Devices -> Production_Servers`

