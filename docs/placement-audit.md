# EA-31 placement audit

The baseline is `fe87b3cc` and the input is the 2,346-file corpus. Count a statement once when it appears in `doc.topLevel()`, `doc.uncertainTopLevel(node)` is true and `doc.hasGlobalBoundary(node)` is false. Use the original source, vendor and detected input format. Nested statements are outside this count. A confirmation supplies evidence to rules. The parser and credential masker retain their conservative view.

| Vendor | Before | Confirmed | Remaining | Breakdown of remaining statements |
|---|---:|---:|---:|---|
| Aruba WLC | 136 | 100 | 36 | 1 OpenFlow profile whose controller is parsed separately, 17 after indented headers, 18 in flattened AAA, WLAN or VLAN configurations |
| Cisco IOS | 86 | 49 | 37 | 16 after redundancy, 7 line terminators, 8 after PKI or other crypto headers, 2 each after ACLs, class maps and tracking sections |
| Huawei VRP | 51 | 23 | 28 | 15 after indented headers, 11 after VTY blocks (8 returns, 3 WLAN commands), 2 after stack headers |
| Cisco NX-OS | 39 | 6 | 33 | 15 at or beyond NTP keys, 8 indented VRF cases, 4 after IPv6 ACLs, 3 other VRF cases, 2 MST bodies, 1 route map |
| Arista EOS | 37 | 10 | 27 | 16 after router headers, 5 after interfaces, 3 after VRF definitions, 2 after logging, 1 after a prefix list |
| Aruba AOS-CX | 23 | 5 | 18 | 11 after user password settings, 3 after SNMP settings, 1 interface VLAN, 3 following blocks with bodies |
| Aruba AOS-Switch | 14 | 3 | 11 | 6 nested commands or exits, 2 key-chain bodies, 3 SNMP settings |
| Cumulus Linux | 12 | 0 | 12 | 10 routes after a placeholder FRR version, 2 incomplete version lines after interfaces |
| FortiGate | 1 | 0 | 1 | An inner multicast terminator while the outer global configuration remains open |
| **Total** | **399** | **196** | **203** | |

## Changes since `c2af5989`

The three checks below confirmed 126 of the 329 previously unresolved placements.

- **Aruba WLC (78).** A recognised empty profile and an exact `!` separator start a sequence of named or global profiles. Each peer needs its own recognised header, source-backed body and closing separator. A missing child, unknown profile or stale source breaks the sequence.
- **Cisco IOS (30).** Each command after an empty VRF must independently match a supported global form. The additional forms cover subscriber templating, multilink naming, product identification, the spanning-tree system ID and a bounded local account declaration. A VRF subcommand or malformed setting stops the sequence.
- **Huawei VRP (18).** A complete SSL policy requires established global scope, a contiguous indented body and an exact `#` separator. A clipped policy cannot establish scope for what follows.

## How to interpret the remainder

- **Insufficient context.** A profile with optional children, flattened indentation or an omitted section can make the same line valid at more than one level. A blank line or comment alone does not establish scope. An exit can close a nested block. Keep these cases uncertain until the source establishes depth.
- **Known exclusions.** The nested FortiGate terminator cannot establish an outer boundary. A placeholder FRR version cannot validate a release. Do not add fixture-specific exceptions for either case.
- **Possible further work.** A command beyond an unverified line may still be global. Verify its syntax and enclosing context independently before confirming it. The largest remaining groups include flattened or indented Aruba configurations, IOS redundancy sections and NX-OS NTP keys. Credential-bearing NTP, user and SNMP settings need masking tests for omitted headers and clipped copies. Never infer that their followers are global solely from the keyword.

These are placement counts, not a count of defects or exposed values. The breakdown groups each statement by its preceding section or the point where evidence stopped.
