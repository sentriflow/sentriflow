# EA-31 placement audit

The baseline is `fe87b3cc` and the input is the 2,346-file corpus. Count a statement once when it appears in `doc.topLevel()`, `doc.uncertainTopLevel(node)` is true and `doc.hasGlobalBoundary(node)` is false. Use the original source, vendor and detected input format. Nested statements are outside this count. A confirmation supplies evidence to rules. The parser and credential masker retain their conservative view.

| Vendor | Before | Confirmed | Remaining | Breakdown of remaining statements |
|---|---:|---:|---:|---|
| Aruba WLC | 136 | 116 | 20 | 2 nested settings, 18 flattened statements including AAA, SSID, VRRP, redundancy and an end marker |
| Cisco IOS | 86 | 65 | 21 | 7 line terminators, 8 after PKI or other crypto headers, 2 each after ACLs, class maps and tracking sections |
| Huawei VRP | 51 | 33 | 18 | 9 returns, 3 portal and 3 WLAN commands, an end marker, a licence and a warranty line |
| Cisco NX-OS | 39 | 24 | 15 | 8 following nested IP SLA VRFs, 4 after IPv6 ACLs, 2 MST bodies, 1 route map |
| Arista EOS | 37 | 18 | 19 | 8 end markers after traffic engineering, 5 after interfaces, 3 after VRF definitions, 2 after logging, 1 after a prefix list |
| Aruba AOS-CX | 23 | 5 | 18 | 11 after user password settings, 3 after SNMP settings, 1 interface VLAN, 3 following blocks with bodies |
| Aruba AOS-Switch | 14 | 3 | 11 | 6 nested commands or exits, 2 key-chain bodies, 3 SNMP settings |
| Cumulus Linux | 12 | 0 | 12 | 10 routes after a placeholder FRR version, 2 incomplete version lines after interfaces |
| FortiGate | 1 | 0 | 1 | An inner multicast terminator while the outer global configuration remains open |
| **Total** | **399** | **264** | **135** | |

## EA-31 exit criteria

EA-31 remains open until the following evidence is recorded for the candidate revision.

1. Reproduce each original one-line family with synthetic fixtures and check the affected rules. Cover EOS spanning-tree, IP virtual-router, AAA, NTP, SNMP and IP routing VRF, IOS SNMP views and IPv4 prefix lists, VRP VLAN batch and DHCP enable, and WLC NTP servers. Pair each positive case with a real block or ambiguous counterexample.
2. Verify mixed commands, flattened layouts, missing source, clipped trees, stale lines and incremental edits. A rule may use independent placement evidence only where the source establishes scope. Never use it to narrow credential masking.
3. Classify every residual group with a reproducible example and a reason to retain uncertainty or a tracked fix. Resolve every reproducible in-scope rule error. Zero uncertain statements is unnecessary. The counts below are a triage inventory and do not establish that every group has been reviewed.
4. Compare parse trees and ordered findings in both scanner and raw engine modes across all 2,346 files against the recorded parent. Explain and regression-test any intended change. Require zero unexplained differences.
5. Check all nine masking paths and both sanitiser modes, including default communities and repeated sanitisation. Require no newly exposed values in the full corpus and zero planted leaks across 20,000 documents each for seeds 19 and 4271.
6. Pass type checks, affected tests, rule fingerprints, all-vendor browser and worker budgets and the separate sanitiser budget. Record independent review, resolve blockers, push the reviewed revision and verify CI. Release and deployment require separate approval.

## Changes since `5c52ca17`

- **Arista EOS.** Eight STUN blocks following empty traffic-engineering sections have complete client or server bodies between physical separators. The eight following `end` markers can close different scopes. Keep them uncertain even when the STUN header is confirmed.
- **Cisco NX-OS.** Three settings after empty management VRFs match global sysmgr logging or NX-API SSL syntax. Eight superficially similar cases follow an indented `vrf` inside an IP SLA operation. Three are operation settings. Five later statements need independent evidence that the operation ended. A nested VRF cannot supply it.
- **Aruba WLC.** Keep all 20 uncertain. Two indented settings belong to profile bodies. The other 18 comprise eight AAA settings, three SSID settings, one VRRP shutdown setting, five redundancy settings without a visible owner and one end marker. Flattening removes the indentation needed to distinguish bodies from peers. A separator alone cannot recover a missing header.

Regression examples are in `eos-router-placement.test.ts`, `nx-vrf-placement.test.ts` and `aruba-flat-placement.test.ts` under `packages/core/test`.

## Changes from `1bf0a265` to `5c52ca17`

57 of 203 placements gained rule evidence. The 16 IOS cases require matching keyring or transceiver bodies after redundancy. The 15 NX-OS cases require independently recognised NTP commands after an ACL. The 16 Aruba cases use complete split profile bodies and physical delimiters. The 10 VRP cases use a shared margin and column-zero separators. The NX-OS masking regression covers keyword-shaped and numeric keys with and without a trailing storage type.

## Changes from `c2af5989` to `1bf0a265`

The three checks below confirmed 126 of the 329 previously unresolved placements.

- **Aruba WLC (78).** A recognised empty profile and an exact `!` separator start a sequence of named or global profiles. Each peer needs its own recognised header, source-backed body and closing separator. A missing child, unknown profile or stale source breaks the sequence.
- **Cisco IOS (30).** Each command after an empty VRF must independently match a supported global form. The additional forms cover subscriber templating, multilink naming, product identification, the spanning-tree system ID and a bounded local account declaration. A VRF subcommand or malformed setting stops the sequence.
- **Huawei VRP (18).** A complete SSL policy requires established global scope, a contiguous indented body and an exact `#` separator. A clipped policy cannot establish scope for what follows.

## How to interpret the remainder

- **Insufficient context.** A profile with optional children, flattened indentation or an omitted section can make the same line valid at more than one level. A blank line or comment alone does not establish scope. An exit can close a nested block. Keep these cases uncertain until the source establishes depth.
- **Known exclusions.** The nested FortiGate terminator cannot establish an outer boundary. A placeholder FRR version cannot validate a release. Do not add fixture-specific exceptions for either case.
- **Possible further work.** A command beyond an unverified line may still be global. Verify its syntax and enclosing context independently before confirming it. Review IOS crypto headers, AOS-CX password settings and NX-OS IPv6 ACLs next. Credential-bearing NTP, user and SNMP settings need masking tests for omitted headers and clipped copies. Never infer that their followers are global solely from the keyword.

These are placement counts, not a count of defects or exposed values. The breakdown groups each statement by its preceding section or the point where evidence stopped.
