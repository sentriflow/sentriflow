# EA-31 placement audit

The baseline is `fe87b3cc` and the input is the 2,346-file corpus. Count a statement once when it appears in `doc.topLevel()`, `doc.uncertainTopLevel(node)` is true and `doc.hasGlobalBoundary(node)` is false. Use the original source, vendor and detected input format. Nested statements are outside this count. A confirmation supplies evidence to rules. The parser and credential masker retain their conservative view.

| Vendor | Before | Confirmed | Remaining | Breakdown of remaining statements |
|---|---:|---:|---:|---|
| Aruba WLC | 136 | 116 | 20 | 2 nested settings, 18 flattened statements including AAA, SSID, VRRP, redundancy and an end marker |
| Cisco IOS | 86 | 79 | 7 | 7 end markers after VTY sections |
| Huawei VRP | 51 | 41 | 10 | 9 returns and one end marker |
| Cisco NX-OS | 39 | 31 | 8 | 3 nested IP SLA settings and 5 statements after conflicting operation definitions |
| Arista EOS | 37 | 29 | 8 | 8 end markers after traffic engineering |
| Aruba AOS-CX | 23 | 23 | 0 | None |
| Aruba AOS-Switch | 14 | 8 | 6 | 5 exits and an indented interface command |
| Cumulus Linux | 12 | 0 | 12 | 10 routes after a placeholder FRR version, 2 incomplete version lines after interfaces |
| FortiGate | 1 | 0 | 1 | An inner multicast terminator while the outer global configuration remains open |
| **Total** | **399** | **327** | **72** | |

## EA-31 exit criteria

EA-31 remains open until the following evidence is recorded for the candidate revision.

1. Reproduce each original one-line family with synthetic fixtures and check the affected rules. Cover EOS spanning-tree, IP virtual-router, AAA, NTP, SNMP and IP routing VRF, IOS SNMP views and IPv4 prefix lists, VRP VLAN batch and DHCP enable, and WLC NTP servers. Pair each positive case with a real block or ambiguous counterexample.
2. Verify mixed commands, flattened layouts, missing source, clipped trees, stale lines and incremental edits. A rule may use independent placement evidence only where the source establishes scope. Never use it to narrow credential masking.
3. Classify every residual group with a reproducible example and a reason to retain uncertainty or a tracked fix. Resolve every reproducible in-scope rule error. Zero uncertain statements is unnecessary. The counts below are a triage inventory and do not establish that every group has been reviewed.
4. Compare parse trees and ordered findings in both scanner and raw engine modes across all 2,346 files against the recorded parent. Explain and regression-test any intended change. Require zero unexplained differences.
5. Check all nine masking paths and both sanitiser modes, including default communities and repeated sanitisation. Require no newly exposed values in the full corpus and zero planted leaks across 20,000 documents each for seeds 19 and 4271.
6. Pass type checks, affected tests, rule fingerprints, all-vendor browser and worker budgets and the separate sanitiser budget. Record independent review, resolve blockers, push the reviewed revision and verify CI. Release and deployment require separate approval.

## Reproduce the count

Run `bun scripts/corpus/placement-audit.ts --cache <corpus-cache>` with the populated corpus cache. Check that the report includes all 2,346 files before comparing totals. The shared loader skips missing sources. The report lists only nonzero vendor counts and excludes file names, commands and operands.

## Candidate after `d4e2520d`

All 18 outstanding cases have been examined. Thirteen gained independent evidence. Two AOS-Switch key chains require complete nested credentials and matching exits. Huawei VRP gained three portal loads, three WLAN settings, and a licence and warranty pair between physical delimiters. NX-OS gained two spanning-tree defaults and one discard route after a route map.

The five remaining NX-OS declarations follow a single IP SLA header containing six competing probe definitions. The source also omits a threshold from an RTT reaction. Do not carry evidence through that operation. A separate synthetic case verifies a complete single-probe operation with dedented global declarations. The three timers themselves remain nested.

### Evidence for retaining uncertainty

The following synthetic cases account for the 72 remaining placements. Test paths are relative to `packages/core/test`.

| Cases | Reason | Regression tests |
|---:|---|---|
| 26 | IOS, EOS and VRP mode exits and one inner FortiGate end cannot establish outer scope | `placement-certainty.test.ts`, `eos-router-placement.test.ts`, `vrp-residual-audit.test.ts`, `fortigate-boundaries.test.ts` |
| 20 | Flattened WLC bodies, missing owners or nested commands | `aruba-flat-placement.test.ts` |
| 12 | Incomplete or placeholder FRR versions | `cumulus-frr-boundaries.test.ts` |
| 8 | Nested timers and the conflicting IP SLA operation described above | `nx-residual-audit.test.ts`, `nx-vrf-placement.test.ts` |
| 6 | AOS-Switch nested command and exits | `aruba-switch-audit.test.ts`, `placement-certainty.test.ts` |

The original one-line families are exercised by `placement-certainty.test.ts`, `flat-global-settings.test.ts`, the Arista NTP, SNMP and VRF tests, IOS view and prefix-list tests and WLC NTP tests. The EOS version-marker tests in `packages/rules-default/test/defects/arista.test.ts` compare six rules across six one-line families and distinguish RIP mode from global scope.

### Bundle sizing

The scanner and worker share a 300,000-byte gzip regression ceiling. Both keep every vendor available offline. The separate sanitiser ceiling stays at 81,900 bytes. Build tests report actual sizes. Brotli transfer depends on the serving host and is not assumed for these checks.

## Changes from `539e7ece` to `1ea5f715`

Eleven placements gained evidence. A complete inline IOS standard ACL using an IPv4-mapped IPv6 prefix establishes only its own placement. On EOS, three host routes to Null0, two name settings and one community list follow verified VRF definitions, logging settings or prefix lists. On AOS-CX, a separated HTTPS setting, a CLI session and two Central blocks have matching physical source evidence. An omitted indented child invalidates leaf evidence even across comments. See `clipped-copy-leaf.test.ts` and the vendor regression tests.

## Triage at `1ea5f715`

- **Keep uncertain (67).** The 15 IOS and EOS end markers, ten VRP returns or end markers, and one nested FortiGate terminator cannot certify a global peer. Twenty WLC settings lack an independent owner or belong to bodies. Six AOS-Switch settings and exits and three NX-OS operation settings are indented. Twelve Cumulus cases lack a usable version declaration. These cases should retain negative coverage.
- **Investigate further (18).** Eight NX-OS settings include five IP SLA declarations after nested VRFs, two spanning-tree commands and a route after a route map. Eight VRP cases include three portal blocks, three WLAN commands, licence and warranty settings. Two AOS-Switch key-chain bodies follow AAA settings. Validate each family independently before changing scope.

## Changes from `1a073cb7` to `539e7ece`

The count fell from 112 to 96. Seventeen statements gained evidence and one lost it.

- **Cisco IOS.** Two complete IPv6 ACLs, two inspected zone pairs and two tracked static routes gained evidence. An inline IPv6 ACL previously inherited scope from a numbered ACL. It now stays uncertain until its inline syntax can be verified separately. A missing body cannot be treated as a flat command, and an ACL body cannot certify arbitrary followers.
- **Aruba.** Three AOS-CX global settings and three AOS-Switch SNMPv3 declarations followed complete SNMP settings. Credential positions have separate masking tests for keyword-shaped values and default communities.
- **Arista EOS.** Five routes following empty interfaces have IPv4 next hops and positive 32-bit tags. A tag alone cannot establish global scope.

The worker measured 258,925 gzip bytes against its 259,000-byte ceiling. Recheck both all-vendor bundles before extending these checks. The dedicated sanitiser measured 80,777 bytes.

The regression fixtures are `ios-followup.test.ts`, `aruba-snmp-placement.test.ts` and `eos-interface-followup.test.ts`. The CLI also checks that embedded control characters in an ISAKMP command cannot bring its peer back into the SARIF fingerprint.

## Changes from `2bf34ac0` to `1a073cb7`

Rules gained evidence for 23 placements. The parser retains its existing hierarchy.

- **Cisco IOS (8).** Four independent global commands followed empty certificate chains. Two keyrings and two dynamic maps had complete indented bodies and physical separators. A credential or certificate body alone cannot establish a global boundary.
- **Aruba AOS-CX (11).** A complete account declaration with a ciphertext operand can precede selected timezone, module, redirect and profile settings. Each subsequent command must independently match.
- **Cisco NX-OS (4).** An empty IPv6 ACL can precede recognised AS-path and community filters. A malformed operand, unsupported quoted pattern or ACL entry breaks the sequence.

The shared masker treats positional IOS ISAKMP keys, keyring secrets and CX account ciphertext as credentials even when the value resembles a keyword or number. See `credential-placement-mask.test.ts` and the vendor placement tests under `packages/core/test`.

## Changes from `5c52ca17` to `2bf34ac0`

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
- **Possible further work.** A command beyond an unverified line may still be global. Verify its syntax and enclosing context independently before confirming it. Credential-bearing NTP, user and SNMP settings need masking tests for omitted headers and clipped copies. Never infer that their followers are global solely from the keyword.

These are placement counts, not a count of defects or exposed values. The breakdown groups each statement by its preceding section or the point where evidence stopped.
