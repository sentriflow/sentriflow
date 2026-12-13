# Cisco IOS ACL reference pilot

The first enforcement candidate is [CISCO-REF-001](https://www.sentriflow.com.au/rules/CISCO-REF-001/), which checks that an interface or VTY filter names an ACL defined in the same Cisco IOS or IOS XE configuration. Start with complete running configurations from devices whose platform is known. Send incomplete exports for review. Keep the other Cisco reference rules, including the route-map and prefix-list checks, advisory during this pilot.

## Reproduce the evidence

From a checkout with dependencies installed, run:

```bash
bun test packages/rules-default/test/cisco-reference-rules.test.ts
```

The [test file](../packages/rules-default/test/cisco-reference-rules.test.ts) contains the labelled synthetic configurations and expected results. The pilot fixtures check each finding's rule ID, severity and line. Case mismatch and excerpts use the existing regression tests.

| Case | Input under test | Expected result |
|---|---|---|
| Matching named interface ACL | `ip access-group EDGE-IN in` and an exact `EDGE-IN` definition | Pass |
| Missing named interface ACL | The same attachment with the definition omitted | Error on the attachment |
| Case-only mismatch | The attachment names `INBOUND` and the definition is `Inbound` | Error on the attachment with a case hint |
| Explicit removal | A standalone `no ip access-group EDGE-IN in` statement | Pass because the statement removes the attachment |
| Matching numbered VTY ACL | `access-class 10 in` and an `access-list 10` entry | Pass |
| Missing numbered VTY ACL | `access-class 10 in` with the numbered ACL omitted | Error on the attachment |
| Editor excerpt | An attachment in a selection whose surrounding configuration is unavailable | Rule skipped |

Cisco documents the named-ACL forwarding behavior in its IOS 15S guide: traffic passes when a named ACL is missing. The interface command reference also documents named and numbered syntax and the `no` form for removing an attachment. The numbered VTY cases measure reference resolution. Forwarding and session behavior require verification on the specific device and software release. [Cisco IOS 15S ACL guide](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/15-s/sec-data-acl-15-s-book/sec-access-list-ov.html) · [Cisco interface command reference](https://www.cisco.com/E-Learning/bulk/public/tac/cim/cib/using_cisco_ios_software/cmdrefs/ip_access-group.htm)

## Evidence to collect before enforcing

- Capture complete running configurations and ACL inventories from representative IOS XE models and software trains. Record the model, release, export command and expected rule result with each case.
- Check named and numbered attachment syntax on the target releases. Include IPv6 `traffic-filter` and VTY variants before relying on those cases in the pilot.
- Render proposed change commands into a candidate configuration before checking references across the whole device.
- In a lab, confirm the effective filter against the device's operational state and intended traffic. A resolved name establishes existence in the supplied configuration. ACL entries, ordering and effective traffic policy need their own checks.

## Run the pilot

Start in advisory mode with CLI 0.24.0 and Node.js 22 or later. Run this from the approved workspace with a complete IOS or IOS XE candidate saved as `candidate.cfg`. The [selected-rule gate](../packages/docs/content/cli/commands.mdx#gate-on-selected-rules) keeps other findings visible. The command ignores local configuration and suppressions and records the CLI, engine, ruleset and scan policy in the JSON report.

```bash
npx --yes --package @sentriflow/cli@0.24.0 sentriflow \
  --no-config --no-suppressions --vendor cisco-ios \
  --gate-rule CISCO-REF-001 --fail-on never --format json --provenance \
  candidate.cfg > candidate-report.json
```

- **Exit 0** in advisory mode means the scan completed. Review the report even when the command succeeds. Record both reported findings and missed ACL references on the target device versions.
- **Exit 2** means the scan was incomplete or could not run. Check the command diagnostics and inspect the report if one was produced. Correct the command or obtain a fresh complete export as appropriate. Send unresolved cases for manual review before relying on the scan.
- **Exit 1** after you review the device evidence and switch to `--fail-on error` means an error from `CISCO-REF-001` blocks the change. Other findings stay advisory.

Use a distinct report filename for each candidate and keep the reports in the approved workspace. Confirm that the export is complete on the device side. A truncated export can still contain valid configuration statements.
