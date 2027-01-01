# SentriFlow for VS Code

SentriFlow is a linter for network device configurations. It reads the configuration of a router, switch or firewall and flags security and operational issues as you edit: Telnet left enabled on VTY lines, default SNMP communities, plain-text secrets, trunks without an allowed VLAN list, references to ACLs that do not exist, and more.

It does not check command syntax and does not connect to devices. Everything runs locally in VS Code.

- Website and rule catalogue: [sentriflow.com.au](https://www.sentriflow.com.au)
- Documentation: [docs.sentriflow.com.au](https://docs.sentriflow.com.au)
- Try it in the browser: [playground](https://www.sentriflow.com.au/play/)

## Watch SentriFlow in VS Code

[![SentriFlow flags Telnet in VS Code. Switching to SSH only clears the error.](https://www.sentriflow.com.au/vscode-demos/fix-telnet-preview.gif)](https://docs.sentriflow.com.au/vscode-demos/fix-telnet.mp4)

Follow the on-screen steps in these silent walkthroughs of sample network configurations.

- [Fix a Telnet finding (14 seconds)](https://docs.sentriflow.com.au/vscode-demos/fix-telnet.mp4). Jump from **Problems** to the affected line and allow only SSH.
- [Turn a folder scan into a report (23 seconds)](https://docs.sentriflow.com.au/vscode-demos/folder-report.mp4). Scan three files in **Explorer** and export an executive HTML report.
- [Sanitise a configuration (18 seconds)](https://docs.sentriflow.com.au/vscode-demos/sanitise-copy.mp4). Create a separate copy and review the replacements before sharing.
- [Preview a fleet policy (30 seconds)](#preview-a-fleet-policy). Find the two campus switches still using the old NTP server.
- [Compare 404 sample configurations (23 seconds)](#compare-404-sample-configurations). Check how grouping by site and role affects a policy preview.

## Getting started

1. Install the extension: search for "SentriFlow" in the Extensions view (`Ctrl+Shift+X`), or run `code --install-extension sentriflow.sentriflow-vscode`. It is also published on [Open VSX](https://open-vsx.org/extension/sentriflow/sentriflow-vscode) for VSCodium and other compatible editors. The **Get Started with SentriFlow** walkthrough opens the first time the extension starts.
2. In the walkthrough, choose **Open Sample Configuration** to open a temporary Cisco IOS practice file. In **Problems**, find **NET-MGMT-001** and change `transport input telnet ssh` to `transport input ssh`. Confirm the finding clears on the next scan. The exercise uses the built-in rules and writes its copy outside the workspace.
3. Open a configuration file, for example `router1.cfg` or a saved `running-config`. To check text you copied from a device, paste it into a new file and save it as `.cfg` or `.conf`: SentriFlow scans files on disk, not unsaved tabs.
4. SentriFlow detects the vendor and scans the file as you open, edit and save it. Findings appear as underlines in the editor and in the Problems panel (`Ctrl+Shift+M`); the status bar shows the error and warning counts and the detected vendor. Those scans stay quiet. When you start a scan yourself (right-click in the editor and choose **SentriFlow: Scan Configuration**, use the Command Palette, click the status bar item, or **SentriFlow: Scan Files or Folders** in the Explorer), a notification says how many findings there are, for example "SentriFlow: 9 findings in edge.cfg", and the Problems panel opens when there are any. Turn that off with `sentriflow.revealResultsOnScan`; the notification and its **Show** button stay.
5. Hover a finding to read the remediation, or open Quick Fix (`Ctrl+.`) and choose **Review remediation** to open the built-in rule’s page. You can also suppress an accepted finding with a reason. To suppress findings for a whole file, folder or workspace, right-click it in the Explorer and choose **SentriFlow → Suppress Findings…**.
6. Turn rules on and off in the **Rules** view of the SentriFlow side bar.

If the status bar shows **Not analyzed**, check Problems or run **SentriFlow: Scan Configuration** for details. For a Cumulus NVUE YAML export, use `nv config show -o commands` and scan that output.

If SentriFlow cannot resolve all Junos configuration groups, the status bar shows **Partial**. The Problems panel identifies the affected lines, even when no rule produced a finding. For a complete view of inherited settings, export `show configuration | display inheritance` from the device and scan the output.

Run **SentriFlow: Get Started** from the Command Palette, or choose **Get Started** in the `...` menu of the Rules view, for a short walkthrough of these steps. Each step checks itself off when you do what it describes, for example when you start a scan or suppress a finding. VS Code notices each of these actions once per window, so a check mark you clear comes back only after the window is reloaded.

A diagnostic reads like this, with the rule id linked to its page in the rule catalogue:

```
[NET-MGMT-001] (Session-Management) VTY allows Telnet. Configure "transport input ssh" only.
```

## Edit a consistency policy

From the report, choose **Edit policy… → Review changes…** to preview coverage before applying. After applying a hierarchy, **Fleet coverage** separates matches, mismatches, unassessed devices and devices with no requirements. A policy that only checks DNS on one of 404 devices leaves 403 unchecked. Use **Device details** for evidence, **Peer comparison** for observed agreement or **Undo apply** to restore the previous in-memory review before refreshing.

In **Fleet coverage → Current policy**, check the applied values, scope and coverage for a setting. Select a count to list the devices behind it. Choose **Whole policy** to see results across settings. If the last capture for a Site is missing, the requirement stays visible with its values and zero eligible devices. Choose **Edit requirement…** to change the rule or **Compare peers** to see it alongside the observed majority. **Use in policy…** on a variant lets you choose a scope, check how many devices it covers and review the draft before applying. If a mismatch count stays the same, use **Requirement changed** in the editor to inspect the devices whose expected values changed.

The policy editor is available from VS Code extension 0.24.0. Use 0.25.0 for repository layouts and the report’s **Edit policy…** command. CLI 0.31.0 introduced version 3 policies. For files containing `precedence` or `enforced`, use CLI and core 0.33.0 or later and SentriFlow for VS Code 0.26.0 or later. Older readers reject them. Existing policies keep their original order.

In a trusted local workspace, right-click a supported configuration and choose **SentriFlow → Edit Consistency Policy…**, or use the Command Palette, the setting’s pencil in the **Consistency** tree or **Edit policy…** beside Import and Export on the report toolbar. If no review is open, select saved captures or open a JSON policy and select its captures. Expand **Policy overview** to see requirements, their source and group coverage, or choose a setting directly.

Edit all 17 consistency settings across the six platforms. The picker shows only those supported on the selected platform. Reuse an observed set or specify your own requirements for NTP, DNS, syslog, AAA servers and methods, inbound VTY ACLs, banners and display, SSH, management timeouts and SNMP security. Authentication method order matters. SNMP choices describe security levels without community strings, usernames or keys. Banner checks use fingerprints by default.

Expand **Policy checks** to investigate errors and warnings across the draft. Resolve conflicts before applying or saving. A warning can indicate an unnecessary override, missing captures or incomplete VTY coverage. Review the affected scope before accepting it.

Compare the selected setting and the whole policy side by side. Select a count to see the devices and open their evidence. Whole-policy results identify the setting that determines each outcome. Choose **Selected setting** to inspect the active check in isolation. Version 1 edits a single platform. Apply peer grouping or import version 2 to edit defaults and group overrides. Use **Review changes…** to see the policy diff. **Save & apply…** writes a local JSON policy and uses it for this review. **Apply to review only** leaves the file unchanged. Use **Save policy…** in the editor or report to save that review later. **Save a copy…** exports the draft and leaves the review unchanged. To use the saved policy on future scans, choose **Remember for this selection…** and confirm the capture selection. [Policy editor workflow and supported settings](https://docs.sentriflow.com.au/vscode/consistency/#edit-a-consistency-policy)

By default, version 3 policies inherit through **Global → Vendor → Site → Role → Device**. Choose **New hierarchy…** to assign sites and roles from a repository layout, inventory, folders or hostnames. Choose **Keep requirements** to inherit shared settings at Vendor, Site or Role where possible. The preview shows how many settings still need Device overrides. If a Site setting reaches zero devices, inspect the narrower rules. **Use Site setting instead…** can stage removal of all Role and Device overrides for that one setting at this site and platform. **Start blank** keeps membership and clears the requirements in the draft. Choose a platform and site at **Site** scope. **Role** and **Device** then list only members of that site. Return to **Site** to see your staged rule, use **Change site** to switch, or choose **All sites** to search across the fleet. Review includes all staged changes across sites. A preview on a device shows how a broader rule affects it. **Clear search** resets the filter. **Clear device** pauses editing without changing scope or deleting staged choices. **Remove override** restores the inherited value. **Require absence** requires the setting to be missing. Save the JSON and scan the same capture root with CLI 0.34.0 or later.

**Policy precedence** sets the order for the whole policy. Choose **Site overrides Role** when the site standard should take priority over role defaults. Device exceptions still apply. To require one setting throughout a site, select **Site**, choose the site and setting, enter a requirement and check **Enforce this setting**. The first enforced rule in the evaluation order wins. Turning enforcement off restores the saved exceptions.

Choose **Effective policy** beside a device in Fleet coverage or **View effective policy** in the editor. Expand a setting’s history to see earlier overrides and requirements blocked by enforcement. [Hierarchy walkthrough](https://docs.sentriflow.com.au/vscode/consistency/#build-a-five-level-policy)

## Check consistency across device configurations

Save one complete, current configuration capture per device. Supported platforms are Cisco IOS and IOS XE, Cisco NX-OS, Arista EOS, Juniper Junos, Fortinet FortiOS and MikroTik RouterOS. Import and export require a trusted local workspace. Run **SentriFlow: Check Configuration Consistency** from the Command Palette or choose **Check configurations…** in the **Consistency** welcome view in the SentriFlow sidebar. Use **Choose a folder…** to discover configurations in that folder and its subfolders, or **Select files…** to compare only the selected files. You can also right-click files or folders in Explorer and choose **SentriFlow → Check Configuration Consistency**. Choose a **Platform group** in the report when the selection includes several supported platforms. Folder discovery uses the same configuration filenames as the bulk scan. You can select a file with any name directly. A strict majority requires at least three comparable devices.

Choose **Configure repository layout…** in a single-folder report or right-click the repository root in Explorer and select **SentriFlow → Configure Repository Layout…**. In a trusted local workspace, exclude `history` from scans, map `Sydney/Cisco/access/sw01.cfg` to Site, Vendor, Role and Device, then compare by Site and Role. Use **Skip** for unused segments or **Custom field…** to add your own labels. Inspect **Unmatched**, **Ambiguous** and **Incomplete** paths before **Save layout**. **Exclude Folder from Scans…** stages a specific subtree. Saving writes `.sentriflow-layout.json` for the extension and CLI. [Mapping and exclusions](https://docs.sentriflow.com.au/vscode/consistency/#map-folders-and-exclude-backups)

Open **Peer groups…** in a trusted local workspace. Choose **Group by**, use **Load inventory…** for explicit memberships or **Use suggestion** to preview a grouping based on capture metadata. Compare the number of devices in groups of three or more, smaller groups and unavailable captures. Review **Membership preview** before choosing **Apply grouping**. Use the platform and peer-group selectors to inspect the result. Under **Edit expectations for**, approve a **Platform default** or set an override for **This peer group**. An override replaces the default for that setting. An approved empty variant requires absence. [Grouping methods and inventory format](https://docs.sentriflow.com.au/vscode/consistency/#group-comparable-devices)

The report compares declared NTP, DNS, syslog and AAA endpoints plus supported management notices, SSH, AAA methods, timeouts and SNMP security. Cisco IOS and IOS XE also include inbound VTY access classes. Select a setting to compare observed sets and individual frequencies, search devices, filter by status or jump to the source lines. **Unassessed** explains why evidence was ambiguous. The overview shows actual majority values alongside the expected values and matching device counts. **No inbound VTY ACL configured** describes the saved captures. **Expect no inbound VTY ACL** is a deliberate requirement for absence. **No expectation** leaves the setting unchecked. Use **Clear expectation** to undo a choice. Reopen the report from the Consistency tree and use **Refresh captures** after saving changes. If you have unfinished policy edits, choose **Return to draft** or **Reopen draft** to keep working. Cancelling a refresh also preserves **Retry apply**.

**AAA servers** compares protocol, address, supported explicit ports and endpoint scopes. On Cisco IOS and IOS XE, an indented `server-private` under `aaa group server tacacs+` or `aaa group server radius` contributes an endpoint. A global host or named server with the same endpoint contributes another source line and the device still votes once. Group names, keys, group membership and authentication order stay outside the comparison. Preserve indentation in the saved configuration. Ambiguous declarations leave AAA unassessed for that capture.

Policies with the optional `noticeTemplates` field require CLI and core 0.34.0 or later and SentriFlow for VS Code 0.27.0 or later. Older readers reject this field even when a template contains only a name and fingerprint.

In a trusted local workspace, choose **View text** to read a representative banner, MOTD or login message. Use **Compare with** to see differences against another variant or the expected wording. In **Edit policy…**, preview which values can vary, name a reusable template and choose **Fingerprint only** or **Approved text + fingerprint**. The second option keeps the approved wording available even when no capture matches. Anyone with the policy file can read it. Saved consistency reports omit template names and text. [Notice comparison and approval](https://docs.sentriflow.com.au/vscode/consistency/#compare-notice-variants)

Under **Inbound VTY ACLs**, **Missing inbound ACL** lists observed VTY ranges without an inbound binding. **Undefined ACL** lists bindings whose matching ACL definition is absent from the capture. A switch with no binding on VTY 0–4 and an unresolved `access-class 20 in` on VTY 5–15 appears in both lists. Open the first header or the second range’s access-class command from the report. The switch still contributes one vote for its observed bindings.

A policy match compares declared bindings only. Check the complete saved file with **SentriFlow: Scan Configuration** for rule diagnostics. **Scan Selected Text** skips reference resolution because a selection can omit definitions.

A strict majority is weak below 80% agreement, high from 80%, strong from 95% and unanimous at 100%. Check the number compared against the group size. Evaluate the security of each setting separately.

Choose **Export policy (JSON)…** to [preview the policy](https://docs.sentriflow.com.au/vscode/consistency/#preview-the-policy-before-saving) against the saved captures. Check the policy-only CLI exit code, expand counts for evidence and choose **Revise setting** to make changes. Acknowledge any weak majorities filled automatically before saving. The preview excludes security rule gates.

A grouped review exports a version 2 policy with **Current platform defaults and group overrides** or **Fill gaps using each peer group’s majority**. You can also save a grouping without settings. In a version 1 review, the export covers the selected platform and offers **Current expected settings only** or **Fill settings without an expectation from this platform’s majorities**. The file can contain internal addresses and ACL names. Keep it private and use it with [the CLI](https://docs.sentriflow.com.au/cli/commands/#check-configuration-consistency) via `--consistency-policy`. Switching platform groups keeps each group’s manual choices in the open review. Export before reloading VS Code or changing the file or folder selection.

To start with a saved policy, run **SentriFlow: Import Consistency Policy (JSON)…** from the Command Palette or choose **Import policy (JSON)…** in the **Consistency** welcome view. For a version 3 policy, follow the [hierarchy walkthrough](https://docs.sentriflow.com.au/vscode/consistency/#build-a-five-level-policy) to confirm inventory membership and apply the hierarchy. For version 1 or 2, open the policy JSON first, then choose **Choose a folder…** or **Select files…** to identify the captures. A version 1 policy applies to its matching platform. A version 2 policy carries its grouping and expectations together. Choose **This report only** (the default) or **Remember for this exact selection**. Review the scope and the version 1 values or version 2 grouping and counts. Choose **Apply and scan**. For version 2, check the membership summary and confirm with **Apply groups**. The window-wide default is available for version 1 from an open review. The extension saves a link after finding matching captures and revalidating the policy file.

In an open review, use **Import policy…** and choose **This report only** or **Remember for this exact selection**. Version 1 also offers **All reviews in this window** for the policy’s platform. Choose **Apply policy**. For version 2, review the membership summary and confirm with **Apply groups**. Importing version 2 or replacing a peer review replaces the grouping and all current expectations, including unsaved changes. If the JSON tab has unsaved edits, cancel and save the file first or choose **Use saved copy** for this report only. A remembered file must still match its approved fingerprint. If **Approval needed** appears, check the file and import the intended version again. **Detach policy** clears the attachment without deleting the file. Export any edits before switching to another selection.

Choose **Export report…** (the chart icon) in **Configuration consistency** or in the Consistency sidebar toolbar, or run **SentriFlow: Export Report (HTML or Excel)…** for the current review. Select a scope, then an audience and HTML or Excel. Choose a local file. To replace an existing report, select that file and confirm replacement in the save dialog. Use **Export policy (JSON)…** (the braces icon) to save approved settings for the CLI or another review.

From an Explorer scan, **Generate Report** offers **Security assessment** or **Review security and consistency…**. The first uses the ordinary scan results, which can include unsaved text. The second runs a new review on saved captures from the original selection, or the exact discovered files after a matching-file scan. Use **Check Configuration Consistency** to run both analyses on saved captures in one pass.

| Scope | Contents |
| --- | --- |
| **Complete assessment** | One overview, rule findings and fleet comparison from the same saved files. |
| **Security assessment** | Rule findings, actions and scan coverage. |
| **Configuration consistency** | Peer comparisons, current expectations and evidence gaps. |

In a trusted local workspace, the exported security findings use the same workspace rule settings as **Scan Files or Folders**, including disabled rules, overrides, enabled custom rules, inline suppressions and the workspace suppression file. The scan runs against the saved capture snapshot and applies any active scan category filter. The first choice is **Complete assessment** when both analyses are available for eligible peers. The export uses the snapshot time shown in the review and includes the entire selection regardless of filters. It applies imported expectations and your current overrides to the fleet section. Save edits and choose **Refresh captures** to update the snapshot before exporting.

Choose **Internal** for named evidence, **Anonymised** for aliases shared across the report or **Executive** for summary counts. The audience applies to HTML and Excel. Policy JSON keeps the exact expected settings. Use the **+** beside an Excel variant to see its members.

In internal fleet evidence, **Device** shows the configured hostname when the capture has one clear declaration. Otherwise it shows the filename, including the extension. **Source file** keeps the relative path where available. Files with the same hostname still count separately.

To migrate from the private preview, import your exported JSON in a release that supports your policy version, choose the original folder roots or original set of files, and use **Remember for this exact selection**. Export from the preview first if your expectations are still only in an open review. See [Configuration consistency](https://docs.sentriflow.com.au/vscode/consistency/).

### Preview a fleet policy

Two of the three Cisco IOS switches on campus use `192.0.2.10`. Only the third uses the approved NTP server, `192.0.2.11`.

[![SentriFlow previews the NTP policy in VS Code. Two campus switches differ, while both branch switches match their override.](https://www.sentriflow.com.au/vscode-demos/ntp-policy-preview.gif)](https://docs.sentriflow.com.au/guides/fleet-policy/)

1. Run **Check Configuration Consistency** on the sample `fleet/` folder. In **Peer groups…**, group by **Directory** to compare campus and branch switches separately.
2. In the Cisco IOS `campus` group, open **NTP servers**. Set **Edit expectations for** to **Platform default** and choose **Set platform default** beside `192.0.2.11`.
3. Switch to `branch`. Set **Edit expectations for** to **This peer group** and choose **Set group override** beside `192.0.2.20`.
4. Choose **Export policy (JSON)…** → **Current platform defaults and group overrides**. Two campus switches differ. Expand the NTP differences and select **Line 3** to open the command in either file.

[Follow the fleet policy tutorial](https://docs.sentriflow.com.au/guides/fleet-policy/) · [View the NTP example as a still image](https://www.sentriflow.com.au/vscode-demos/ntp-policy-still.png)

### Compare 404 sample configurations

[Watch the separate 404-device walkthrough (23 seconds)](https://www.sentriflow.com.au/vscode-demos/fleet-policy-preview.gif) · [View the policy impact screenshot](https://www.sentriflow.com.au/vscode-demos/fleet-policy-still.png)

1. Compare grouping methods on 404 sample captures. Grouping by **Site and role** yields 12 peer groups and keeps all 404 devices in groups of at least three. Check the membership preview before applying the grouping.
2. Check coverage and agreement separately. SentriFlow compares NTP on all 33 devices in the Melbourne Arista EOS leaf group. Only 22 agree on the most common setting. Review whether that value is appropriate before approving an expectation.
3. Preview **Fill gaps using each peer group’s majority** under **Export policy (JSON)…**. The policy targets 404 devices, with 270 matching and 134 differing. The policy-only CLI preview shows exit code 1. Expand the differences to open the relevant configuration lines and review any weak majorities before saving.

## Share a sanitised configuration

Right-click in the editor or on one local Explorer file and choose **SentriFlow → Sanitise Configuration Copy…**. You can also run **SentriFlow: Sanitise Configuration Copy…** from the Command Palette or use Settings **About**. Confirm the warning, choose a new filename, then review the copy opened in the editor. The original stays intact.

Right-click one local folder in Explorer and choose **SentriFlow → Sanitise Folder Copies…**. The Command Palette and Settings **About** also offer this command. Choose a destination outside the source folder. The extension scans for known configuration files, gives copies neutral names, and reports anything skipped. Choose **Review Copies** to see which source produced each copy, open a copy, or check why an item was skipped. Both actions run locally and replace values in the copies. Inspect each copy for sensitive or identifying details before sharing it publicly.

## Features

- **Checks as you type**: files are rescanned shortly after each edit and immediately on save.
- **Built-in rules**: <!-- rule-count:total -->613<!-- /rule-count --> rules across 16 platforms, each documented in the [rule catalogue](https://www.sentriflow.com.au/rules/).
- **Vendor detection**: the vendor is detected from the file's content. When it cannot be detected, SentriFlow shows a hint at line 1 with a "Choose vendor for this file..." quick fix instead of guessing. A vendor you choose is remembered for that file.
- **Detailed hovers**: rule id, category, tags, related controls, description and remediation, with links to suppress the finding.
- **Rule management**: enable or disable a whole pack, a vendor or category within a pack, a framework or control, or a single rule from the SentriFlow side bar or the Command Palette.
- **Suppressions shared with the CLI**: suppressions are written to `.sentriflow-suppressions.json`, which the [SentriFlow CLI](https://www.npmjs.com/package/@sentriflow/cli) also reads, so CI honours them.
- **Custom rules in JSON**: write your own checks in `~/.sentriflow/rules/*.json` with schema validation and completion; no TypeScript needed.
- **IP address inventory**: lists every IPv4 and IPv6 address and subnet in the current file, ready to copy.
- **Assessment reports**. In a trusted local workspace, after **Scan Files or Folders** or **Scan Matching Files…**, choose **Generate Report** in the notification or in **View Coverage**. Save the same results as offline HTML or Excel. Choose internal, executive or anonymised output. For one open file, run **SentriFlow: Generate Assessment Report**.
- **Folder scans**: right-click a folder or file in the Explorer and choose **SentriFlow → Scan Files or Folders**. Choose **SentriFlow → Scan Matching Files…** on one folder for custom filenames.
- **Parser warnings**: unbalanced braces, unterminated banners and mixed `set`/brace formats are reported as Information diagnostics (source `sentriflow-parser`).

## Supported platforms

| Vendor | Platform | Vendor id |
|---|---|---|
| Cisco | IOS and IOS XE | `cisco-ios` |
| Cisco | NX-OS | `cisco-nxos` |
| Juniper | JunOS | `juniper-junos` |
| Arista | EOS | `arista-eos` |
| Aruba | AOS-CX | `aruba-aoscx` |
| Aruba | AOS-Switch (ProVision) | `aruba-aosswitch` |
| Aruba | ArubaOS wireless LAN controller | `aruba-wlc` |
| Palo Alto Networks | PAN-OS | `paloalto-panos` |
| Fortinet | FortiGate (FortiOS) | `fortinet-fortigate` |
| VyOS and Ubiquiti | VyOS and EdgeOS | `vyos` |
| MikroTik | RouterOS | `mikrotik-routeros` |
| Huawei | VRP | `huawei-vrp` |
| Nokia | SR OS | `nokia-sros` |
| NVIDIA | Cumulus Linux | `cumulus-linux` |
| Extreme Networks | EXOS | `extreme-exos` |
| Extreme Networks | VOSS | `extreme-voss` |
| Dell | EMC Networking OS9 | none (not supported) |

A Dell EMC Networking OS9 file that holds a `boot system stack-unit`, `stack-unit <n> provision` or `interface fortyGigE <slot>/<port>` line is recognised as unsupported and is not scanned, as the CLI skips it with exit code 2. To check it with the Cisco IOS rules, choose `cisco-ios` for the file with **Choose vendor for this file...**. Other OS9 text is still read as Cisco IOS.

Rule coverage differs by platform; the [rule catalogue](https://www.sentriflow.com.au/rules/) lists the rules for each one.

### Files that are scanned

- Files ending in `.conf`, `.cfg`, `.ios` or `.junos`, and files named `startup-config` or `running-config`, open as the **Network Config** language and are scanned.
- Plain Text files are scanned too, which covers `.txt` exports and extensions VS Code does not recognise.
- For a file open in any other language, run **SentriFlow: Set as Network Config**. **SentriFlow: Scan Configuration** scans a file in any language once.
- An untitled document is not scanned as you type, and **SentriFlow: Scan Configuration** asks you to save it as a file first, for example with a `.cfg` extension. **SentriFlow: Scan Selected Text** works in an untitled document. Select the pasted text and run the command to check it without saving. Selection findings are labeled separately. Run a full-file scan for rules that need the rest of the configuration.
- A document that is not a file on disk (the older side of a git diff, a virtual workspace) is not scanned.
- **SentriFlow: Scan Files or Folders** in the Explorer checks explicitly selected files with any name. Folder scans recurse and include files named `running-config` or `startup-config` and files ending in `.txt`, `.cfg`, `.conf`, `.config`, `.ios`, `.junos`, `.eos`, `.nxos`, `.routeros`, `.rsc`, `.vyos`, `.panos`, `.sros`, `.vrp`, `.exos`, `.xml` and `.voss`. PAN-OS XML exports also scan automatically when opened in XML language mode. If an export uses another filename, select it directly or right-click its folder and choose **SentriFlow → Scan Matching Files…**. Enter a pattern such as `**/*.backup`. Patterns change which files are considered, and SentriFlow still detects each file’s platform separately.
- Files larger than 500,000 characters are not scanned while editing.

The extension activates when a Network Config or Plain Text file is opened, or when the SentriFlow Rules view is shown.

## The SentriFlow side bar

The SentriFlow icon in the Activity Bar opens four views: **Rules**, **IP Addresses**, **Suppressions** and **Settings**.

### Rules

Rules are listed by pack, then by vendor, by category or by framework (see `sentriflow.treeGrouping`). The built-in pack is `sf-default`; your custom rules appear beside it as the `Custom Rules` pack.

<!-- rule-sample:start -->
```
├── sf-default (613 rules)
│   ├── arista-eos (52 rules)
│   │   ├── ARI-API-001
│   │   ├── ARI-MLAG-001  (disabled)
│   │   └── ...
│   ├── aruba-aoscx (41 rules)
│   └── ...
└── By Tag
```
<!-- rule-sample:end -->

- Use the inline toggle to enable or disable a pack, a vendor within a pack, a category within a pack or a single rule. A vendor switch applies to files of that vendor: turning off `cisco-ios` stops a rule shared by IOS and NX-OS on IOS files only. A category switch applies to the whole pack, also when you use it under a vendor.
- Every pack, category and tag node shows the effective state of its rules, whichever way they were turned off (by rule, vendor, category or pack): *enabled*, *disabled* or *partly disabled*. A vendor node, and a category under a vendor node, shows the state for that vendor's files, so a vendor node shows *disabled* when its switch is off even while rules it shares with other vendors still run for them. A partly disabled node offers both **Enable** and **Disable**, and a rule that runs for some of its vendors only is marked `(partly disabled)`.
- **Enable** turns every rule under the node fully on (on a vendor node, and on a category under a vendor node, for that vendor's files). Enabling one rule under a disabled vendor or category turns that vendor or category back on and adds the group's other fully disabled rules to `sentriflow.disabledRules`, so they stay off. Rules that were off only on that vendor's files, and rules whose id another pack also provides, come back on with it, because `sentriflow.disabledRules` applies to every vendor and every pack. Enabling a rule that is off for another of its vendors turns that vendor back on too. The message says what was turned on, how many rules come back and how many stay off.
- **Disable** then **Enable** on a pack is a round trip: while a pack is turned off, Enable only turns it back on and keeps its vendor, category and rule switches. Enable on a pack that is on but partly disabled turns all its rules on, including rules disabled one by one. An Enable that cannot turn anything on changes nothing and says why.
- With `sentriflow.treeGrouping` set to `framework`, the built-in pack lists the frameworks with related rules (NIST Cybersecurity Framework 2.0, PCI DSS v4.0.1), each framework its controls (id and title, after the node's state when it is not enabled), and each control its related rules; a last **No related controls** node holds the pack's other rules. Related controls belong to the built-in rules only, so other packs, and custom rules that reuse a built-in rule's id, list all their rules under **No related controls**. Framework and control nodes have the same **Enable** and **Disable** as other nodes and show the same *enabled*, *disabled* or *partly disabled* state. Disable adds their rules to `sentriflow.disabledRules` (`sentriflow.customRules.disabledRules` for custom rules); Enable turns their rules fully on, as on a vendor or category node. **No related controls** has no toggle; turn those rules on and off one by one or by vendor or category.
- A rule related to several controls is one rule: disabling it under one control disables it everywhere, and its other controls show *partly disabled*, or *disabled* when it was their only enabled rule. Enabling it under any of them turns it back on.
- Right-click a rule to copy its id, copy it to your custom rules or view its details.
- The **By Tag** section groups rules by tag; a rule with several tags appears under each. Hide it with `sentriflow.showTagsSection` or narrow it with **SentriFlow: Filter Tags by Type...**.
- **Filter by Framework...** in the Rules view title bar (the filter icon) shows only the rules related to one framework's controls, under every grouping and in the By Tag section; pick **All rules** to show every rule again. The choice is stored in `sentriflow.frameworkFilter`, and the view's description names the active filter (`Filter: PCI DSS v4.0.1`). The filter changes what the Rules view shows, never what is scanned: every enabled rule still runs. Only built-in rules have related controls, so other packs and custom rules are hidden while a framework is picked. Labels show no rule counts while the filter is on. Nodes keep the state of all their rules, so a node can read *partly disabled* while every rule it lists is enabled. **Enable** and **Disable** on a pack, vendor or category node still act on every rule it holds, including rules the filter hides, and its tooltip says so; a tag's tooltip says its state includes hidden rules. It works with the tag-type filter: By Tag lists the tags of the chosen type that have a related rule, and neither filter resets the other.

### Related controls

A built-in rule's tooltip in the Rules view, and the hover on its finding, list the controls related to the rule in each framework, with a link to the framework's page. The PCI DSS node in the Rules view shows the title note as its first line. To see only the rules related to one framework, use **Filter by Framework...** in the Rules view title bar; scanning still runs every enabled rule. SentriFlow does not assess or certify compliance with a framework; these are controls related to the settings a rule checks. The requirement titles are SentriFlow's own short labels, not quotes from PCI DSS. See [frameworks on the SentriFlow website](https://www.sentriflow.com.au/frameworks/).

### IP Addresses

Lists the addresses and subnets found in the active file, grouped as IPv4 Addresses, IPv6 Addresses, IPv4 Subnets and IPv6 Subnets. The network address of each subnet is included in the address lists. Click an entry to copy it; each group and the view title have a copy button. Set `sentriflow.ipAddresses.filterSpecialRanges` to hide loopback, multicast, reserved and broadcast addresses.

### Suppressions

Lists the suppressions that apply in the workspace and removes them individually, per file or all at once. An entry for every rule (`"ruleId": "*"`) reads **All rules — `<path>`**.

### Settings

A form for the common settings: default vendor, opening Problems after a scan, tree grouping, tag options, the IP filter, per-pack vendors and the list of disabled rules. Its pack switches turn the built-in rules and your custom rules off and on exactly as **Disable** and **Enable** on the pack in the Rules view do.

The **About** section at the end of the Settings view shows the extension, engine and rule set versions and the number of built-in rules, with a contact address and buttons for the website, the documentation, the GitHub repository, email and **Get Started**.

## Suppressions

Some findings are accepted risks. Hover a finding or open the quick fix menu (`Ctrl+.`) and choose **Suppress This Occurrence** or **Suppress Rule in This File**. The extension asks for a reason and writes the entry to `.sentriflow-suppressions.json` at the root of the workspace folder, the same file the CLI reads when run from that folder. With a single file open and no folder, it asks you to open the folder that holds the file first (**File > Open Folder...**). Commit it so CI honours the suppression too.

To suppress findings for whole files and folders, right-click configuration files, folders or a workspace folder in the Explorer (one or several) and choose **SentriFlow → Suppress Findings…**. Pick the rules (the rules with findings there come first, with how many; then **All rules**; then the other built-in rules) and give a reason. Each rule gets one entry per path: the file's relative path, `<folder>/**` for a folder and `**` for a workspace folder itself. **All rules** writes a single `"ruleId": "*"` entry, which also hides the findings of rules added later; if the files should not be checked at all, leave them out of your scans instead. In a workspace with several folders, each path goes to its own folder's `.sentriflow-suppressions.json`. The findings disappear at once, and the CLI honours the same entries when run from that folder (`"ruleId": "*"` from CLI 0.15.0; earlier versions ignore it). A name that contains `*`, `?`, `[`, `]`, `{`, `}` or `\` is written with a backslash before that character (`lab\?/**`), so the entry applies to that path only. The CLI reads such entries from 0.15.0. CLI 0.14.0 and earlier, and this extension up to 0.7.6, read that backslash as a folder separator, so an entry for one rule does not apply to the path it names there and can apply to other folders instead (`lab\?/**` as `lab/?/**`): upgrade the CLI to 0.15.0 before relying on such entries.

Inline comments work as in the CLI: `sentriflow-disable-next-line`, `sentriflow-disable-line`, `sentriflow-disable`/`sentriflow-enable` and `sentriflow-disable-file`, for example `! sentriflow-disable-next-line NET-SNMP-002 -- lab router`. When a rule reports several findings on one line, `RULE:word` suppresses only the one whose message contains that word.

See the [suppressions guide](https://docs.sentriflow.com.au/cli/suppressions).

## Custom rules

Custom rules are JSON files in `~/.sentriflow/rules/` (`%USERPROFILE%\.sentriflow\rules\` on Windows), shared by every workspace.

1. Run **SentriFlow: Create Custom Rules File** from the Command Palette (`Ctrl+Shift+P`) with a folder open.
2. Edit the generated file. Completion suggests vendors, check types and helper functions, and the JSON schema flags mistakes as you type.
3. Save. Open configurations are rescanned with the new rules.

```json
{
  "version": "1.0",
  "rules": [
    {
      "id": "ACME-TRUNK-001",
      "selector": "interface",
      "vendor": "cisco-ios",
      "metadata": {
        "level": "warning",
        "obu": "Network Engineering",
        "owner": "NetOps",
        "description": "Trunk ports should have explicit allowed VLAN list",
        "remediation": "Add 'switchport trunk allowed vlan <list>'"
      },
      "check": {
        "type": "and",
        "conditions": [
          { "type": "helper", "helper": "cisco.isTrunkPort", "args": [{ "$ref": "node" }] },
          { "type": "helper", "helper": "isShutdown", "args": [{ "$ref": "node" }], "negate": true },
          { "type": "child_not_exists", "selector": "switchport trunk allowed vlan" }
        ]
      }
    }
  ]
}
```

`obu` (the business unit) and `owner` are required metadata; the hover shows them for rules that set them. A custom rule with the same id as a built-in rule replaces it. Copy an existing rule as a starting point with **Copy Rule to Custom Rules** in the Rules view. The [JSON rules guide](https://docs.sentriflow.com.au/authoring/json-rules) covers check types, combinators and helper functions.

## Commands

All commands are in the Command Palette under the **SentriFlow** category. When the active tab is not a text editor (the Get Started page, for example), the scan, vendor and language commands act on the file you used last.

### Scanning and vendor

| Command | What it does |
|---|---|
| SentriFlow: Scan Configuration | Scan the active file now, say how many findings it has and open the Problems panel when there are any |
| SentriFlow: Generate Assessment Report | In a trusted local workspace, scan the active configuration and save HTML or Excel under a new name. |
| SentriFlow: Scan Selected Text | Scan only the selected text, with the same notification; it uses the vendor chosen for the file |
| SentriFlow: Check Configuration Consistency | Compare saved configurations from Explorer or explicitly choose a folder or files from the Command Palette. |
| SentriFlow: Show Consistency Report | Reopen the most recent comparison in this window. |
| SentriFlow: Refresh Consistency Report | Rescan the saved files in the original selection. |
| SentriFlow: Edit Consistency Policy… | Edit supported requirements and compare setting and whole-policy results. |
| SentriFlow: Import Consistency Policy (JSON)… | Load a saved JSON policy, then choose captures for a new review or apply it to the open review. |
| SentriFlow: Detach Consistency Policy… | Clear the attached expectations and remove the active binding. |
| SentriFlow: Export Consistency Policy (JSON)… | Preview fixed expectations and save them to a new JSON file. |
| SentriFlow: Export Report (HTML or Excel)… | Save a complete assessment, security assessment or consistency report from the open review. |
| SentriFlow: Compare Configuration with Baseline | Choose a saved baseline export and compare it with the current editor text. The SentriFlow output channel shows introduced, resolved, and unchanged findings, plus findings requiring manual comparison. |
| SentriFlow: Select Vendor | Choose the vendor for the active file, or return it to auto-detection, then scan the file and say what it found |
| SentriFlow: Explain Vendor Detection | Show the active override or fresh automatic evidence and line numbers in the SentriFlow Linter Output channel. Also available from the vendor status tooltip. |
| SentriFlow: Set as Network Config | Switch the active file to the Network Config language, then scan it and say what it found |
| SentriFlow: Filter Diagnostics by Category | Show findings from one rule category only |
| SentriFlow: Toggle Debug Logging | Turn debug output in the SentriFlow output channel on or off |

### Rules and packs

| Command | What it does |
|---|---|
| SentriFlow: Show Rules Panel | Open the Rules view |
| SentriFlow: Disable Rule... | Search for a rule and disable it |
| SentriFlow: Enable Disabled Rule... | Re-enable a disabled rule |
| SentriFlow: Enable/Disable Pack... | Turn a rule pack on or off |
| SentriFlow: Enable/Disable Vendor... | Turn a vendor on or off within a pack |
| SentriFlow: Show All Disabled Items | List disabled packs, vendors and rules |
| SentriFlow: Show Rule Packs | List rule packs with their rule counts and manage one |
| SentriFlow: Filter Tags by Type... | Show one tag type in the By Tag section |
| SentriFlow: Filter by Framework... | Show only the rules related to one framework's controls in the Rules view; scanning is unchanged |
| SentriFlow: Create Custom Rules File | Create a custom rules file with an example rule |

### Suppressions

| Command | What it does |
|---|---|
| SentriFlow: Show Suppressions | Open the Suppressions view |
| SentriFlow: Clear All Suppressions | Remove every suppression in the workspace |

### Help

| Command | What it does |
|---|---|
| SentriFlow: Open Sample Configuration | Open a temporary, editable Cisco IOS practice file |
| SentriFlow: Get Started | Open the Get Started walkthrough, which also opens by itself the first time the extension starts. It walks through the Cisco IOS sample, opening a configuration, the vendor, scanning, findings, suppressing findings for files and folders, rules, custom rules and settings |

### In menus and views

Right-click in the editor or Explorer to open the **SentriFlow** submenu. Explorer multi-selection offers scans, consistency checks and suppressions. Matching-file scans and sanitised copies require a single eligible selection. The Command Palette retains the **SentriFlow:** titles for commands available there.

| Command | Where |
|---|---|
| Scan Files or Folders | Explorer. Choose **View Coverage** to check gaps or **Generate Report** to export the scan. |
| Scan Matching Files… | One Explorer folder. Enter a filename pattern. |
| Check Configuration Consistency | Explorer files or folders. Compare saved captures by platform and peer group. |
| Sanitise Configuration Copy… | Editor or one local Explorer file. |
| Sanitise Folder Copies… | One local Explorer folder. |
| Suppress This Occurrence, Suppress Rule in This File | Hover and quick fix menu on a finding |
| Suppress Findings… | Explorer configuration files, folders or workspace folders. Suppress selected rules or all rules for those paths. |
| Enable, Disable | Inline toggle and context menu in the Rules view |
| View Details, Copy Rule ID, Copy Rule to Custom Rules | Rules view context menu |
| Edit Custom Rule, Delete Custom Rule | Rules view context menu, on custom rules |
| Refresh Rules, Create Custom Rules File, Filter by Framework... | Rules view title bar |
| Get Started | Rules view `...` menu |
| Copy, Copy All in Category | IP Addresses view entries and groups |
| Refresh IP Addresses, Copy All IP Addresses | IP Addresses view title bar |
| Remove Suppression, Clear All Suppressions in This File | Suppressions view entries |

## Settings

| Setting | Description | Default |
|---|---|---|
| `sentriflow.defaultVendor` | Vendor used to parse files: `auto` or a vendor id listed under Supported platforms | `auto` |
| `sentriflow.showVendorInStatusBar` | Show the detected vendor in the status bar | `true` |
| `sentriflow.revealResultsOnScan` | Open the Problems panel when a scan you start finds issues. Scans that run as you open, edit or save a file never open it | `true` |
| `sentriflow.enableDefaultRules` | Run the built-in rules; set to `false` to run only your custom rules | `true` |
| `sentriflow.disabledRules` | Rule ids to disable everywhere | `[]` |
| `sentriflow.packOverrides` | Vendors (`disabledVendors`) and categories (`disabledCategories`) turned off per pack; managed from the Rules view, the Settings view and **SentriFlow: Show Rule Packs** | `{}` |
| `sentriflow.treeGrouping` | Rules view grouping under each pack: `vendor`, `category`, `category-vendor`, `vendor-category` or `framework` (framework, control, then the related rules) | `vendor` |
| `sentriflow.showTagsSection` | Show the By Tag section in the Rules view | `true` |
| `sentriflow.tagTypeFilter` | Tag type shown in the By Tag section: `all`, `security`, `operational`, `compliance` or `general` | `all` |
| `sentriflow.frameworkFilter` | Rules view only: `all`, or a framework (`nist-csf`, `pci-dss`) to show only the rules related to its controls. Scanning is not affected. A value that names no framework shows all rules, with a warning | `all` |
| `sentriflow.ipAddresses.filterSpecialRanges` | Hide 0.0.0.0, loopback, multicast, reserved and broadcast addresses in the IP Addresses view | `false` |
| `sentriflow.customRules.enabled` | Load custom rules from `~/.sentriflow/rules/*.json` | `true` |
| `sentriflow.customRules.disabledRules` | Custom rule ids to disable | `[]` |
| `sentriflow.debug` | Write debug output to the SentriFlow output channel | `false` |

When a folder is open, enabling or disabling from the Rules view, the Settings view (pack switches, vendor chips) or **SentriFlow: Show Rule Packs** writes to the workspace settings. VS Code replaces list settings across user and workspace settings, and the lists inside `sentriflow.packOverrides`, while it merges objects key by key. So a toggle writes the whole list (`disabledRules`, `customRules.disabledRules`) to the workspace settings, including entries from your user settings, or `[]` when it empties a list your user settings still fill. For `packOverrides` it writes every pack's `disabledVendors` and `disabledCategories` in full, with an empty list where it turns on a vendor or category that your user settings still turn off. **Filter by Framework...** and **Filter Tags by Type...** write to the workspace settings when a folder is open, and to your user settings otherwise.

`sentriflow.disabledRules` also accepts comma-separated ids in one entry:

```json
{
  "sentriflow.defaultVendor": "auto",
  "sentriflow.treeGrouping": "vendor-category",
  "sentriflow.disabledRules": ["NET-SNMP-004", "NET-MGMT-003,CISCO-REF-005"]
}
```

## Status bar

- **SentriFlow** shows the scan state and the number of errors or warnings in the active file. Click it to rescan; hover it for a summary with links to common actions.
- The **vendor** item shows the detected vendor, `(override)` when you chose one for the file, or "Vendor: undetected". Click it to choose a vendor.

## Custom rules

The extension runs the built-in rules and the custom rules loaded from JSON files in the custom rules directory (`~/.sentriflow/rules/*.json`). It does not take rules from other extensions and exports no API. To run a rule pack file, use the [SentriFlow CLI](https://www.npmjs.com/package/@sentriflow/cli), which loads rule pack files.

## Privacy

- The extension makes no network requests. Configuration files are scanned on your machine and nothing is transmitted.
- It collects no telemetry or usage data.

## Related

- [SentriFlow CLI](https://www.npmjs.com/package/@sentriflow/cli) (`@sentriflow/cli` on npm): the same engine and rules for the terminal and CI, with SARIF output.
- [Documentation](https://docs.sentriflow.com.au): installation, CLI, CI integrations and rule authoring.
- [Rule catalogue](https://www.sentriflow.com.au/rules/): every built-in rule with its rationale and remediation.
- [Playground](https://www.sentriflow.com.au/play/): paste a configuration and scan it in the browser.
- [Issues](https://github.com/sentriflow/sentriflow/issues): bug reports and feature requests.

## Disclaimer

SentriFlow reports automated checks against security and operational practice. Its findings are not a compliance certification; consult a qualified auditor for regulatory assessments.

## Licence

[Apache-2.0](https://github.com/sentriflow/sentriflow/blob/main/LICENSE)
