# Try the Cisco IOS sample

**Open Sample Configuration** opens an editable practice file in a temporary folder outside your workspace. It uses the built-in Cisco IOS rules.

1. View **Problems** and select **NET-MGMT-001**. It points to `transport input telnet ssh` under `line vty 0 4`, which permits Telnet. Hover over the finding to read the rule guidance.
2. Change that line to `transport input ssh`. The file is checked as you edit. You can also run **SentriFlow: Scan Configuration** to check again.
3. Confirm that **NET-MGMT-001** clears. Other findings can remain. If the finding never appeared, check that the built-in rules and this rule are enabled.

Close the practice file when you are done. Use **Save As** to keep a copy. With your own configuration, review proposed changes and verify access before applying them through your normal change process.
