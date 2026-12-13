# Try the Cisco IOS sample

**Open Sample Configuration** opens an editable practice file in a temporary folder outside your workspace. It uses the built-in Cisco IOS rules.

1. View **Problems** and select **NET-MGMT-001**. It points to `transport input telnet ssh` under `line vty 0 4`, which permits Telnet. Hover over the finding to read the rule guidance.
2. Change that line to `transport input ssh`. The file is checked as you edit. You can also run **SentriFlow: Scan Configuration** to check again.
3. Confirm that **NET-MGMT-001** clears. Other findings can remain. If the finding never appeared, check that the built-in rules and this rule are enabled.

You may also see findings on `version 15.2` for the missing `no ip source-route` and `ip ssh version 2` settings. A missing setting has no line of its own, so SentriFlow uses an existing line as a reference point. The problem message identifies the setting. Add those two commands at the top level of this practice file and check that those findings clear.

Close the practice file when you are done. Use **Save As** to keep a copy. With your own configuration, review proposed changes and verify access before applying them through your normal change process.
