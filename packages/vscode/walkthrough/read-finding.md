# Read and handle a finding

Hover over an underline. The hover explains what the rule looks for and how to fix it, with its category and tags. For built-in rules it also lists the related controls in NIST Cybersecurity Framework 2.0 and PCI DSS v4.0.1, and the rule id links to the rule's page on the SentriFlow website.

SentriFlow never edits your configuration. Change the line yourself, and the finding goes away on the next scan.

When a finding is expected, put the cursor on it and press `Ctrl+.` (`Cmd+.` on macOS) for the quick fixes:

- **Suppress RULE on this line** hides this one finding;
- **Suppress RULE in this file** hides the rule for the whole file;
- **Disable RULE globally** turns the rule off everywhere.

The hover has links for the first two as well.

A suppression asks for a reason and is saved in `.sentriflow-suppressions.json` in your workspace folder, which the SentriFlow CLI reads too. The **Suppressions** view lists them and removes them.
