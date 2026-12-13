# Read and handle a finding

Hover over an underline. The hover explains what the rule looks for and how to fix it, with its category and tags. For built-in rules it also lists the related controls in NIST Cybersecurity Framework 2.0 and PCI DSS v4.0.1, and the rule id links to the rule's page on the SentriFlow website.

SentriFlow never edits your configuration. After making a proposed edit in a saved copy, scan again and confirm whether the finding cleared.

When a finding is expected, put the cursor on it and press `Ctrl+.` (`Cmd+.` on macOS) for the quick fixes:

- **Suppress RULE on this line** hides this one finding;
- **Suppress RULE in this file** hides the rule for the whole file;
- **Disable RULE globally** turns the rule off everywhere.

The hover has links for the first two as well.

A suppression asks for a reason and is saved in `.sentriflow-suppressions.json` at the root of the folder open in VS Code, which the SentriFlow CLI reads too. Open the folder that holds the file first (**File > Open Folder...**); with a single file open, the suppress actions tell you to do that. The **Suppressions** view lists the suppressions and removes them. The next step suppresses findings for a whole file, folder or workspace.
