# Suppress findings for a file or folder

Some files are expected to fail rules: a lab router, a template, an old site you are retiring. In the Explorer, right-click a configuration file, a folder or the workspace root, or several of them, and choose **SentriFlow → Suppress Findings…**.

1. Pick the rules to suppress. The rules with findings there come first, with how many. **All rules** hides every finding there, also from rules added later; if the files should not be checked at all, leave them out of your scans instead. The other built-in rules follow, so you can suppress a rule before it reports anything.
2. Give a reason. It is required and saved with each entry.

Each rule gets one entry per path in `.sentriflow-suppressions.json` at the root of the workspace folder: the file's relative path, `folder/**` for a folder, `**` for the workspace root. **All rules** writes `"ruleId": "*"`. In a workspace with several folders, each path goes to its own folder's file. The findings go away at once. The SentriFlow CLI honours the same entries when run from that folder, and **All rules** entries from CLI 0.15.0; earlier versions ignore them and still report those findings.

The command needs a folder open in VS Code (**File > Open Folder...**). The **Suppressions** view shows an **All rules** entry as `All rules — <path>`, and removes it like any other.
