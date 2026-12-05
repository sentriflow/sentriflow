# Open or paste a configuration

SentriFlow checks the configuration of a router, switch or firewall. It reads the text only and never connects to a device.

- **Open File** opens a configuration you already have, such as `edge-router.cfg` or a saved `running-config`.
- **New File** gives you an empty tab to paste a configuration into. Save it as a `.cfg` or `.conf` file first: SentriFlow scans files on disk, not unsaved tabs.
- Files ending in `.cfg`, `.conf`, `.ios` or `.junos`, and files named `running-config` or `startup-config`, open as **Network Config** and are scanned. Plain Text files are scanned too.
- A file with another extension (`.md`, `.json` and so on): run **Set as Network Config** on it. VS Code forgets this when the file is closed; to keep it, map the extension to `network-config` in the `files.associations` setting.

This step checks itself off when you use one of its buttons.
