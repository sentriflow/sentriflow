# Check the detected vendor

SentriFlow works out the platform from the file's content: Cisco IOS or NX-OS, Juniper JunOS, Arista EOS, FortiGate, PAN-OS and others. The vendor item at the left of the status bar shows the active platform and whether it came from detection, a file override or the default vendor setting.

- Hover over the vendor item and choose **Explain Vendor Detection** to open the SentriFlow Linter Output channel. It shows a file or settings override, or a fresh read with evidence and line numbers. If the last scan used a different vendor, its cached choice is shown separately.
- If the vendor is wrong, click the vendor item or press **Select Vendor** and choose another. SentriFlow remembers it for that file, scans the file again and tells you what it found. Choose **Auto-detect** to clear the override and detect from the file, or **Use Default Vendor** when a default platform is configured.
- If SentriFlow cannot tell, it does not guess, and no rules run on that file until you choose a vendor. Click **Choose Vendor** in the status bar. Line 1 also gets a hint: put the cursor on it, press `Ctrl+.` (`Cmd+.` on macOS) and choose **Choose vendor for this file...**.
- If all your files come from one platform, set **Default Vendor** (`sentriflow.defaultVendor`). `auto` keeps detection on.
