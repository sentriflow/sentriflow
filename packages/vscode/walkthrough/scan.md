# Scan and find the results

You don't have to start a scan. SentriFlow scans a configuration when you open it, shortly after each edit and when you save. These scans stay quiet, and their findings show up in three places:

- underlines in the editor: red for errors, yellow for warnings, blue for information;
- the **Problems** panel (`Ctrl+Shift+M`, or `Cmd+Shift+M` on macOS), one line per finding with its rule id;
- the **SENTRIFLOW** item at the left of the status bar, which shows the number of errors, or of warnings when there are no errors.

When you start a scan yourself (**Scan Now**, **SentriFlow: Scan Configuration**, or a click on the status bar item), a notification says how many findings there are, and the Problems panel opens if there are any. To keep the panel closed, turn off **Open Problems After a Scan** in the Settings panel; the notification stays.

To check many files at once, right-click a folder in the Explorer and choose **Scan with SentriFlow**.
