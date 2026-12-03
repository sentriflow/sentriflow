# Accepting a shared config

People share sanitised device configs through the share-config issue form
(`.github/ISSUE_TEMPLATE/share-config.yml`; the site page is
<https://www.sentriflow.com.au/community/share-config/>). An accepted config becomes test data: a
file under `tests/fixtures/community/`, released under CC0 1.0, which the corpus run reads as the
`community` source. Decision 0024 says a maintainer re-checks every submission, with an automated
scan, before accepting it. This page is that re-check.

The intake workflow (`.github/workflows/share-config-intake.yml`) scans each issue when it is opened,
edited or reopened: the config goes through the sanitiser (what it would still replace) and through
gitleaks. It posts one comment, starting `<!-- share-config-intake -->`, and one label: `scan-clean`,
`needs-sanitising` or `manual-scan`. The comment holds categories, counts, gitleaks rule ids and line
numbers, never a value.

Issues are public. Never copy a config, or any part of one, into a chat, a commit message, another
issue or a pull request description. The only place the text goes is the fixture file that
`accept.ts` writes.

## The steps

1. **Read the bot comment.** Accept only an issue labelled `scan-clean`.
   - `needs-sanitising`: not accepted as it stands. The comment already tells the contributor what
     to do (run the sanitiser again and edit the issue; the edit re-runs the scan). Go to step 2 if
     a real credential or identity is visible.
   - `manual-scan`: not accepted as it stands. The form could not be read (the config is attached,
     empty, or the form was changed) or the scan did not finish. Ask the contributor to paste the
     config into the form; editing the issue re-runs the scan. When the comment says the scan could
     not finish, re-run the workflow (edit or reopen the issue) before anything else.
2. **A real secret or identity is visible** (a password, key or community that is not a
   placeholder, a public address, a host name, a serial number of their network): reply asking the
   contributor to change that credential on the device now, then delete the issue. Editing the issue
   is not enough: GitHub keeps the old text in the issue's edit history, and deleting the issue
   removes it. Deleting an issue needs a repository admin; if you are not one, ask an admin, and say
   only the issue number. Never copy the text anywhere, not even to point at the line.
3. **Read the whole config yourself.** The scans know common secret statements and common token
   shapes; you know what a config should look like. Look for anything that names the contributor's
   network or organisation: descriptions, banners, comments, certificate subjects, domain names,
   user names, file paths. Read the "Software version" and "Notes" answers too: the version is
   copied into `index.json`, and `accept.ts` refuses one the sanitiser would change, but it does not
   read the notes. Anything doubtful is a reason to ask, not to accept.
4. **Write the fixture.** From the repository root, with the platform's vendor id (the `id` in
   `packages/rules-default/content/vendors.yaml`; the form shows its `name`):

   ```bash
   gh issue view <n> --json body -q .body | bun scripts/intake/accept.ts --issue <n> --vendor <id>
   ```

   It writes `tests/fixtures/community/<id>/<n>.cfg` (LF, one final newline) and the entry in
   `tests/fixtures/community/index.json`, or it refuses and writes nothing. It refuses when the config
   cannot be read from the form, when either Confirm box is not ticked, when the vendor id is not one
   the form offers, when the sanitiser would replace anything in the version answer, when it would
   still replace anything in the config (with that vendor, and with the
   detected one when detection is confident), or when the file or the issue is already accepted. The
   refusal names categories and line numbers only. A refusal means the issue is not accepted as it
   stands: reply to the contributor, do not edit the file by hand. The script does not run gitleaks,
   commit, or touch the issue.
5. **Run gitleaks on the file:**

   ```bash
   bun scripts/intake/check-file.ts tests/fixtures/community/<id>/<n>.cfg
   ```

   It needs `gitleaks` on your PATH (the workflow pins 8.30.1). Do not run a bare
   `gitleaks dir <file>`: gitleaks skips, without a word, a file whose first bytes look binary to it.
   `check-file.ts` lays the file out as the workflow does (a header line, the config, a separator
   line and a fresh canary value), runs gitleaks with the workflow's flags
   (`--config scripts/intake/gitleaks.toml --ignore-gitleaks-allow --redact`, and the rest), and fails
   with "scan incomplete" when gitleaks did not report the canary. It prints counts, rule ids and line
   numbers only. Exit 0 means no findings. On a finding, discard both changes
   (`git restore tests/fixtures/community/index.json`, then delete the `.cfg` file), and treat the
   issue as step 1's `needs-sanitising` (or step 2 when the value is real).
6. **Run the checks:**

   ```bash
   bun test tests/corpus/community.test.ts
   ```

   When you have the corpus cache (`bun scripts/corpus/fetch.ts`), also run the corpus and the
   sanitiser parity check, and see the new file counted under its platform:

   ```bash
   bun scripts/corpus/run.ts --cache .corpus-cache --out <a scratch folder outside the repository>
   SENTRIFLOW_CORPUS_CACHE=.corpus-cache bun scripts/corpus/sanitize-parity.ts
   ```

   Do not commit the run's output over `docs/corpus-summary.json` or `docs/corpus-results.md` as part
   of this change; those are refreshed on their own.
7. **Open a pull request** titled `test(corpus): add community config #<n> (<id>)`, with the two
   changed files only (the `.cfg` file and `index.json`), and `Closes #<n>` in its description. The
   description says nothing about the config's content.
8. **One-time setup** for the repository: create the labels the form and the workflow use. The
   workflow's label step fails for a label that does not exist.

   ```bash
   gh label create share-config --description "A device config shared through the issue form"
   gh label create scan-clean --description "Intake scan: nothing found"
   gh label create needs-sanitising --description "Intake scan: the config does not look fully sanitised"
   gh label create manual-scan --description "Intake scan: a maintainer scans it by hand"
   ```

## Licence

Files under `tests/fixtures/community/` are CC0 1.0: the contributor released them on the form's
second Confirm box. No contributor name is stored, since CC0 needs no attribution. `LICENSING.md`
records the exception to the repository's Apache-2.0.
