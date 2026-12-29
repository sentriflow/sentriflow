# Contributing to SentriFlow

Thank you for your interest in contributing to SentriFlow! This document outlines the process for contributing and the agreements required.

## Developer Certificate of Origin (DCO)

Contributions are accepted under the project's licence, Apache-2.0 (inbound equals outbound). Instead of a contributor licence agreement, we use the [Developer Certificate of Origin 1.1](https://developercertificate.org/): by adding a `Signed-off-by` line to a commit you certify that you wrote the change or otherwise have the right to submit it under the project's licence.

**Every commit in a pull request must be signed off.** Add the line with the `-s` flag:

```bash
git commit -s -m "fix(core): describe the change"
```

This appends `Signed-off-by: Your Name <you@example.com>` using your `git config user.name` and `user.email`. To fix commits you already made, use `git commit --amend -s` for the last one, or `git rebase --signoff main` for a branch, then force-push.

A GitHub Actions check (`DCO`) verifies the sign-off on every pull request. Commits from maintainers and automation pushed directly are exempt.

## How to Contribute

### Reporting Issues

Do not report security vulnerabilities in a public issue. Use **Report a vulnerability** on the repository's [Security tab](https://github.com/sentriflow/sentriflow/security/advisories/new) (GitHub private vulnerability reporting).

- Search existing issues before creating a new one
- Use a clear, descriptive title
- Include steps to reproduce the issue
- Specify the vendor/platform if relevant

### Submitting Changes

1. Fork the repository
2. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```
3. Make your changes
4. Run tests and type checking:
   ```bash
   bun run test
   bun run type-check
   ```
5. Commit with a descriptive message and a sign-off (`git commit -s`)
6. Push to your fork and open a pull request

### Pull Request Guidelines

- Reference any related issues
- Sign off every commit (`git commit -s`, see above)
- Ensure all tests pass
- Update documentation if needed
- Keep changes focused and atomic

## Sharing a Config

A real device config helps the parser and the rules more than any test we write. To prepare one, sanitise it first (in the playground, or with `sentriflow sanitize <file>`; both run on your machine) and read the result yourself. [Share a config](https://www.sentriflow.com.au/community/share-config/) on the website explains each step; then [open the share-config issue form](https://github.com/sentriflow/sentriflow/issues/new?template=share-config.yml) and paste the sanitised config. A shared config is public and is released under CC0 1.0. A maintainer reads every submission before accepting it into `tests/fixtures/community/`; [docs/config-intake.md](docs/config-intake.md) is that procedure.

## Development Setup

Start at the repository root with Bun 1.4.4 or later and Node.js 22 or 24. Use Node.js 24 for the website, as in CI. The frozen install applies the docs patch and installs the release tools.

```bash
# Install the reviewed dependencies and check all workspaces
bun install --frozen-lockfile
bun audit

# Run tests
bun run test

# Type check
bun run type-check

# Build CLI
bun run build:cli
```

### Dependency updates

Run `bun audit` from the repository root after changing a manifest or the lockfile. CI checks for high and critical advisories across the workspaces, including build tools. Inspect the affected paths with `bun why <package>`. Keep VSCE, Open VSX and Wrangler in their respective workspace manifests so release workflows run the same tools that were audited.

The root overrides cover CSS selector utilities used by SVGO, KaTeX and PostCSS in the docs build, Zod, and minimatch 10 consumers. The version selector leaves ESLint's minimatch 3 API intact. The patch for nextra-theme-docs 4.6.1 validates the theme options after the layout has extracted its children. Keep it until the upstream layout handles that split with current Zod. When updating these packages, try removing the corresponding override or patch, then check the audit, both static production builds, the docs metadata check and VSIX packaging.

## Code Style

- TypeScript strict mode is enabled
- Use descriptive variable and function names
- Follow existing patterns in the codebase

## Adding New Rules

When contributing validation rules:

1. Place rules in the appropriate vendor file under `packages/rules-default/src/` and add them to that vendor's rule array, so they are in `allRules` (`test/export-guard.test.ts` fails for a rule that is defined but not exported)
2. Follow the rule ID format: `[A-Z][A-Z0-9_-]{2,49}` (e.g., `SEC-001`, `NET-TRUNK-001`)
3. Include metadata: `level`, `description`, `remediation`. A rule in a security category (`Authentication`, `Session-Management`, `Service-Hardening`, `Protocol-Security`, `Security-Profiles`, `VPN`) needs at least one CWE in `security.cwe`; built-in rules carry no framework tags or categories: related framework controls live only in the checked mapping files under `packages/rules-default/content/frameworks/` (`test/security-metadata.test.ts`)
4. Add a failing and a passing fixture for the rule to the registry in `packages/rules-default/test/fixture-coverage.test.ts`
5. A rule that inspects many entries reports one finding per offending entry, at that entry's line (`locOf()`), not one finding that lists them all
6. A rule that judges an absent setting by the vendor's default records that default and its source in `docs/vendor-defaults.md`

See the [Rule Authoring Guide](docs/RULE_AUTHORING_GUIDE.md).

## Adding Vendor Support

When adding a new vendor:

1. Create the vendor schema in `packages/core/src/parser/vendors/` and register it in `vendorSchemas` (`packages/core/src/parser/vendors/index.ts`)
2. Add helper functions in `packages/core/src/helpers/<vendor>/`
3. Add vendor identifier to the supported vendors list
4. Include test configurations

## Docs snippets

`tests/docs/doc-snippets.test.ts` checks code samples in `README.md`, `docs/RULE_AUTHORING_GUIDE.md` and `packages/docs/content/**/*.mdx`:

- Tag a complete JSON rule or rule file with ```` ```json rule ````, and a bare check object with ```` ```json check ````. Tagged blocks are validated against the JSON rule schema and compiled.
- Lines starting with `sentriflow` in any other code block (shell, YAML, Jenkinsfile) are checked for real CLI flags, valid `-v` vendor ids, file (not directory) positional arguments and `.json` paths for `--json-rules`. Put the file operands before `--json-rules`, which accepts several paths.

## Finishing a rule page

When you add, remove or change a public rule title, run `bun packages/reports/scripts/generate-rule-titles.ts` and commit the updated `packages/reports/src/public-rule-titles.ts`. The executive and anonymised reports use public titles so they can omit text supplied by custom packs.

Every rule has a page on the website, built from the rule itself, its example and a content file at `packages/rules-default/content/rules/<RULE-ID>.yaml`. A page is indexable by search engines only when it has a title, a "why it matters" paragraph with its source and a `checked` record, and both a failing and a passing example. Otherwise the page is marked `noindex`.

A content file holds these keys (unknown keys are errors):

```yaml
title: Telnet must be disabled on VTY lines   # at most 90 characters, no trailing full stop
checks: |
  What the rule looks at, in plain text.

  Paragraphs are separated by a blank line; put commands in `backticks`.
why: |                                       # published only with a `checked` record
  Why the setting matters, in plain text.
sources:                                      # https:// only; required when `why` is present
  - title: Cisco IOS hardening guide
    url: https://example.com/guide
checked:                                      # added by the reviewer, not the author: when the claim was checked, and against which source
  against: https://example.com/guide          # must be one of the sources urls
  date: 2026-12-01                            # YYYY-MM-DD
topic: remote-access                          # optional, kebab-case
knownIssue: This rule currently never reports a finding.   # optional plain text, shown as a warning on the page
```

`knownIssue` is for a rule that does not yet do what it should (for example, it never reports a finding): the page shows the text in a warning box and the catalogue tags the row "(known issue)". The rule keeps its page. A file may hold only comments; it is read as empty. `vendors.yaml` and `removed-rules.yaml` in the same folder describe the platforms and the rules that were removed. `tests/site-data/content.test.ts` checks every file, and the error names the file and the key.

The `checked` record is added by the reviewer of the pull request, not by its author: the reviewer opens the source, confirms that every sentence of `why` is supported by it, and adds `checked` with that source's url and the date. An author leaves `checked` out; the page stays `noindex` until a reviewer adds it.

A page is written in SentriFlow's own words: its `title`, `checks` and `why` share no run of 8 or more words with a cited source, except inside quotation marks with the source named. Before adding `checked`, the reviewer runs `bun scripts/site-data/source-runs.ts <RULE-ID>...` (no ids: every rule with `checked`). It fetches each cited source, or reads a saved copy from `--sources-dir` (`--save` keeps what it fetched), and prints every shared run of 8 or more words with the rule id, its length and the source URL, exiting 1 when there is one. Words in quotation marks or `backticks` do not count, so commands and statement paths are not runs. It needs the network, so CI does not run it.

`checks` and `why` describe the rule's code, so `packages/rules-default/content/fingerprints.json` records two hashes for every rule whose file has either key. `source` is a hash of the rule's source text in `packages/rules-default/src` (the rule object and the module-level helpers in the same file that it names, with CRLF read as LF) and of its JSON definition for a JSON rule. Helpers imported from other files, including `@sentriflow/core` helpers, and the helpers a JSON rule's definition names (`juniper.findStanza`, `hasChildCommand`), are hashed too: by name, following re-exports to the file that defines them, and then what they name in turn, so a change to a shared helper moves the source hash of every rule that uses it. Namespace imports (`import * as`) are not followed; rule sources use none, and `tests/site-data/fingerprints.test.ts` checks that every other import on the way resolves to a definition. `behaviour` is a hash of every result the rule gives (passed or failed, level, lines, node and message) on its own examples, the failing and the passing config of its `RULE_EXAMPLES` entry, and on its vendor's test configurations: every configuration file in `packages/core/test/fixtures`, `packages/rules-default/test/fixtures` and `tests/fixtures/site` that belongs to a vendor the rule names, or to any vendor when the rule is `common`. A file belongs to the vendor that detection names with high confidence, otherwise to the vendor its directory or file name names; a file nothing places makes `bun scripts/site-data/fingerprints.ts` stop and ask for an entry in its `FILE_VENDORS` table. Files under `cisco-asa/` and `cisco-iosxr/` are not read: SentriFlow has no vendor for those platforms. Adding, removing, renaming or editing a test configuration can change the results of the rules that report on it; their pages then count as stale too.

When only the source hash moved, the rule gives the same results on its examples and test configurations as when its page was last read, so no re-read is needed for the behaviour that evidence covers: `bun scripts/site-data/fingerprints.ts` lists the rule under "moved, cleared" and `bun scripts/site-data/fingerprints.ts --write` records it and prints the same list. Behaviour that no example or test configuration reaches can still change under a moved source hash, so two rules apply. A change meant to alter what a rule reports adds an example or a test configuration that shows the new result (or edits one so it does); its page is then flagged. And before a release, run `bun scripts/site-data/fingerprints.ts --since <previous release tag>`, for example `--since cli-v0.17.0` for the release after 0.17.0, to print the "moved, cleared" list since that release (a `--write` in between does not empty it; tags before 0.17.0 hold an older file format and are refused); review the list against the CHANGELOG and re-read every listed page whose rule the release changed on purpose, recording it with `--reread`. When the behaviour hash moved, `tests/site-data/fingerprints.test.ts` fails with "content for <RULE-ID> may be stale": re-read `checks` and `why` against the code, correct them, then record the rule with `bun scripts/site-data/fingerprints.ts --write --reread <RULE-ID>` (several ids separated by commas); `--write` alone keeps the old entry of a stale rule. A rule with no example and no finding on its vendor's test configurations has nothing to compare, so a moved source hash still asks for a re-read; `--evidence` lists these rules, and adding an example for one removes that step. Run `--write` after adding `checks` or `why` to a rule.

To add an example, add the rule's id to `RULE_EXAMPLES` in `packages/rules-default/examples/index.ts` with a failing and a passing config (see "Adding New Rules"). Write it for one of the rule's own platforms, so that `sentriflow -v <platform>` on it prints what the page shows. Examples are published, so they must not name a real network: use IPv4 addresses from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918, IPv6 addresses from RFC 3849 (`2001:db8::/32`), and private AS numbers (64512 to 65534, or 4200000000 to 4294967294). A rule that only judges public AS numbers can use one from the IANA-unallocated block 404381 to 4199999999. `packages/rules-default/test/examples-module.test.ts` checks this; its baseline lists the older examples that still break it and may only shrink.

## Engine checks

**Corpus checks.** Nine proofs run over the fetched corpus (`bun scripts/corpus/fetch.ts` first). The first three, the masking differential of the fourth and the eighth compare an engine change with its base. Point `--root` (or `--base` and `--head`) at any engine checkout, such as a `git archive` copy of the base with `bun install` run in it, and write outputs outside the repository. The invariants check one engine and need no base.

1. Results as written: `bun scripts/corpus/full-results.ts --root <base> --cache .corpus-cache --out <base.jsonl>`, the same with `--root .` and `<head.jsonl>`, then `bun scripts/corpus/diff-results.ts <base.jsonl> <head.jsonl> --fields results`. It passes when it prints `identical`.
2. Trees: the same two files with `--fields tree` (tree hash, warnings, input format).
3. Respacing: `full-results.ts --respace double` (then `tab`, `mixed`) at head, each compared with head as written using `diff-results.ts ... --fields results --respaced`, and with the same respacing at base. Every difference from the text as written must be listed in `scripts/corpus/respace-exceptions.json`.
4. Masking: `bun scripts/corpus/invariants.ts --cache .corpus-cache --only masking` checks that on every line a node starts on, the three masking outputs agree, apart from the differences their design allows (listed in the script). `bun scripts/corpus/mask-diff.ts --base <base> --head . --cache .corpus-cache` checks that no output shows any part of a line that the base masks.
5. Size and coverage: `bun scripts/corpus/invariants.ts --cache .corpus-cache --only size,coverage`.
6. Rule calls: `bun scripts/corpus/rule-calls.ts --root <checkout> --cache .corpus-cache` counts how often rules are called over the corpus (`calls`, `empty`, and the selector-less and config-scope counts), so a change can show that it calls rules no more often than its base; run it on both checkouts and quote the two lines.
7. Scope equivalence: `bun scripts/corpus/rule-calls.ts --root . --cache .corpus-cache --equivalence` also runs every `scope: 'config'` rule on every node, and prints `equivalent: <rules> config-scope rules, <files> files` when each gave the same results as when it ran on every node, or each difference, with exit 1.
8. Every masking path: `bun scripts/corpus/mask-paths.ts --base <base> --head . --cache .corpus-cache` compares what each way a secret leaves the engine shows (masked text and words, secret spans, the value offset, result messages and node ids, both modes of `sanitizeConfig`, the SARIF fingerprint input and, with `--files`, the playground) with the base and exits 1 when any path shows a piece of a line that the base masks; `--files <dir> --generated <n> --seed <n>` adds generated cases.
9. Planted secrets: `bun scripts/corpus/mask-paths.ts --root . --planted <n> --seed <n>` plants secrets in many shapes on every vendor, runs every masking path of the one checkout, and exits 1 when any path shows a planted value that `scripts/corpus/mask-exceptions.json` does not list, or when a listed exception shows nothing any more.

Run `bun scripts/corpus/invariants.ts --cache .corpus-cache` with no `--only` to run all four checks and to catch exceptions that nothing needs any more. The scripts print source ids, paths, rule ids, line numbers and shapes, never configuration text.

Tests in the default run (`bun run test`) measure work, not time. A scaling test counts what the code does at an input size and at four times it, and `expectLinearWork` checks that the larger count is at most 4.5 times the smaller: `countingTree` counts reads of the parsed tree, and `countBuiltinWork` counts the characters and elements that string, regular-expression and array built-ins visit (both in `packages/core/test/helpers/work-counter.ts`). A check that needs a clock goes in a `*.timing.test.ts` file beside its test; CI runs those files in a separate job, one test at a time (`bun run test:timing`). Name test files `*.test.ts`: `tests/scripts/no-stopwatch.test.ts` reports a clock, a time limit on a measured duration or a test timeout under 5 s in any file the default run loads, except the few uses it lists by file and count.

- To compare the speed of two engine checkouts, run `bun install` in each, then `bun scripts/corpus/bench.ts --base <checkout> --head <checkout> --files <dir>`. It loads both engines in one process, times them on each file in turn, and takes each file's best time over several rounds (`--rounds`, default 7). A step fails when the head takes more than `--max-ratio` (default 1.15) times the base; a step whose base time is under `--min-ms` (default 20) is shown but not judged. Exit 1 means a step is slower, exit 2 that it could not measure.
- Quote only the ratios from that table, never the milliseconds, which depend on the machine and its load. On a busy four-core machine, two identical checkouts gave ratios within about 3% of 1 on the repository's fixtures (8% for the index step, which takes about 2 ms); a quiet machine does better.

## Questions?

Open an issue with the `question` label if you need clarification on anything.
