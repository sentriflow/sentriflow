# Community configs

Sanitised device configs that people shared through the
[share-config issue form](../../../.github/ISSUE_TEMPLATE/share-config.yml) and a maintainer accepted
(decision 0024). They are test data for the parser and the rules: the corpus run reads this folder as
the `community` source (`scripts/corpus/corpus.json`), and the sanitiser parity check reads it too.

## Licence

Every file in this folder is released under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/),
as the contributor confirmed on the form. CC0 needs no attribution, so no contributor name is stored.
The rest of the repository is Apache-2.0; see [LICENSING.md](../../../LICENSING.md).

## Layout

- `<vendor-id>/<issue-number>.cfg`: the config as it was pasted in the issue, with LF line endings
  and one final newline. The vendor id is one of `packages/rules-default/content/vendors.yaml`.
- `index.json`: one entry per file, sorted by `file`:

  ```json
  { "file": "vyos/123.cfg", "issue": 123, "vendor": "vyos", "version": "EdgeOS v2.0.9", "license": "CC0-1.0", "accepted": "2026-12-10" }
  ```

Do not add or edit files here by hand. `scripts/intake/accept.ts` writes both the file and its entry,
after its checks; [docs/config-intake.md](../../../docs/config-intake.md) is the whole procedure.
`tests/corpus/community.test.ts` checks that the index and the files agree, that every file is LF text,
that nothing here is a symbolic link (the corpus scripts do not read through one), and that the
sanitiser would replace nothing more in any of them.
