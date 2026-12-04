# Licensing

SentriFlow is open source. All code in this repository, including every rule, is licensed under Apache-2.0.

## This Repository

All code in this repository is licensed under the **Apache License 2.0**.

```
Copyright 2025 SentriFlow Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
```

See [LICENSE](LICENSE) for the full text.

## Package Breakdown

| Package | License | Description |
|---------|---------|-------------|
| `@sentriflow/core` | Apache-2.0 | Core scanning engine, parser, rule engine |
| `@sentriflow/cli` | Apache-2.0 | Command-line interface |
| `@sentriflow/rules-default` | Apache-2.0 | Default validation rules (bundled in the CLI and VS Code extension; not published to npm) |
| `sentriflow-vscode` | Apache-2.0 | VS Code extension |

## Rules

| Type | License | Notes |
|------|---------|-------|
| Built-in rules (`packages/rules-default`) | Apache-2.0 | Every check, with its severity, description, remediation and security metadata |
| Custom JSON/TypeScript rules | Your choice | You own your rules |

## Scope

All rule logic is open source and everything in this repository is Apache-2.0, except the shared device configs described below. Rules carry no framework tags; the related NIST CSF 2.0 and PCI DSS v4.0.1 controls are published in `packages/rules-default/content/frameworks/`. `nist-csf.yaml` quotes NIST CSF 2.0 subcategory ids and statements from NIST CSWP 29, a NIST publication. In `pci-dss.yaml`, the requirement numbers are those of PCI DSS v4.0.1, a PCI Security Standards Council publication, and the requirement titles are SentriFlow's own short labels.

## Shared Device Configs

Files under `tests/fixtures/community/` are device configurations shared through the share-config issue form and are released under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/), not Apache-2.0. The contributor releases each one under CC0 1.0 on the form; no attribution is required, so no contributor name is stored. See [docs/config-intake.md](docs/config-intake.md).

## Contributions

Contributions are accepted under Apache-2.0 (inbound equals outbound) with a Developer Certificate of Origin sign-off (`git commit -s`). There is no contributor licence agreement. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Third-Party Dependencies

This project uses third-party open-source libraries. See `package.json` files in each package for dependency lists. All dependencies are compatible with Apache-2.0.

## Questions

For licensing questions, open an issue with the `licensing` label.
