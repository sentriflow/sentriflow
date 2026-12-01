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
| `@sentriflow/rules-default` | Apache-2.0 | Default validation rules |
| `sentriflow-vscode` | Apache-2.0 | VS Code extension |
| `@sentriflow/licensing` | Proprietary | Cloud licensing (not in this repo) |

## Rules

| Type | License | Notes |
|------|---------|-------|
| Built-in rules (`packages/rules-default`) | Apache-2.0 | Every check, with its severity, description, remediation and security metadata |
| Custom JSON/TypeScript rules | Your choice | You own your rules |
| Encrypted rule packs (`.grx2`, `.grpx`) | Set by the pack author | A delivery format for private content, such as customer-specific rules |

## Open Core

All rule logic is open source. Kept outside this repository, and not open source, are only:

- framework control mappings (which rule maps to which NIST CSF, PCI DSS or CIS control), kept as a data overlay keyed by rule ID;
- evidence and report generation built on those mappings;
- services, such as customer-specific rules, configuration audits and support.

## Contributions

Contributions are accepted under Apache-2.0 (inbound equals outbound) with a Developer Certificate of Origin sign-off (`git commit -s`). There is no contributor licence agreement. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Third-Party Dependencies

This project uses third-party open-source libraries. See `package.json` files in each package for dependency lists. All dependencies are compatible with Apache-2.0.

## Questions

For licensing questions, open an issue with the `licensing` label or contact us at the commercial site.
