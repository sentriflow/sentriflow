# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub private
vulnerability reporting: use **Report a vulnerability** on the repository's
[Security tab](https://github.com/sentriflow/sentriflow/security/advisories/new).
Do not open a public issue, discussion or pull request for a suspected
vulnerability.

Include a description of the issue, the affected package and version, and
steps or a proof of concept to reproduce it.

SentriFlow is maintained by a small team, so these are the terms we can
honestly commit to:

- We acknowledge reports within 5 business days.
- Fixes are made for the latest minor version only.
- Disclosure is coordinated through a GitHub security advisory, published
  once a fixed release is available. We credit reporters who wish to be
  credited.

## Trust Model

SentriFlow analyses network device configurations. The **configuration files
being scanned are untrusted input**: parsing and checking them must never
execute code or access anything beyond the files you asked to scan.

**Rules, rule packs and configuration files that contain code are trusted
code**, in the same way as ESLint plugins or a `webpack.config.js`. Only load
them from sources you trust. This covers:

| Input | Trust level | Notes |
|-------|-------------|-------|
| Device configurations being scanned | Untrusted | Parsed as text; never executed |
| JSON rules (`.json`), including `expr` checks | Restricted | `expr` uses a small expression language (see below); no JavaScript is executed |
| TypeScript / JavaScript rule files and rule-pack modules (`--rules`, `--pack`, config `rules`/`rulePacks`) | **Trusted code** | Loaded with `import()` and run with full Node.js / Bun privileges |
| `sentriflow.config.{js,ts}` and `.sentriflowrc.{js,ts}` | **Trusted code** | Discovered from the working directory and its parents and loaded with `import()`. Do not run the CLI inside an untrusted checkout that may contain such a file |
| Encrypted rule packs (`.grpx`, `.grx2`) | **Trusted code** | Rule functions inside a pack are compiled and run in the host process. Encryption and licensing protect pack *distribution*; they are not an isolation boundary |

### JSON rule expressions

`expr` checks in JSON rules (and `custom` checks in declarative rules) are
evaluated by a purpose-built interpreter, not by JavaScript. An expression can
only:

- read `node` (the current configuration node) and its plain data properties;
- call registered helper functions, e.g. `hasChildCommand(node, "shutdown")`
  or `cisco.isTrunkPort(node)`;
- call a fixed allowlist of non-mutating string and array methods
  (`includes`, `startsWith`, `toLowerCase`, `split`, `join`, ...);
- use literals, comparison, arithmetic, logical and conditional operators.

There is no assignment, no function definition, no access to globals or
built-ins, and `__proto__`, `constructor` and `prototype` can never be read.

JSON rules from unknown sources can still be expensive to run: regex patterns
in `match`-style checks are compiled as written, so a pathological pattern can
slow a scan down (ReDoS). Review third-party JSON rules before use.

### Not a sandbox

Earlier documentation described rule execution as sandboxed (SEC-001). Only
JSON `expr` / declarative `custom` expressions are restricted as described
above. Rule functions in TypeScript/JavaScript rules and rule packs run as
ordinary code in the host process.

The per-rule timeout (`RULE_PER_NODE_TIMEOUT_MS`) is a performance guard: it
is measured after a rule returns, so it flags and eventually disables slow
rules but cannot interrupt a synchronous rule that never returns.

## Supported Versions

Security fixes are released for the latest minor version of each
`@sentriflow/*` package and the SentriFlow VS Code extension.
