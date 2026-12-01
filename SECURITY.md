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
| CLI plugins (`SENTRIFLOW_PLUGINS`, `@sentriflow/licensing/cli`) and the packs they load | **Trusted code** | Like the config file: every module named in `SENTRIFLOW_PLUGINS` is loaded with `import()` before the command line is parsed and runs with full Node.js / Bun privileges. Only list plugins you trust. Pack formats a plugin handles (for example encrypted packs) run in the host process; encryption protects pack *distribution*, not the host |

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
Helpers receive and return only primitives and plain data (configuration
nodes, arrays, plain objects); module objects and other host objects never
reach an expression.

#### Resource limits

Rules cannot execute host code. Limits on the time and memory a rule can
consume are **best-effort**: they bound the known amplification paths, but
JSON rules from unknown sources should still be reviewed before use.

Each evaluation of an expression runs under a budget:

| Limit | Value |
|-------|-------|
| Expression length | 1,000 characters |
| Nesting depth | 64 levels |
| AST node evaluations | 10,000 |
| Length of any string the expression builds (`+`, `join`, `toUpperCase`, ...) | 65,536 characters |
| Length of any array the expression builds (`split`, `slice`) | 10,000 items |
| Work units (string building, method calls and helper calls, charged by input and result size; searches by receiver length x needle length) | 10,000,000 |

Sizes are checked before the allocation where possible.

A rule whose evaluation fails, because it exceeds the budget, hits a runtime
error (for example reading a property of `undefined`) or calls a helper that
throws, has no pass/fail answer. It is never treated as passed or failed,
whatever `and` / `or` / `not` conditions surround it: SentriFlow reports an
error-level finding for that rule and node, with the message
`<rule id>: rule evaluation aborted (<reason>); result unknown`. A legitimate
rule can hit the budget on an unusual configuration, for example an
expression that copies the children of a section with more than 10,000 lines
(`node.children.slice(0)`); the aborted finding makes that visible instead of
hiding a possible violation.

Helpers are trusted code from this repository and bound their own work (for
example, port-range expansion is clamped to 0-65535 and to 65,536 entries).

#### Rule authoring errors

Problems that do not depend on the configuration are reported when the rule
is loaded, not on every node: an invalid or unsafe regex, an unsupported regex
flag, an unknown helper, an invalid expression or an unknown check type. The
validator reports them, and compiling such a rule raises `RuleCompileError`
naming the rule and the failing check.

#### Regular expressions in rules

Regex patterns in `match`, `not_match` and `child_matches` checks are written
by the rule author and run against every candidate configuration line, so a
pathological pattern can make a scan very slow (ReDoS). SentriFlow rejects:

- patterns longer than 500 characters;
- patterns with an obvious nested quantifier: a group containing `+`, `*` or
  `{n,}` that is itself repeated with `+`, `*` or `{n,m}`, such as `(a+)+`,
  `(?:\w+\s?)*` or `(a+){2,}`;
- flags other than `i`, `m`, `s` and `u` (`g` and `y` make matching stateful).

The validator reports such patterns, and the compiler rejects them when the
rule is loaded, so a rule that skipped validation cannot use them either. This is a heuristic, not a proof of safety:
other catastrophic patterns, such as overlapping alternation (`(a|aa)+`) or
adjacent overlapping quantifiers (`\s*\s*\s*$`), are not detected. Review
regex patterns in third-party rules before use.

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
