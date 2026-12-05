// Doc tests: code samples in the documentation must match the real schema and CLI.
//
// Conventions (see "Docs snippets" in CONTRIBUTING.md):
//   ```json rule    a complete rule file ({ version, rules }) or a single rule
//   ```json check   a bare check object (wrapped in a stub rule)
//   ```bash         lines starting with `sentriflow ` have every flag checked
//                   against the options declared in packages/cli/index.ts

import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { getAvailableVendors } from '../../packages/core/src/parser/vendors';
import { compileJsonRule, validateJsonRuleFile } from '../../packages/core/src/json-rules';

const ROOT = join(import.meta.dir, '..', '..');

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

const docFiles = [
  join(ROOT, 'README.md'),
  join(ROOT, 'docs', 'RULE_AUTHORING_GUIDE.md'),
  ...walk(join(ROOT, 'packages', 'docs', 'content')).filter((f) => f.endsWith('.mdx')),
];

interface Block {
  file: string;
  line: number;
  lang: string;
  tags: string[];
  body: string;
}

function extractBlocks(file: string): Block[] {
  const lines = readFileSync(file, 'utf8').replace(/\r\n/g, '\n').split('\n');
  const blocks: Block[] = [];
  let open: { info: string; start: number; body: string[] } | null = null;
  lines.forEach((text, i) => {
    const m = /^\s*```(.*)$/.exec(text);
    if (!m) {
      open?.body.push(text);
      return;
    }
    if (open) {
      const [lang = '', ...rest] = open.info.trim().split(/\s+/);
      blocks.push({
        file: relative(ROOT, file),
        line: open.start,
        lang,
        tags: rest,
        body: open.body.join('\n'),
      });
      open = null;
    } else {
      open = { info: m[1] ?? '', start: i + 1, body: [] };
    }
  });
  return blocks;
}

const blocks = docFiles.flatMap(extractBlocks);

describe('JSON rule examples in docs', () => {
  const examples = blocks.filter(
    (b) => b.lang === 'json' && (b.tags.includes('rule') || b.tags.includes('check'))
  );

  test('at least one tagged example exists', () => {
    expect(examples.length).toBeGreaterThan(0);
  });

  for (const b of examples) {
    test(`${b.file}:${b.line} validates and compiles`, () => {
      const parsed: unknown = JSON.parse(b.body);
      let file: unknown;
      if (b.tags.includes('check')) {
        file = {
          version: '1.0',
          rules: [
            {
              id: 'DOC-CHECK-001',
              metadata: { level: 'info', obu: 'Docs', owner: 'Docs' },
              check: parsed,
            },
          ],
        };
      } else if (typeof parsed === 'object' && parsed !== null && 'rules' in parsed) {
        file = parsed;
      } else {
        file = { version: '1.0', rules: [parsed] };
      }
      const result = validateJsonRuleFile(file);
      expect(result.errors.map((e) => `${e.path}: ${e.message}`)).toEqual([]);
      expect(result.valid).toBe(true);
      const rules = (file as { rules: Parameters<typeof compileJsonRule>[0][] }).rules;
      for (const rule of rules) {
        expect(() => compileJsonRule(rule)).not.toThrow();
      }
    });
  }
});

describe('sentriflow commands in docs use real flags', () => {
  const cliSource = readFileSync(join(ROOT, 'packages', 'cli', 'index.ts'), 'utf8');
  const known = new Set<string>(['--help', '-h', '--version', '-V']);
  /** flag -> 'one' (takes a value) | 'many' (variadic); absent = boolean */
  const takesValue = new Map<string, 'one' | 'many'>();
  for (const m of cliSource.matchAll(/\.option\(\s*'([^']+)'/g)) {
    const def = m[1] ?? '';
    const arity = /<[^>]*\.\.\.>/.test(def) ? 'many' : /<[^>]*>/.test(def) ? 'one' : undefined;
    for (const flag of def.matchAll(/(--?[A-Za-z][\w-]*)/g)) {
      if (!flag[1]) continue;
      known.add(flag[1]);
      if (arity) takesValue.set(flag[1], arity);
    }
  }
  /** Flags of `sentriflow sanitize` (its own and the root options it reads). */
  const SANITIZE_FLAGS = new Set(['--keep-text', '-q', '--quiet', '-v', '--vendor', '--allow-external']);

  /** Join `\` continuations and drop comments/pipes/redirects, keeping the sentriflow part. */
  function commandsIn(body: string): string[] {
    const joined = body.replace(/\\\n\s*/g, ' ');
    return joined
      .split('\n')
      .map((l) => l.trim().replace(/^\$\s+/, ''))
      // allow shell wrappers such as `sh 'sentriflow ...'`, `run: sentriflow ...`, `- sentriflow ...`
      .map((l) => l.replace(/^(?:-\s+)?(?:(?:sh|run|script|bat)[:\s]+)?['"]?/, ''))
      .filter((l) => /^sentriflow\s/.test(l))
      .map((l) =>
        l
          .replace(/\$\{\{[^}]*\}\}/g, '$X')
          .replace(/"[^"]*"|'[^']*'/g, '""')
          .split(/\s(?:\||>|>>|2>|&&|\|\||;|#)/)[0]!
      );
  }

  // Any non-JSON/TS block: shell, Jenkinsfile (groovy), YAML pipelines, Dockerfiles.
  const cmdBlocks = blocks.filter((b) => !['json', 'typescript', 'ts', 'tsx', 'javascript'].includes(b.lang));
  const commands = cmdBlocks.flatMap((b) =>
    commandsIn(b.body).map((cmd) => ({ where: `${b.file}:${b.line}`, cmd }))
  );

  test('at least one command is checked', () => {
    expect(commands.length).toBeGreaterThan(0);
  });

  for (const { where, cmd } of commands) {
    const tokens = cmd.split(/\s+/).slice(1);
    if (tokens[0] === 'version') {
      test(`${where}: ${cmd}`, () => {
        expect(tokens.slice(1)).toEqual([]);
      });
      continue;
    }
    if (tokens[0] === 'sanitize') {
      test(`${where}: ${cmd}`, () => {
        const flags = tokens.filter((t) => /^--?[A-Za-z]/.test(t)).map((t) => t.replace(/=.*$/, ''));
        expect(flags.filter((f) => !SANITIZE_FLAGS.has(f))).toEqual([]);
        const vi = tokens.findIndex((t) => t === '-v' || t === '--vendor');
        const vendor = vi >= 0 ? tokens[vi + 1] : undefined;
        if (vendor && !vendor.startsWith('$')) expect(['auto', ...getAvailableVendors()]).toContain(vendor);
      });
      continue;
    }
    test(`${where}: ${cmd}`, () => {
      const flags = tokens
        .filter((t) => /^--?[A-Za-z]/.test(t))
        .map((t) => t.replace(/=.*$/, ''));
      const unknown = flags.filter((f) => !known.has(f));
      expect(unknown).toEqual([]);
      // Positional arguments must be files: directories need -D, and --json-rules takes files.
      const positional: string[] = [];
      const jsonRules: string[] = [];
      for (let i = 0; i < tokens.length; i++) {
        const t = tokens[i] ?? '';
        const arity = takesValue.get(t);
        if (arity === 'one') i++;
        else if (arity === 'many') {
          while (i + 1 < tokens.length && !(tokens[i + 1] ?? '').startsWith('-')) {
            if (t === '--json-rules') jsonRules.push(tokens[i + 1] ?? '');
            i++;
          }
        } else if (!t.startsWith('-')) positional.push(t);
      }
      expect(positional.filter((p) => p.endsWith('/'))).toEqual([]);
      expect(jsonRules.filter((p) => !p.endsWith('.json'))).toEqual([]);
      const vi = tokens.findIndex((t) => t === '-v' || t === '--vendor');
      const vendor = vi >= 0 ? tokens[vi + 1] : undefined;
      if (vendor && !vendor.startsWith('$')) expect(['auto', ...getAvailableVendors()]).toContain(vendor);
    });
  }
});
