// packages/core/test/secret-line-contexts.test.ts
//
// Every source line takes its secret context from the secret index. Masking is security behaviour: the
// context a line is masked in (SNMP section, nested, all part of another secret's value) comes from one
// walk of the tree, the one the engine and the sanitiser read, and no second walk of the tree is left
// for a reader to fall back on.

import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync } from 'fs';
import { extname, join, relative, sep } from 'path';
import { Glob } from 'bun';
import { isValidVendor } from '../src';
import * as contexts from '../src/engine/secrets/contexts';
import { isWholeLine } from '../src/engine/secrets/contexts';
import { SecretLines } from '../src/engine/secrets/secretIndex';
import { lineContextsOf, parsedDocument } from './helpers/every-path';

const ROOT = join(import.meta.dir, '..', '..', '..');
const FIXTURES = join(import.meta.dir, 'fixtures');

/** The two line-context helpers the index replaced. */
const LEGACY = ['lineSecretContexts', 'nestedSecretLines'] as const;

/** This file, and the source-text guards that check the sanitiser and the package exports name neither. */
const ALLOWED = new Set(['packages/core/test/secret-line-contexts.test.ts', 'packages/core/test/sanitize-index.test.ts', 'packages/core/test/sanitize-config.test.ts']);

const SKIP_DIRS = new Set(['node_modules', 'dist', 'out', 'coverage']);
/** Source, tests and scripts; not release notes, which may tell the history of the helpers. */
const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);

/** Every code file below `dir`, outside build output, dependencies and hidden directories. */
const codeFiles = (dir: string, found: string[] = []): string[] => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) codeFiles(join(dir, entry.name), found);
    } else if (entry.isFile() && CODE_EXTENSIONS.has(extname(entry.name))) {
      found.push(join(dir, entry.name));
    }
  }
  return found;
};

/** Every fixture whose directory names a vendor, as `<vendor>/<file>`. */
const FIXTURE_FILES: ReadonlyArray<{ rel: string; vendor: string; text: string }> = [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })]
  .sort()
  .flatMap((rel) => {
    const vendor = rel.split('/')[0] ?? '';
    return isValidVendor(vendor) ? [{ rel, vendor, text: readFileSync(join(FIXTURES, rel), 'utf8') }] : [];
  });

describe('the legacy line-context helpers are gone', () => {
  test('the contexts module exports neither', () => {
    for (const name of LEGACY) expect({ name, exported: name in contexts }).toEqual({ name, exported: false });
  });

  test('no source, test or script names either', () => {
    const files = ['packages', 'scripts', 'tests'].flatMap((dir) => codeFiles(join(ROOT, dir)));
    expect(files.length).toBeGreaterThan(500);
    const found: string[] = [];
    for (const file of files) {
      const rel = relative(ROOT, file).split(sep).join('/');
      if (ALLOWED.has(rel)) continue;
      const source = readFileSync(file, 'utf8');
      for (const name of LEGACY) if (source.includes(name)) found.push(`${rel}: ${name}`);
    }
    expect(found).toEqual([]);
  });
});

describe('the index gives every line a context', () => {
  test('there are fixtures of many vendors', () => {
    expect(FIXTURE_FILES.length).toBeGreaterThan(50);
    expect(new Set(FIXTURE_FILES.map((f) => f.vendor)).size).toBeGreaterThan(10);
  });

  test('every source line has a context; a line a statement starts on is in SNMP and whole as its statements are', () => {
    let walked = 0;
    for (const { rel, vendor, text } of FIXTURE_FILES) {
      const doc = parsedDocument(vendor, text);
      const walk = SecretLines.of(doc);
      const lines = lineContextsOf(doc);
      const count = text.split('\n').length;
      expect({ rel, lines: lines.size }).toEqual({ rel, lines: count });
      for (let i = 0; i < count; i++) {
        const line = doc.startLine + i;
        const context = lines.get(line);
        expect({ rel, line, has: context !== undefined }).toEqual({ rel, line, has: true });
        const nodes = walk.nodesOn(line);
        if (nodes.length === 0) {
          // a line no statement starts on is read as it stands
          expect({ rel, line, context }).toEqual({ rel, line, context: {} });
          continue;
        }
        walked++;
        const scopes = nodes.map((node) => walk.scopeOf(node));
        // SNMP when any statement on the line is; whole when all are, or one continues a value from above
        const expected = { snmp: scopes.some((scope) => scope?.snmp === true), whole: isWholeLine(scopes) };
        expect({ rel, line, snmp: context?.snmp === true, whole: context?.whole === true }).toEqual({ rel, line, ...expected });
        expect({ rel, line, nested: typeof context?.nested }).toEqual({ rel, line, nested: 'boolean' });
      }
    }
    expect(walked).toBeGreaterThan(1000);
  });
});
