/**
 * Guard: the extension makes no network calls.
 *
 * This test fails if network APIs come back into src/.
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const PKG_DIR = join(import.meta.dir, '..');
const SRC_DIR = join(PKG_DIR, 'src');

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

const NETWORK_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['fetch(', /\bfetch\s*\(/],
  ['https.request / http.request / .get', /\bhttps?\s*\.\s*(request|get)\s*\(/],
  ['http(s) module import', /(from\s+|require\s*\(\s*)['"](node:)?https?['"]/],
  ['axios', /\baxios\b/],
  ['XMLHttpRequest', /\bXMLHttpRequest\b/],
  ['WebSocket', /\bWebSocket\b/],
  ['net/tls sockets', /(from\s+|require\s*\(\s*)['"](node:)?(net|tls|dgram)['"]/],
];

describe('VS Code extension makes no network calls', () => {
  const files = walk(SRC_DIR).filter((f) => /\.(ts|js|mjs|cjs)$/.test(f));

  test('source tree is not empty', () => {
    expect(files.length).toBeGreaterThan(10);
  });

  test.each(NETWORK_PATTERNS.map(([name, re]) => [name, re] as const))(
    'no %s in src/',
    (_name, re) => {
      const hits = files.flatMap((f) =>
        readFileSync(f, 'utf8')
          .split(/\r?\n/)
          .map((line, i) => ({ line, i }))
          .filter(({ line }) => re.test(line))
          .map(({ line, i }) => `${relative(PKG_DIR, f)}:${i + 1}: ${line.trim()}`)
      );
      expect(hits).toEqual([]);
    }
  );

  test('manifest has no runtime dependencies', () => {
    const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
    };
    expect(pkg.dependencies ?? {}).toEqual({});
  });
});
