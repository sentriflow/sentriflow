/**
 * Guard: the extension makes no network calls (decision 0004).
 *
 * Licensing, cloud pack downloads and machine binding were removed from the
 * open extension. This test fails if network APIs come back into src/.
 */
import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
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

  test('licensing code is gone', () => {
    expect(existsSync(join(SRC_DIR, 'encryption'))).toBe(false);
    expect(existsSync(join(SRC_DIR, 'providers', 'LicenseTreeProvider.ts'))).toBe(false);
    expect(existsSync(join(SRC_DIR, 'commands', 'license.ts'))).toBe(false);
  });

  test('manifest has no runtime dependencies, licence view or cloud settings', () => {
    const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      contributes: {
        commands: Array<{ command: string }>;
        views: Record<string, Array<{ id: string }>>;
        configuration: { properties: Record<string, unknown> };
      };
    };
    expect(pkg.dependencies ?? {}).toEqual({});
    const commands = pkg.contributes.commands.map((c) => c.command);
    expect(commands.filter((c) => /licen[cs]e|update|reloadPacks|packStatus/i.test(c))).toEqual([]);
    const views = Object.values(pkg.contributes.views).flat().map((v) => v.id);
    expect(views).not.toContain('sentriflowLicense');
    const settings = Object.keys(pkg.contributes.configuration.properties);
    expect(settings.filter((k) => k.startsWith('sentriflow.packs.'))).toEqual([]);
  });
});
