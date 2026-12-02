/**
 * Node.js 22 is the minimum runtime (decision 0017): the npm packages declare
 * it, the CLI bundle targets it, every workflow and the GitHub Action set up
 * Node 22 or later, and docs and CI examples do not name an older line.
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dir, '..');
const NODE_FLOOR = 22;

function read(path: string): string {
  return readFileSync(join(root, path), 'utf-8').replace(/\r\n/g, '\n');
}

function files(dir: string, ext: RegExp): string[] {
  const out: string[] = [];
  for (const name of readdirSync(join(root, dir))) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const rel = join(dir, name);
    if (statSync(join(root, rel)).isDirectory()) out.push(...files(rel, ext));
    else if (ext.test(name)) out.push(rel);
  }
  return out;
}

/** Major versions a workflow or action sets up: `node-version: '22'` and `node: [22, 24]` matrices. */
function nodeVersions(yml: string): number[] {
  const versions: number[] = [];
  for (const m of yml.matchAll(/^\s*node-version:\s*['"]?(\d+)/gm)) versions.push(Number(m[1]));
  for (const m of yml.matchAll(/^\s*node(?:-version)?:\s*\[([^\]]*)\]/gm)) {
    for (const v of (m[1] ?? '').split(',')) versions.push(Number(v.trim().replace(/['"]/g, '')));
  }
  return versions;
}

describe('Node.js 22 minimum (decision 0017)', () => {
  test.each(['cli', 'core', 'rules-default'])('@sentriflow/%s declares engines.node >=22', (pkg) => {
    const json = JSON.parse(read(`packages/${pkg}/package.json`)) as { engines?: { node?: string } };
    expect(json.engines?.node).toBe(`>=${NODE_FLOOR}`);
  });

  test('the CLI bundle targets Node 22', () => {
    expect(read('packages/cli/build.mjs')).toContain(`target: 'node${NODE_FLOOR}'`);
  });

  const ymls = ['action.yml', ...files('.github/workflows', /\.ya?ml$/)];
  test.each(ymls)('%s sets up Node 22 or later', (path) => {
    const yml = read(path);
    const versions = nodeVersions(yml);
    if (yml.includes('actions/setup-node')) expect(versions.length).toBeGreaterThan(0);
    for (const v of versions) expect(v).toBeGreaterThanOrEqual(NODE_FLOOR);
  });

  test('CI runs the CLI bundle under Node 22', () => {
    expect(nodeVersions(read('.github/workflows/ci.yml'))).toContain(NODE_FLOOR);
  });

  const OLD = '(?:1\\d|20)';
  const stale = [
    new RegExp(`node:${OLD}\\b`, 'i'),
    new RegExp(`node-version:\\s*['"]?${OLD}\\b`, 'i'),
    new RegExp(`NODE_VERSION:\\s*['"]?${OLD}\\b`),
    new RegExp(`(?:versionSpec|nodeVersion):\\s*['"]?${OLD}\\.x`),
    new RegExp(`NodeJS-${OLD}\\b`),
    new RegExp(`Node(?:\\.js)?\\*{0,2}\\s+(?:v)?${OLD}(?:\\+|\\.x|\\.0| or)`, 'i'),
    new RegExp(`Node\\.js\\*{0,2}\\s*\\|\\s*${OLD}\\.`),
  ];
  /** "18.x or higher" next to a mention of Node (a link may sit between them). */
  const staleOrLater = new RegExp(`\\b${OLD}(?:\\.x|\\.0\\.0)?\\+?\\s+or\\s+(?:higher|later|newer)`, 'i');
  const docs = [
    'README.md',
    '.pre-commit-hooks.yaml',
    ...files('packages', /^(README|CONTRIBUTING)\.md$/),
    ...files('docs', /\.md$/),
    ...files('packages/docs/content', /\.mdx?$/),
  ];
  test('docs and CI examples name Node 22 or later', () => {
    const hits: string[] = [];
    for (const path of docs) {
      read(path)
        .split('\n')
        .forEach((line, i) => {
          const old = stale.some((re) => re.test(line)) || (/node/i.test(line) && staleOrLater.test(line));
          if (old) hits.push(`${path}:${i + 1}: ${line.trim()}`);
        });
    }
    expect(hits).toEqual([]);
  });
});
