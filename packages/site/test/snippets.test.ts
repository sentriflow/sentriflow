/** readSnippet against the docs MDX files it reads (CRLF on disk, LF out). */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { readSnippet, type SnippetName } from '../src/lib/snippets';

const REPO = resolve(import.meta.dir, '..', '..', '..');
const INTEGRATIONS = join(REPO, 'packages', 'docs', 'content', 'integrations');

/** The fence after a marker, found independently of readSnippet: the raw bytes, split on CRLF. */
function fenceAfter(file: string, name: string): { info: string; body: string } {
  const raw = readFileSync(join(INTEGRATIONS, file), 'utf8');
  expect(raw).toContain('\r\n'); // the docs files are CRLF; the markers are too
  const lines = raw.split('\r\n');
  const at = lines.indexOf(`{/* site-snippet:${name} */}`);
  expect(at).toBeGreaterThanOrEqual(0);
  const end = lines.indexOf('```', at + 2);
  return { info: (lines[at + 1] ?? '').slice(3), body: lines.slice(at + 2, end).join('\n') };
}

const CASES: Array<{ name: SnippetName; file: string; lang: string; fileName: string }> = [
  { name: 'github-actions', file: 'github-actions.mdx', lang: 'yaml', fileName: '.github/workflows/sentriflow.yml' },
  { name: 'gitlab-ci', file: 'gitlab-ci.mdx', lang: 'yaml', fileName: '.gitlab-ci.yml' },
  { name: 'pre-commit', file: 'docker-pre-commit.mdx', lang: 'yaml', fileName: '.pre-commit-config.yaml' },
  { name: 'docker', file: 'docker-pre-commit.mdx', lang: 'bash', fileName: 'Terminal' },
];

describe('readSnippet', () => {
  test.each(CASES)('$name returns the exact fence text of the MDX, with LF endings', ({ name, file, lang, fileName }) => {
    const snippet = readSnippet(name);
    const raw = fenceAfter(file, name);
    expect(snippet.text).toBe(raw.body);
    expect(snippet.text).not.toContain('\r');
    expect(snippet.text.length).toBeGreaterThan(0);
    expect(snippet.lang).toBe(lang);
    expect(snippet.file).toBe(fileName);
    if (name !== 'docker') expect(raw.info).toContain(`filename="${fileName}"`);
  });

  test('the github-actions workflow uses the action at v0', () => {
    expect(readSnippet('github-actions').text).toContain('uses: sentriflow/sentriflow@v0');
  });

  test('the pre-commit rev is a tag that exists (cli-vX.Y.Z)', () => {
    const rev = /^\s*rev:\s*(\S+)/m.exec(readSnippet('pre-commit').text)?.[1];
    expect(rev).toMatch(/^cli-v\d+\.\d+\.\d+$/);
  });

  test('the docker snippet is the one-line run command', () => {
    expect(readSnippet('docker').text).toBe('docker run --rm -v "${PWD}:/work" ghcr.io/sentriflow/cli -D configs/ -R -f human');
  });
});
