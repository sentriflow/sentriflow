/** readSnippet against the docs MDX files it reads (CRLF on disk, LF out). */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { readCiSnippet, readGithubLogSnippet, readSnippet, type SnippetName } from '../src/lib/snippets';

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
  { name: 'github-consistency', file: 'github-actions.mdx', lang: 'yaml', fileName: '.github/workflows/sentriflow-consistency.yml' },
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

  test('the github-actions workflow uses the published CLI release tag', () => {
    expect(readSnippet('github-actions').text).toContain('uses: sentriflow/sentriflow@cli-v0.23.1');
  });

  test('the GitLab workflow installs the same published CLI version', () => {
    expect(readSnippet('gitlab-ci').text).toContain('npm install -g @sentriflow/cli@0.23.1\n');
  });

  test('the pre-commit rev is a tag that exists (cli-vX.Y.Z)', () => {
    const rev = /^\s*rev:\s*(\S+)/m.exec(readSnippet('pre-commit').text)?.[1];
    expect(rev).toBe('cli-v0.23.1');
    expect(readSnippet('pre-commit').text).toContain('entry: npx -y @sentriflow/cli@0.23.1');
  });

  test('the docker snippet is the one-line run command', () => {
    expect(readSnippet('docker').text).toBe('docker run --rm -v "${PWD}:/work" ghcr.io/sentriflow/cli:0.23.1 -D configs/ -R -f human');
  });
});

test('the consistency workflow pins the launch release and keeps the policy gate active with JSON output', () => {
  const { text } = readSnippet('github-consistency');
  expect(text).toContain('uses: sentriflow/sentriflow@cli-v0.27.0');
  expect(text).toContain('path: configs/access/');
  expect(text).toContain('format: json');
  expect(text).toContain("upload-sarif: 'false'");
  expect(text).toContain('fail-on: never');
  expect(text).toContain('--consistency-policy policies/access.json');
  expect(text).not.toContain('changed-only');
});

describe('readCiSnippet', () => {
  test('uses published engine versions for each distribution', () => {
    const engine = { version: '0.24.0', tag: 'cli-v0.24.0' };
    const github = readCiSnippet('github-actions', engine).text;
    expect(github).toContain('uses: sentriflow/sentriflow@cli-v0.24.0');
    expect(github).toContain("version: '0.24.0'");
    expect(github.match(/actions: read/g)).toHaveLength(1);
    expect(github).toContain('security-events: write');
    expect(readCiSnippet('gitlab-ci', engine).text).toContain('npm install -g @sentriflow/cli@0.24.0\n');
    const hook = readCiSnippet('pre-commit', engine).text;
    expect(hook).toContain('rev: cli-v0.24.0\n');
    expect(hook).toContain('entry: npx -y @sentriflow/cli@0.24.0');
    expect(hook.match(/entry:/g)).toHaveLength(1);
    expect(readCiSnippet('docker', engine).text).toContain('ghcr.io/sentriflow/cli:0.24.0 -D configs/ -R -f human');
  });

  test('uses the published docs examples when the engine is an untagged checkout', () => {
    const engine = { version: '0.23.1' };
    for (const name of ['github-actions', 'gitlab-ci', 'pre-commit', 'docker'] as const) {
      expect(readCiSnippet(name, engine)).toEqual(readSnippet(name));
    }
  });
});

test('the GitHub log workflow pins the CLI and runs without SARIF upload permissions', () => {
  const { text } = readGithubLogSnippet({ version: '0.23.1', tag: 'cli-v0.23.1' });
  expect(text).toContain('contents: read');
  expect(text).not.toContain('actions: read');
  expect(text).not.toContain('security-events: write');
  expect(text).toContain("version: '0.23.1'");
  expect(text).toContain('format: human');
  expect(text).toContain("upload-sarif: 'false'");
});
