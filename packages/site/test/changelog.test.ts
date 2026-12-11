import { expect, test } from 'bun:test';
import { parseChangelog } from '../src/lib/changelog';

test('read only published sections, even with CRLF, same-day releases and headings inside code', () => {
  const text = [
    '# Changelog', '## [Unreleased]', '- Future change',
    '## [1.1.0] - 2026-10-05', '### Fixed', '- **Fix** `<port>` & settings',
    '```text', '## [9.9.9] - 2026-12-01', '```',
    '## [1.0.0] - 2026-10-05', '- <script>unsafe()</script>', '- ![pixel](https://example.org/pixel)',
  ].join('\r\n');
  const releases = parseChangelog(text);
  expect(releases.map((r) => r.version)).toEqual(['1.1.0', '1.0.0']);
  expect(releases[0]?.date).toBe('2026-10-05');
  expect(releases[0]?.html).toContain('<strong>Fix</strong> <code>&lt;port&gt;</code> &amp; settings');
  expect(releases[0]?.html).toContain('<h3>Fixed</h3>');
  expect(releases[0]?.html).not.toContain('Future change');
  expect(releases[1]?.html).not.toMatch(/<script|<img/);
});

test('reject ambiguous release IDs, bad dates, missing notes and an empty feed', () => {
  const release = '## [1.2.3] - 2026-01-01\n- Fix one\n';
  for (const invalid of [release + release, release.replace('01-01', '02-30'), '## [1.2.3] - 2026-01-01', '## [Unreleased]', '## [1.2.3] - yesterday\n- Fix']) {
    expect(() => parseChangelog(invalid)).toThrow(/CHANGELOG/);
  }
});

test('flag-off release notes keep historical wording and formatting without live framework links', () => {
  const source = [
    '## [1.0.0] - 2026-01-01',
    'See [**Related controls**](/frameworks/nist-csf/), [PCI](../frameworks/pci-dss/),',
    '[index](https://www.sentriflow.com.au/frameworks/), and [example](https://example.org/frameworks/).',
    'Historical path: `/frameworks/`',
  ].join('\n');
  const html = parseChangelog(source, false)[0]?.html;
  expect(html).toContain('See <strong>Related controls</strong>, PCI,');
  expect(html).toContain('index, and <a href="https://example.org/frameworks/">example</a>');
  expect(html).toContain('<code>/frameworks/</code>');
  expect(parseChangelog(source, true)[0]?.html).toContain('href="/frameworks/nist-csf/"');
});
