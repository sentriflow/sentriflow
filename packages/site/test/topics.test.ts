import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { publishedTopics, topicExamples } from '../src/lib/topics';
import { repoPath, repoRoot } from '../src/lib/repo';
import { getSiteData } from '../src/lib/data';

const data = getSiteData();
const topics = publishedTopics(data.rules);
const page = (path: string) => readFileSync(join(repoPath('packages/site/dist'), path, 'index.html'), 'utf8');

test('topic pages require a sourced introduction and at least three matching rules', () => {
  expect(topics.map((t) => t.slug).sort()).toEqual(['http-management', 'ssh-service', 'telnet']);
  expect(publishedTopics(data.rules.filter((r) => r.topic === 'telnet').slice(0, 2))).toEqual([]);
  expect(publishedTopics(data.rules.filter((r) => r.topic === 'snmpv3'))).toEqual([]);
  for (const topic of topics) {
    const length = topic.intro.join(' ').trim().split(/\s+/).length;
    expect(length).toBeGreaterThanOrEqual(150);
    expect(length).toBeLessThanOrEqual(300);
    expect(topic.source.url).toStartWith('https://');
  }
});

test('published topics connect to all their rules and platforms, live guides and other topics', () => {
  expect(page('/')).toContain('href="/topics/"');
  for (const topic of topics) {
    const href = `/topics/${topic.slug}/`;
    const html = page(href);
    expect(page('/topics/')).toContain(`href="${href}"`);
    expect(html).toContain('BreadcrumbList');
    expect(html).toContain(`href="${topic.source.url}"`);
    expect(html).toContain('https://docs.sentriflow.com.au/guides/');
    expect(html).toContain(data.corpus.date);
    for (const other of topics.filter((t) => t !== topic)) expect(html).toContain(`href="/topics/${other.slug}/"`);
    const rules = data.rules.filter((r) => r.topic === topic.slug);
    const table = html.split('<tbody>')[1]?.split('</tbody>')[0] ?? '';
    expect([...table.matchAll(/href="\/rules\/([^/]+)\/"/g)].map((m) => m[1])).toEqual(rules.map((r) => r.id));
    for (const rule of rules) expect(page('/rules/' + rule.id)).toContain(`href="${href}"`);
    for (const vendor of data.vendors.filter((v) => rules.some((r) => r.vendors.includes(v.id)))) {
      const examples = topicExamples(rules, vendor.id);
      expect(examples.length).toBeGreaterThan(0);
      expect(page('/vendors/' + vendor.id)).toContain(`href="${href}"`);
      expect(html).toContain(`href="/vendors/${vendor.id}/"`);
      for (const ex of examples) {
        expect(html).toContain(`id="${vendor.id}-${ex.rule.id}-F1"`);
        expect(html).toContain(`id="${vendor.id}-${ex.rule.id}-P1"`);
      }
      if (vendor.tier === 'tier1') {
        for (const rule of rules) {
          const counts = rule.prevalence[vendor.id];
          if (counts && counts.applicableFiles >= data.corpus.minFilesForRate) {
            expect(html).toContain(`${counts.filesFired} of ${counts.applicableFiles}`);
          }
        }
      }
    }
  }
});

test('supplemental platform examples trigger and clear their named rule in the selected CLI', () => {
  const cli = join(process.env['SENTRIFLOW_ENGINE_ROOT'] || repoRoot(), 'packages/cli/index.ts');
  for (const vendor of data.vendors) {
    for (const topic of topics) {
      for (const example of topicExamples(topic.rules, vendor.id)) {
        if (example.rule.examples?.vendor === vendor.id) continue;
        for (const side of ['fail', 'pass'] as const) {
          const run = Bun.spawnSync([process.execPath, cli, '--no-config', '-v', vendor.id, '-f', 'json', '-'], {
            cwd: repoRoot(), stdin: Buffer.from(example[side]),
          });
          expect([0, 1]).toContain(run.exitCode);
          const report = JSON.parse(run.stdout.toString()) as { vendor: { id: string }; results: { ruleId: string; passed: boolean }[] };
          expect(report.vendor.id).toBe(vendor.id);
          const flagged = report.results.some((r) => r.ruleId === example.rule.id && !r.passed);
          expect({ rule: example.rule.id, vendor: vendor.id, flagged }).toEqual({ rule: example.rule.id, vendor: vendor.id, flagged: side === 'fail' });
        }
      }
    }
  }
}, 15_000);
