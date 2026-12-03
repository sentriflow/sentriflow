// The share-config intake workflow (gecko#60 Task 10). Issue bodies are untrusted input from
// strangers: the workflow reads them only from the event file, holds the least token it can, and
// gives the token to its last step alone.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(import.meta.dir, '..', '..');
const WORKFLOW = join(ROOT, '.github', 'workflows', 'share-config-intake.yml');
const GITLEAKS_CONFIG = join(ROOT, 'scripts', 'intake', 'gitleaks.toml');

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  shell?: string;
  with?: Record<string, unknown>;
  env?: Record<string, unknown>;
}
interface Job {
  if?: string;
  'runs-on'?: string;
  permissions?: Record<string, string>;
  'timeout-minutes'?: number;
  env?: Record<string, unknown>;
  steps: Step[];
}
interface Workflow {
  name: string;
  on: { issues?: { types?: string[] } } & Record<string, unknown>;
  permissions?: unknown;
  concurrency?: { group?: string; 'cancel-in-progress'?: boolean };
  env?: Record<string, unknown>;
  jobs: Record<string, Job>;
}

const raw = readFileSync(WORKFLOW, 'utf8');
const wf = Bun.YAML.parse(raw) as Workflow;
const jobs = Object.values(wf.jobs);
const job = jobs[0] as Job;
const steps = job.steps;
const last = steps[steps.length - 1] as Step;

describe('share-config intake workflow', () => {
  test('runs on issue events only, for share-config issues', () => {
    expect(Object.keys(wf.on)).toEqual(['issues']);
    expect(wf.on.issues?.types).toEqual(['opened', 'edited', 'reopened']);
    expect(jobs.length).toBe(1);
    expect(job.if).toBe("contains(github.event.issue.labels.*.name, 'share-config')");
    expect(wf.concurrency).toEqual({ group: 'share-config-${{ github.event.issue.number }}', 'cancel-in-progress': true });
    expect(job['timeout-minutes']).toBe(10);
  });

  test('top-level permissions are empty; the job has contents: read and issues: write only', () => {
    expect(wf.permissions).toEqual({});
    expect(job.permissions).toEqual({ contents: 'read', issues: 'write' });
  });

  test('no expression reads the issue body, title or author; no pull_request_target; no secret but GITHUB_TOKEN', () => {
    expect(raw).not.toMatch(/github\.event\.issue\.(body|title|user)/);
    expect(raw).not.toMatch(/event\.issue\[/);
    expect(raw).not.toMatch(/github\.event\.comment/);
    expect(raw).not.toContain('pull_request_target');
    expect(raw).not.toMatch(/secrets\.(?!GITHUB_TOKEN\b)/);
    expect(raw).not.toMatch(/toJSON\(github/i);
  });

  test('no run block holds an expression: values reach the scripts through env', () => {
    for (const s of steps) if (s.run !== undefined) expect(s.run).not.toContain('${{');
  });

  test('checkout of the default branch without persisted credentials', () => {
    const checkout = steps.find((s) => s.uses?.startsWith('actions/checkout@'));
    expect(checkout).toBeDefined();
    expect(checkout?.with?.['persist-credentials']).toBe(false);
    expect(checkout?.with?.ref).toBe('${{ github.event.repository.default_branch }}');
    expect(steps.indexOf(checkout as Step)).toBe(0);
  });

  test('only the last step has GH_TOKEN, and it runs whatever happened before unless cancelled', () => {
    expect(wf.env).toBeUndefined();
    expect(job.env).toBeUndefined();
    for (const s of steps.slice(0, -1)) {
      expect(s.env?.GH_TOKEN).toBeUndefined();
      expect(JSON.stringify(s)).not.toContain('GH_TOKEN');
      expect(JSON.stringify(s)).not.toContain('github.token');
      expect(JSON.stringify(s)).not.toContain('GITHUB_TOKEN');
    }
    expect(last.env?.GH_TOKEN).toBe('${{ github.token }}');
    expect(last.if).toBe('${{ !cancelled() }}');
    expect(raw.match(/GH_TOKEN:/g)?.length).toBe(1);
  });

  test('the last step renders without the token, comments, and labels; it never closes or deletes', () => {
    const run = last.run ?? '';
    expect(run).toContain('env -u GH_TOKEN bun scripts/intake/comment.ts');
    expect(run).toContain('gh issue comment "$ISSUE" --edit-last --create-if-none --body-file "$RUNNER_TEMP/comment.md"');
    expect(run).toContain('gh issue edit "$ISSUE" --add-label');
    expect(run).toContain('--remove-label');
    expect(raw).not.toMatch(/gh issue (close|delete|lock|transfer|reopen)/);
    expect(raw).not.toMatch(/--(title|body)\b(?!-file)/);
  });

  test('every action is pinned to a commit SHA, with its version in a comment', () => {
    const uses = raw.split('\n').filter((l) => /^\s*(-\s+)?uses:/.test(l));
    expect(uses.length).toBeGreaterThanOrEqual(2);
    for (const line of uses) expect(line).toMatch(/uses: [\w.-]+\/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
    for (const s of steps) if (s.uses) expect(s.uses).toMatch(/@[0-9a-f]{40}$/);
  });

  test('setup-bun gets an exact version and no token', () => {
    const bun = steps.find((s) => s.uses?.startsWith('oven-sh/setup-bun@'));
    expect(String(bun?.with?.['bun-version'])).toMatch(/^\d+\.\d+\.\d+$/);
    expect(bun?.with?.token).toBe('');
  });

  test('installs without lifecycle scripts', () => {
    expect(steps.some((s) => s.run?.trim() === 'bun install --frozen-lockfile --ignore-scripts')).toBe(true);
  });

  test('gitleaks: a pinned 8.x release (8.19 or later) checked against a SHA-256', () => {
    const version = raw.match(/GITLEAKS_VERSION: '?(\d+)\.(\d+)\.(\d+)'?/);
    expect(version).not.toBeNull();
    expect(Number(version?.[1])).toBe(8);
    expect(Number(version?.[2])).toBeGreaterThanOrEqual(19);
    expect(raw).toMatch(/GITLEAKS_SHA256: '?[0-9a-f]{64}'?/);
    const install = steps.find((s) => s.run?.includes('sha256sum'));
    expect(install?.run).toContain('sha256sum --check --strict');
    expect(install?.run).toContain('https://github.com/gitleaks/gitleaks/releases/download/');
  });

  test('the gitleaks command redacts, uses the intake config, and never fails the step on a finding', () => {
    const scan = steps.find((s) => s.run?.includes('gitleaks" dir'));
    const line = (scan?.run ?? '').split('\n').find((l) => l.includes('gitleaks" dir')) ?? '';
    for (const flag of ['--redact', '--config scripts/intake/gitleaks.toml', '--no-banner', '--no-color', '--log-level error', '--exit-code 0', '--report-format json', '--report-path "$RUNNER_TEMP/gitleaks.json"']) {
      expect(line).toContain(flag);
    }
    expect(line).not.toMatch(/--verbose|-v\b/);
    expect(scan?.run).toContain('bun scripts/intake/scan-issue.ts extract');
    expect(scan?.run).toContain('bun scripts/intake/scan-issue.ts scan');
    expect(scan?.shell).toBe('bash');
  });

  test('the file uses LF endings', () => {
    expect(raw.includes('\r')).toBe(false);
  });
});

describe('gitleaks intake config (ruling A19)', () => {
  const toml = readFileSync(GITLEAKS_CONFIG, 'utf8');

  test('extends the default rules and allows only the sanitiser markers and placeholders', () => {
    expect(toml).toMatch(/^\[extend\]\nuseDefault = true$/m);
    expect(toml).not.toMatch(/disabledRules/);
    expect(toml).not.toMatch(/^\s*paths\s*=/m);
    expect(toml).toContain("'''SFsf'''");
    expect(toml).toContain("'''5f5f5f5f'''");
    expect(toml).toContain("'''^sf(?:secret|community|user|host|text|token)-[0-9]+$'''");
    expect(toml).toContain("'''^SFSERIAL-[0-9]+$'''");
    expect(toml.includes('\r')).toBe(false);
  });
});
