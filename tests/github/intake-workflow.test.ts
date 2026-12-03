// The share-config intake workflow (gecko#60 Task 10). Issue bodies are untrusted input from
// strangers: the workflow reads them only from the event file, holds the least token it can, and
// gives the token to its last step alone.
import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import { FAILED_TEXT, MARKER } from '../../scripts/intake/comment';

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
const render = steps[steps.length - 2] as Step;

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

  test('only the last step has GH_TOKEN; it and the render step before it run unless cancelled', () => {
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
    expect(render.if).toBe('${{ !cancelled() }}');
    expect(raw.match(/GH_TOKEN:/g)?.length).toBe(1);
  });

  test('the render step has no token and falls back to the fixed manual comment and label', () => {
    const run = render.run ?? '';
    expect(run).toContain('if ! bun scripts/intake/comment.ts; then');
    expect(run).toContain(`'${MARKER}' '${FAILED_TEXT}' > "$RUNNER_TEMP/comment.md"`);
    expect(run).toContain(`'manual-scan' > "$RUNNER_TEMP/labels-add.txt"`);
    expect(run).toContain(`'scan-clean,needs-sanitising' > "$RUNNER_TEMP/labels-remove.txt"`);
    expect(render.shell).toBe('bash');
  });

  test('the last step runs gh only: it finds our comment by its marker, edits or creates it, and labels', () => {
    const run = last.run ?? '';
    expect(run).not.toContain('bun');
    expect(run).not.toContain('--edit-last');
    const commands = run
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== '' && !/^(case|esac|;;|\*\)|''\)|id=|\*\[!0-9\]\*\))/.test(l));
    for (const c of commands) expect(c).toMatch(/^(gh |echo |exit )/);
    expect(run).toContain('gh api --paginate "repos/$GH_REPO/issues/$ISSUE/comments" --jq');
    expect(run).toContain(`select(.user.login == "github-actions[bot]" and (.body | startswith("${MARKER}"))) | .id`);
    expect(run).toContain('gh api --method PATCH "repos/$GH_REPO/issues/comments/$id" -F body=@"$RUNNER_TEMP/comment.md"');
    expect(run).toContain('gh api --method POST "repos/$GH_REPO/issues/$ISSUE/comments" -F body=@"$RUNNER_TEMP/comment.md"');
    expect(run).toContain("*[!0-9]*)");
    expect(run).toContain('gh issue edit "$ISSUE" --add-label "$(cat "$RUNNER_TEMP/labels-add.txt")" --remove-label "$(cat "$RUNNER_TEMP/labels-remove.txt")"');
    expect(last.shell).toBe('bash');
    expect(raw).not.toMatch(/gh issue (close|delete|lock|transfer|reopen)/);
    expect(raw).not.toMatch(/--method (DELETE|PUT)/);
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
    for (const flag of ['--redact', '--ignore-gitleaks-allow', '--config scripts/intake/gitleaks.toml', '--no-banner', '--no-color', '--log-level error', '--exit-code 0', '--report-format json', '--report-path "$RUNNER_TEMP/gitleaks.json"']) {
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
  // The allowlist regexes, read from the file. They are written in the syntax Go's RE2 and
  // JavaScript share (no lookaround, no inline flags), so they compile here as gitleaks reads them.
  const patterns = [...toml.matchAll(/^\s*'''(.+)''',?$/gm)].map((m) => m[1] ?? '');
  const allowlist = patterns.map((p) => new RegExp(p));
  const allowed = (secret: string): boolean => allowlist.some((re) => re.test(secret));

  test('extends the default rules and holds one anchored allowlist', () => {
    expect(toml).toMatch(/^\[extend\]\nuseDefault = true$/m);
    expect(toml).not.toMatch(/disabledRules|regexTarget|stopwords/);
    expect(toml).not.toMatch(/^\s*paths\s*=/m);
    expect(toml.match(/^\[\[allowlists\]\]$/gm)?.length).toBe(1);
    expect(patterns.length).toBe(6);
    for (const p of patterns) {
      expect(p.startsWith('^')).toBe(true);
      expect(p.endsWith('$')).toBe(true);
      expect(p).not.toMatch(/\(\?[a-zA-Z<=!]/);
    }
    expect(toml.includes('\r')).toBe(false);
  });

  test('every value the sanitiser generates in the planted fixtures is allowed', () => {
    const dir = join(ROOT, 'packages', 'core', 'test', 'fixtures', 'sanitize', 'planted');
    const generated = new Set<string>();
    for (const file of readdirSync(dir).filter((f) => f.endsWith('.txt'))) {
      const vendorId = file.replace(/(-xml)?\.txt$/, '');
      const { text, spans } = sanitizeConfig(readFileSync(join(dir, file), 'utf8'), { vendorId });
      const lines = text.split(/\r?\n/);
      for (const s of spans) {
        if (s.category !== 'secret' && s.category !== 'snmp-community' && s.category !== 'token' && s.category !== 'serial') continue;
        generated.add((lines[s.line] ?? '').slice(s.start, s.end));
      }
    }
    expect(generated.size).toBeGreaterThan(50);
    const shapes = new Set<string>();
    for (const value of generated) {
      expect({ value, allowed: allowed(value) }).toEqual({ value, allowed: true });
      shapes.add(value.replace(/SFsf[^$%]*/, 'M').replace(/5f5f5f5f[0-9A-Fa-f ]*/, 'H').replace(/-[0-9]+$/, '-N'));
    }
    // the shapes D4 names: crypt schemes, Junos $9$, Huawei cipher, ENC, -AQ==, 0x and type 7 hex, plain placeholders
    for (const shape of ['$1$M', '$5$M', '$6$M', '$9$M', '$2y$10$M', '%^%#M', 'ENC M', '-AQ==M', '0xH', '7 H', 'H', 'M', 'sfsecret-N', 'sfcommunity-N', 'sftoken-N', 'SFSERIAL-N']) {
      expect([...shapes].some((s) => s === shape || s.startsWith(shape))).toBe(true);
    }
  });

  test('the fixed forms of a secret that was shaped like a placeholder are allowed, with or without their marks', () => {
    const { text, spans } = sanitizeConfig('hostname router\nenable password $WINTER_2024\nusername admin secret <changeme>\n', { vendorId: 'cisco-ios' });
    const lines = text.split('\n');
    const generated = spans.map((s) => (lines[s.line] ?? '').slice(s.start, s.end));
    expect(generated).toEqual(['$SF_SECRET_1', '<sf-secret-2>']);
    for (const value of [...generated, 'SF_SECRET_1', 'sf-secret-2', '$SF_SECRET_123']) expect({ value, allowed: allowed(value) }).toEqual({ value, allowed: true });
    for (const value of ['$SF_SECRET_', '$SF_SECRET_1x', 'SF_SECRET_1_real', '<sf-secret-2>x', 'my-sf-secret-2', '$WINTER_2024']) expect({ value, allowed: allowed(value) }).toEqual({ value, allowed: false });
  });

  test('a PEM block with a generated body is allowed; one with a real body line is not', () => {
    const body = ['SFsfoAh+9Rnub/dfIZPJfEZxSMCblzSNqiwMudx/PwJUaPJukIQDn3P/tZTr87s6', 'SFsfAD+shZdPjuQJ'];
    const pem = (lines: string[]): string => ['-----BEGIN RSA PRIVATE KEY-----', ...lines, '-----END RSA PRIVATE KEY-----'].join('\n');
    expect(allowed(pem(body))).toBe(true);
    expect(allowed(pem([...body, 'MIIEowIBAAKCAQEAx9examplenotarealkeyx9examplenotarealkeyx9exampl']))).toBe(false);
  });

  test('a token holding the marker anywhere but at its start is not allowed', () => {
    const pat = ['gh', 'p_', 'aB3dE5', 'SFsf', 'x7Kq2Lm9Np4Rs6Tu8Vw0Yz1Ab3'].join('');
    for (const secret of [pat, `abc${'SFsf'}0123456789abcdef`, '$6$realsalt$SFsfhash', 'x5f5f5f5f0123', '5f5f5f5fZZ', 'sfsecret-1x', 'sfsecret-', 'SFSERIAL-1 extra', `${'AKIA'}SFSF234567ABCDEFGH`]) {
      expect({ secret, allowed: allowed(secret) }).toEqual({ secret, allowed: false });
    }
  });
});
