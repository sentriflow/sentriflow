/**
 * GitHub Action `jobs` and `changed-only` inputs: runs the
 * action's "Run SentriFlow" bash step with a stub `npx` and checks the CLI
 * arguments. With the defaults neither flag is passed, so older CLI versions
 * (pinned with the `version` input) keep working.
 */
import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const actionYml = readFileSync(join(import.meta.dir, '..', '..', 'action.yml'), 'utf-8').replace(
  /\r\n/g,
  '\n'
);

/** The `run: |` block of the step with `id: run`, de-indented. */
function runScript(): string {
  const lines = actionYml.split('\n');
  const idLine = lines.findIndex((l) => l.trim() === 'id: run');
  const start = lines.findIndex((l, i) => i > idLine && l.trim() === 'run: |');
  const body: string[] = [];
  for (const line of lines.slice(start + 1)) {
    if (line.trim() !== '' && !line.startsWith('        ')) break;
    body.push(line.slice(8));
  }
  return body.join('\n');
}

/** Default value of an action input. */
function inputDefault(name: string): string | undefined {
  const m = new RegExp(`\\n  ${name}:\\n(?:    .*\\n)*?    default: '([^']*)'`).exec(actionYml);
  return m?.[1];
}

describe('action.yml jobs and changed-only inputs', () => {
  let dir: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'sf-action-scan-'));
    mkdirSync(join(dir, 'configs'));
    writeFileSync(
      join(dir, 'npx'),
      ['#!/usr/bin/env bash', 'printf "%s\\n" "$@" > "$STUB_ARGS"', 'echo "{}"', 'exit 0', ''].join('\n')
    );
    chmodSync(join(dir, 'npx'), 0o755);
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function cliArgs(jobs: string, changedOnly: string): string[] {
    const args = join(dir, 'args.txt');
    rmSync(args, { force: true });
    const p = Bun.spawnSync(['bash', '-c', runScript()], {
      cwd: dir,
      env: {
        PATH: `${dir}:${process.env.PATH ?? ''}`,
        SF_PATH: 'configs',
        SF_ARGS: '',
        SF_FORMAT: 'sarif',
        SF_FAIL_ON: 'error',
        SF_VERSION: 'latest',
        SF_CONFIG: '',
        SF_SUPPRESSIONS: 'auto',
        SF_JOBS: jobs,
        SF_CHANGED_ONLY: changedOnly,
        SF_OUT: join(dir, 'out.sarif'),
        GITHUB_OUTPUT: join(dir, 'gh-output'),
        STUB_ARGS: args,
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    expect(p.exitCode).toBe(0);
    expect(p.stderr.toString()).toBe('');
    return readFileSync(args, 'utf-8').trim().split('\n');
  }

  it('defaults pass neither flag', () => {
    expect(inputDefault('jobs')).toBe('1');
    expect(inputDefault('changed-only')).toBe('');
    const args = cliArgs('1', '');
    expect(args).not.toContain('--jobs');
    expect(args).not.toContain('--changed-only');
  });

  it('jobs other than 1 passes --jobs', () => {
    for (const value of ['4', 'auto']) {
      const args = cliArgs(value, '');
      expect(args[args.indexOf('--jobs') + 1]).toBe(value);
    }
  });

  it('changed-only passes --changed-only <ref> after -D <path> -R', () => {
    const args = cliArgs('1', 'origin/main');
    const i = args.indexOf('--changed-only');
    expect(i).toBeGreaterThan(args.indexOf('-R'));
    expect(args[i + 1]).toBe('origin/main');
  });
});
