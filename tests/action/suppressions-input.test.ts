/**
 * GitHub Action `suppressions` input: runs the action's "Run
 * SentriFlow" bash step with a stub `npx` and checks the CLI arguments and the
 * job summary.
 */
import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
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

describe('action.yml suppressions input', () => {
  let dir: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'sf-action-'));
    // Stub npx: records its arguments and prints the CLI's suppression summary.
    writeFileSync(
      join(dir, 'npx'),
      [
        '#!/usr/bin/env bash',
        'printf "%s\\n" "$@" > "$STUB_ARGS"',
        'echo \'{"results":[]}\'',
        'if [ -n "$STUB_SUMMARY" ]; then echo "$STUB_SUMMARY" >&2; fi',
        'exit 0',
        '',
      ].join('\n')
    );
    chmodSync(join(dir, 'npx'), 0o755);
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function runAction(suppressions: string, summaryLine = '') {
    const args = join(dir, 'args.txt');
    const out = join(dir, 'out.json');
    const ghOutput = join(dir, 'gh-output');
    const ghSummary = join(dir, 'gh-summary');
    for (const f of [args, ghOutput, ghSummary]) rmSync(f, { force: true });
    const p = Bun.spawnSync(['bash', '-c', runScript()], {
      cwd: dir,
      env: {
        PATH: `${dir}:${process.env.PATH ?? ''}`,
        SF_PATH: 'configs/r1.cfg',
        SF_ARGS: '',
        SF_FORMAT: 'json',
        SF_FAIL_ON: 'error',
        SF_VERSION: 'latest',
        SF_CONFIG: '',
        SF_SUPPRESSIONS: suppressions,
        SF_OUT: out,
        GITHUB_OUTPUT: ghOutput,
        GITHUB_STEP_SUMMARY: ghSummary,
        STUB_ARGS: args,
        STUB_SUMMARY: summaryLine,
        TMPDIR: dir,
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    return {
      code: p.exitCode,
      stderr: p.stderr.toString(),
      args: readFileSync(args, 'utf-8').trim().split('\n'),
      output: readFileSync(ghOutput, 'utf-8'),
      summary: existsSync(ghSummary) ? readFileSync(ghSummary, 'utf-8') : '',
    };
  }

  it('defaults to auto: no suppression flag, so the CLI uses the checkout file', () => {
    expect(inputDefault('suppressions')).toBe('auto');
    const r = runAction('auto');
    expect(r.code).toBe(0);
    expect(r.args).not.toContain('--no-suppressions');
    expect(r.args).not.toContain('--suppressions');
    expect(r.output).toContain('exit-code=0');
  });

  it('none passes --no-suppressions', () => {
    expect(runAction('none').args).toContain('--no-suppressions');
  });

  it('a path passes --suppressions <path>', () => {
    const args = runAction('policy/accepted.json').args;
    const i = args.indexOf('--suppressions');
    expect(i).toBeGreaterThan(-1);
    expect(args[i + 1]).toBe('policy/accepted.json');
  });

  it('writes the suppressed counts to the job summary and keeps them in the log', () => {
    const line =
      'SentriFlow: 3 findings suppressed (2 by inline comments, 1 by suppression file); run with --no-suppressions to see all';
    const r = runAction('auto', line);
    expect(r.summary).toContain('3 findings suppressed (2 by inline comments, 1 by suppression file)');
    expect(r.stderr).toContain(line);
  });

  it('writes nothing to the job summary when nothing was suppressed', () => {
    expect(runAction('auto').summary).toBe('');
  });
});
