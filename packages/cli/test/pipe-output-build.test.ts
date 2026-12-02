// packages/cli/test/pipe-output-build.test.ts
//
// Large reports through a pipe (gecko#60). Node writes to a pipe
// asynchronously, and the CLI used to call process.exit() right after
// printing the report, so a report piped to another program was cut at
// 64 KiB whenever the exit code was 1 or 2. Checked with the esbuild bundle
// run by Node (npm package), the source run by Bun and the binary
// `bun build --compile` makes. Skipped when no bundle exists (run
// `bun run build` in packages/cli).

import { afterAll, describe, expect, test } from 'bun:test';
import {
  closeSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const distPath = resolve(import.meta.dir, '../dist/index.js');
const sourcePath = resolve(import.meta.dir, '../index.ts');
const bundleExists = existsSync(distPath);
const fixtures = resolve(import.meta.dir, '../../core/test/fixtures');

describe.skipIf(!bundleExists)('large reports piped from the built CLI', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pipe-output-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  // Two copies of the fixtures: the JSON report is well over 1 MB.
  for (const copy of ['a', 'b']) {
    mkdirSync(join(dir, 'cfg', copy), { recursive: true });
    for (const vendor of ['cisco-ios', 'juniper-junos', 'arista-eos', 'fortinet-fortigate']) {
      for (const f of readdirSync(join(fixtures, vendor)).filter((n) => n.endsWith('.txt'))) {
        copyFileSync(join(fixtures, vendor, f), join(dir, 'cfg', copy, `${vendor}-${f}`));
      }
    }
  }
  // A file whose vendor cannot be detected: the run exits 2.
  writeFileSync(join(dir, 'cfg', 'b', 'notes.txt'), 'nothing to see here\n');

  const base = ['-D', 'cfg', '-R', '--no-config', '--no-suppressions'];
  const env = { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' };

  /** Runs the CLI twice, stdout to a pipe and to a file, and returns both. */
  function run(cmd: string[], args: string[]) {
    const piped = Bun.spawnSync([...cmd, ...base, ...args], { cwd: dir, stdout: 'pipe', stderr: 'pipe', env });
    const outFile = join(dir, 'out.txt');
    const fd = openSync(outFile, 'w');
    let toFile: ReturnType<typeof Bun.spawnSync>;
    try {
      toFile = Bun.spawnSync([...cmd, ...base, ...args], { cwd: dir, stdout: fd, stderr: 'pipe', env });
    } finally {
      closeSync(fd);
    }
    return {
      code: piped.exitCode,
      stdout: String(piped.stdout),
      fileCode: toFile.exitCode,
      fileStdout: readFileSync(outFile, 'utf-8'),
    };
  }

  function expectComplete(cmd: string[], args: string[], code: number): void {
    const r = run(cmd, args);
    expect(r.stdout.length).toBeGreaterThan(1024 * 1024);
    expect(r.stdout).toBe(r.fileStdout);
    expect(() => JSON.parse(r.stdout)).not.toThrow();
    expect(r.code).toBe(code);
    expect(r.fileCode).toBe(code);
  }

  test('node: JSON report with findings (exit 2 for the undetected file)', () => {
    expectComplete(['node', distPath], ['-f', 'json'], 2);
  }, 60_000);

  test('node: JSON report, exit 1 for findings', () => {
    expectComplete(['node', distPath], ['-f', 'json', '--exclude', 'b/notes.txt'], 1);
  }, 60_000);

  test('node: SARIF report with --include-passed and --jobs 4, exit 1', () => {
    expectComplete(
      ['node', distPath],
      ['-f', 'sarif', '--include-passed', '--jobs', '4', '--exclude', 'b/notes.txt'],
      1
    );
  }, 60_000);

  test('bun (source): JSON report, exit 1', () => {
    expectComplete(['bun', sourcePath], ['-f', 'json', '--exclude', 'b/notes.txt'], 1);
  }, 60_000);

  test('compiled binary: JSON report, exit 2', () => {
    const bin = join(dir, process.platform === 'win32' ? 'sentriflow.exe' : 'sentriflow');
    const build = Bun.spawnSync(['bun', 'build', distPath, '--compile', '--outfile', bin], {
      stdout: 'pipe',
      stderr: 'pipe',
    });
    expect(build.exitCode).toBe(0);
    expectComplete([bin], ['-f', 'json'], 2);
  }, 120_000);
});

// stderr too (0.10.0 review M1): the warnings that explain an exit code 2 were
// cut when stderr was piped to a reader slower than the CLI.
// Needs a POSIX shell for the slow reader.
describe.skipIf(!bundleExists || process.platform === 'win32')('large stderr piped from the built CLI', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pipe-stderr-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  // Files whose vendor cannot be detected: one warning each, about 400 KB, exit 2.
  mkdirSync(join(dir, 'cfg'));
  for (let i = 0; i < 900; i++) {
    writeFileSync(join(dir, 'cfg', `undetectable-file-with-a-long-name-${String(i).padStart(4, '0')}.txt`), 'nothing\n');
  }
  const env = { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' };

  /** stderr read by a reader that starts late (a shell pipeline), and stderr written to a file. */
  function run(cmd: string[], args: string[]) {
    const full = [...cmd, '-D', 'cfg', '--no-config', '--no-suppressions', ...args];
    // Bun reads a child's pipe as soon as data arrives, so the slow reader is `sleep; cat`.
    // The CLI's exit code is the pipeline's last line.
    const slow = Bun.spawnSync(
      ['sh', '-c', '{ "$@" 2>&1 >/dev/null; echo "exit=$?" >&2; } 2>&1 | { sleep 1.5; cat; }', 'sh', ...full],
      { cwd: dir, stdout: 'pipe', stderr: 'pipe', env }
    );
    const out = String(slow.stdout);
    const m = /exit=(\d+)\n$/.exec(out);
    const errFile = join(dir, 'err.txt');
    const fd = openSync(errFile, 'w');
    let toFile: ReturnType<typeof Bun.spawnSync>;
    try {
      toFile = Bun.spawnSync(full, { cwd: dir, stdout: 'ignore', stderr: fd, env });
    } finally {
      closeSync(fd);
    }
    return {
      code: m?.[1] === undefined ? undefined : Number(m[1]),
      piped: m ? out.slice(0, m.index) : out,
      fileCode: toFile.exitCode,
      fileStderr: readFileSync(errFile, 'utf-8'),
    };
  }

  function expectComplete(cmd: string[], args: string[]): void {
    const r = run(cmd, args);
    expect(r.fileStderr.length).toBeGreaterThan(300 * 1024);
    expect(r.piped.length).toBe(r.fileStderr.length);
    expect(r.code).toBe(2);
    expect(r.fileCode).toBe(2);
  }

  test('node: --jobs 1', () => {
    expectComplete(['node', distPath], ['--jobs', '1']);
  }, 60_000);

  test('node: --jobs 4', () => {
    expectComplete(['node', distPath], ['--jobs', '4']);
  }, 60_000);

  test('bun (source): --jobs 4', () => {
    expectComplete(['bun', sourcePath], ['--jobs', '4']);
  }, 60_000);
});
