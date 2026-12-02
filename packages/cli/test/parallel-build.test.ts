// packages/cli/test/parallel-build.test.ts
//
// --jobs in the shipped builds (gecko#52): the esbuild bundle run by Node
// (npm package) and the binary `bun build --compile` makes from it (release
// binaries, Docker image). Both start their workers from the entry file
// itself. Skipped when no bundle exists (run `bun run build` in packages/cli).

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
const bundleExists = existsSync(distPath);
const fixtures = resolve(import.meta.dir, '../../core/test/fixtures');

describe.skipIf(!bundleExists)('parallel scan in the bundled CLI', () => {
  const dir = mkdtempSync(join(tmpdir(), 'parallel-build-'));
  const threadLog = join(dir, 'threads.log');
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  mkdirSync(join(dir, 'cfg'));
  for (const vendor of ['cisco-ios', 'juniper-junos', 'arista-eos', 'fortinet-fortigate']) {
    for (const f of readdirSync(join(fixtures, vendor)).filter((n) => n.endsWith('.txt')).sort().slice(0, 3)) {
      copyFileSync(join(fixtures, vendor, f), join(dir, 'cfg', `${vendor}-${f}`));
    }
  }
  writeFileSync(
    join(dir, 'pack.mjs'),
    `import { appendFileSync } from 'node:fs';
import { threadId } from 'node:worker_threads';
appendFileSync(${JSON.stringify(threadLog)}, threadId + '\\n');
export default { name: 'thread-pack', version: '1.0.0', publisher: 'tests', priority: 0, rules: [] };
`
  );

  function run(cmd: string[], jobs: string) {
    rmSync(threadLog, { force: true });
    // stdout goes to a file: Node may cut output to a pipe short when the CLI exits non-zero.
    const outFile = join(dir, `out-${jobs}.txt`);
    const fd = openSync(outFile, 'w');
    let p: ReturnType<typeof Bun.spawnSync>;
    try {
      p = Bun.spawnSync(
        [...cmd, '-D', 'cfg', '--no-config', '--pack', 'pack.mjs', '-f', 'sarif', '--jobs', jobs],
        { cwd: dir, stdout: fd, stderr: 'pipe', env: { ...process.env, SENTRIFLOW_PLUGINS: '' } }
      );
    } finally {
      closeSync(fd);
    }
    const threads = new Set(readFileSync(threadLog, 'utf-8').split('\n').filter((l) => l !== ''));
    return { code: p.exitCode, stdout: readFileSync(outFile, 'utf-8'), stderr: String(p.stderr), threads };
  }

  function expectParallelMatchesSerial(cmd: string[]): void {
    const serial = run(cmd, '1');
    const parallel = run(cmd, '4');
    expect(serial.threads.size).toBe(1);
    expect(parallel.threads.size).toBe(5); // main thread + 4 workers
    expect(parallel.stderr).not.toContain('parallel scanning is unavailable');
    expect(parallel.stdout).toBe(serial.stdout);
    expect(parallel.stderr).toBe(serial.stderr);
    expect(parallel.code).toBe(serial.code);
    expect(serial.stdout).toContain('"results"');
  }

  test('node dist/index.js --jobs 4', () => {
    expectParallelMatchesSerial(['node', distPath]);
  });

  test(
    'compiled binary --jobs 4',
    () => {
      const bin = join(dir, process.platform === 'win32' ? 'sentriflow.exe' : 'sentriflow');
      const build = Bun.spawnSync(['bun', 'build', distPath, '--compile', '--outfile', bin], {
        stdout: 'pipe',
        stderr: 'pipe',
      });
      expect(build.exitCode).toBe(0);
      expectParallelMatchesSerial([bin]);
    },
    60_000
  );
});
