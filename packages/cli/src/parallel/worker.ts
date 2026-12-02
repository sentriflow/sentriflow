// packages/cli/src/parallel/worker.ts
//
// Scan worker (gecko#52). The CLI entry starts itself as a worker_threads
// worker (see index.ts), so the npm bundle, the compiled binaries and source
// runs need no separate worker file. A worker loads plugins, rules and
// suppressions from the main thread's resolved inputs, checks that it got the
// same rule set, then scans the files it is sent one at a time.
//
// Console output is captured: output while loading is dropped (the main
// thread already printed it once), and each file's lines are sent back with
// its result so the main thread prints them in input order.

import { format } from 'util';
import type { MessagePort } from 'worker_threads';
import { Command } from 'commander';
import { RuleEngine } from '@sentriflow/core';
import { resolveRules } from '../config';
import { loadPlugins } from '../plugins';
import { loadCliSuppressions } from '../suppressions';
import { describeLoadError } from '../errorText';
import { omitPassedResults, scanOneFile } from '../scanFile';
import { ruleFingerprint } from './protocol';
import type { CapturedLine, MainToWorker, ScanWorkerInit, WorkerToMain } from './protocol';

/** Where console output goes: a file's line buffer, or nowhere. */
let sink: CapturedLine[] | null = null;

function captureConsole(): void {
  const writer =
    (stream: CapturedLine['stream']) =>
    (...args: unknown[]): void => {
      const text = args.length === 1 && typeof args[0] === 'string' ? args[0] : format(...args);
      sink?.push({ stream, text });
    };
  console.log = writer('out');
  console.info = writer('out');
  console.debug = writer('out');
  console.error = writer('err');
  console.warn = writer('err');
}

function post(port: MessagePort, msg: WorkerToMain): void {
  port.postMessage(msg);
}

function sameFingerprint(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** Runs a scan worker until the main thread terminates it. */
export async function runScanWorker(init: ScanWorkerInit, port: MessagePort): Promise<void> {
  captureConsole();

  let scan: (input: string) => ReturnType<typeof scanOneFile>;
  try {
    const packLoaders = await loadPlugins(new Command(), {
      cliVersion: init.cliVersion,
      requestedModules: init.pluginRequests,
    });
    const rules = await resolveRules({
      ...init.resolve,
      packLoaders,
      pluginOptions: init.pluginOptions,
    });
    if (!sameFingerprint(ruleFingerprint(rules), init.ruleFingerprint)) {
      post(port, {
        type: 'init-error',
        message: 'a worker loaded a different rule set than the main process',
      });
      return;
    }
    const { suppressor } = loadCliSuppressions({
      option: init.suppressions.option,
      cwd: init.suppressions.cwd,
      allowedBaseDirs: init.suppressions.allowedBaseDirs,
      now: new Date(init.suppressions.now),
      onWarning: (w) => console.error(`Warning: ${w}`),
    });
    const engine = new RuleEngine();
    scan = (input) => scanOneFile(input, init.settings, rules, engine, suppressor);
  } catch (error) {
    post(port, { type: 'init-error', message: describeLoadError(error, String(error)) });
    return;
  }

  // One file at a time: captured lines must not mix between files.
  let queue: Promise<void> = Promise.resolve();
  port.on('message', (msg: MainToWorker) => {
    if (msg.type !== 'scan') return;
    queue = queue.then(async () => {
      const output: CapturedLine[] = [];
      sink = output;
      try {
        const scanned = await scan(msg.input);
        const outcome = init.keepPassed ? scanned : omitPassedResults(scanned);
        sink = null;
        post(port, { type: 'result', index: msg.index, outcome, output });
      } catch (error) {
        sink = null;
        post(port, {
          type: 'scan-error',
          index: msg.index,
          message: describeLoadError(error, String(error)),
        });
      }
    });
  });
  post(port, { type: 'ready' });
}
