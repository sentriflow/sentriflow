// packages/cli/src/parallel/protocol.ts
//
// Data exchanged between the CLI and its scan workers. Everything
// here is plain data: workers rebuild rules, plugins and suppressions from the
// same resolved inputs as the main thread instead of receiving functions.

import type { ResolveOptions } from '../config';
import type { PluginRequest } from '../plugins';
import type { FileScanOutcome, ScanSettings } from '../scanFile';

/** Marker in workerData that makes the CLI entry start as a scan worker. */
export const SCAN_WORKER_MARKER = 'sentriflow-scan-worker/1';

/** workerData of a scan worker. */
export interface ScanWorkerInit {
  marker: typeof SCAN_WORKER_MARKER;
  cliVersion: string;
  /** Plugins requested by SENTRIFLOW_PLUGINS, as the main thread resolved them. */
  pluginRequests: PluginRequest[];
  /** Parsed command-line options, handed to plugin pack loaders. */
  pluginOptions: Record<string, unknown>;
  /** Rule sources, as passed to resolveRules by the main thread. */
  resolve: Omit<ResolveOptions, 'packLoaders' | 'pluginOptions'>;
  suppressions: {
    option: string | boolean | undefined;
    cwd: string;
    allowedBaseDirs?: string[];
    /** Run start time (ms), so suppression expiry is judged at the same instant. */
    now: number;
  };
  /** Upper-case ids of every rule the run can load, for unknown ids in inline directives. */
  knownRuleIds: string[];
  settings: ScanSettings;
  /**
   * False when the output shows no passed results (human, SARIF without
   * --include-passed): workers then send only their count, which saves
   * copying thousands of results per file back to the main thread.
   */
  keepPassed: boolean;
  /** `id:level` of each rule the main thread resolved, in order. */
  ruleFingerprint: string[];
}

/** Output written while a file was scanned: one console.* call or stream write. */
export interface CapturedLine {
  stream: 'out' | 'err';
  /** The text as written, with the newline console.* adds. */
  text: string;
}

export type MainToWorker = { type: 'scan'; index: number; input: string };

export type WorkerToMain =
  | { type: 'ready' }
  | { type: 'init-error'; message: string }
  | { type: 'result'; index: number; outcome: FileScanOutcome; output: CapturedLine[] }
  | { type: 'scan-error'; index: number; message: string };

/** Identifies a rule set for the worker consistency check. */
export function ruleFingerprint(
  rules: ReadonlyArray<{ id: string; metadata: { level: string } }>
): string[] {
  return rules.map((r) => `${r.id}:${r.metadata.level}`);
}

export function isScanWorkerInit(data: unknown): data is ScanWorkerInit {
  return (
    typeof data === 'object' &&
    data !== null &&
    (data as Record<string, unknown>).marker === SCAN_WORKER_MARKER
  );
}
