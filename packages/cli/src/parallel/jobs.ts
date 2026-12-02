// packages/cli/src/parallel/jobs.ts
//
// Worker-count policy for --jobs (gecko#52, decisions 0013 and 0016).

// The default import, not `import { availableParallelism }`: Node 18.0-18.13
// has no os.availableParallelism, and a named ESM import of a missing export
// fails at link time, so the CLI would not start at all there.
import os from 'os';

/** Largest worker count accepted by --jobs <n>. */
export const MAX_JOBS = 64;

/** Upper bound for --jobs auto: each worker holds its own copy of the rules. */
export const AUTO_JOBS_CAP = 8;

/**
 * Scans of fewer files than this run serially whatever --jobs says: starting
 * a worker (loading the bundle, plugins and rules again) costs more than the
 * scan saves. See the benchmark in packages/cli/README.md.
 */
export const MIN_FILES_FOR_WORKERS = 8;

/** A parsed --jobs value. */
export type JobsOption = number | 'auto';

/** Parses a --jobs value: a whole number from 1 to {@link MAX_JOBS}, or `auto`. */
export function parseJobs(value: string): JobsOption {
  const v = value.trim().toLowerCase();
  if (v === 'auto') return 'auto';
  if (/^\d+$/.test(v)) {
    const n = Number(v);
    if (n >= 1 && n <= MAX_JOBS) return n;
  }
  throw new Error(
    `Invalid --jobs value '${value}'. Expected a whole number from 1 to ${MAX_JOBS}, or auto`
  );
}

/** Usable CPU count (os.availableParallelism where the runtime has it, Node 18.14+). */
export function availableCores(): number {
  const parallelism: unknown = os.availableParallelism;
  const n = typeof parallelism === 'function' ? os.availableParallelism() : os.cpus().length;
  return Math.max(1, n);
}

/** Worker count for --jobs: `auto` is the core count capped at {@link AUTO_JOBS_CAP}. */
export function resolveJobs(option: JobsOption, cores: number = availableCores()): number {
  if (option === 'auto') return Math.max(1, Math.min(cores, AUTO_JOBS_CAP));
  return option;
}

/**
 * Workers to start for a scan of `fileCount` files: none (serial) below
 * {@link MIN_FILES_FOR_WORKERS} files or with one job, else at most one per file.
 */
export function workersForScan(jobs: number, fileCount: number): number {
  if (jobs <= 1 || fileCount < MIN_FILES_FOR_WORKERS) return 1;
  return Math.min(jobs, fileCount);
}
