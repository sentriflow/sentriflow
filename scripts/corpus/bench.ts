#!/usr/bin/env bun
/**
 * Relative benchmark of two engine checkouts.
 *
 *   bun scripts/corpus/bench.ts --base <checkout> --head <checkout> --files <dir>
 *     [--rounds 7] [--max-ratio 1.15] [--min-ms 20] [--json <file>]
 *
 * Both engines are loaded in this one process, by dynamic import of
 * `<checkout>/packages/core/src/index.ts` and `<checkout>/packages/rules-default/src/index.ts`, so each
 * checkout needs `bun install` run in it. Every file under `--files` is read once. A first, untimed
 * pass runs both engines over every file; a file with no detected vendor, or one that either engine
 * cannot read, is skipped. Then each round takes the files in order and times both engines on a file
 * before moving to the next, swapping which goes first from file to file and from round to round,
 * step by step: vendor detection, parse, building the rule index, running the rules (masking
 * included), and sanitising the file (`sanitizeConfig` with `keepText` false) when both checkouts
 * export `sanitizeConfig` (a checkout without it leaves the step out; one side alone is an error). A step's time is the sum over the files of each file's best time in any round, so a
 * burst of load spoils one file in one round, and falls on both engines alike. A step fails when
 * head takes more than `--max-ratio` times what base takes. A step whose base time is under
 * `--min-ms` is reported but not judged: it is too small to time.
 *
 * Exit status: 0 when every judged step is within the limit, 1 when a step is slower, 2 when the
 * benchmark could not run (bad option, missing checkout or directory, no file timed, or `--json` not
 * written when no step is slower). The closing line names every step that was not judged.
 *
 * Absolute times depend on the machine and on its load; only the ratios mean anything. Run it alone
 * on the machine, never inside the parallel test run. It prints counts, times and file paths only,
 * never configuration text.
 */

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'fs';
import { join, relative, resolve } from 'path';

export type Step = 'detect' | 'parse' | 'index' | 'rules' | 'sanitize';
export const STEPS: readonly Step[] = ['detect', 'parse', 'index', 'rules', 'sanitize'];

export class BenchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BenchError';
  }
}

/** The best (lowest) time of several rounds. */
export function bestOf(rounds: number[]): number {
  if (rounds.length === 0) throw new BenchError('no rounds to take the best of');
  return Math.min(...rounds);
}

export interface VerdictRow {
  step: Step;
  baseMs: number;
  headMs: number;
  /** head / base. */
  ratio: number;
  /** False when the base time is under the floor: reported, not judged. */
  judged: boolean;
}

/** Step times; `sanitize` is absent when neither checkout sanitises. */
export type StepTimes = Record<Exclude<Step, 'sanitize'>, number> & { sanitize?: number };

/**
 * Judges head against base step by step: a judged step fails when `head / base > maxRatio`. A step
 * whose base time is under `minMs` is reported and not judged. A step absent from both is left out.
 */
export function verdict(
  base: StepTimes,
  head: StepTimes,
  maxRatio: number,
  minMs: number
): { rows: Array<{ step: Step; baseMs: number; headMs: number; ratio: number; judged: boolean }>; ok: boolean } {
  const rows: VerdictRow[] = STEPS.filter((step) => base[step] !== undefined || head[step] !== undefined).map((step) => {
    const baseMs = base[step] ?? 0;
    const headMs = head[step] ?? 0;
    const ratio = baseMs > 0 ? headMs / baseMs : headMs > 0 ? Number.POSITIVE_INFINITY : 1;
    return { step, baseMs, headMs, ratio, judged: baseMs >= minMs };
  });
  return { rows, ok: rows.every((row) => !row.judged || row.ratio <= maxRatio) };
}

// ---------------------------------------------------------------------------
// Loading a checkout

interface Detection {
  vendor: object | null;
}
interface Parser {
  parse(text: string): unknown[];
}
interface Engine {
  buildIndex(rules: unknown[]): void;
  run(nodes: unknown[]): unknown[];
}

/** The parts of one checkout the benchmark calls. */
interface Checkout {
  side: 'base' | 'head';
  detect(text: string): Detection;
  parser(vendor: object): Parser;
  engine(): Engine;
  rulesFor(vendorId: string): unknown[];
  /** `sanitizeConfig(text, { vendorId, keepText: false })`; absent when the checkout has none. */
  sanitize?: (text: string, vendorId: string) => unknown;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;

const isDetection = (v: unknown): v is Detection => isRecord(v) && (v['vendor'] === null || isRecord(v['vendor']));

const vendorIdOf = (vendor: object): string => {
  const id = (vendor as { id?: unknown }).id;
  if (typeof id !== 'string') throw new BenchError('a detected vendor has no string id');
  return id;
};

const member = (mod: Record<string, unknown>, name: string, file: string): (...args: unknown[]) => unknown => {
  const value = mod[name];
  if (typeof value !== 'function') throw new BenchError(`${file} does not export ${name}`);
  return value as (...args: unknown[]) => unknown;
};

async function loadCheckout(path: string, side: 'base' | 'head'): Promise<Checkout> {
  const root = resolve(path);
  const coreFile = join(root, 'packages', 'core', 'src', 'index.ts');
  const rulesFile = join(root, 'packages', 'rules-default', 'src', 'index.ts');
  for (const file of [coreFile, rulesFile]) {
    if (!existsSync(file)) throw new BenchError(`${side} checkout ${root}: ${relative(root, file)} not found`);
  }
  const load = async (file: string): Promise<unknown> => {
    try {
      return (await import(file)) as unknown;
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new BenchError(`${side} checkout ${root}: ${relative(root, file)} did not load (has \`bun install\` run there?): ${reason}`);
    }
  };
  const core = await load(coreFile);
  const rules = await load(rulesFile);
  if (!isRecord(core) || !isRecord(rules)) throw new BenchError(`${side} checkout ${root}: not an engine checkout`);
  const detect = member(core, 'detectVendorWithConfidence', coreFile);
  const Parser = member(core, 'SchemaAwareParser', coreFile) as unknown as new (options: { vendor: object }) => Parser;
  const RuleEngine = member(core, 'RuleEngine', coreFile) as unknown as new () => Engine;
  const rulesByVendor = member(rules, 'getRulesByVendor', rulesFile);
  const sanitizeConfig = typeof core['sanitizeConfig'] === 'function' ? member(core, 'sanitizeConfig', coreFile) : undefined;
  return {
    ...(sanitizeConfig ? { sanitize: (text: string, vendorId: string) => sanitizeConfig(text, { vendorId, keepText: false }) } : {}),
    side,
    detect: (text) => {
      const detection = detect(text);
      if (!isDetection(detection)) throw new BenchError(`${side}: detectVendorWithConfidence returned no detection`);
      return detection;
    },
    parser: (vendor) => new Parser({ vendor }),
    engine: () => new RuleEngine(),
    rulesFor: (vendorId) => {
      const list = rulesByVendor(vendorId);
      if (!Array.isArray(list)) throw new BenchError(`${side}: getRulesByVendor(${vendorId}) is not a list`);
      return list;
    },
  };
}

// ---------------------------------------------------------------------------
// Files

/** Larger files are skipped, as in the measurements the benchmark is modelled on. */
export const MAX_FILE_BYTES = 5_000_000;

export interface Doc {
  /** Relative to the files directory. */
  path: string;
  text: string;
}

/**
 * Every file under `dir`, sorted by path; `.git` and `node_modules` are not walked. Files that are
 * empty, over `MAX_FILE_BYTES` or hold a NUL byte are counted in `notText` and left out.
 */
export function readBenchFiles(dir: string): { docs: Doc[]; notText: number } {
  const root = resolve(dir);
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new BenchError(`files directory ${root} not found`);
  const paths: string[] = [];
  const walk = (d: string): void => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      const full = join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) paths.push(full);
    }
  };
  walk(root);
  paths.sort();
  const docs: Doc[] = [];
  let notText = 0;
  for (const full of paths) {
    const size = statSync(full).size;
    if (size === 0 || size > MAX_FILE_BYTES) {
      notText++;
      continue;
    }
    const buf = readFileSync(full);
    if (buf.includes(0)) {
      notText++;
      continue;
    }
    docs.push({ path: relative(root, full), text: buf.toString('utf8') });
  }
  return { docs, notText };
}

// ---------------------------------------------------------------------------
// Timing

/** Per checkout and file: the rules its detected vendor runs. */
type RuleSets = Map<string, unknown[]>;

const zero = (sanitize: boolean): StepTimes => ({ detect: 0, parse: 0, index: 0, rules: 0, ...(sanitize ? { sanitize: 0 } : {}) });

/** One untimed run of the whole pipeline; null when the text has no vendor. Throws when the engine fails. */
function checkFile(checkout: Checkout, doc: Doc, ruleSets: RuleSets): string | null {
  const detection = checkout.detect(doc.text);
  if (!detection.vendor) return null;
  const vendorId = vendorIdOf(detection.vendor);
  let rules = ruleSets.get(vendorId);
  if (!rules) {
    rules = checkout.rulesFor(vendorId);
    ruleSets.set(vendorId, rules);
  }
  const nodes = checkout.parser(detection.vendor).parse(doc.text);
  const engine = checkout.engine();
  engine.buildIndex(rules);
  engine.run(nodes);
  checkout.sanitize?.(doc.text, vendorId);
  return vendorId;
}

/** Times one checkout on one file, step by step. */
function timeFile(checkout: Checkout, doc: Doc, ruleSets: RuleSets, clock: () => number): StepTimes {
  const times = zero(checkout.sanitize !== undefined);
  let start = clock();
  const detection = checkout.detect(doc.text);
  times.detect = clock() - start;
  const vendor = detection.vendor;
  if (!vendor) throw new BenchError(`${checkout.side}: ${doc.path} lost its vendor between rounds`);
  const rules = ruleSets.get(vendorIdOf(vendor));
  if (!rules) throw new BenchError(`${checkout.side}: ${doc.path} changed vendor between rounds`);
  start = clock();
  const nodes = checkout.parser(vendor).parse(doc.text);
  times.parse = clock() - start;
  const engine = checkout.engine();
  start = clock();
  engine.buildIndex(rules);
  times.index = clock() - start;
  start = clock();
  engine.run(nodes);
  times.rules = clock() - start;
  if (checkout.sanitize) {
    start = clock();
    checkout.sanitize(doc.text, vendorIdOf(vendor));
    times.sanitize = clock() - start;
  }
  return times;
}

/** A full collection before each round, so garbage left by the untimed pass or an earlier round is not collected inside a timing. */
const collect = (): void => {
  if (typeof Bun !== 'undefined') Bun.gc(true);
};

export interface BenchFiles {
  /** Files timed. */
  benched: number;
  /** Files base or head detects no vendor for. */
  noVendor: number;
  /** Empty, binary, or over 5 MB. */
  notText: number;
  /** Files a checkout could not read (it threw); skipped, and listed by path. */
  failed: Array<{ path: string; side: 'base' | 'head' }>;
}

export async function bench(options: {
  base: string;
  head: string;
  files: string;
  rounds: number;
  clock?: () => number;
}): Promise<{ base: StepTimes; head: StepTimes; files: BenchFiles }> {
  if (!Number.isInteger(options.rounds) || options.rounds < 1) throw new BenchError('rounds must be a whole number of at least 1');
  const clock = options.clock ?? (() => performance.now());
  const base = await loadCheckout(options.base, 'base');
  const head = await loadCheckout(options.head, 'head');
  if ((base.sanitize === undefined) !== (head.sanitize === undefined)) {
    const missing = base.sanitize === undefined ? base : head;
    throw new BenchError(`${missing.side} checkout ${resolve(missing.side === 'base' ? options.base : options.head)} does not export sanitizeConfig; the other does`);
  }
  const sanitizes = base.sanitize !== undefined;
  const { docs: all, notText } = readBenchFiles(options.files);

  // the untimed pass: base over every file, then head; keep the files both read with a vendor
  const sides = [base, head] as const;
  const ruleSets = new Map<Checkout, RuleSets>(sides.map((side) => [side, new Map()]));
  const keep = new Set(all);
  let noVendor = 0;
  const failed: BenchFiles['failed'] = [];
  for (const checkout of sides) {
    const sets = ruleSets.get(checkout) ?? new Map();
    for (const doc of all) {
      if (!keep.has(doc)) continue;
      let vendorId: string | null;
      try {
        vendorId = checkFile(checkout, doc, sets);
      } catch (error) {
        if (error instanceof BenchError) throw error;
        failed.push({ path: doc.path, side: checkout.side });
        keep.delete(doc);
        continue;
      }
      if (vendorId === null) {
        noVendor++;
        keep.delete(doc);
      }
    }
  }
  const docs = all.filter((doc) => keep.has(doc));

  // Each round takes the files in order and times both checkouts on a file before moving to the
  // next, swapping which goes first from file to file and from round to round, so a burst of load
  // falls on both. A step's time is the sum over the files of that file's best time in any round:
  // one disturbed moment spoils one file in one round, not a whole pass.
  const emptyLists = (): Record<Step, number[]> => ({ detect: [], parse: [], index: [], rules: [], sanitize: [] });
  const times: Record<'base' | 'head', Array<Record<Step, number[]>>> = { base: docs.map(emptyLists), head: docs.map(emptyLists) };
  for (let round = 0; round < options.rounds; round++) {
    collect();
    docs.forEach((doc, i) => {
      const order = (round + i) % 2 === 0 ? [base, head] : [head, base];
      for (const checkout of order) {
        const t = timeFile(checkout, doc, ruleSets.get(checkout) ?? new Map(), clock);
        const slot = times[checkout.side][i];
        if (slot) for (const step of STEPS) if (t[step] !== undefined) slot[step].push(t[step]);
      }
    });
  }
  const best = (side: 'base' | 'head'): StepTimes => {
    const out = zero(sanitizes);
    for (const step of STEPS) {
      if (out[step] === undefined) continue;
      let sum = 0;
      for (const file of times[side]) sum += bestOf(file[step]);
      out[step] = sum;
    }
    return out;
  };
  return { base: best('base'), head: best('head'), files: { benched: docs.length, noVendor, notText, failed } };
}

// ---------------------------------------------------------------------------
// Command line

export interface BenchArgs {
  base: string;
  head: string;
  files: string;
  rounds: number;
  maxRatio: number;
  minMs: number;
  json?: string;
}

const OPTIONS = new Set(['--base', '--head', '--files', '--rounds', '--max-ratio', '--min-ms', '--json']);

const numberOption = (flag: string, value: string, valid: (n: number) => boolean): number => {
  const n = Number(value);
  if (value.trim() === '' || !Number.isFinite(n) || !valid(n)) throw new BenchError(`${flag}: invalid value ${value}`);
  return n;
};

export function parseBenchArgs(argv: string[]): BenchArgs {
  const values = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i] ?? '';
    const value = argv[i + 1];
    if (!OPTIONS.has(flag)) throw new BenchError(`unknown option: ${flag}`);
    if (value === undefined) throw new BenchError(`${flag} needs a value`);
    values.set(flag, value);
  }
  const required = (flag: string): string => {
    const value = values.get(flag);
    if (value === undefined) throw new BenchError(`${flag} is required`);
    return value;
  };
  const rounds = values.get('--rounds');
  const maxRatio = values.get('--max-ratio');
  const minMs = values.get('--min-ms');
  const json = values.get('--json');
  return {
    base: required('--base'),
    head: required('--head'),
    files: required('--files'),
    rounds: rounds === undefined ? 7 : numberOption('--rounds', rounds, (n) => Number.isInteger(n) && n >= 1),
    maxRatio: maxRatio === undefined ? 1.15 : numberOption('--max-ratio', maxRatio, (n) => n > 0),
    minMs: minMs === undefined ? 20 : numberOption('--min-ms', minMs, (n) => n >= 0),
    ...(json === undefined ? {} : { json }),
  };
}

/** The report, in Markdown so it reads the same in a terminal and in a CI job summary. */
export function formatReport(args: BenchArgs, files: BenchFiles, result: ReturnType<typeof verdict>): string {
  const lines = [
    `Benchmark: ${files.benched} files timed, each file's best of ${args.rounds} rounds. ` +
      `Skipped: ${files.noVendor} with no vendor, ${files.notText} empty, binary or over 5 MB, ${files.failed.length} that a checkout could not read.`,
    '',
    '| step | base ms | head ms | ratio | verdict |',
    '|---|---:|---:|---:|---|',
  ];
  for (const row of result.rows) {
    const judged = row.judged ? (row.ratio <= args.maxRatio ? 'ok' : `slower than ${args.maxRatio}x`) : `not judged (base under ${args.minMs} ms)`;
    lines.push(`| ${row.step} | ${row.baseMs.toFixed(1)} | ${row.headMs.toFixed(1)} | ${row.ratio.toFixed(3)} | ${judged} |`);
  }
  lines.push('');
  for (const f of files.failed) lines.push(`- ${f.side} could not read ${f.path}`);
  if (files.failed.length > 0) lines.push('');
  // a step under the floor never decides the status, so the closing line names it
  const unjudged = result.rows.filter((row) => !row.judged).map((row) => row.step);
  const note = unjudged.length > 0 ? ` (not judged: ${unjudged.join(', ')}, base under ${args.minMs} ms)` : '';
  lines.push(result.ok ? `OK: no judged step is slower than ${args.maxRatio}x base${note}.` : `FAIL: a judged step is slower than ${args.maxRatio}x base${note}.`);
  lines.push('Only the ratios compare; absolute times depend on the machine and its load.');
  return `${lines.join('\n')}\n`;
}

const USAGE =
  'usage: bun scripts/corpus/bench.ts --base <checkout> --head <checkout> --files <dir> [--rounds 7] [--max-ratio 1.15] [--min-ms 20] [--json <file>]';

export interface CliIo {
  out: (text: string) => void;
  err: (text: string) => void;
  /** For tests; the real clock otherwise. */
  clock?: () => number;
}

/**
 * Runs the command line and returns its exit status: 0 when every judged step is within the limit,
 * 1 when a step is slower (even if `--json` then cannot be written), 2 when the benchmark could not
 * run. A `BenchError` is printed as one line,
 * without a stack trace; any other error is a bug and propagates.
 */
export async function runCli(argv: string[], io: CliIo): Promise<number> {
  let args: BenchArgs;
  try {
    args = parseBenchArgs(argv);
  } catch (error) {
    if (!(error instanceof BenchError)) throw error;
    io.err(`${error.message}\n${USAGE}\n`);
    return 2;
  }
  let measured: Awaited<ReturnType<typeof bench>>;
  try {
    measured = await bench({ base: args.base, head: args.head, files: args.files, rounds: args.rounds, ...(io.clock ? { clock: io.clock } : {}) });
  } catch (error) {
    if (!(error instanceof BenchError)) throw error;
    io.err(`${error.message}\n`);
    return 2;
  }
  if (measured.files.benched === 0) {
    io.err(`no file under ${resolve(args.files)} has a vendor both checkouts detect: nothing was timed\n`);
    return 2;
  }
  const result = verdict(measured.base, measured.head, args.maxRatio, args.minMs);
  io.out(formatReport(args, measured.files, result));
  if (args.json) {
    const report = { rounds: args.rounds, maxRatio: args.maxRatio, minMs: args.minMs, files: measured.files, rows: result.rows, ok: result.ok };
    try {
      writeFileSync(args.json, `${JSON.stringify(report, null, 2)}\n`);
    } catch (error) {
      io.err(`could not write ${resolve(args.json)}: ${error instanceof Error ? error.message : String(error)}\n`);
      // a slower step is the result that matters; the report is already printed
      return result.ok ? 2 : 1;
    }
  }
  return result.ok ? 0 : 1;
}

if (import.meta.main) {
  process.exitCode = await runCli(process.argv.slice(2), {
    out: (text) => process.stdout.write(text),
    err: (text) => process.stderr.write(text),
  });
}
